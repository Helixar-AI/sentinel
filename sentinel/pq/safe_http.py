"""Credential-free, address-guarded HTTP fetching for discovery.

Everything fetched here is attacker-influenced metadata, so the fetcher:

* resolves each host itself, vets every resolved address, and connects to the
  vetted address while TLS verification still uses the original host name;
* never sends ambient credentials (netrc, cookies, URL userinfo, proxy
  userinfo, environment-driven authentication);
* follows redirects by hand, re-checking each hop and allowing https only;
* bounds the response size and the wall-clock time of each call.

Exception text never carries a response body, URL userinfo or a query string.
"""
import ipaddress
import json
import os
import socket
import time
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit

import requests
import requests.certs
import requests.utils
import urllib3.exceptions
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool

import sentinel
from sentinel.pq.sanitize import redact_url

USER_AGENT = f"sentinel-pq/{sentinel.__version__} (+https://github.com/Helixar-AI/sentinel)"

_REDIRECT_STATUSES = (301, 302, 303, 307, 308)
_READ_SIZE = 8192

_PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)
_ALWAYS_REFUSED_NETWORKS = tuple(
    ipaddress.ip_network(n) for n in ("169.254.0.0/16", "100.64.0.0/10", "fd00:ec2::254/128")
)
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


class FetchError(Exception):
    """A fetch was refused or failed. ``reason`` is safe to show and log."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass
class FetchResponse:
    url: str
    status: int
    headers: Dict[str, str]
    body: bytes


# --- address policy ---------------------------------------------------------


def _unwrap(ip: ipaddress._BaseAddress) -> ipaddress._BaseAddress:
    """Return the IPv4 address embedded in a mapped, 6to4, Teredo or NAT64 address."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        if ip.sixtofour is not None:
            return ip.sixtofour
        if ip.teredo is not None:
            return ip.teredo[1]
        if ip in _NAT64:
            return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return ip


def _parse(ip: str) -> ipaddress._BaseAddress:
    try:
        return _unwrap(ipaddress.ip_address(str(ip).strip().strip("[]").split("%")[0]))
    except ValueError:
        raise FetchError("not a valid IP address") from None


def _in_any(ip: ipaddress._BaseAddress, networks) -> bool:
    return any(ip.version == n.version and ip in n for n in networks)


@dataclass(frozen=True)
class AddressPolicy:
    allow_loopback: bool = False
    allow_private: bool = False

    @classmethod
    def for_target(cls, addresses: List[str]) -> "AddressPolicy":
        """Derive the policy from the target's resolved addresses.

        Loopback is allowed only when every address is loopback, and private
        only when every address is private. A mix of public addresses with
        loopback or private ones is refused outright.
        """
        parsed = [_parse(a) for a in addresses]
        loopback = [ip.is_loopback for ip in parsed]
        private = [_in_any(ip, _PRIVATE_NETWORKS) for ip in parsed]
        internal = [lo or pr for lo, pr in zip(loopback, private)]
        public = [ip.is_global and not i for i, ip in zip(internal, parsed)]
        if any(internal) and any(public):
            raise FetchError("target resolves to mixed public and private addresses")
        return cls(
            allow_loopback=bool(parsed) and all(loopback),
            allow_private=bool(parsed) and all(private),
        )


def check_address(ip: str, policy: AddressPolicy) -> None:
    """Raise FetchError unless ``ip`` may be contacted under ``policy``."""
    addr = _parse(ip)
    # ::1 sits inside the IPv6 reserved block, so loopback is decided first.
    if addr.is_loopback:
        if policy.allow_loopback:
            return
        raise FetchError("loopback address not permitted")
    if (
        addr.is_link_local
        or addr.is_multicast
        or addr.is_unspecified
        or addr.is_reserved
        or _in_any(addr, _ALWAYS_REFUSED_NETWORKS)
    ):
        raise FetchError("address in a refused range")
    if _in_any(addr, _PRIVATE_NETWORKS):
        if policy.allow_private:
            return
        raise FetchError("private address not permitted")
    if not addr.is_global:
        raise FetchError("address is not globally routable")


def resolve_vetted(host: str, port: int, policy: AddressPolicy) -> str:
    """Resolve ``host`` and return the first address, refusing if any address fails."""
    bare = host.strip("[]")
    try:
        ipaddress.ip_address(bare.split("%")[0])
        addresses = [bare]
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except (socket.gaierror, UnicodeError, OSError):
            raise FetchError("host did not resolve") from None
        addresses = []
        for info in infos:
            address = info[4][0]
            if address not in addresses:
                addresses.append(address)
    if not addresses:
        raise FetchError("host did not resolve")
    for address in addresses:
        check_address(address, policy)
    return addresses[0]


# --- connection pinning -----------------------------------------------------


class _PinMixin:
    """Connect to the vetted address; certificate checks still use the original host.

    urllib3 derives ``host`` (and so SNI and the name that the certificate must
    match) from ``_dns_host``, so the address is swapped in only while the
    socket is created and restored before the TLS handshake.
    """

    _pinned_ip = ""

    def _new_conn(self):
        original = self._dns_host
        self._dns_host = self._pinned_ip
        try:
            return super()._new_conn()
        finally:
            self._dns_host = original


class _PinnedAdapter(HTTPAdapter):
    def __init__(self, ip: Optional[str]):
        self._ip = ip
        super().__init__(max_retries=0)

    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, **kwargs)
        if not self._ip:
            return
        attrs = {"_pinned_ip": self._ip}
        http_conn = type("PinnedHTTPConnection", (_PinMixin, HTTPConnection), attrs)
        https_conn = type("PinnedHTTPSConnection", (_PinMixin, HTTPSConnection), attrs)
        self.poolmanager.pool_classes_by_scheme = {
            "http": type("PinnedHTTPPool", (HTTPConnectionPool,), {"ConnectionCls": http_conn}),
            "https": type("PinnedHTTPSPool", (HTTPSConnectionPool,), {"ConnectionCls": https_conn}),
        }


def _read_some(raw, size: int) -> bytes:
    """Read what is available, up to ``size``, without waiting to fill the buffer."""
    read1 = getattr(raw, "read1", None)
    return read1(size) if read1 is not None else raw.read(size)


_TRANSPORT_ERRORS = (requests.RequestException, urllib3.exceptions.HTTPError, OSError)


def _transport_reason(exc: BaseException) -> str:
    """Classify a transport failure without echoing its text (it can carry the URL)."""
    if isinstance(exc, (requests.Timeout, urllib3.exceptions.TimeoutError, TimeoutError)):
        return "request timed out"
    if isinstance(exc, (requests.exceptions.SSLError, urllib3.exceptions.SSLError)):
        return "TLS connection failed"
    return "connection failed"


# --- fetcher ----------------------------------------------------------------


class SafeFetcher:
    def __init__(
        self,
        timeout: float,
        policy: AddressPolicy,
        max_bytes: int = 1_048_576,
        max_redirects: int = 3,
        ca_bundle: Optional[str] = None,
        deadline: float = 30.0,
    ):
        self.timeout = timeout
        self.policy = policy
        self.max_bytes = max_bytes
        self.max_redirects = max_redirects
        self.ca_bundle = ca_bundle
        self.deadline = deadline
        self.visited: List[Tuple[str, str, int]] = []

    # public API

    def get(self, url: str, allow_http: bool = False, read_body: bool = True) -> FetchResponse:
        return self._fetch("GET", url, None, allow_http, read_body)

    def post_json(
        self, url: str, payload: dict, allow_http: bool = False, read_body: bool = True
    ) -> FetchResponse:
        return self._fetch("POST", url, payload, allow_http, read_body)

    def get_json_object(self, url: str) -> dict:
        resp = self.get(url)
        if resp.status != 200:
            raise FetchError(f"HTTP status {resp.status}")
        try:
            data = json.loads(resp.body)
        except (ValueError, RecursionError):
            raise FetchError("response is not JSON") from None
        if not isinstance(data, dict):
            raise FetchError("response is not a JSON object")
        return data

    # internals

    def _verify(self) -> str:
        return self.ca_bundle or os.environ.get("REQUESTS_CA_BUNDLE") or requests.certs.where()

    def _fetch(
        self, method: str, url: str, payload: Optional[dict], allow_http: bool, read_body: bool
    ) -> FetchResponse:
        deadline_at = time.monotonic() + self.deadline
        redirects = 0
        current = url
        while True:
            session, resp, hop = self._hop(
                method, current, payload, allow_http and redirects == 0, deadline_at
            )
            if hop[3] == "https" and hop[:3] not in self.visited:
                self.visited.append(hop[:3])
            if resp.status_code in _REDIRECT_STATUSES:
                location = resp.headers.get("Location")
                resp.close()
                session.close()
                if not location:
                    raise FetchError("redirect without a location")
                if redirects >= self.max_redirects:
                    raise FetchError("too many redirects")
                redirects += 1
                current = urljoin(current, location)
                if resp.status_code == 303 or (resp.status_code in (301, 302) and method == "POST"):
                    method, payload = "GET", None
                continue
            try:
                return self._finish(resp, current, read_body, deadline_at)
            finally:
                resp.close()
                session.close()

    def _hop(self, method, url, payload, allow_http, deadline_at):
        try:
            parts = urlsplit(url)
            host, port = parts.hostname, parts.port
        except ValueError:
            raise FetchError("invalid URL") from None
        if parts.username is not None or parts.password is not None or "@" in parts.netloc:
            raise FetchError("credentials in URL are not sent")
        if parts.scheme != "https" and not (allow_http and parts.scheme == "http"):
            raise FetchError("only https is allowed")
        if not host:
            raise FetchError("invalid URL")
        port = port or (443 if parts.scheme == "https" else 80)

        proxies = requests.utils.get_environ_proxies(url)
        proxy = requests.utils.select_proxy(url, proxies)
        if proxy:
            proxy_parts = urlsplit(proxy)
            if (
                proxy_parts.username is not None
                or proxy_parts.password is not None
                or "@" in proxy_parts.netloc
            ):
                raise FetchError("proxy credentials are not sent")

        ip = resolve_vetted(host, port, self.policy)

        remaining = deadline_at - time.monotonic()
        if remaining <= 0:
            raise FetchError("deadline exceeded")
        timeout = min(self.timeout, remaining)

        headers = {
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
            "Accept-Encoding": "identity",
        }
        body = None
        if method == "POST":
            headers["Accept"] = "application/json, text/event-stream"
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload)

        # A fresh session per hop: no cookie jar, netrc or environment settings carry over.
        session = requests.Session()
        session.trust_env = False
        session.headers.clear()
        session.cookies.clear()
        # With a proxy the proxy resolves the target, so the connection cannot be pinned.
        adapter = _PinnedAdapter(None if proxy else ip)
        session.mount("https://", adapter)
        session.mount("http://", adapter)
        try:
            # The adapter is called directly: Session.send would prefetch the body of a
            # redirect response (resolve_redirects) before any size or time limit applies.
            prepared = session.prepare_request(
                requests.Request(method, url, headers=headers, data=body)
            )
            resp = adapter.send(
                prepared,
                stream=True,
                timeout=timeout,
                verify=self._verify(),
                proxies=proxies,
            )
        except _TRANSPORT_ERRORS as exc:
            session.close()
            raise FetchError(_transport_reason(exc)) from None
        return session, resp, (host, ip, port, parts.scheme)

    def _finish(self, resp, url, read_body, deadline_at) -> FetchResponse:
        headers = {k.lower(): v for k, v in resp.headers.items()}
        result_url = redact_url(url)
        if not read_body:
            return FetchResponse(result_url, resp.status_code, headers, b"")
        declared = headers.get("content-length", "")
        if declared.isdigit() and int(declared) > self.max_bytes:
            raise FetchError("response too large")
        chunks: List[bytes] = []
        total = 0
        try:
            while True:
                if time.monotonic() >= deadline_at:
                    raise FetchError("deadline exceeded")
                chunk = _read_some(resp.raw, _READ_SIZE)
                if not chunk:
                    break
                total += len(chunk)
                if total > self.max_bytes:
                    raise FetchError("response too large")
                chunks.append(chunk)
        except _TRANSPORT_ERRORS as exc:
            raise FetchError(_transport_reason(exc)) from None
        return FetchResponse(result_url, resp.status_code, headers, b"".join(chunks))
