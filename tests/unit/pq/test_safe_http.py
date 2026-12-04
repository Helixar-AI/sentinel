"""Tests for the credential-free, address-guarded HTTP fetcher."""
import ipaddress
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import responses

import sentinel
from sentinel.pq.safe_http import (
    USER_AGENT,
    AddressPolicy,
    FetchError,
    SafeFetcher,
    check_address,
    resolve_vetted,
)

PUBLIC = AddressPolicy()
PUBLIC_IP = "93.184.216.34"


def fetcher(**kwargs) -> SafeFetcher:
    kwargs.setdefault("timeout", 5.0)
    kwargs.setdefault("policy", PUBLIC)
    return SafeFetcher(**kwargs)


def _teredo(client: str) -> str:
    """Build a Teredo address that embeds ``client`` (obfuscated, as specified)."""
    obfuscated = int(ipaddress.IPv4Address(client)) ^ 0xFFFFFFFF
    return str(ipaddress.IPv6Address((0x20010000 << 96) | (0x0A000001 << 64) | obfuscated))


REFUSED = [
    "169.254.169.254",
    "::ffff:169.254.169.254",
    "0.0.0.0",
    "100.64.0.1",
    "fd00:ec2::254",
    "10.0.0.5",
]


# --- address policy ---------------------------------------------------------


@pytest.mark.parametrize("ip", REFUSED)
def test_address_refused_for_public_target(ip):
    with pytest.raises(FetchError):
        check_address(ip, PUBLIC)


@pytest.mark.parametrize(
    "ip",
    [
        "64:ff9b::a9fe:a9fe",  # NAT64 wrapping 169.254.169.254
        "2002:a9fe:a9fe::1",  # 6to4 wrapping 169.254.169.254
        _teredo("169.254.169.254"),
        "64:ff9b::a00:5",  # NAT64 wrapping 10.0.0.5
        "::ffff:127.0.0.1",
        "224.0.0.1",
        "ff02::1",
        "fe80::1",
        "240.0.0.1",
        "192.0.2.1",
        "not-an-ip",
    ],
)
def test_wrapped_and_special_addresses_refused(ip):
    with pytest.raises(FetchError):
        check_address(ip, PUBLIC)


def test_public_addresses_accepted():
    check_address(PUBLIC_IP, PUBLIC)
    check_address("::ffff:93.184.216.34", PUBLIC)
    check_address("2606:4700:4700::1111", PUBLIC)


def test_loopback_allowed_for_loopback_target():
    policy = AddressPolicy.for_target(["127.0.0.1"])
    assert policy.allow_loopback and not policy.allow_private
    check_address("127.0.0.1", policy)
    check_address("::1", policy)
    with pytest.raises(FetchError):
        check_address("127.0.0.1", PUBLIC)
    with pytest.raises(FetchError):
        check_address("10.0.0.5", policy)


def test_private_allowed_for_private_target():
    policy = AddressPolicy.for_target(["10.0.0.5", "192.168.1.1"])
    assert policy.allow_private and not policy.allow_loopback
    check_address("172.16.0.9", policy)
    check_address("fc00::1", policy)
    with pytest.raises(FetchError):
        check_address("127.0.0.1", policy)


@pytest.mark.parametrize(
    "policy",
    [
        AddressPolicy(allow_loopback=True, allow_private=True),
        AddressPolicy.for_target(["10.0.0.5"]),
        AddressPolicy.for_target(["127.0.0.1"]),
    ],
)
@pytest.mark.parametrize("ip", ["169.254.169.254", "fd00:ec2::254", "100.64.0.1", "0.0.0.0"])
def test_link_local_refused_even_for_private_target(policy, ip):
    with pytest.raises(FetchError):
        check_address(ip, policy)


def test_mixed_public_private_target_refused():
    for addresses in (
        [PUBLIC_IP, "10.0.0.5"],
        [PUBLIC_IP, "127.0.0.1"],
        ["::1", "2606:4700:4700::1111"],
    ):
        with pytest.raises(FetchError, match="mixed public and private addresses"):
            AddressPolicy.for_target(addresses)


def test_all_loopback_target_allows_loopback(resolve_to):
    resolve_to({"localhost": ["127.0.0.1", "::1"]})
    policy = AddressPolicy.for_target(["127.0.0.1", "::1"])
    assert policy.allow_loopback and not policy.allow_private
    assert resolve_vetted("localhost", 8443, policy) == "127.0.0.1"
    # A loopback and private mix is allowed under neither range.
    mixed = AddressPolicy.for_target(["127.0.0.1", "10.0.0.5"])
    assert not mixed.allow_loopback and not mixed.allow_private
    assert not AddressPolicy.for_target([]).allow_loopback


def test_resolve_vetted_refuses_when_any_address_fails(resolve_to):
    resolve_to({"split.example": [PUBLIC_IP, "10.0.0.5"], "meta.example": "169.254.169.254"})
    for host in ("split.example", "meta.example"):
        with pytest.raises(FetchError):
            resolve_vetted(host, 443, PUBLIC)
    assert resolve_vetted("plain.example", 443, PUBLIC) == PUBLIC_IP


# --- URL handling -----------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://169.254.169.254/latest/meta-data",
        "https://[::ffff:169.254.169.254]/",
        "https://0.0.0.0/",
        "https://100.64.0.1/",
        "https://[fd00:ec2::254]/",
        "https://10.0.0.5:6379/",
    ],
)
@responses.activate
def test_hostile_url_refused_without_request(url):
    responses.add(responses.GET, url, status=200)
    with pytest.raises(FetchError):
        fetcher().get(url)
    assert len(responses.calls) == 0


@responses.activate
def test_refuses_http_discovered_url():
    responses.add(responses.GET, "http://h.example/x", status=200)
    with pytest.raises(FetchError, match="only https"):
        fetcher().get("http://h.example/x")
    assert len(responses.calls) == 0


@responses.activate
def test_allow_http_for_the_target_only():
    responses.add(responses.GET, "http://h.example/x", status=302,
                  headers={"Location": "http://h.example/y"})
    responses.add(responses.GET, "http://h.example/y", status=200)
    with pytest.raises(FetchError, match="only https"):
        fetcher().get("http://h.example/x", allow_http=True)
    assert len(responses.calls) == 1


@responses.activate
def test_get_returns_redacted_lowercased_response():
    responses.add(responses.GET, "https://h.example/mcp", status=200, body=b"ok",
                  headers={"WWW-Authenticate": "Bearer"})
    f = fetcher()
    resp = f.get("https://h.example/mcp")
    assert (resp.status, resp.body) == (200, b"ok")
    assert resp.headers["www-authenticate"] == "Bearer"
    assert resp.url == "https://h.example/mcp"
    assert f.visited == [("h.example", PUBLIC_IP, 443)]


@pytest.mark.parametrize(
    "location",
    [
        "https://internal.example/x",
        "https://10.0.0.5/x",
        "http://h.example/x",
        "https://u:SECRET@h.example/x",
    ],
)
@responses.activate
def test_redirect_to_private_refused(resolve_to, location):
    resolve_to({"internal.example": "10.0.0.5"})
    responses.add(responses.GET, "https://h.example/start", status=302,
                  headers={"Location": location})
    with pytest.raises(FetchError) as info:
        fetcher().get("https://h.example/start")
    assert "SECRET" not in str(info.value)
    assert [c.request.url for c in responses.calls] == ["https://h.example/start"]


@responses.activate
def test_redirect_limit():
    for i in range(5):
        responses.add(responses.GET, f"https://h.example/{i}", status=302,
                      headers={"Location": f"/{i + 1}"})
    responses.add(responses.GET, "https://h.example/5", status=200, body=b"end")
    with pytest.raises(FetchError, match="too many redirects"):
        fetcher(max_redirects=3).get("https://h.example/0")
    assert fetcher(max_redirects=5).get("https://h.example/0").body == b"end"


# --- body handling ----------------------------------------------------------


@pytest.mark.parametrize("with_length", [False, True])
@responses.activate
def test_body_over_limit(with_length):
    responses.add(responses.GET, "https://h.example/big", status=200,
                  body=b"x" * (2 * 1024 * 1024), auto_calculate_content_length=with_length)
    with pytest.raises(FetchError, match="too large"):
        fetcher().get("https://h.example/big")


@pytest.mark.parametrize(
    "status, body",
    [
        (200, b"[1, 2]"),
        (200, b'"text"'),
        (200, b"<html>login</html>"),
        (200, b"\xff\xfe"),
        (404, b"{}"),
    ],
)
@responses.activate
def test_non_object_json(status, body):
    responses.add(responses.GET, "https://h.example/m", status=status, body=body)
    with pytest.raises(FetchError) as info:
        fetcher().get_json_object("https://h.example/m")
    assert "login" not in info.value.reason


@responses.activate
def test_json_object_returned():
    responses.add(responses.GET, "https://h.example/m", json={"issuer": "https://h.example"})
    assert fetcher().get_json_object("https://h.example/m") == {"issuer": "https://h.example"}


@responses.activate
def test_post_json_sends_payload_and_accept():
    responses.add(responses.POST, "https://h.example/mcp", status=200, body=b"{}")
    fetcher().post_json("https://h.example/mcp", {"jsonrpc": "2.0", "id": 1})
    request = responses.calls[0].request
    assert request.body in (b'{"jsonrpc": "2.0", "id": 1}', '{"jsonrpc": "2.0", "id": 1}')
    assert request.headers["Content-Type"] == "application/json"
    assert "text/event-stream" in request.headers["Accept"]


# --- credentials ------------------------------------------------------------


@responses.activate
def test_netrc_not_sent(tmp_path, monkeypatch):
    netrc = tmp_path / ".netrc"
    netrc.write_text("machine h.example login netrcuser password netrcpass\n")
    netrc.chmod(0o600)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("NETRC", str(netrc))
    responses.add(responses.GET, "https://h.example/mcp", status=200)
    fetcher().get("https://h.example/mcp")
    assert "Authorization" not in responses.calls[0].request.headers


@responses.activate
def test_url_userinfo_refused_and_redacted():
    url = "https://u:SECRET@h/mcp?key=SECRET2"
    responses.add(responses.GET, "https://h/mcp", status=200)
    with pytest.raises(FetchError) as info:
        fetcher().get(url)
    assert info.value.reason == "credentials in URL are not sent"
    for text in (str(info.value), info.value.reason):
        assert "SECRET" not in text and "SECRET2" not in text
    assert len(responses.calls) == 0


@responses.activate
def test_no_cookie_header_after_set_cookie():
    responses.add(responses.GET, "https://h.example/a", status=302,
                  headers={"Location": "/b", "Set-Cookie": "sid=COOKIEVALUE; Path=/"})
    responses.add(responses.GET, "https://h.example/b", status=200,
                  headers={"Set-Cookie": "sid2=COOKIEVALUE2; Path=/"})
    f = fetcher()
    f.get("https://h.example/a")
    f.get("https://h.example/b")
    assert [c.request.url for c in responses.calls] == [
        "https://h.example/a", "https://h.example/b", "https://h.example/b"]
    assert all("Cookie" not in c.request.headers for c in responses.calls)


@responses.activate
def test_proxy_userinfo_refused(monkeypatch):
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HTTPS_PROXY", "http://puser:PROXYSECRET@proxy.example:3128")
    responses.add(responses.GET, "https://h.example/mcp", status=200)
    with pytest.raises(FetchError) as info:
        fetcher().get("https://h.example/mcp")
    assert info.value.reason == "proxy credentials are not sent"
    assert "PROXYSECRET" not in str(info.value)
    assert len(responses.calls) == 0


@responses.activate
def test_user_agent():
    responses.add(responses.GET, "https://h.example/mcp", status=200)
    fetcher().get("https://h.example/mcp")
    assert responses.calls[0].request.headers["User-Agent"] == USER_AGENT
    assert USER_AGENT == (
        f"sentinel-pq/{sentinel.__version__} (+https://github.com/Helixar-AI/sentinel)"
    )


# --- streaming --------------------------------------------------------------


class _SSEHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        try:
            while not self.server.stop.is_set():
                self.wfile.write(b": keep-alive\n\n")
                self.wfile.flush()
                time.sleep(0.05)
        except OSError:
            pass

    def log_message(self, *args):
        pass


@pytest.fixture
def sse_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _SSEHandler)
    server.daemon_threads = True
    server.stop = threading.Event()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1]
    server.stop.set()
    server.shutdown()
    server.server_close()


def test_sse_response_does_not_block(sse_server, resolve_to):
    resolve_to({"sse.example": "127.0.0.1"})
    url = f"http://sse.example:{sse_server}/mcp"
    policy = AddressPolicy.for_target(["127.0.0.1"])

    started = time.monotonic()
    resp = SafeFetcher(timeout=5.0, policy=policy, deadline=2.0).get(
        url, allow_http=True, read_body=False)
    assert time.monotonic() - started < 1.0
    assert resp.status == 200
    assert resp.headers["content-type"] == "text/event-stream"
    assert resp.body == b""

    started = time.monotonic()
    with pytest.raises(FetchError, match="deadline exceeded"):
        SafeFetcher(timeout=5.0, policy=policy, deadline=1.0).get(url, allow_http=True)
    assert time.monotonic() - started < 1.0 + 1.0


# --- connection pinning and certificate verification -------------------------


def test_connection_goes_to_the_vetted_address(sse_server, resolve_to, monkeypatch):
    import urllib3.util.connection as urllib3_connection

    resolve_to({"pin.example": "127.0.0.1"})
    real = urllib3_connection.create_connection
    dialled = []

    def recording(address, *args, **kwargs):
        dialled.append(address)
        return real(address, *args, **kwargs)

    monkeypatch.setattr(urllib3_connection, "create_connection", recording)
    policy = AddressPolicy.for_target(["127.0.0.1"])
    SafeFetcher(timeout=5.0, policy=policy).get(
        f"http://pin.example:{sse_server}/mcp", allow_http=True, read_body=False)
    assert dialled == [("127.0.0.1", sse_server)]


class _OKHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass


@pytest.fixture
def tls_server(tmp_path):
    import datetime
    import ssl

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "tls.example")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("tls.example")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "cert.pem"
    key_path = tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))

    server = ThreadingHTTPServer(("127.0.0.1", 0), _OKHandler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(str(cert_path), str(key_path))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1], str(cert_path)
    server.shutdown()
    server.server_close()


def test_certificate_is_verified_against_the_original_host(tls_server, resolve_to):
    port, ca = tls_server
    resolve_to({"tls.example": "127.0.0.1", "other.example": "127.0.0.1"})
    policy = AddressPolicy.for_target(["127.0.0.1"])
    fetch = SafeFetcher(timeout=5.0, policy=policy, ca_bundle=ca)
    assert fetch.get(f"https://tls.example:{port}/").body == b"ok"
    assert fetch.visited == [("tls.example", "127.0.0.1", port)]
    for host in ("other.example", "127.0.0.1"):
        with pytest.raises(FetchError, match="TLS connection failed"):
            SafeFetcher(timeout=5.0, policy=policy, ca_bundle=ca).get(f"https://{host}:{port}/")


# --- redirect responses are bounded too ---------------------------------------

_REDIRECT_BODY = 200 * 1024
_REDIRECT_CHUNK = 1024


class _RedirectHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(302)
        self.send_header("Location", "http://elsewhere.example/next")
        self.send_header("Content-Length", str(_REDIRECT_BODY))
        self.end_headers()
        try:
            while self.server.sent < _REDIRECT_BODY:
                self.wfile.write(b"x" * _REDIRECT_CHUNK)
                self.wfile.flush()
                self.server.sent += _REDIRECT_CHUNK
                time.sleep(0.02)
        except OSError:
            pass

    def log_message(self, *args):
        pass


@pytest.fixture
def redirect_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
    server.daemon_threads = True
    server.sent = 0
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


def test_redirect_response_body_is_not_read(redirect_server, resolve_to):
    """A redirect body trickles for about 4 s; it must not be read at all."""
    resolve_to({"redir.example": "127.0.0.1"})
    port = redirect_server.server_address[1]
    policy = AddressPolicy.for_target(["127.0.0.1"])
    fetch = SafeFetcher(timeout=5.0, policy=policy, max_bytes=1024, deadline=1.0)

    started = time.monotonic()
    with pytest.raises(FetchError, match="only https"):
        fetch.get(f"http://redir.example:{port}/start", allow_http=True)
    elapsed = time.monotonic() - started

    assert elapsed < fetch.deadline + 1.0
    assert redirect_server.sent < _REDIRECT_BODY // 2
