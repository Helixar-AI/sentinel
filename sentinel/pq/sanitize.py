"""String hygiene for text that originates outside the process.

Every attacker- or URL-derived string placed in a finding detail or location
passes through :func:`clean` or :func:`redact_url`.
"""
import re
from urllib.parse import urlsplit

# ECMA-48 sequences: CSI (ESC [ ... final), OSC (ESC ] ... BEL or ST) and the
# two-byte ESC forms. They are removed whole so no stray parameter text is left.
_ANSI = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?"
    r"|\x1b[@-Z\\-_]"
)
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def clean(s: str, max_len: int = 200) -> str:
    """Strip ANSI sequences and control characters, then truncate."""
    text = _ANSI.sub("", str(s))
    text = _CONTROL.sub("", text)
    return text[:max_len]


def redact_url(url: str) -> str:
    """Drop userinfo, query and fragment from a URL."""
    try:
        parts = urlsplit(str(url).strip())
        host = parts.hostname or ""
        port = parts.port
    except ValueError:
        return ""
    if ":" in host:
        host = f"[{host}]"
    netloc = host if port is None else f"{host}:{port}"
    scheme = f"{parts.scheme}://" if netloc else ""
    return clean(f"{scheme}{netloc}{parts.path}", max_len=2048)
