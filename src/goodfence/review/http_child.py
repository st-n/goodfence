"""Isolated `http.client` child (`python -P -m goodfence.review.http_child`) for `openai-compat` providers."""

from __future__ import annotations

import base64
from dataclasses import dataclass
import errno
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
from typing import Any
from urllib.parse import urlsplit

HTTP_API_KEY_ENV = "GOODFENCE_HTTP_API_KEY"
MAX_HTTP_RESPONSE_BYTES = 256 << 10  # 256 KiB
_READ_CHUNK_BYTES = 16384
_NUMERIC_LABEL_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)$")
_AUTHORITY_RE = re.compile(r"(?:\[([0-9A-Fa-f:.]+)\]|([A-Za-z0-9.-]+))(?::([0-9]{1,5}))?\Z")
_DNS_LABEL_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
_NETWORK_BLOCKED_ERRNOS = frozenset(
    {
        errno.ENETUNREACH,
        errno.EHOSTUNREACH,
        errno.ENETDOWN,
        errno.EACCES,
        errno.EPERM,
        errno.EADDRNOTAVAIL,
        errno.ECONNREFUSED,
    }
)


@dataclass(frozen=True)
class ValidatedEndpoint:
    """Validated `openai-compat` endpoint parameters without query, fragment, or userinfo."""

    scheme: str
    host: str
    port: int
    path: str
    origin: str


def _is_forbidden_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip.is_unspecified or ip.is_link_local or ip.is_multicast
        or (isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None)
    )


def _is_all_numeric_host(host: str) -> bool:
    labels = host.split(".")
    return bool(labels) and all(_NUMERIC_LABEL_RE.match(lbl) is not None for lbl in labels)


def validate_endpoint_url(base_url: str, *, allow_http_loopback: bool = False) -> ValidatedEndpoint:
    """Validates `base_url` strictly per security spec and builds `<base_url>/chat/completions`."""
    if not isinstance(base_url, str) or not base_url:
        raise ValueError("base_url must be a non-empty string")
    if "\\" in base_url or any(not 0x21 <= ord(ch) <= 0x7E for ch in base_url):
        raise ValueError("base_url requires printable ASCII without backslashes")

    parsed = urlsplit(base_url)
    scheme = parsed.scheme
    if scheme not in ("https", "http"):
        raise ValueError("unsupported URL scheme (require https)")
    authority = _AUTHORITY_RE.fullmatch(parsed.netloc)
    if authority is None:
        raise ValueError("invalid authority in base_url")
    if "?" in base_url or "#" in base_url:
        raise ValueError("base_url must not contain query or fragment")

    ipv6, hostname, port = authority.groups()
    host = (ipv6 or hostname).lower()
    default_port = 443 if scheme == "https" else 80
    eff_port = int(port) if port is not None else default_port
    if not 1 <= eff_port <= 65535:
        raise ValueError("port out of range")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None

    if ip is not None:
        if _is_forbidden_ip(ip):
            raise ValueError("forbidden IP literal")
        host = str(ip)
    elif (
        ipv6 is not None or len(host) > 253 or _is_all_numeric_host(host)
        or host == "localhost" or host.endswith(".localhost")
        or not all(_DNS_LABEL_RE.fullmatch(label) for label in host.split("."))
    ):
        raise ValueError("invalid or forbidden hostname")

    if scheme == "http" and not (allow_http_loopback and ip is not None and ip.is_loopback):
        raise ValueError("plain http requires allow_http_loopback=true with a literal loopback IP")
    req_path = parsed.path.rstrip("/") + "/chat/completions"
    host_disp = f"[{host}]" if ipv6 is not None else host
    origin = f"{scheme}://{host_disp}" if eff_port == default_port else f"{scheme}://{host_disp}:{eff_port}"
    return ValidatedEndpoint(scheme, host, eff_port, req_path, origin)


def check_peer_ip(peer_addr: str, *, scheme: str, allow_http_loopback: bool) -> bool:
    """Rechecks connected socket peer IP after `connect()` against forbidden and loopback rules."""
    raw = peer_addr.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return False
    if _is_forbidden_ip(ip):
        return False
    if scheme == "http":
        return allow_http_loopback and ip.is_loopback
    return True


def _build_tls_context(cadata: str | None) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.minimum_version = max(ctx.minimum_version, ssl.TLSVersion.TLSv1_2)
    if cadata is not None:
        ctx.load_verify_locations(cadata=cadata)
    return ctx


def execute_http_request(req: dict[str, Any]) -> dict[str, Any]:
    """Executes one pure `http.client` POST without redirects, proxies, or retries; returns enum status dict."""
    try:
        base_url = str(req["base_url"])
        allow_loopback = bool(req.get("allow_http_loopback", False))
        cadata = req.get("ca_pem_latin1")
        body_bytes = base64.b64decode(str(req["body_b64"]).encode("ascii"), validate=True)
        ep = validate_endpoint_url(base_url, allow_http_loopback=allow_loopback)
        if cadata is not None and (not isinstance(cadata, str) or ep.scheme != "https"):
            return {"status": "error"}
    except Exception:
        return {"status": "error"}

    api_key = os.environ.get(HTTP_API_KEY_ENV, "")
    if not api_key:
        return {"status": "error"}

    conn: http.client.HTTPConnection | None = None
    try:
        conn = http.client.HTTPConnection(ep.host, ep.port)
        conn.connect()
        if conn.sock is None:
            return {"status": "bad-peer"}
        peer_info = conn.sock.getpeername()
        peer_ip = str(peer_info[0]) if isinstance(peer_info, tuple) and peer_info else ""
        if not check_peer_ip(peer_ip, scheme=ep.scheme, allow_http_loopback=allow_loopback):
            return {"status": "bad-peer"}
        if ep.scheme == "https":
            ctx = _build_tls_context(cadata)
            conn.sock = ctx.wrap_socket(conn.sock, server_hostname=ep.host)

        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Accept-Encoding": "identity",
            "Authorization": f"Bearer {api_key}",
        }
        conn.request("POST", ep.path, body=body_bytes, headers=headers)
        resp = conn.getresponse()

        if resp.status != 200:
            return {"status": f"http-{resp.status}"}

        ce = (resp.getheader("Content-Encoding") or "").strip().lower()
        if ce and ce != "identity":
            return {"status": "bad-encoding"}

        ct = (resp.getheader("Content-Type") or "").split(";", 1)[0].strip().lower()
        if ct != "application/json":
            return {"status": "bad-media-type"}

        cl_raw = resp.getheader("Content-Length")
        if cl_raw is not None:
            try:
                if int(cl_raw.strip()) > MAX_HTTP_RESPONSE_BYTES:
                    return {"status": "response-too-large"}
            except ValueError:
                pass

        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = resp.read1(_READ_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_HTTP_RESPONSE_BYTES:
                return {"status": "response-too-large"}
            chunks.append(chunk)
        raw_body = b"".join(chunks)
    except ssl.SSLError:
        return {"status": "tls-error"}
    except socket.gaierror:
        return {"status": "network-blocked"}
    except OSError as exc:
        if exc.errno in _NETWORK_BLOCKED_ERRNOS:
            return {"status": "network-blocked"}
        return {"status": "error"}
    except Exception:
        return {"status": "error"}
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    try:
        doc = json.loads(raw_body.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {"status": "bad-json"}

    if not isinstance(doc, dict):
        return {"status": "bad-json"}
    choices = doc.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        return {"status": "bad-json"}
    first = choices[0]
    finish = first.get("finish_reason")
    if not isinstance(finish, str):
        return {"status": "bad-json"}
    if finish != "stop":
        return {"status": "truncated"}
    msg = first.get("message")
    if not isinstance(msg, dict):
        return {"status": "bad-json"}
    content = msg.get("content")
    if not isinstance(content, str) or not content:
        return {"status": "bad-json"}
    return {"status": "ok", "content": content}


def main() -> int:
    try:
        raw_in = sys.stdin.buffer.read(48 << 20)
        req = json.loads(raw_in.decode("utf-8", errors="strict"))
        out = execute_http_request(req) if isinstance(req, dict) else {"status": "error"}
    except Exception:
        out = {"status": "error"}
    sys.stdout.buffer.write(json.dumps(out, ensure_ascii=False).encode("utf-8"))
    sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
