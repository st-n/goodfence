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

MAX_HTTP_RESPONSE_BYTES = 256 << 10  # 256 KiB
_READ_CHUNK_BYTES = 16384
_NUMERIC_LABEL_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)$")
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
    if ip.is_unspecified or ip.is_link_local or ip.is_multicast:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        m = ip.ipv4_mapped
        if m.is_unspecified or m.is_link_local or m.is_multicast:
            return True
    return False


def _is_all_numeric_host(host: str) -> bool:
    labels = host.split(".")
    return bool(labels) and all(_NUMERIC_LABEL_RE.match(lbl) is not None for lbl in labels)


def validate_endpoint_url(base_url: str, *, allow_http_loopback: bool = False) -> ValidatedEndpoint:
    """Validates `base_url` strictly per security spec and builds `<base_url>/chat/completions`."""
    if not isinstance(base_url, str) or not base_url.strip():
        raise ValueError("base_url must be a non-empty string")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in base_url):
        raise ValueError("base_url contains whitespace or control characters")

    parsed = urlsplit(base_url)
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http"):
        raise ValueError(f"unsupported URL scheme `{scheme}` (require https)")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("base_url must not contain userinfo")
    if parsed.query or parsed.fragment or "?" in base_url or "#" in base_url:
        raise ValueError("base_url must not contain query or fragment")

    host = parsed.hostname
    if not host:
        raise ValueError("base_url missing host")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"invalid port in base_url: {exc}") from exc
    eff_port = port if port is not None else (443 if scheme == "https" else 80)
    if not (1 <= eff_port <= 65535):
        raise ValueError(f"port out of range: {eff_port}")

    host_l = host.lower().rstrip(".")
    if not host_l or host_l == "localhost" or host_l.endswith(".localhost"):
        raise ValueError("localhost hostnames are refused (use explicit loopback IP with allow_http_loopback)")
    if "%" in host:
        raise ValueError("IPv6 zone identifiers are refused")

    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if _is_forbidden_ip(ip_obj):
            raise ValueError(f"forbidden IP literal `{host}` (unspecified, link-local, or multicast)")
        if scheme == "http" and not (allow_http_loopback and ip_obj.is_loopback):
            raise ValueError("plain http requires allow_http_loopback=true with a literal loopback IP")
    else:
        if scheme == "http":
            raise ValueError("plain http requires allow_http_loopback=true with a literal loopback IP")
        if _is_all_numeric_host(host_l):
            raise ValueError(f"all-numeric host `{host}` is refused")
        if ".." in host or host.startswith(".") or host.endswith("."):
            raise ValueError(f"invalid hostname `{host}`")

    req_path = parsed.path.rstrip("/") + "/chat/completions"
    if not req_path.startswith("/"):
        req_path = "/" + req_path
    host_disp = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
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


def execute_http_request(req: dict[str, Any]) -> dict[str, Any]:
    """Executes one pure `http.client` POST without redirects, proxies, or retries; returns enum status dict."""
    try:
        base_url = str(req["base_url"])
        allow_loopback = bool(req.get("allow_http_loopback", False))
        api_key_env = str(req["api_key_env"])
        body_bytes = base64.b64decode(str(req["body_b64"]).encode("ascii"), validate=True)
        ep = validate_endpoint_url(base_url, allow_http_loopback=allow_loopback)
    except Exception:
        return {"status": "error"}

    api_key = os.environ.get(api_key_env, "")
    if not api_key:
        return {"status": "error"}

    conn: http.client.HTTPConnection | None = None
    try:
        if ep.scheme == "https":
            conn = http.client.HTTPSConnection(ep.host, ep.port, context=ssl.create_default_context())
        else:
            conn = http.client.HTTPConnection(ep.host, ep.port)

        try:
            conn.connect()
        except socket.gaierror:
            return {"status": "network-blocked"}
        except OSError as exc:
            if exc.errno in _NETWORK_BLOCKED_ERRNOS:
                return {"status": "network-blocked"}
            return {"status": "error"}

        if conn.sock is None:
            return {"status": "bad-peer"}
        peer_info = conn.sock.getpeername()
        peer_ip = str(peer_info[0]) if isinstance(peer_info, tuple) and peer_info else ""
        if not check_peer_ip(peer_ip, scheme=ep.scheme, allow_http_loopback=allow_loopback):
            return {"status": "bad-peer"}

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
        raw_in = sys.stdin.buffer.read(10 << 20)
        req = json.loads(raw_in.decode("utf-8", errors="strict"))
        out = execute_http_request(req) if isinstance(req, dict) else {"status": "error"}
    except Exception:
        out = {"status": "error"}
    sys.stdout.buffer.write(json.dumps(out, ensure_ascii=False).encode("utf-8"))
    sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
