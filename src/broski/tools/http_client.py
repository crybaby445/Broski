"""Pinned HTTP client: connects to a policy-resolved IP with correct Host/SNI."""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
from dataclasses import dataclass
from urllib.parse import urlsplit

from broski.domain.scope import extract_host_port
from broski.tools.base import ToolExecutionError


@dataclass(frozen=True)
class HttpTarget:
    scheme: str
    host: str
    port: int
    path: str

    @property
    def default_port(self) -> int:
        return 443 if self.scheme == "https" else 80

    @property
    def display_url(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        if self.port == self.default_port:
            return f"{self.scheme}://{host}{self.path}"
        return f"{self.scheme}://{host}:{self.port}{self.path}"


@dataclass(frozen=True)
class FetchedResponse:
    url: str
    status_code: int
    headers: dict[str, str]
    header_items: list[tuple[str, str]]
    body: bytes
    truncated: bool


def parse_http_target(target: str, port: int | None = None) -> HttpTarget:
    raw = target.strip()
    if "://" in raw:
        parts = urlsplit(raw)
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https"):
            raise ToolExecutionError(f"Unsupported URL scheme '{parts.scheme}'")
        try:
            host, url_port = extract_host_port(raw)
        except ValueError as exc:
            raise ToolExecutionError(str(exc)) from exc
        effective_port = port or url_port or (443 if scheme == "https" else 80)
        path = parts.path or "/"
        if parts.query:
            path = f"{path}?{parts.query}"
        return HttpTarget(scheme=scheme, host=host, port=effective_port, path=path)

    try:
        host, url_port = extract_host_port(raw)
    except ValueError as exc:
        raise ToolExecutionError(str(exc)) from exc
    effective_port = port or url_port or 80
    scheme = "https" if effective_port == 443 else "http"
    return HttpTarget(scheme=scheme, host=host, port=effective_port, path="/")


def fetch_pinned(
    target: HttpTarget,
    *,
    resolved_ip: str,
    timeout: float,
    max_body_bytes: int,
    method: str = "GET",
    body: bytes | None = None,
    content_type: str = "application/octet-stream",
    extra_headers: dict[str, str] | None = None,
) -> FetchedResponse:
    try:
        raw_socket = socket.create_connection((resolved_ip, target.port), timeout=timeout)
    except OSError as exc:
        raise ToolExecutionError(
            f"Could not connect to {resolved_ip}:{target.port}: {exc}"
        ) from exc

    sock: socket.socket = raw_socket
    try:
        sock.settimeout(timeout)
        if target.scheme == "https":
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            server_hostname: str | None = None
            try:
                ipaddress.ip_address(target.host)
            except ValueError:
                server_hostname = target.host
            sock = context.wrap_socket(sock, server_hostname=server_hostname)

        host_header = target.host
        if ":" in host_header:
            host_header = f"[{host_header}]"
        if target.port != target.default_port:
            host_header = f"{host_header}:{target.port}"

        request_headers: dict[str, str] = {
            "Host": host_header,
            "User-Agent": "BroskiAI/0.1",
            "Accept": "*/*",
            "Connection": "close",
        }
        for key, value in (extra_headers or {}).items():
            if key.lower() in ("host", "content-length", "connection"):
                continue
            request_headers[key] = value
        if body is not None:
            request_headers["Content-Type"] = content_type
            request_headers["Content-Length"] = str(len(body))
        request_lines = [f"{method} {target.path} HTTP/1.1"]
        request_lines.extend(f"{key}: {value}" for key, value in request_headers.items())
        request_lines.extend(["", ""])
        payload = "\r\n".join(request_lines).encode("latin-1")
        if body is not None:
            payload += body
        sock.sendall(payload)

        response = http.client.HTTPResponse(sock, method=method)
        try:
            response.begin()
            raw_body = response.read(max_body_bytes + 1)
            truncated = len(raw_body) > max_body_bytes
            body = raw_body[:max_body_bytes]
            header_items = [(key, value) for key, value in response.getheaders()]
            headers: dict[str, str] = {}
            for key, value in header_items:
                headers.setdefault(key.lower(), value)
            return FetchedResponse(
                url=target.display_url,
                status_code=response.status,
                headers=headers,
                header_items=header_items,
                body=body,
                truncated=truncated,
            )
        finally:
            response.close()
    except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
        raise ToolExecutionError(f"HTTP request to {target.display_url} failed: {exc}") from exc
    finally:
        sock.close()

_SSL_REQUIRED_MARKERS = (
    "running in ssl mode",
    "this web server is running in ssl",
    "requires ssl",
    "ssl mode",
    "tls required",
    "use https instead",
    "try the url",
    "redirects to https",
)


def response_requires_https(
    status_code: int,
    headers: dict[str, str],
    body: bytes,
) -> bool:
    location = str(headers.get("location") or "").strip().lower()
    if status_code in (301, 302, 303, 307, 308) and location.startswith("https://"):
        return True
    text = body[:8192].decode("utf-8", errors="replace").lower()
    return bool(
        any(marker in text for marker in _SSL_REQUIRED_MARKERS)
        and ("https://" in text or "ssl" in text or "tls" in text)
    )


def https_variant(target: HttpTarget) -> HttpTarget:
    return HttpTarget(
        scheme="https",
        host=target.host,
        port=target.port,
        path=target.path,
    )

