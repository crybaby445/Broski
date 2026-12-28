"""TLS handshake and certificate summary adapter."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import socket
import ssl

from broski.domain.scope import extract_host_port
from broski.tools.base import (
    ServiceObservation,
    ToolAdapter,
    ToolContext,
    ToolExecutionError,
    ToolResult,
    target_asset_observation,
)


class TlsCheckAdapter(ToolAdapter):
    method = "tls_check"

    def execute(self, context: ToolContext) -> ToolResult:
        try:
            _, url_port = extract_host_port(context.target)
        except ValueError as exc:
            raise ToolExecutionError(str(exc)) from exc
        port = context.port or url_port or 443
        if not context.resolved_ips:
            raise ToolExecutionError("No policy-resolved IP address available for TLS check")
        resolved_ip = context.resolved_ips[0]
        timeout = context.settings.http_timeout_seconds

        raw_socket: socket.socket | None = None
        tls_socket: ssl.SSLSocket | None = None
        try:
            raw_socket = socket.create_connection((resolved_ip, port), timeout=timeout)
            raw_socket.settimeout(timeout)
            ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ssl_context.check_hostname = False
            ssl_context.verify_mode = ssl.CERT_NONE
            server_hostname: str | None = None
            try:
                ipaddress.ip_address(context.host)
            except ValueError:
                server_hostname = context.host
            tls_socket = ssl_context.wrap_socket(raw_socket, server_hostname=server_hostname)
            certificate_der = tls_socket.getpeercert(binary_form=True) or b""
            cipher = tls_socket.cipher()
            version = tls_socket.version()
        except (OSError, ssl.SSLError) as exc:
            raise ToolExecutionError(
                f"TLS check against {context.host}:{port} failed: {exc}"
            ) from exc
        finally:
            if tls_socket is not None:
                tls_socket.close()
            elif raw_socket is not None:
                raw_socket.close()

        summary = {
            "host": context.host,
            "port": port,
            "tls_version": version,
            "cipher": (
                {"name": cipher[0], "protocol": cipher[1], "bits": cipher[2]}
                if cipher
                else None
            ),
            "certificate_sha256": (
                hashlib.sha256(certificate_der).hexdigest() if certificate_der else None
            ),
            "certificate_bytes": len(certificate_der),
        }
        raw = json.dumps(summary, indent=2, sort_keys=True).encode("utf-8")
        return ToolResult(
            summary=summary,
            raw_output=raw,
            raw_filename="tls_check.json",
            evidence_kind="tls_check",
            assets=[target_asset_observation(context)],
            services=[
                ServiceObservation(
                    port=port,
                    protocol="tcp",
                    name="tls",
                    details={"tls_version": version},
                )
            ],
        )
