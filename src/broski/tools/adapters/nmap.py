"""Nmap adapter using a fixed argv list, XML stdout parsing, and output caps."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any

from broski.core.errors import ValidationError
from broski.tools.base import (
    ServiceObservation,
    ToolAdapter,
    ToolContext,
    ToolExecutionError,
    ToolResult,
    target_asset_observation,
)
from broski.tools.runner import run_command


class NmapAdapter(ToolAdapter):
    method = "nmap"

    def validate_parameters(self, parameters: dict[str, Any]) -> dict[str, Any]:
        unknown = set(parameters) - {"top_ports"}
        if unknown:
            raise ValidationError(
                f"Unknown nmap parameters: {sorted(unknown)}", code="invalid_parameters"
            )
        normalized: dict[str, Any] = {}
        if "top_ports" in parameters:
            value = parameters["top_ports"]
            if isinstance(value, bool) or not isinstance(value, int) or not (1 <= value <= 1000):
                raise ValidationError(
                    "top_ports must be an integer between 1 and 1000",
                    code="invalid_parameters",
                )
            normalized["top_ports"] = value
        return normalized

    def execute(self, context: ToolContext) -> ToolResult:
        timeout = context.settings.command_timeout_seconds
        argv = [
            context.settings.nmap_path,
            "-sT",
            "-Pn",
            "-T3",
            "--host-timeout",
            f"{int(timeout)}s",
            "-oX",
            "-",
        ]
        if context.port is not None:
            argv.extend(["-p", str(context.port)])
        elif "top_ports" in context.parameters:
            argv.extend(["--top-ports", str(context.parameters["top_ports"])])
        argv.append(context.host)

        result = run_command(
            argv,
            cwd=context.workspace,
            timeout_seconds=timeout,
            max_output_bytes=context.settings.max_output_bytes,
        )
        if result.timed_out:
            raise ToolExecutionError(f"nmap timed out after {timeout} seconds")
        stderr_preview = result.stderr.decode("utf-8", errors="replace")[:500]
        if result.returncode != 0:
            raise ToolExecutionError(
                f"nmap exited with code {result.returncode}: {stderr_preview}"
            )

        try:
            root = ET.fromstring(result.stdout.decode("utf-8", errors="replace"))
        except ET.ParseError as exc:
            raise ToolExecutionError(f"Could not parse nmap XML output: {exc}") from exc

        services: list[ServiceObservation] = []
        open_ports: list[dict[str, Any]] = []
        for port_element in root.findall(".//ports/port"):
            state_element = port_element.find("state")
            if state_element is None or state_element.get("state") != "open":
                continue
            port_id_raw = port_element.get("portid")
            if port_id_raw is None or not port_id_raw.isdigit():
                continue
            port = int(port_id_raw)
            protocol = (port_element.get("protocol") or "tcp").lower()
            service_element = port_element.find("service")
            service_name: str | None = None
            product: str | None = None
            version: str | None = None
            extra_info: str | None = None
            if service_element is not None:
                service_name = service_element.get("name")
                product = service_element.get("product")
                version = service_element.get("version")
                extra_info = service_element.get("extrainfo")
            details: dict[str, Any] = {"state": "open"}
            if extra_info:
                details["extra_info"] = extra_info
            services.append(
                ServiceObservation(
                    port=port,
                    protocol=protocol,
                    name=service_name,
                    product=product,
                    version=version,
                    details=details,
                )
            )
            open_ports.append(
                {
                    "port": port,
                    "protocol": protocol,
                    "service": service_name,
                    "product": product,
                    "version": version,
                }
            )

        summary = {
            "host": context.host,
            "port": context.port,
            "open_ports": open_ports,
            "command": result.argv,
            "stderr_preview": stderr_preview,
            "output_truncated": result.output_truncated,
        }
        return ToolResult(
            summary=summary,
            raw_output=result.stdout,
            raw_filename="nmap.xml",
            evidence_kind="nmap_xml",
            assets=[target_asset_observation(context)],
            services=services,
        )
