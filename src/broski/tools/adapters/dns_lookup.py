"""DNS lookup adapter."""

from __future__ import annotations

import json

from broski.tools.base import (
    ToolAdapter,
    ToolContext,
    ToolResult,
    target_asset_observation,
)


class DnsLookupAdapter(ToolAdapter):
    method = "dns_lookup"

    def execute(self, context: ToolContext) -> ToolResult:
        summary = {
            "host": context.host,
            "addresses": context.resolved_ips,
            "is_ip": context.host == context.resolved_ips[0] if context.resolved_ips else False,
        }
        raw = json.dumps(summary, indent=2, sort_keys=True).encode("utf-8")
        return ToolResult(
            summary=summary,
            raw_output=raw,
            raw_filename="dns_lookup.json",
            evidence_kind="dns_lookup",
            assets=[target_asset_observation(context)],
        )
