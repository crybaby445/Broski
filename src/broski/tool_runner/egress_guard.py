"""Host-network egress guard: per-job iptables target allowlists."""

from __future__ import annotations

import argparse
import ipaddress
import os
import re
import subprocess
from typing import Any

import uvicorn
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

CHAIN_RE = re.compile(r"^BROSKI-EG-[a-f0-9]{12}$")


class AllowedDestination(BaseModel):
    ip: str
    protocol: str | None = None
    port: int | None = Field(default=None, ge=1, le=65535)


class ApplyPolicy(BaseModel):
    chain: str
    subnet: str
    allowed: list[AllowedDestination]


class RemovePolicy(BaseModel):
    chain: str
    subnet: str


def _check_token(token: str | None) -> None:
    expected = os.environ.get("BROSKI_EGRESS_GUARD_TOKEN", "")
    if expected and token != expected:
        raise HTTPException(status_code=403, detail="invalid egress guard token")


def _binary(ipv6: bool) -> str:
    return "ip6tables" if ipv6 else "iptables"


def _run(args: list[str], *, ipv6: bool = False) -> None:
    subprocess.run([_binary(ipv6), *args], check=True, capture_output=True, text=True)


def _remove_chain(chain: str, subnet: str, *, ipv6: bool = False) -> None:
    binary = _binary(ipv6)
    for _ in range(8):
        result = subprocess.run(
            [binary, "-D", "DOCKER-USER", "-s", subnet, "-j", chain],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            break
    subprocess.run([binary, "-F", chain], capture_output=True, text=True)
    subprocess.run([binary, "-X", chain], capture_output=True, text=True)


def create_app() -> FastAPI:
    app = FastAPI()

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {"ok": True, "service": "egress-guard"}

    @app.post("/apply")
    def apply_policy(
        payload: ApplyPolicy,
        x_egress_guard_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _check_token(x_egress_guard_token)
        if not CHAIN_RE.fullmatch(payload.chain):
            raise HTTPException(status_code=400, detail="invalid chain name")
        try:
            network = ipaddress.ip_network(payload.subnet, strict=False)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="invalid subnet") from exc
        if not payload.allowed:
            raise HTTPException(status_code=400, detail="allowed target required")
        ipv6 = network.version == 6
        try:
            _remove_chain(payload.chain, str(network), ipv6=ipv6)
            _run(["-N", payload.chain], ipv6=ipv6)
            for allowed in payload.allowed:
                parsed = ipaddress.ip_address(allowed.ip)
                if parsed.version != network.version:
                    raise HTTPException(
                        status_code=400,
                        detail="allowed target address family must match subnet",
                    )
                address = str(parsed)
                rule = ["-A", payload.chain, "-s", str(network), "-d", address]
                if allowed.protocol:
                    rule += ["-p", allowed.protocol]
                if allowed.port is not None:
                    rule += ["--dport", str(allowed.port)]
                rule += ["-j", "RETURN"]
                _run(rule, ipv6=ipv6)
            _run(
                [
                    "-A",
                    payload.chain,
                    "-s",
                    str(network),
                    "-j",
                    "LOG",
                    "--log-prefix",
                    "BROSKI_EGRESS_DENY ",
                ],
                ipv6=ipv6,
            )
            _run(["-A", payload.chain, "-s", str(network), "-j", "DROP"], ipv6=ipv6)
            _run(
                ["-I", "DOCKER-USER", "1", "-s", str(network), "-j", payload.chain],
                ipv6=ipv6,
            )
        except subprocess.CalledProcessError as exc:
            raise HTTPException(
                status_code=500,
                detail=f"iptables failed: {exc.stderr[-300:]}",
            ) from exc
        return {"ok": True, "chain": payload.chain, "subnet": str(network)}

    @app.post("/remove")
    def remove_policy(
        payload: RemovePolicy,
        x_egress_guard_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _check_token(x_egress_guard_token)
        if not CHAIN_RE.fullmatch(payload.chain):
            raise HTTPException(status_code=400, detail="invalid chain name")
        try:
            network = ipaddress.ip_network(payload.subnet, strict=False)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="invalid subnet") from exc
        _remove_chain(payload.chain, str(network), ipv6=network.version == 6)
        return {"ok": True}

    return app


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8093)
    parser.add_argument("--uds", default="")
    args = parser.parse_args()
    if args.uds:
        uvicorn.run(create_app(), uds=args.uds)
    else:
        uvicorn.run(create_app(), host=args.host, port=args.port)


if __name__ == "__main__":
    main()
