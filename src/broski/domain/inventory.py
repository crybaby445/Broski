"""Asset and service inventory upsert helpers."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from broski.db.models import Asset, Service, utcnow


def upsert_asset(
    session: Session,
    *,
    project_id: str,
    identifier: str,
    kind: str,
    details: dict[str, Any] | None = None,
) -> Asset:
    stmt = select(Asset).where(
        Asset.project_id == project_id, Asset.identifier == identifier
    )
    asset = session.scalars(stmt).first()
    now = utcnow()
    if asset is None:
        asset = Asset(
            project_id=project_id,
            identifier=identifier,
            kind=kind,
            first_seen=now,
            last_seen=now,
            details=details or {},
        )
        session.add(asset)
        session.flush()
        return asset

    asset.kind = kind
    asset.last_seen = now
    if details:
        asset.details = {**(asset.details or {}), **details}
    session.flush()
    return asset


def upsert_service(
    session: Session,
    *,
    project_id: str,
    asset_id: str,
    port: int,
    protocol: str = "tcp",
    name: str | None = None,
    product: str | None = None,
    version: str | None = None,
    details: dict[str, Any] | None = None,
) -> Service:
    stmt = select(Service).where(
        Service.asset_id == asset_id,
        Service.port == port,
        Service.protocol == protocol,
    )
    service = session.scalars(stmt).first()
    now = utcnow()
    if service is None:
        service = Service(
            project_id=project_id,
            asset_id=asset_id,
            port=port,
            protocol=protocol,
            name=name,
            product=product,
            version=version,
            first_seen=now,
            last_seen=now,
            details=details or {},
        )
        session.add(service)
        session.flush()
        return service

    service.last_seen = now
    if name is not None:
        service.name = name
    if product is not None:
        service.product = product
    if version is not None:
        service.version = version
    if details:
        service.details = {**(service.details or {}), **details}
    session.flush()
    return service


def list_assets(session: Session, *, project_id: str) -> list[Asset]:
    stmt = (
        select(Asset)
        .where(Asset.project_id == project_id)
        .order_by(Asset.identifier)
    )
    return list(session.scalars(stmt))


def list_services(session: Session, *, project_id: str) -> list[Service]:
    stmt = (
        select(Service)
        .where(Service.project_id == project_id)
        .order_by(Service.port, Service.protocol)
    )
    return list(session.scalars(stmt))
