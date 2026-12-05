"""Minimal Windows Security ingestion for Kafka-free deployments.

This route deliberately stores only the metadata exported by the Windows pilot.
A tenant-specific, revocable connector-push inbox token authenticates writes.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import uuid
from datetime import datetime
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

import httpx
from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import AuthUser, require_permission
from app.db.database import get_db
from app.db.rls import set_rls_context
from app.models.inbox import TenantInboxToken

router = APIRouter(prefix="/windows-security", tags=["windows-security"])
Session = Annotated[AsyncSession, Depends(get_db)]
_ALLOWED = {4624, 4625, 4672, 4688, 4720, 1102}


class WindowsEvent(BaseModel):
    external_id: str = Field(min_length=1, max_length=512)
    severity: str = Field(max_length=32)
    hostname: str = Field(min_length=1, max_length=255)
    created_at: datetime
    raw_event: dict


class WindowsBatch(BaseModel):
    connector_id: uuid.UUID
    connector_type: str
    source_format: str
    events: list[WindowsEvent] = Field(min_length=1, max_length=500)


async def _verify_windows_ingest_token(
    db: AsyncSession, authorization: str | None, tenant_header: str | None, x_signature: str | None, raw: bytes
) -> uuid.UUID:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Connector-push token required")
    token = authorization.removeprefix("Bearer ").strip()
    if not token or len(token) > 80:
        raise HTTPException(401, "Invalid ingest credential")
    if not tenant_header:
        raise HTTPException(400, "Tenant header required")
    try:
        claimed = uuid.UUID(tenant_header)
    except ValueError:
        raise HTTPException(400, "Invalid tenant UUID") from None
    await set_rls_context(db, claimed)
    result = await db.execute(
        select(TenantInboxToken).where(
            TenantInboxToken.tenant_id == claimed,
            TenantInboxToken.token == token,
            TenantInboxToken.revoked_at.is_(None),
            TenantInboxToken.template_id == "connector-push",
        )
    )
    credential = result.scalar_one_or_none()
    if credential is None:
        raise HTTPException(401, "Invalid ingest credential")
    if claimed != credential.tenant_id:
        raise HTTPException(403, "Token is not scoped to requested tenant")
    if len(raw) > 2_000_000:
        raise HTTPException(413, "Batch too large")
    if credential.hmac_secret:
        expected = hmac.new(credential.hmac_secret.encode(), raw, hashlib.sha256).hexdigest()
        supplied = (x_signature or "").removeprefix("sha256=")
        if not hmac.compare_digest(supplied, expected):
            raise HTTPException(401, "Invalid body signature")
    return credential.tenant_id


@router.post("/batch")
async def ingest_windows(
    request: Request,
    db: Session,
    authorization: Annotated[str | None, Header()] = None,
    x_signature: Annotated[str | None, Header()] = None,
    tenant_header: Annotated[str | None, Header(alias="X-Tenant-ID")] = None,
):
    raw = await request.body()
    tenant_id = await _verify_windows_ingest_token(db, authorization, tenant_header, x_signature, raw)
    try:
        batch = WindowsBatch.model_validate_json(raw)
    except ValueError:
        raise HTTPException(422, "Invalid Windows event batch") from None
    if batch.connector_type != "windows_event" or batch.source_format != "raw_json":
        raise HTTPException(422, "Unsupported event format")
    await set_rls_context(db, tenant_id)
    for event in batch.events:
        system = event.raw_event.get("System")
        if not isinstance(system, dict) or not {"System", "EventData"}.issubset(event.raw_event) or event.raw_event["EventData"] != {}:
            raise HTTPException(422, "Unexpected event structure")
        if system.get("Channel") != "Security" or type(system.get("EventID")) is not int or system["EventID"] not in _ALLOWED:
            raise HTTPException(422, "Unsupported Security event")
        if type(system.get("EventRecordID")) is not int or system["EventRecordID"] < 0:
            raise HTTPException(422, "Invalid record ID")
        if system.get("Computer") != event.hostname or not isinstance(system.get("Provider"), str):
            raise HTTPException(422, "Inconsistent host or provider")
        if set(system) != {"EventID", "Channel", "Computer", "EventRecordID", "TimeCreated", "Provider"}:
            raise HTTPException(422, "Unexpected Security metadata")
        try:
            source_time = datetime.fromisoformat(system["TimeCreated"].replace("Z", "+00:00"))
        except (TypeError, ValueError):
            raise HTTPException(422, "Invalid source timestamp") from None
        if event.created_at != source_time:
            raise HTTPException(422, "Inconsistent event timestamp")
        if event.severity not in {"info", "low", "medium", "high", "critical"}:
            raise HTTPException(422, "Invalid event severity")
        # Stable across retries; tenant scope is part of the primary key.
        event_id = uuid.uuid5(uuid.NAMESPACE_URL, event.external_id)
        await db.execute(
            text("""
            INSERT INTO windows_security_events
                (tenant_id,event_id,connector_id,event_time,event_code,hostname,severity,provider,record_id)
            VALUES (:tenant,:id,:connector,:time,:code,:host,:severity,:provider,:record)
            ON CONFLICT (tenant_id,event_id) DO NOTHING
        """),
            {
                "tenant": tenant_id,
                "id": event_id,
                "connector": batch.connector_id,
                "time": event.created_at,
                "code": system["EventID"],
                "host": event.hostname,
                "severity": event.severity,
                "provider": system["Provider"],
                "record": system["EventRecordID"],
            },
        )
    await db.commit()
    return {"accepted": len(batch.events), "rejected": 0}


@router.get("/events")
async def list_windows_events(
    user: Annotated[AuthUser, Depends(require_permission("lake:query"))],
    db: Session,
    limit: int = 100,
):
    if not 1 <= limit <= 500:
        raise HTTPException(422, "Limit must be between 1 and 500")
    await set_rls_context(db, user.tenant_id)
    result = await db.execute(
        text("""
        SELECT event_time, severity, hostname, event_code, provider, record_id
        FROM windows_security_events
        WHERE tenant_id = :tenant
        ORDER BY event_time DESC LIMIT :limit
    """),
        {"tenant": user.tenant_id, "limit": limit},
    )
    rows = [[v.isoformat() if isinstance(v, datetime) else v for v in row] for row in result]
    return {"columns": ["event_time", "severity", "hostname", "event_code", "provider", "record_id"], "rows": rows, "row_count": len(rows)}


class EventTypeCount(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    channel: Literal["Security", "System", "Application"] = "Security"
    event_id: int = Field(ge=1, le=65535)
    count: int = Field(ge=1)
    provider: str | None = Field(default=None, min_length=1, max_length=128)
    description: str | None = Field(default=None, min_length=1, max_length=128)


class ReceiptStatus(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    event_types: list[EventTypeCount] | None = Field(default=None, max_length=32)
    events_received: int = Field(ge=0)
    last_received_at: str | None
    highest_record_id: int | None = Field(ge=1)
    source_epochs: int = Field(ge=0)
    scope: Literal["staging_metadata"]
    detection_pipeline: Literal["not_connected", "queue_enabled"]


@router.get("/status", dependencies=[Depends(require_permission("connectors:read"))])
async def staging_status(current_user: AuthUser) -> dict[str, Any]:
    tenant = os.environ.get("AEGIS_WINDOWS_STAGING_TENANT_ID", "")
    endpoint = os.environ.get("AEGIS_WINDOWS_STAGING_STATUS_URL", "")
    token = os.environ.get("AEGIS_WINDOWS_STAGING_TOKEN", "")
    # The server binds this single-device staging integration to one tenant.
    # Other tenants cannot probe its endpoint or infer its collected volume.
    if not tenant or str(current_user.tenant_id) != tenant or not endpoint or len(token) < 32:
        return {"configured": False}
    if not token.isascii() or any(c in token for c in "\r\n"):
        raise HTTPException(503, "Windows staging status configuration is invalid")
    try:
        parsed = urlsplit(endpoint)
        valid_url = (
            parsed.scheme == "https"
            and parsed.hostname
            and parsed.port in (None, 443)
            and not (parsed.username or parsed.password or parsed.query or parsed.fragment)
            and parsed.path == "/v2/windows-security/status"
        )
    except ValueError:
        valid_url = False
    if not valid_url:
        raise HTTPException(503, "Windows staging status configuration is invalid")
    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=False) as client:
            response = await client.get(
                endpoint,
                headers={
                    "Authorization": f"Bearer {token}",
                    "X-AEGIS-Receipt-Breakdown": "1",
                    "X-AEGIS-Receipt-Channels": "1",
                },
            )
            response.raise_for_status()
            result = ReceiptStatus.model_validate(response.json())
            if result.event_types is not None:
                ids = {(row.channel, row.provider, row.event_id) for row in result.event_types}
                if len(ids) != len(result.event_types) or sum(row.count for row in result.event_types) != result.events_received:
                    raise ValueError("Inconsistent Windows event counts")
                for row in result.event_types:
                    if row.channel == "Security":
                        if row.event_id not in (1102, 4624, 4625, 4672, 4688, 4720) or row.provider or row.description:
                            raise ValueError("Invalid Security event type")
                    elif not row.provider or not row.description:
                        raise ValueError("Missing operational event metadata")
            if result.last_received_at is not None:
                parsed_time = datetime.fromisoformat(result.last_received_at)
                if parsed_time.tzinfo is None:
                    raise ValueError("Receipt time must have a timezone")
        return {"configured": True, **result.model_dump(exclude_unset=True)}
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(503, "Windows staging receipt status is unavailable") from exc
