"""Authenticated, read-only Windows Security metadata and receipt status."""

from __future__ import annotations

import os
from datetime import datetime
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

import httpx
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import AuthUser, require_permission
from app.db.database import get_db
from app.db.rls import set_rls_context

router = APIRouter(prefix="/windows-security", tags=["windows-security"])
Session = Annotated[AsyncSession, Depends(get_db)]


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
