"""Private, stateless Fusion processing for one normalized Windows receipt."""

import asyncio
import json
from contextlib import asynccontextmanager
from hmac import compare_digest
from os import environ
from urllib.parse import parse_qs, urlsplit
from uuid import UUID

from fastapi import FastAPI, HTTPException, Request

from app.models.alert import FusedAlert, FusionDecision
from app.services.alert_sink import AlertSink, PersistOutcome
from app.services.confidence import ConfidenceScorer
from app.services.detection_engine import DetectionEngine
from app.services.event_schema import validate_raw_event
from app.services.promoter import promote_normalized_event

_MAX_BODY_BYTES = 16_384
_RECEIPT_PREFIX = "windows-receipt-v2:"


def create_app() -> FastAPI:
    """Run separately from the Kafka worker and bind one delivery identity."""
    tenant = str(UUID(environ["AISOC_WINDOWS_FUSION_TENANT_ID"]))
    connector = str(UUID(environ["AISOC_WINDOWS_FUSION_CONNECTOR_ID"]))
    token = environ["AISOC_WINDOWS_FUSION_TOKEN"]
    if len(token) < 32 or not token.isascii() or not token.isprintable() or any(c.isspace() for c in token):
        raise ValueError("A dedicated Windows Fusion token is required.")
    database_url = environ["DATABASE_URL"]
    parsed = urlsplit(database_url)
    if (
        parsed.scheme not in {"postgres", "postgresql"}
        or not parsed.hostname
        or parse_qs(parsed.query, keep_blank_values=True).get("sslmode") != ["verify-full"]
    ):
        raise ValueError("Windows Fusion requires a PostgreSQL URL with verified TLS.")
    origin = environ.get("AISOC_WINDOWS_FUSION_ORIGIN", "synthetic")
    if origin not in {"synthetic", "genuine"}:
        raise ValueError("An explicit Windows Fusion origin is required.")
    return build_app(tenant, connector, token, AlertSink(database_url, pool_size=1, tenant_scope=tenant), origin=origin)


def build_app(tenant: str, connector: str, token: str, sink: AlertSink, *, origin: str = "synthetic") -> FastAPI:
    detector = DetectionEngine()
    scorer = ConfidenceScorer()
    persistence_lock = asyncio.Lock()

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            yield
        finally:
            await sink.stop()

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/health")
    async def health():
        return {"status": "ok"}

    @app.post("/internal/windows-receipts")
    async def accept_receipt(request: Request):
        authorization = request.headers.get("Authorization", "")
        if not compare_digest(authorization.encode(), f"Bearer {token}".encode()):
            raise HTTPException(401, "Invalid delivery credential")

        body = bytearray()
        async for part in request.stream():
            if len(body) + len(part) > _MAX_BODY_BYTES:
                raise HTTPException(413, "Receipt envelope is too large")
            body.extend(part)
        try:
            payload = json.loads(body)
        except (ValueError, RecursionError) as exc:
            raise HTTPException(422, "Invalid receipt JSON") from exc

        verdict = validate_raw_event(payload)
        if not verdict.ok or not verdict.source_event_id:
            raise HTTPException(422, "Invalid normalized receipt")
        ocsf = payload["ocsf_event"]
        if (
            verdict.tenant_id != tenant
            or payload.get("tenant_id") != tenant
            or payload.get("connector_id") != connector
            or ocsf.get("source_connector_id") != connector
            or ocsf.get("tenant_uid", tenant) != tenant
        ):
            raise HTTPException(403, "Receipt outside delivery scope")

        try:
            raw = json.loads(ocsf["raw_data"])
            metadata = raw["raw_event"]
            supplied_id = raw["external_id"]
            delivery_id = UUID(supplied_id.removeprefix(_RECEIPT_PREFIX))
            channel = metadata["Channel"]
            operational = channel in {"System", "Application"}
            provenance = "windows_operational_receipt" if operational else "windows_security_receipt"
            if (
                supplied_id != f"{_RECEIPT_PREFIX}{delivery_id}"
                or raw["source"] != "windows_event"
                or channel not in {"Security", "System", "Application"}
                or metadata["provenance"] != provenance
                or type(metadata["synthetic"]) is not bool
                or (ocsf.get("windows_operational") is True) != operational
            ):
                raise ValueError("Unexpected provenance")
        except (KeyError, TypeError, ValueError, AttributeError, RecursionError) as exc:
            raise HTTPException(422, "Invalid Windows receipt provenance") from exc
        if metadata["synthetic"] != (origin == "synthetic"):
            raise HTTPException(403, "Receipt outside the configured origin")
        if operational:
            return {"acknowledged": True, "alerts": []}

        alerts = [detector.build_alert(payload, hit) for hit in detector.evaluate(payload)]
        alerts.append(promote_normalized_event(payload))
        results = []
        for alert in (alert for alert in alerts if alert is not None):
            if str(alert.tenant_id) != tenant:
                raise HTTPException(403, "Alert outside delivery scope")
            if verdict.source_event_id not in alert.source_event_ids:
                alert.source_event_ids.append(verdict.source_event_id)
            alert.id = alert.deterministic_id()
            fused = scorer.score(
                FusedAlert(id=alert.id, tenant_id=alert.tenant_id, fusion_decision=FusionDecision.NEW_INCIDENT, alert=alert),
                priors=None,
            )
            async with persistence_lock:
                result = await sink.persist(fused)
            if result.outcome not in {PersistOutcome.INSERTED, PersistOutcome.DUPLICATE}:
                raise HTTPException(503, "Receipt alert persistence unavailable")
            results.append(result.outcome.value)
        return {"acknowledged": True, "alerts": results}

    return app
