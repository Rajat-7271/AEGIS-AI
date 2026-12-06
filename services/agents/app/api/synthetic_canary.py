"""Operator-only routes for the fixed synthetic release exercise."""

import json
import os
from hmac import compare_digest
from html import escape
from uuid import NAMESPACE_URL, UUID, uuid5

from fastapi import APIRouter, Header, HTTPException
from fastapi.responses import Response

from app.api.investigate import ScopedPrincipal
from app.investigator import ledger
from app.llm.synthetic_canary import CanarySlot, send_synthetic_attempt

router = APIRouter(prefix="/api/v1/internal/synthetic-canary", include_in_schema=False)


def _scope(principal: ScopedPrincipal, token: str) -> tuple[UUID, UUID]:
    expected = os.environ.get("AISOC_SYNTHETIC_CANARY_TOKEN", "")
    try:
        tenant = UUID(os.environ["AISOC_SYNTHETIC_CANARY_TENANT_ID"])
        case = UUID(os.environ["AISOC_SYNTHETIC_CANARY_CASE_ID"])
    except (KeyError, ValueError):
        raise HTTPException(404, "Synthetic canary unavailable") from None
    if len(expected) < 32 or not compare_digest(token.encode(), expected.encode()):
        raise HTTPException(404, "Synthetic canary unavailable")
    if principal.delegated or not principal.covers(tenant):
        raise HTTPException(404, "Synthetic canary unavailable")
    return tenant, case


async def _attempt(slot: CanarySlot, *, on_reserve=None) -> str:
    try:
        pool = await ledger.get_pool()
        if pool is None:
            raise RuntimeError("Canary ledger unavailable")
        return await send_synthetic_attempt(
            pool,
            slot,
            model=os.environ["AISOC_SYNTHETIC_CANARY_MODEL"],
            provider=os.environ["AISOC_SYNTHETIC_CANARY_PROVIDER"],
            api_key=os.environ["AISOC_SYNTHETIC_CANARY_OPENROUTER_KEY"],
            on_reserve=on_reserve,
        )
    except Exception:
        raise HTTPException(503, "Guarded synthetic attempt unavailable") from None


@router.post("/copilot/{wire_format}")
async def copilot(wire_format: str, principal: ScopedPrincipal, x_aisoc_canary_token: str = Header(default="")):
    _scope(principal, x_aisoc_canary_token)
    if wire_format == "json":
        return {"text": await _attempt(CanarySlot.COPILOT_JSON)}
    if wire_format == "ndjson":
        reply = await _attempt(CanarySlot.COPILOT_NDJSON)
        return Response(
            json.dumps({"delta": reply, "done": True}) + "\n",
            media_type="application/x-ndjson",
        )
    raise HTTPException(404, "Unknown synthetic format")


@router.post("/investigation")
async def investigation(principal: ScopedPrincipal, x_aisoc_canary_token: str = Header(default="")):
    tenant, case = _scope(principal, x_aisoc_canary_token)
    run = uuid5(NAMESPACE_URL, f"aegis:synthetic-canary:{tenant}:{case}")
    evidence = "DEMO-3: duplicate sign-in failures from a reserved documentation address."
    started = False

    async def start():
        nonlocal started
        started = (
            await ledger.start_run(
                run_id=run,
                tenant_ref=str(tenant),
                case_id=str(case),
                alert_summary=evidence,
                raw_alert={"synthetic": True, "evidence_id": "DEMO-3"},
                model_used=os.environ.get("AISOC_SYNTHETIC_CANARY_MODEL"),
            )
            == tenant
        )
        if not started:
            raise RuntimeError("Synthetic investigation persistence unavailable")

    try:
        finding = await _attempt(CanarySlot.INVESTIGATION_1, on_reserve=start)
        # Model output is inert text in every download format.
        markdown = f"# Synthetic Investigation\n\n{evidence}\n\n" + "\n".join(f"    {line}" for line in finding.splitlines())
        report_html = f"<h1>Synthetic Investigation</h1><p>{escape(evidence)}</p><pre>{escape(finding)}</pre>"
        for kind, content in (("report_md", markdown), ("report_html", report_html)):
            if await ledger.record_artifact(run_id=run, tenant_id=tenant, kind=kind, content=content) is None:
                raise HTTPException(503, "Synthetic report persistence unavailable")
    except HTTPException:
        if started:
            await ledger.complete_run(run_id=run, tenant_id=tenant, status="failed", error="Synthetic exercise failed")
        raise
    await ledger.complete_run(run_id=run, tenant_id=tenant, status="completed", iterations=1, total_cost_usd=0, measured_call_count=1)
    return {"run_id": str(run), "case_id": str(case)}
