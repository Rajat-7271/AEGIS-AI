"""One external attempt per fixed synthetic demonstration slot."""

import re
from collections.abc import Awaitable, Callable
from enum import StrEnum

import asyncpg
import httpx


class CanarySlot(StrEnum):
    COPILOT_JSON = "copilot-json"
    COPILOT_NDJSON = "copilot-ndjson"
    INVESTIGATION_1 = "investigation-1"
    INVESTIGATION_2 = "investigation-2"
    INVESTIGATION_3 = "investigation-3"


_FIXTURES = {
    CanarySlot.COPILOT_JSON: (
        "Synthetic record DEMO-1: three failed sign-ins followed by a success. Give one cautious observation and one verification step."
    ),
    CanarySlot.COPILOT_NDJSON: (
        "Synthetic record DEMO-2: an application stopped responding after a restart. Explain why "
        "this does not establish a security incident."
    ),
    CanarySlot.INVESTIGATION_1: (
        "Synthetic evidence DEMO-3: duplicate sign-in failures from a reserved documentation address. Summarize the observations."
    ),
    CanarySlot.INVESTIGATION_2: (
        "Synthetic evidence DEMO-3: duplicate sign-in failures and no verified impact. State uncertainty and a manual review step."
    ),
    CanarySlot.INVESTIGATION_3: (
        "Synthetic evidence DEMO-3: duplicate sign-in failures and no verified impact. Draft a short defensive incident report."
    ),
}
_ENDPOINT = "https://openrouter.ai/api/v1/chat/completions"


class CanaryDenied(RuntimeError):
    """The guarded demonstration cannot issue or accept a model request."""


async def send_synthetic_attempt(
    pool: asyncpg.Pool,
    slot: CanarySlot,
    *,
    model: str,
    provider: str,
    api_key: str,
    on_reserve: Callable[[], Awaitable[None]] | None = None,
) -> str:
    """Reserve one durable slot before sending a fixed fixture to a pinned free route.

    The caller must scope access to the approved synthetic demonstration tenant.
    This function never accepts caller messages or runs tools.
    """
    if not isinstance(slot, CanarySlot):
        raise CanaryDenied("Unknown synthetic slot.")
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*:free", model):
        raise CanaryDenied("An explicit free model is required.")
    if not re.fullmatch(r"[a-z0-9][a-z0-9._/-]*", provider) or not api_key:
        raise CanaryDenied("The approved provider and dedicated credential are required.")

    # Pool.fetchval completes its autocommit statement before any network I/O.
    # A timeout, failed response or crash still consumes the slot.
    reserved = await pool.fetchval(
        """
        INSERT INTO public.synthetic_ai_canary_attempts (slot)
        VALUES ($1)
        ON CONFLICT (slot) DO NOTHING
        RETURNING slot
        """,
        slot.value,
    )
    if reserved != slot.value:
        raise CanaryDenied("This synthetic attempt was already consumed.")
    if on_reserve is not None:
        await on_reserve()

    async with httpx.AsyncClient(timeout=30, follow_redirects=False, trust_env=False) as client:
        response = await client.post(
            _ENDPOINT,
            headers={"Authorization": f"Bearer {api_key}"},
            json={
                "model": model,
                "max_tokens": 384,
                "messages": [{"role": "user", "content": _FIXTURES[slot]}],
                "provider": {
                    "only": [provider],
                    "allow_fallbacks": False,
                    "require_parameters": True,
                    "max_price": {"prompt": 0, "completion": 0, "request": 0},
                },
            },
        )
        response.raise_for_status()
        body = response.json()
    if body.get("usage", {}).get("cost") != 0:
        raise CanaryDenied("The provider did not confirm a zero-cost completion.")
    message = body["choices"][0]["message"]
    content = message.get("content")
    if message.get("tool_calls") or not isinstance(content, str) or not content.strip():
        raise CanaryDenied("The provider did not return a text-only response.")
    return content
