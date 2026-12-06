import asyncio
import json

import httpx
import pytest
from app.llm import synthetic_canary as canary


@pytest.mark.asyncio
async def test_five_slots_are_shared_and_failed_attempts_are_not_retried(monkeypatch):
    reserved = set()
    requests = []

    class Pool:
        async def fetchval(self, query, slot):
            assert "ON CONFLICT (slot) DO NOTHING" in query
            if slot in reserved:
                return None
            reserved.add(slot)
            return slot

    def respond(request):
        assert str(request.url) == "https://openrouter.ai/api/v1/chat/completions"
        body = json.loads(request.content)
        assert body["model"] == "example/model:free"
        assert body["provider"] == {
            "only": ["example-provider"],
            "allow_fallbacks": False,
            "require_parameters": True,
            "max_price": {"prompt": 0, "completion": 0, "request": 0},
        }
        assert body["messages"][0]["content"].startswith("Synthetic")
        assert "tools" not in body
        requests.append(request)
        if len(requests) == 1:
            return httpx.Response(503)
        return httpx.Response(200, json={"usage": {"cost": 0}, "choices": [{"message": {"content": "Synthetic response"}}]})

    client = httpx.AsyncClient
    monkeypatch.setattr(canary.httpx, "AsyncClient", lambda **kw: client(transport=httpx.MockTransport(respond), **kw))

    def send(slot, model="example/model:free"):
        return canary.send_synthetic_attempt(Pool(), slot, model=model, provider="example-provider", api_key="test")

    with pytest.raises(canary.CanaryDenied):
        await send(canary.CanarySlot.COPILOT_JSON, "example/model")
    assert not reserved

    attempts = list(canary.CanarySlot) * 2
    results = await asyncio.gather(*(send(slot) for slot in attempts), return_exceptions=True)
    assert len(requests) == len(reserved) == 5
    assert sum(isinstance(result, canary.CanaryDenied) for result in results) == 5
    assert sum(isinstance(result, httpx.HTTPStatusError) for result in results) == 1
    assert results.count("Synthetic response") == 4
