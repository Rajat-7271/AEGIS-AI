import json
import os
import subprocess
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from app.services.alert_sink import PersistOutcome
from app.windows_receipt_http import build_app
from fastapi.testclient import TestClient

_TENANT = "22222222-2222-4222-8222-222222222222"
_CONNECTOR = "11111111-1111-4111-8111-111111111111"
_TOKEN = "synthetic-credential-with-at-least-32-characters"
_PATH = "/internal/windows-receipts"
_HEADERS = {"Authorization": f"Bearer {_TOKEN}"}


def normalized_receipt(channel, code, provider):
    operational = channel != "Security"
    external_id = "windows-receipt-v2:44444444-4444-4444-8444-444444444444"
    fields = {
        "source": "windows_event",
        "external_id": external_id,
        "event_id": code,
        "raw_event": {
            "Channel": channel,
            "EventID": code,
            "Provider": provider,
            "synthetic": True,
            "provenance": "windows_operational_receipt" if operational else "windows_security_receipt",
        },
    }
    return {
        "id": "55555555-5555-4555-8555-555555555555",
        "tenant_id": _TENANT,
        "connector_id": _CONNECTOR,
        "ocsf_event": {
            "tenant_uid": _TENANT,
            "source_connector_id": _CONNECTOR,
            "windows_operational": operational,
            "class_uid": 0 if operational else 2004,
            "severity_id": 1,
            "finding_info": {"uid": external_id, "title": "Synthetic Windows event"},
            "metadata": {"product": {"name": "Windows Event Log"}},
            "raw_data": json.dumps(fields),
        },
    }


def test_auth_scope_and_operational_classification():
    fake_sink = SimpleNamespace(persist=AsyncMock(), stop=AsyncMock())
    with TestClient(build_app(_TENANT, _CONNECTOR, _TOKEN, fake_sink)) as client:
        event = normalized_receipt("System", 41, "Microsoft-Windows-Kernel-Power")
        assert client.post(_PATH, json=event).status_code == 401
        spoof = {**event, "tenant_id": _CONNECTOR}
        assert client.post(_PATH, json=spoof, headers=_HEADERS).status_code == 403
        assert client.post(_PATH, json=event, headers=_HEADERS).json() == {"acknowledged": True, "alerts": []}
        crash = normalized_receipt("Application", 1000, "Application Error")
        assert client.post(_PATH, json=crash, headers=_HEADERS).json() == {"acknowledged": True, "alerts": []}
        fake_sink.persist.assert_not_awaited()


def test_sink_failure_requires_retry_and_replay_keeps_alert_identity():
    persisted = set()

    async def persist(fused):
        outcome = PersistOutcome.DUPLICATE if fused.id in persisted else PersistOutcome.INSERTED
        persisted.add(fused.id)
        return SimpleNamespace(outcome=outcome)

    fake_sink = SimpleNamespace(persist=AsyncMock(return_value=SimpleNamespace(outcome=PersistOutcome.UNAVAILABLE)), stop=AsyncMock())
    with TestClient(build_app(_TENANT, _CONNECTOR, _TOKEN, fake_sink)) as client:
        event = normalized_receipt("Security", 1102, "Microsoft-Windows-Eventlog")
        assert client.post(_PATH, json=event, headers=_HEADERS).status_code == 503
        fake_sink.persist.side_effect = persist
        initial = client.post(_PATH, json=event, headers=_HEADERS)
        assert initial.status_code == 200
        assert initial.json()["alerts"] and set(initial.json()["alerts"]) == {"inserted"}
        replay = client.post(_PATH, json=event, headers=_HEADERS)
        assert replay.status_code == 200
        assert replay.json()["alerts"] == ["duplicate"] * len(initial.json()["alerts"])
    calls = fake_sink.persist.await_args_list
    assert len(persisted) == len(initial.json()["alerts"])
    assert all(event["id"] in call.args[0].alert.source_event_ids for call in calls)


@pytest.mark.parametrize(
    ("channel", "code", "provider"),
    [
        ("Security", 1102, "Microsoft-Windows-Eventlog"),
        ("System", 41, "Microsoft-Windows-Kernel-Power"),
        ("Application", 1000, "Application Error"),
    ],
)
def test_real_ingest_normalizer_matches_fusion_receipt_contract(channel, code, provider):
    normalizer = os.environ.get("AEGIS_TEST_RECEIPT_NORMALIZER")
    if not normalizer:
        pytest.skip("Set AEGIS_TEST_RECEIPT_NORMALIZER to the built Go helper")
    event = json.loads(normalized_receipt(channel, code, provider)["ocsf_event"]["raw_data"])
    event.update(title="Synthetic Windows receipt", severity="info", hostname="synthetic-host", created_at="2026-01-01T00:00:00Z")
    if channel != "Security":
        event["raw_event"]["Level"] = 2
    receipt = {
        "connector_id": _CONNECTOR,
        "connector_type": "windows_event",
        "source_format": "raw_json",
        "tenant_id": _TENANT,
        "received_at": event["created_at"],
        "payload": event,
    }
    normalized = subprocess.run([normalizer], input=json.dumps(receipt).encode(), capture_output=True, check=True, timeout=10)
    fake_sink = SimpleNamespace(persist=AsyncMock(return_value=SimpleNamespace(outcome=PersistOutcome.INSERTED)), stop=AsyncMock())
    with TestClient(build_app(_TENANT, _CONNECTOR, _TOKEN, fake_sink)) as client:
        response = client.post(_PATH, content=normalized.stdout, headers=_HEADERS)
    assert response.status_code == 200, response.json()
    assert response.json()["acknowledged"]
    assert bool(response.json()["alerts"]) == (channel == "Security")


def test_factory_refuses_unverified_database_tls(monkeypatch):
    from app.windows_receipt_http import create_app

    monkeypatch.setenv("AISOC_WINDOWS_FUSION_TENANT_ID", _TENANT)
    monkeypatch.setenv("AISOC_WINDOWS_FUSION_CONNECTOR_ID", _CONNECTOR)
    monkeypatch.setenv("AISOC_WINDOWS_FUSION_TOKEN", _TOKEN)
    for query in ("sslmode=require", "sslmode=verify-full&sslmode=disable", ""):
        monkeypatch.setenv("DATABASE_URL", f"postgresql://app@synthetic.invalid/database?{query}")
        with pytest.raises(ValueError, match="verified TLS"):
            create_app()


def test_fusion_rejects_genuine_provenance_in_synthetic_service():
    event = normalized_receipt("Security", 1102, "Microsoft-Windows-Eventlog")
    raw = json.loads(event["ocsf_event"]["raw_data"])
    raw["raw_event"]["synthetic"] = False
    event["ocsf_event"]["raw_data"] = json.dumps(raw)
    fake_sink = SimpleNamespace(persist=AsyncMock(), stop=AsyncMock())
    with TestClient(build_app(_TENANT, _CONNECTOR, _TOKEN, fake_sink)) as client:
        assert client.post(_PATH, json=event, headers=_HEADERS).status_code == 403
    fake_sink.persist.assert_not_awaited()
