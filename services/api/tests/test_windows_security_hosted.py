"""HTTP contract checks for retired Windows intake and read-only access.

No database, network connection or real Windows logs are used.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
from app.api.v1.endpoints import windows_security as windows
from app.db.database import get_db
from app.main import app

TENANT = uuid.UUID("11111111-1111-4111-8111-111111111111")
CONNECTOR = uuid.UUID("22222222-2222-4222-8222-222222222222")
TOKEN = "test-connector-push-token"
SECRET = "test-hmac-secret"


def payload() -> bytes:
    """Use the actual Windows connector normalization, not a hand-built API event."""
    import importlib.util
    import sys
    import types
    from pathlib import Path

    root = Path(__file__).resolve().parents[3]
    connector_dir = root / "services" / "connectors" / "app" / "connectors"
    original = {name: sys.modules.get(name) for name in ("app", "app.connectors", "app.connectors.base", "app.connectors.windows_event")}
    try:
        app = types.ModuleType("app")
        app.__path__ = [str(connector_dir.parent)]
        package = types.ModuleType("app.connectors")
        package.__path__ = [str(connector_dir)]
        sys.modules["app"] = app
        sys.modules["app.connectors"] = package
        for name in ("base", "windows_event"):
            spec = importlib.util.spec_from_file_location("app.connectors." + name, connector_dir / (name + ".py"))
            module = importlib.util.module_from_spec(spec)
            sys.modules[spec.name] = module
            spec.loader.exec_module(module)
        connector = sys.modules["app.connectors.windows_event"].WindowsEventConnector("https://unused.invalid", "unused")
        stamp = "2026-11-10T12:34:56.0000000Z"
        system = {
            "EventID": 1102,
            "Channel": "Security",
            "Computer": "test-windows-host",
            "EventRecordID": 42,
            "TimeCreated": stamp,
            "Provider": "Microsoft-Windows-Eventlog",
        }
        event = connector.normalize({"System": system, "EventData": {}})
    finally:
        for name, old in original.items():
            if old is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = old
    return json.dumps(
        {
            "connector_id": str(CONNECTOR),
            "connector_type": "windows_event",
            "source_format": "raw_json",
            "events": [event],
        }
    ).encode()


class FakeResult:
    def __init__(self, value=None, rows=None):
        self.value = value
        self.rows = rows or []

    def scalar_one_or_none(self):
        return self.value

    def __iter__(self):
        return iter(self.rows)


class FakeDB:
    def __init__(self, token=TOKEN, tenant=TENANT, secret=SECRET):
        self.credential = SimpleNamespace(
            token=token,
            tenant_id=tenant,
            hmac_secret=secret,
            template_id="connector-push",
            revoked_at=None,
        )
        self.statements = []
        self.commits = 0

    async def execute(self, statement, params=None):
        self.statements.append((str(statement), params))
        if "FROM tenant_inbox_tokens" in str(statement):
            return FakeResult(self.credential)
        return FakeResult(rows=[])

    async def commit(self):
        self.commits += 1


@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/windows-security/batch",
        "/api/v1/windows-security/batch/",
        "/api/v1/ingest/batch",
        "/v1/ingest/batch",
        "/v2/windows-security/events",
    ],
)
@pytest.mark.parametrize("authenticated", [False, True])
@pytest.mark.asyncio
async def test_windows_intake_does_not_route_in_core(monkeypatch, path, authenticated):
    db = FakeDB()
    connections = []

    async def database():
        connections.append(db)
        yield db

    monkeypatch.setitem(app.dependency_overrides, get_db, database)
    monkeypatch.setattr(windows, "set_rls_context", AsyncMock())
    body = payload()
    headers = {"Content-Type": "application/json"}
    if authenticated:
        headers.update(
            {
                "Authorization": f"Bearer {TOKEN}",
                "X-Tenant-ID": str(TENANT),
                "X-Signature": "sha256=" + hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest(),
            }
        )

    # Do not run application lifespan against any workstation services.
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://core.test") as client:
        response = await client.post(path, content=body, headers=headers)

    assert response.status_code == 404, response.text
    assert "accepted" not in response.json()
    assert connections == []
    assert db.statements == []
    assert db.commits == 0


@pytest.mark.asyncio
async def test_hosted_event_list_uses_authenticated_tenant(monkeypatch):
    db = FakeDB()
    monkeypatch.setattr(windows, "set_rls_context", AsyncMock())
    user = SimpleNamespace(tenant_id=TENANT)
    response = await windows.list_windows_events(user=user, db=db, limit=100)
    assert response["rows"] == []
    assert response["row_count"] == 0
    assert any(params == {"tenant": TENANT, "limit": 100} for _, params in db.statements)


def test_windows_security_rls_fails_closed_without_tenant_context():
    """Regression: no tenant context must never become a cross-tenant read grant."""
    from pathlib import Path

    migration = (Path(__file__).resolve().parents[1] / "migrations" / "121_windows_security_events.sql").read_text()
    assert "ALTER TABLE windows_security_events FORCE ROW LEVEL SECURITY" in migration
    assert "current_tenant_id() IS NULL" not in migration
    assert "USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)" in migration
    assert "WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)" in migration
