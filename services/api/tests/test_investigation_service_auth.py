"""Investigation transport errors preserve the analyst session."""

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import AsyncMock
from uuid import uuid4

from app.api.v1 import deps
from app.api.v1.endpoints import cases
from fastapi import FastAPI
from fastapi.testclient import TestClient


def test_poll_distinguishes_user_from_service_authentication(monkeypatch):
    seen = []

    class Agents(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.headers["Authorization"])
            self.send_response(401)
            self.end_headers()
            self.wfile.write(b"private upstream diagnostic")

        def log_message(self, *_args):
            return

    tenant, case_id, run_id = uuid4(), uuid4(), uuid4()
    app = FastAPI()
    app.include_router(cases.router, prefix="/api/v1")
    path = f"/api/v1/cases/{case_id}/investigations/{run_id}"
    monkeypatch.setattr(deps, "is_dev_mode", lambda: False)
    monkeypatch.setattr(cases, "_resolve_case_id", AsyncMock(return_value=case_id))
    monkeypatch.setattr(cases, "_AGENTS_SERVICE_TOKEN", "test-service-credential")

    async def analyst():
        return deps.CurrentUser(uuid4(), tenant, "admin", "analyst@example.invalid")

    async def case_db():
        return None  # Case ownership lookup is controlled above.

    with ThreadingHTTPServer(("127.0.0.1", 0), Agents) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        monkeypatch.setattr(cases, "_AGENTS_URL", f"http://127.0.0.1:{server.server_port}")
        app.dependency_overrides[deps.get_db] = case_db
        try:
            with TestClient(app) as client:
                anonymous = client.get(path)
                assert anonymous.status_code == 401
                assert anonymous.headers["www-authenticate"] == "Bearer"
                assert seen == []
                app.dependency_overrides[deps.get_current_user] = analyst
                response = client.get(path)
                assert response.status_code == 502
                assert "www-authenticate" not in response.headers
                assert "private upstream diagnostic" not in response.text
                assert seen == ["Bearer test-service-credential"]
        finally:
            server.shutdown()
            thread.join(timeout=5)


def test_launch_rejection_does_not_advance_case_or_alerts(monkeypatch):
    from types import SimpleNamespace

    import httpx

    tenant, case_id, alert_id = uuid4(), uuid4(), uuid4()
    app = FastAPI()
    app.include_router(cases.router, prefix="/api/v1")
    db = AsyncMock()
    db.execute.return_value = SimpleNamespace(fetchone=lambda: SimpleNamespace(alert_ids=[alert_id], status="new"))

    async def analyst():
        return deps.CurrentUser(uuid4(), tenant, "admin", "analyst@example.invalid")

    async def case_db():
        return db

    app.dependency_overrides[deps.get_current_user] = analyst
    app.dependency_overrides[deps.get_db] = case_db
    monkeypatch.setattr(cases, "_resolve_case_id", AsyncMock(return_value=case_id))
    evidence = {"alerts": [{"id": str(alert_id), "raw_event": {"fixture": True}}]}
    monkeypatch.setattr(cases, "_investigation_evidence", AsyncMock(return_value=("Authorized case", evidence)))
    proxy = AsyncMock(return_value=httpx.Response(503))
    monkeypatch.setattr(cases, "_agents_proxy", proxy)

    with TestClient(app) as client:
        response = client.post(
            f"/api/v1/cases/{case_id}/investigate",
            json={"alert_summary": "Analyst note", "raw_alert": {"untrusted": True}},
        )

    assert response.status_code == 503
    assert proxy.await_args.kwargs["json"]["raw_alert"] == evidence
    assert proxy.await_args.kwargs["headers"] == {"X-AiSOC-Tenant-ID": str(tenant)}
    assert db.execute.await_count == 1
    db.commit.assert_not_awaited()
