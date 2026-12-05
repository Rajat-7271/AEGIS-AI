"""Regression for the Windows bridge's detection field contract."""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from uuid import uuid4

import pytest

ROOT = Path(__file__).resolve().parents[3]
RULE_ID = "det-endpoint-013"


@pytest.mark.parametrize(("event_id", "should_match"), [(1102, True), (4624, False)])
def test_windows_metadata_reaches_the_compiled_detection(monkeypatch, tmp_path, event_id, should_match):
    monkeypatch.syspath_prepend(str(ROOT / "tools" / "windows"))
    monkeypatch.syspath_prepend(str(ROOT / "services" / "fusion"))
    from app.services.detection_engine import DetectionEngine
    from run_synthetic_detection import synthetic_fixture
    from synthetic_detection_bridge import SyntheticBridge

    tenant, connector, run_id = str(uuid4()), str(uuid4()), uuid4().hex
    bridge = SyntheticBridge(tmp_path / "bridge.sqlite", enabled=True)
    fixture = synthetic_fixture(run_id, event_id)
    assert bridge.enqueue(fixture, bindings={"synthetic-device": tenant}, connector=connector) == 1
    received = []

    class CaptureIngest(BaseHTTPRequestHandler):
        def do_POST(self):
            received.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"accepted": 1, "rejected": 0}')

    with ThreadingHTTPServer(("127.0.0.1", 0), CaptureIngest) as server:
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            endpoint = f"http://127.0.0.1:{server.server_port}/v1/ingest/batch"
            assert bridge.deliver_one(tenant=tenant, connector=connector, endpoint=endpoint, token="synthetic-test")
        finally:
            server.shutdown()
            thread.join()

    (batch,) = received
    (event,) = batch["events"]
    # The ingest normalizer serializes the complete connector payload as raw_data.
    message = {
        "tenant_id": tenant,
        "connector_id": batch["connector_id"],
        "connector_type": batch["connector_type"],
        "ocsf_event": {"raw_data": json.dumps(event), "device": {"name": f"synthetic-{run_id}"}},
    }
    engine = DetectionEngine()
    hits = engine.evaluate(message)
    matching = [hit for hit in hits if hit.rule_id == RULE_ID]
    assert bool(matching) is should_match
    if should_match:
        alert = engine.build_alert(message, matching[0])
        assert alert is not None
        assert str(alert.tenant_id) == tenant
        assert alert.title == "Windows Event Log Cleared"
        assert alert.severity.value == "critical"
    else:
        for hit in hits:
            alert = engine.build_alert(message, hit)
            assert alert is None or alert.severity.value != "critical"
    assert event["raw_event"]["System"]["EventID"] == event_id
