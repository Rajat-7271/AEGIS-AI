"""Send one synthetic Windows Security fixture through a disposable local stack."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, Request, build_opener
from uuid import UUID, uuid4

from synthetic_detection_bridge import SyntheticBridge
from windows_ingest_delivery import NoRedirect

ALERT_TITLE = "Windows Event Log Cleared"
ALERTS_PATH = "/api/v1/alerts"


def synthetic_fixture(run_id: str, event_id: int = 1102) -> dict:
    return {
        "synthetic": True,
        "batch": {
            "protocol_version": 2,
            "device_id": "synthetic-device",
            "channel": "Security",
            "source_epoch": run_id,
            "events": [
                {
                    "System": {
                        "EventID": event_id,
                        "Channel": "Security",
                        "Computer": f"synthetic-{run_id}",
                        "EventRecordID": 1,
                        "TimeCreated": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "Provider": "Microsoft-Windows-Eventlog" if event_id == 1102 else "Microsoft-Windows-Security-Auditing",
                    },
                    "EventData": {},
                }
            ],
        },
    }


def loopback_base(value: str) -> str:
    url = urlsplit(value)
    if url.scheme != "http" or url.path not in ("", "/") or url.query or url.fragment or url.port is None:
        raise ValueError("Service URLs must use http://127.0.0.1:<port>")
    if url.netloc != f"127.0.0.1:{url.port}":
        raise ValueError("Service URLs must use http://127.0.0.1:<port>")
    return f"http://127.0.0.1:{url.port}"


def get_alerts(api: str, path: str, token: str = "") -> tuple[int, dict]:
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    request = Request(f"{api}{path}", headers=headers)
    try:
        with build_opener(ProxyHandler({}), NoRedirect).open(request, timeout=5) as response:
            return response.status, json.load(response)
    except HTTPError as error:
        with error:
            return error.code, {}


def check(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def verify(ingest: str, api: str, tenant: str, ingest_token: str, api_token: str, other_token: str, timeout: int) -> str:
    status, _ = get_alerts(api, ALERTS_PATH)
    check(status in (401, 403), f"Anonymous dashboard request returned HTTP {status}")
    status, _ = get_alerts(api, ALERTS_PATH, api_token)
    check(status == 200, f"Dashboard credential returned HTTP {status}")
    if other_token:
        status, _ = get_alerts(api, ALERTS_PATH, other_token)
        check(status == 200, f"Second tenant dashboard credential returned HTTP {status}")

    run_id, connector = uuid4().hex, str(uuid4())
    fixture = synthetic_fixture(run_id)
    ingest_endpoint = f"{ingest}/v1/ingest/batch"
    with TemporaryDirectory(prefix="aegis-synthetic-") as directory:
        bridge = SyntheticBridge(Path(directory) / "delivery.sqlite", enabled=True)
        bridge.enqueue(fixture, bindings={"synthetic-device": tenant}, connector=connector)
        try:
            bridge.deliver_one(tenant=tenant, connector=connector, endpoint=ingest_endpoint, token=uuid4().hex)
        except HTTPError as error:
            with error:
                check(error.code in (401, 403), f"Invalid ingest credential returned HTTP {error.code}")
        else:
            raise ValueError("Ingest did not reject an invalid credential")
        accepted = bridge.deliver_one(tenant=tenant, connector=connector, endpoint=ingest_endpoint, token=ingest_token)
        check(accepted, "The bridge did not deliver a synthetic event")
    print("Ingest accepted one synthetic Windows Security event", flush=True)

    host = f"synthetic-{run_id}"
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status, body = get_alerts(api, f"{ALERTS_PATH}?limit=200", api_token)
        check(status == 200, f"Authenticated dashboard alert list returned HTTP {status}")
        candidates = [row for row in body["items"] if row["title"] == ALERT_TITLE and host in row["affected_hosts"]]
        if candidates:
            check(len(candidates) == 1, "Multiple alert rows were returned for the synthetic fixture")
            alert = candidates[0]
            check(alert["tenant_id"] == tenant and alert["severity"] == "critical", "Unexpected alert tenant or severity")
            check("T1070.001" in alert["mitre_techniques"], "Expected detection technique is missing")
            alert_id = str(UUID(alert["id"]))
            status, detail = get_alerts(api, f"{ALERTS_PATH}/{alert_id}", api_token)
            check(status == 200, f"Authenticated dashboard alert detail returned HTTP {status}")
            raw_data = json.loads(detail["raw_event"]["raw_data"])["raw_event"]
            check(
                raw_data["synthetic"] is True and raw_data["receipt_identity"] == ["synthetic-device", "Security", run_id, host, 1],
                "The persisted alert did not link to the submitted synthetic receipt",
            )
            if other_token:
                status, _ = get_alerts(api, f"{ALERTS_PATH}/{alert_id}", other_token)
                check(status == 404, f"The second tenant's alert detail request returned HTTP {status}")
                print("The second tenant could not read the persisted alert", flush=True)
            return alert_id
        time.sleep(1)
    raise ValueError("The synthetic event was accepted, but its alert did not appear before the deadline")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-local-stack", action="store_true", required=True, help="Confirm the local stack is disposable")
    parser.add_argument("--ingest-url", default="http://127.0.0.1:8081")
    parser.add_argument("--api-url", default="http://127.0.0.1:8000")
    parser.add_argument("--timeout", type=int, default=90)
    args = parser.parse_args()
    try:
        check(args.timeout > 0, "Timeout must be positive")
        ingest = loopback_base(args.ingest_url)
        api = loopback_base(args.api_url)
        tenant = str(UUID(os.environ["AISOC_TENANT_ID"]))
        ingest_token = os.environ["AISOC_INGEST_TOKEN"]
        api_token = os.environ["AISOC_API_TOKEN"]
        check(bool(ingest_token.strip()) and bool(api_token.strip()), "Both local credentials must be supplied")
        alert_id = verify(ingest, api, tenant, ingest_token, api_token, os.environ.get("AISOC_SECOND_TENANT_API_TOKEN", ""), args.timeout)
    except HTTPError as error:
        print(f"Windows synthetic pipeline failed at HTTP {error.code}", file=sys.stderr)
        return 1
    except URLError:
        print("Windows synthetic pipeline could not connect to a local service", file=sys.stderr)
        return 1
    except (KeyError, TypeError, ValueError, OSError) as error:
        print(f"Windows synthetic pipeline failed: {error}", file=sys.stderr)
        return 1
    print(f"Persisted synthetic alert is available on the authenticated Alerts dashboard: /alerts/{alert_id}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
