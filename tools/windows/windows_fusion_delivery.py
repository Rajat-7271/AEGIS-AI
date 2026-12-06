"""Forward one committed receipt to the private HTTP Fusion service."""

import json
import subprocess
from urllib.request import ProxyHandler, Request, build_opener

from windows_ingest_delivery import NoRedirect


def send_fusion_receipt(*, endpoint: str, token: str, tenant: str, connector: str, event: dict, normalizer: str) -> None:
    payload = {
        "connector_id": connector,
        "connector_type": "windows_event",
        "source_format": "raw_json",
        "tenant_id": tenant,
        "received_at": event["created_at"],
        "payload": event,
    }
    normalized = subprocess.run([normalizer], input=json.dumps(payload).encode(), capture_output=True, check=True, timeout=10).stdout
    request = Request(
        endpoint,
        data=normalized,
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
        method="POST",
    )
    with build_opener(ProxyHandler({}), NoRedirect).open(request, timeout=10) as response:
        result = json.loads(response.read(4096))
        if response.status != 200 or not isinstance(result, dict) or result.get("acknowledged") is not True:
            raise ValueError("Fusion did not acknowledge the receipt")
