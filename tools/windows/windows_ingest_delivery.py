"""HTTP transport shared by the two Windows ingest bridges."""

import json
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("Redirects are forbidden")


def send_event(*, endpoint: str, token: str, tenant: str, connector: str, event: dict) -> None:
    if not token or not token.isascii() or any(c in token for c in "\r\n"):
        raise ValueError("Invalid ingest credential")
    request = Request(
        endpoint,
        data=json.dumps(
            {
                "connector_id": connector,
                "connector_type": "windows_event",
                "source_format": "raw_json",
                "events": [event],
            }
        ).encode(),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
            "X-Tenant-ID": tenant,
        },
        method="POST",
    )
    with build_opener(ProxyHandler({}), NoRedirect).open(request, timeout=5) as response:
        result = json.loads(response.read(65536))
        if (
            response.status != 200
            or not isinstance(result, dict)
            or type(result.get("accepted")) is not int
            or result["accepted"] != 1
            or type(result.get("rejected")) is not int
            or result["rejected"] != 0
        ):
            raise ValueError("Ingest did not accept the complete event")
