"""Dedicated v2 receipt service behind a trusted HTTPS gateway.

Production mode requires a dedicated PostgreSQL database and a separate status identity.
"""

from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from collections import deque
from hashlib import sha256
from hmac import compare_digest

from receipt_detection_bridge import configured_binding, deliver_one, validate_receipt_dsn
from source_epoch_contract import SourceIdentityError
from staging_postgres_epoch_receiver import accept_epoch_batch_postgres
from staging_receiver import MAX_REQUEST_BYTES, InvalidBatch, authorize

logger = logging.getLogger(__name__)
_request_times: deque[float] = deque()
_rate_lock = threading.Lock()
_HOSTED_SYNTHETIC = "hosted-synthetic"


def _reply(start_response, status, payload):
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    retry_headers = [("Retry-After", "60")] if status.startswith("429") else []
    start_response(
        status,
        [
            ("Content-Type", "application/json"),
            ("Content-Length", str(len(body))),
            ("Cache-Control", "no-store"),
        ]
        + retry_headers,
    )
    return [body]


def valid_token(token: str) -> bool:
    return len(token) >= 32 and token.isascii() and not any(c in token for c in "\r\n")


def receipt_origin(profile: str, device: str) -> str:
    origin = os.environ.get("AEGIS_WINDOWS_RECEIPT_ORIGIN", "")
    if profile == _HOSTED_SYNTHETIC:
        if not device.startswith("synthetic-") or origin not in {"", "synthetic"}:
            raise ValueError("Expected the dedicated synthetic device and origin")
        return "synthetic"
    return origin


def _drain_one(environ, start_response):
    """One request claims at most one committed receipt through the delivery role."""
    normalizer = os.environ.get("AEGIS_WINDOWS_FUSION_NORMALIZER")
    profile = os.environ.get("AEGIS_WINDOWS_RECEIPT_PROFILE", "")
    if profile not in {"production", _HOSTED_SYNTHETIC} or not normalizer:
        return _reply(start_response, "404 Not Found", {"error": "not_found"})
    drain_token = os.environ.get("AEGIS_WINDOWS_RECEIPT_DRAIN_TOKEN", "")
    if not valid_token(drain_token) or drain_token in {
        os.environ.get("AEGIS_WINDOWS_STAGING_TOKEN"),
        os.environ.get("AEGIS_WINDOWS_STAGING_READ_TOKEN"),
        os.environ.get("AEGIS_WINDOWS_RECEIPT_INGEST_TOKEN"),
    }:
        return _reply(start_response, "503 Service Unavailable", {"error": "not_configured"})
    auth = environ.get("HTTP_AUTHORIZATION", "")
    if not compare_digest(auth.encode(), f"Bearer {drain_token}".encode()):
        return _reply(start_response, "401 Unauthorized", {"error": "unauthorized"})
    try:
        import psycopg

        dsn = os.environ["AEGIS_WINDOWS_RECEIPT_DELIVERY_DATABASE_URL"]
        device = os.environ["AEGIS_WINDOWS_DEVICE_ID"]
        origin = receipt_origin(profile, device)
        binding = configured_binding()
        if binding is None or origin not in {"synthetic", "genuine"}:
            raise ValueError("Incomplete delivery binding")
        validate_receipt_dsn(dsn, "aegis_windows_receipts")
        with psycopg.connect(dsn, autocommit=True, connect_timeout=5, prepare_threshold=None) as conn:
            delivered = deliver_one(
                conn,
                device=device,
                binding=binding,
                endpoint=os.environ["AEGIS_WINDOWS_RECEIPT_INGEST_URL"],
                token=os.environ["AEGIS_WINDOWS_RECEIPT_INGEST_TOKEN"],
                synthetic_only=origin == "synthetic",
                genuine_only=origin == "genuine",
                fusion_normalizer=normalizer,
            )
    except Exception:
        return _reply(start_response, "503 Service Unavailable", {"error": "delivery_unavailable"})
    return _reply(start_response, "200 OK", {"acknowledged": int(delivered)})


def application(environ, start_response):
    """Fail closed: authentication precedes any database access."""
    method = environ.get("REQUEST_METHOD")
    route = environ.get("PATH_INFO")
    if method == "POST" and route == "/internal/windows-receipts/drain":
        return _drain_one(environ, start_response)
    is_readiness = method == "GET" and route == "/v2/health/ready"
    is_status = method == "GET" and route == "/v2/windows-security/status"
    if not is_readiness and not is_status and (method != "POST" or route != "/v2/windows-security/events"):
        return _reply(start_response, "404 Not Found", {"error": "not_found"})
    token = os.environ.get("AEGIS_WINDOWS_STAGING_TOKEN", "")
    # When configured, the API only receives the read credential. Existing
    # receivers retain the shared-token contract until explicitly split.
    read_token = os.environ.get("AEGIS_WINDOWS_STAGING_READ_TOKEN")
    if read_token is not None:
        if read_token == token or not valid_token(read_token):
            return _reply(start_response, "503 Service Unavailable", {"error": "not_configured"})
        if is_readiness or is_status:
            token = read_token
    device = os.environ.get("AEGIS_WINDOWS_DEVICE_ID", "")
    dsn = os.environ.get("AEGIS_WINDOWS_STAGING_DATABASE_URL", "")
    if not valid_token(token) or not device or not dsn:
        return _reply(start_response, "503 Service Unavailable", {"error": "not_configured"})
    profile = os.environ.get("AEGIS_WINDOWS_RECEIPT_PROFILE", "")
    if profile not in {"", "production", _HOSTED_SYNTHETIC}:
        return _reply(start_response, "503 Service Unavailable", {"error": "not_configured"})
    dedicated = bool(profile)
    auth = environ.get("HTTP_AUTHORIZATION", "")
    try:
        if not auth.startswith("Bearer "):
            raise PermissionError("Missing bearer")
        authorize(auth[7:], token)
    except (PermissionError, TypeError):
        return _reply(start_response, "401 Unauthorized", {"error": "unauthorized"})
    # Single-device, per-worker protection. Gateway quotas and connection/body
    # timeouts remain necessary; this is not a distributed rate limit.
    with _rate_lock:
        now = time.monotonic()
        while _request_times and now - _request_times[0] >= 60:
            _request_times.popleft()
        if len(_request_times) >= 60:
            return _reply(start_response, "429 Too Many Requests", {"error": "rate_limited"})
        _request_times.append(now)
    if dedicated:
        status_dsn = os.environ.get("AEGIS_WINDOWS_RECEIPT_STATUS_DATABASE_URL", "")
        try:
            origin = receipt_origin(profile, device)
            if not read_token or not status_dsn or origin not in {"synthetic", "genuine"} or not configured_binding():
                raise ValueError("Incomplete production receipt configuration")
            validate_receipt_dsn(dsn, "aegis_windows_receipts")
            validate_receipt_dsn(status_dsn, "aegis_windows_receipts")
        except Exception:
            return _reply(start_response, "503 Service Unavailable", {"error": "not_configured"})
        if is_status:
            dsn = status_dsn
    if is_status:
        try:
            import psycopg

            with psycopg.connect(dsn, autocommit=True, connect_timeout=5, prepare_threshold=None) as conn:
                with conn.transaction(), conn.cursor() as cursor:
                    cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                    if dedicated:
                        cursor.execute(
                            "SELECT pg_has_role(current_user, 'aegis_windows_receipt_status', 'USAGE') "
                            "AND NOT has_table_privilege(current_user, 'windows_pilot.security_events_v2', 'INSERT') "
                            "AND NOT has_column_privilege(current_user, 'windows_pilot.security_events_v2', 'delivered_at', 'UPDATE') "
                            "AND NOT (rolsuper OR rolbypassrls) FROM pg_roles WHERE rolname=current_user"
                        )
                        if cursor.fetchone()[0] is not True:
                            return _reply(start_response, "503 Service Unavailable", {"error": "storage_unavailable"})
                    cursor.execute("SELECT set_config('app.windows_device_id', %s, true)", (device,))
                    breakdown = environ.get("HTTP_X_AEGIS_RECEIPT_BREAKDOWN")
                    all_channels = breakdown == "1" and environ.get("HTTP_X_AEGIS_RECEIPT_CHANNELS") == "1"
                    scope = "device_id=%s" if all_channels else "device_id=%s AND channel='Security'"
                    cursor.execute(
                        "SELECT count(*),max(received_at),max(record_id),count(DISTINCT (channel, source_epoch)) "
                        f"FROM windows_pilot.security_events_v2 WHERE {scope}",
                        (device,),
                    )
                    count, received, record, epochs = cursor.fetchone()
                    extra = {}
                    # Older status clients require the original exact response schema.
                    wants_breakdown = breakdown == "1"
                    if all_channels:
                        from staging_receiver import OPERATIONAL_EVENTS

                        cursor.execute(
                            "SELECT channel, event_id, CASE WHEN channel <> 'Security' THEN event_json #>> '{System,Provider}' END "
                            f"AS provider, count(*) FROM windows_pilot.security_events_v2 WHERE {scope} "
                            "GROUP BY 1,2,3 ORDER BY 1,2,3",
                            (device,),
                        )
                        extra["event_types"] = [
                            {"channel": channel, "event_id": event_id, "count": total}
                            | ({"provider": provider, "description": OPERATIONAL_EVENTS[channel, provider, event_id]} if provider else {})
                            for channel, event_id, provider, total in cursor.fetchall()
                        ]
                    elif wants_breakdown:
                        cursor.execute(
                            "SELECT event_id, count(*) FROM windows_pilot.security_events_v2 "
                            f"WHERE {scope} GROUP BY event_id ORDER BY event_id",
                            (device,),
                        )
                        extra["event_types"] = [{"event_id": event_id, "count": total} for event_id, total in cursor.fetchall()]
            return _reply(
                start_response,
                "200 OK",
                {
                    **extra,
                    "events_received": count,
                    "last_received_at": received.isoformat() if received else None,
                    "highest_record_id": record,
                    "source_epochs": epochs,
                    "scope": "staging_metadata",
                    "detection_pipeline": "queue_enabled" if wants_breakdown and configured_binding() else "not_connected",
                },
            )
        except Exception:
            return _reply(start_response, "503 Service Unavailable", {"error": "storage_unavailable"})
    if is_readiness:
        try:
            import psycopg

            with psycopg.connect(dsn, connect_timeout=5, prepare_threshold=None) as conn:
                with conn.cursor() as cursor:
                    cursor.execute(
                        "SELECT has_table_privilege(current_user, 'windows_pilot.security_events_v2', 'SELECT') "
                        "AND has_table_privilege(current_user, 'windows_pilot.security_events_v2', 'INSERT') "
                        "AND has_column_privilege(current_user, 'windows_pilot.security_events_v2', 'delivered_at', 'UPDATE') = %s "
                        "AND pg_has_role(current_user, 'windows_security_receiver', 'USAGE') "
                        "AND NOT r.rolsuper AND NOT r.rolbypassrls "
                        "AND c.relrowsecurity AND c.relowner <> r.oid "
                        "AND NOT pg_has_role(current_user, c.relowner, 'USAGE') "
                        "FROM pg_roles r CROSS JOIN pg_class c "
                        "WHERE r.rolname=current_user "
                        "AND c.oid='windows_pilot.security_events_v2'::regclass",
                        (not dedicated,),
                    )
                    ready = cursor.fetchone()[0] is True
            if not ready:
                logger.warning("staging_readiness_failure category=schema_missing")
                return _reply(start_response, "503 Service Unavailable", {"ready": False})
            return _reply(start_response, "200 OK", {"ready": True})
        except Exception as exc:
            # Never log exception text, DSNs, credentials, hostnames, or SQL.
            category = "database_error"
            sqlstate = getattr(exc, "sqlstate", None)
            if sqlstate == "28P01":
                category = "database_auth_failed"
            elif sqlstate == "42501":
                category = "database_permission_denied"
            elif sqlstate == "3D000":
                category = "database_not_found"
            elif sqlstate == "42P01":
                category = "schema_missing"
            elif sqlstate == "28000":
                category = "database_role_or_pooler_user_invalid"
            elif sqlstate == "53300":
                category = "pooler_capacity"
            elif isinstance(exc, (TimeoutError, ConnectionError)):
                category = "connection_timeout_or_network"
            else:
                name = type(exc).__name__
                if name in ("OperationalError", "InterfaceError"):
                    # libpq often packs connection failures into OperationalError
                    # without SQLSTATE. Classify only known phrases; never log
                    # the message itself, which can include the connection URI.
                    detail = str(exc).lower()
                    if "password authentication failed" in detail or "authentication failed" in detail:
                        category = "database_auth_failed"
                    elif "tenant or user not found" in detail or "invalid user" in detail:
                        category = "pooler_username_or_project_invalid"
                    elif (
                        "name or service not known" in detail
                        or "could not translate host name" in detail
                        or "temporary failure in name resolution" in detail
                    ):
                        category = "dns_resolution_failed"
                    elif "timeout expired" in detail or "connection timed out" in detail:
                        category = "connection_timeout"
                    elif "connection refused" in detail:
                        category = "connection_refused"
                    elif "network is unreachable" in detail or "no route to host" in detail:
                        category = "network_unreachable"
                    elif "certificate verify failed" in detail or "ssl error" in detail:
                        category = "tls_handshake_failed"
                    elif "database" in detail and "does not exist" in detail:
                        category = "database_not_found"
                    else:
                        category = "database_connection_failed"
            logger.warning("staging_readiness_failure category=%s", category)
            return _reply(start_response, "503 Service Unavailable", {"ready": False})
    if environ.get("CONTENT_TYPE", "").split(";")[0].strip().lower() != "application/json":
        return _reply(start_response, "415 Unsupported Media Type", {"error": "content_type"})
    raw_length = environ.get("CONTENT_LENGTH", "")
    if not raw_length.isdecimal():
        return _reply(start_response, "411 Length Required", {"error": "content_length"})
    length = int(raw_length)
    if length < 1 or length > MAX_REQUEST_BYTES:
        return _reply(start_response, "413 Payload Too Large", {"error": "payload_size"})
    try:
        raw = environ["wsgi.input"].read(length)
        if len(raw) != length:
            raise InvalidBatch("Truncated request")
        if profile == _HOSTED_SYNTHETIC:
            fixture_hashes = os.environ.get("AEGIS_WINDOWS_SYNTHETIC_BATCH_SHA256", "").split(",")
            if not 1 <= len(fixture_hashes) <= 8 or any(not re.fullmatch(r"[0-9a-f]{64}", entry) for entry in fixture_hashes):
                return _reply(start_response, "503 Service Unavailable", {"error": "synthetic_fixtures_not_configured"})
            if sha256(raw).hexdigest() not in fixture_hashes:
                return _reply(start_response, "403 Forbidden", {"error": "synthetic_fixture_required"})
        payload = json.loads(raw)
        if not isinstance(payload, dict) or payload.get("device_id") != device:
            return _reply(start_response, "403 Forbidden", {"error": "device_mismatch"})
        # Validate the entire v2 envelope before opening a database connection.
        from source_epoch_contract import validate_epoch_batch

        validate_epoch_batch(payload)
        import psycopg

        try:
            binding = configured_binding()
            origin = receipt_origin(profile, device)
            synthetic = {"": None, "genuine": False, "synthetic": True}[origin]
        except (KeyError, ValueError):
            return _reply(start_response, "503 Service Unavailable", {"error": "not_configured"})
        with psycopg.connect(dsn, autocommit=True, connect_timeout=5, prepare_threshold=None) as conn:
            result = accept_epoch_batch_postgres(conn, payload, delivery_binding=binding, synthetic=synthetic)
    except (InvalidBatch, SourceIdentityError, ValueError, UnicodeError):
        return _reply(start_response, "400 Bad Request", {"error": "invalid_batch"})
    except Exception:
        return _reply(start_response, "503 Service Unavailable", {"error": "storage_unavailable"})
    return _reply(start_response, "200 OK", result)
