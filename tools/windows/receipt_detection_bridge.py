"""Opt-in, bounded delivery of committed Windows receipts to ingest."""

import argparse
import os
from datetime import UTC, datetime
from urllib.parse import urlsplit
from uuid import UUID

from source_epoch_contract import validate_source_identity
from staging_receiver import OPERATIONAL_EVENTS
from windows_fusion_delivery import send_fusion_receipt
from windows_ingest_delivery import send_event


def configured_binding() -> tuple[UUID, UUID] | None:
    connector = os.environ.get("AEGIS_WINDOWS_RECEIPT_CONNECTOR_ID", "")
    if not connector:
        return None
    return UUID(os.environ.get("AEGIS_WINDOWS_STAGING_TENANT_ID", "")), UUID(connector)


def validate_receipt_dsn(dsn: str, database: str) -> None:
    from psycopg.conninfo import conninfo_to_dict

    settings = conninfo_to_dict(dsn)
    if (
        settings.get("dbname") != database
        or settings.get("sslmode") != "verify-full"
        or not settings.get("host")
        or "," in settings["host"]
        or not settings.get("user")
    ):
        raise ValueError("Expected the dedicated receipt database over verified TLS")


def deliver_one(
    connection,
    *,
    device,
    binding,
    endpoint,
    token,
    synthetic_only: bool = False,
    genuine_only: bool = False,
    fusion_normalizer: str | None = None,
):
    if synthetic_only and genuine_only:
        raise ValueError("Delivery origin selectors are mutually exclusive")
    if fusion_normalizer and (not token.isascii() or len(token) < 32 or any(c in token for c in "\r\n")):
        raise ValueError("Invalid Fusion delivery credential")
    target = urlsplit(endpoint)
    if (
        not (target.scheme == "https" or (target.scheme == "http" and target.hostname == "127.0.0.1"))
        or not target.hostname
        or target.username is not None
        or target.password is not None
        or "?" in endpoint
        or "#" in endpoint
        or target.path != ("/internal/windows-receipts" if fusion_normalizer else "/v1/ingest/batch")
    ):
        raise ValueError("Expected an HTTPS or literal loopback Windows ingest endpoint")
    # Validate the configured device before setting the RLS context.
    validate_source_identity({"device_id": device, "channel": "Security", "source_epoch": "0" * 32})
    if connection.info.transaction_status != 0:
        raise RuntimeError("Delivery requires an idle database connection")
    tenant, connector = binding
    with connection.transaction(), connection.cursor() as cursor:
        cursor.execute(
            "SELECT set_config('app.windows_device_id', %s, true), "
            "set_config('app.windows_delivery_tenant', %s, true), "
            "set_config('app.windows_delivery_connector', %s, true)",
            (device, str(tenant), str(connector)),
        )
        cursor.execute(
            "SELECT delivery_id, channel, event_id, event_json->'System', received_at, synthetic "
            "FROM windows_pilot.security_events_v2 "
            "WHERE device_id=%s AND delivery_tenant=%s AND delivery_connector=%s "
            "AND delivery_id IS NOT NULL AND delivered_at IS NULL "
            "AND (NOT %s OR synthetic IS TRUE) AND (NOT %s OR synthetic IS FALSE) "
            "ORDER BY received_at, delivery_id LIMIT 1 FOR UPDATE SKIP LOCKED",
            (device, tenant, connector, synthetic_only, genuine_only),
        )
        row = cursor.fetchone()
        if row is None:
            return False
        delivery_id, channel, event_id, system, received_at, synthetic = row
        provider = system["Provider"]
        receipt_metadata = {"EventID": event_id, "Channel": channel, "Provider": provider, "provenance": "windows_security_receipt"}
        if synthetic is not None:
            receipt_metadata["synthetic"] = synthetic
        event = {
            "source": "windows_event",
            "external_id": f"windows-receipt-v2:{delivery_id}",
            "title": f"Windows Security EventID {event_id}",
            "severity": "info",
            "event_id": event_id,
            "hostname": f"windows-receipt-{connector}",
            "created_at": received_at.astimezone(UTC).isoformat(),
            "raw_event": receipt_metadata,
        }
        if channel != "Security":
            level = system["Level"]
            receipt_metadata.update(Level=level, provenance="windows_operational_receipt")
            event["title"] = OPERATIONAL_EVENTS[channel, provider, event_id]
            event["severity"] = {1: "medium", 2: "medium", 3: "low", 4: "info", 5: "info"}[level]
        try:
            created = datetime.fromisoformat(system["TimeCreated"])
            if created.tzinfo is not None:
                event["created_at"] = created.astimezone(UTC).isoformat()
        except (TypeError, ValueError, OverflowError):
            pass
        if fusion_normalizer:
            send_fusion_receipt(
                endpoint=endpoint, token=token, tenant=str(tenant), connector=str(connector), event=event, normalizer=fusion_normalizer
            )
        else:
            send_event(endpoint=endpoint, token=token, tenant=str(tenant), connector=str(connector), event=event)
        cursor.execute(
            "UPDATE windows_pilot.security_events_v2 SET delivered_at=now() WHERE device_id=%s AND delivery_id=%s",
            (device, delivery_id),
        )
        if cursor.rowcount != 1:
            raise RuntimeError("Expected to acknowledge one receipt")
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deliver-receipts", action="store_true", required=True)
    parser.add_argument("--limit", type=int, default=1)
    origin = parser.add_mutually_exclusive_group()
    origin.add_argument("--synthetic-only", action="store_true", help="Deliver only receipts explicitly marked synthetic")
    origin.add_argument("--genuine-only", action="store_true", help="Deliver only receipts explicitly marked genuine")
    parser.add_argument("--production-database", help="Expected dedicated receipt database. Requires verified TLS and an origin.")
    parser.add_argument("--fusion-normalizer", help="Path to the receipt-normalize executable for private HTTP Fusion.")
    args = parser.parse_args()
    if args.fusion_normalizer and not args.production_database:
        parser.error("--fusion-normalizer requires the dedicated production receipt database")
    if args.fusion_normalizer and args.limit > 20:
        parser.error("Private HTTP Fusion delivery is limited to 20 receipts per run")
    if not 1 <= args.limit <= 100:
        parser.error("--limit must be between 1 and 100")
    if args.production_database and not (args.synthetic_only or args.genuine_only):
        parser.error("--production-database requires an explicit receipt origin")
    delivered = 0
    try:
        import psycopg

        binding = configured_binding()
        if binding is None:
            raise ValueError("Missing receipt delivery binding")
        device = os.environ["AEGIS_WINDOWS_DEVICE_ID"]
        endpoint = os.environ["AEGIS_WINDOWS_RECEIPT_INGEST_URL"]
        token = os.environ["AEGIS_WINDOWS_RECEIPT_INGEST_TOKEN"]
        dsn = os.environ["AEGIS_WINDOWS_STAGING_DATABASE_URL"]
        if args.production_database:
            validate_receipt_dsn(dsn, args.production_database)
        with psycopg.connect(
            dsn,
            autocommit=True,
            connect_timeout=5,
            prepare_threshold=None,
        ) as connection:
            while delivered < args.limit and deliver_one(
                connection,
                device=device,
                binding=binding,
                endpoint=endpoint,
                token=token,
                synthetic_only=args.synthetic_only,
                genuine_only=args.genuine_only,
                fusion_normalizer=args.fusion_normalizer,
            ):
                delivered += 1
    except Exception:
        # A URL, HTTP response, or database error can contain deployment secrets.
        print(f"Windows receipt delivery stopped after {delivered} acknowledged records.")
        return 1
    print(f"Windows receipt delivery acknowledged {delivered} records.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
