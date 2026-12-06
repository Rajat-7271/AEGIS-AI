"""Verify bounded production delivery guards without a database or telemetry."""

import sys
from contextlib import nullcontext
from types import SimpleNamespace
from uuid import UUID

import pytest
import receipt_detection_bridge as bridge


def test_production_delivery_rejects_an_unspecified_origin(monkeypatch):
    monkeypatch.setattr(
        sys, "argv", ["bridge", "--deliver-receipts", "--production-database", "aegis_windows_receipts"]
    )
    with pytest.raises(SystemExit) as exc:
        bridge.main()
    assert exc.value.code == 2


@pytest.mark.parametrize(
    ("change", "allowed"),
    [
        ({}, True),
        ({"sslmode": "require"}, False),
        ({"dbname": "aegis_application"}, False),
        ({"host": "receipts.example,other.example"}, False),
        ({"user": ""}, False),
    ],
)
def test_production_delivery_pins_tls_and_database(monkeypatch, change, allowed):
    settings = {"dbname": "aegis_windows_receipts", "host": "receipts.example", "sslmode": "verify-full", "user": "runner"}
    settings.update(change)
    opened = []
    delivered = []

    def connect(dsn, **_):
        opened.append(dsn)
        return nullcontext(object())

    def deliver(_connection, **kwargs):
        delivered.append(kwargs)
        return False

    monkeypatch.setitem(sys.modules, "psycopg", SimpleNamespace(connect=connect))
    monkeypatch.setitem(sys.modules, "psycopg.conninfo", SimpleNamespace(conninfo_to_dict=lambda _: settings))
    monkeypatch.setattr(bridge, "configured_binding", lambda: (UUID(int=1), UUID(int=2)))
    monkeypatch.setattr(bridge, "deliver_one", deliver)
    monkeypatch.setattr(
        sys,
        "argv",
        ["bridge", "--deliver-receipts", "--production-database", "aegis_windows_receipts", "--genuine-only"],
    )
    monkeypatch.setenv("AEGIS_WINDOWS_DEVICE_ID", "synthetic-fixture")
    monkeypatch.setenv("AEGIS_WINDOWS_RECEIPT_INGEST_URL", "http://127.0.0.1:8080/v1/ingest/batch")
    monkeypatch.setenv("AEGIS_WINDOWS_RECEIPT_INGEST_TOKEN", "synthetic-token")
    monkeypatch.setenv("AEGIS_WINDOWS_STAGING_DATABASE_URL", "test-dsn")

    assert bridge.main() == (0 if allowed else 1)
    assert opened == (["test-dsn"] if allowed else [])
    assert [row["genuine_only"] for row in delivered] == ([True] if allowed else [])


def test_genuine_selector_excludes_synthetic_and_unclassified_receipts():
    calls = []

    def execute(query, args):
        calls.append((query, args))

    cursor = SimpleNamespace(execute=execute, fetchone=lambda: None)
    connection = SimpleNamespace(
        info=SimpleNamespace(transaction_status=0),
        cursor=lambda: nullcontext(cursor),
        transaction=nullcontext,
    )
    tenant, connector = UUID(int=1), UUID(int=2)
    assert not bridge.deliver_one(
        connection,
        device="synthetic-fixture",
        binding=(tenant, connector),
        endpoint="http://127.0.0.1:8080/v1/ingest/batch",
        token="synthetic-token",
        genuine_only=True,
    )
    query, args = calls[-1]
    assert "AND (NOT %s OR synthetic IS FALSE)" in query
    assert args == ("synthetic-fixture", tenant, connector, False, True)
