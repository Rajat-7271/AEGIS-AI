"""Request-boundary tests; no network or database access."""

import io
import json
import sys
from collections import deque
from contextlib import nullcontext
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import staging_epoch_wsgi
from staging_epoch_wsgi import application


@pytest.fixture
def wsgi_request(monkeypatch):
    monkeypatch.setattr(staging_epoch_wsgi, "_request_times", deque())
    monkeypatch.setenv("AEGIS_WINDOWS_STAGING_TOKEN", "synthetic-" + "a" * 32)
    monkeypatch.setenv("AEGIS_WINDOWS_DEVICE_ID", "ci-device")
    monkeypatch.setenv("AEGIS_WINDOWS_STAGING_DATABASE_URL", "unused")

    def call(**overrides):
        environ = {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/v2/windows-security/events",
            "HTTP_AUTHORIZATION": "Bearer synthetic-" + "a" * 32,
            "CONTENT_TYPE": "application/json",
            "CONTENT_LENGTH": "2",
            "wsgi.input": io.BytesIO(b"{}"),
        }
        environ.update(overrides)
        status = []
        body = b"".join(application(environ, lambda value, headers: status.append(value)))
        return int(status[0][:3]), json.loads(body)

    return call


def test_auth_rejects_non_ascii_without_crashing(wsgi_request):
    assert wsgi_request(HTTP_AUTHORIZATION="Bearer \u00e9")[0] == 401


@pytest.mark.parametrize(
    "overrides,status",
    [
        ({"CONTENT_LENGTH": ""}, 411),
        ({"CONTENT_LENGTH": "260097"}, 413),
        ({"CONTENT_TYPE": "text/plain"}, 415),
        ({"PATH_INFO": "/unknown"}, 404),
        ({"HTTP_AUTHORIZATION": "Bearer wrong"}, 401),
        ({"CONTENT_LENGTH": "3"}, 400),
        ({}, 403),
    ],
)
def test_invalid_requests_never_reach_database(wsgi_request, overrides, status):
    assert wsgi_request(**overrides)[0] == status


def test_wsgi_authenticated_rate_limit(wsgi_request, monkeypatch):
    monkeypatch.setattr(staging_epoch_wsgi.time, "monotonic", lambda: 1.0)
    for _ in range(60):
        assert wsgi_request()[0] == 403
    assert wsgi_request()[0] == 429
    assert wsgi_request(HTTP_AUTHORIZATION="Bearer wrong")[0] == 401
    monkeypatch.setattr(staging_epoch_wsgi.time, "monotonic", lambda: 62.0)
    assert wsgi_request()[0] == 403


def test_split_read_credential_cannot_upload(wsgi_request, monkeypatch):
    read_auth = "Bearer synthetic-" + "b" * 32
    monkeypatch.setenv("AEGIS_WINDOWS_STAGING_READ_TOKEN", read_auth[7:])
    status = {"REQUEST_METHOD": "GET", "PATH_INFO": "/v2/windows-security/status"}
    assert wsgi_request(**status)[0] == 401
    assert wsgi_request(HTTP_AUTHORIZATION=read_auth)[0] == 401
    # The unused database address is reached only after successful auth.
    assert wsgi_request(**status, HTTP_AUTHORIZATION=read_auth) == (503, {"error": "storage_unavailable"})
    assert wsgi_request()[0] == 403


def test_equal_read_and_upload_credentials_fail_closed(wsgi_request, monkeypatch):
    monkeypatch.setenv("AEGIS_WINDOWS_STAGING_READ_TOKEN", "synthetic-" + "a" * 32)
    assert wsgi_request() == (503, {"error": "not_configured"})


def test_production_read_scope_and_verified_database(wsgi_request, monkeypatch):
    dsn = "host=receipts.example dbname=aegis_windows_receipts sslmode=verify-full"
    read_token = "synthetic-" + "b" * 32
    monkeypatch.setenv("AEGIS_WINDOWS_RECEIPT_PROFILE", "production")
    monkeypatch.setenv("AEGIS_WINDOWS_STAGING_READ_TOKEN", read_token)
    monkeypatch.setenv("AEGIS_WINDOWS_RECEIPT_ORIGIN", "synthetic")
    monkeypatch.setenv("AEGIS_WINDOWS_RECEIPT_CONNECTOR_ID", "00000000-0000-4000-8000-000000000001")
    monkeypatch.setenv("AEGIS_WINDOWS_STAGING_TENANT_ID", "00000000-0000-4000-8000-000000000002")
    monkeypatch.setenv("AEGIS_WINDOWS_STAGING_DATABASE_URL", f"{dsn} user=writer")
    status = {"REQUEST_METHOD": "GET", "PATH_INFO": "/v2/windows-security/status"}
    connect = Mock(side_effect=RuntimeError)
    validate_dsn = Mock()
    monkeypatch.setitem(sys.modules, "psycopg", SimpleNamespace(connect=connect))
    monkeypatch.setattr(staging_epoch_wsgi, "validate_receipt_dsn", validate_dsn)

    assert wsgi_request(**status)[0] == 401
    assert wsgi_request(**status, HTTP_AUTHORIZATION=f"Bearer {read_token}")[0] == 503
    connect.assert_not_called()
    validate_dsn.assert_not_called()

    read_dsn = f"{dsn} user=reader"
    monkeypatch.setenv("AEGIS_WINDOWS_RECEIPT_STATUS_DATABASE_URL", read_dsn)
    assert wsgi_request(**status, HTTP_AUTHORIZATION=f"Bearer {read_token}")[0] == 503
    assert connect.call_args.args == (read_dsn,)
    assert [call.args for call in validate_dsn.call_args_list] == [
        (f"{dsn} user=writer", "aegis_windows_receipts"),
        (read_dsn, "aegis_windows_receipts"),
    ]

    connect.reset_mock()
    monkeypatch.delenv("AEGIS_WINDOWS_RECEIPT_ORIGIN")
    assert wsgi_request() == (503, {"error": "not_configured"})
    connect.assert_not_called()


def test_optional_drain_requires_a_distinct_credential(wsgi_request, monkeypatch):
    route = "/internal/windows-receipts/drain"
    assert wsgi_request(PATH_INFO=route)[0] == 404
    monkeypatch.setenv("AEGIS_WINDOWS_RECEIPT_PROFILE", "production")
    monkeypatch.setenv("AEGIS_WINDOWS_FUSION_NORMALIZER", "unused")
    monkeypatch.setenv("AEGIS_WINDOWS_RECEIPT_DRAIN_TOKEN", "synthetic-" + "a" * 32)
    assert wsgi_request(PATH_INFO=route)[0] == 503
    monkeypatch.setenv("AEGIS_WINDOWS_RECEIPT_DRAIN_TOKEN", "synthetic-" + "b" * 32)
    assert wsgi_request(PATH_INFO=route)[0] == 401


def test_hosted_receiver_admits_only_exact_synthetic_fixtures(wsgi_request, monkeypatch):
    monkeypatch.setenv("AEGIS_WINDOWS_RECEIPT_PROFILE", "hosted-synthetic")
    monkeypatch.setenv("AEGIS_WINDOWS_DEVICE_ID", "synthetic-acceptance")
    monkeypatch.setenv("AEGIS_WINDOWS_STAGING_READ_TOKEN", "reader-" + "b" * 32)
    monkeypatch.setenv("AEGIS_WINDOWS_RECEIPT_STATUS_DATABASE_URL", "synthetic-read-only")
    monkeypatch.setattr(staging_epoch_wsgi, "validate_receipt_dsn", Mock())
    monkeypatch.setattr(staging_epoch_wsgi, "configured_binding", Mock(return_value=("tenant", "connector")))
    connect = Mock(return_value=nullcontext(object()))
    monkeypatch.setitem(sys.modules, "psycopg", SimpleNamespace(connect=connect))
    store = Mock(return_value={"accepted": True, "last_record_id": 31})
    monkeypatch.setattr(staging_epoch_wsgi, "accept_epoch_batch_postgres", store)
    body = json.dumps(
        {
            "protocol_version": 2,
            "device_id": "synthetic-acceptance",
            "channel": "Security",
            "source_epoch": "0" * 32,
            "events": [
                {
                    "System": {
                        "EventID": 4624,
                        "Channel": "Security",
                        "Computer": "synthetic-demo",
                        "EventRecordID": 31,
                        "TimeCreated": "2026-12-06T12:00:00Z",
                        "Provider": "Microsoft-Windows-Security-Auditing",
                    },
                    "EventData": {},
                }
            ],
        }
    ).encode()

    def upload(raw):
        return wsgi_request(CONTENT_LENGTH=str(len(raw)), **{"wsgi.input": io.BytesIO(raw)})

    assert upload(body) == (503, {"error": "synthetic_fixtures_not_configured"})
    monkeypatch.setenv("AEGIS_WINDOWS_SYNTHETIC_BATCH_SHA256", sha256(body).hexdigest())
    assert upload(body.replace(b"synthetic-demo", b"other-device")) == (403, {"error": "synthetic_fixture_required"})
    monkeypatch.setenv("AEGIS_WINDOWS_RECEIPT_ORIGIN", "genuine")
    assert upload(body) == (503, {"error": "not_configured"})
    monkeypatch.delenv("AEGIS_WINDOWS_RECEIPT_ORIGIN")
    monkeypatch.setenv("AEGIS_WINDOWS_DEVICE_ID", "wrong-device")
    assert upload(body) == (503, {"error": "not_configured"})
    connect.assert_not_called()
    store.assert_not_called()
    monkeypatch.setenv("AEGIS_WINDOWS_DEVICE_ID", "synthetic-acceptance")
    assert upload(body) == (200, {"accepted": True, "last_record_id": 31})
    assert store.call_args.kwargs["synthetic"] is True


def test_hosted_drain_cannot_enable_genuine_origin(wsgi_request, monkeypatch):
    token = "drainer-" + "b" * 32
    monkeypatch.setenv("AEGIS_WINDOWS_RECEIPT_PROFILE", "hosted-synthetic")
    monkeypatch.setenv("AEGIS_WINDOWS_FUSION_NORMALIZER", "unused")
    monkeypatch.setenv("AEGIS_WINDOWS_RECEIPT_DRAIN_TOKEN", token)
    monkeypatch.setenv("AEGIS_WINDOWS_RECEIPT_DELIVERY_DATABASE_URL", "unused")
    monkeypatch.setenv("AEGIS_WINDOWS_DEVICE_ID", "synthetic-acceptance")
    monkeypatch.setenv("AEGIS_WINDOWS_RECEIPT_ORIGIN", "genuine")
    connect = Mock()
    monkeypatch.setitem(sys.modules, "psycopg", SimpleNamespace(connect=connect))
    assert wsgi_request(PATH_INFO="/internal/windows-receipts/drain", HTTP_AUTHORIZATION=f"Bearer {token}") == (
        503,
        {"error": "delivery_unavailable"},
    )
    connect.assert_not_called()
