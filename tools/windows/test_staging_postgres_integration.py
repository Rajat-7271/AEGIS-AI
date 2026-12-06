"""Real PostgreSQL transaction tests; run only with isolated CI test database.

DATABASE_MIGRATION_URL is used for schema creation and cross-device seeding.
The v2 RLS/HTTP tests explicitly switch to the non-owner receiver capability;
API authentication tests use AEGIS_WINDOWS_TEST_DATABASE_URL separately.
"""

import os
import sys
import uuid
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
from staging_postgres_receiver import accept_batch_postgres
from staging_receiver import InvalidBatch

psycopg = pytest.importorskip("psycopg")


def event(record, provider="Microsoft-Windows-Security-Auditing"):
    return {
        "System": {
            "EventID": 4624,
            "Channel": "Security",
            "Computer": "ci-host",
            "EventRecordID": record,
            "TimeCreated": "2026-11-13T00:00:00Z",
            "Provider": provider,
        },
        "EventData": {},
    }


@pytest.fixture
def db():
    dsn = os.environ.get("DATABASE_MIGRATION_URL")
    if not dsn:
        pytest.skip("No isolated PostgreSQL test database configured")
    with psycopg.connect(dsn, autocommit=True) as conn:
        schema = (Path(__file__).parent / "staging_postgres_schema.sql").read_text()
        conn.execute(schema)
        yield conn


def test_real_postgres_atomic_replay_and_conflict(db):
    device = "ci-" + uuid.uuid4().hex
    first = {"device_id": device, "events": [event(1), event(2)]}
    assert accept_batch_postgres(db, first) == {"accepted": True, "last_record_id": 2}
    assert accept_batch_postgres(db, first) == {"accepted": True, "last_record_id": 2}
    with pytest.raises(InvalidBatch, match="Conflicting replay"):
        accept_batch_postgres(db, {"device_id": device, "events": [event(2, "different")]})
    with db.cursor() as cur:
        cur.execute("SELECT count(*) FROM windows_pilot.security_events WHERE device_id=%s", (device,))
        assert cur.fetchone()[0] == 2
    with pytest.raises(InvalidBatch, match="Conflicting replay"):
        accept_batch_postgres(db, {"device_id": device, "events": [event(1, "different"), event(3)]})
    with db.cursor() as cur:
        cur.execute("SELECT count(*) FROM windows_pilot.security_events WHERE device_id=%s", (device,))
        assert cur.fetchone()[0] == 2


def test_real_postgres_rolls_back_prior_insert_on_later_conflict(db):
    device = "ci-" + uuid.uuid4().hex
    accept_batch_postgres(db, {"device_id": device, "events": [event(20)]})
    # The first event is new; the second collides with an existing record.
    # The transaction must roll back the first insert on conflict.
    with pytest.raises(InvalidBatch, match="Conflicting replay"):
        accept_batch_postgres(
            db,
            {
                "device_id": device,
                "events": [event(10), event(20, "different")],
            },
        )
    with db.cursor() as cur:
        cur.execute("SELECT record_id FROM windows_pilot.security_events WHERE device_id=%s ORDER BY record_id", (device,))
        assert [row[0] for row in cur.fetchall()] == [20]


def test_authenticated_http_to_real_postgres_and_replay(db):
    """Exercise actual loopback HTTP and committed PostgreSQL rows together."""
    import json
    import threading
    import urllib.error
    import urllib.request

    from staging_http_adapter import BoundedThreadingHTTPServer, handler_factory

    dsn = os.environ["DATABASE_MIGRATION_URL"]
    device = "ci-" + uuid.uuid4().hex
    token = "local-ci-test-token-" + uuid.uuid4().hex

    def persist(payload):
        with psycopg.connect(dsn, autocommit=True, connect_timeout=5) as connection:
            return accept_batch_postgres(connection, payload)

    server = BoundedThreadingHTTPServer(
        ("127.0.0.1", 0),
        handler_factory(Path("unused.sqlite"), token, device, persist_batch=persist),
    )
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()

    def post(payload, credential=token):
        url = f"http://127.0.0.1:{server.server_port}/v1/windows-security/events"
        request = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            method="POST",
            headers={"Authorization": f"Bearer {credential}", "Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.load(response)
        except urllib.error.HTTPError as error:
            return error.code, None

    try:
        batch = {"device_id": device, "events": [event(100), event(101)]}
        assert post(batch, "wrong-token")[0] == 401
        assert post({**batch, "device_id": "spoofed"})[0] == 403
        expected = (200, {"accepted": True, "last_record_id": 101})
        assert post(batch) == expected
        assert post(batch) == expected
        conflict = {"device_id": device, "events": [event(101, "changed")]}
        assert post(conflict)[0] == 400
        with db.cursor() as cursor:
            cursor.execute("SELECT record_id FROM windows_pilot.security_events WHERE device_id=%s ORDER BY record_id", (device,))
            assert [row[0] for row in cursor.fetchall()] == [100, 101]
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)


def test_real_postgres_concurrent_identical_replays(db):
    """Two simultaneous transactions must not duplicate the same event."""
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    dsn = os.environ["DATABASE_MIGRATION_URL"]
    device = "ci-" + uuid.uuid4().hex
    payload = {"device_id": device, "events": [event(300), event(301)]}
    barrier = Barrier(2)

    def submit(_):
        with psycopg.connect(dsn, autocommit=True, connect_timeout=5) as connection:
            barrier.wait(timeout=10)
            return accept_batch_postgres(connection, payload)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(submit, range(2)))
    assert results == [{"accepted": True, "last_record_id": 301}] * 2
    with db.cursor() as cursor:
        cursor.execute(
            "SELECT count(*) FROM windows_pilot.security_events WHERE device_id=%s",
            (device,),
        )
        assert cursor.fetchone()[0] == 2


def test_epoch_scoped_postgres_replay_and_record_reuse(db):
    """A new epoch may safely reuse a record ID without colliding with the old one."""
    from source_epoch_contract import SourceIdentityError
    from staging_postgres_epoch_receiver import accept_epoch_batch_postgres

    db.execute((Path(__file__).parent / "staging_postgres_epoch_schema.sql").read_text())
    device = "ci-" + uuid.uuid4().hex

    def payload(epoch, provider="Microsoft-Windows-Security-Auditing"):
        return {
            "protocol_version": 2,
            "device_id": device,
            "channel": "Security",
            "source_epoch": epoch,
            "events": [event(1, provider)],
        }

    first = payload("a" * 32)
    second = payload("b" * 32)
    expected = {"accepted": True, "last_record_id": 1}
    assert accept_epoch_batch_postgres(db, first) == expected
    assert accept_epoch_batch_postgres(db, first) == expected
    assert accept_epoch_batch_postgres(db, second) == expected

    with pytest.raises(InvalidBatch, match="Conflicting replay"):
        accept_epoch_batch_postgres(db, payload("a" * 32, "different"))
    with pytest.raises(SourceIdentityError):
        accept_epoch_batch_postgres(db, {**first, "source_epoch": "bad"})

    with db.cursor() as cursor:
        cursor.execute(
            "SELECT source_epoch, count(*) FROM windows_pilot.security_events_v2 "
            "WHERE device_id=%s GROUP BY source_epoch ORDER BY source_epoch",
            (device,),
        )
        assert [(row[0].strip(), row[1]) for row in cursor.fetchall()] == [("a" * 32, 1), ("b" * 32, 1)]


def test_epoch_postgres_rollback_on_later_conflict(db):
    from staging_postgres_epoch_receiver import accept_epoch_batch_postgres

    db.execute((Path(__file__).parent / "staging_postgres_epoch_schema.sql").read_text())
    device = "ci-" + uuid.uuid4().hex
    identity = {
        "protocol_version": 2,
        "device_id": device,
        "channel": "Security",
        "source_epoch": "c" * 32,
    }
    accept_epoch_batch_postgres(db, {**identity, "events": [event(20)]})
    with pytest.raises(InvalidBatch, match="Conflicting replay"):
        accept_epoch_batch_postgres(
            db,
            {
                **identity,
                "events": [event(10), event(20, "changed")],
            },
        )
    with db.cursor() as cursor:
        cursor.execute(
            "SELECT record_id FROM windows_pilot.security_events_v2 WHERE device_id=%s ORDER BY record_id",
            (device,),
        )
        assert [row[0] for row in cursor.fetchall()] == [20]


def test_epoch_http_postgres_ingestion_and_replay(db):
    """Exercise authenticated local v2 HTTP through committed epoch-scoped rows."""
    import json
    import threading
    import urllib.error
    import urllib.request

    from staging_http_adapter import BoundedThreadingHTTPServer
    from staging_postgres_epoch_http_adapter import epoch_handler_factory
    from staging_postgres_epoch_receiver import accept_epoch_batch_postgres

    db.execute((Path(__file__).parent / "staging_postgres_epoch_schema.sql").read_text())
    dsn = os.environ["DATABASE_MIGRATION_URL"]
    device = "ci-" + uuid.uuid4().hex
    token = "local-test-" + uuid.uuid4().hex

    def persist(payload):
        with psycopg.connect(dsn, autocommit=True, connect_timeout=5) as connection:
            return accept_epoch_batch_postgres(connection, payload)

    server = BoundedThreadingHTTPServer(("127.0.0.1", 0), epoch_handler_factory(token, device, persist))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def post(payload, credential=token):
        request = urllib.request.Request(
            f"http://127.0.0.1:{server.server_port}/v1/windows-security/events",
            data=json.dumps(payload).encode("utf-8"),
            method="POST",
            headers={"Authorization": f"Bearer {credential}", "Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.load(response)
        except urllib.error.HTTPError as error:
            return error.code, None

    def payload(epoch, provider="Microsoft-Windows-Security-Auditing"):
        return {
            "protocol_version": 2,
            "device_id": device,
            "channel": "Security",
            "source_epoch": epoch,
            "events": [event(500, provider)],
        }

    try:
        first = payload("a" * 32)
        second = payload("b" * 32)
        assert post(first, "wrong-token")[0] == 401
        assert post({**first, "device_id": "spoofed"})[0] == 403
        expected = (200, {"accepted": True, "last_record_id": 500})
        assert post(first) == expected
        assert post(first) == expected
        assert post(second) == expected
        assert post(payload("a" * 32, "changed"))[0] == 400
        assert post(payload("invalid"))[0] == 400
        with db.cursor() as cursor:
            cursor.execute(
                "SELECT source_epoch, count(*) FROM windows_pilot.security_events_v2 "
                "WHERE device_id=%s GROUP BY source_epoch ORDER BY source_epoch",
                (device,),
            )
            assert [(row[0].strip(), row[1]) for row in cursor.fetchall()] == [("a" * 32, 1), ("b" * 32, 1)]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_epoch_rls_receiver_role_can_ingest_replay_and_read_only_its_device(db):
    """Use a real non-owner role: RLS must allow service writes and isolate reads."""
    from staging_postgres_epoch_receiver import accept_epoch_batch_postgres

    db.execute((Path(__file__).parent / "staging_postgres_epoch_schema.sql").read_text())
    device = "ci-" + uuid.uuid4().hex
    other = "ci-" + uuid.uuid4().hex
    batch = {"protocol_version": 2, "device_id": device, "channel": "Security", "source_epoch": "d" * 32, "events": [event(21)]}
    accept_epoch_batch_postgres(db, {**batch, "device_id": other})
    with psycopg.connect(os.environ["DATABASE_MIGRATION_URL"], autocommit=True) as conn:
        conn.execute("SET ROLE windows_security_receiver")
        assert accept_epoch_batch_postgres(conn, batch)["accepted"] is True
        assert accept_epoch_batch_postgres(conn, batch)["accepted"] is True
        # Transaction-local context must not leak across pooled requests.
        assert conn.execute("SELECT count(*) FROM windows_pilot.security_events_v2").fetchone()[0] == 0
        with conn.transaction():
            conn.execute("SELECT set_config('app.windows_device_id', %s, true)", (device,))
            assert conn.execute("SELECT DISTINCT device_id FROM windows_pilot.security_events_v2").fetchall() == [(device,)]
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                with conn.transaction():
                    conn.execute(
                        "INSERT INTO windows_pilot.security_events_v2 "
                        "SELECT device_id,channel,source_epoch,computer,record_id+1,event_id,event_json,received_at "
                        "FROM windows_pilot.security_events_v2 WHERE device_id=%s",
                        (device,),
                    )
                    conn.execute("DELETE FROM windows_pilot.security_events_v2")
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                with conn.transaction():
                    conn.execute(
                        "INSERT INTO windows_pilot.security_events_v2 "
                        "(device_id,channel,source_epoch,computer,record_id,event_id,event_json) "
                        "VALUES(%s,'Security',%s,'ci-host',22,4624,'{}')",
                        (other, "d" * 32),
                    )


def test_receiver_cannot_acknowledge_uncommitted_outer_transaction(db):
    from staging_postgres_epoch_receiver import accept_epoch_batch_postgres

    db.execute((Path(__file__).parent / "staging_postgres_epoch_schema.sql").read_text())
    batch = {
        "protocol_version": 2,
        "device_id": "ci-" + uuid.uuid4().hex,
        "channel": "Security",
        "source_epoch": "e" * 32,
        "events": [event(31)],
    }
    with db.transaction():
        with pytest.raises(RuntimeError, match="idle"):
            accept_epoch_batch_postgres(db, batch)


def test_concurrent_epoch_replays_commit_once(db):
    from concurrent.futures import ThreadPoolExecutor

    from staging_postgres_epoch_receiver import accept_epoch_batch_postgres

    db.execute((Path(__file__).parent / "staging_postgres_epoch_schema.sql").read_text())
    device = "ci-" + uuid.uuid4().hex
    batch = {"protocol_version": 2, "device_id": device, "channel": "Security", "source_epoch": "b" * 32, "events": [event(51), event(52)]}

    def receive(_):
        with psycopg.connect(os.environ["DATABASE_MIGRATION_URL"], autocommit=True) as connection:
            connection.execute("SET ROLE windows_security_receiver")
            return accept_epoch_batch_postgres(connection, batch)

    with ThreadPoolExecutor(max_workers=4) as workers:
        assert list(workers.map(receive, range(4))) == [{"accepted": True, "last_record_id": 52}] * 4
    assert db.execute("SELECT count(*) FROM windows_pilot.security_events_v2 WHERE device_id=%s", (device,)).fetchone()[0] == 2


def test_wsgi_real_http_receipts_auth_and_postgres(db, monkeypatch, tmp_path):
    """Exercise the deployable WSGI path through actual HTTP and PostgreSQL."""
    import json
    import threading
    import urllib.error
    import urllib.request
    from wsgiref.simple_server import WSGIRequestHandler, make_server

    from receipt_detection_bridge import deliver_one
    from staging_epoch_wsgi import application

    class Quiet(WSGIRequestHandler):
        def log_message(self, *args):
            pass

    db.execute((Path(__file__).parent / "staging_postgres_epoch_schema.sql").read_text())
    device = "ci-" + uuid.uuid4().hex
    token = "ci-only-" + uuid.uuid4().hex
    monkeypatch.setenv("AEGIS_WINDOWS_DEVICE_ID", device)
    monkeypatch.setenv("AEGIS_WINDOWS_STAGING_TOKEN", token)
    from psycopg.conninfo import make_conninfo

    monkeypatch.setenv(
        "AEGIS_WINDOWS_STAGING_DATABASE_URL",
        make_conninfo(os.environ["DATABASE_MIGRATION_URL"], options="-c role=windows_security_receiver"),
    )
    delivered = []
    binding = (uuid.uuid4(), uuid.uuid4())

    def receiver_and_ingest(environ, start_response):
        if environ["PATH_INFO"] != "/v1/ingest/batch":
            return application(environ, start_response)
        body = environ["wsgi.input"].read(int(environ["CONTENT_LENGTH"]))
        delivered.append((environ["HTTP_X_TENANT_ID"], environ["HTTP_AUTHORIZATION"], json.loads(body)))
        start_response("200 OK", [("Content-Type", "application/json")])
        return [b'{"accepted":0,"rejected":1}' if len(delivered) == 1 else b'{"accepted":1,"rejected":0}']

    monkeypatch.delenv("AEGIS_WINDOWS_RECEIPT_CONNECTOR_ID", raising=False)
    server = make_server("127.0.0.1", 0, receiver_and_ingest, handler_class=Quiet)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def request(route, payload=None, credential=token, *, breakdown=False, channels=False):
        req = urllib.request.Request(
            f"http://127.0.0.1:{server.server_port}{route}",
            data=json.dumps(payload).encode() if payload else None,
            headers={
                "Authorization": f"Bearer {credential}",
                "Content-Type": "application/json",
                "X-AEGIS-Receipt-Breakdown": "1" if breakdown else "0",
                "X-AEGIS-Receipt-Channels": "1" if channels else "0",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as response:
                return response.status, json.load(response)
        except urllib.error.HTTPError as exc:
            return exc.code, json.load(exc)

    try:
        route = "/v2/windows-security/status"
        assert request("/v2/health/ready") == (200, {"ready": True})
        # Membership alone must not certify an owner/superuser connection.
        restricted_dsn = os.environ["AEGIS_WINDOWS_STAGING_DATABASE_URL"]
        monkeypatch.setenv("AEGIS_WINDOWS_STAGING_DATABASE_URL", os.environ["DATABASE_MIGRATION_URL"])
        assert request("/v2/health/ready") == (503, {"ready": False})
        monkeypatch.setenv("AEGIS_WINDOWS_STAGING_DATABASE_URL", restricted_dsn)
        assert request(route, credential="wrong")[0] == 401
        assert request(route)[1]["events_received"] == 0
        batch = {"protocol_version": 2, "device_id": device, "channel": "Security", "source_epoch": "f" * 32, "events": [event(41)]}
        ingest = "/v2/windows-security/events"
        assert request(ingest, {**batch, "device_id": "spoofed"})[0] == 403
        assert request(ingest, batch) == (200, {"accepted": True, "last_record_id": 41})
        assert request(ingest, batch)[0] == 200
        status = request(route)[1]
        assert status["events_received"] == 1
        assert status["last_received_at"] is not None
        assert status["scope"] == "staging_metadata"
        assert status["detection_pipeline"] == "not_connected"
        assert "event_types" not in status
        assert request(route, breakdown=True)[1]["event_types"] == [{"event_id": 4624, "count": 1}]
        assert request(route, credential="wrong", breakdown=True)[0] == 401
        # A committed HTTP receipt followed by a local acknowledgement failure
        # must replay the exact batch after restart without multiplying rows.
        from collector import Spool

        spool_path = tmp_path / "synthetic-spool.sqlite"
        with Spool(spool_path) as spool:
            spool.initialize(device, 40, "a" * 64)
            spool.collect(
                {
                    "previous_record_id": 40,
                    "previous_hash": "a" * 64,
                    "record_id": 41,
                    "record_hash": "b" * 64,
                    "events": [event(41)],
                }
            )
            pending = spool.pending()
            receipt = request(ingest, pending)
            assert receipt == (200, {"accepted": True, "last_record_id": 41})
            spool.db.execute("CREATE TRIGGER ack_failure BEFORE UPDATE ON source BEGIN SELECT RAISE(ABORT, 'synthetic disk failure'); END")
            with pytest.raises(Exception, match="synthetic disk failure"):
                spool.acknowledge(pending, receipt[1]["last_record_id"])
            assert spool.status() == {"pending": 1, "acknowledged": 0}
            spool.db.execute("DROP TRIGGER ack_failure")
        with Spool(spool_path) as spool:
            assert spool.pending() == pending
            receipt = request(ingest, spool.pending())
            spool.acknowledge(spool.pending(), receipt[1]["last_record_id"])
            assert spool.status() == {"pending": 0, "acknowledged": 1}
        assert request(route)[1]["events_received"] == 2
        assert request(route)[1]["source_epochs"] == 2
        assert request(ingest, {**batch, "events": [event(41, "conflict")]})[0] == 400
        tenant, connector = binding
        monkeypatch.setenv("AEGIS_WINDOWS_STAGING_TENANT_ID", str(tenant))
        monkeypatch.setenv("AEGIS_WINDOWS_RECEIPT_CONNECTOR_ID", str(connector))
        monkeypatch.setenv("AEGIS_WINDOWS_RECEIPT_ORIGIN", "synthetic")
        assert request(route, breakdown=True)[1]["detection_pipeline"] == "queue_enabled"
        assert request(route)[1]["detection_pipeline"] == "not_connected"
        assert request(ingest, batch)[0] == 200  # Historical replay does not enroll.
        cleared = event(42)
        cleared["System"]["EventID"] = 1102
        fresh = {**batch, "events": [cleared]}
        assert request(ingest, fresh) == (200, {"accepted": True, "last_record_id": 42})
        assert request(ingest, fresh)[0] == 200
        monkeypatch.setenv("AEGIS_WINDOWS_RECEIPT_ORIGIN", "genuine")
        assert request(ingest, fresh)[0] == 200  # Replay preserves the stored origin.
        assert not delivered  # Receipt acknowledgement is independent of ingest.
        endpoint = f"http://127.0.0.1:{server.server_port}/v1/ingest/batch"

        def drain(scope=binding, source=device, *, synthetic_only=False):
            with psycopg.connect(restricted_dsn, autocommit=True) as conn:
                return deliver_one(conn, device=source, binding=scope, endpoint=endpoint, token="ci-ingest", synthetic_only=synthetic_only)

        assert drain((uuid.uuid4(), connector)) is False
        assert drain((tenant, uuid.uuid4())) is False
        assert drain(source="different-device") is False
        with pytest.raises(ValueError, match="complete event"):
            drain()
        assert drain() is True  # A fresh connection retries the same identity.
        assert drain() is False
        assert delivered[0] == delivered[1]
        received_tenant, auth, payload = delivered[1]
        assert (received_tenant, auth, payload["connector_id"]) == (str(tenant), "Bearer ci-ingest", str(connector))
        sent = payload["events"][0]
        assert sent["external_id"].startswith("windows-receipt-v2:")
        assert sent["event_id"] == 1102
        assert sent["raw_event"] == {
            "EventID": 1102,
            "Channel": "Security",
            "Provider": "Microsoft-Windows-Security-Auditing",
            "synthetic": True,
            "provenance": "windows_security_receipt",
        }
        assert not any(value in json.dumps(payload) for value in (device, "ci-host", "EventRecordID", "ci-only-"))
        monkeypatch.setenv("AEGIS_WINDOWS_RECEIPT_ORIGIN", "synthetic")
        for channel, provider, event_id in (
            ("System", "Microsoft-Windows-Kernel-Power", 41),
            ("Application", "Application Hang", 1002),
        ):
            operational = event(42)
            operational["System"].update(Channel=channel, EventID=event_id, Provider="unlisted", Level=2)
            envelope = fresh | {"channel": channel, "events": [operational]}
            assert request(ingest, envelope)[0] == 400
            operational["System"]["Provider"] = provider
            assert request(ingest, envelope) == (200, {"accepted": True, "last_record_id": 42})
            assert request(ingest, envelope)[0] == 200
        assert request(route, breakdown=True)[1]["events_received"] == 3
        summary = request(route, breakdown=True, channels=True)[1]
        assert (summary["events_received"], summary["source_epochs"]) == (5, 4)
        assert [(row["channel"], row["event_id"], row["count"]) for row in summary["event_types"]] == [
            ("Application", 1002, 1),
            ("Security", 1102, 1),
            ("Security", 4624, 2),
            ("System", 41, 1),
        ]
        assert drain() and drain() and not drain()
        operational_events = {item[2]["events"][0]["raw_event"]["Channel"]: item[2]["events"][0] for item in delivered[2:]}
        assert operational_events["System"]["title"] == "Restart after an unclean shutdown"
        assert operational_events["Application"]["title"] == "Application stopped responding"
        assert len({sent["external_id"], *(row["external_id"] for row in operational_events.values())}) == 3
        for row in operational_events.values():
            assert row["severity"] == "medium" and row["hostname"] == f"windows-receipt-{connector}"
            assert row["raw_event"]["Level"] == 2 and row["raw_event"]["synthetic"] is True
            assert row["raw_event"]["provenance"] == "windows_operational_receipt"
            assert "ci-host" not in json.dumps(row) and device not in json.dumps(row)
        # These are manufactured metadata with three different stored origin flags.
        for record_id, origin in [(43, "genuine"), (44, ""), (45, "synthetic")]:
            monkeypatch.setenv("AEGIS_WINDOWS_RECEIPT_ORIGIN", origin)
            assert request(ingest, {**fresh, "events": [event(record_id)]})[0] == 200
        previous = len(delivered)
        assert drain(synthetic_only=True)
        assert not drain(synthetic_only=True)
        assert len(delivered) == previous + 1
        assert delivered[-1][2]["events"][0]["raw_event"]["synthetic"] is True
        assert db.execute(
            "SELECT synthetic FROM windows_pilot.security_events_v2 "
            "WHERE device_id=%s AND record_id IN (43,44) AND delivered_at IS NULL ORDER BY record_id",
            (device,),
        ).fetchall() == [(False,), (None,)]
        monkeypatch.setenv("AEGIS_WINDOWS_STAGING_DATABASE_URL", "postgresql://127.0.0.1:1/unavailable")
        assert request(route)[0] == 503
        assert request(ingest, batch)[0] == 503
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
