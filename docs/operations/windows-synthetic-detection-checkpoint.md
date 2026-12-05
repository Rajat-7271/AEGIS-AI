# Synthetic Windows detection checkpoint

## Starting point

The original `feat/windows-receipt-dashboard` worktree is at `.worktrees/windows-receipt-dashboard` under `C:\Users\rajat\AEGIS-AI-Codex`. It is based on `c163b510d` and still contains six pending edits across the receipt receiver, status API, Connectors component, and their tests. The collector reliability and Investigation service-auth siblings were found at `cf59c8bf6` and `3ab6919ad`. The prior bridge evidence is recorded in `windows-security-synthetic-bridge.md`. The Business session's 25-event authenticated view was reported separately and was not replayed.

The supplied worktree is read-only in this session. This local branch, `feat/windows-detection-mvp`, was created from `c163b510d` in the writable `windows-detection-mvp` checkout. The pending receipt-dashboard changes remain in the original worktree.

## Implemented and verified

- The synthetic bridge now projects the validated Windows `EventID` into numeric `event_id` when it builds the ingest request. The serialized ledger and stable external ID preserve the previous replay contract.
- The loopback bridge-to-rule regression uses the actual compiled detection engine. Event `1102` fires `det-endpoint-013` at critical severity. Event `4624` does not fire that rule. The positive test failed both on the original implementation and when the mapping was removed as a negative control.
- Nine Python tests passed across the new rule regression and existing synthetic bridge tests. The Go normalization test confirmed the numeric field survives ingest serialization, and the ingest authorization test selection passed. Seven existing Alerts UI tests passed. Targeted Ruff lint and format checks passed.

## Local acceptance procedure

On a disposable local stack, mint the existing ingest and analyst tokens for its tenant. Set `AISOC_TENANT_ID`, `AISOC_INGEST_TOKEN`, and `AISOC_API_TOKEN` in the local process environment. Use `AISOC_SECOND_TENANT_API_TOKEN` for the optional cross-tenant detail check.

```powershell
python tools/windows/run_synthetic_detection.py --disposable-local-stack
```

The runner uses literal loopback URLs and generates a fresh synthetic event. It checks ingest authorization, verifies the expected alert through the authenticated Alerts list and detail endpoints, and checks its synthetic receipt identity. Open the printed `/alerts/<id>` on the same local stack while signed in to verify browser rendering.

## Live acceptance on Windows

On 5 December 2026, regular Windows PowerShell reached Docker Desktop 4.96.3 and Engine 29.9.2 on `desktop-linux`. The existing `aegis-laptop` project ran the three Compose files from the separate `aisoc` checkout. Twelve containers were running, six reported healthy, and web was the only published port at loopback 3100. The application images used tag `laptop-27cb2725c94c`. The stack used approximately 1.8 GiB of container memory at the initial sample, with individual CPU readings below 3%. The Docker VM reported 8.73 GiB of memory and 16 CPUs. Its shared state and different application image revision made it unsuitable for acceptance.

The separate `aegis-windows-accept` project used fresh PostgreSQL, Redis, Kafka, and ZooKeeper volumes and its own internal network. A dedicated loopback proxy provided API, ingest, and web access on ports 18110, 18111, and 18112 respectively. Fresh image builds failed to reach Python and Alpine package repositories. The run used the current checkout's API and Fusion source on read-only mounts over cached runtimes. Ingest, web, and realtime used cached `aegis-stage-*:local` images. This verified live interoperability with those cached builds. A fresh build of every application at the branch tip remains unverified.

- The initial runner submission reached Fusion, then Windows reported `WinError 32` when deleting the temporary SQLite ledger. SQLite's transaction context leaves the connection open. The bridge now closes each connection after its transaction exits. The regression failed with the original bridge and passed after the fix. All eight bridge tests and targeted Ruff checks passed.
- The runner rejected an invalid ingest credential and anonymous Alerts access. Synthetic `1102` was accepted, normalized onto `aisoc.raw_events`, consumed by Fusion, and persisted as critical **Windows Event Log Cleared**, alert `6e57fa34-24e9-509a-a8c6-5bd5912ed437`. The authenticated list and detail returned the alert, and detail linked back to the exact synthetic receipt. The runner verified technique `T1070.001`.
- The second analyst authenticated in a different tenant. Its Alerts list was empty and the first tenant's alert detail returned HTTP 404.
- Synthetic `4624` for host `synthetic-a0b6885a9ffd4d44b22e11bba79c34d4` reached the same Kafka topic. Fusion's committed offset reached the topic end with zero lag. A PostgreSQL query for the event-log-cleared rule's title and that host returned zero rows.
- A headless browser using a real analyst login session rendered the critical alert detail and the title in the Alerts list after selecting the Alerts tab.

The existing laptop services were left running. The acceptance containers were stopped with all five project volumes preserved. All fixtures and credentials used for the run belonged to the isolated project. The six receipt-dashboard edits were confirmed in their original worktree.

## Receipt dashboard and detection consolidation

The local `feat/windows-receipt-detection` branch starts at `44b7f85`. It incorporates the six pending receipt-dashboard edits from the original worktree. The receipt API requests the event-ID breakdown explicitly, validates its totals, and keeps its existing tenant and permission checks. The receiver reads the totals and breakdown from one database snapshot. The Connectors view uses the versioned API route and reports stored receipts and queue configuration.

The collector still advances its upload checkpoint after a durable receipt acknowledgement. With delivery enabled, the v2 receiver enrolls new receipts in the same PostgreSQL transaction that stores them. The queue keeps the receiver's device restriction and binds each row to the configured tenant and connector. Exact replays preserve the original row and delivery ID. Earlier receipts stay outside the queue, including when the collector replays them after enrollment is enabled.

The bounded delivery command sends metadata through the existing authenticated ingest batch endpoint, which normalizes the event for Kafka and Fusion. It forwards a numeric event ID, a normalized timestamp, a per-connector device pseudonym and an opaque `windows-receipt-v2:` identity. It marks these events with `synthetic: false` and `provenance: windows_security_receipt`. The original hostname, device identifier, epoch, record number, provider and raw receipt are kept in the receipt store. The separate loopback fixture bridge retains its `windows-v2:` identity and `synthetic: true` marker.

### Local configuration and delivery

Apply the updated `tools/windows/staging_postgres_epoch_schema.sql` to an authorized staging database before running the updated WSGI receiver. On the receiver and delivery command, use the same `AEGIS_WINDOWS_DEVICE_ID`, `AEGIS_WINDOWS_STAGING_DATABASE_URL`, `AEGIS_WINDOWS_STAGING_TENANT_ID`, and `AEGIS_WINDOWS_RECEIPT_CONNECTOR_ID`. Use one dedicated connector UUID per device. The tenant must match the status API's staging tenant and the ingest credential's tenant. With the connector setting absent, receipts are stored without enrollment.

On the delivery command only, set `AEGIS_WINDOWS_RECEIPT_INGEST_URL` to the approved ingest HTTPS URL ending in `/v1/ingest/batch`, or use literal loopback HTTP in a disposable test. Set `AEGIS_WINDOWS_RECEIPT_INGEST_TOKEN` to a tenant-bound ingest credential. Invoke delivery explicitly in an authorized environment.

```powershell
python tools/windows/receipt_detection_bridge.py --deliver-receipts --limit 20
```

A failed request leaves the row queued and stops that invocation. A later invocation retries it with the same identity. A lost acknowledgement after ingest accepted the event can cause redelivery. Queue status describes configuration, while a delivery acknowledgement describes ingest acceptance. The command is intentionally bounded and has no scheduler or automatic backfill.

### Verification and remaining work

- The focused receiver, collector, uploader and synthetic bridge suite passed 43 tests with disposable PostgreSQL 16. The real WSGI HTTP test exercised receipt auth, replay, restricted role access, receipt counts, device/tenant/connector delivery filters, payload minimization and retry after ingest rejection. A negative control that suppressed queue enrollment made the regression fail at the first expected delivery.
- Nine receipt status API tests passed using a separate non-owner PostgreSQL login. Eight Connectors component tests passed using cached frontend dependencies.
- Targeted Go ingest authorization and normalization tests passed, including receipt identity and provenance serialization. Both compiled Fusion rule cases passed through the refactored synthetic transport. Pinned Ruff and whitespace checks passed.
- Docker Engine 29.9.2 was reachable from regular Windows PowerShell. A bounded probe from cached Docker images found IPv6 network-unreachable errors and no IPv4 address from container DNS for the Python index, Python file host and Alpine package repository. A fresh application build was not attempted with those dependencies unavailable.
- The consolidation used synthetic fixtures. The receipt delivery HTTP sink was controlled for the regression. Actual receipt-path Kafka, Fusion, alert persistence and browser acceptance remain unverified. The previous synthetic live acceptance was not rerun. No genuine endpoint data was collected or sent.
