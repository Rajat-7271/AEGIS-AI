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
- The consolidation regression used synthetic fixtures and a controlled ingest HTTP sink. Live acceptance of the consolidated path followed in the run below.

## Live acceptance of consolidated receipt delivery

On 5 December 2026, acceptance at `f016b44` reused the stopped `aegis-windows-accept` PostgreSQL, Redis, ZooKeeper, Kafka, ingest and Fusion containers and their isolated volumes. The laptop stack was already running and used approximately 1.8 GiB of container memory. The Docker VM reported 8.73 GiB. The receipt receiver and status API ran the current checkout on read-only mounts over the cached API runtime. Fusion used the current mounted source and cached dependencies, and ingest used the cached `aegis-stage-ingest:local` binary. The web console used a read-only mount of the current source over the cached Next.js dependencies. Host and container SHA-256 hashes matched for the receiver, delivery command, status endpoint and Connectors status component. No fresh Docker builds were attempted.

- A disposable TLS listener ran the actual authenticated v2 WSGI receiver with a dedicated non-owner PostgreSQL login. It rejected an invalid credential and a mismatched device. One synthetic batch was acknowledged through record 2 and a separate database connection found both committed, pending receipts. Submitting the identical batch again preserved the two delivery IDs and counts. The authenticated status API returned 1102 = 1, 4624 = 1, one source epoch and queue enabled. Anonymous access was denied and the second tenant saw the integration as unconfigured.
- With the isolated ingest worker stopped, the bounded command failed after zero acknowledgements and both receipts remained queued. After ingest restarted, the same command acknowledged both. A subsequent drain acknowledged zero.
- Kafka `aisoc.raw_events` partition 0 contained normalized 1102 and 4624 events at offsets 3 and 4. Both had the expected numeric event ID, opaque receipt identity, pseudonymous hostname and receipt provenance. Fusion committed past both offsets. PostgreSQL and the authenticated Alerts API showed one critical **Windows Event Log Cleared** alert with technique `T1070.001`, ID `d6a8532c-b02a-5506-93d6-8f7a4d5b0809`. Its evidence linked to receipt `81a0e5f8-e972-43d7-923f-2107a04136b6` for 1102 and omitted the fixture's original hostname, device identifier, record number and provider. The 4624 receipt `e6049780-03ab-4e17-89d6-5d5c1afdeee5` produced no alert for this rule. The second tenant could neither list the critical alert nor fetch its detail, which returned 404.
- To simulate an ingest success followed by a lost local acknowledgement, the acceptance check reset only the disposable 1102 row's delivery timestamp. The bounded command retried the same identity and Fusion committed that replay at offset 5. PostgreSQL still contained exactly one matching alert for the tenant.
- In a signed-in browser session, Connectors rendered both event counts and the queue state. The Alerts list displayed the persisted detection and its detail displayed the Critical badge. Eight focused Connectors tests and the Go receipt-provenance normalizer regression passed. The receiver runtime lacked pytest. Its database and HTTP behavior was exercised in the live checks above. No receipt-path code defect surfaced during acceptance.

The acceptance services were stopped and their volumes were preserved. The existing laptop stack was left running, and all six original receipt-dashboard edits remained in their original worktree. Only synthetic endpoint data was submitted. This run verified live interoperability with cached runtimes, including the cached ingest binary. Fresh production images from the branch tip remain unverified.

## Controlled genuine metadata acceptance preparation

The legacy JSONL export and export checkpoint still exist in the local AEGIS-AI application-data directory. File metadata establishes availability of the export. The identity and availability of the specific 25 records from the Business session remain unverified. The checkpoint describes a prior authenticated view but does not record a replay authorization or a record manifest. A one-time, local-only scope was requested before opening the export. No genuine records were opened or submitted during preparation.

The v2 collector uses a persisted device and source epoch, scans with a retained-record continuity witness, and stores selected metadata and scan progress in one SQLite transaction. It sends up to 100 ordered receipts per batch. A valid acknowledgement removes precisely that pending batch. A retry sends the same identity, and the PostgreSQL receiver commits each batch before acknowledging it. The live collector initializes at the current tail. The legacy export cannot establish the collector's live continuity witness.

The sender now accepts an isolated TLS listener's non-default port on literal loopback and bypasses system proxies for that address. TLS verification and redirect rejection still apply. Reapply the receipt schema to the isolated acceptance database before running the updated receiver and delivery code. Bind a separate device credential and connector to each acceptance source. Set the receiver's `AEGIS_WINDOWS_RECEIPT_ORIGIN` to `synthetic` for fixtures or `genuine` for verified genuine input. The authenticated receiver configuration is the origin assertion. The receiver stores it per receipt, and the queue preserves it across retry and changes to configuration. Legacy or unclassified receipts carry no synthetic flag downstream.

Docker inspection confirmed the stopped acceptance containers and cached runtimes remain available, with an internal application network and loopback-only receiver, API and web ports. The disposable PostgreSQL regression used its own loopback-published database and stopped it afterward. The laptop stack was left running, with the six original receipt-dashboard edits confirmed in their original worktree.

The focused Windows suite passed 37 tests and the PostgreSQL suite passed 11. The new regressions reproduced the non-default port rejection and the synthetic receipt mislabeling on the starting implementation. A separate test used the actual sender and a local TLS listener with a temporary trusted certificate and an unusable configured proxy. The Go normalizer regression and both compiled Fusion cases passed. The synthetic 4624 case produced no critical alert across the compiled rule evaluation. Genuine 4624 behavior remains to be measured in the live path.

For the bounded replay, first establish which records the existing authorization covers. Use a fresh acceptance tenant, connector, device credential and replay epoch on the isolated stack. Keep hosted integrations and agent actions disabled. Project only the allowed fields, with a test hostname substituted before submission and empty EventData. Keep the original export and both collection and upload state untouched. Compare aggregate receipts to queue and Kafka counts, verify Fusion consumed through the final offset, and query critical alerts for the replay connector and exact receipt identities for 4624. Confirm the same aggregates and alert results through the signed-in local console. Record only counts and opaque test identities. A historical replay validates receipt processing. Any live collection requires its own authorization.

## Controlled genuine Windows Security acceptance

On 5 December 2026, the legacy export contained 520 rows and the controlled collector spool had zero pending rows. Neither established the identities of the previous 25. After the regular Windows account was denied access to the Security log, a one-time elevated read collected 25 genuine successful logons (Event ID 4624). It used the event ID, channel, timestamp, record number and provider with a test hostname, a new opaque device identity and empty EventData. It read no event message, event properties containing account data, command lines or raw XML. The source export and collector checkpoints were opened read-only. The collection did not install a monitor, generate test logons or clear the log.

- The v2 sender used TLS with a locally trusted certificate over loopback. The receiver denied an invalid token and acknowledged the valid batch. A separate PostgreSQL connection found 25 durable, queued receipts, each with a distinct delivery identity and genuine origin. The tenant-bound ingest credential delivered all 25.
- The first Kafka pass at partition 0 offsets 6–30 exposed a classification error. Ingest labeled successful logons as Process Activity. The normalizer now maps canonical Windows successful and failed logons (4624 and 4625) to Authentication. The focused regression failed with class 1007 before the fix and again with the original source overlaid. The ingest normalizer and HTTP handler test packages passed with the fix.
- The corrected Linux ingest binary was built offline and run in the isolated network. The same 25 receipts were requeued without changing their identities or collecting again. Kafka partition 0 offsets 31–55 contained 25 Authentication events at informational severity. Each message matched its PostgreSQL delivery identity and preserved `synthetic: false` and `windows_security_receipt` provenance. Kafka carried the per-connector hostname and omitted the source device identity, collection hostname, source epoch, Windows record number, provider and EventData. Fusion committed offset 56 with zero lag. PostgreSQL and the authenticated Alerts API confirmed zero alerts for the batch.
- The receiver's restricted database login saw zero rows without the device context or with an unmatched device context. The owner tenant's authenticated status API reported 25 successful logons, one source epoch and queue enabled. Anonymous access was denied. The second tenant could not see the receipt integration, including when it supplied the owner's tenant header.
- Separate Chrome contexts used sessions issued by the local authentication API. The owner saw 25 durable records, a 4624 Successful logon row with count 25, the queue-enabled state and an empty Alerts view. The second tenant saw the integration as unconfigured and had no receipt breakdown. The console used the current source over cached dependencies with a temporary development configuration for the loopback origin.

The acceptance containers were stopped and all five acceptance volumes were preserved. Temporary host-side metadata and credential files were removed. The laptop stack remained running and all six edits remained in the original receipt-dashboard worktree. The run built the updated ingest binary locally and reused the other application runtimes. Fresh production images and live classification of event IDs other than 4624 were outside this verification.
