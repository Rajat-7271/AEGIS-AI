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
