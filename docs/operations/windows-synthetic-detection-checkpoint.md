# Synthetic Windows detection checkpoint

## Starting point

The original `feat/windows-receipt-dashboard` worktree is at `.worktrees/windows-receipt-dashboard` under `C:\Users\rajat\AEGIS-AI-Codex`. It is based on `c163b510d` and still contains six pending edits across the receipt receiver, status API, Connectors component, and their tests. The collector reliability and Investigation service-auth siblings were found at `cf59c8bf6` and `3ab6919ad`. The prior bridge evidence is recorded in `windows-security-synthetic-bridge.md`. The Business session's 25-event authenticated view was reported separately and was not replayed.

The supplied worktree is read-only in this session. This local branch, `feat/windows-detection-mvp`, was created from `c163b510d` in the writable `windows-detection-mvp` checkout. The pending receipt-dashboard changes remain in the original worktree.

## Implemented and verified

- The synthetic bridge now projects the validated Windows `EventID` into numeric `event_id` when it builds the ingest request. The serialized ledger and stable external ID preserve the previous replay contract.
- The loopback bridge-to-rule regression uses the actual compiled detection engine. Event `1102` fires `det-endpoint-013` at critical severity. Event `4624` does not fire that rule. The positive test failed both on the original implementation and when the mapping was removed as a negative control.
- Nine Python tests passed across the new rule regression and existing synthetic bridge tests. The Go normalization test confirmed the numeric field survives ingest serialization, and the ingest authorization test selection passed. Seven existing Alerts UI tests passed. Targeted Ruff lint and format checks passed.

## Live acceptance remains pending

The Docker Linux engine pipe was unavailable. The Docker Desktop CLI could not find its launcher registry key, the direct launcher exited with code 1, and WSL access was denied. The runner confirmed its loopback connection failure. Kafka delivery, durable alert persistence, and authenticated browser rendering were not exercised against a running stack.

On a disposable local stack, mint the existing ingest and analyst tokens for its tenant. Set `AISOC_TENANT_ID`, `AISOC_INGEST_TOKEN`, and `AISOC_API_TOKEN` in the local process environment. Use `AISOC_SECOND_TENANT_API_TOKEN` for the optional cross-tenant detail check.

```powershell
python tools/windows/run_synthetic_detection.py --disposable-local-stack
```

The runner uses literal loopback URLs and generates a fresh synthetic event. It checks ingest authorization, verifies the expected alert through the authenticated Alerts list and detail endpoints, and checks its synthetic receipt identity. Open the printed `/alerts/<id>` on the same local stack while signed in to verify browser rendering.
