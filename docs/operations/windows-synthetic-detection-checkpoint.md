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

## Docker follow-up — 5 December 2026

Docker Desktop's host log, `%LOCALAPPDATA%\Docker\log\host\com.docker.backend.exe.log`, records the Linux engine pipe being created and dockerd's `HEAD /_ping` returning OK. At 10:27:12 IST it recorded `engine linux/wsl is running after 9.718s`. VM logs subsequently recorded Docker CLI requests. The earlier launcher error happened before this successful start.

The Work session could read those logs and run the Docker 29.9.2 and Compose v5.6.1 clients. Both the Desktop Linux pipe and the default Docker pipe rejected API access. `docker compose ls` returned the same access error, and WSL commands returned `Wsl/E_ACCESSDENIED`. Windows denied the WSL service query and reported no registered `com.docker.service` under that name. These results establish a session access blocker. The sampled machine had 0.79 GiB available RAM out of 13.86 GiB and 32.45 GiB free on C:. Docker's startup log did not attribute the access failure to resource exhaustion.

Compose parsed the base model with local placeholder inputs without contacting the engine. The service dependency set for the browser and alert pipeline is `web`, `api`, `realtime`, `ingest-worker`, `fusion`, `postgres`, `redis`, `kafka`, and `zookeeper`. Before starting these services, check existing container names and loopback ports from a Docker-enabled session. The base model declares fixed container names, and the available staging overlays alone do not form a runnable project because their preflight service definition is incomplete.

From regular Windows PowerShell, check server access with `docker version` and `docker compose ls`. Complete the acceptance from an execution session with access to that local engine. Live Kafka delivery, PostgreSQL persistence, authenticated list and detail responses, browser rendering, cross-tenant isolation, and a live `4624` negative control remain pending. The earlier compiled-rule `4624` regression is recorded above. No services were started for acceptance and the six pending receipt-dashboard edits were observed in their original worktree.
