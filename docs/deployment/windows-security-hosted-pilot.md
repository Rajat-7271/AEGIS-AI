# Windows Security pilot — retired hosted write path

The original direct Core pilot used `POST /api/v1/windows-security/batch` to store Security event metadata without Go ingest or Kafka. That write endpoint is retired. Core returns 404 for it regardless of the caller's token. The old `-DirectApi`, `--direct-api` and collector `-EnableSend` modes cannot send to Core. Do not redirect or reuse those tasks for the new production pipeline.

The existing PostgreSQL table and its tenant policies stay in place. Authenticated users with `lake:query` can read their historical records through `GET /api/v1/windows-security/events`. Authorized connector users can check `GET /api/v1/windows-security/status` for the configured receipt source. Neither GET accepts Windows event submissions.

The current receipt architecture uses an isolated HTTPS receiver and separate receipt database. A private runner delivers approved receipts to Go ingest and Fusion. This path is outside the web-only release and stays off until the separate receipt activation is approved. See the [production promotion packet](../operations/windows-production-readiness.md) and [isolated staging runbook](../operations/windows-pipeline-hosted-staging.md).
