# Build-only OCI artifacts on GitHub Actions

Use standard `ubuntu-24.04` x64 runners in the public repository. Standard public-runner compute is free. A runner's disk and artifact storage are separate limits. The existing Integration run built Core, ingest and Fusion from source and ran the event-spine gate. Its disposable images provide build evidence and do not establish production registry digests. The existing `blitz-cloud.yml` is unsuitable for this step. It takes registry credentials, publishes and reports to a deployment controller. A previous upload to that registry returned HTTP 413. [GitHub Actions billing](https://docs.github.com/en/actions/concepts/billing-and-usage) · [Runner specifications](https://docs.github.com/en/actions/reference/runners/github-hosted-runners) · [Prior Blitz upload failure](https://github.com/Rajat-7271/AEGIS-AI/actions/runs/47477633833)

## Approval and execution

The checked-in implementation is [release-oci-build-only.yml](../../.github/workflows/release-oci-build-only.yml). It only runs on `artifacts-only/production-oci` in the public AEGIS AI repository. A push must change the workflow file. The console's Vercel configuration also excludes this branch. Verify independently that no hosted app watches it. The branch-only job reads the exact approved source SHA and one component from `AEGIS_OCI_BUILD_SOURCE` and `AEGIS_OCI_BUILD_COMPONENT`, or corresponding dispatch inputs once GitHub allows dispatching the workflow. The optional `AEGIS_OCI_ARCHIVE_BUDGET_BYTES` defaults to zero. With a positive allowance, the job accounts for the archive, metadata, checksum manifest and 64 KiB of packaging headroom before upload. It enforces a ceiling of 200 MiB, one serial build at a time and one-day retention. The operator must still verify overall included storage, including prior retained runs. The default uploads no archive. The workflow has read-only repository permission and no publish, deployment or cloud-authentication steps. The verified OCI root, platform digest and archive checksum go in the job summary.

1. Approve a build-only workflow on a dedicated branch that no hosted application watches. Scope its push trigger to the exact build workflow path on that branch. A new `workflow_dispatch` workflow cannot be dispatched until its workflow file exists on the default branch. Use a separately approved build-only branch push if the workflow is not already on the default branch. Do not add the workflow to the release PR or a watched production branch just to run it. Verify the branch is outside Vercel and Blitz deployment bindings, give the job `contents: read` only, and do not grant `packages: write`, `id-token: write` or deployment permissions. Use no secrets, privileged publishing actions, remote cache exports, or hooks to deployment services. Pin the checkout action to a reviewed commit and set `persist-credentials: false`. [Workflow dispatch rules](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#workflow_dispatch)
2. Checkout the exact candidate revision after the first-release intake and provider gates are resolved. Current implementation baseline is `ec5bd785141c5642af7a2e694910e5da42f62f3e`. PR head `787d35647a12a3415195082452e8295417e5e30e` adds reviewed test and workflow changes. If a guard changes runtime, rebuild affected images from that new runtime and record the new commit. Record BuildKit version, platform, Dockerfile and context tree identities, resolved base-image digests, public build arguments, and BuildKit metadata. Existing Dockerfiles include mutable base tags. Recording resolved digests describes a build accurately. Rebuilding byte-identical output also requires pinning those inputs and build configuration.
3. Run one component per job and preflight actual available disk on the runner. Build Core and Agents first. Containers for the receipt receiver and delivery, ingest and Fusion belong to the later Windows milestone. The production console artifact is a Vercel deployment ID for the exact reviewed source and public build flags. Its optional OCI build verifies packaging and is separate from that Vercel promotion. Use the following contexts.

| Job | Working context | Dockerfile | Additional input |
| --- | --- | --- | --- |
| Core | `services/api` | `services/api/Dockerfile` | None |
| Agents | `services/agents` | `services/agents/Dockerfile` | None |
| Console packaging | Repository root | `apps/web/Dockerfile` | Public reviewed HTTPS origins and `NEXT_PUBLIC_AISOC_WINDOWS_NO_LAKE=1` |
| Receipt service/delivery | `tools/windows` | `tools/windows/Dockerfile.staging` | Later milestone |
| Ingest and Fusion | `services/ingest`, `services/fusion` | Component `Dockerfile` | Later milestone |

Build command shape for a single build-only Linux job, with all paths chosen from the checked-in component mapping:

```bash
set -euo pipefail
: "${EXPECTED_REVISION:?set exact reviewed commit}"
: "${COMPONENT:?set reviewed component}"
: "${DOCKERFILE:?set reviewed Dockerfile}"
: "${CONTEXT:?set reviewed build context}"
test "$(git rev-parse HEAD)" = "$EXPECTED_REVISION"
df -h "$RUNNER_TEMP"
out="$RUNNER_TEMP/oci-$COMPONENT"
mkdir -p "$out"
docker buildx build --platform linux/amd64 \
  --label "org.opencontainers.image.revision=$EXPECTED_REVISION" \
  --metadata-file "$out/build-metadata.json" \
  --output "type=oci,dest=$out/image.oci.tar" \
  --file "$DOCKERFILE" "$CONTEXT"
(
  cd "$out"
  sha256sum image.oci.tar build-metadata.json > SHA256SUMS
)
```

Inspect the OCI layout before acceptance. Verify SHA-256 for the index descriptor and its `linux/amd64` manifest, then inspect the manifest's config blob for the revision label. Verify archive and manifest hashes after transfer. Record the archive hash separately from the digest of the OCI descriptor. BuildKit metadata and a local OCI manifest are useful evidence even with no destination registry. Once destination publication is separately approved, compare its actual index and selected platform digest and test authenticated retrieval of the candidate and rollback refs.

## Retention and $0 gate

- A manifest-only run can print a small, nonsecret summary with source, platform, resolved base refs, digest and archive hash. That records an immutable build result but discards the runnable archive with the runner. Use this route if there is no verified archive storage budget.
- To retain a runnable archive, verify the current account's included Actions artifact storage and current usage **before** enabling an upload. Check the exact archive byte count in the job and stop if it exceeds the approved remaining allowance, with headroom for concurrent usage. Use the shortest approved retention, a verified download and SHA-256 check into approved operator storage. A public-repository CI run does not guarantee that every OCI archive fits the included allowance. Keep upload off if the budget or access expectations cannot be confirmed. An existing Linux builder with approved operator storage can export oversized OCI archives without an Actions upload.
- Keep registry pushes, Vercel builds and aliases, Blitz release dispatch, package publication and automatic deployment outside this authorization. Blitz supports externally built `linux/amd64` images, including GHCR, but approval must bind the existing service, exact digest, access path and rollback. [Blitz Docker images](https://blitz.cloud/docs/deploy-docker-image/) · [GitHub artifact retention](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/download-workflow-artifacts)
