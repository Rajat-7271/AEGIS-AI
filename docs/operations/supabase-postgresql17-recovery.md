# PostgreSQL 17 application backup and isolated restore

This procedure requires operator authorization for production backup access and for restoring production data onto a named, isolated operator-owned host. Keep actual backups and restore output out of GitHub Actions, hosted staging, chat and shared logs. The preparation pass used the management catalog only.

## Pin the source and scope

- Source: existing Supabase project `thvbcixnluvnicdkxwdq` in Frankfurt, direct `db.thvbcixnluvnicdkxwdq.supabase.co:5432`, database `postgres`, PostgreSQL 17.11. This Windows host verified the direct IPv6 hostname and certificate over TLS 1.3 without authenticating. On an IPv4-only host, use the exact project Session pooler from Supabase Connect on 5432 and its project-qualified user. Keep the transaction pooler outside this procedure. Use `sslmode=verify-full` and a trusted CA.
- Catalog evidence: 133 entries in `public.aisoc_schema_migrations`; `public` contains 174 ordinary and partitioned relations. Source also has provider-managed `auth`, `storage` and `vault` schemas. No outgoing foreign key from a `public` relation targets another schema. Verify views, functions, extensions and independently configured file/object storage with the operator before freezing scope. The first-release backup covers the Core application database in `public`. Include `aisoc_bulk_close_backup` if independently verified present and needed on a later promotion. Provider-managed schemas, vault contents, separate receipt storage and object files require their own recovery decisions.
- The management identity has `BYPASSRLS` and read access to the inspected application scope. Verify the actual backup login over its approved connection before exporting. Keep the Core runtime login restricted and do not export with `--enable-row-security`, which could produce a tenant-filtered recovery point. Use three identities where the provider supports them: backup, approved migration owner, and restricted runtime. If the same management login must perform the first two steps, keep it out of application runtime configuration.
- Use PostgreSQL 17 client tools, an encrypted operator scratch volume outside the repository and an independent operator-owned encrypted backup location. Confirm capacity for archive, expanded restore, WAL and rollback evidence. Verify installation provenance and `pg_dump --version`, `pg_restore --version`, and `psql --version`. Prepare a protected libpq service file and password file for exact source and clone entries. Put no credentials in connection URLs on command lines, terminal history, workflow inputs or evidence. Confirm Windows ACLs or POSIX permission 0600 on the files. Run from a private session with shell tracing off.

## Capture and encrypt

1. For the rehearsal, take a consistent logical dump. For the final rollback point, first quiesce all application writers and approved jobs using the agreed maintenance window, document the freeze and avoid additional writes until the rollback decision and smoke are complete. Preserve any old deployment's binding snapshots and operator-managed signing and encryption keys in the secret store. Record source project, DB, version, effective role, scope, start/end timestamps, migration ledger names and role/ownership/ACL definitions without password hashes. Keep record-level counts and manifests restricted to the approved operator storage. Compare counts from the same read-only snapshot if writers remain active during rehearsal. The cutover snapshot requires a confirmed writer freeze.
2. On the approved host, set `PGSERVICEFILE` and `PGPASSFILE` to the protected files. Verify the effective user, database, server major and negotiated TLS using `psql -X --no-password -d 'service=aegis_prod_backup' -c '\conninfo'` privately. Verify the connection uses the reviewed hostname with `verify-full`. Check the 133-entry ledger, privilege and scope against the approved snapshot. Abort on mismatch, inaccessible tables or locks exceeding the limit.
3. Use the following command shape in a private shell. `BACKUP_DIR` is a new directory on the encrypted scratch volume and `AGE_RECIPIENTS` is a reviewed list of the operator's recovery public keys. Keep the original ownership and ACL metadata in the archive.

```bash
set -euo pipefail
umask 077
: "${BACKUP_DIR:?set the encrypted scratch directory}"
: "${AGE_RECIPIENTS:?set the approved age recipients file}"
pg_dump --dbname='service=aegis_prod_backup' --no-password \
  --format=custom --compress=6 --strict-names --schema=public \
  --lock-wait-timeout=5s --file="$BACKUP_DIR/core.pg17.dump"
pg_restore --list "$BACKUP_DIR/core.pg17.dump" > "$BACKUP_DIR/core.toc"
age --encrypt --recipients-file "$AGE_RECIPIENTS" \
  --output "$BACKUP_DIR/core.pg17.dump.age" "$BACKUP_DIR/core.pg17.dump"
(
  cd "$BACKUP_DIR"
  sha256sum core.pg17.dump.age > core.pg17.dump.age.sha256
)
```

For an approved second application schema add another explicit `--schema` selector and repeat catalog and dependency checks. Keep the TOC and separate role/ACL and counts manifests on encrypted operator storage with the same access controls. Copy ciphertext and verification material to the independent destination. Verify the ciphertext hash there and prove the intended recovery identity can decrypt and list the archive. Remove temporary cleartext derivatives using the operator's approved encrypted scratch lifecycle. A valid archive list is only a preflight.

## Restore in isolation

1. The target is a fresh PostgreSQL 17 cluster and a newly created, explicitly named database, for example `aegis_core_restore_20261206`, with verified disk encryption, private/loopback binding, outbound denied and a different port from the laptop stack. The target service alias `aegis_core_isolated_restore` must point only to this cluster. Compare cluster identity, server address, port and database before every write. Do not configure public ingress, external integrations, provider credentials or production email.
2. Install applicable extension dependencies in their original schemas. Provision exact catalogued ACL grantees and ownership roles as local roles, with no copied password hashes and restricted flags for application logins. The production extension inventory includes `pgcrypto`, `uuid-ossp` and `pg_stat_statements` under `extensions`, `plpgsql` and provider `supabase_vault`. Compare public object dependencies and versions before restoring. Add a needed provider-compatible extension or use an operator-hosted Supabase-compatible PostgreSQL 17 restore target if the plain PostgreSQL rehearsal lacks it. Never ignore missing dependencies or silently drop security policies. An isolated restore administrator may need to restore ownership and ACLs and load rows into forced-RLS tables. The application role must remain restricted.
3. Verify `sha256sum -c core.pg17.dump.age.sha256` on the encrypted operator host. Decrypt onto the encrypted scratch volume with the approved recovery identity. Review the archive TOC against the captured scope. Confirm the fresh target again and restore with errors fatal, atomic and no inherited data.

```bash
set -euo pipefail
: "${BACKUP_DIR:?set the encrypted scratch directory}"
psql -X --no-password --set=ON_ERROR_STOP=1 \
  --dbname='service=aegis_core_isolated_restore' \
  -c "SELECT current_database(), inet_server_addr(), inet_server_port(), current_setting('server_version_num');"
# Operator verifies the exact fresh isolated target before continuing.
pg_restore --no-password --exit-on-error --single-transaction \
  --dbname='service=aegis_core_isolated_restore' "$BACKUP_DIR/core.pg17.dump"
```

4. Compare ledger, ownership, ACLs, extensions, policies and authorized row-count evidence. Verify restart/reconnect and the restricted runtime role's privileges. Run raw SQL migrations in strict, required mode under the clone's migration owner with `DATABASE_MIGRATION_URL` pointing at the clone. Inspect the separate runtime connection independently. Expected missing entries are 061, 099 and 121 in order, with 136 ledger entries afterward. Verify existing objects from 121 remain present, alert RLS remains forced and the rollback image can still use the upgraded clone. On the isolated clone, verify authenticated access with separately seeded synthetic Owner and Peer fixtures or run equivalent scope checks without opening the restore to network traffic. Do not enable provider calls or connect production workers.
5. Record measured backup/restore time, observed archive and restore size, isolation evidence, exact rollback artifact and whether rollback can reuse the upgraded database. If any image cannot read the upgraded schema, prepare a separate pre-change restore and reconcile authorized post-snapshot writes before any approved routing switch. Leave the original database intact. An external route switch, point of cutover and rollback window require explicit production authorization.

[PostgreSQL pg_dump](https://www.postgresql.org/docs/17/app-pgdump.html) · [PostgreSQL pg_restore](https://www.postgresql.org/docs/17/app-pgrestore.html) · [Supabase connection modes](https://supabase.com/docs/guides/database/connecting-to-postgres) · [Supabase backups](https://supabase.com/docs/guides/platform/backups)
