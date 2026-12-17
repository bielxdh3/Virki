# Operations

## Local setup

Use Node 22 and npm 10 or later. Copy `.env.example` to `.env`, use a disposable development database, and start:

```bash
npm ci
docker compose -f infra/docker-compose.yml up --build
```

Use `npm run dev` only when PostgreSQL and development environment values are already available. Do not point local commands at production.

## Native Linux production target

Production runs on the configured native Linux host over SSH. Windows and WSL are not production targets. Keep host, root, and Cloudflare-specific settings in the ignored operator configuration; before each production operation, verify the exact accepted source, host marker, protected environment metadata, Docker state, resource isolation, and the operation's own state guards. A fresh-install operation is only for an empty Virki target and its separate database resources; it does not imply that another active installation may be stopped or replaced.

The operator configuration is `.production.operator.json` (ignored by Git) or these environment variables:

```text
VIRKI_PRODUCTION_SSH_ALIAS
VIRKI_PRODUCTION_HOST
VIRKI_PRODUCTION_PORT
VIRKI_PRODUCTION_ROOT
```

The private `.production.operator.json` must also provide a nonempty `protectedContainerNames` array with the exact container names the operator requires to remain running. Preflight fails before host contact when the key is missing or invalid. The approval agent checks those configured names before and after deployment; it reports only verification status and never changes the protected containers.

Use a trusted SSH alias with a pinned host key. The alias must resolve to the configured host and port. SSH requires `BatchMode=yes` and `StrictHostKeyChecking=yes`; an unknown or changed host key fails closed. `VIRKI_PRODUCTION_ROOT` must be an absolute POSIX path without spaces or shell metacharacters.

Before the first script contact, an operator must provision the host root and the following paths, owned by the SSH account with mode `0700`:

```text
.deploy-tmp/
releases/
backups/
```

The operator must also create `.virki-production-host`, owned by the SSH account with mode `0600`, with exactly these four newline-terminated entries and no other lines:

```text
role=production
protocol=2
hostname=<output of hostname -s>
path=<absolute configured production root>
```

The host marker is a pre-provisioned identity check. Preflight and deployment only read it; neither creates nor repairs it. Preflight checks the host marker, native Linux kernel, eight stable SSH probes, Docker Engine and Compose, disk availability, and the presence and permissions of the private environment files. It counts deManage container names for visibility only; Virki operations do not inspect or change their data, containers, networks, volumes, or services.

Provision `.env`, `.env.oidc`, and `.env.oidc-data` on the Linux host, owned by the SSH account with mode `0600`. Keep `.env.oidc` limited to `VIRKI_OIDC_SIGNING_JWKS`, `VIRKI_OIDC_COOKIE_KEY`, and the public issuer URL if configured. Keep `.env.oidc-data` limited to the required 32-byte `VIRKI_OIDC_ADAPTER_KEY` and, only during the bounded rotation overlap, the optional 32-byte `VIRKI_OIDC_ADAPTER_KEY_PREVIOUS`. The main `.env` holds database, application, email, Cloudflare Access, Tunnel, and TOTP encryption settings for Compose interpolation. Keep `VIRKI_TOTP_ENCRYPTION_KEY_PREVIOUS` unset normally; during rotation, set it to the old 32-byte TOTP key while `VIRKI_TOTP_ENCRYPTION_KEY` holds the new key. Compose sends both TOTP keys only to the Hub. Because existing TOTP ciphertext does not identify its key and is not re-encrypted automatically, retain the previous key until every affected factor has been re-enrolled. Compose does not attach the broad `.env` file to app containers: issuer signing material goes only to the issuer, OIDC data-encryption keys go to the Hub and issuer at runtime and to the one-shot migrator for legacy login-selector encryption during schema deployment, and the Tunnel token goes only to the Tunnel connector. The migration profile is separate from application runtime. The deploy process never reads a local `.env`, transfers an environment file, or generates replacement OIDC signing keys. Set `VIRKI_PORTAL_URL` explicitly in the remote `.env` when public entry and recovery-email links should point to the USER portal. Production Compose leaves that link unset by default; `VIRKI_PORTAL_HOSTNAME` configures the portal surface independently. Missing or unsafe remote files stop the operation.

Para a operação em português: mantenha `.env`, `.env.oidc` e `.env.oidc-data` no host Linux, sob propriedade da conta SSH e com modo `0600`. O arquivo `.env.oidc-data` contém a chave atual de dados OIDC de 32 bytes e, somente durante a janela limitada de rotação, a chave anterior opcional. O Compose disponibiliza essas chaves ao Hub e ao emissor em execução e ao migrador de uso único para criptografar seletores de login legados durante a implantação do schema. O perfil de migração é separado dos serviços de aplicação. As chaves privadas de assinatura OIDC permanecem exclusivas do emissor; não as inclua no arquivo de dados OIDC nem no migrador.

## Exact-source gate

Deployment, `production-remote.mjs`, and standalone `npm run preflight:prod` require a clean local `main` checkout whose `origin` URL exactly matches the canonical HTTPS remote in `scripts/lib/repository-identity.mjs` and whose full commit SHA matches `origin/main`. Their static-analysis gate is `OWNER_APPROVED_EXACT_SHA_CODEQL_SARIF_GATE`: successful completed PUSH runs of `CI` and `CodeQL` for the exact SHA and branch, plus retrieval and re-evaluation of SARIF from the immutable private GHCR evidence digest logged by that exact CodeQL run with the current reviewed policy. The policy must pass without an unreviewed violation, and the private GHCR image and exact-run digest log must remain available. Pull-request runs, another commit's green run, pending/failed/missing results, unavailable/tampered GHCR evidence, or policy violations fail closed. If evidence is unavailable, rerun the workflows for that same accepted SHA; do not substitute another SHA. GitHub Code Scanning publication is not enabled under current private-repository capability and is not required by the owner's approved policy. No claim is made that GitHub Code Scanning alerts are populated. See [deployment gates](deployment.md#source-and-ci-gate).

The deploy command creates a `git archive` from that exact commit with Git replacement objects disabled, checks the Git tree for symlinks, release markers, and reserved secret and backup paths, computes its SHA-256, and transfers that archive to `.deploy-tmp`. It retrieves a small per-platform GHCR provenance manifest by the immutable digest recorded in that exact successful CI run log, verifies SHA/run/platform/digest and its hash on both ends, then authenticates with the production-only `read:packages` credential, pulls private images by digest, and checks source/revision labels and platform before retagging the local Compose names. A short-lived private Docker credential directory is removed immediately. Compose remains `pull_policy: never`, and production does not build application images. It never transfers local ignored or untracked files. The remote host rejects links and unsupported source archive entry types before extraction, then checks reserved paths before writing a release marker. It retains immutable releases under `releases/<sha>` and keeps `current` on the active release until the final backup and migration validation pass. It atomically points `current` to the accepted release before starting its services. Remote environment files remain outside the archive and are linked into each release. Older release directories are retained for operator recovery; the deployment does not recursively clear the production root.

## Useful commands

`health:prod` requires the full 40-character SHA of the approved deployment. Set `APPROVED_REVISION` to that SHA before using the command.

| Command | Purpose |
|---|---|
| `npm run preflight:prod` | Verify the native Linux target, stable SSH identity, pre-provisioned marker, remote private-file metadata, Docker/Compose, disk, `flock`, and report the deManage container-name count. |
| `npm run first-install:prod` | Initialize only a verified empty Virki project and its new PostgreSQL volume from accepted exact-SHA CI images. |
| `npm run first-install:recover:prod` | Recover only the exact retained partial first install after database, container, network, volume, source, backup, restore, and checkpoint checks pass. |
| `npm run stage:prod` | Start the accepted Virki application on private loopback staging ports `13000` and `13001`, with the Tunnel connector stopped. |
| `npm run first-admin:prod` | Prompt over a protected SSH TTY to create the first ADMIN in the verified virgin Virki database. |
| `npm run deploy:prod` | Stage the accepted source, verify backup and migration on a restore, migrate under maintenance, then health-check the release. |
| `npm run backup:prod` | Create a custom-format PostgreSQL backup outside releases and test the current committed migrations against its restored copy. |
| `npm run backup:inventory -- --directory <absolute-path>` | Read-only fixture or approved-directory inventory: list retained files, report the current verification marker, and alert below 15% free space. It cannot delete files; use disposable fixtures for validation. |
| `npm run start:prod` | Start the accepted release when migration status is current. |
| `npm run stop:prod` | Stop Virki services without removing persistent volumes. |
| `npm run restart:prod` | Recreate services from the accepted preloaded images after migration status passes. |
| `npm run status:prod` | Show container status. |
| `npm run revision:prod` | Verify application image revision labels. |
| `npm run status:ports` | Verify application ports bind only to loopback. |
| `npm run health:prod -- "$APPROVED_REVISION"` | Check public and Hub health, portal OIDC discovery, and mode-specific ADMIN boundary at the full approved revision SHA: `access` rejects invalid Access JWT; `native` serves login but redirects anonymous ADMIN to Virki login. |
| `npm run logs:prod` | Return only sanitized log-line availability; log contents are withheld. |
| `node scripts/production-remote.mjs start-tunnel` | Start the Cloudflare Tunnel connector after the routed applications are healthy. |
| `node scripts/production-remote.mjs maintenance-on` | Stop public, Hub, OIDC, worker, and Tunnel services while leaving PostgreSQL and its persistent volume available. |
| `node scripts/production-remote.mjs maintenance-off` | Resume only with the current verified backup and schema, plus a VERIFIED migration integrity checkpoint if live migrations began. |
| `npm run audit:recent` | Return a sanitized count of recent audit rows. |
| `npm run audit:cleanup` | Run audit retention cleanup once; production also runs the dedicated audit-maintenance worker daily. |
| `npm run sessions:cleanup` | Remove expired sessions. |

The remote operator wrapper enforces exact-source and the full exact-SHA CI/CodeQL/SARIF-artifact gate for its read and write commands. Standalone preflight applies that same gate before contacting SSH. State-changing commands take an exclusive `flock` on a mode-`0600` lock under the pre-provisioned production root, so deploy, source installation, activation, maintenance, backups, and service operations run one at a time. A deploy transfers its archive first, then stages that source and completes backup validation, migration, activation, and health checks under one remote lock. Preflight confirms `flock` is available. Starting an accepted source whose release is not already active fails before it stops the Tunnel or application services. Maintenance commands stop or resume the Cloudflare Tunnel connector with the app; they do not alter Cloudflare DNS, Tunnel routes, or Access policies.

## Deployment, migrations, and recovery

The deploy sequence pulls the runtime and migrator images by verified private GHCR digests after exact-SHA CI smoke tests, validates their revision labels, then enters maintenance and stops application writers and the Tunnel connector while PostgreSQL remains running. It creates a production backup under the pre-provisioned `backups/` directory and restores that same snapshot into a disposable PostgreSQL container on a dedicated transient internal Docker network. The clone accepts only a clean `0_init` history with applied names present in the release, or the exact legacy history of fourteen named migrations plus `20260922090000_total_identity_security_rebaseline`. For that exact legacy state, it resolves `0_init` as applied, then atomically removes the fifteen old rows only after verifying the exact sixteen-row set, complete status, and absence of rolled-back or unfinished rows. Every unknown, duplicate, failed, incomplete, or divergent history fails closed. The clone then receives committed migrations with `prisma migrate deploy`, is checked with `prisma migrate status`, and must match the committed Prisma datamodel. Only the restore container and migration runner join the network; it is isolated from the live production Compose network and has no published port or outbound route. The clone uses a randomly generated ephemeral password. It also confirms that ADMIN/USER counts and the encrypted `ACCOUNT_RECOVERY` outbox payload, status, retry count, and delivery-attempt metadata survive migration unchanged. The tagged clone containers and network must be confirmed absent after validation; uncertain or incomplete cleanup leaves the system in maintenance. A missing ADMIN, failed restore, failed migration, schema/data invariant change, or non-current status stops before production migration.

After the restore and migration checks pass, deployment applies the same committed Prisma migration files to production using `prisma migrate deploy`, checks identity and recovery-outbox invariants again, and starts the accepted application release. The Tunnel connector starts only after image revisions, loopback bindings, public and Hub health, portal OIDC discovery, and unauthenticated Hub denial have passed. Any startup or post-maintenance failure stops the routed application services and Tunnel connector while leaving PostgreSQL and its persistent volume running.

After the verified restore passes migration-history, schema, identity, recovery-outbox, status, and cleanup checks, the live step may repeat the exact transition-to-baseline reconciliation while maintenance is active and the verified backup is still protected. Routine deploys do not rewrite migration history. **Before the first live migration or database-role change**, the remote runner persists and syncs `.virki-migration-integrity-guard` with the exact revision, verified backup name and SHA-256, **immutable original pre-migration backup name/SHA-256**, ADMIN/USER count baseline, and recovery-outbox snapshot digest. The original dump and its **own backup filesystem directory** are synced before publishing backup verification. Only successful live migration-status, schema/role checks, and matching post-migration invariants promote its state from `PREPARED` to `VERIFIED`. `maintenance-on` stops and verifies the Tunnel and all application writers **before** persisting the maintenance marker or invalidating backup evidence. `maintenance-off` rejects pending, corrupt, symlinked, mismatched or unverified checkpoints; `start`, `restart`, `start-tunnel`, `install-source` and repeat deployments cannot bypass a surviving checkpoint. After verified application health, the maintenance marker is cleared and synced **before** clearing the stronger guard and finally starting the public Tunnel; an interrupted transition must fail closed.

A plain `maintenance-on` still invalidates any previously verified backup when maintenance first begins. Repeating `maintenance-on` while already in maintenance preserves the current backup verification, but `maintenance-off` **always** requires a recent verified backup even when no migration occurred. For a lengthy maintenance window after a **VERIFIED** migration, `backup-verify` stops routed writers, checks the original pre-migration backup SHA-256 and current data invariants, restores/validates a **new** disposable backup, and atomically rebinds the checkpoint to the newly verified backup; the immutable original backup identity is retained and required for every subsequent renewal. An interrupted renewal is repeatable only while this original backup and current data invariants still match. If the process crashes after deleting the maintenance marker but before deleting the stronger VERIFIED guard, the next `maintenance-on`, `maintenance-off` or `backup-verify` safely stops routed services, rechecks the original backup and live invariants, and idempotently restores the maintenance marker; it never treats this as permission to open the public Tunnel. A **PREPARED**/failed migration cannot renew its checkpoint or use `maintenance-off`. If a migration or invariant fails, **do not** remove the guard or maintenance marker, retry a deploy, or rely on schema-current alone. The guard intentionally has no automatic reset: operators must investigate in an isolated restored PostgreSQL environment, preserve the exact original backup, and obtain independently reviewed restoration/reconciliation evidence before any specifically authorized recovery implementation. Until then the release is **NO-GO**, routed services remain stopped, and production data is preserved. The scripts never call `prisma db push`, delete persistent volumes, or alter Cloudflare configuration.

### Owner-authorized recovery of a stopped deploy with a PREPARED checkpoint

Use this only after the merged recovery tool has green exact-SHA CI and its normal production preflight succeeds. The tool SHA checked by CI is independent of the accepted staged release SHA: set the latter to the full lowercase SHA in the approved incident record. The remote runner verifies that staged release against the source markers and the PREPARED checkpoint, then uses its migration files. Recovery does not replace source markers, activate a release, or require a normal deploy.

From the trusted operator checkout on `main`, set the accepted staged revision and rehearse first:

```sh
RECOVERY_RELEASE_SHA='<accepted-staged-release-sha>'
node scripts/production-remote.mjs rehearse-prepared --revision "$RECOVERY_RELEASE_SHA"
```

Review the rehearsal result. It restores the original pre-migration backup into a disposable internal-network database, replays committed migrations and role setup there, and compares the result with the existing install, including account and recovery-outbox invariants, migration history, row counts, and schema. It requires maintenance mode and stopped application writers and Tunnel. A pending or partial production migration, mismatched schema, role contract, checkpoint, or backup identity fails closed.

Only after the owner separately authorizes recovery, run:

```sh
node scripts/production-remote.mjs recover-prepared --revision "$RECOVERY_RELEASE_SHA"
```

This repeats the rehearsal, reconciles the database roles, verifies account and outbox invariants and role contracts again, refreshes the verified-backup marker for the backup just proved, and promotes the matching checkpoint to `VERIFIED`. It never applies production migrations, changes the source marker or `current` link, clears the guard or maintenance marker, or starts services. A failure before promotion leaves `PREPARED` and can be safely retried. If interruption happens after the atomic promotion, rerunning the command checks the `VERIFIED` state without making changes. The original backup is retained.

If owner authorization is delayed until that `VERIFIED` proof is older than 24 hours, keep maintenance active and renew it with the pinned recovery action before resuming:

```sh
node scripts/production-remote.mjs backup-verify-prepared --revision "$RECOVERY_RELEASE_SHA"
```

This action accepts only the fixed staged release, requires the matching `VERIFIED` checkpoint and active maintenance, stops and verifies all routed services, rechecks the original pre-migration backup and data invariants, then binds a fresh disposable-backup proof while retaining the immutable original identity. It does not accept a `PREPARED` checkpoint or start services.

Service resume is a separate owner-authorized action after recovery has returned `VERIFIED`:

```sh
node scripts/production-remote.mjs maintenance-off-prepared --revision "$RECOVERY_RELEASE_SHA"
```

This runs the verified-resume checks through the incident-pinned action for that accepted staged release. It starts the application services for health checks while keeping the public Tunnel stopped, writes a durable pinned Tunnel-pending marker, clears maintenance, and starts and confirms the Tunnel while the `VERIFIED` guard remains. It removes the guard and retry marker only after Tunnel confirmation. If opening or confirming the Tunnel fails after maintenance is cleared, exit cleanup stops the Tunnel and application services while preserving the pending marker and any remaining `VERIFIED` guard. Rerun this same dedicated command: after the pinned migration-status, schema and role checks, it recreates the application services with the Tunnel still stopped before checking their revisions, ports, worker readiness and health. It opens the Tunnel only after those checks pass. This retry also works when both recovery markers have already been removed; the pending marker allows only this pinned command to recheck the active release and protected contracts before retrying the Tunnel. The ordinary `start-tunnel` action remains blocked while that marker exists. If recovery remains `PREPARED` or any state is uncertain, stop and keep maintenance active. Recovery regression coverage is run with `node --test scripts/production-prepared-recovery.test.mjs scripts/production-remote.test.mjs scripts/production-ops.test.mjs`.

For a **local, opt-in PostgreSQL 18** adversarial migration-guard regression (not a production recovery tool), run on Linux or WSL with an owned, non-root PostgreSQL 18 user-space binary installation: `VIRKI_V01_PG_BIN_DIR=/absolute/path/to/postgresql/18/bin LD_LIBRARY_PATH=/absolute/path/to/required/pg/libs npm run test:production:migration:pg18`. The test creates its own mode-0700 cluster and private Unix socket, applies all ten committed migrations, executes the real `apply_production_migrations` and `resume_services` functions against four independently corrupted database fields, validates an independent `pg_dump`/`pg_restore`, and removes its own resources. Only Docker orchestration and remote health calls are simulated: no production host, Docker daemon, network listener, or external database is touched. The opt-in command **fails** if PostgreSQL 18 is unavailable. Ordinary unit tests report a **named skip** when the required physical lab is missing; hosted CI cannot claim this physical coverage without provisioning PostgreSQL 18 and explicitly running the opt-in command.

Cloudflare Tunnel routes must send `biel.dev.br` to the public site and `portal.biel.dev.br` and `hub.biel.dev.br` to the Hub application's host router. The existing production `access` mode uses Cloudflare Access exclusively for the ADMIN hostname; the owner-approved target `native` mode uses the Virki login and mandatory ADMIN MFA without Cloudflare Access. Changing the application's mode alone does **not** remove a Cloudflare Access application configured in the external account. Before considering native ingress accepted, verify the actual Cloudflare Access application/policy state and run `node scripts/native-hub-ingress-preflight.mjs https://<isolated-stage-host>` from an independent unauthenticated client. The probe must reach the Virki `/login` and `/recover` pages directly (HTTP 200) and observe an unauthenticated ADMIN redirect to Virki login (HTTP 307), not an external Access redirect. The probe is read-only and does **not** replace a live MFA, recovery, rollback, independent review, or production witness. Missing external evidence is NO-GO for native cutover or a PR declared ready for that release. The example Tunnel configuration does not prove DNS, Tunnel, or Access state. Never impose the Hub Access policy on the USER portal.

## Identity recovery and rate-limit tradeoffs

An active ADMIN can recover a forgotten, still-ACTIVE separate administrative credential from the Hub security page with (a) the current Virki login password and one unused administrative recovery code, (b) the current login password followed by a short-lived email OTP to the verified account mailbox, with the normal password checked again on completion, or (c) the current normal password and an unused code from the currently ACTIVE TOTP authenticator. The email ceremony requires an authenticated ADMIN session, the selected protected Hub boundary and CSRF validation (including Cloudflare Access only while `access` mode is selected), is bound to the current session, mailbox and administrative credential version, has persisted start/proof rate limits and a ten-minute proof lifetime, and is consumed atomically with the credential rotation and audit. The TOTP ceremony consumes a single authenticator time step atomically, but preserves the active TOTP factor for login. All three rotate ten administrative recovery codes and revoke pending/active elevations, sibling sessions and older authentication proofs; e-mail recovery also queues a mailbox notification. A saved backup code cannot reactivate a REVOKED or missing administrative credential. None resets the normal login password, reactivates a disabled account, authorizes an ADMIN to approve their own normal-account password recovery, or allows use of an OTP as an elevation grant. Normal-account password recovery still requires a different active/elevated ADMIN.

The remembered-browser grant lasts at most seven days after strong verification. It can avoid another email/TOTP login ceremony on that recognized browser, but it does not issue a Cloudflare Access assertion, create an ADMIN session by itself, or satisfy action-scoped security elevation. Hub page and mutation guards require Cloudflare Access only in `access` mode and always require an active Virki ADMIN session; protected changes still require the elevation their policy specifies. A trusted device can be revoked, and account recovery/deactivation revokes its remembered grants.

Login and recovery counters are persisted as keyed hashes. The default login limiter uses five attempts per role-scoped identifier and fifteen-minute window, an account bucket of twenty attempts, and a trusted-source bucket of thirty; successful authentication refunds the source reservation. Recovery also has source and address counters and a one-minute per-account request cooldown. These limits reduce guessing and mail abuse, but a source-address cap can affect unrelated people behind the same NAT or corporate proxy. Operators should first verify that trusted proxy forwarding is configured correctly; do not raise limits or accept untrusted forwarded addresses as a workaround.

Recovery responses remain generic, but the request path is not guaranteed to have constant response time: an eligible account performs serialized account-state checks, creates a recovery record, queues mail, and writes audit data, while an unknown or ineligible account exits earlier. There is no artificial sleep to equalize those paths. Treat timing as a residual account-enumeration risk; do not claim that generic copy alone eliminates it. Keep public confirmation text generic, monitor aggregate abuse without logging submitted emails or codes, and evaluate any future timing mitigation against abuse and availability behavior.

If there is only one ADMIN, the separate credential is recoverable when the account still has a valid ADMIN session/known normal password and at least one of a verified mailbox, an unused administrative recovery code, or an active TOTP authenticator. **These new flows are not available in any environment until explicitly deployed.** If the sole ADMIN cannot authenticate normally, or has none of these proofs, the application still has no operator break-glass endpoint. This is a residual `HARDENING_POST_DEPLOY` recovery gap, not a general deployment blocker: the migration guard requires at least one ADMIN and preserves ADMIN/USER counts but provides no offline recovery. In that situation stop privileged operations and follow [the sole-ADMIN break-glass procedure](admin-account-break-glass.md); never promote an account, replace a password hash, bypass Access, or edit live identity rows by ad hoc SQL.

## Email delivery guarantees

The outbox claims work with a five-minute processing lease, records interrupted and failed attempts, fences stale workers during finalization, and applies retry backoff after the transport attempt completes. It stops retrying after five attempts. There is no lease heartbeat, and the SMTP socket timeout is an inactivity timeout rather than a total-send deadline. A continuously progressing SMTP send that exceeds the five-minute lease can therefore overlap with a later worker reclaiming the message. SMTP is at-least-once: a provider can accept a message immediately before a connection/process failure prevents Virki from recording success, so a later retry can duplicate that email; overlapping workers can also send concurrently in the lease-expiry case. Neither transporter shutdown nor an application wait timeout can prove that the remote provider did not accept a message. Do not describe this path as exactly-once delivery or claim the lease prevents all concurrent duplicate sends. Failed transport details are reduced to a fixed error code; secrets and message bodies stay out of logs.

## Dependency-tree policy and compatibility reservations

At pre-change baseline `main` SHA `85d224d27027fc3c65ce9c15aeaafb85cbeaf759` (2026-10-07), the lockfile resolves `prisma`, `@prisma/client`, and `@prisma/config` to `6.19.3`. `@prisma/config` declares `deepmerge-ts@7.1.5`, while the root override intentionally resolves `deepmerge-ts@8.0.2` to avoid the reviewed GHSA-ggr8-5vv4-36mx advisory. This declared-versus-overridden version difference remains a compatibility reservation; do not remove the security override or claim that every upstream API compatibility case is proven.

The exact-SHA [CI run 37628498128](https://github.com/bielxdh3/Virki/actions/runs/37628498128), including the [Prisma tooling job](https://github.com/bielxdh3/Virki/actions/runs/37628498128/job/112816357610), passed the `Verify Prisma dependency tree` step, which runs `npm ls @prisma/config deepmerge-ts --all`, plus the tooling audit and policy tests, production dependency audit, validation, authenticated browser E2E, and both production image/migrator smoke jobs. Therefore the earlier statement that this command fails with `ELSPROBLEMS` and that publication must remain blocked is stale for this baseline SHA. These checks establish that the pinned dependency-tree policy passes and exercise the CI-supported paths; they do not prove every possible upstream API interaction. Classify the remaining mismatch as a bounded compatibility reservation, not a deployment blocker absent a concrete failing behavior. Reassess it when Prisma/config versions change or a relevant compatibility failure appears.

The dependency selections elsewhere are not all independent compatibility claims: `typescript@5.9.3` is inside the installed `typescript-eslint@8.71.0` peer range (`>=4.8.4 <6.1.0`), whereas `7.0.2` is outside it; Next `16.3.8` declares support for React/React DOM `^19`, and the lockfile keeps both at `19.2.7`. A separate version alignment remains: the runtime is `oidc-provider@9.12.2`, while `apps/issuer` declares `@types/oidc-provider@^8.8.0` and the lockfile resolves `8.8.1`. Exact-SHA typecheck and authenticated browser E2E passed, but do not prove every declaration/runtime API interaction. Treat this as a bounded compatibility reservation, not a deployment blocker absent a concrete failing behavior; do not present the pair as fully validated.

## CodeQL evidence retention

The CodeQL workflow analyzes the exact Git revision with `upload: never`, enforces `scripts/codeql-sarif-policy.mjs`, and stores SARIF as a private GHCR OCI image with a run-bound digest recorded in the successful GitHub Actions log. The owner-approved production gate requires successful exact-SHA PUSH CI and CodeQL, a passing reviewed SARIF policy with no unreviewed violation, and retrieval by digest of private GHCR evidence from that exact CodeQL run. The deployment/preflight gate performs that retrieval and re-evaluation; absent or tampered GHCR evidence blocks until the workflows are rerun for the same accepted SHA. The evidence is copied out of a stopped OCI container and independently re-evaluated before host contact. This does not populate GitHub Code Scanning alerts, and publication is not required by current owner policy. Keep the policy fail-closed; never substitute SARIF from another SHA, run or unverified registry tag.

## Validation boundaries

CI checks the Linux control script syntax and runs mocked production-control tests. The migration and backup/restore validations use disposable Docker databases; they do not contact or alter production. These checks do not prove the configured production host identity, existing production data, live Docker state, or Cloudflare routing and Access policy. The operator must verify those host-specific conditions through the guarded preflight and post-deployment gates when the native Linux target is available.

Issue #119 HTTP/TLS evidence and the production runtime smoke require the configured `VIRKI_PUBLIC_SITE_HOSTNAME`, `VIRKI_PORTAL_HOSTNAME`, and `VIRKI_HUB_HOSTNAME` values. CI reads the three matching GitHub Variables; opt-in evidence commands read the same names from their environment. Missing, malformed, or aliased hosts fail closed without a `biel.dev.br` fallback.

## Private GHCR transport readiness

The owner has provisioned `virki-runtime`, `virki-migrator` and `virki-evidence` as private packages linked to this repository. Bootstrap images are non-deployable. The proposed `main` workflow builds, tests and pushes the actual runtime/migrator images; CodeQL and image-provenance evidence uses `virki-evidence`, not quota-limited Actions artifact uploads. The successful workflow log records each evidence image's immutable digest, bound to SHA/run/kind/platform, and the production gate re-evaluates SARIF and manifests retrieved by that digest. A mutable tag or a passing PR check alone cannot authorize deployment. The native Linux host still needs a protected read-only GHCR credential before private staging; no public Cloudflare cutover is part of this branch. Historical Actions image artifacts were deleted only as specifically approved, and the two most recent Virki rollback image artifacts remain retained.
