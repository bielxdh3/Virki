import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";

const read = (relative) =>
  readFileSync(fileURLToPath(new URL("../" + relative, import.meta.url)), "utf8").replaceAll("\r\n", "\n");
const override = read("infra/docker-compose.staging-email-worker.yml");
const role = read("infra/postgres-init/11-virki-email-worker-role.sh");
const appRoleSetup = read("infra/postgres-init/10-virki-database-roles.sh");
const prod = read("infra/docker-compose.prod.yml");
const dev = read("infra/docker-compose.yml");
const stage = read("scripts/production-server.sh");
const proof = read("scripts/staging-email-worker-role.disposable.mjs");
const docs = read("docs/security/staging-email-worker-role-20261112.md");
const runbook = read("docs/security/pr118-staging-operator-runbook-20261114.md");
const inventory = read("docs/database-privilege-transition.md");
const worker = read("packages/auth/src/email-worker.ts");
const guard = read("packages/auth/src/email-worker-role.ts");

function serviceEnvironmentFields(yaml, service) {
  const lines = yaml.split("\n");
  const start = lines.indexOf(`  ${service}:`);
  assert.notEqual(start, -1, `missing ${service} service`);
  const endOffset = lines.slice(start + 1).findIndex((line) => /^\x20{2}[a-z][a-z-]*:/u.test(line));
  const body = lines.slice(start + 1, endOffset === -1 ? lines.length : start + 1 + endOffset);
  const environmentIndex = body.indexOf("    environment:");
  assert.notEqual(environmentIndex, -1, `missing ${service} environment`);
  // YAML mapping indentation is fixed in these two deliberately small Compose files.
  const fields = new Map();
  for (const line of body.slice(environmentIndex + 1)) {
    if (/^\x20{4}[^ ]/u.test(line)) break;
    const match = /^\x20{6}([A-Z][A-Z0-9_]+):\x20(.*)$/u.exec(line);
    if (match) {
      assert.equal(fields.has(match[1]), false, `duplicate ${service} environment key ${match[1]}`);
      fields.set(match[1], match[2]);
    }
  }
  return fields;
}

test("staging override requires worker-only URL and never defaults to Hub runtime", () => {
  assert.match(override, /services:\n\x20{2}email-worker:\n(?:\x20{4}#.*\n)*\x20{4}profiles: \["staging-email-worker-manual"\]\n(?:\x20{4}#.*\n)*\x20{4}depends_on: !reset \[\]\n(?:\x20{4}#.*\n)*\x20{4}restart: "no"\n\x20{4}environment:\n/u,
    "manual staging worker must disable dependency startup and auto-restart behind an explicit profile");
  assert.ok(override.includes("DATABASE_URL: $" + "{VIRKI_STAGING_EMAIL_WORKER_DATABASE_URL:?"));
  assert.ok(override.includes("VIRKI_EMAIL_WORKER_SCOPED_ROLE: required"));
  assert.equal(override.split("\n      DATABASE_URL:").length - 1, 2,
    "the manual overlay must separately pin the worker and Hub staging URLs");
  assert.equal(override.includes("$" + "{DATABASE_URL"), false);
  assert.equal(override.includes("VIRKI_RUNTIME_DB_PASSWORD"), false);
  assert.ok(prod.includes("email-worker:"));
  assert.match(prod, /\x20{2}email-worker:\n(?:\x20{4}[^\n]*\n)*\x20{4}restart: unless-stopped\n/u,
    "production worker intentionally has a restart policy; staging must override it");
  assert.ok(prod.includes("DATABASE_URL: $" + "{DATABASE_URL:?"));
  assert.equal((prod + dev + stage).includes("docker-compose.staging-email-worker.yml"), false,
    "normal production commands must not load an unapproved staging override");
  assert.ok(stage.includes("readonly staging_application_services=(public-site hub oidc-issuer session-cleanup)"));
});

test("manual staging worker cannot inherit ordinary SMTP credentials or outbox crypto key", () => {
  const originalEmailKeys = [...serviceEnvironmentFields(prod, "email-worker").keys()].filter((key) =>
    key.startsWith("VIRKI_EMAIL_"));
  const stagingWorker = serviceEnvironmentFields(override, "email-worker");
  for (const key of originalEmailKeys) {
    assert.ok(stagingWorker.has(key), `staging override must replace inherited ${key}`);
  }
  const requiredStageSources = [
    ["VIRKI_EMAIL_OUTBOX_KEY", "VIRKI_STAGING_EMAIL_OUTBOX_KEY"],
    ["VIRKI_EMAIL_SMTP_HOST", "VIRKI_STAGING_EMAIL_SMTP_HOST"],
    ["VIRKI_EMAIL_SMTP_PORT", "VIRKI_STAGING_EMAIL_SMTP_PORT"],
    ["VIRKI_EMAIL_SMTP_SECURE", "VIRKI_STAGING_EMAIL_SMTP_SECURE"],
    ["VIRKI_EMAIL_SMTP_USER", "VIRKI_STAGING_EMAIL_SMTP_USER"],
    ["VIRKI_EMAIL_SMTP_PASSWORD", "VIRKI_STAGING_EMAIL_SMTP_PASSWORD"],
    ["VIRKI_EMAIL_FROM", "VIRKI_STAGING_EMAIL_FROM"],
    ["VIRKI_EMAIL_MIN_SEND_INTERVAL_MS", "VIRKI_STAGING_EMAIL_MIN_SEND_INTERVAL_MS"]
  ];
  for (const [key, source] of requiredStageSources) {
    assert.ok(stagingWorker.get(key)?.startsWith("${" + source + ":?"),
      `${key} needs its own mandatory staging source`);
  }
  assert.equal(stagingWorker.get("VIRKI_EMAIL_TRANSPORT"), "smtp",
    "manual worker must select SMTP explicitly");
  assert.equal(stagingWorker.get("VIRKI_EMAIL_REPLY_TO"), "${VIRKI_STAGING_EMAIL_REPLY_TO:-}",
    "even optional Reply-To cannot inherit the production sender");
  const stagingHub = serviceEnvironmentFields(override, "hub");
  assert.ok(stagingHub.get("VIRKI_EMAIL_OUTBOX_KEY")?.startsWith("${VIRKI_STAGING_EMAIL_OUTBOX_KEY:?"),
    "the Hub must encrypt with the same staging-only outbox key");
  assert.ok(stagingHub.get("DATABASE_URL")?.startsWith("${VIRKI_STAGING_HUB_DATABASE_URL:?"),
    "the Hub must not use an inherited production DATABASE_URL in this manual override");
  assert.equal(stagingHub.get("VIRKI_EMAIL_TRANSPORT"), "smtp");
});

test("manual staging email-worker cannot inherit the production PostgreSQL startup dependency", () => {
  assert.match(override, /name: \$\{VIRKI_STAGING_COMPOSE_PROJECT:\?[^}]+\}/u,
    "manual staging must require an explicitly selected project namespace");
  assert.match(prod, /\x20{2}email-worker:[\s\S]*?\x20{4}depends_on:\n\x20{6}postgres:/u,
    "regression proof must track the real parent worker dependency");
  assert.match(override, /\x20{2}email-worker:\n(?:\x20{4}[^\n]*\n)*?\x20{4}depends_on: !reset \[\]/u,
    "manual worker must not start inherited base postgres/volume during up email-worker");
  assert.match(docs, /no inherited Compose PostgreSQL dependency/u,
    "operator must know the worker requires a separately provisioned staging database");
});

test("postmigration SQL is atomic and limits worker to mail data instead of identity", () => {
  assert.ok(role.includes("requires the committed, migrated Virki schema"));
  assert.ok(role.includes("BEGIN;"));
  assert.ok(role.includes("COMMIT;"));
  assert.ok(role.includes("NOINHERIT PASSWORD :'worker_verifier'"));
  assert.equal(role.includes("PASSWORD :'worker_password'"), false,
    "raw password must not enter ALTER ROLE or server DDL logs");
  assert.ok(role.includes("VIRKI_EMAIL_WORKER_DB_SCRAM_VERIFIER"));
  assert.ok(guard.includes("has_column_privilege"));
  assert.ok(guard.includes("has_function_privilege"));
  assert.ok(worker.includes("if (checkScopedRole) await assertScopedEmailWorkerRole()"));
  assert.ok(worker.includes("processNext: async () =>"),
    "worker must verify effective grants repeatedly, not only on startup");
  assert.ok(role.includes("REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM virki_email_worker"));
  assert.ok(role.includes('GRANT SELECT ON TABLE public."EmailOutboxMessage" TO virki_email_worker'));
  assert.ok(role.includes('GRANT UPDATE ("status", "attemptCount", "availableAt"'));
  assert.ok(role.includes('GRANT SELECT ON TABLE public."EmailDeliveryAttempt" TO virki_email_worker'));
  assert.ok(role.includes('GRANT INSERT ("id", "messageId", "attempt", "status"'));
  assert.ok(role.includes("Staging database exposes excess worker privileges"));
  assert.ok(role.includes("psql --no-psqlrc --no-password --host=/var/run/postgresql --port=5432"),
    "privileged role provisioning must use the approved container's local Unix socket");
  assert.ok(role.includes("unset PGHOSTADDR PGHOST PGPORT PGSERVICE"));
  assert.ok(role.includes("inet_server_addr() IS NOT NULL"));
  assert.ok(role.includes("pg_attribute"),
    "role reconciliation must also examine column grants inherited from PUBLIC");
  assert.ok(role.includes("has_schema_privilege('virki_email_worker', namespace.oid, 'USAGE')"),
    "protected staging schemas must not be reachable by inherited PUBLIC USAGE");
  assert.ok(role.includes("has_function_privilege('virki_email_worker', routine.oid, 'EXECUTE')"),
    "PUBLIC must not grant worker an audit-deleting SECURITY DEFINER capability");
  assert.ok(role.includes("aclexplode(COALESCE(relation.relacl,"));
  assert.ok(role.includes("aclexplode(attribute.attacl)"));
  assert.ok(guard.includes("aclexplode(COALESCE(c.relacl,"));
  assert.ok(guard.includes("aclexplode(a.attacl)"));
  assert.ok(role.includes("has_table_privilege('virki_email_worker', relation.oid, 'MAINTAIN')"));
  assert.ok(guard.includes("has_table_privilege(current_user,c.oid,'MAINTAIN')"));
  assert.equal((prod + dev).includes("11-virki-email-worker-role.sh"), false,
    "the postmigration helper must never be mounted into Docker initdb");
});

test("isolated recovery provisions the worker while disabled service-role credentials stay optional", () => {
  const normalizedRunbook = runbook.replace(/\s+/gu, " ");
  const normalizedInventory = inventory.replace(/\s+/gu, " ");
  assert.ok(role.includes("service_role_password_count"),
    "the worker initializer must distinguish an omitted disabled trio from partial configuration");
  assert.ok(role.includes("${VIRKI_HUB_DB_PASSWORD:-}"));
  assert.ok(role.includes("${VIRKI_ISSUER_DB_PASSWORD:-}"));
  assert.ok(role.includes("${VIRKI_SESSION_CLEANUP_DB_PASSWORD:-}"));
  assert.ok(role.includes("0|3) ;"), "service-role passwords must be absent together or supplied together");
  assert.ok(role.includes("Hub, issuer, and session-cleanup database passwords must be configured together."));
  assert.ok(role.includes("Worker database password must differ from every existing database identity."));
  assert.ok(appRoleSetup.includes("service_role_password_count"));
  assert.ok(appRoleSetup.includes("Dedicated service database passwords must be unique across database roles."),
    "configured service-role passwords retain the existing all-role uniqueness validation");
  assert.ok(role.includes("rolcanlogin"),
    "omitting service-role passwords is valid only when those database logins are disabled");
  assert.ok(role.includes("service roles must be disabled when their passwords are omitted"));
  assert.ok(role.includes('service_role_state" != \'local|0\''),
    "an active service-role login or nonlocal database target must stop isolated provisioning");

  assert.ok(role.includes(': "${VIRKI_EMAIL_WORKER_DB_PASSWORD:?VIRKI_EMAIL_WORKER_DB_PASSWORD is required}"'),
    "the worker's own password remains mandatory");
  assert.ok(role.includes(': "${VIRKI_EMAIL_WORKER_DB_SCRAM_VERIFIER:?Precomputed worker SCRAM verifier is required}"'),
    "the worker's own SCRAM verifier remains mandatory");
  assert.ok(override.includes("DATABASE_URL: $" + "{VIRKI_STAGING_EMAIL_WORKER_DATABASE_URL:?"));
  assert.equal(override.includes("$" + "{DATABASE_URL"), false,
    "staging worker provisioning cannot fall back to the Hub runtime or bootstrap URL");
  assert.ok(docs.includes("optional only as one complete trio"));
  assert.ok(normalizedRunbook.includes("checks the service-role state before provisioning"));
  assert.ok(normalizedRunbook.includes("Worker provisioning always requires its own password, verifier, and"));
  assert.ok(runbook.includes("VIRKI_HUB_DB_PASSWORD=${VIRKI_HUB_DB_PASSWORD:-}"));
  assert.ok(runbook.includes("VIRKI_ISSUER_DB_PASSWORD=${VIRKI_ISSUER_DB_PASSWORD:-}"));
  assert.ok(runbook.includes("VIRKI_SESSION_CLEANUP_DB_PASSWORD=${VIRKI_SESSION_CLEANUP_DB_PASSWORD:-}"));
  assert.ok(runbook.includes("export VIRKI_HUB_DB_PASSWORD VIRKI_ISSUER_DB_PASSWORD VIRKI_SESSION_CLEANUP_DB_PASSWORD"));
  assert.ok(runbook.includes("sh infra/postgres-init/10-virki-database-roles.sh"));
  assert.ok(runbook.includes("sh infra/postgres-init/11-virki-email-worker-role.sh"));
  assert.ok(normalizedInventory.includes("Script 11 verifies the service logins remain disabled before provisioning `virki_email_worker`"));
});

test("disposable SQL proof is opt-in, network-none and cleans verified owned Docker identity", () => {
  assert.ok(proof.includes('VIRKI_STAGING_WORKER_ROLE_PROOF !== "local-disposable-only"'));
  assert.ok(proof.includes("CREATE ROLE virki_hub NOLOGIN;"));
  assert.ok(proof.includes("CREATE ROLE virki_issuer NOLOGIN;"));
  assert.ok(proof.includes("CREATE ROLE virki_session_cleanup NOLOGIN;"));
  for (const passwordName of ["VIRKI_HUB_DB_PASSWORD", "VIRKI_ISSUER_DB_PASSWORD", "VIRKI_SESSION_CLEANUP_DB_PASSWORD"]) {
    assert.equal(proof.includes(`${passwordName}:`), false,
      `the disposable recovery proof must omit ${passwordName} while those roles are disabled`);
  }
  assert.ok(proof.includes("dockerDesktopLinuxEngine"));
  assert.ok(proof.includes('"--network", "none"'));
  assert.ok(proof.includes("virki.worker-role-test.owner"));
  assert.ok(proof.includes("refuse to operate on any container whose ID, image, label or isolation differs"));
  assert.ok(proof.includes("LOCAL_DISPOSABLE_WORKER_ROLE_CLEANUP=PASS"));
  assert.ok(proof.includes('record("CREATE_PENDING")'),
    "record owner intent before an ambiguous Docker create");
  assert.ok(proof.includes("reconcileUnacknowledgedCreate"),
    "resolve only exact UUID-owned resources after ambiguous create");
  assert.ok(proof.includes("requireExactDockerAbsence"),
    "a nonzero inspect by itself must not prove Docker cleanup");
  assert.ok(proof.includes("simulate-post-remove-inspect-error"),
    "prove a daemon inspection error cannot report cleanup PASS");
  assert.equal(proof.includes("assert.notEqual(missing.status, 0"), false,
    "ambiguous Docker inspection failure must never be accepted as resource absence");
  assert.ok(docs.includes("STAGING DELIVERY NO-GO"));
  assert.ok(docs.includes("Brevo provider receipt"));
});
