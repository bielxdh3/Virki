import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { spawnSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";

// The deploy guard fingerprints the recovery outbox before and after the
// committed migrations. This runs the production SQL itself against real
// PostgreSQL, so a migration that rewrites outbox keys cannot drift from it.
const image = "postgres:17-alpine@sha256:b0f9560a2de083e2cc7382e75f808c7381a32852a7ec49117deedb300e552b24";
const migrationsRoot = fileURLToPath(new URL("../packages/database/prisma/migrations/", import.meta.url));
const script = readFileSync(new URL("./production-server.sh", import.meta.url), "utf8").replaceAll("\r\n", "\n");
const rekeyingMigration = "20261210190000_pairwise_subjects_and_selector_protection";
const container = `virki-snapshot-test-${randomBytes(8).toString("hex")}`;
const docker = (args, input) => spawnSync("docker", args, { input, encoding: "utf8", timeout: 180_000 });
const dockerAvailable = docker(["version", "--format", "{{.Server.Os}}"]).stdout?.trim() === "linux";

function snapshotSql(phase) {
  const start = script.indexOf("recovery_snapshot_sql() {");
  const end = script.indexOf("\nrecovery_snapshot() {", start);
  assert.ok(start >= 0 && end > start, "production snapshot function not found");
  const child = spawnSync(process.env.BASH_EXE ?? "bash", ["-s"], {
    input: `set -Eeuo pipefail\n${script.slice(start, end)}\nrecovery_snapshot_sql ${phase}\n`,
    encoding: "utf8",
  });
  assert.equal(child.status, 0, child.stderr);
  return child.stdout;
}

function firstInstallRecoverySql() {
  const start = script.indexOf("verify_empty_first_install_recovery_database() {");
  const end = script.indexOf("\nverify_first_install_recovery_has_no_application_rows() {", start);
  assert.ok(start >= 0 && end > start, "production first-install recovery verifier must exist");
  const recovery = script.slice(start, end);
  const match = recovery.match(/sql=\$\(cat <<'SQL'\n([\s\S]*?)\nSQL\n {2}\)/u);
  assert.ok(match, "production first-install recovery SQL must exist");
  return match[1];
}

function sql(statement, database = "postgres") {
  const child = docker(["exec", "-i", container, "psql", "--no-psqlrc", "-X", "-At", "-v", "ON_ERROR_STOP=1", "-h", "127.0.0.1", "-U", "postgres", "-d", database], statement);
  assert.equal(child.status, 0, child.stderr);
  return child.stdout.trim();
}

const prefixes = [
  "admin-elevation:",
  "admin-credential-email-recovered:",
  "security-ceremony:",
  "security-ceremony-email-proof:",
  "account-recovery-approved:",
  "recovery-new-mail:",
];

test("partial first-install recovery accepts bootstrap roles without AuditLog and rejects unknown roles", { timeout: 600_000 }, async (context) => {
  const recoverySql = firstInstallRecoverySql();
  if (!dockerAvailable) {
    context.skip("needs a Linux Docker engine");
    return;
  }
  context.after(() => docker(["rm", "--force", "--volumes", container]));
  const started = docker(["run", "--detach", "--name", container, "--network", "none", "--env", "POSTGRES_HOST_AUTH_METHOD=trust", image]);
  assert.equal(started.status, 0, started.stderr);
  const deadline = Date.now() + 240_000;
  while (docker(["exec", container, "pg_isready", "-h", "127.0.0.1", "-U", "postgres"]).status !== 0) {
    assert.ok(Date.now() < deadline, "PostgreSQL did not become ready");
    await new Promise((resolve) => setTimeout(resolve, 500));
  }

  sql("CREATE ROLE virki_bootstrap WITH SUPERUSER CREATEDB CREATEROLE; CREATE ROLE virki_runtime; CREATE ROLE virki_migrator; CREATE ROLE virki_audit_maintenance; CREATE ROLE virki_hub; CREATE ROLE virki_issuer; CREATE ROLE virki_session_cleanup;");
  sql("CREATE DATABASE virki;");
  assert.equal(sql("SELECT to_regclass('public.\"AuditLog\"') IS NULL;", "virki"), "t");
  assert.equal(sql("SELECT to_regprocedure('virki_security.enforce_audit_log_timestamp()') IS NULL;", "virki"), "t");
  assert.equal(sql(recoverySql, "virki"), "empty-partial");

  sql("CREATE ROLE virki_unexpected;");
  assert.equal(sql(recoverySql, "virki"), "unexpected-state");
});

test("outbox fingerprint survives the committed key rewrites and still detects tampering", {
  skip: dockerAvailable ? false : "needs a Linux Docker engine",
  timeout: 600_000,
}, async (context) => {
  context.after(() => docker(["rm", "--force", "--volumes", container]));
  const started = docker(["run", "--detach", "--name", container, "--network", "none", "--env", "POSTGRES_HOST_AUTH_METHOD=trust", image]);
  assert.equal(started.status, 0, started.stderr);
  const deadline = Date.now() + 240_000;
  while (docker(["exec", container, "pg_isready", "-h", "127.0.0.1", "-U", "postgres"]).status !== 0) {
    assert.ok(Date.now() < deadline, "PostgreSQL did not become ready");
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  sql("CREATE ROLE virki_audit_maintenance; CREATE ROLE virki_migrator; CREATE ROLE virki_runtime; CREATE ROLE virki_hub NOLOGIN; CREATE ROLE virki_issuer NOLOGIN; CREATE ROLE virki_session_cleanup NOLOGIN;");

  const migrations = readdirSync(migrationsRoot, { withFileTypes: true }).filter((entry) => entry.isDirectory()).map((entry) => entry.name).sort();
  const apply = (names) => names.forEach((name) => sql(readFileSync(`${migrationsRoot}${name}/migration.sql`, "utf8")));
  assert.ok(migrations.includes(rekeyingMigration));
  apply(migrations.filter((name) => name < rekeyingMigration));

  const rows = [...prefixes.map((prefix) => `${prefix}legacy-raw-selector`), "account-invitation:unchanged"];
  sql(rows.map((key, index) => `INSERT INTO "EmailOutboxMessage" ("id", "idempotencyKey", "kind", "recipientEmail", "locale", "payload", "updatedAt")
    VALUES ('message-${index}', '${key}', 'ACCOUNT_RECOVERY', 'fixture@example.invalid', 'pt-BR', '{"ciphertext":"opaque"}'::jsonb, NOW());`).join("\n"));

  const before = sql(snapshotSql("before_migrations"));
  apply(migrations.filter((name) => name >= rekeyingMigration));
  const after = sql(snapshotSql("after_migrations"));

  assert.doesNotMatch(after, /legacy-raw-selector/u, "the migration must have replaced every raw selector");
  assert.equal(after, before, "the deploy guard must accept exactly the committed key rewrite");
  assert.equal(sql(snapshotSql("before_migrations")), after, "a later deploy must not hash already protected keys again");

  sql(`UPDATE "EmailOutboxMessage" SET "idempotencyKey" = 'security-ceremony:tampered' WHERE "id" = 'message-2'`);
  assert.notEqual(sql(snapshotSql("after_migrations")), before, "a different key rewrite must still be detected");
});
