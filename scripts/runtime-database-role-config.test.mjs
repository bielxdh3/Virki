import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import {
  LEGACY_RUNTIME_DATABASE_WARNING,
  RuntimeDatabaseRoleConfigurationError,
  parseProtectedEnvironmentFile,
  resolveRuntimeDatabaseRoleConfiguration
} from "./lib/runtime-database-role-config.mjs";

function databaseUrl(role, password) {
  const url = new URL("postgresql://placeholder@postgres:5432/virki");
  url.username = role;
  url.password = password;
  url.searchParams.set("schema", "public");
  return url.toString();
}

const base = {
  POSTGRES_DB: "virki",
  POSTGRES_PASSWORD: "1".repeat(64),
  VIRKI_RUNTIME_DB_PASSWORD: "2".repeat(64),
  VIRKI_MIGRATOR_DB_PASSWORD: "3".repeat(64),
  VIRKI_AUDIT_MAINTENANCE_DB_PASSWORD: "4".repeat(64),
  VIRKI_EMAIL_WORKER_DB_PASSWORD: "5".repeat(64),
  DATABASE_URL: databaseUrl("virki_runtime", "2".repeat(64))
};

function dedicatedConfiguration() {
  const passwords = {
    VIRKI_HUB_DB_PASSWORD: "6".repeat(64),
    VIRKI_ISSUER_DB_PASSWORD: "7".repeat(64),
    VIRKI_SESSION_CLEANUP_DB_PASSWORD: "8".repeat(64)
  };
  return {
    ...base,
    ...passwords,
    HUB_DATABASE_URL: databaseUrl("virki_hub", passwords.VIRKI_HUB_DB_PASSWORD),
    ISSUER_DATABASE_URL: databaseUrl("virki_issuer", passwords.VIRKI_ISSUER_DB_PASSWORD),
    SESSION_CLEANUP_DATABASE_URL: databaseUrl("virki_session_cleanup", passwords.VIRKI_SESSION_CLEANUP_DB_PASSWORD)
  };
}

test("missing dedicated values selects the legacy URL and emits a secret-free warning", () => {
  const result = resolveRuntimeDatabaseRoleConfiguration(base);
  assert.equal(result.mode, "legacy");
  assert.equal(result.warning, LEGACY_RUNTIME_DATABASE_WARNING);
  assert.deepEqual(Object.values(result.urls), Array(3).fill(base.DATABASE_URL));
  assert.equal(result.warning.includes(base.VIRKI_RUNTIME_DB_PASSWORD), false);
});

test("protected environment parsing keeps the legacy URL for an all-legacy deployment", () => {
  const legacyUrl = base.DATABASE_URL;
  const env = parseProtectedEnvironmentFile(`POSTGRES_DB=virki\nDATABASE_URL=${legacyUrl}\n`);
  assert.equal(resolveRuntimeDatabaseRoleConfiguration(env).urls.hub, legacyUrl);
});

test("complete dedicated URLs select matching service roles", () => {
  const env = dedicatedConfiguration();
  const result = resolveRuntimeDatabaseRoleConfiguration(env);
  assert.equal(result.mode, "dedicated");
  assert.equal(result.warning, null);
  assert.deepEqual(Object.keys(result.urls), ["hub", "issuer", "sessionCleanup"]);
  assert.equal(result.urls.hub, env.HUB_DATABASE_URL);
  assert.equal(result.urls.issuer, env.ISSUER_DATABASE_URL);
  assert.equal(result.urls.sessionCleanup, env.SESSION_CLEANUP_DATABASE_URL);
});

test("partial dedicated values fail before deployment", () => {
  const env = { ...base, VIRKI_HUB_DB_PASSWORD: "6".repeat(64) };
  assert.throws(() => resolveRuntimeDatabaseRoleConfiguration(env),
    (error) => error instanceof RuntimeDatabaseRoleConfigurationError && error.code === "INCOMPLETE");
});

test("malformed, mismatched, or duplicate dedicated credentials fail closed without echoing values", () => {
  const valid = dedicatedConfiguration();
  const cases = [
    { ...valid, VIRKI_ISSUER_DB_PASSWORD: "not-a-password" },
    { ...valid, ISSUER_DATABASE_URL: valid.HUB_DATABASE_URL },
    { ...valid, SESSION_CLEANUP_DATABASE_URL: valid.SESSION_CLEANUP_DATABASE_URL.replace("@postgres:", "@external:") },
    { ...valid, VIRKI_SESSION_CLEANUP_DB_PASSWORD: valid.VIRKI_RUNTIME_DB_PASSWORD }
  ];
  for (const env of cases) {
    assert.throws(() => resolveRuntimeDatabaseRoleConfiguration(env), (error) => {
      assert.equal(error instanceof RuntimeDatabaseRoleConfigurationError, true);
      assert.equal(error.message.includes(env.VIRKI_HUB_DB_PASSWORD), false);
      assert.equal(error.message.includes(env.VIRKI_ISSUER_DB_PASSWORD), false);
      return true;
    });
  }
});

test("protected environment parsing rejects duplicate dedicated keys without printing the value", () => {
  const secret = "9".repeat(64);
  assert.throws(() => parseProtectedEnvironmentFile(`VIRKI_HUB_DB_PASSWORD=${secret}\nVIRKI_HUB_DB_PASSWORD=${secret}\n`),
    (error) => error instanceof RuntimeDatabaseRoleConfigurationError && !error.message.includes(secret));
});

test("Google federation keeps account data Hub-only and lets issuer cleanup inspect only attempt expiry", () => {
  const migration = readFileSync(new URL("../packages/database/prisma/migrations/20261218192300_google_federated_login/migration.sql", import.meta.url), "utf8");
  assert.match(migration, /GRANT USAGE ON TYPE public\."GoogleOidcAttemptIntent" TO virki_hub/u);
  assert.match(migration, /GRANT SELECT, INSERT ON TABLE public\."FederatedIdentity" TO virki_hub/u);
  assert.match(migration, /REVOKE UPDATE, DELETE ON TABLE public\."FederatedIdentity" FROM virki_hub/u);
  assert.match(migration, /GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public\."GoogleOidcAttempt" TO virki_hub/u);
  assert.match(migration, /GRANT SELECT \("expiresAt"\), DELETE ON TABLE public\."GoogleOidcAttempt" TO virki_issuer/u);
  assert.doesNotMatch(migration, /GRANT SELECT ON TABLE public\."GoogleOidcAttempt" TO virki_issuer/u);
  assert.doesNotMatch(migration, /GRANT SELECT[^;]+"FederatedIdentity"[^;]+virki_issuer/u);
});

test("Google identity unlink grants only the Hub and runtime DELETE access it requires", () => {
  const migration = readFileSync(new URL("../packages/database/prisma/migrations/20261223110000_google_identity_unlink_privilege/migration.sql", import.meta.url), "utf8");
  assert.match(migration, /GRANT DELETE ON TABLE public\."FederatedIdentity" TO virki_hub, virki_runtime/u);
  assert.doesNotMatch(migration, /GRANT [^;]*UPDATE[^;]*FederatedIdentity/u);
  assert.doesNotMatch(migration, /FederatedIdentity[^;]+virki_issuer/u);
});
