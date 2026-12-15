import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

test("database admits owner-bound recovery WebAuthn ceremonies without weakening login or registration", () => {
  const migration = readFileSync(
    new URL("../prisma/migrations/20261109161500_recovery_passkey_challenge/migration.sql", import.meta.url),
    "utf8"
  );
  assert.match(migration, /"ceremony" IN \('REGISTRATION', 'AUTHENTICATION', 'RECOVERY'\)/u);
  assert.match(migration, /"ceremony" = 'REGISTRATION' AND "userId" IS NOT NULL AND "sessionId" IS NOT NULL/u);
  assert.match(migration, /"ceremony" = 'AUTHENTICATION' AND "sessionId" IS NULL/u);
  assert.match(migration, /"ceremony" = 'RECOVERY' AND "userId" IS NOT NULL AND "sessionId" IS NULL AND "proofHash" IS NOT NULL/u);
  assert.doesNotMatch(migration, /DROP TABLE|TRUNCATE|DELETE FROM/u);
});

test("database admits the session-bound ADMIN super elevation WebAuthn ceremony without weakening other ceremonies", () => {
  const migration = readFileSync(
    new URL("../prisma/migrations/20261204150000_admin_super_elevation_passkey_challenge/migration.sql", import.meta.url),
    "utf8"
  );
  assert.match(migration, /"ceremony" IN \('REGISTRATION', 'AUTHENTICATION', 'RECOVERY', 'ADMIN_SUPER_ELEVATION'\)/u);
  assert.match(migration, /"ceremony" = 'REGISTRATION' AND "userId" IS NOT NULL AND "sessionId" IS NOT NULL/u);
  assert.match(migration, /"ceremony" = 'AUTHENTICATION' AND "sessionId" IS NULL/u);
  assert.match(migration, /"ceremony" = 'RECOVERY' AND "userId" IS NOT NULL AND "sessionId" IS NULL AND "proofHash" IS NOT NULL/u);
  assert.match(migration, /"ceremony" = 'ADMIN_SUPER_ELEVATION' AND "userId" IS NOT NULL AND "sessionId" IS NOT NULL AND "proofHash" IS NOT NULL/u);
  assert.doesNotMatch(migration, /DROP TABLE|TRUNCATE|DELETE FROM/u);
});

test("passkey RP migration removes only the default and preserves stored RP IDs", () => {
  const schema = readFileSync(new URL("../prisma/schema.prisma", import.meta.url), "utf8");
  const model = schema.match(/model PasskeyCredential \{([\s\S]*?)\n\}/u)?.[1];
  assert.ok(model, "PasskeyCredential model must remain present");
  assert.match(model, /^\s*rpID\s+String\s*$/mu);

  const migration = readFileSync(
    new URL("../prisma/migrations/20261214140000_passkey_rpid_no_default/migration.sql", import.meta.url),
    "utf8"
  ).trim();
  assert.equal(migration, 'ALTER TABLE "PasskeyCredential" ALTER COLUMN "rpID" DROP DEFAULT;');
});
