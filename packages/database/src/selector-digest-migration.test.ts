import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const schema = readFileSync(new URL("../prisma/schema.prisma", import.meta.url), "utf8");
const migration = readFileSync(
  new URL("../prisma/migrations/20261210190000_pairwise_subjects_and_selector_protection/migration.sql", import.meta.url),
  "utf8"
);

test("pairwise subjects are unique per connection and independent of project grants", () => {
  assert.match(schema, /model OidcPairwiseSubject \{[\s\S]*?userId\s+String[\s\S]*?connectionId\s+String[\s\S]*?subjectHash\s+String[\s\S]*?subjectCiphertext\s+String[\s\S]*?@@unique\(\[userId, connectionId\]\)[\s\S]*?@@unique\(\[connectionId, subjectHash\]\)/u);
  assert.match(schema, /oidcPairwiseSubjects\s+OidcPairwiseSubject\[\]/u);
  assert.match(migration, /CREATE TABLE "OidcPairwiseSubject"/u);
  assert.match(migration, /UNIQUE INDEX "OidcPairwiseSubject_userId_connectionId_key"/u);
  assert.match(migration, /UNIQUE INDEX "OidcPairwiseSubject_connectionId_subjectHash_key"/u);
});

test("persisted request selectors are digested and outbox copies are namespaced digests", () => {
  for (const table of ["DeviceChallenge", "TrustedDevice", "SecurityElevation"]) {
    assert.match(migration, new RegExp(`UPDATE "${table}"[\\s\\S]*?encode\\(digest\\(`, "u"));
  }
  for (const prefix of [
    "admin-elevation",
    "admin-credential-email-recovered",
    "security-ceremony",
    "security-ceremony-email-proof",
    "account-recovery-approved",
    "recovery-new-mail",
  ]) {
    assert.match(migration, new RegExp(`'${prefix}:'[\\s\\S]*?digest`, "u"));
  }
  assert.match(migration, /RENAME COLUMN "ceremonyId" TO "ceremonyIdCiphertext"/u);
  assert.match(migration, /DROP COLUMN "requestKey"/u);
  assert.match(migration, /DROP COLUMN "deviceKey"/u);
  assert.doesNotMatch(migration, /UPDATE "(?:DeviceChallenge|TrustedDevice|SecurityElevation)"[\s\S]*?SET "(?:status|expiresAt|consumedAt)"/u);
  assert.doesNotMatch(migration, /UPDATE "Session"|DROP TABLE "Session"/u);
});

test("pairwise migration leaves the recovery hold index rename to its own migration", () => {
  // Databases on the stacked base already applied the later rename, so this earlier-dated migration must not touch it.
  assert.doesNotMatch(migration, /RecoveryEmailChange_userId_holdUntil/u);
});

test("current schema contains no plaintext device or elevation selector columns", () => {
  assert.match(schema, /ceremonyIdHash\s+String\s+@unique/u);
  assert.match(schema, /ceremonyIdCiphertext\s+String/u);
  assert.match(schema, /deviceKeyHash\s+String\s+@unique/u);
  assert.match(schema, /requestKeyHash\s+String\s+@unique[\s\S]*?model SecurityElevation/u);
  assert.doesNotMatch(schema.match(/model DeviceChallenge \{[\s\S]*?\n\}/u)?.[0] ?? "", /ceremonyId\s+String/u);
  assert.doesNotMatch(schema.match(/model TrustedDevice \{[\s\S]*?\n\}/u)?.[0] ?? "", /deviceKey\s+String/u);
  assert.doesNotMatch(schema.match(/model SecurityElevation \{[\s\S]*?\n\}/u)?.[0] ?? "", /requestKey\s+String(?!Hash)/u);
});
