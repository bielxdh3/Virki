import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { cp, mkdtemp, mkdir, readFile, readdir, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { PrismaClient } from "@prisma/client";
import { backfillLegacyLoginCeremonySelectors } from "@virki/auth/security";
import { decryptLoginCeremonySelector } from "@virki/auth/selector-storage";
import {
  LocalBackupDocker, assertLocalMigrationEnvironment, createBackupOwnerEvidence, finalizeBackupValidationArtifacts,
} from "./lib/backup-validation-docker.mjs";

const repositoryRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const migrationsRoot = path.join(repositoryRoot, "packages", "database", "prisma", "migrations");
const baselineName = "0_init";
const transitionName = "20260922090000_total_identity_security_rebaseline";
const recoveryProofMigrationName = "20261210170000_recovery_proof_and_email_hold";
const selectorProtectionMigrationName = "20261210190000_pairwise_subjects_and_selector_protection";
const selectorProtectionKey = Buffer.alloc(32, 0x42).toString("hex");
const legacyCeremonySelectors = {
  "validation-challenge-consumed": "validation-ceremony-consumed",
  "validation-challenge-pending": "validation-ceremony-pending",
  "validation-challenge-verified": "validation-ceremony-verified",
};
const legacyOutboxSelectors = {
  "validation-outbox-elevation": "admin-elevation:elevation-selector-fixture",
  "validation-outbox-recovered-admin": "admin-credential-email-recovered:admin-recovery-selector-fixture",
  "validation-outbox-ceremony": "security-ceremony:validation-ceremony-pending",
  "validation-outbox-email-proof": "security-ceremony-email-proof:email-proof-selector-fixture",
  "validation-outbox-approved-recovery": "account-recovery-approved:approved-recovery-selector-fixture",
  "validation-outbox-new-mail": "recovery-new-mail:validation-request-id:new-mail-selector-fixture",
};
const databaseName = "virki_migration_validation";
const databaseUser = "virki_validation";
const databasePassword = randomBytes(32).toString("hex");
let docker;
let temporaryDirectory;
let ownerEvidenceDirectory;
let client;
let validationError;

try {
  assertLocalMigrationEnvironment();
  const migrationDirectories = (await readdir(migrationsRoot, { withFileTypes: true }))
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name)
    .sort();
  const baselinePlan = migrationDirectories[0] === baselineName && !migrationDirectories.includes(transitionName);
  const transitionPlan = migrationDirectories.includes(transitionName);
  assert.ok(baselinePlan || transitionPlan, "Expected the clean baseline with forward migrations or the production transition plan.");
  const legacyDirectories = transitionPlan ? migrationDirectories.filter((name) => name !== transitionName) : [];
  if (transitionPlan) assert.equal(legacyDirectories.length, 14, "Expected the production's fourteen applied migrations before transition.");
  const additiveDirectories = baselinePlan ? migrationDirectories.filter((name) => name !== baselineName) : [];
  if (baselinePlan) assert.ok(additiveDirectories.includes(recoveryProofMigrationName), "Expected the recovery-proof and email-hold migration in the additive plan.");

  temporaryDirectory = await mkdtemp(path.join(os.tmpdir(), "virki-migration-validation-"));
  const dockerConfigDirectory = path.join(temporaryDirectory, "docker-config");
  await mkdir(dockerConfigDirectory, { recursive: true });
  docker = new LocalBackupDocker({ configDirectory: dockerConfigDirectory, fixture: "prisma-migration" });
  docker.engine();
  ownerEvidenceDirectory = await createBackupOwnerEvidence(docker);
  docker.start({ database: databaseName, user: databaseUser, password: databasePassword });
  await waitForDatabase();
  const port = docker.port();
  const databaseUrl = buildDatabaseUrl(port);

  runSql("CREATE ROLE virki_runtime NOLOGIN; CREATE ROLE virki_migrator NOLOGIN; CREATE ROLE virki_audit_maintenance NOLOGIN; CREATE ROLE virki_hub NOLOGIN; CREATE ROLE virki_issuer NOLOGIN; CREATE ROLE virki_session_cleanup NOLOGIN;");

  const temporaryPrismaDirectory = path.join(temporaryDirectory, "prisma");
  const temporaryMigrationsDirectory = path.join(temporaryPrismaDirectory, "migrations");
  await mkdir(temporaryMigrationsDirectory, { recursive: true });
  await writeFile(path.join(temporaryPrismaDirectory, "schema.prisma"), await readFile(path.join(repositoryRoot, "packages", "database", "prisma", "schema.prisma")));
  await cp(path.join(migrationsRoot, "migration_lock.toml"), path.join(temporaryMigrationsDirectory, "migration_lock.toml"));
  for (const migration of baselinePlan ? [baselineName] : legacyDirectories) {
    await cp(path.join(migrationsRoot, migration), path.join(temporaryMigrationsDirectory, migration), { recursive: true });
  }

  const schemaPath = path.join(temporaryPrismaDirectory, "schema.prisma");
  if (baselinePlan) {
    await deployMigrations(schemaPath, databaseUrl);
    assert.equal(runSql("SELECT count(*)::text || '|' || count(*) FILTER (WHERE \"finished_at\" IS NULL AND \"rolled_back_at\" IS NULL)::text || '|' || count(*) FILTER (WHERE \"rolled_back_at\" IS NOT NULL)::text || '|' || count(*) FILTER (WHERE \"migration_name\" = '0_init')::text FROM \"_prisma_migrations\""), "1|0|0|1", "Expected the clean baseline to be applied first to a fresh database.");
    if (additiveDirectories.length > 0) {
      client = new PrismaClient({ datasources: { db: { url: databaseUrl } } });
      await client.$connect();
      runSql(seedRecoveryOutbox());
      runSql(seedLegacyAccountRecoveryFixtures());
      runSql(seedLegacyDeviceChallengeFixtures());
      const recoveryBefore = await readRecoveryOutboxState();
      assert.equal(recoveryBefore.length, 1);
      assert.match(recoveryBefore[0].idempotencyKey, /^account-recovery:[A-Za-z0-9_-]{32}$/u, "Expected a legacy recovery outbox key that the migration must rewrite.");

      const earlierAdditiveDirectories = additiveDirectories.filter((name) => name < recoveryProofMigrationName);
      const recoveryAndLaterDirectories = additiveDirectories.filter((name) => name >= recoveryProofMigrationName);
      assert.ok(recoveryAndLaterDirectories.includes(selectorProtectionMigrationName), "Expected the pairwise-subject and selector-protection migration in the additive plan.");
      for (const migration of earlierAdditiveDirectories) {
        await cp(path.join(migrationsRoot, migration), path.join(temporaryMigrationsDirectory, migration), { recursive: true });
      }
      await deployMigrations(schemaPath, databaseUrl);
      runSql(seedMigrationTransformFixtures());
      assert.equal(await client.deviceChallenge.count(), 3, "Expected every challenge fixture to exist before the recovery and selector migrations.");
      assert.equal(await client.accountRecoveryRequest.count(), 3, "Expected legacy recovery requests before the proof and email-hold migration.");
      runSql(seedRecoveryProofPolicyFixtures());
      assert.equal(await client.accountRecoveryRequest.count(), 6, "Expected legacy and focused recovery policy fixtures before the proof migration.");
      const priorToSelectorProtection = recoveryAndLaterDirectories.filter((name) => name < selectorProtectionMigrationName);
      const selectorProtectionAndLater = recoveryAndLaterDirectories.filter((name) => name >= selectorProtectionMigrationName);
      for (const migration of priorToSelectorProtection) {
        await cp(path.join(migrationsRoot, migration), path.join(temporaryMigrationsDirectory, migration), { recursive: true });
      }
      await deployMigrations(schemaPath, databaseUrl);
      const beforeSelectorProtection = await readSelectorProtectionState();
      const beforeSelectorOutbox = await readSelectorOutboxState();
      assert.equal(beforeSelectorOutbox.length, Object.keys(legacyOutboxSelectors).length, "Expected all legacy opaque outbox selectors before digest migration.");
      for (const migration of selectorProtectionAndLater) {
        await cp(path.join(migrationsRoot, migration), path.join(temporaryMigrationsDirectory, migration), { recursive: true });
      }
      await deployMigrations(schemaPath, databaseUrl);
      await backfillLegacyLoginCeremonySelectors(client, { VIRKI_OIDC_ADAPTER_KEY: selectorProtectionKey });
      assert.equal(await backfillLegacyLoginCeremonySelectors(client, { VIRKI_OIDC_ADAPTER_KEY: selectorProtectionKey }), 0, "Selector backfill must be idempotent after legacy ciphertext is stored.");
      assert.equal(runSql("SELECT count(*)::text || '|' || count(*) FILTER (WHERE \"finished_at\" IS NOT NULL AND \"rolled_back_at\" IS NULL)::text || '|' || count(*) FILTER (WHERE \"finished_at\" IS NULL AND \"rolled_back_at\" IS NULL)::text || '|' || count(*) FILTER (WHERE \"rolled_back_at\" IS NOT NULL)::text FROM \"_prisma_migrations\""), `${migrationDirectories.length}|${migrationDirectories.length}|0|0`, "Expected every committed additive migration to apply once without rewriting migration history.");
      const recoveryAfter = await readRecoveryOutboxState();
      assert.deepEqual(recoveryAfter, recoveryBefore.map((message) => ({
        ...message,
        idempotencyKey: `account-recovery-migrated:${message.id}`,
      })), "Additive migrations must rewrite legacy recovery keys and preserve all other message and delivery-attempt fields.");
      const afterSelectorProtection = await readSelectorProtectionState();
      assert.deepEqual(afterSelectorProtection, beforeSelectorProtection, "Selector migration and backfill must preserve challenge, device, elevation status and expiry fields.");
      assert.equal(afterSelectorProtection.sessions.length, 1, "The unbound legacy session must remain available until its natural expiry.");
      assert.equal(afterSelectorProtection.sessions[0].revokedAt, null, "Selector migration must not revoke an unbound session.");
      assert.equal(afterSelectorProtection.sessions[0].expiresAt.toISOString(), "2030-01-02T03:04:05.000Z");
      await verifySelectorProtection(beforeSelectorOutbox);
      await verifyMigrationTransformations();
    } else {
      assert.equal(runSql("SELECT count(*)::text || '|' || count(*) FILTER (WHERE \"finished_at\" IS NOT NULL AND \"rolled_back_at\" IS NULL)::text || '|' || count(*) FILTER (WHERE \"finished_at\" IS NULL AND \"rolled_back_at\" IS NULL)::text || '|' || count(*) FILTER (WHERE \"rolled_back_at\" IS NOT NULL)::text FROM \"_prisma_migrations\""), `${migrationDirectories.length}|${migrationDirectories.length}|0|0`, "Expected all committed migrations to apply to a fresh database.");
    }
    if (!client) {
      client = new PrismaClient({ datasources: { db: { url: databaseUrl } } });
      await client.$connect();
    }
    await verifyRemovedProductSchema();
    await verifyCurrentSchema(schemaPath, databaseUrl);
    await verifyMigrationStatus(schemaPath, databaseUrl);
  } else {
    await deployMigrations(schemaPath, databaseUrl);
    assert.equal(runSql("SELECT count(*) FROM \"_prisma_migrations\" WHERE \"finished_at\" IS NOT NULL AND \"rolled_back_at\" IS NULL"), "14");
    runSql(seedLegacyIdentity());

    await cp(path.join(migrationsRoot, transitionName), path.join(temporaryMigrationsDirectory, transitionName), { recursive: true });
    await deployMigrations(schemaPath, databaseUrl);
    assert.equal(runSql("SELECT count(*) FROM \"_prisma_migrations\" WHERE \"finished_at\" IS NOT NULL AND \"rolled_back_at\" IS NULL"), "15");

    client = new PrismaClient({ datasources: { db: { url: databaseUrl } } });
    await client.$connect();
    await verifyPreservedIdentity();
    await verifyRemovedProductSchema();
    await verifyMigrationStatus(schemaPath, databaseUrl);
  }
} catch (error) {
  validationError = error;
}

const cleanupErrors = [];
try {
  await client?.$disconnect();
} catch (error) {
  cleanupErrors.push(error);
}
cleanupErrors.push(...await finalizeBackupValidationArtifacts({ docker, temporaryDirectory, ownerEvidenceDirectory }));
if (validationError && cleanupErrors.length > 0) {
  throw new AggregateError([validationError, ...cleanupErrors], "Migration validation failed and cleanup also failed; both errors are preserved.");
}
if (validationError) throw validationError;
if (cleanupErrors.length === 1) throw cleanupErrors[0];
if (cleanupErrors.length > 1) throw new AggregateError(cleanupErrors, "Disposable migration validation cleanup failed.");

async function verifyPreservedIdentity() {
  const admin = await client.user.findUnique({ where: { id: "validation-admin" } });
  const user = await client.user.findUnique({ where: { id: "validation-user" } });
  assert.equal(admin?.role, "ADMIN");
  assert.equal(admin?.passwordHash, "legacy-password-hash-admin");
  assert.equal(admin?.secondFactorMethod, "TOTP");
  assert.equal(user?.role, "USER");
  assert.equal(user?.passwordHash, "legacy-password-hash-user");

  const factor = await client.totpFactor.findUnique({ where: { userId: "validation-admin" } });
  assert.equal(factor?.secretCiphertext, "legacy-encrypted-totp-secret");
  assert.equal(factor?.status, "ACTIVE");
  assert.equal(await client.recoveryCode.count({ where: { userId: "validation-admin" } }), 1);
  assert.equal(await client.administrativeCredential.count({ where: { userId: "validation-admin" } }), 1);
  assert.equal(await client.administrativeRecoveryCode.count({ where: { userId: "validation-admin" } }), 1);

  const session = await client.session.findUnique({ where: { id: "validation-session" } });
  assert.ok(session?.revokedAt instanceof Date);
  assert.equal(await client.deviceChallenge.count(), 0);
  const trustedDevice = await client.trustedDevice.findUnique({ where: { id: "validation-device" } });
  assert.equal(trustedDevice?.status, "REVOKED");
  assert.equal(trustedDevice?.rememberedUntil, null);
  const elevation = await client.securityElevation.findUnique({ where: { id: "validation-elevation" } });
  assert.equal(elevation?.status, "REVOKED");

  assert.equal(await client.auditLog.count({ where: { eventType: "AUTH_LOGIN_SUCCESS" } }), 1);
  assert.equal(await client.auditLog.count({ where: { eventType: "MODULE_ACCESS_GRANTED" } }), 0);
  assert.equal(await client.emailOutboxMessage.count({ where: { id: "validation-auth-email" } }), 1);
  assert.equal(await client.emailOutboxMessage.count({ where: { id: "validation-legacy-email" } }), 0);
  assert.equal(await client.emailDeliveryAttempt.count({ where: { messageId: "validation-legacy-email" } }), 0);
}

async function readRecoveryOutboxState() {
  return client.emailOutboxMessage.findMany({
    where: { id: "validation-account-recovery-email" },
    orderBy: { id: "asc" },
    select: {
      id: true,
      idempotencyKey: true,
      kind: true,
      recipientEmail: true,
      locale: true,
      payload: true,
      status: true,
      attemptCount: true,
      availableAt: true,
      sentAt: true,
      terminalFailedAt: true,
      createdAt: true,
      updatedAt: true,
      deliveryAttempts: {
        orderBy: { attempt: "asc" },
        select: { id: true, attempt: true, status: true, errorCode: true, attemptedAt: true },
      },
    },
  });
}

async function readSelectorProtectionState() {
  const [challenges, devices, elevations, sessions] = await Promise.all([
    client.$queryRaw`
      SELECT "id", "status"::text AS "status", "expiresAt", "consumedAt"
      FROM "DeviceChallenge"
      WHERE "id" IN ('validation-challenge-consumed', 'validation-challenge-pending', 'validation-challenge-verified')
      ORDER BY "id"
    `,
    client.$queryRaw`
      SELECT "id", "status"::text AS "status", "deviceIdHash", "rememberedUntil", "strongVerifiedAt", "revokedAt", "lastSeenAt"
      FROM "TrustedDevice" WHERE "id" = 'validation-trusted-device'
    `,
    client.$queryRaw`
      SELECT "id", "status"::text AS "status", "expiresAt", "activatedAt", "revokedAt", "consumedAt"
      FROM "SecurityElevation" WHERE "id" = 'validation-elevation-orphan-session'
    `,
    client.$queryRaw`
      SELECT "id", "tokenHash", "deviceIdHash", "expiresAt", "revokedAt", "updatedAt"
      FROM "Session" WHERE "id" = 'validation-unbound-session'
    `,
  ]);
  return { challenges, devices, elevations, sessions };
}

async function readSelectorOutboxState() {
  return client.emailOutboxMessage.findMany({
    where: { id: { in: Object.keys(legacyOutboxSelectors) } },
    orderBy: { id: "asc" },
    select: {
      id: true,
      idempotencyKey: true,
      status: true,
      attemptCount: true,
      availableAt: true,
      sentAt: true,
      terminalFailedAt: true,
      processingLeaseExpiresAt: true,
      createdAt: true,
      updatedAt: true,
      deliveryAttempts: { orderBy: { attempt: "asc" }, select: { id: true, attempt: true, status: true, errorCode: true, attemptedAt: true } },
    },
  });
}

async function verifySelectorProtection(beforeOutbox) {
  const challenges = await client.deviceChallenge.findMany({
    where: { id: { in: Object.keys(legacyCeremonySelectors) } },
    orderBy: { id: "asc" },
    select: { id: true, ceremonyIdHash: true, ceremonyIdCiphertext: true },
  });
  assert.equal(challenges.length, Object.keys(legacyCeremonySelectors).length, "Selector backfill must preserve every legacy login ceremony.");
  for (const challenge of challenges) {
    const expected = legacyCeremonySelectors[challenge.id];
    assert.equal(challenge.ceremonyIdHash, sha256(expected), "Login selectors must be indexed by a one-way digest.");
    assert.match(challenge.ceremonyIdCiphertext, /^v1\./u, "Legacy login selectors must be encrypted before serving.");
    assert.equal(decryptLoginCeremonySelector(challenge.ceremonyIdCiphertext, challenge.ceremonyIdHash, { VIRKI_OIDC_ADAPTER_KEY: selectorProtectionKey }), expected,
      "Backfill must preserve the original selector for equality lookup and same-challenge retries.");
  }

  const trustedDevice = await client.trustedDevice.findUniqueOrThrow({ where: { id: "validation-trusted-device" }, select: { deviceKeyHash: true } });
  assert.equal(trustedDevice.deviceKeyHash, sha256("validation-device-key-fixture"), "Trusted-device selectors must be digest-only.");
  const elevation = await client.securityElevation.findUniqueOrThrow({ where: { id: "validation-elevation-orphan-session" }, select: { requestKeyHash: true } });
  assert.equal(elevation.requestKeyHash, sha256("validation-orphan-elevation-key"), "Security elevation selectors must be digest-only.");

  const afterOutbox = await readSelectorOutboxState();
  const expectedOutbox = beforeOutbox.map((message) => {
    const legacyKey = legacyOutboxSelectors[message.id];
    const prefix = legacyKey.slice(0, legacyKey.indexOf(":") + 1);
    const suffix = legacyKey.slice(prefix.length);
    return { ...message, idempotencyKey: `${prefix}${sha256(suffix)}` };
  });
  assert.deepEqual(afterOutbox, expectedOutbox, "Outbox selectors must be hashed while every delivery and retry field is preserved.");
}

async function verifyMigrationTransformations() {
  const challenges = await client.deviceChallenge.findMany({
    where: { id: { in: ["validation-challenge-pending", "validation-challenge-verified", "validation-challenge-consumed"] } },
    orderBy: { id: "asc" },
    select: { id: true, status: true, consumedAt: true },
  });
  assert.equal(await client.deviceChallenge.count(), 3, "Migration must preserve all device challenge rows.");
  assert.deepEqual(challenges.map(({ id, status }) => ({ id, status })), [
    { id: "validation-challenge-consumed", status: "VERIFIED" },
    { id: "validation-challenge-pending", status: "REVOKED" },
    { id: "validation-challenge-verified", status: "REVOKED" },
  ], "Migration must revoke only unconsumed pending or verified device challenges.");
  assert.ok(challenges.find(({ id }) => id === "validation-challenge-consumed")?.consumedAt instanceof Date);

  const requestKeys = {
    "validation-recovery-normalized": "recovery-key-normalized-fixture",
    "validation-recovery-fallback": "recovery-key-fallback-fixture",
    "validation-recovery-email-only": "email-only-recovery-key-fixture",
    "validation-recovery-email-admin": "email-admin-recovery-key-fixture",
    "validation-recovery-no-proof": "no-proof-recovery-key-fixture",
    "validation-reviewed-recovery": "reviewed-recovery-key-fixture",
  };
  const recoveryRequests = await client.accountRecoveryRequest.findMany({
    where: { id: { in: Object.keys(requestKeys) } },
    orderBy: { id: "asc" },
    select: {
      id: true,
      requestKeyHash: true,
      emailAddressHash: true,
      userId: true,
      status: true,
      purpose: true,
      recoveryProofs: true,
      recoveryAdminReview: true,
      expiresAt: true,
      user: { select: { email: true, emailNormalized: true } },
    },
  });
  assert.equal(await client.accountRecoveryRequest.count(), 6, "Migration must preserve every account recovery request row.");
  assert.deepEqual(recoveryRequests.map(({ id, status, purpose, recoveryProofs, recoveryAdminReview, expiresAt }) => ({
    id, status, purpose, recoveryProofs, recoveryAdminReview, expiresAt: expiresAt.toISOString()
  })), [
    { id: "validation-recovery-email-admin", status: "EXPIRED", purpose: "RECOVERY", recoveryProofs: ["EMAIL"], recoveryAdminReview: true, expiresAt: "2030-01-02T03:04:05.000Z" },
    { id: "validation-recovery-email-only", status: "EXPIRED", purpose: "RECOVERY", recoveryProofs: ["EMAIL"], recoveryAdminReview: false, expiresAt: "2030-01-02T03:04:05.000Z" },
    { id: "validation-recovery-fallback", status: "APPROVED", purpose: "RECOVERY", recoveryProofs: ["RECOVERY_CODE"], recoveryAdminReview: false, expiresAt: "2030-01-02T03:04:05.000Z" },
    { id: "validation-recovery-no-proof", status: "EXPIRED", purpose: "RECOVERY", recoveryProofs: [], recoveryAdminReview: false, expiresAt: "2030-01-02T03:04:05.000Z" },
    { id: "validation-recovery-normalized", status: "PENDING", purpose: "RECOVERY", recoveryProofs: ["RECOVERY_CODE"], recoveryAdminReview: false, expiresAt: "2030-01-02T03:04:05.000Z" },
    { id: "validation-reviewed-recovery", status: "APPROVED", purpose: "INVITATION", recoveryProofs: [], recoveryAdminReview: true, expiresAt: "2030-01-02T03:04:05.000Z" },
  ], "Migration must expire only requests without an independent recovery proof while preserving purpose, status and expiry on eligible requests.");
  for (const request of recoveryRequests) {
    assert.equal(request.requestKeyHash, sha256(requestKeys[request.id]), "Migration must hash each recovery request key without changing its row identity.");
    const email = request.user.emailNormalized ?? request.user.email;
    assert.equal(request.emailAddressHash, sha256(email.trim().toLowerCase()), "Migration must hash the email belonging to the linked recovery request user.");
  }

  await verifyUnresolvedLegacyStateFixtures();
}

async function verifyUnresolvedLegacyStateFixtures() {
  const users = await client.user.findMany({
    where: { id: { in: ["validation-email-null", "validation-email-case-upper", "validation-email-case-lower", "validation-email-unicode", "validation-account-diverged-active", "validation-account-diverged-inactive"] } },
    orderBy: { id: "asc" },
    select: { id: true, email: true, emailNormalized: true, isActive: true, accountStatus: true },
  });
  assert.deepEqual(users, [
    { id: "validation-account-diverged-active", email: "active-flag@fixture.invalid", emailNormalized: "active-flag@fixture.invalid", isActive: true, accountStatus: "INACTIVE" },
    { id: "validation-account-diverged-inactive", email: "inactive-flag@fixture.invalid", emailNormalized: "inactive-flag@fixture.invalid", isActive: false, accountStatus: "ACTIVE" },
    { id: "validation-email-case-lower", email: "case@fixture.invalid", emailNormalized: "case@fixture.invalid", isActive: true, accountStatus: "ACTIVE" },
    { id: "validation-email-case-upper", email: "Case@fixture.invalid", emailNormalized: "Case@fixture.invalid", isActive: true, accountStatus: "ACTIVE" },
    { id: "validation-email-null", email: "Nullable@fixture.invalid", emailNormalized: null, isActive: true, accountStatus: "ACTIVE" },
    { id: "validation-email-unicode", email: "İndex@fixture.invalid", emailNormalized: "i̇ndex@fixture.invalid", isActive: true, accountStatus: "ACTIVE" },
  ], "Migration must preserve legacy nullable/case/Unicode email values and divergent account-state flags pending a canonical repair rule.");

  const orphanedElevation = await client.securityElevation.findUnique({
    where: { id: "validation-elevation-orphan-session" },
    select: { sessionId: true, status: true, user: { select: { id: true } } },
  });
  assert.deepEqual(orphanedElevation, {
    sessionId: "validation-missing-session",
    status: "ACTIVE",
    user: { id: "validation-recovery-normalized-user" },
  }, "Migrations must preserve an orphaned session reference without guessing whether the legacy row should be deleted or revoked.");
  assert.equal(await client.session.count({ where: { id: "validation-missing-session" } }), 0);

  const stalledMessage = await client.emailOutboxMessage.findUnique({
    where: { id: "validation-stalled-email" },
    select: {
      status: true,
      attemptCount: true,
      updatedAt: true,
      processingLeaseExpiresAt: true,
      deliveryAttempts: { orderBy: { attempt: "asc" }, select: { attempt: true, status: true } },
    },
  });
  assert.equal(stalledMessage?.status, "PROCESSING");
  assert.equal(stalledMessage?.attemptCount, 2);
  assert.equal(stalledMessage?.processingLeaseExpiresAt?.getTime(), stalledMessage?.updatedAt.getTime(), "The processing lease migration uses updatedAt to seed existing PROCESSING rows.");
  assert.deepEqual(stalledMessage?.deliveryAttempts, [
    { attempt: 1, status: "FAILED" },
    { attempt: 2, status: "FAILED" },
  ], "Migration must preserve bounded retry history for a stalled message.");

  const orphanedGrantor = await client.userProjectGrant.findUnique({
    where: { id: "validation-orphan-grantor" },
    select: { grantedByUserId: true, revokedAt: true },
  });
  assert.equal(orphanedGrantor?.grantedByUserId, "validation-missing-grantor", "Migration must not invent a grantor or erase an unreferenced grantor value.");

  const reviewedRecovery = await client.accountRecoveryRequest.findUnique({
    where: { id: "validation-reviewed-recovery" },
    select: { reviewedByUserId: true, reviewedByUser: { select: { id: true } } },
  });
  assert.deepEqual(reviewedRecovery, {
    reviewedByUserId: "validation-recovery-normalized-user",
    reviewedByUser: { id: "validation-recovery-normalized-user" },
  }, "Migration must preserve the reviewer relation attached to an approved recovery request.");
}

function sha256(value) {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

async function verifyRemovedProductSchema() {
  const rows = await client.$queryRaw`
    SELECT
      to_regclass('"AccountApplication"') IS NULL AS intake_removed,
      to_regclass('"IntakePublicModuleCatalog"') IS NULL AS intake_view_removed,
      to_regprocedure('virki_intake_activate_application(text,text,text,timestamp without time zone)') IS NULL AS intake_activation_function_removed,
      to_regprocedure('virki_intake_enqueue_email_message(text,text,text,jsonb,timestamp without time zone)') IS NULL AS intake_email_function_removed,
      to_regclass('"ModuleCatalog"') IS NULL AS modules_removed,
      to_regclass('"GymForgeParticipant"') IS NULL AS gymforge_removed,
      to_regclass('"Project"') IS NULL AS old_project_model_removed,
      to_regclass('"ProjectConnection"') IS NOT NULL AS connection_model_created,
      to_regclass('"OidcArtifact"') IS NOT NULL AS oidc_artifact_model_created
  `;
  assert.deepEqual(rows[0], {
    intake_removed: true,
    intake_view_removed: true,
    intake_activation_function_removed: true,
    intake_email_function_removed: true,
    modules_removed: true,
    gymforge_removed: true,
    old_project_model_removed: true,
    connection_model_created: true,
    oidc_artifact_model_created: true,
  });
}

async function verifyMigrationStatus(schemaPath, databaseUrl) {
  const result = spawnSync(process.execPath, [prismaCliPath(), "migrate", "status", "--schema", schemaPath], {
    cwd: repositoryRoot,
    env: { ...process.env, DATABASE_URL: databaseUrl },
    encoding: "utf8",
    windowsHide: true,
    timeout: 120_000,
    maxBuffer: 10 * 1024 * 1024,
  });
  if (result.error || result.status !== 0) throw new Error("Validated migration history is not in sync.");
}

function verifyCurrentSchema(schemaPath, databaseUrl) {
  const result = spawnSync(process.execPath, [prismaCliPath(), "migrate", "diff", "--from-url", databaseUrl, "--to-schema-datamodel", schemaPath, "--exit-code"], {
    cwd: repositoryRoot,
    env: { ...process.env, DATABASE_URL: databaseUrl },
    encoding: "utf8",
    windowsHide: true,
    timeout: 120_000,
    maxBuffer: 10 * 1024 * 1024,
  });
  if (result.error || result.status !== 0) {
    const safeDiff = result.stdout?.replace(/postgresql:\/\/[^\s"']+/giu, "<database-url>").slice(0, 6_000) ?? "";
    const status = result.status === null ? "spawn-failed" : String(result.status);
    throw new Error(["Fresh baseline schema does not match the current Prisma datamodel.", "status=" + status, safeDiff]
      .filter(Boolean).join("\n"));
  }
}

function deployMigrations(schemaPath, databaseUrl) {
  const result = spawnSync(process.execPath, [prismaCliPath(), "migrate", "deploy", "--schema", schemaPath], {
    cwd: repositoryRoot,
    env: { ...process.env, DATABASE_URL: databaseUrl },
    encoding: "utf8",
    windowsHide: true,
    timeout: 120_000,
    maxBuffer: 10 * 1024 * 1024,
  });
  if (result.error || result.status !== 0) {
    const output = `${result.stdout ?? ""}\n${result.stderr ?? ""}`;
    const sqlState = output.match(/database error code:\s*([0-9A-Z]{5})/iu)?.[1]
      ?? output.match(/SQLSTATE[\s:]+([0-9A-Z]{5})/iu)?.[1];
    const prismaCode = output.match(/\bP\d{4}\b/u)?.[0];
    const processCode = result.error && "code" in result.error && typeof result.error.code === "string" ? result.error.code : undefined;
    const dependency = describeDependencyFailure(output);
    throw new Error(`Disposable production migration validation failed (${sqlState ?? prismaCode ?? processCode ?? "unknown"}${dependency ? `: ${dependency}` : ""}).`);
  }
}

function prismaCliPath() {
  return path.join(repositoryRoot, "node_modules", "prisma", "build", "index.js");
}

function describeDependencyFailure(output) {
  if (!/\b2BP01\b/u.test(output)) return undefined;
  const target = output.match(/cannot drop (table|type) "([A-Za-z0-9_]+)" because other objects depend on it/iu);
  if (!target) return "dependent-object";
  const detail = output.match(/DETAIL:\s*(?:constraint "([A-Za-z0-9_]+)" on table "([A-Za-z0-9_]+)"|column "([A-Za-z0-9_]+)" of table "([A-Za-z0-9_]+)") depends on (?:table|type) "[A-Za-z0-9_]+"/iu);
  const object = detail
    ? detail[1] ? `constraint ${detail[1]} on ${detail[2]}` : `column ${detail[3]} on ${detail[4]}`
    : "unclassified-dependent-object";
  return `cannot-drop-${target[1].toLowerCase()}-${target[2]} (${object})`;
}

function runSql(sql) {
  const result = docker.execResult(["psql", "-U", databaseUser, "-d", databaseName, "-At", "-v", "VERBOSITY=sqlstate", "-v", "ON_ERROR_STOP=1"], { input: sql });
  if (result.error || result.status !== 0) {
    const diagnostic = `${result.stdout?.toString() ?? ""}\n${result.stderr?.toString() ?? ""}`;
    const sqlState = diagnostic.match(/ERROR:\s*([0-9A-Z]{5}):/u)?.[1];
    const category = /null value|not-null constraint/iu.test(diagnostic) ? "missing-required-fixture-field"
      : /foreign key/iu.test(diagnostic) ? "fixture-foreign-key"
        : /duplicate key|unique constraint/iu.test(diagnostic) ? "fixture-unique-key"
          : /invalid input value for enum/iu.test(diagnostic) ? "fixture-enum-value"
            : /does not exist/iu.test(diagnostic) ? "missing-schema-object"
              : result.error && "code" in result.error && typeof result.error.code === "string" ? result.error.code
                : "database-rejected-fixture";
    throw new Error(`Disposable migration validation SQL failed (${sqlState ?? category}).`);
  }
  return result.stdout.trim();
}

function seedLegacyIdentity() {
  return `
BEGIN;
INSERT INTO "User" ("id", "email", "emailNormalized", "displayName", "passwordHash", "role", "isActive", "accountStatus", "emailVerifiedAt", "secondFactorMethod", "createdAt", "updatedAt") VALUES
  ('validation-admin', 'admin@validation.invalid', 'admin@validation.invalid', 'Validation administrator', 'legacy-password-hash-admin', 'OWNER'::"UserRole", true, 'ACTIVE'::"AccountStatus", CURRENT_TIMESTAMP, 'TOTP'::"SecondFactorMethod", CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
  ('validation-user', 'user@validation.invalid', 'user@validation.invalid', 'Validation user', 'legacy-password-hash-user', 'MEMBER'::"UserRole", true, 'ACTIVE'::"AccountStatus", CURRENT_TIMESTAMP, 'EMAIL'::"SecondFactorMethod", CURRENT_TIMESTAMP, CURRENT_TIMESTAMP);
INSERT INTO "TotpFactor" ("id", "userId", "secretCiphertext", "keyVersion", "status", "confirmedAt", "createdAt", "updatedAt") VALUES ('validation-totp', 'validation-admin', 'legacy-encrypted-totp-secret', 1, 'ACTIVE'::"SecurityFactorStatus", CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP);
INSERT INTO "RecoveryCode" ("id", "userId", "codeHash") VALUES ('validation-recovery', 'validation-admin', 'legacy-recovery-code-hash');
INSERT INTO "AdministrativeCredential" ("id", "userId", "passwordHash", "status", "createdAt", "updatedAt") VALUES ('validation-admin-credential', 'validation-admin', 'legacy-admin-credential-hash', 'ACTIVE'::"AdministrativeCredentialStatus", CURRENT_TIMESTAMP, CURRENT_TIMESTAMP);
INSERT INTO "AdministrativeRecoveryCode" ("id", "userId", "codeHash") VALUES ('validation-admin-recovery', 'validation-admin', 'legacy-admin-recovery-hash');
INSERT INTO "Session" ("id", "sessionKey", "userId", "tokenHash", "expiresAt", "createdAt", "updatedAt") VALUES ('validation-session', 'validation-session-key', 'validation-admin', 'legacy-session-token-hash', CURRENT_TIMESTAMP + INTERVAL '1 day', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP);
INSERT INTO "DeviceChallenge" ("id", "userId", "ceremonyId", "deviceIdHash", "codeHash", "expiresAt") VALUES ('validation-challenge', 'validation-admin', 'validation-ceremony', 'legacy-device-hash', 'legacy-challenge-hash', CURRENT_TIMESTAMP + INTERVAL '10 minutes');
INSERT INTO "TrustedDevice" ("id", "deviceKey", "userId", "deviceIdHash", "label", "status", "rememberedUntil", "strongVerifiedAt", "createdAt", "updatedAt") VALUES ('validation-device', 'validation-device-key', 'validation-admin', 'legacy-device-hash', 'Validation device', 'TRUSTED'::"TrustedDeviceStatus", CURRENT_TIMESTAMP + INTERVAL '30 days', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP);
INSERT INTO "SecurityElevation" ("id", "requestKey", "userId", "sessionId", "protocolVersion", "scope", "challengeHash", "status", "expiresAt", "createdAt", "updatedAt") VALUES ('validation-elevation', 'validation-elevation-key', 'validation-admin', 'validation-session', 1, 'ACCOUNT_STATE_CHANGE', 'legacy-challenge-hash', 'ACTIVE'::"SecurityElevationStatus", CURRENT_TIMESTAMP + INTERVAL '10 minutes', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP);
INSERT INTO "AuditLog" ("id", "eventType", "actorUserId", "result", "resource", "message", "metadata") VALUES
  ('validation-auth-audit', 'AUTH_LOGIN_SUCCESS', 'validation-admin', 'SUCCESS', 'auth.session', 'Authentication succeeded.', '{"test":true}'::jsonb),
  ('validation-legacy-audit', 'MODULE_ACCESS_GRANTED', 'validation-admin', 'SUCCESS', 'legacy.module', 'Legacy event.', '{"test":true}'::jsonb);
INSERT INTO "EmailOutboxMessage" ("id", "idempotencyKey", "kind", "recipientEmail", "locale", "payload", "createdAt", "updatedAt") VALUES
  ('validation-auth-email', 'validation-auth-email-key', 'PASSWORD_CHANGED'::"EmailMessageKind", 'admin@validation.invalid', 'en', '{"test":true}'::jsonb, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
  ('validation-legacy-email', 'validation-legacy-email-key', 'APPLICATION_EMAIL_VERIFICATION'::"EmailMessageKind", 'user@validation.invalid', 'en', '{"test":true}'::jsonb, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP);
INSERT INTO "EmailDeliveryAttempt" ("id", "messageId", "attempt", "status") VALUES ('validation-legacy-email-attempt', 'validation-legacy-email', 1, 'FAILED'::"DeliveryAttemptStatus");
COMMIT;
`;
}

function seedRecoveryOutbox() {
  return `
INSERT INTO "EmailOutboxMessage" ("id", "idempotencyKey", "kind", "recipientEmail", "locale", "payload", "status", "attemptCount", "availableAt", "createdAt", "updatedAt") VALUES
  ('validation-account-recovery-email', 'account-recovery:0123456789abcdefghijklmnopqrstuv', 'ACCOUNT_RECOVERY'::"EmailMessageKind", 'user@validation.invalid', 'en', '{"version":1,"publicValues":{"displayName":"Validation user"},"protectedValues":{"ciphertext":"opaque-encrypted-recovery-payload","iv":"validation-iv","tag":"validation-tag"}}'::jsonb, 'RETRYABLE_FAILURE'::"OutboxMessageStatus", 2, CURRENT_TIMESTAMP + INTERVAL '5 minutes', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
  ('validation-stalled-email', 'validation-stalled-email-key', 'PASSWORD_CHANGED'::"EmailMessageKind", 'nullable@fixture.invalid', 'en', '{"fixture":true}'::jsonb, 'PROCESSING'::"OutboxMessageStatus", 2, CURRENT_TIMESTAMP - INTERVAL '2 hours', CURRENT_TIMESTAMP - INTERVAL '2 hours', CURRENT_TIMESTAMP - INTERVAL '2 hours');
INSERT INTO "EmailDeliveryAttempt" ("id", "messageId", "attempt", "status", "errorCode", "attemptedAt") VALUES
  ('validation-account-recovery-attempt-1', 'validation-account-recovery-email', 1, 'FAILED'::"DeliveryAttemptStatus", 'transport-failure', CURRENT_TIMESTAMP - INTERVAL '2 minutes'),
  ('validation-account-recovery-attempt-2', 'validation-account-recovery-email', 2, 'FAILED'::"DeliveryAttemptStatus", 'transport-failure', CURRENT_TIMESTAMP - INTERVAL '1 minute'),
  ('validation-stalled-attempt-1', 'validation-stalled-email', 1, 'FAILED'::"DeliveryAttemptStatus", 'fixture-retry', CURRENT_TIMESTAMP - INTERVAL '3 hours'),
  ('validation-stalled-attempt-2', 'validation-stalled-email', 2, 'FAILED'::"DeliveryAttemptStatus", 'fixture-retry', CURRENT_TIMESTAMP - INTERVAL '2 hours');
`;
}

function seedLegacyAccountRecoveryFixtures() {
  return `
BEGIN;
INSERT INTO "User" ("id", "email", "emailNormalized", "displayName", "passwordHash", "role", "isActive", "accountStatus", "secondFactorMethod", "createdAt", "updatedAt") VALUES
  ('validation-recovery-normalized-user', 'Primary@validation.invalid', 'primary@validation.invalid', 'Primary recovery fixture', 'fixture-password-hash', 'USER'::"UserRole", true, 'ACTIVE'::"AccountStatus", 'EMAIL'::"SecondFactorMethod", CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
  ('validation-recovery-fallback-user', 'Fallback@validation.invalid', NULL, 'Fallback recovery fixture', 'fixture-password-hash', 'USER'::"UserRole", true, 'ACTIVE'::"AccountStatus", 'EMAIL'::"SecondFactorMethod", CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
  ('validation-email-null', 'Nullable@fixture.invalid', NULL, 'Nullable email fixture', 'fixture-password-hash', 'USER'::"UserRole", true, 'ACTIVE'::"AccountStatus", 'EMAIL'::"SecondFactorMethod", CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
  ('validation-email-case-upper', 'Case@fixture.invalid', 'Case@fixture.invalid', 'Uppercase email fixture', 'fixture-password-hash', 'USER'::"UserRole", true, 'ACTIVE'::"AccountStatus", 'EMAIL'::"SecondFactorMethod", CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
  ('validation-email-case-lower', 'case@fixture.invalid', 'case@fixture.invalid', 'Lowercase email fixture', 'fixture-password-hash', 'USER'::"UserRole", true, 'ACTIVE'::"AccountStatus", 'EMAIL'::"SecondFactorMethod", CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
  ('validation-email-unicode', 'İndex@fixture.invalid', 'i̇ndex@fixture.invalid', 'Unicode email fixture', 'fixture-password-hash', 'USER'::"UserRole", true, 'ACTIVE'::"AccountStatus", 'EMAIL'::"SecondFactorMethod", CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
  ('validation-account-diverged-active', 'active-flag@fixture.invalid', 'active-flag@fixture.invalid', 'Divergent active fixture', 'fixture-password-hash', 'USER'::"UserRole", true, 'INACTIVE'::"AccountStatus", 'EMAIL'::"SecondFactorMethod", CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
  ('validation-account-diverged-inactive', 'inactive-flag@fixture.invalid', 'inactive-flag@fixture.invalid', 'Divergent inactive fixture', 'fixture-password-hash', 'USER'::"UserRole", false, 'ACTIVE'::"AccountStatus", 'EMAIL'::"SecondFactorMethod", CURRENT_TIMESTAMP, CURRENT_TIMESTAMP);
INSERT INTO "AccountRecoveryRequest" ("id", "requestKey", "userId", "emailChallengeHash", "status", "expiresAt", "reviewedByUserId", "createdAt", "updatedAt") VALUES
  ('validation-recovery-normalized', 'recovery-key-normalized-fixture', 'validation-recovery-normalized-user', 'fixture-email-challenge-hash', 'PENDING'::"RecoveryRequestStatus", CURRENT_TIMESTAMP + INTERVAL '1 day', NULL, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
  ('validation-recovery-fallback', 'recovery-key-fallback-fixture', 'validation-recovery-fallback-user', 'fixture-email-challenge-hash', 'APPROVED'::"RecoveryRequestStatus", CURRENT_TIMESTAMP + INTERVAL '1 day', NULL, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
  ('validation-reviewed-recovery', 'reviewed-recovery-key-fixture', 'validation-email-null', 'fixture-email-challenge-hash', 'APPROVED'::"RecoveryRequestStatus", CURRENT_TIMESTAMP + INTERVAL '1 day', 'validation-recovery-normalized-user', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP);
COMMIT;
`;
}

function seedLegacyDeviceChallengeFixtures() {
  return `
INSERT INTO "DeviceChallenge" ("id", "userId", "ceremonyId", "deviceIdHash", "codeHash", "status", "expiresAt", "consumedAt") VALUES
  ('validation-challenge-pending', 'validation-recovery-normalized-user', 'validation-ceremony-pending', 'fixture-device-hash', 'fixture-code-hash', 'PENDING'::"DeviceChallengeStatus", CURRENT_TIMESTAMP + INTERVAL '10 minutes', NULL),
  ('validation-challenge-verified', 'validation-recovery-normalized-user', 'validation-ceremony-verified', 'fixture-device-hash', 'fixture-code-hash', 'VERIFIED'::"DeviceChallengeStatus", CURRENT_TIMESTAMP + INTERVAL '10 minutes', NULL),
  ('validation-challenge-consumed', 'validation-recovery-normalized-user', 'validation-ceremony-consumed', 'fixture-device-hash', 'fixture-code-hash', 'VERIFIED'::"DeviceChallengeStatus", CURRENT_TIMESTAMP + INTERVAL '10 minutes', CURRENT_TIMESTAMP);
`;
}

function seedMigrationTransformFixtures() {
  return `
BEGIN;
INSERT INTO "SecurityElevation" ("id", "requestKey", "userId", "sessionId", "protocolVersion", "scope", "challengeHash", "status", "expiresAt", "createdAt", "updatedAt") VALUES
  ('validation-elevation-orphan-session', 'validation-orphan-elevation-key', 'validation-recovery-normalized-user', 'validation-missing-session', 1, 'ACCOUNT_STATE_CHANGE', 'fixture-challenge-hash', 'ACTIVE'::"SecurityElevationStatus", CURRENT_TIMESTAMP + INTERVAL '10 minutes', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP);
INSERT INTO "ProjectConnection" ("id", "name", "slug", "origin", "clientId", "clientSecretCiphertext", "redirectUris", "createdAt", "updatedAt") VALUES
  ('validation-grant-connection', 'Validation connection', 'validation-grant', 'https://fixture.invalid', 'validation-grant-client', 'fixture-secret-ciphertext', '[]'::jsonb, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP);
INSERT INTO "UserProjectGrant" ("id", "userId", "connectionId", "grantedByUserId", "createdAt") VALUES
  ('validation-orphan-grantor', 'validation-email-null', 'validation-grant-connection', 'validation-missing-grantor', CURRENT_TIMESTAMP);
INSERT INTO "TrustedDevice" ("id", "deviceKey", "userId", "deviceIdHash", "status", "createdAt", "updatedAt") VALUES
  ('validation-trusted-device', 'validation-device-key-fixture', 'validation-recovery-normalized-user', 'validation-device-hash', 'TRUSTED'::"TrustedDeviceStatus", CURRENT_TIMESTAMP, CURRENT_TIMESTAMP);
INSERT INTO "Session" ("id", "sessionKey", "userId", "tokenHash", "deviceIdHash", "expiresAt", "createdAt", "updatedAt") VALUES
  ('validation-unbound-session', 'validation-session-key-fixture', 'validation-recovery-normalized-user', '${sha256("validation-session-token-fixture")}', NULL, TIMESTAMP '2030-01-02 03:04:05', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP);
INSERT INTO "EmailOutboxMessage" ("id", "idempotencyKey", "kind", "recipientEmail", "locale", "payload", "createdAt", "updatedAt") VALUES
  ('validation-outbox-elevation', 'admin-elevation:elevation-selector-fixture', 'ADMIN_EMAIL_VERIFICATION'::"EmailMessageKind", 'admin@validation.invalid', 'en', '{"fixture":true}'::jsonb, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
  ('validation-outbox-recovered-admin', 'admin-credential-email-recovered:admin-recovery-selector-fixture', 'ADMIN_CREDENTIAL_CHANGED'::"EmailMessageKind", 'admin@validation.invalid', 'en', '{"fixture":true}'::jsonb, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
  ('validation-outbox-ceremony', 'security-ceremony:validation-ceremony-pending', 'NEW_DEVICE_VERIFICATION'::"EmailMessageKind", 'user@validation.invalid', 'en', '{"fixture":true}'::jsonb, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
  ('validation-outbox-email-proof', 'security-ceremony-email-proof:email-proof-selector-fixture', 'EMAIL_TWO_FACTOR'::"EmailMessageKind", 'user@validation.invalid', 'en', '{"fixture":true}'::jsonb, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
  ('validation-outbox-approved-recovery', 'account-recovery-approved:approved-recovery-selector-fixture', 'ACCOUNT_RECOVERY'::"EmailMessageKind", 'user@validation.invalid', 'en', '{"fixture":true}'::jsonb, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
  ('validation-outbox-new-mail', 'recovery-new-mail:validation-request-id:new-mail-selector-fixture', 'RECOVERY_EMAIL_REBIND'::"EmailMessageKind", 'user@validation.invalid', 'en', '{"fixture":true}'::jsonb, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP);
INSERT INTO "EmailDeliveryAttempt" ("id", "messageId", "attempt", "status", "errorCode", "attemptedAt") VALUES
  ('validation-outbox-selector-attempt', 'validation-outbox-new-mail', 1, 'FAILED'::"DeliveryAttemptStatus", 'fixture-retry', CURRENT_TIMESTAMP - INTERVAL '1 minute');
COMMIT;
`;
}

function seedRecoveryProofPolicyFixtures() {
  const expiresAt = "TIMESTAMP '2030-01-02 03:04:05'";
  return `
BEGIN;
UPDATE "AccountRecoveryRequest"
SET "recoveryProofs" = ARRAY['RECOVERY_CODE']::TEXT[],
    "recoveryRole" = 'USER'::"UserRole",
    "recoveryAdminReview" = FALSE,
    "purpose" = 'RECOVERY'::"RecoveryRequestPurpose",
    "expiresAt" = ${expiresAt}
WHERE "id" IN ('validation-recovery-normalized', 'validation-recovery-fallback');
UPDATE "AccountRecoveryRequest"
SET "recoveryProofs" = ARRAY[]::TEXT[],
    "recoveryRole" = NULL,
    "recoveryAdminReview" = TRUE,
    "purpose" = 'INVITATION'::"RecoveryRequestPurpose",
    "expiresAt" = ${expiresAt}
WHERE "id" = 'validation-reviewed-recovery';
INSERT INTO "AccountRecoveryRequest" (
  "id", "requestKeyHash", "emailAddressHash", "userId", "emailChallengeHash",
  "recoveryProofs", "recoveryRole", "recoveryAdminReview", "recoveryBrowserHash",
  "status", "purpose", "expiresAt", "createdAt", "updatedAt"
) VALUES
  ('validation-recovery-email-admin', '${sha256("email-admin-recovery-key-fixture")}', '${sha256("primary@validation.invalid")}', 'validation-recovery-normalized-user', 'fixture-email-challenge-hash', ARRAY['EMAIL']::TEXT[], 'USER'::"UserRole", TRUE, '${sha256("email-admin-browser-fixture")}', 'PENDING'::"RecoveryRequestStatus", 'RECOVERY'::"RecoveryRequestPurpose", ${expiresAt}, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
  ('validation-recovery-email-only', '${sha256("email-only-recovery-key-fixture")}', '${sha256("primary@validation.invalid")}', 'validation-recovery-normalized-user', 'fixture-email-challenge-hash', ARRAY['EMAIL']::TEXT[], 'USER'::"UserRole", FALSE, '${sha256("email-only-browser-fixture")}', 'APPROVED'::"RecoveryRequestStatus", 'RECOVERY'::"RecoveryRequestPurpose", ${expiresAt}, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
  ('validation-recovery-no-proof', '${sha256("no-proof-recovery-key-fixture")}', '${sha256("primary@validation.invalid")}', 'validation-recovery-normalized-user', 'fixture-email-challenge-hash', ARRAY[]::TEXT[], 'USER'::"UserRole", FALSE, '${sha256("no-proof-browser-fixture")}', 'APPROVED'::"RecoveryRequestStatus", 'RECOVERY'::"RecoveryRequestPurpose", ${expiresAt}, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP);
COMMIT;
`;
}

async function waitForDatabase() {
  for (let attempt = 0; attempt < 60; attempt += 1) {
    if (docker.state() === "healthy") return;
    await delay(1_000);
  }
  throw new Error("Disposable PostgreSQL did not become healthy.");
}

function buildDatabaseUrl(port) {
  const url = new URL("postgresql://127.0.0.1");
  url.username = databaseUser;
  url.password = databasePassword;
  url.port = port;
  url.pathname = `/${databaseName}`;
  return url.toString();
}
