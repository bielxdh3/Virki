import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { after, test } from "node:test";
import { prisma, PrismaClient } from "@virki/database";
import {
  AdministrationMutationError,
  AdministrativePasswordReuseError,
  ELEVATION_PROTOCOL_VERSION,
  changeAdministrativePassword,
  completeAdministrativeCredentialSetup,
  hasActiveSecurityElevation,
  requireSecurityElevationInTransaction,
  startAdministrativeCredentialSetup,
  startSecurityElevation,
  revokeSecurityElevation,
  verifySecurityElevation
} from "./administration";
import { createTestUser, integrationOptions, queuedEmails } from "./integration-fixtures";
import { cleanupInactiveAuthenticationDataInTransaction, cleanupInactiveSessions, hashAuditSessionReference, hashPassword, verifyPassword } from "./index";
import { createTotpSecret, generateNumericCode, hashRecoveryRequestKey, hashSecurityCode } from "./security";

// The shared application pool has a three-connection limit in CI. In the
// two-writer collision it is entirely occupied by the row-lock holder and
// both genuine blocked recovery transactions. A separate observer pool is
// required to inspect pg_stat_activity without deadlocking on pool checkout.
const lockObserver = new PrismaClient();
after(async () => { await Promise.all([prisma.$disconnect(), lockObserver.$disconnect()]); });

const MINUTE = 60 * 1000;
const DAY = 24 * 60 * MINUTE;
const NORMAL_PASSWORD = "integration-normal-login-1";
const ADMIN_PASSWORD = "integration-admin-separate-1";

function boundAdminEmailChallengeHash(code: string, scope: string): string {
  const binding = JSON.stringify(["admin-elevation-proof-v2", scope, ["ADMIN_PASSWORD", "EMAIL"]]);
  return hashSecurityCode(`${code}:${binding}`);
}
const LOCALE = "pt-BR" as const;

async function setupAdmin(options: { adminPassword?: string; credential?: boolean; accountStatus?: "ACTIVE" | "BLOCKED"; totpSecret?: string } = {}) {
  const admin = await createTestUser({ role: "ADMIN", label: "admin-elevation", password: NORMAL_PASSWORD, ...(options.totpSecret ? { totpSecret: options.totpSecret } : {}) });
  const now = new Date();
  const session = await prisma.session.create({
    data: { userId: admin.id, tokenHash: randomBytes(32).toString("base64url"), expiresAt: new Date(now.getTime() + 2 * DAY) },
    select: { id: true }
  });
  if (options.credential !== false) {
    await prisma.administrativeCredential.create({
      data: { userId: admin.id, passwordHash: await hashPassword(options.adminPassword ?? ADMIN_PASSWORD), status: "ACTIVE" }
    });
  }
  if (options.accountStatus) await prisma.user.update({ where: { id: admin.id }, data: { accountStatus: options.accountStatus } });
  return { actor: { id: admin.id, role: "ADMIN" }, sessionId: session.id, email: admin.email };
}

async function latestEmailCode(email: string, kind: string): Promise<string> {
  const code = (await queuedEmails(email)).filter((message) => message.kind === kind).at(-1)?.code;
  assert.ok(code, "the newest emailed code is available");
  return code;
}

async function waitForBlockedPostgresQuery(blockerPid: number, queryFragment: string, expectedWaiters = 1): Promise<void> {
  const deadline = Date.now() + (expectedWaiters > 1 ? 15_000 : 5_000);
  let maxDirectWaiters = 0;
  let maxUserWaiters = 0;
  while (Date.now() < deadline) {
    const blocked = await lockObserver.$queryRaw<Array<{ directMatches: number; directWaiters: number; userWaiters: number }>>`
      SELECT
        count(*) FILTER (WHERE wait_event_type = 'Lock'
          AND ${blockerPid} = ANY(pg_blocking_pids(pid))
          AND query LIKE ${`%${queryFragment}%`})::int AS "directMatches",
        count(*) FILTER (WHERE wait_event_type = 'Lock'
          AND ${blockerPid} = ANY(pg_blocking_pids(pid)))::int AS "directWaiters",
        count(*) FILTER (WHERE wait_event_type = 'Lock'
          AND query LIKE ${`%${queryFragment}%`}
          AND query LIKE '%FOR UPDATE%')::int AS "userWaiters"
      FROM pg_stat_activity WHERE pid <> ${blockerPid} AND datname = current_database()
    `;
    const state = blocked[0];
    maxDirectWaiters = Math.max(maxDirectWaiters, state?.directWaiters ?? 0);
    maxUserWaiters = Math.max(maxUserWaiters, state?.userWaiters ?? 0);
    // PostgreSQL queues row locks as holder -> first waiter -> second waiter;
    // only one pg_blocking_pids edge can point directly to our original holder.
    if (expectedWaiters === 1 ? (state?.directMatches ?? 0) >= 1
      : (state?.directWaiters ?? 0) >= 1 && (state?.userWaiters ?? 0) >= expectedWaiters) return;
    await new Promise<void>((resolve) => setImmediate(resolve));
  }
  throw new Error(`Timed out waiting for ${expectedWaiters} PostgreSQL lock waiters on ${queryFragment} (max user=${maxUserWaiters}, max direct=${maxDirectWaiters}).`);
}

test("a timed elevation lasts its full duration from activation, not from when the code was sent", integrationOptions, async () => {
  const admin = await setupAdmin();
  const start = new Date();
  const started = await startSecurityElevation({
    actor: admin.actor,
    sessionId: admin.sessionId,
    normalPassword: NORMAL_PASSWORD,
    administrativePassword: ADMIN_PASSWORD,
    scope: "PROJECT_ACCESS_CHANGE",
    duration: { kind: "TIMED", minutes: 15 },
    locale: LOCALE,
    now: start
  });
  assert.equal(started.expiresAt.getTime(), start.getTime() + 15 * MINUTE);

  const code = await latestEmailCode(admin.email, "ADMIN_EMAIL_VERIFICATION");
  await verifySecurityElevation({ actor: admin.actor, sessionId: admin.sessionId, requestKey: started.requestKey, code, now: new Date(start.getTime() + 7 * MINUTE) });

  const row = await prisma.securityElevation.findUniqueOrThrow({ where: { requestKeyHash: hashRecoveryRequestKey(started.requestKey) }, select: { status: true, expiresAt: true } });
  assert.equal(row.status, "ACTIVE");
  assert.equal(row.expiresAt.getTime(), start.getTime() + 22 * MINUTE);
  const auditEntries = await prisma.auditLog.findMany({
    where: { actorUserId: admin.actor.id, eventType: { in: ["ADMIN_ELEVATION_STARTED", "ADMIN_ELEVATION_ACTIVATED"] } },
    select: { eventType: true, actorRole: true, sessionRef: true }
  });
  assert.equal(auditEntries.length, 2);
  assert.ok(auditEntries.every((entry) => entry.actorRole === "ADMIN" && entry.sessionRef !== null));
  assert.ok(auditEntries.every((entry) => entry.sessionRef === hashAuditSessionReference(admin.sessionId)));
  assert.equal(await hasActiveSecurityElevation(admin.actor.id, admin.sessionId, "PROJECT_ACCESS_CHANGE", new Date(start.getTime() + 22 * MINUTE - 1000)), true);
  assert.equal(await hasActiveSecurityElevation(admin.actor.id, admin.sessionId, "PROJECT_ACCESS_CHANGE", new Date(start.getTime() + 22 * MINUTE)), false);
});

test("an elevation code cannot be verified after its ten-minute window", integrationOptions, async () => {
  const admin = await setupAdmin();
  const start = new Date();
  const started = await startSecurityElevation({
    actor: admin.actor,
    sessionId: admin.sessionId,
    normalPassword: NORMAL_PASSWORD,
    administrativePassword: ADMIN_PASSWORD,
    scope: "PROJECT_ACCESS_CHANGE",
    duration: { kind: "TIMED", minutes: 60 },
    locale: LOCALE,
    now: start
  });
  const code = await latestEmailCode(admin.email, "ADMIN_EMAIL_VERIFICATION");
  await assert.rejects(
    verifySecurityElevation({ actor: admin.actor, sessionId: admin.sessionId, requestKey: started.requestKey, code, now: new Date(start.getTime() + 10 * MINUTE) }),
    AdministrationMutationError
  );
  assert.equal(await hasActiveSecurityElevation(admin.actor.id, admin.sessionId, "PROJECT_ACCESS_CHANGE", new Date(start.getTime() + 11 * MINUTE)), false);
});

test("revoking a session's pending elevations invalidates the already-sent OTP and remains idempotent", integrationOptions, async () => {
  const admin = await setupAdmin();
  const now = new Date();
  const started = await startSecurityElevation({
    actor: admin.actor, sessionId: admin.sessionId,
    normalPassword: NORMAL_PASSWORD, administrativePassword: ADMIN_PASSWORD,
    scope: "PROJECT_ACCESS_CHANGE", duration: { kind: "TIMED", minutes: 60 }, locale: LOCALE, now
  });
  const code = await latestEmailCode(admin.email, "ADMIN_EMAIL_VERIFICATION");
  await revokeSecurityElevation(admin.actor, admin.sessionId, undefined, now);
  await revokeSecurityElevation(admin.actor, admin.sessionId, started.requestKey, now);
  assert.equal((await prisma.securityElevation.findUniqueOrThrow({ where: { requestKeyHash: hashRecoveryRequestKey(started.requestKey) } })).status, "REVOKED");
  await assert.rejects(verifySecurityElevation({ actor: admin.actor, sessionId: admin.sessionId, requestKey: started.requestKey, code, now }), AdministrationMutationError);
  assert.equal(await hasActiveSecurityElevation(admin.actor.id, admin.sessionId, "PROJECT_ACCESS_CHANGE", now), false);
});

test("revoking a verified elevation after activation also cancels its active authorization", integrationOptions, async () => {
  const admin = await setupAdmin();
  const now = new Date();
  const started = await startSecurityElevation({
    actor: admin.actor, sessionId: admin.sessionId,
    normalPassword: NORMAL_PASSWORD, administrativePassword: ADMIN_PASSWORD,
    scope: "PROJECT_ACCESS_CHANGE", duration: { kind: "TIMED", minutes: 60 }, locale: LOCALE, now
  });
  const code = await latestEmailCode(admin.email, "ADMIN_EMAIL_VERIFICATION");
  await verifySecurityElevation({ actor: admin.actor, sessionId: admin.sessionId, requestKey: started.requestKey, code, now });
  assert.equal(await hasActiveSecurityElevation(admin.actor.id, admin.sessionId, "PROJECT_ACCESS_CHANGE", now), true);
  await revokeSecurityElevation(admin.actor, admin.sessionId, started.requestKey, now);
  assert.equal(await hasActiveSecurityElevation(admin.actor.id, admin.sessionId, "PROJECT_ACCESS_CHANGE", now), false);
  assert.equal((await prisma.securityElevation.findUniqueOrThrow({ where: { requestKeyHash: hashRecoveryRequestKey(started.requestKey) } })).status, "REVOKED");
});

test("ADMIN proof and elevation-start quotas count both valid and failed operations", integrationOptions, async () => {
  const admin = await setupAdmin();
  const now = new Date();
  const credential = await prisma.administrativeCredential.findUniqueOrThrow({ where: { userId: admin.actor.id }, select: { keyVersion: true } });
  const validCeremonies = Array.from({ length: 6 }, () => ({ requestKey: randomBytes(24).toString("base64url"), code: generateNumericCode() }));
  await prisma.securityElevation.createMany({
    data: validCeremonies.map(({ requestKey, code }) => ({
      requestKeyHash: hashRecoveryRequestKey(requestKey),
      userId: admin.actor.id,
      sessionId: admin.sessionId,
      protocolVersion: ELEVATION_PROTOCOL_VERSION,
      credentialKeyVersion: credential.keyVersion,
      scope: "PROJECT_ACCESS_CHANGE",
      challengeHash: boundAdminEmailChallengeHash(code, "PROJECT_ACCESS_CHANGE"),
      status: "PENDING",
      manualUntilRevoked: false,
      expiresAt: new Date(now.getTime() + 60 * MINUTE),
      createdAt: new Date(now.getTime() - 1_000)
    }))
  });

  for (const ceremony of validCeremonies.slice(0, 5)) {
    await verifySecurityElevation({ actor: admin.actor, sessionId: admin.sessionId, requestKey: ceremony.requestKey, code: ceremony.code, now });
  }
  await assert.rejects(
    verifySecurityElevation({ actor: admin.actor, sessionId: admin.sessionId, requestKey: validCeremonies[5]!.requestKey, code: validCeremonies[5]!.code, now }),
    AdministrationMutationError,
    "five successful proofs spend the shared ADMIN proof-operation quota"
  );
  assert.equal((await prisma.securityElevation.findUniqueOrThrow({ where: { requestKeyHash: hashRecoveryRequestKey(validCeremonies[5]!.requestKey) }, select: { status: true } })).status, "PENDING");

  const failedAdmin = await setupAdmin();
  const failedProofCode = "654321";
  const failedRequestKey = randomBytes(24).toString("base64url");
  await prisma.securityElevation.create({
    data: {
      requestKeyHash: hashRecoveryRequestKey(failedRequestKey),
      userId: failedAdmin.actor.id,
      sessionId: failedAdmin.sessionId,
      protocolVersion: ELEVATION_PROTOCOL_VERSION,
      credentialKeyVersion: 1,
      scope: "PROJECT_ACCESS_CHANGE",
      challengeHash: boundAdminEmailChallengeHash(failedProofCode, "PROJECT_ACCESS_CHANGE"),
      status: "PENDING",
      manualUntilRevoked: false,
      expiresAt: new Date(now.getTime() + 60 * MINUTE),
      createdAt: new Date(now.getTime() - 1_000)
    }
  });
  for (let attempt = 0; attempt < 5; attempt += 1) {
    await assert.rejects(verifySecurityElevation({ actor: failedAdmin.actor, sessionId: failedAdmin.sessionId, requestKey: failedRequestKey, code: "000000", now }), AdministrationMutationError);
  }
  await assert.rejects(verifySecurityElevation({ actor: failedAdmin.actor, sessionId: failedAdmin.sessionId, requestKey: failedRequestKey, code: failedProofCode, now }), AdministrationMutationError);
  assert.equal((await prisma.securityElevation.findUniqueOrThrow({ where: { requestKeyHash: hashRecoveryRequestKey(failedRequestKey) }, select: { status: true } })).status, "PENDING");

  const startAdmin = await setupAdmin();
  const validStart = await startSecurityElevation({
    actor: startAdmin.actor,
    sessionId: startAdmin.sessionId,
    normalPassword: NORMAL_PASSWORD,
    administrativePassword: ADMIN_PASSWORD,
    scope: "PROJECT_ACCESS_CHANGE",
    duration: { kind: "TIMED", minutes: 15 },
    locale: LOCALE,
    now
  });
  assert.ok(validStart.requestKey);
  for (let attempt = 0; attempt < 4; attempt += 1) {
    await assert.rejects(startSecurityElevation({
      actor: startAdmin.actor,
      sessionId: startAdmin.sessionId,
      normalPassword: NORMAL_PASSWORD,
      administrativePassword: "incorrect-administrative-password",
      scope: "PROJECT_ACCESS_CHANGE",
      duration: { kind: "TIMED", minutes: 15 },
      locale: LOCALE,
      now
    }), AdministrationMutationError);
  }
  await assert.rejects(startSecurityElevation({
    actor: startAdmin.actor,
    sessionId: startAdmin.sessionId,
    normalPassword: NORMAL_PASSWORD,
    administrativePassword: ADMIN_PASSWORD,
    scope: "PROJECT_ACCESS_CHANGE",
    duration: { kind: "TIMED", minutes: 15 },
    locale: LOCALE,
    now
  }), AdministrationMutationError, "a valid start is denied after five successful/failed start operations");
  assert.equal(await prisma.securityElevation.count({ where: { userId: startAdmin.actor.id } }), 1);
});

for (const lockTarget of ["User", "SecurityElevation"] as const) test(`administrative OTP expiring during ${lockTarget} lock wait must not activate elevation`, integrationOptions, async () => {
  const admin = await setupAdmin();
  const started = await startSecurityElevation({
    actor: admin.actor,
    sessionId: admin.sessionId,
    normalPassword: NORMAL_PASSWORD,
    administrativePassword: ADMIN_PASSWORD,
    scope: "PROJECT_ACCESS_CHANGE",
    duration: { kind: "TIMED", minutes: 15 },
    locale: LOCALE
  });
  const code = await latestEmailCode(admin.email, "ADMIN_EMAIL_VERIFICATION");
  // Preserve the timed elevation's later expiresAt: only the 10-minute OTP
  // ceremony age becomes nearly expired. The database remains the time source.
  const remainingMs = 3_000;
  const expiredAt = new Date(Date.now() + remainingMs);
  await prisma.securityElevation.update({
    where: { requestKeyHash: hashRecoveryRequestKey(started.requestKey) },
    data: { createdAt: new Date(expiredAt.getTime() - 10 * MINUTE) }
  });

  let blockerPid = 0;
  let locked!: () => void;
  let release!: () => void;
  const ready = new Promise<void>((resolve) => { locked = resolve; });
  const gate = new Promise<void>((resolve) => { release = resolve; });
  const holder = prisma.$transaction(async (transaction) => {
    [{ pid: blockerPid }] = await transaction.$queryRaw<Array<{ pid: number }>>`SELECT pg_backend_pid() AS pid`;
    if (lockTarget === "User") {
      await transaction.$queryRaw`SELECT "id" FROM "User" WHERE "id" = ${admin.actor.id} FOR UPDATE`;
    } else {
      await transaction.$queryRaw`SELECT "id" FROM "SecurityElevation" WHERE "requestKeyHash" = ${hashRecoveryRequestKey(started.requestKey)} FOR UPDATE`;
    }
    locked();
    await gate;
  }, { timeout: 10_000 });
  await ready;

  const verification = verifySecurityElevation({
    actor: admin.actor,
    sessionId: admin.sessionId,
    requestKey: started.requestKey,
    code
  }).then(() => ({ ok: true as const }), (error: unknown) => ({ ok: false as const, error }));
  try {
    await waitForBlockedPostgresQuery(blockerPid, lockTarget === "User" ? 'FROM "User" WHERE "id"' : 'FROM "SecurityElevation" WHERE "id"');
    assert.ok(Date.now() < expiredAt.getTime(), "the OTP must still be valid when the verifier starts waiting");
    await new Promise<void>((resolve) => setTimeout(resolve, Math.max(0, expiredAt.getTime() - Date.now() + 100)));
  } finally {
    release();
    await holder;
  }

  const outcome = await verification;
  assert.equal(outcome.ok, false, "the OTP must not activate an elevation after its 10-minute wall-clock deadline");
  if (!outcome.ok) assert.ok(outcome.error instanceof AdministrationMutationError);
  const ceremony = await prisma.securityElevation.findUniqueOrThrow({ where: { requestKeyHash: hashRecoveryRequestKey(started.requestKey) }, select: { status: true } });
  assert.equal(ceremony.status, "PENDING");
  assert.equal(await prisma.auditLog.count({ where: { actorUserId: admin.actor.id, eventType: "ADMIN_ELEVATION_ACTIVATED" } }), 0);
});

for (const lockTarget of ["AdministrativeCredential", "SecurityElevation"] as const) test(`admin elevation rejects session expiry during ${lockTarget} lock wait`, integrationOptions, async () => {
  const admin = await setupAdmin();
  const started = await startSecurityElevation({
    actor: admin.actor,
    sessionId: admin.sessionId,
    normalPassword: NORMAL_PASSWORD,
    administrativePassword: ADMIN_PASSWORD,
    scope: "PROJECT_ACCESS_CHANGE",
    duration: { kind: "TIMED", minutes: 15 },
    locale: LOCALE
  });
  const code = await latestEmailCode(admin.email, "ADMIN_EMAIL_VERIFICATION");
  const expiresAt = new Date(Date.now() + 3_000);
  await prisma.session.update({ where: { id: admin.sessionId }, data: { expiresAt } });

  let blockerPid = 0;
  let locked!: () => void;
  let release!: () => void;
  const ready = new Promise<void>((resolve) => { locked = resolve; });
  const gate = new Promise<void>((resolve) => { release = resolve; });
  const holder = prisma.$transaction(async (transaction) => {
    [{ pid: blockerPid }] = await transaction.$queryRaw<Array<{ pid: number }>>`SELECT pg_backend_pid() AS pid`;
    if (lockTarget === "AdministrativeCredential") {
      await transaction.$queryRaw`SELECT "userId" FROM "AdministrativeCredential" WHERE "userId" = ${admin.actor.id} FOR UPDATE`;
    } else {
      await transaction.$queryRaw`SELECT "id" FROM "SecurityElevation" WHERE "requestKeyHash" = ${hashRecoveryRequestKey(started.requestKey)} FOR UPDATE`;
    }
    locked();
    await gate;
  }, { timeout: 10_000 });
  await ready;

  const verifying = verifySecurityElevation({
    actor: admin.actor, sessionId: admin.sessionId, requestKey: started.requestKey, code
  }).then(() => ({ ok: true as const }), (error: unknown) => ({ ok: false as const, error }));
  try {
    await waitForBlockedPostgresQuery(blockerPid,
      lockTarget === "AdministrativeCredential" ? 'FROM "AdministrativeCredential"' : 'FROM "SecurityElevation" WHERE "id"');
    assert.ok(Date.now() < expiresAt.getTime(), "session must be valid when the verifier reaches the later lock");
    await new Promise<void>((resolve) => setTimeout(resolve, Math.max(0, expiresAt.getTime() - Date.now() + 100)));
  } finally {
    release();
    await holder;
  }

  const outcome = await verifying;
  assert.equal(outcome.ok, false, "an expired session must not activate a stale ADMIN elevation");
  if (!outcome.ok) assert.ok(outcome.error instanceof AdministrationMutationError);
  const ceremony = await prisma.securityElevation.findUniqueOrThrow({ where: { requestKeyHash: hashRecoveryRequestKey(started.requestKey) }, select: { status: true } });
  assert.equal(ceremony.status, "PENDING");
  assert.equal(await prisma.auditLog.count({ where: { actorUserId: admin.actor.id, eventType: "ADMIN_ELEVATION_ACTIVATED" } }), 0);
});

test("an administrative password equal to the normal password is rejected when changed", integrationOptions, async () => {
  const admin = await setupAdmin();
  const start = new Date();
  const started = await startSecurityElevation({
    actor: admin.actor,
    sessionId: admin.sessionId,
    normalPassword: NORMAL_PASSWORD,
    administrativePassword: ADMIN_PASSWORD,
    scope: "ADMIN_CREDENTIAL_CHANGE",
    duration: { kind: "TIMED", minutes: 15 },
    locale: LOCALE,
    now: start
  });
  const code = await latestEmailCode(admin.email, "ADMIN_EMAIL_VERIFICATION");
  await verifySecurityElevation({ actor: admin.actor, sessionId: admin.sessionId, requestKey: started.requestKey, code, now: start });

  await assert.rejects(changeAdministrativePassword(admin.actor, admin.sessionId, NORMAL_PASSWORD, start), AdministrativePasswordReuseError);
  await changeAdministrativePassword(admin.actor, admin.sessionId, "integration-changed-admin-1", start);
});

test("administrative password change rejects a normal password committed while it waits for the account lock", integrationOptions, async () => {
  const admin = await setupAdmin();
  await seedActiveElevation(admin, "ADMIN_CREDENTIAL_CHANGE");
  const candidate = "concurrent-shared-password-1";
  const candidateHash = await hashPassword(candidate);
  let blockerPid = 0;
  let locked!: () => void;
  let release!: () => void;
  const ready = new Promise<void>((resolve) => { locked = resolve; });
  const gate = new Promise<void>((resolve) => { release = resolve; });
  const rotation = prisma.$transaction(async (transaction) => {
    [{ pid: blockerPid }] = await transaction.$queryRaw<Array<{ pid: number }>>`SELECT pg_backend_pid() AS pid`;
    await transaction.user.update({ where: { id: admin.actor.id }, data: { passwordHash: candidateHash } });
    locked();
    await gate;
  }, { timeout: 10000 });
  await ready;
  const changing = changeAdministrativePassword(admin.actor, admin.sessionId, candidate).then(() => ({ ok: true as const }), (error: unknown) => ({ ok: false as const, error }));
  try {
    await waitForBlockedPostgresQuery(blockerPid, 'FROM "User"');
  } finally {
    release();
  }
  await rotation;
  const outcome = await changing;
  assert.equal(outcome.ok, false);
  if (!outcome.ok) assert.ok(outcome.error instanceof AdministrativePasswordReuseError);
  const normal = await prisma.user.findUniqueOrThrow({ where: { id: admin.actor.id }, select: { passwordHash: true } });
  const administrative = await prisma.administrativeCredential.findUniqueOrThrow({ where: { userId: admin.actor.id }, select: { passwordHash: true } });
  assert.equal(await verifyPassword(normal.passwordHash ?? "", candidate), true);
  assert.equal(await verifyPassword(administrative.passwordHash, candidate), false);
});

test("credential rotation, revocation and absent version invalidate an active elevation at read and mutation time", integrationOptions, async () => {
  for (const state of ["rotated", "revoked", "missing-version"] as const) {
    const admin = await setupAdmin();
    const elevation = await seedActiveElevation(admin, "ADMIN_CREDENTIAL_CHANGE");
    if (state === "rotated") await prisma.administrativeCredential.update({ where: { userId: admin.actor.id }, data: { keyVersion: { increment: 1 } } });
    if (state === "revoked") await prisma.administrativeCredential.update({ where: { userId: admin.actor.id }, data: { status: "REVOKED", revokedAt: new Date() } });
    if (state === "missing-version") await prisma.securityElevation.update({ where: { id: elevation.id }, data: { credentialKeyVersion: null } });
    assert.equal(await hasActiveSecurityElevation(admin.actor.id, admin.sessionId, "ADMIN_CREDENTIAL_CHANGE"), false, state);
    await assert.rejects(prisma.$transaction((transaction) => requireSecurityElevationInTransaction(transaction, admin.actor.id, admin.sessionId, "ADMIN_CREDENTIAL_CHANGE", new Date())), AdministrationMutationError);
  }
});

test("credential rotation committed during a protected mutation's lock wait invalidates its elevation", integrationOptions, async () => {
  const admin = await setupAdmin();
  await seedActiveElevation(admin, "ADMIN_CREDENTIAL_CHANGE");
  let blockerPid = 0;
  let locked!: () => void;
  let release!: () => void;
  const ready = new Promise<void>((resolve) => { locked = resolve; });
  const gate = new Promise<void>((resolve) => { release = resolve; });
  const rotation = prisma.$transaction(async (transaction) => {
    [{ pid: blockerPid }] = await transaction.$queryRaw<Array<{ pid: number }>>`SELECT pg_backend_pid() AS pid`;
    await transaction.$queryRaw`SELECT "id" FROM "User" WHERE "id" = ${admin.actor.id} FOR UPDATE`;
    await transaction.administrativeCredential.update({ where: { userId: admin.actor.id }, data: { keyVersion: { increment: 1 } } });
    locked(); await gate;
  }, { timeout: 10000 });
  await ready;
  const changing = changeAdministrativePassword(admin.actor, admin.sessionId, "new-distinct-password-after-rotation").then(() => ({ ok: true as const }), (error: unknown) => ({ ok: false as const, error }));
  try {
    await waitForBlockedPostgresQuery(blockerPid, 'FROM "User"');
  } finally {
    release();
  }
  await rotation;
  const outcome = await changing;
  assert.equal(outcome.ok, false);
  if (!outcome.ok) assert.ok(outcome.error instanceof AdministrationMutationError);
});

test("ADMIN initial credential setup rejects OTP expired while blocked on challenge row", integrationOptions, async () => {
  const admin = await setupAdmin({ credential: false });
  const requestKey = await startAdministrativeCredentialSetup({
    actor: admin.actor, sessionId: admin.sessionId, normalPassword: NORMAL_PASSWORD, locale: LOCALE
  });
  const code = await latestEmailCode(admin.email, "ADMIN_EMAIL_VERIFICATION");
  const expiresAt = new Date(Date.now() + 3_000);
  await prisma.securityElevation.update({
    where: { requestKeyHash: hashRecoveryRequestKey(requestKey) },
    data: { createdAt: new Date(expiresAt.getTime() - 10 * MINUTE), expiresAt }
  });
  let blockerPid = 0;
  let locked!: () => void;
  let release!: () => void;
  const ready = new Promise<void>((resolve) => { locked = resolve; });
  const gate = new Promise<void>((resolve) => { release = resolve; });
  const blocker = prisma.$transaction(async (tx) => {
    [{ pid: blockerPid }] = await tx.$queryRaw<Array<{ pid: number }>>`SELECT pg_backend_pid() AS pid`;
    await tx.$queryRaw`SELECT "id" FROM "SecurityElevation" WHERE "requestKeyHash" = ${hashRecoveryRequestKey(requestKey)} FOR UPDATE`;
    locked();
    await gate;
  }, { timeout: 10_000 });
  await ready;
  const completing = completeAdministrativeCredentialSetup({
    actor: admin.actor, sessionId: admin.sessionId, requestKey, code, newPassword: ADMIN_PASSWORD
  }).then(() => ({ ok: true as const }), (error: unknown) => ({ ok: false as const, error }));
  try {
    // Prisma may issue a SELECT/FOR UPDATE or UPDATE as its first waiter.
    // The blocker PID and PostgreSQL wait_event_type establish the actual lock wait.
    await waitForBlockedPostgresQuery(blockerPid, "");
    assert.ok(Date.now() < expiresAt.getTime(), "OTP must be valid at the start of the blocked write");
    await new Promise<void>((resolve) => setTimeout(resolve, Math.max(0, expiresAt.getTime() - Date.now() + 100)));
  } finally {
    release();
    await blocker;
  }
  const outcome = await completing;
  assert.equal(outcome.ok, false, "an expired OTP must not create an ADMIN credential");
  if (!outcome.ok) assert.ok(outcome.error instanceof AdministrationMutationError);
  assert.equal(await prisma.administrativeCredential.count({ where: { userId: admin.actor.id } }), 0);
  assert.equal((await prisma.securityElevation.findUniqueOrThrow({ where: { requestKeyHash: hashRecoveryRequestKey(requestKey) }, select: { status: true } })).status, "PENDING");
  assert.equal(await prisma.auditLog.count({ where: { actorUserId: admin.actor.id, eventType: "ADMIN_CREDENTIAL_SETUP", result: "SUCCESS" } }), 0);
});

test("an administrative password equal to the normal password is rejected during credential setup", integrationOptions, async () => {
  const admin = await setupAdmin({ credential: false });
  const start = new Date();
  const requestKey = await startAdministrativeCredentialSetup({ actor: admin.actor, sessionId: admin.sessionId, normalPassword: NORMAL_PASSWORD, locale: LOCALE, now: start });
  const code = await latestEmailCode(admin.email, "ADMIN_EMAIL_VERIFICATION");

  await assert.rejects(
    completeAdministrativeCredentialSetup({ actor: admin.actor, sessionId: admin.sessionId, requestKey, code, newPassword: NORMAL_PASSWORD, now: start }),
    AdministrativePasswordReuseError
  );
  await completeAdministrativeCredentialSetup({ actor: admin.actor, sessionId: admin.sessionId, requestKey, code, newPassword: ADMIN_PASSWORD, now: start });
  const credential = await prisma.administrativeCredential.findUniqueOrThrow({ where: { userId: admin.actor.id } });
  assert.equal(await verifyPassword(credential.passwordHash, ADMIN_PASSWORD), true);
});

test("administrative credential setup rejects a newly committed matching normal password", integrationOptions, async () => {
  const admin = await setupAdmin({ credential: false });
  const now = new Date();
  const requestKey = await startAdministrativeCredentialSetup({ actor: admin.actor, sessionId: admin.sessionId, normalPassword: NORMAL_PASSWORD, locale: LOCALE, now });
  const code = await latestEmailCode(admin.email, "ADMIN_EMAIL_VERIFICATION");
  const candidate = "concurrent-setup-shared-password-1";
  const candidateHash = await hashPassword(candidate);
  let blockerPid = 0;
  let locked!: () => void;
  let release!: () => void;
  const ready = new Promise<void>((resolve) => { locked = resolve; });
  const gate = new Promise<void>((resolve) => { release = resolve; });
  const rotation = prisma.$transaction(async (transaction) => {
    [{ pid: blockerPid }] = await transaction.$queryRaw<Array<{ pid: number }>>`SELECT pg_backend_pid() AS pid`;
    await transaction.user.update({ where: { id: admin.actor.id }, data: { passwordHash: candidateHash } });
    locked(); await gate;
  }, { timeout: 10000 });
  await ready;
  const setup = completeAdministrativeCredentialSetup({ actor: admin.actor, sessionId: admin.sessionId, requestKey, code, newPassword: candidate, now }).then(() => ({ ok: true as const }), (error: unknown) => ({ ok: false as const, error }));
  try {
    await waitForBlockedPostgresQuery(blockerPid, 'FROM "User"');
  } finally {
    release();
  }
  await rotation;
  assert.equal((await setup).ok, false);
  assert.equal(await prisma.administrativeCredential.count({ where: { userId: admin.actor.id } }), 0);
  assert.equal((await prisma.securityElevation.findUniqueOrThrow({ where: { requestKeyHash: hashRecoveryRequestKey(requestKey) } })).status, "PENDING");
});

test("a legacy admin with equal passwords may only start the credential change elevation", integrationOptions, async () => {
  const admin = await setupAdmin({ adminPassword: NORMAL_PASSWORD });
  const start = new Date();
  await assert.rejects(
    startSecurityElevation({
      actor: admin.actor,
      sessionId: admin.sessionId,
      normalPassword: NORMAL_PASSWORD,
      administrativePassword: NORMAL_PASSWORD,
      scope: "PROJECT_ACCESS_CHANGE",
      duration: { kind: "TIMED", minutes: 15 },
      locale: LOCALE,
      now: start
    }),
    AdministrativePasswordReuseError
  );
  const started = await startSecurityElevation({
    actor: admin.actor,
    sessionId: admin.sessionId,
    normalPassword: NORMAL_PASSWORD,
    administrativePassword: NORMAL_PASSWORD,
    scope: "ADMIN_CREDENTIAL_CHANGE",
    duration: { kind: "TIMED", minutes: 15 },
    locale: LOCALE,
    now: start
  });
  assert.ok(started.requestKey);
});

test("an elevation cannot be created from credentials rotated after password proof", integrationOptions, async () => {
  const admin = await setupAdmin();
  const now = new Date();
  const rotatedPasswordHash = await hashPassword("integration-rotated-admin-password-3");
  let blockerPid = 0;
  let locked!: () => void;
  let release!: () => void;
  const ready = new Promise<void>((resolve) => { locked = resolve; });
  const gate = new Promise<void>((resolve) => { release = resolve; });
  const rotation = prisma.$transaction(async (transaction) => {
    [{ pid: blockerPid }] = await transaction.$queryRaw<Array<{ pid: number }>>`SELECT pg_backend_pid() AS pid`;
    await transaction.$queryRaw`SELECT "id" FROM "User" WHERE "id" = ${admin.actor.id} FOR UPDATE`;
    locked();
    await gate;
    await transaction.administrativeCredential.update({ where: { userId: admin.actor.id }, data: { passwordHash: rotatedPasswordHash, keyVersion: { increment: 1 } } });
  }, { timeout: 10000 });
  await ready;

  const starting = startSecurityElevation({
    actor: admin.actor,
    sessionId: admin.sessionId,
    normalPassword: NORMAL_PASSWORD,
    administrativePassword: ADMIN_PASSWORD,
    scope: "PROJECT_ACCESS_CHANGE",
    duration: { kind: "TIMED", minutes: 15 },
    locale: LOCALE,
    now
  }).then(() => ({ ok: true as const }), (error: unknown) => ({ ok: false as const, error }));
  try {
    // The rotation holds the User row. The elevation writer acquires User
    // before Session, so its first lock wait is the User FOR UPDATE query.
    // Waiting for its later JOIN would time out before that query can run.
    await waitForBlockedPostgresQuery(blockerPid, 'FROM "User" WHERE "id"');
  } finally {
    release();
  }
  await rotation;
  const outcome = await starting;
  assert.equal(outcome.ok, false, "stale credential proof must not create an elevation ceremony");
  if (!outcome.ok) assert.ok(outcome.error instanceof AdministrationMutationError);
  assert.equal(await prisma.securityElevation.count({ where: { userId: admin.actor.id, status: "PENDING" } }), 0);
  assert.equal((await queuedEmails(admin.email)).length, 0);
});

test("a pending elevation cannot activate after its administrative credential version changes", integrationOptions, async () => {
  const admin = await setupAdmin();
  const now = new Date();
  const started = await startSecurityElevation({
    actor: admin.actor,
    sessionId: admin.sessionId,
    normalPassword: NORMAL_PASSWORD,
    administrativePassword: ADMIN_PASSWORD,
    scope: "PROJECT_ACCESS_CHANGE",
    duration: { kind: "TIMED", minutes: 15 },
    locale: LOCALE,
    now
  });
  const code = await latestEmailCode(admin.email, "ADMIN_EMAIL_VERIFICATION");
  await prisma.administrativeCredential.update({ where: { userId: admin.actor.id }, data: { keyVersion: { increment: 1 } } });

  await assert.rejects(
    verifySecurityElevation({ actor: admin.actor, sessionId: admin.sessionId, requestKey: started.requestKey, code, now }),
    AdministrationMutationError
  );
  assert.equal(await prisma.securityElevation.count({ where: { userId: admin.actor.id, sessionId: admin.sessionId, status: "ACTIVE" } }), 0);
  assert.equal(await prisma.auditLog.count({ where: { actorUserId: admin.actor.id, eventType: "ADMIN_ELEVATION_ACTIVATED" } }), 0);
});

test("an admin whose account is blocked cannot start an elevation even while the flag is active", integrationOptions, async () => {
  const admin = await setupAdmin({ accountStatus: "BLOCKED" });
  await assert.rejects(
    startSecurityElevation({
      actor: admin.actor,
      sessionId: admin.sessionId,
      normalPassword: NORMAL_PASSWORD,
      administrativePassword: ADMIN_PASSWORD,
      scope: "PROJECT_ACCESS_CHANGE",
      duration: { kind: "TIMED", minutes: 15 },
      locale: LOCALE
    }),
    AdministrationMutationError
  );
  assert.equal((await queuedEmails(admin.email)).length, 0);
});


async function seedActiveElevation(admin: Awaited<ReturnType<typeof setupAdmin>>, scope: string) {
  const credential = await prisma.administrativeCredential.findUniqueOrThrow({ where: { userId: admin.actor.id }, select: { keyVersion: true } });
  return prisma.securityElevation.create({ data: { userId: admin.actor.id, sessionId: admin.sessionId, requestKeyHash: hashRecoveryRequestKey(randomBytes(24).toString("base64url")), protocolVersion: ELEVATION_PROTOCOL_VERSION, credentialKeyVersion: credential.keyVersion, scope, challengeHash: "fixture", status: "ACTIVE", expiresAt: new Date(Date.now() + DAY) }, select: { id: true } });
}

for (const sessionState of ["missing", "cross-user", "revoked", "expired"] as const) test(`active elevation linked to a ${sessionState} session cannot authorize a protected write`, integrationOptions, async () => {
  const admin = await setupAdmin();
  let sessionId = admin.sessionId;
  if (sessionState === "missing") {
    sessionId = "missing-session-1234567890";
  } else if (sessionState === "cross-user") {
    sessionId = (await setupAdmin()).sessionId;
  } else if (sessionState === "revoked") {
    await prisma.session.update({ where: { id: sessionId }, data: { revokedAt: new Date() } });
  } else {
    await prisma.session.update({ where: { id: sessionId }, data: { expiresAt: new Date(Date.now() - 1) } });
  }
  await prisma.securityElevation.create({ data: {
    userId: admin.actor.id,
    sessionId,
    requestKeyHash: hashRecoveryRequestKey(randomBytes(24).toString("base64url")),
    protocolVersion: ELEVATION_PROTOCOL_VERSION,
    credentialKeyVersion: (await prisma.administrativeCredential.findUniqueOrThrow({ where: { userId: admin.actor.id } })).keyVersion,
    scope: "ADMIN_CREDENTIAL_CHANGE",
    challengeHash: "integration-fixture",
    status: "ACTIVE",
    manualUntilRevoked: true,
    expiresAt: new Date(Date.now() + DAY)
  } });

  assert.equal(await hasActiveSecurityElevation(admin.actor.id, sessionId, "ADMIN_CREDENTIAL_CHANGE"), false);
  await assert.rejects(prisma.$transaction((transaction) =>
    requireSecurityElevationInTransaction(transaction, admin.actor.id, sessionId, "ADMIN_CREDENTIAL_CHANGE", new Date())
  ), AdministrationMutationError);
});

test("duplicate active elevations grant only their recorded scope and remain separate rows", integrationOptions, async () => {
  const admin = await setupAdmin();
  await seedActiveElevation(admin, "ADMIN_CREDENTIAL_CHANGE");
  await seedActiveElevation(admin, "ADMIN_CREDENTIAL_CHANGE");

  assert.equal(await hasActiveSecurityElevation(admin.actor.id, admin.sessionId, "ADMIN_CREDENTIAL_CHANGE"), true);
  assert.equal(await hasActiveSecurityElevation(admin.actor.id, admin.sessionId, "ACCOUNT_STATE_CHANGE"), false);
  assert.equal(await prisma.securityElevation.count({ where: { userId: admin.actor.id, sessionId: admin.sessionId, scope: "ADMIN_CREDENTIAL_CHANGE", status: "ACTIVE" } }), 2);
});

test("session cleanup preserves elevation history but the orphan cannot authorize and cleanup writes no row-level event", integrationOptions, async () => {
  const admin = await setupAdmin();
  const now = new Date();
  await seedActiveElevation(admin, "ADMIN_CREDENTIAL_CHANGE");
  await prisma.session.update({ where: { id: admin.sessionId }, data: { expiresAt: new Date(now.getTime() - 1) } });
  const auditCount = await prisma.auditLog.count({ where: { actorUserId: admin.actor.id, eventType: "AUTH_SESSION_CLEANUP" } });
  const cleanupEligibleCount = await prisma.session.count({ where: { OR: [{ expiresAt: { lt: now } }, { revokedAt: { not: null } }] } });

  assert.equal(await cleanupInactiveSessions(now), cleanupEligibleCount);
  assert.equal(await prisma.session.findUnique({ where: { id: admin.sessionId } }), null);
  assert.equal(await prisma.securityElevation.count({ where: { userId: admin.actor.id, sessionId: admin.sessionId, status: "ACTIVE" } }), 1);
  assert.equal(await hasActiveSecurityElevation(admin.actor.id, admin.sessionId, "ADMIN_CREDENTIAL_CHANGE", now), false);
  await assert.rejects(prisma.$transaction((transaction) => requireSecurityElevationInTransaction(transaction, admin.actor.id, admin.sessionId, "ADMIN_CREDENTIAL_CHANGE", now)), AdministrationMutationError);
  assert.equal(await prisma.auditLog.count({ where: { actorUserId: admin.actor.id, eventType: "AUTH_SESSION_CLEANUP" } }), auditCount);
});

test("session cleanup rolls back deletions when its required audit insert fails", integrationOptions, async () => {
  const admin = await setupAdmin();
  const now = new Date();
  const cleanupAuditCount = await prisma.auditLog.count({ where: { eventType: "AUTH_SESSION_CLEANUP", resource: "session" } });
  const expiredLimiterHash = "0".repeat(64);
  await prisma.session.update({ where: { id: admin.sessionId }, data: { expiresAt: new Date(now.getTime() - 1) } });
  await prisma.loginRateLimit.create({ data: {
    identifierHash: expiredLimiterHash,
    attempts: 1,
    windowStartedAt: new Date(now.getTime() - DAY),
    expiresAt: new Date(now.getTime() - 1)
  } });

  await assert.rejects(prisma.$transaction(async (transaction) => {
    const auditCreate = transaction.auditLog.create;
    transaction.auditLog.create = (async () => { throw new Error("synthetic audit persistence failure"); }) as unknown as typeof auditCreate;
    try {
      await cleanupInactiveAuthenticationDataInTransaction(transaction, now);
    } finally {
      transaction.auditLog.create = auditCreate;
    }
  }), /synthetic audit persistence failure/u);

  assert.ok(await prisma.session.findUnique({ where: { id: admin.sessionId } }),
    "the expired session must remain when its cleanup audit cannot be persisted");
  assert.ok(await prisma.loginRateLimit.findUnique({ where: { identifierHash: expiredLimiterHash } }),
    "the expired rate-limit row must remain when its cleanup audit cannot be persisted");
  assert.equal(await prisma.auditLog.count({ where: { eventType: "AUTH_SESSION_CLEANUP", resource: "session" } }), cleanupAuditCount,
    "a failed cleanup transaction must not leave a success audit event");
});

test("demoted admins cannot use active elevation for a protected mutation", integrationOptions, async () => {
  const admin = await setupAdmin();
  await seedActiveElevation(admin, "ADMIN_CREDENTIAL_CHANGE");
  await prisma.user.update({ where: { id: admin.actor.id }, data: { role: "USER" } });
  assert.equal(await hasActiveSecurityElevation(admin.actor.id, admin.sessionId, "ADMIN_CREDENTIAL_CHANGE"), false);
  await assert.rejects(prisma.$transaction((transaction) =>
    requireSecurityElevationInTransaction(transaction, admin.actor.id, admin.sessionId, "ADMIN_CREDENTIAL_CHANGE", new Date())
  ), AdministrationMutationError);
});

test("password change cannot reactivate an already revoked administrative credential", integrationOptions, async () => {
  const admin = await setupAdmin();
  await seedActiveElevation(admin, "ADMIN_CREDENTIAL_CHANGE");
  const revokedAt = new Date();
  await prisma.administrativeCredential.update({ where: { userId: admin.actor.id }, data: { status: "REVOKED", revokedAt } });
  await assert.rejects(changeAdministrativePassword(admin.actor, admin.sessionId, "new-distinct-admin-password-2"), AdministrationMutationError);
  const credential = await prisma.administrativeCredential.findUniqueOrThrow({ where: { userId: admin.actor.id } });
  assert.equal(credential.status, "REVOKED");
  assert.deepEqual(credential.revokedAt, revokedAt);
  assert.equal(await prisma.auditLog.count({ where: { actorUserId: admin.actor.id, eventType: "ADMIN_CREDENTIAL_CHANGED" } }), 0);
});

test("concurrent administrative credential revocation wins over password change", integrationOptions, async () => {
  const admin = await setupAdmin();
  await seedActiveElevation(admin, "ADMIN_CREDENTIAL_CHANGE");
  let locked!: () => void;
  let release!: () => void;
  const ready = new Promise<void>((resolve) => { locked = resolve; });
  const gate = new Promise<void>((resolve) => { release = resolve; });
  const revocation = prisma.$transaction(async (transaction) => {
    await transaction.administrativeCredential.update({ where: { userId: admin.actor.id }, data: { status: "REVOKED", revokedAt: new Date() } });
    locked(); await gate;
  }, { timeout: 10000 });
  await ready;
  const changing = changeAdministrativePassword(admin.actor, admin.sessionId, "new-concurrent-admin-password-2");
  const rejected = assert.rejects(changing, AdministrationMutationError);
  await new Promise((resolve) => setTimeout(resolve, 200));
  release(); await revocation; await rejected;
  assert.equal((await prisma.administrativeCredential.findUniqueOrThrow({ where: { userId: admin.actor.id } })).status, "REVOKED");
});


for (const lockTarget of ["session", "elevation"] as const) test(`administrative elevation rejects when the ${lockTarget} expires while locked`, integrationOptions, async () => {
  const admin = await setupAdmin();
  const now = new Date();
  const elevation = await seedActiveElevation(admin, "ADMIN_CREDENTIAL_CHANGE");
  const expiresAt = new Date(now.getTime() + 500);
  if (lockTarget === "session") await prisma.session.update({ where: { id: admin.sessionId }, data: { expiresAt } });
  else await prisma.securityElevation.update({ where: { id: elevation.id }, data: { expiresAt } });

  let locked!: () => void;
  let release!: () => void;
  const ready = new Promise<void>((resolve) => { locked = resolve; });
  const gate = new Promise<void>((resolve) => { release = resolve; });
  const holder = prisma.$transaction(async (transaction) => {
    if (lockTarget === "session") {
      await transaction.$queryRaw`SELECT "id" FROM "Session" WHERE "id" = ${admin.sessionId} FOR UPDATE`;
    } else {
      await transaction.$queryRaw`SELECT "id" FROM "SecurityElevation" WHERE "id" = ${elevation.id} FOR UPDATE`;
    }
    locked();
    await gate;
  }, { timeout: 10000 });
  await ready;

  const mutation = prisma.$transaction(async (transaction) => {
    await requireSecurityElevationInTransaction(transaction, admin.actor.id, admin.sessionId, "ADMIN_CREDENTIAL_CHANGE", now);
  }, { timeout: 10000 });
  const rejection = assert.rejects(mutation, AdministrationMutationError);
  let settled = false;
  void mutation.then(() => { settled = true; }, () => { settled = true; });
  try {
    await new Promise((resolve) => setTimeout(resolve, 700));
    assert.equal(settled, false, "the helper is waiting on the locked authorization row");
  } finally {
    release();
    await holder;
  }
  await rejection;
});
