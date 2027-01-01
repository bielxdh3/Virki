import assert from "node:assert/strict";
import { createHmac, randomBytes, randomInt, randomUUID } from "node:crypto";
import { after, test } from "node:test";
import { prisma, PrismaClient } from "@virki/database";
import { createTestUser, integrationOptions, queuedEmails } from "./integration-fixtures";
import { GOOGLE_OIDC_ISSUER, hashGoogleSubject } from "./google-federation";
import { hashOidcIdentifier } from "./oidc-secrets";
import { hashSessionToken } from "./index";
import { startMultiMethodRecovery, verifyMultiMethodRecoveryEmail, verifyMultiMethodRecoveryTotp } from "./recovery-methods";
import {
  consumeApprovedAccountRecovery,
  createTotpSecret,
  disableTotp,
  DEVICE_TRUST_TTL_MS,
  generateDeviceToken,
  generateRecoveryCode,
  getLoginChallengeFactor,
  getLoginCeremonyFailureStage,
  hashDeviceToken,
  hashRecoveryRequestKey,
  hashRecoveryCode,
  LOGIN_EMAIL_CEREMONY_ACCOUNT_LIMIT,
  LOGIN_EMAIL_CEREMONY_SOURCE_LIMIT,
  type LoginCeremonyStart,
  regenerateRecoveryCodes,
  revokeTrustedDevice,
  SecurityMutationError,
  startLoginCeremony,
  verifyLoginEmailCode,
  verifyLoginRecoveryCode,
  verifyLoginTotpCode,
  verifyRecoveryCode,
  verifyTotpCode
} from "./security";

// The account-lock holder and two real writers consume every connection in
// the bounded application pool. Observe PostgreSQL from a separate pool so
// the evidence query cannot itself wait on a checkout of that occupied pool.
const lockObserver = new PrismaClient();
after(async () => { await Promise.all([prisma.$disconnect(), lockObserver.$disconnect()]); });

const MINUTE = 60 * 1000;
const DAY = 24 * 60 * MINUTE;
const LOGIN_CODE_KINDS = new Set(["EMAIL_TWO_FACTOR", "NEW_DEVICE_VERIFICATION"]);

type CeremonyStart = Extract<LoginCeremonyStart, { kind: "CEREMONY" }>;

function ceremonyOf(start: LoginCeremonyStart): CeremonyStart {
  assert.equal(start.kind, "CEREMONY");
  return start as CeremonyStart;
}

// The newest login code mailed to the address; emails are read from the never-sent outbox.
async function latestLoginCode(email: string): Promise<string> {
  const code = (await queuedEmails(email)).filter((message) => LOGIN_CODE_KINDS.has(message.kind)).at(-1)?.code;
  if (!code) throw new Error("No login code was queued for the test user.");
  return code;
}

async function countLoginMails(email: string): Promise<number> {
  return (await queuedEmails(email)).filter((message) => LOGIN_CODE_KINDS.has(message.kind)).length;
}

async function countTrustedRows(userId: string, deviceToken: string): Promise<number> {
  return prisma.trustedDevice.count({ where: { userId, deviceIdHash: hashDeviceToken(deviceToken), status: "TRUSTED" } });
}

async function seedOidcArtifact(userId: string): Promise<void> {
  await prisma.oidcArtifact.create({
    data: { model: "AccessToken", idHash: `int-${randomUUID()}`, payloadCiphertext: "x", accountIdHash: hashOidcIdentifier(userId) }
  });
}

async function linkGoogleIdentityForTest(userId: string): Promise<void> {
  await prisma.federatedIdentity.create({
    data: {
      userId,
      issuer: GOOGLE_OIDC_ISSUER,
      subjectHash: hashGoogleSubject(GOOGLE_OIDC_ISSUER, randomBytes(24).toString("base64url"))
    }
  });
}

async function countOidcArtifacts(userId: string): Promise<number> {
  return prisma.oidcArtifact.count({ where: { accountIdHash: hashOidcIdentifier(userId) } });
}

async function waitForBlockedPostgresQuery(blockerPid: number, queryFragment?: string, minimumWaiters = 1,
  deadline = Date.now() + 5_000): Promise<void> {
  while (Date.now() < deadline) {
    const blocked = await lockObserver.$queryRaw<Array<{ waiters: number }>>`
      SELECT count(*)::int AS waiters
      FROM pg_stat_activity
      WHERE wait_event_type = 'Lock'
        AND pg_blocking_pids(pid) @> ARRAY[${blockerPid}]::integer[]
        AND (${queryFragment ?? null}::text IS NULL OR query LIKE ${queryFragment ? `%${queryFragment}%` : null})
    `;
    if ((blocked[0]?.waiters ?? 0) >= minimumWaiters) return;
    await new Promise<void>((resolve) => setImmediate(resolve));
  }
  throw new Error(`Timed out waiting for PostgreSQL lock wait on ${queryFragment ?? "any query"}.`);
}

// An observed waiter is not proof of a two-writer race. Require distinct
// PostgreSQL backends blocked on the same parent row, including soft blockers
// in PostgreSQL's lock queue, before releasing the account-lock holder.
async function waitForLoginAndRevokeBlockedOnAccount(holderPid: number, deadline: number): Promise<void> {
  type Blocked = { pid: number; query: string; blockingPids: number[]; eventType: string | null };
  while (Date.now() < deadline) {
    const rows = await lockObserver.$queryRaw<Blocked[]>`
      SELECT pid, query, pg_blocking_pids(pid) AS "blockingPids",
        wait_event_type AS "eventType"
      FROM pg_stat_activity
      WHERE datname = current_database() AND state = 'active'
        AND wait_event_type = 'Lock' AND pid <> pg_backend_pid()
    `;
    const byPid = new Map(rows.map((row) => [row.pid, row]));
    function reachesHolder(pid: number, visited = new Set<number>()): boolean {
      if (pid === holderPid) return true;
      if (visited.has(pid)) return false;
      visited.add(pid);
      return (byPid.get(pid)?.blockingPids ?? []).some((blockedBy) => reachesHolder(blockedBy, visited));
    }
    const onUser = rows.filter((row) => row.eventType === "Lock" && /FROM\s+"User"/u.test(row.query) &&
      Array.isArray(row.blockingPids) && reachesHolder(row.pid));
    const login = onUser.find((row) => /FOR\s+UPDATE/u.test(row.query));
    const revoke = onUser.find((row) => /FOR\s+KEY\s+SHARE/u.test(row.query) && row.pid !== login?.pid);
    if (login && revoke) return;
    await new Promise<void>((resolve) => setImmediate(resolve));
  }
  throw new Error("PostgreSQL did not prove distinct blocked login and revoke account-lock waiters.");
}

async function withinDeadline<T>(promise: Promise<T>, milliseconds: number, label: string): Promise<T> {
  let timeout: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timeout = setTimeout(() => reject(new Error(`Timed out: ${label}.`)), milliseconds);
      })
    ]);
  } finally {
    if (timeout !== undefined) clearTimeout(timeout);
  }
}

// Readiness must reject if acquisition fails before the holder reaches locked().
// A timed out readiness does not leave an unhandled blocked transaction.
function startAccountLockHolder(userId: string) {
  let pid = 0;
  let locked!: () => void;
  let rejectReady!: (error: unknown) => void;
  let release!: () => void;
  const ready = new Promise<void>((resolve, reject) => { locked = resolve; rejectReady = reject; });
  const gate = new Promise<void>((resolve) => { release = resolve; });
  const done = prisma.$transaction(async (transaction) => {
    [{ pid }] = await transaction.$queryRaw<Array<{ pid: number }>>`SELECT pg_backend_pid() AS pid`;
    await transaction.$queryRaw`SELECT "id" FROM "User" WHERE "id" = ${userId} FOR UPDATE`;
    locked();
    await gate;
  }, { timeout: 30_000 });
  // Attach the rejection synchronously, including failures before pg_backend_pid.
  void done.catch(rejectReady);
  return { ready, done, release, pid: () => pid };
}

async function drainRaceActors(promises: Promise<unknown>[]): Promise<PromiseSettledResult<unknown>[]> {
  try {
    return await withinDeadline(Promise.allSettled(promises), 25_000, "PostgreSQL race actor cleanup");
  } catch (error) {
    // Fail the suite rather than allowing later assertions to pass while stale
    // transactions are still running in the shared app pool.
    await withinDeadline(prisma.$disconnect(), 5_000, "abort stalled Prisma test pool").catch(() => {});
    throw error;
  }
}

// Email-factor login from a device. An untrusted candidate token is replaced by the server, so the
// device token returned by startLoginCeremony is the one every later call must use.
async function completeEmailLogin(userId: string, email: string, when: Date, role?: "USER" | "ADMIN") {
  const ceremony = ceremonyOf(await startLoginCeremony(userId, undefined, "pt-BR", when, false, role));
  const result = await verifyLoginEmailCode(ceremony.ceremonyId, await latestLoginCode(email), ceremony.deviceToken, when, role);
  return { deviceToken: ceremony.deviceToken, result };
}

// Full MFA login for a TOTP account: emailed code, then the authenticator code.
async function completeEmailAndTotpLogin(user: { id: string; email: string }, secret: string, when: Date) {
  const ceremony = ceremonyOf(await startLoginCeremony(user.id, undefined, "pt-BR", when));
  const emailStep = await verifyLoginEmailCode(ceremony.ceremonyId, await latestLoginCode(user.email), ceremony.deviceToken, when);
  assert.deepEqual(emailStep, { requiresTotp: true, session: null });
  const session = await verifyLoginTotpCode(ceremony.ceremonyId, totpAt(secret, when), ceremony.deviceToken, when);
  return { deviceToken: ceremony.deviceToken, session };
}

// RFC 4648 base32 decoding for the secret produced by createTotpSecret().
function base32Decode(value: string): Buffer {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bytes: number[] = [];
  let buffer = 0;
  let bits = 0;
  for (const char of value) {
    buffer = ((buffer << 5) | alphabet.indexOf(char)) & 0xffff;
    bits += 5;
    if (bits >= 8) {
      bytes.push((buffer >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

// RFC 6238 code (HMAC-SHA1, 30 s step, 6 digits), computed independently of the production verifier.
function totpAt(secret: string, when: Date): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(when.getTime() / 1_000 / 30)));
  const digest = createHmac("sha1", base32Decode(secret)).update(counter).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const binary = ((digest[offset] & 0x7f) << 24) | (digest[offset + 1] << 16) | (digest[offset + 2] << 8) | digest[offset + 3];
  return String(binary % 1_000_000).padStart(6, "0");
}

test("a TOTP device is trusted only after the TOTP step completes", integrationOptions, async () => {
  const secret = createTotpSecret();
  const user = await createTestUser({ totpSecret: secret, label: "login-totp-trust" });
  const base = new Date();
  assert.notEqual(verifyTotpCode(secret, totpAt(secret, base), base), null, "the test-local TOTP matches the production verifier");

  const first = ceremonyOf(await startLoginCeremony(user.id, undefined, "pt-BR", base));
  assert.equal(first.factor, "EMAIL");
  assert.equal(first.newDevice, true);
  const emailStep = await verifyLoginEmailCode(first.ceremonyId, await latestLoginCode(user.email), first.deviceToken, base);
  assert.deepEqual(emailStep, { requiresTotp: true, session: null });
  assert.equal(await countTrustedRows(user.id, first.deviceToken), 0, "no trusted device before the full MFA");

  const secondAt = new Date(base.getTime() + 5_000);
  const second = ceremonyOf(await startLoginCeremony(user.id, first.deviceToken, "pt-BR", secondAt));
  assert.equal(second.factor, "EMAIL", "the same device still goes through the email step, not TOTP-only");
  await verifyLoginEmailCode(second.ceremonyId, await latestLoginCode(user.email), second.deviceToken, secondAt);
  const session = await verifyLoginTotpCode(second.ceremonyId, totpAt(secret, secondAt), second.deviceToken, secondAt);
  assert.ok(session.token);
  assert.equal(await countTrustedRows(user.id, second.deviceToken), 1, "the device is trusted after the TOTP step");

  // forceFreshProof skips the remembered grant so the TOTP-only ceremony for the trusted device is observed.
  const forcedAt = new Date(base.getTime() + 20_000);
  const forced = ceremonyOf(await startLoginCeremony(user.id, second.deviceToken, "pt-BR", forcedAt, true));
  assert.equal(forced.factor, "TOTP", "a trusted TOTP device still requires TOTP and skips email");

  const reused = ceremonyOf(await startLoginCeremony(user.id, second.deviceToken, "pt-BR", new Date(forcedAt.getTime() + 30_000), true));
  assert.equal(reused.factor, "TOTP");
  assert.equal(reused.ceremonyId, forced.ceremonyId, "a trusted TOTP-only ceremony is reused within the 60-second window");
});

test("an EMAIL-factor user keeps a remembered browser for 7 days", integrationOptions, async () => {
  const user = await createTestUser({ label: "login-email-remember" });
  const base = new Date();
  const { deviceToken, result } = await completeEmailLogin(user.id, user.email, base);
  assert.ok(result.session);
  assert.equal(await countTrustedRows(user.id, deviceToken), 1);

  const remembered = await startLoginCeremony(user.id, deviceToken, "pt-BR", new Date(base.getTime() + DAY));
  assert.equal(remembered.kind, "SESSION");
});

test("direct Google login still waits for the USER email second factor", integrationOptions, async () => {
  const user = await createTestUser({ label: "google-primary-email-factor" });
  await linkGoogleIdentityForTest(user.id);
  const now = new Date();
  await assert.rejects(
    startLoginCeremony(user.id, undefined, "pt-BR", now, false, "USER", undefined, "REGISTERED", undefined, () => now, "federated"),
    SecurityMutationError,
    "federated primary auth cannot use a remembered-browser bypass"
  );
  await assert.rejects(
    startLoginCeremony(user.id, undefined, "pt-BR", now, true, "ADMIN", undefined, "REGISTERED", undefined, () => now, "federated"),
    SecurityMutationError,
    "federated primary auth is restricted to USER accounts"
  );
  await assert.rejects(
    startLoginCeremony(user.id, undefined, "pt-BR", now, true, "ADMIN", undefined, "REGISTERED", undefined, () => now, "federated", "SKIP_IF_NO_FACTOR"),
    SecurityMutationError,
    "the project shortcut cannot create an ADMIN Google session"
  );

  const ceremony = ceremonyOf(await startLoginCeremony(
    user.id, undefined, "pt-BR", now, true, "USER", undefined, "REGISTERED", undefined, () => now, "federated"
  ));
  assert.equal(ceremony.factor, "EMAIL");
  assert.equal(await prisma.session.count({ where: { userId: user.id } }), 0, "Google identity alone must not create a Virki session");
  const persisted = await prisma.deviceChallenge.findUniqueOrThrow({
    where: { ceremonyIdHash: hashRecoveryRequestKey(ceremony.ceremonyId) },
    select: { primaryAuthenticationMethod: true, status: true, factorChoice: true }
  });
  assert.deepEqual(persisted, { primaryAuthenticationMethod: "federated", status: "PENDING", factorChoice: "EMAIL" });

  const verified = await verifyLoginEmailCode(ceremony.ceremonyId, await latestLoginCode(user.email), ceremony.deviceToken, now, "USER");
  assert.equal(verified.requiresTotp, false);
  assert.ok(verified.session);
  const session = await prisma.session.findUniqueOrThrow({ where: { id: verified.session!.id } });
  assert.deepEqual(session.authenticationMethods, ["federated", "google", "otp", "mfa"]);
});

test("ordinary password login still requires the existing email verification for a USER without local factors", integrationOptions, async () => {
  const user = await createTestUser({ label: "ordinary-password-email-factor" });
  const now = new Date();
  const result = await startLoginCeremony(user.id, undefined, "pt-BR", now, true, "USER", undefined, "REGISTERED");
  assert.equal(result.kind, "CEREMONY");
  if (result.kind !== "CEREMONY") return;
  assert.equal(result.factor, "EMAIL");
  assert.equal(await prisma.session.count({ where: { userId: user.id } }), 0);
});

test("project-initiated Google login skips email only when the USER has no active TOTP or passkey", integrationOptions, async () => {
  const user = await createTestUser({ label: "google-project-no-factor" });
  await linkGoogleIdentityForTest(user.id);
  const now = new Date();
  const queuedBefore = (await queuedEmails(user.email)).length;
  const result = await startLoginCeremony(
    user.id, undefined, "pt-BR", now, true, "USER", undefined, "REGISTERED", undefined, () => now,
    "federated", "SKIP_IF_NO_FACTOR"
  );
  assert.equal(result.kind, "SESSION", "a project Google identity is sufficient only when no active local factor exists");
  if (result.kind !== "SESSION") return;
  const session = await prisma.session.findUniqueOrThrow({ where: { id: result.session.id } });
  assert.deepEqual(session.authenticationMethods, ["federated", "google"]);
  assert.equal(await prisma.deviceChallenge.count({ where: { userId: user.id, primaryAuthenticationMethod: "federated" } }), 0);
  assert.equal((await queuedEmails(user.email)).length, queuedBefore, "the shortcut sends no email code");
});

test("a linked Google identity with an active passkey still starts second-factor verification", integrationOptions, async () => {
  const user = await createTestUser({ label: "google-project-passkey-factor" });
  await linkGoogleIdentityForTest(user.id);
  await prisma.passkeyCredential.create({ data: {
    userId: user.id,
    credentialId: randomBytes(32).toString("base64url"),
    rpID: "portal.example.test",
    publicKey: randomBytes(64),
    counter: 0n,
    transports: ["internal"],
    backupEligible: false,
    backupState: false,
    name: "Google login factor"
  } });
  const now = new Date();
  const result = await startLoginCeremony(
    user.id, undefined, "pt-BR", now, true, "USER", undefined, "REGISTERED", undefined, () => now,
    "federated", "SKIP_IF_NO_FACTOR"
  );
  assert.equal(result.kind, "CEREMONY");
  if (result.kind !== "CEREMONY") return;
  assert.equal(result.factor, "EMAIL");
  assert.equal(await prisma.session.count({ where: { userId: user.id } }), 0);
});

test("Google primary login still completes a registered USER TOTP factor", integrationOptions, async () => {
  const secret = createTotpSecret();
  const user = await createTestUser({ totpSecret: secret, label: "google-primary-totp-factor" });
  await linkGoogleIdentityForTest(user.id);
  const now = new Date();
  const ceremony = ceremonyOf(await startLoginCeremony(
    user.id, undefined, "pt-BR", now, true, "USER", undefined, "REGISTERED", undefined, () => now, "federated", "SKIP_IF_NO_FACTOR"
  ));
  assert.equal(ceremony.factor, "TOTP");
  const persisted = await prisma.deviceChallenge.findUniqueOrThrow({
    where: { ceremonyIdHash: hashRecoveryRequestKey(ceremony.ceremonyId) },
    select: { primaryAuthenticationMethod: true, status: true, factorChoice: true }
  });
  assert.deepEqual(persisted, { primaryAuthenticationMethod: "federated", status: "VERIFIED", factorChoice: "TOTP" });
  const session = await verifyLoginTotpCode(ceremony.ceremonyId, totpAt(secret, now), ceremony.deviceToken, now, "USER");
  assert.deepEqual((await prisma.session.findUniqueOrThrow({ where: { id: session.id } })).authenticationMethods, ["federated", "google", "otp", "mfa"]);
});

test("overlapping federated logins on one trusted device keep independent TOTP ceremonies through proof", integrationOptions, async () => {
  const secret = createTotpSecret();
  const user = await createTestUser({ totpSecret: secret, label: "google-trusted-overlap" });
  await linkGoogleIdentityForTest(user.id);
  const deviceToken = generateDeviceToken();
  const startedAt = new Date();
  await prisma.trustedDevice.create({ data: {
    userId: user.id,
    deviceKeyHash: hashRecoveryRequestKey(randomBytes(24).toString("base64url")),
    deviceIdHash: hashDeviceToken(deviceToken)
  } });

  const start = () => startLoginCeremony(
    user.id, deviceToken, "pt-BR", startedAt, true, "USER", undefined, "REGISTERED", undefined, () => startedAt, "federated"
  );
  const [firstStart, secondStart] = await Promise.all([start(), start()]);
  const first = ceremonyOf(firstStart);
  const second = ceremonyOf(secondStart);
  assert.notEqual(first.ceremonyId, second.ceremonyId, "each federated interaction must own a separate factor challenge");
  assert.equal(first.deviceToken, deviceToken);
  assert.equal(second.deviceToken, deviceToken, "both challenges must remain bound to the trusted browser");
  assert.equal(await getLoginChallengeFactor(first.ceremonyId, deviceToken, "USER"), "totp");
  assert.equal(await getLoginChallengeFactor(second.ceremonyId, deviceToken, "USER"), "totp");

  const firstProofAt = new Date(startedAt.getTime());
  const firstCode = totpAt(secret, firstProofAt);
  let secondProofAt = new Date(firstProofAt.getTime() + 30_000);
  let secondCode = totpAt(secret, secondProofAt);
  for (let step = 0; step < 10 && secondCode === firstCode; step += 1) {
    secondProofAt = new Date(secondProofAt.getTime() + 30_000);
    secondCode = totpAt(secret, secondProofAt);
  }
  assert.notEqual(secondCode, firstCode, "the second proof must use a distinct TOTP step");
  const firstSession = await verifyLoginTotpCode(first.ceremonyId, firstCode, deviceToken, firstProofAt, "USER");
  assert.equal(await getLoginChallengeFactor(second.ceremonyId, deviceToken, "USER"), "totp",
    "completing the first interaction must not revoke the other challenge");
  const secondSession = await verifyLoginTotpCode(second.ceremonyId, secondCode, deviceToken, secondProofAt, "USER");
  assert.deepEqual((await prisma.session.findUniqueOrThrow({ where: { id: firstSession.id } })).authenticationMethods, ["federated", "google", "otp", "mfa"]);
  assert.deepEqual((await prisma.session.findUniqueOrThrow({ where: { id: secondSession.id } })).authenticationMethods, ["federated", "google", "otp", "mfa"]);
});

test("HTTP REGISTERED login preserves a password-only session for a remembered USER TOTP browser", integrationOptions, async () => {
  const user = await createTestUser({ totpSecret: createTotpSecret(), label: "registered-remembered-user" });
  const now = new Date();
  const cookie = generateDeviceToken();
  await prisma.trustedDevice.create({ data: { userId: user.id, deviceKeyHash: hashRecoveryRequestKey(randomBytes(24).toString("base64url")), deviceIdHash: hashDeviceToken(cookie),
    strongVerifiedAt: new Date(now.getTime() - MINUTE),
    rememberedUntil: new Date(now.getTime() + DAY)
  } });
  const issued = await startLoginCeremony(user.id, cookie, "pt-BR", now, false, "USER", undefined, "REGISTERED");
  assert.equal(issued.kind, "SESSION", "registered-factor selection must not cancel a valid remembered grant");
  if (issued.kind !== "SESSION") return;
  assert.equal(issued.deviceToken, cookie);
  const createdSession = await prisma.session.findUniqueOrThrow({ where: { id: issued.session.id } });
  assert.deepEqual(createdSession.authenticationMethods, ["pwd"]);
  assert.equal(createdSession.deviceIdHash, hashDeviceToken(cookie));
  assert.equal(await prisma.deviceChallenge.count({ where: { userId: user.id, status: { in: ["PENDING", "VERIFIED"] } } }), 0);
});

test("real PostgreSQL account lock crossing USER remembered-grant expiry requires fresh MFA", integrationOptions, async () => {
  const user = await createTestUser({ totpSecret: createTotpSecret(), label: "remembered-expiry-lock" });
  const beforeLock = new Date();
  const rememberedUntil = new Date(beforeLock.getTime() + 1_800);
  const cookie = generateDeviceToken();
  await prisma.trustedDevice.create({ data: { userId: user.id, deviceKeyHash: hashRecoveryRequestKey(randomBytes(24).toString("base64url")), deviceIdHash: hashDeviceToken(cookie),
    strongVerifiedAt: new Date(beforeLock.getTime() - MINUTE), rememberedUntil
  } });
  const blocker = startAccountLockHolder(user.id);
  await blocker.ready;
  const login = startLoginCeremony(user.id, cookie, "pt-BR", new Date(), false, "USER", undefined, "REGISTERED", undefined, () => new Date());
  try {
    await waitForBlockedPostgresQuery(blocker.pid(), 'FROM "User"');
    await new Promise<void>((resolve) => setTimeout(resolve, Math.max(0, rememberedUntil.getTime() - Date.now() + 180)));
  } finally {
    blocker.release();
  }
  const outcomes = await drainRaceActors([blocker.done, login]);
  assert.equal(outcomes[0]?.status, "fulfilled", "lock holder must complete cleanly");
  assert.equal(outcomes[1]?.status, "fulfilled", "the expired remembered grant must fall back to an MFA ceremony");
  if (outcomes[1]?.status !== "fulfilled") return;
  const result = outcomes[1].value as LoginCeremonyStart;
  assert.equal(result.kind, "CEREMONY", "an expired grant cannot mint a password-only USER session after lock wait");
  if (result.kind === "CEREMONY") assert.equal(result.factor, "TOTP");
  assert.equal(await prisma.session.count({ where: { userId: user.id } }), 0);
});

test("HTTP REGISTERED login still requires MFA for forced USER, ADMIN, and untrusted browsers", integrationOptions, async () => {
  const now = new Date();
  const totpSecret = createTotpSecret();
  const user = await createTestUser({ totpSecret, label: "registered-forced-user" });
  const cookie = generateDeviceToken();
  await prisma.trustedDevice.create({ data: { userId: user.id, deviceKeyHash: hashRecoveryRequestKey(randomBytes(24).toString("base64url")), deviceIdHash: hashDeviceToken(cookie),
    strongVerifiedAt: new Date(now.getTime() - MINUTE),
    rememberedUntil: new Date(now.getTime() + DAY)
  } });
  const forced = ceremonyOf(await startLoginCeremony(user.id, cookie, "pt-BR", now, true, "USER", undefined, "REGISTERED"));
  assert.equal(forced.factor, "TOTP");
  const untrusted = ceremonyOf(await startLoginCeremony(user.id, undefined, "pt-BR", now, false, "USER", undefined, "REGISTERED"));
  assert.equal(untrusted.factor, "TOTP");
  assert.notEqual(untrusted.deviceToken, cookie);

  const deviceWhere = { userId_deviceIdHash: { userId: user.id, deviceIdHash: hashDeviceToken(cookie) } };
  await prisma.trustedDevice.update({ where: deviceWhere, data: { rememberedUntil: new Date(now.getTime() - 1) } });
  const expired = ceremonyOf(await startLoginCeremony(user.id, cookie, "pt-BR", now, false, "USER", undefined, "REGISTERED"));
  assert.equal(expired.factor, "TOTP", "an expired remembered grant cannot issue a password-only session");
  await prisma.trustedDevice.update({ where: deviceWhere, data: { rememberedUntil: new Date(now.getTime() + DAY), strongVerifiedAt: null } });
  const noProof = ceremonyOf(await startLoginCeremony(user.id, cookie, "pt-BR", now, false, "USER", undefined, "REGISTERED"));
  assert.equal(noProof.factor, "TOTP", "a remembered grant without strong verification cannot bypass MFA");
  await prisma.trustedDevice.update({ where: deviceWhere, data: { strongVerifiedAt: new Date(now.getTime() + MINUTE) } });
  const futureProof = ceremonyOf(await startLoginCeremony(user.id, cookie, "pt-BR", now, false, "USER", undefined, "REGISTERED"));
  assert.equal(futureProof.factor, "TOTP", "a future-dated strong verification cannot bypass MFA");
  await prisma.trustedDevice.update({ where: deviceWhere, data: { status: "REVOKED", revokedAt: now, strongVerifiedAt: new Date(now.getTime() - MINUTE) } });
  const revoked = ceremonyOf(await startLoginCeremony(user.id, cookie, "pt-BR", now, false, "USER", undefined, "REGISTERED"));
  assert.equal(revoked.factor, "TOTP", "a revoked browser cannot bypass MFA");
  assert.notEqual(revoked.deviceToken, cookie, "a revoked browser cannot reuse its old device cookie");

  const admin = await createTestUser({ role: "ADMIN", totpSecret, label: "registered-remembered-admin" });
  const adminCookie = generateDeviceToken();
  await prisma.trustedDevice.create({ data: { userId: admin.id, deviceKeyHash: hashRecoveryRequestKey(randomBytes(24).toString("base64url")), deviceIdHash: hashDeviceToken(adminCookie),
    strongVerifiedAt: new Date(now.getTime() - MINUTE),
    rememberedUntil: new Date(now.getTime() + DAY)
  } });
  const adminChallenge = ceremonyOf(await startLoginCeremony(admin.id, adminCookie, "pt-BR", now, false, "ADMIN", undefined, "REGISTERED"));
  assert.equal(adminChallenge.factor, "TOTP");
  assert.equal(await prisma.session.count({ where: { userId: admin.id } }), 0);
});

test("first ADMIN email login is restricted to verified MFA enrollment until a factor is set up", integrationOptions, async () => {
  const admin = await createTestUser({ role: "ADMIN", emailVerified: false, label: "login-admin-remember" });
  const base = new Date();
  const { deviceToken, result } = await completeEmailLogin(admin.id, admin.email, base, "ADMIN");
  assert.ok(result.session);
  assert.equal(result.adminMfaEnrollmentRequired, true);
  const restricted = await prisma.session.findUniqueOrThrow({ where: { tokenHash: hashSessionToken(result.session!.token) } });
  assert.deepEqual(restricted.authenticationMethods, ["pwd", "otp", "admin-enrollment"]);
  assert.ok((await prisma.user.findUniqueOrThrow({ where: { id: admin.id } })).emailVerifiedAt,
    "the email ceremony verifies the address before opening the restricted enrollment session");

  const again = await startLoginCeremony(admin.id, deviceToken, "pt-BR", new Date(base.getTime() + MINUTE), false, "ADMIN");
  assert.equal(again.kind, "CEREMONY");
});

test("login email ceremonies are capped per account even after a correct password", integrationOptions, async () => {
  const user = await createTestUser({ label: "login-quota-account" });
  const base = new Date();
  let successes = 0;
  for (let i = 0; i < 30; i += 1) {
    try {
      await startLoginCeremony(user.id, undefined, "pt-BR", new Date(base.getTime() + i * 1_000));
      successes += 1;
    } catch (error) {
      assert.ok(error instanceof SecurityMutationError);
    }
  }
  assert.equal(successes, LOGIN_EMAIL_CEREMONY_ACCOUNT_LIMIT);
  assert.equal(await countLoginMails(user.email), successes);
});

test("login email ceremonies are capped per trusted client source", integrationOptions, async () => {
  // The old TEST-NET-3 host used only 240 possible values and could collide
  // with a prior fixture's source quota in this shared disposable database.
  // Use a distinct, randomly generated documentation IPv6 address instead.
  const sourceId = randomUUID().replaceAll("-", "");
  const address = `2001:db8:${sourceId.slice(0, 4)}:${sourceId.slice(4, 8)}:${sourceId.slice(8, 12)}:${sourceId.slice(12, 16)}:${sourceId.slice(16, 20)}:${sourceId.slice(20, 24)}`;
  const { createRateLimitIdentifierHash, rateLimitSource } = await import("./rate-limit-config");
  const sourceHash = createRateLimitIdentifierHash(`login-email-ceremony-source:${rateLimitSource(address)}`);
  assert.equal(await prisma.loginRateLimit.count({ where: { identifierHash: sourceHash } }), 0,
    "the source-limiter oracle requires an unused test-only address");
  const base = new Date();
  let successes = 0;
  let quotaDenials = 0;
  let step = 0;
  const recipients: string[] = [];
  for (let index = 0; index < 5; index += 1) {
    const user = await createTestUser({ label: `login-source-${index}` });
    recipients.push(user.email);
    for (let attempt = 0; attempt < LOGIN_EMAIL_CEREMONY_ACCOUNT_LIMIT; attempt += 1) {
      step += 1;
      try {
        await startLoginCeremony(user.id, undefined, "pt-BR", new Date(base.getTime() + step * 1_000), false, undefined, address);
        successes += 1;
      } catch (error) {
        assert.ok(error instanceof SecurityMutationError);
        assert.equal(getLoginCeremonyFailureStage(error), "ceremony-rate-limited",
          "an unexpected failure must not masquerade as a source quota denial");
        quotaDenials += 1;
      }
    }
  }
  assert.equal(successes, LOGIN_EMAIL_CEREMONY_SOURCE_LIMIT);
  assert.equal(quotaDenials, 5 * LOGIN_EMAIL_CEREMONY_ACCOUNT_LIMIT - LOGIN_EMAIL_CEREMONY_SOURCE_LIMIT);
  assert.equal((await prisma.loginRateLimit.findUniqueOrThrow({ where: { identifierHash: sourceHash } })).attempts,
    LOGIN_EMAIL_CEREMONY_SOURCE_LIMIT, "the shared source counter must spend exactly its cap");
  assert.equal((await Promise.all(recipients.map(countLoginMails))).reduce((sum, count) => sum + count, 0),
    successes, "the capped source may not enqueue additional login challenges");
  const extraUser = await createTestUser({ label: "login-source-post-cap" });
  await assert.rejects(startLoginCeremony(extraUser.id, undefined, "pt-BR",
    new Date(base.getTime() + (step + 1) * 1_000), false, undefined, address),
  (error: unknown) => getLoginCeremonyFailureStage(error) === "ceremony-rate-limited",
  "the next account cannot bypass the shared source quota");
  assert.equal(await countLoginMails(extraUser.email), 0);
});

test("an untrusted browser reuses its issued ceremony for 60 seconds and replaces it afterward", integrationOptions, async () => {
  const user = await createTestUser({ label: "login-untrusted-reuse" });
  const base = new Date();
  const address = `2001:db8:${randomInt(1, 0xffff).toString(16)}:${randomInt(1, 0xffff).toString(16)}::1`;
  const first = ceremonyOf(await startLoginCeremony(user.id, undefined, "pt-BR", base, false, undefined, address));
  assert.equal(first.newDevice, true);
  assert.equal(await countLoginMails(user.email), 1);

  const withinWindow = ceremonyOf(await startLoginCeremony(user.id, first.deviceToken, "pt-BR", new Date(base.getTime() + 59_000), false, undefined, address));
  assert.equal(withinWindow.ceremonyId, first.ceremonyId, "the server-issued untrusted cookie reuses its pending challenge within 60 seconds");
  assert.equal(withinWindow.deviceToken, first.deviceToken, "the cookie value remains stable without becoming trusted");
  assert.equal(await countLoginMails(user.email), 1);
  assert.equal(await countTrustedRows(user.id, first.deviceToken), 0, "reusing an untrusted cookie does not establish device trust");
  assert.equal(await prisma.deviceChallenge.count({ where: { userId: user.id, status: "PENDING" } }), 1);

  const { createRateLimitIdentifierHash, rateLimitSource } = await import("./rate-limit-config");
  const sourceId = createRateLimitIdentifierHash(`login-email-ceremony-source:${rateLimitSource(address)}`);
  const accountId = createRateLimitIdentifierHash(`login-email-ceremony-account:${user.id}`);
  assert.equal((await prisma.loginRateLimit.findUniqueOrThrow({ where: { identifierHash: sourceId } })).attempts, 1);
  assert.equal((await prisma.loginRateLimit.findUniqueOrThrow({ where: { identifierHash: accountId } })).attempts, 1);

  const afterWindow = ceremonyOf(await startLoginCeremony(user.id, withinWindow.deviceToken, "pt-BR", new Date(base.getTime() + 61_000), false, undefined, address));
  assert.equal(afterWindow.deviceToken, first.deviceToken, "a persisted untrusted-device cookie remains stable while its challenge is active");
  assert.notEqual(afterWindow.ceremonyId, first.ceremonyId, "the 60-second reuse limit still starts a fresh challenge");
  assert.equal((await prisma.deviceChallenge.findUniqueOrThrow({ where: { ceremonyIdHash: hashRecoveryRequestKey(first.ceremonyId) } })).status, "REVOKED", "a fresh challenge revokes the older pending challenge for this device");
  assert.equal(await prisma.deviceChallenge.count({ where: { userId: user.id, status: "PENDING" } }), 1);
  assert.equal(await countLoginMails(user.email), 2);
  assert.equal((await prisma.loginRateLimit.findUniqueOrThrow({ where: { identifierHash: sourceId } })).attempts, 2);
  assert.equal((await prisma.loginRateLimit.findUniqueOrThrow({ where: { identifierHash: accountId } })).attempts, 2);

  const result = await verifyLoginEmailCode(afterWindow.ceremonyId, await latestLoginCode(user.email), afterWindow.deviceToken, new Date(base.getTime() + 61_000));
  assert.ok(result.session);
  assert.equal(await countTrustedRows(user.id, first.deviceToken), 1, "the device becomes trusted only after the email proof succeeds");
});

test("a revoked trusted-device cookie cannot reuse its old login challenge", integrationOptions, async () => {
  const user = await createTestUser({ label: "login-revoked-cookie" });
  const base = new Date();
  const initial = ceremonyOf(await startLoginCeremony(user.id, undefined, "pt-BR", base));
  await verifyLoginEmailCode(initial.ceremonyId, await latestLoginCode(user.email), initial.deviceToken, base);
  const pending = ceremonyOf(await startLoginCeremony(user.id, initial.deviceToken, "pt-BR", new Date(base.getTime() + 10_000), true));
  const trustedDevice = await prisma.trustedDevice.findUniqueOrThrow({
    where: { userId_deviceIdHash: { userId: user.id, deviceIdHash: hashDeviceToken(initial.deviceToken) } },
    select: { id: true }
  });

  await revokeTrustedDevice(user.id, { id: trustedDevice.id });

  const replacement = ceremonyOf(await startLoginCeremony(user.id, initial.deviceToken, "pt-BR", new Date(base.getTime() + 11_000), true));
  assert.notEqual(replacement.deviceToken, initial.deviceToken, "a revoked device token is replaced rather than treated as a reusable untrusted cookie");
  assert.equal(replacement.newDevice, true);
  assert.notEqual(replacement.ceremonyId, pending.ceremonyId);
  assert.equal((await prisma.deviceChallenge.findUniqueOrThrow({ where: { ceremonyIdHash: hashRecoveryRequestKey(pending.ceremonyId) } })).status, "REVOKED");
  assert.equal((await prisma.trustedDevice.findUniqueOrThrow({
    where: { userId_deviceIdHash: { userId: user.id, deviceIdHash: hashDeviceToken(initial.deviceToken) } },
    select: { status: true, revokedAt: true, rememberedUntil: true, strongVerifiedAt: true }
  })).status, "REVOKED");
  assert.equal(await countTrustedRows(user.id, replacement.deviceToken), 0);
  assert.equal(await countLoginMails(user.email), 3, "initial verification, forced fresh proof, and replacement each queue one email");
});

test("a trusted-device revoke racing a blocked login start cannot leave a challenge on the revoked cookie", integrationOptions, async () => {
  const secret = createTotpSecret();
  const user = await createTestUser({ totpSecret: secret, label: "login-revoke-start-race" });
  const deviceToken = randomBytes(32).toString("base64url");
  const device = await prisma.trustedDevice.create({ data: { userId: user.id, deviceKeyHash: hashRecoveryRequestKey(randomBytes(24).toString("base64url")), deviceIdHash: hashDeviceToken(deviceToken) }, select: { id: true } });
  const now = new Date();
  const holder = startAccountLockHolder(user.id);
  let starting: Promise<{ ok: true; value: LoginCeremonyStart } | { ok: false; error: unknown }> | null = null;
  let revoking: Promise<{ ok: true } | { ok: false; error: unknown }> | null = null;
  let observationError: unknown;
  let settled: PromiseSettledResult<unknown>[];
  try {
    await withinDeadline(holder.ready, 7_000, "account-lock holder readiness");
    const deadline = Date.now() + 8_000;
    starting = startLoginCeremony(user.id, deviceToken, "pt-BR", now, true, "USER")
      .then((value) => ({ ok: true as const, value }), (error: unknown) => ({ ok: false as const, error }));
    await waitForBlockedPostgresQuery(holder.pid(), "FOR UPDATE", 1, deadline);
    revoking = revokeTrustedDevice(user.id, { id: device.id })
      .then(() => ({ ok: true as const }), (error: unknown) => ({ ok: false as const, error }));
    await waitForLoginAndRevokeBlockedOnAccount(holder.pid(), deadline);
  } catch (error) {
    observationError = error;
  } finally {
    holder.release();
    // A missing lock or failed readiness must not strand background writers.
    settled = await drainRaceActors([holder.done, ...(starting ? [starting] : []), ...(revoking ? [revoking] : [])]);
  }
  if (observationError) throw observationError;
  assert.equal(settled[0]?.status, "fulfilled", "the account lock holder must release cleanly");
  assert.ok(starting, "the actual login-start actor must have been dispatched");
  assert.ok(revoking, "the actual revoke actor must have been dispatched");
  const outcome = await starting;
  const revokeOutcome = await revoking;
  assert.equal(revokeOutcome.ok, true);
  if (!outcome.ok) assert.ok(outcome.error instanceof SecurityMutationError);

  const revoked = await prisma.trustedDevice.findUniqueOrThrow({ where: { id: device.id }, select: { status: true } });
  assert.equal(revoked.status, "REVOKED");
  assert.equal(await prisma.deviceChallenge.count({ where: { userId: user.id, deviceIdHash: hashDeviceToken(deviceToken), status: { in: ["PENDING", "VERIFIED"] }, consumedAt: null } }), 0);
  // The login transaction entered the PostgreSQL queue first, so returning
  // the former cookie before a later revocation may be legitimate. The
  // separate forced revoke-first test below asserts the opposite order and
  // rejects returning that revoked cookie, even with no lingering challenge.
});

test("a PostgreSQL revoke-first lock queue never returns an obsolete trusted-device cookie", integrationOptions, async () => {
  const user = await createTestUser({ totpSecret: createTotpSecret(), label: "login-revoke-first-order" });
  const deviceToken = randomBytes(32).toString("base64url");
  const device = await prisma.trustedDevice.create({
    data: { userId: user.id, deviceKeyHash: hashRecoveryRequestKey(randomBytes(24).toString("base64url")), deviceIdHash: hashDeviceToken(deviceToken) },
    select: { id: true }
  });
  const now = new Date();
  const holder = startAccountLockHolder(user.id);
  let revoking: Promise<{ ok: true } | { ok: false; error: unknown }> | null = null;
  let starting: Promise<{ ok: true; value: LoginCeremonyStart } | { ok: false; error: unknown }> | null = null;
  let observationError: unknown;
  let settled: PromiseSettledResult<unknown>[];
  try {
    await withinDeadline(holder.ready, 7_000, "revoke-first holder readiness");
    const deadline = Date.now() + 8_000;
    // The revoker MUST enter PostgreSQL's account-row lock queue first.
    revoking = revokeTrustedDevice(user.id, { id: device.id }).then(
      () => ({ ok: true as const }),
      (error: unknown) => ({ ok: false as const, error })
    );
    await waitForBlockedPostgresQuery(holder.pid(), "FOR KEY SHARE", 1, deadline);
    starting = startLoginCeremony(user.id, deviceToken, "pt-BR", now, true, "USER").then(
      (value) => ({ ok: true as const, value }),
      (error: unknown) => ({ ok: false as const, error })
    );
    await waitForLoginAndRevokeBlockedOnAccount(holder.pid(), deadline);
  } catch (error) {
    observationError = error;
  } finally {
    holder.release();
    settled = await drainRaceActors([holder.done, ...(revoking ? [revoking] : []), ...(starting ? [starting] : [])]);
  }
  if (observationError) throw observationError;
  assert.equal(settled[0]?.status, "fulfilled", "the first-queued lock holder must release cleanly");
  assert.ok(revoking, "the revoke actor must enter the lock queue");
  assert.ok(starting, "the login actor must enter the lock queue after revoke");
  const revoked = await revoking;
  const start = await starting;
  assert.equal(revoked.ok, true, "revoke must finish successfully before login can proceed");
  // PostgreSQL queue admission, not JavaScript callback delivery order,
  // establishes revoke-first serialization. Cross-connection Promise callbacks
  // can fire in either order after the actual database commits.
  if (start.ok) {
    assert.equal(start.value.kind, "CEREMONY");
    assert.notEqual(start.value.deviceToken, deviceToken,
      "the successful start after revoke must not expose the old trusted-device cookie");
  } else {
    assert.ok(start.error instanceof SecurityMutationError, "a serializable conflict must fail safely");
  }
  assert.equal((await prisma.trustedDevice.findUniqueOrThrow({
    where: { id: device.id }, select: { status: true }
  })).status, "REVOKED");
  assert.equal(await prisma.deviceChallenge.count({
    where: { userId: user.id, deviceIdHash: hashDeviceToken(deviceToken),
      status: { in: ["PENDING", "VERIFIED"] }, consumedAt: null }
  }), 0);
  const next = ceremonyOf(await startLoginCeremony(user.id, deviceToken, "pt-BR", new Date(now.getTime() + 1_000), true, "USER"));
  assert.notEqual(next.deviceToken, deviceToken, "a fresh attempt after completed revoke must also rotate the cookie");
});

test("a trusted-device revoke racing TOTP verification invalidates the blocked challenge", integrationOptions, async () => {
  const secret = createTotpSecret();
  const user = await createTestUser({ totpSecret: secret, label: "login-revoke-verify-race" });
  const deviceToken = randomBytes(32).toString("base64url");
  const device = await prisma.trustedDevice.create({ data: { userId: user.id, deviceKeyHash: hashRecoveryRequestKey(randomBytes(24).toString("base64url")), deviceIdHash: hashDeviceToken(deviceToken) }, select: { id: true } });
  const now = new Date();
  const ceremony = ceremonyOf(await startLoginCeremony(user.id, deviceToken, "pt-BR", now, true, "USER"));
  const sessionsBefore = await prisma.session.count({ where: { userId: user.id } });
  const holder = startAccountLockHolder(user.id);
  let verification: Promise<{ ok: true; value: Awaited<ReturnType<typeof verifyLoginTotpCode>> } | { ok: false; error: unknown }> | null = null;
  let revoking: Promise<{ ok: true } | { ok: false; error: unknown }> | null = null;
  let observationError: unknown;
  let settled: PromiseSettledResult<unknown>[];
  try {
    await withinDeadline(holder.ready, 7_000, "account-lock holder readiness");
    const deadline = Date.now() + 8_000;
    verification = verifyLoginTotpCode(ceremony.ceremonyId, totpAt(secret, now), deviceToken, now, "USER")
      .then((value) => ({ ok: true as const, value }), (error: unknown) => ({ ok: false as const, error }));
    await waitForBlockedPostgresQuery(holder.pid(), "FOR UPDATE", 1, deadline);
    revoking = revokeTrustedDevice(user.id, { id: device.id })
      .then(() => ({ ok: true as const }), (error: unknown) => ({ ok: false as const, error }));
    await waitForLoginAndRevokeBlockedOnAccount(holder.pid(), deadline);
  } catch (error) {
    observationError = error;
  } finally {
    holder.release();
    settled = await drainRaceActors([holder.done, ...(verification ? [verification] : []), ...(revoking ? [revoking] : [])]);
  }
  if (observationError) throw observationError;
  assert.equal(settled[0]?.status, "fulfilled", "the account lock holder must release cleanly");
  assert.ok(verification, "the actual TOTP verifier must have been dispatched");
  assert.ok(revoking, "the actual revoke actor must have been dispatched");
  const outcome = await verification;
  const revokeOutcome = await revoking;
  assert.equal(revokeOutcome.ok, true);
  if (!outcome.ok) assert.ok(outcome.error instanceof SecurityMutationError);

  assert.equal((await prisma.trustedDevice.findUniqueOrThrow({ where: { id: device.id }, select: { status: true } })).status, "REVOKED");
  const finalChallenge = await prisma.deviceChallenge.findUniqueOrThrow({ where: { ceremonyIdHash: hashRecoveryRequestKey(ceremony.ceremonyId) }, select: { status: true, consumedAt: true } });
  assert.equal(finalChallenge.status, "REVOKED");
  if (outcome.ok) {
    assert.notEqual(finalChallenge.consumedAt, null, "a verification serialized before revocation may finish and consume its challenge");
    assert.equal(await prisma.session.count({ where: { userId: user.id } }), sessionsBefore + 1);
  } else {
    assert.equal(finalChallenge.consumedAt, null);
    assert.equal(await prisma.session.count({ where: { userId: user.id } }), sessionsBefore);
    assert.equal((await prisma.totpFactor.findUniqueOrThrow({ where: { userId: user.id }, select: { lastUsedStep: true } })).lastUsedStep, null);
  }
});

test("concurrent login ceremony starts cannot exceed the account quota", integrationOptions, async () => {
  const user = await createTestUser({ label: "login-quota-race" });
  const base = new Date();
  const results = await Promise.allSettled(Array.from({ length: 20 }, () => startLoginCeremony(user.id, undefined, "pt-BR", base)));
  for (const result of results) {
    if (result.status === "rejected") assert.ok(result.reason instanceof SecurityMutationError);
  }
  const successes = results.filter((result) => result.status === "fulfilled").length;
  assert.ok(successes >= 1, "concurrent starts still let a legitimate ceremony through");
  assert.ok(successes <= LOGIN_EMAIL_CEREMONY_ACCOUNT_LIMIT);
  assert.equal(await countLoginMails(user.email), successes);
});

test("a repeated trusted-device start within 60 seconds reuses the pending ceremony", integrationOptions, async () => {
  const user = await createTestUser({ label: "login-reuse" });
  const base = new Date();
  const { deviceToken: token } = await completeEmailLogin(user.id, user.email, base);
  const mailsBefore = await countLoginMails(user.email);
  const at = (ms: number) => new Date(base.getTime() + ms);

  const first = ceremonyOf(await startLoginCeremony(user.id, token, "pt-BR", at(10_000), true));
  assert.equal(await countLoginMails(user.email), mailsBefore + 1);

  const reused = ceremonyOf(await startLoginCeremony(user.id, token, "pt-BR", at(30_000), true));
  assert.equal(reused.ceremonyId, first.ceremonyId);
  assert.equal(await countLoginMails(user.email), mailsBefore + 1, "a reused ceremony queues no new email");

  const fresh = ceremonyOf(await startLoginCeremony(user.id, token, "pt-BR", at(71_000), true));
  assert.notEqual(fresh.ceremonyId, first.ceremonyId);
  assert.equal(await countLoginMails(user.email), mailsBefore + 2);
});

test("an emailed proof does not spend the recovery-code verification budget", integrationOptions, async () => {
  const secret = createTotpSecret();
  const user = await createTestUser({ totpSecret: secret, label: "login-recovery" });
  const base = new Date();
  // The verification window of the earlier full login expires before the recovery attempt.
  const later = new Date(base.getTime() + 20 * MINUTE);
  const completed = await completeEmailAndTotpLogin(user, secret, base);
  assert.ok(completed.session.token);

  const recoveryCode = generateRecoveryCode();
  await prisma.recoveryCode.create({ data: { userId: user.id, codeHash: hashRecoveryCode(recoveryCode) } });
  await seedOidcArtifact(user.id);

  const ceremony = ceremonyOf(await startLoginCeremony(user.id, completed.deviceToken, "pt-BR", later, true));
  assert.equal(ceremony.factor, "TOTP");
  const challenge = await prisma.deviceChallenge.findUnique({ where: { ceremonyIdHash: hashRecoveryRequestKey(ceremony.ceremonyId) }, select: { status: true, emailVerifiedAt: true } });
  assert.equal(challenge?.status, "VERIFIED");
  assert.equal(challenge?.emailVerifiedAt, null);

  assert.deepEqual(await verifyLoginRecoveryCode(ceremony.ceremonyId, recoveryCode, ceremony.deviceToken, later), { kind: "EMAIL_REQUIRED" });
  assert.deepEqual(await verifyLoginEmailCode(ceremony.ceremonyId, await latestLoginCode(user.email), ceremony.deviceToken, later), { requiresTotp: true, session: null });

  // Successful proofs refund only their reservation; the three failed recovery guesses remain counted.
  for (let index = 0; index < 3; index += 1) {
    await assert.rejects(verifyLoginRecoveryCode(ceremony.ceremonyId, generateRecoveryCode(), ceremony.deviceToken, later), SecurityMutationError);
  }
  const recovered = await verifyLoginRecoveryCode(ceremony.ceremonyId, recoveryCode, ceremony.deviceToken, later);
  assert.ok(recovered.kind === "RECOVERED");
  assert.ok(recovered.session.token);
  const { createRateLimitIdentifierHash, rateLimitSource } = await import("./rate-limit-config");
  assert.equal((await prisma.loginRateLimit.findUniqueOrThrow({ where: { identifierHash: createRateLimitIdentifierHash(`login-verification-user:${user.id}`) } })).attempts, 3);

  const factor = await prisma.totpFactor.findUnique({ where: { userId: user.id }, select: { status: true } });
  assert.equal(factor?.status, "REVOKED");
  assert.equal(await prisma.recoveryCode.count({ where: { userId: user.id } }), 0);
  assert.equal(await countOidcArtifacts(user.id), 0);
});

test("disabling TOTP purges OIDC artifacts and revokes sessions for that account only", integrationOptions, async () => {
  const secret = createTotpSecret();
  const user = await createTestUser({ totpSecret: secret, label: "oidc-totp-disable" });
  const other = await createTestUser({ label: "oidc-totp-other" });
  const base = new Date();
  await seedOidcArtifact(user.id);
  await seedOidcArtifact(other.id);
  const session = await prisma.session.create({ data: { userId: user.id, tokenHash: `int-${randomUUID()}`, expiresAt: new Date(base.getTime() + DAY) }, select: { id: true } });

  await disableTotp(user.id, totpAt(secret, base), base);

  assert.equal(await countOidcArtifacts(user.id), 0);
  assert.equal(await countOidcArtifacts(other.id), 1);
  const stored = await prisma.session.findUniqueOrThrow({ where: { id: session.id }, select: { revokedAt: true } });
  assert.notEqual(stored.revokedAt, null);
});

test("recovery-code verification rechecks active account state under the account lock", integrationOptions, async () => {
  const user = await createTestUser({ label: "recovery-code-account-lock" });
  const code = generateRecoveryCode();
  const recoveryCode = await prisma.recoveryCode.create({ data: { userId: user.id, codeHash: hashRecoveryCode(code) }, select: { id: true } });
  let blockerPid = 0;
  let locked!: () => void;
  let release!: () => void;
  const ready = new Promise<void>((resolve) => { locked = resolve; });
  const gate = new Promise<void>((resolve) => { release = resolve; });
  const blocker = prisma.$transaction(async (transaction) => {
    [{ pid: blockerPid }] = await transaction.$queryRaw<Array<{ pid: number }>>`SELECT pg_backend_pid() AS pid`;
    await transaction.$queryRaw`SELECT "id" FROM "User" WHERE "id" = ${user.id} FOR UPDATE`;
    locked();
    await gate;
    await transaction.user.update({ where: { id: user.id }, data: { accountStatus: "BLOCKED" } });
  }, { timeout: 10_000 });
  await ready;

  const verification = verifyRecoveryCode(user.id, code).then((ok) => ({ ok: true as const, value: ok }), (error: unknown) => ({ ok: false as const, error }));
  try {
    await waitForBlockedPostgresQuery(blockerPid, "FOR UPDATE");
  } finally {
    release();
  }
  await blocker;
  const outcome = await verification;
  assert.equal(outcome.ok, false, "a blocked account must not consume a recovery code");
  if (!outcome.ok) assert.ok(outcome.error instanceof SecurityMutationError);
  assert.equal((await prisma.recoveryCode.findUniqueOrThrow({ where: { id: recoveryCode.id }, select: { usedAt: true } })).usedAt, null);
});

test("recovery-code regeneration rechecks active account state under the account lock", integrationOptions, async () => {
  const secret = createTotpSecret();
  const user = await createTestUser({ totpSecret: secret, label: "recovery-code-regeneration-lock" });
  const now = new Date();
  let blockerPid = 0;
  let locked!: () => void;
  let release!: () => void;
  const ready = new Promise<void>((resolve) => { locked = resolve; });
  const gate = new Promise<void>((resolve) => { release = resolve; });
  const blocker = prisma.$transaction(async (transaction) => {
    [{ pid: blockerPid }] = await transaction.$queryRaw<Array<{ pid: number }>>`SELECT pg_backend_pid() AS pid`;
    await transaction.$queryRaw`SELECT "id" FROM "User" WHERE "id" = ${user.id} FOR UPDATE`;
    locked();
    await gate;
    await transaction.user.update({ where: { id: user.id }, data: { accountStatus: "BLOCKED" } });
  }, { timeout: 10_000 });
  await ready;

  const regeneration = regenerateRecoveryCodes(user.id, totpAt(secret, now), now).then((codes) => ({ ok: true as const, codes }), (error: unknown) => ({ ok: false as const, error }));
  try {
    await waitForBlockedPostgresQuery(blockerPid, "FOR UPDATE");
  } finally {
    release();
  }
  await blocker;
  const outcome = await regeneration;
  assert.equal(outcome.ok, false, "a blocked account must not rotate recovery codes");
  if (!outcome.ok) assert.ok(outcome.error instanceof SecurityMutationError);
  assert.equal(await prisma.recoveryCode.count({ where: { userId: user.id } }), 0);
  assert.equal((await prisma.totpFactor.findUniqueOrThrow({ where: { userId: user.id }, select: { lastUsedStep: true } })).lastUsedStep, null);
});

test("an approved account recovery purges OIDC artifacts for that account only", integrationOptions, async () => {
  const secret = createTotpSecret();
  const owner = await createTestUser({ totpSecret: secret, label: "oidc-recovery-owner" });
  const other = await createTestUser({ label: "oidc-recovery-other" });
  await seedOidcArtifact(owner.id);
  await seedOidcArtifact(other.id);

  const start = new Date();
  const recovery = await startMultiMethodRecovery(owner.email, "USER", { proofs: ["EMAIL", "TOTP"], adminReview: false }, "pt-BR", start);
  const code = (await queuedEmails(owner.email)).filter((message) => message.kind === "ACCOUNT_RECOVERY").at(-1)?.code;
  assert.match(code ?? "", /^\d{6}$/u);
  await verifyMultiMethodRecoveryEmail(recovery.requestId, recovery.requestKey, recovery.browserToken, code!, "USER", start);
  await verifyMultiMethodRecoveryTotp(recovery.requestId, recovery.requestKey, recovery.browserToken, totpAt(secret, start), "USER", start);
  await consumeApprovedAccountRecovery(recovery.requestId, recovery.requestKey, "integration-oidc-password-1", start, "USER", recovery.browserToken);

  assert.equal(await countOidcArtifacts(owner.id), 0);
  assert.equal(await countOidcArtifacts(other.id), 1);
});


test("successful email and TOTP ceremonies preserve the shared verification failure budget", integrationOptions, async () => {
  const secret = createTotpSecret();
  const user = await createTestUser({ totpSecret: secret, label: "mfa-success-budget" });
  const base = new Date();
  for (let index = 0; index < 4; index += 1) await completeEmailAndTotpLogin(user, secret, new Date(base.getTime() + index * 60_000));
  assert.equal(await prisma.loginRateLimit.count({ where: { identifierHash: (await import("./rate-limit-config")).createRateLimitIdentifierHash(`login-verification-user:${user.id}`), attempts: { gt: 0 } } }), 0);
});

test("aged trusted-device tokens are revoked and cannot restore a remembered grant", integrationOptions, async () => {
  const user = await createTestUser({ label: "device-aged" });
  const base = new Date();
  const { deviceToken } = await completeEmailLogin(user.id, user.email, base);
  await prisma.trustedDevice.updateMany({ where: { userId: user.id }, data: { createdAt: new Date(base.getTime() - DEVICE_TRUST_TTL_MS), lastSeenAt: base } });
  const replay = ceremonyOf(await startLoginCeremony(user.id, deviceToken, "pt-BR", base));
  assert.equal(replay.newDevice, true);
  assert.notEqual(replay.deviceToken, deviceToken);
  const aged = await prisma.trustedDevice.findUniqueOrThrow({ where: { userId_deviceIdHash: { userId: user.id, deviceIdHash: hashDeviceToken(deviceToken) } } });
  assert.equal(aged.status, "REVOKED");
  assert.ok(aged.revokedAt);
  assert.equal(aged.rememberedUntil, null);
});

test("forced reauthentication on a remembered browser still requires MFA", integrationOptions, async () => {
  const user = await createTestUser({ label: "fresh-reauth" });
  const base = new Date();
  const { deviceToken } = await completeEmailLogin(user.id, user.email, base);
  const forced = ceremonyOf(await startLoginCeremony(user.id, deviceToken, "pt-BR", new Date(base.getTime() + 1000), true, "USER"));
  assert.equal(forced.factor, "EMAIL");
  await assert.rejects(verifyLoginTotpCode(forced.ceremonyId, "000000", forced.deviceToken, base, "USER"), SecurityMutationError);
});


test("failed email proofs remain limited across ceremonies after successful proofs", integrationOptions, async () => {
  const user = await createTestUser({ label: "mfa-failures-persist" });
  const base = new Date();
  const first = ceremonyOf(await startLoginCeremony(user.id, undefined, "pt-BR", base));
  const firstCode = await latestLoginCode(user.email);
  const firstWrong = firstCode === "000000" ? "000001" : "000000";
  for (let attempt = 0; attempt < 4; attempt += 1) await assert.rejects(verifyLoginEmailCode(first.ceremonyId, firstWrong, first.deviceToken, base), SecurityMutationError);
  await verifyLoginEmailCode(first.ceremonyId, await latestLoginCode(user.email), first.deviceToken, base);
  const { createRateLimitIdentifierHash, rateLimitSource } = await import("./rate-limit-config");
  const identifierHash = createRateLimitIdentifierHash(`login-verification-user:${user.id}`);
  assert.equal((await prisma.loginRateLimit.findUniqueOrThrow({ where: { identifierHash } })).attempts, 4, "successful proof preserves four failures");
  const second = ceremonyOf(await startLoginCeremony(user.id, undefined, "pt-BR", new Date(base.getTime() + 1000)));
  const secondCode = await latestLoginCode(user.email);
  await assert.rejects(verifyLoginEmailCode(second.ceremonyId, secondCode === "000000" ? "000001" : "000000", second.deviceToken, base), SecurityMutationError);
  assert.equal((await prisma.loginRateLimit.findUniqueOrThrow({ where: { identifierHash } })).attempts, 5, "failure on another ceremony reaches shared limit");
  await assert.rejects(verifyLoginEmailCode(second.ceremonyId, await latestLoginCode(user.email), second.deviceToken, base), SecurityMutationError);
});
