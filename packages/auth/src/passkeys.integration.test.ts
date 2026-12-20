import { after, test } from "node:test";
import assert from "node:assert/strict";
import { createHash, createHmac, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { isoCBOR } from "@simplewebauthn/server/helpers";
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from "@simplewebauthn/server";
import { prisma, PrismaClient } from "@virki/database";
import { createTestUser, integrationOptions, queuedEmails, seedAdminSessionWithElevation } from "./integration-fixtures";
import { changeAdministrativePassword, startSecurityElevation, verifySecurityElevation } from "./administration";
import { confirmTotpEnrollment, consumeApprovedAccountRecovery, createTotpSecret, hashRecoveryRequestKey, startTotpEnrollment } from "./security";
import { startMultiMethodRecovery, startRecoveryPasskeyAssertion, finishRecoveryPasskeyAssertion, verifyMultiMethodRecoveryEmail } from "./recovery-methods";
import { authenticateUser, hashSessionToken } from "./index";
import { getOidcAuthenticationContext } from "../../../apps/issuer/src/authorization-policy";
import {
  createPasskeyBrowserToken,
  finishPasskeyAuthentication,
  finishPasskeyRegistration,
  hashPasskeyChallenge,
  listUserPasskeys,
  mutatePasskey,
  startPasskeyAuthentication,
  startPasskeyRegistration
} from "./passkeys";

// Real lock observations must not consume the same three application pool
// connections as a lock holder and two concurrently blocked passkey writers.
const lockObserver = new PrismaClient();
after(async () => { await Promise.all([prisma.$disconnect(), lockObserver.$disconnect()]); });

const rpID = "portal.biel.dev.br";
const origin = "https://portal.biel.dev.br";
const sha = (value: Buffer | string) => createHash("sha256").update(value).digest();

function totpCodeForFixture(secret: string, now: Date) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bytes: number[] = [];
  let bits = 0;
  let buffer = 0;
  for (const character of secret) {
    buffer = (buffer << 5) | alphabet.indexOf(character);
    bits += 5;
    if (bits >= 8) { bytes.push((buffer >>> (bits - 8)) & 255); bits -= 8; }
  }
  const step = Math.floor(now.getTime() / 30_000);
  const digest = createHmac("sha1", Buffer.from(bytes)).update(Buffer.from(step.toString(16).padStart(16, "0"), "hex")).digest();
  return String((digest.readUInt32BE(digest[digest.length - 1]! & 15) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

async function freshTotpCodeForFixture(userId: string, secret: string): Promise<string> {
  const factor = await prisma.totpFactor.findUniqueOrThrow({ where: { userId }, select: { lastUsedStep: true } });
  const step = Math.floor(Date.now() / 30_000);
  if (factor.lastUsedStep !== null && step <= factor.lastUsedStep) {
    const nextStepAt = (factor.lastUsedStep + 1) * 30_000 + 100;
    await new Promise(resolve => setTimeout(resolve, Math.max(0, nextStepAt - Date.now())));
  }
  return totpCodeForFixture(secret, new Date());
}

test("registration challenge cannot survive second-factor enrollment/confirmation", integrationOptions, async () => {
  for (const change of ["pending", "active"] as const) {
    const user = await createTestUser({ label: `passkey-factor-switch-${change}` });
    const session = await prisma.session.create({ data: { userId: user.id, tokenHash: randomBytes(32).toString("hex"), expiresAt: new Date(Date.now() + 60_000) } });
    const nonce = createPasskeyBrowserToken();
    const registration = await startPasskeyRegistration(user.id, session.id, user.password, nonce);
    const factor = await startTotpEnrollment(user.id, user.email);
    if (change === "active") {
      const now = new Date();
      await confirmTotpEnrollment(user.id, totpCodeForFixture(factor.secret, now), now);
      assert.equal((await prisma.user.findUniqueOrThrow({ where: { id: user.id } })).secondFactorMethod, "TOTP");
    } else {
      assert.equal((await prisma.totpFactor.findUniqueOrThrow({ where: { userId: user.id } })).status, "PENDING");
    }
    await assert.rejects(finishPasskeyRegistration(user.id, session.id, nonce, registerResponse(authenticator(), registration.challenge), "Should not exist"));
    assert.equal(await prisma.passkeyCredential.count({ where: { userId: user.id } }), 0, "factor transition must not install a credential");
    assert.equal(await prisma.auditLog.count({ where: { actorUserId: user.id, eventType: "PASSKEY_REGISTERED" } }), 0, "factor transition must not emit successful registration audit");
  }
});

test("ACTIVE TOTP registration succeeds with fresh proof; revoking the factor invalidates another pending challenge", integrationOptions, async () => {
  const user = await createTestUser({ label: "passkey-totp-fresh" });
  const session = await prisma.session.create({ data: { userId: user.id, tokenHash: randomBytes(32).toString("hex"), expiresAt: new Date(Date.now() + 60_000) } });
  const { secret } = await startTotpEnrollment(user.id, user.email);
  const previousWindow = new Date(Date.now() - 30_000);
  await confirmTotpEnrollment(user.id, totpCodeForFixture(secret, previousWindow), previousWindow);

  const firstNonce = createPasskeyBrowserToken();
  const first = await startPasskeyRegistration(user.id, session.id, user.password, firstNonce, rpID, totpCodeForFixture(secret, new Date()));
  await finishPasskeyRegistration(user.id, session.id, firstNonce, registerResponse(authenticator(), first.challenge), "Allowed with active TOTP");
  assert.equal(await prisma.passkeyCredential.count({ where: { userId: user.id } }), 1);

  const secondNonce = createPasskeyBrowserToken();
  const nextWindow = new Date(Date.now() + 30_000);
  const pending = await startPasskeyRegistration(user.id, session.id, user.password, secondNonce, rpID, totpCodeForFixture(secret, nextWindow));
  // The ordinary disableTotp flow also revokes sessions. Change just this
  // factor state under the canonical User lock to prove factor fencing itself.
  await prisma.$transaction(async tx => {
    await tx.$queryRaw`SELECT "id" FROM "User" WHERE "id" = ${user.id} FOR UPDATE`;
    await tx.totpFactor.update({ where: { userId: user.id }, data: { status: "REVOKED" } });
  });
  await assert.rejects(finishPasskeyRegistration(user.id, session.id, secondNonce, registerResponse(authenticator(), pending.challenge), "Should not exist"));
  assert.equal(await prisma.passkeyCredential.count({ where: { userId: user.id } }), 1);
  assert.equal(await prisma.auditLog.count({ where: { actorUserId: user.id, eventType: "PASSKEY_REGISTERED" } }), 1);
});

async function awaitBlockedOn(blockingPid: number, minimumWaiters = 1) {
  const until = Date.now() + 6_000;
  while (Date.now() < until) {
    const rows = await lockObserver.$queryRaw<Array<{ direct: number; userWaiters: number }>>`
      SELECT
        COUNT(*) FILTER (WHERE wait_event_type = 'Lock'
          AND ${blockingPid} = ANY(pg_blocking_pids(pid)))::int AS direct,
        COUNT(*) FILTER (WHERE wait_event_type = 'Lock'
          AND query LIKE '%FROM "User"%' AND query LIKE '%FOR UPDATE%')::int AS "userWaiters"
      FROM pg_stat_activity WHERE pid <> ${blockingPid}
    `;
    // Row-lock queues may be holder -> first waiter -> second waiter: only
    // one pg_blocking_pids() edge can point directly to the holder. For the
    // two-writer case require both genuine User FOR UPDATE waiters plus at
    // least one direct edge to our known holder, not two direct PID matches.
    const state = rows[0];
    if (minimumWaiters === 1 ? (state?.direct ?? 0) >= 1
      : (state?.direct ?? 0) >= 1 && (state?.userWaiters ?? 0) >= minimumWaiters) return;
    await new Promise(resolve => setTimeout(resolve, 15));
  }
  throw new Error(`Expected ${minimumWaiters} physical PostgreSQL lock waiter(s) did not occur`);
}

function authenticator() {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const jwk = publicKey.export({ format: "jwk" });
  const key = isoCBOR.encode(new Map<number, number | Uint8Array>([[1, 2], [3, -7], [-1, 1], [-2, Buffer.from(jwk.x!, "base64url")], [-3, Buffer.from(jwk.y!, "base64url")]]));
  return { credentialId: randomBytes(32).toString("base64url"), key, privateKey };
}

function clientData(type: "webauthn.create" | "webauthn.get", challenge: string, targetOrigin = origin) {
  return Buffer.from(JSON.stringify({ type, challenge, origin: targetOrigin, crossOrigin: false })).toString("base64url");
}

function registerResponse(key: ReturnType<typeof authenticator>, challenge: string, flags = 0x45, targetRpID = rpID, targetOrigin = origin): RegistrationResponseJSON {
  const identifier = Buffer.from(key.credentialId, "base64url");
  const data = Buffer.concat([
    sha(targetRpID), Buffer.from([flags, 0, 0, 0, 0]), Buffer.alloc(16),
    Buffer.from([identifier.length >> 8, identifier.length & 255]), identifier, Buffer.from(key.key)
  ]);
  const attestation = isoCBOR.encode(new Map<string, string | Map<string, never> | Uint8Array>([["fmt", "none"], ["attStmt", new Map<string, never>()], ["authData", data]]));
  return {
    id: key.credentialId, rawId: key.credentialId, type: "public-key",
    response: { clientDataJSON: clientData("webauthn.create", challenge, targetOrigin), attestationObject: Buffer.from(attestation).toString("base64url"), transports: ["internal"] },
    clientExtensionResults: {}, authenticatorAttachment: "platform"
  };
}

test("ADMIN hub registration requires a fresh independent elevation and rejects stale role/session", integrationOptions, async (t) => {
  const previousGlobal = process.env.VIRKI_PASSKEYS_ENABLED;
  const previousAdmin = process.env.VIRKI_ADMIN_PASSKEYS_ENABLED;
  process.env.VIRKI_PASSKEYS_ENABLED = "true";
  process.env.VIRKI_ADMIN_PASSKEYS_ENABLED = "true";
  t.after(() => {
    if (previousGlobal === undefined) delete process.env.VIRKI_PASSKEYS_ENABLED; else process.env.VIRKI_PASSKEYS_ENABLED = previousGlobal;
    if (previousAdmin === undefined) delete process.env.VIRKI_ADMIN_PASSKEYS_ENABLED; else process.env.VIRKI_ADMIN_PASSKEYS_ENABLED = previousAdmin;
  });
  const adminTotpSecret = createTotpSecret();
  const admin = await createTestUser({ label: "admin-passkey-hub", role: "ADMIN", totpSecret: adminTotpSecret });
  const bare = await prisma.session.create({ data: { userId: admin.id, tokenHash: randomBytes(32).toString("hex"), expiresAt: new Date(Date.now() + 60_000) } });
  await assert.rejects(startPasskeyRegistration(admin.id, bare.id, admin.password, createPasskeyBrowserToken(), "hub.biel.dev.br", "", "ADMIN"),
    "normal password without independent admin elevation cannot enroll");

  const { sessionId, elevationId } = await seedAdminSessionWithElevation(admin.id, "ADMIN_CREDENTIAL_CHANGE");
  await prisma.securityElevation.update({ where: { id: elevationId }, data: { activatedAt: new Date() } });
  const firstToken = createPasskeyBrowserToken();
  const first = await startPasskeyRegistration(admin.id, sessionId, admin.password, firstToken, "hub.biel.dev.br", await freshTotpCodeForFixture(admin.id, adminTotpSecret), "ADMIN");
  assert.equal(first.authenticatorSelection?.residentKey, "required", "ADMIN recovery enrollment must produce discoverable credentials");
  const key = authenticator();
  await finishPasskeyRegistration(admin.id, sessionId, firstToken,
    registerResponse(key, first.challenge, 0x45, "hub.biel.dev.br", "https://hub.biel.dev.br"), "Hub recovery key", "hub.biel.dev.br", "ADMIN");
  const credential = await prisma.passkeyCredential.findUniqueOrThrow({ where: { credentialId: key.credentialId } });
  assert.equal(credential.rpID, "hub.biel.dev.br");
  assert.equal((await listUserPasskeys(admin.id, "ADMIN", "hub.biel.dev.br")).length, 1);
  assert.equal((await listUserPasskeys(admin.id)).length, 0, "hub credential never appears in USER RP inventory");

  const staleToken = createPasskeyBrowserToken();
  const stale = await startPasskeyRegistration(admin.id, sessionId, admin.password, staleToken, "hub.biel.dev.br", await freshTotpCodeForFixture(admin.id, adminTotpSecret), "ADMIN");
  await prisma.securityElevation.update({ where: { id: elevationId }, data: { status: "REVOKED", revokedAt: new Date() } });
  await assert.rejects(finishPasskeyRegistration(admin.id, sessionId, staleToken,
    registerResponse(authenticator(), stale.challenge, 0x45, "hub.biel.dev.br", "https://hub.biel.dev.br"), "Stale elevation", "hub.biel.dev.br", "ADMIN"));

  const { sessionId: secondSession, elevationId: secondElevation } = await seedAdminSessionWithElevation(admin.id, "ADMIN_CREDENTIAL_CHANGE");
  await prisma.securityElevation.update({ where: { id: secondElevation }, data: { activatedAt: new Date() } });
  const roleToken = createPasskeyBrowserToken();
  const started = await startPasskeyRegistration(admin.id, secondSession, admin.password, roleToken, "hub.biel.dev.br", await freshTotpCodeForFixture(admin.id, adminTotpSecret), "ADMIN");
  await prisma.user.update({ where: { id: admin.id }, data: { role: "USER" } });
  await assert.rejects(finishPasskeyRegistration(admin.id, secondSession, roleToken,
    registerResponse(authenticator(), started.challenge, 0x45, "hub.biel.dev.br", "https://hub.biel.dev.br"), "Role changed", "hub.biel.dev.br", "ADMIN"));
  assert.equal(await prisma.passkeyCredential.count({ where: { userId: admin.id, rpID: "hub.biel.dev.br" } }), 1);
});

test("elevated ADMIN passkey registration keeps the proof policy binding through commit", integrationOptions, async (t) => {
  const previousGlobal = process.env.VIRKI_PASSKEYS_ENABLED;
  const previousAdmin = process.env.VIRKI_ADMIN_PASSKEYS_ENABLED;
  process.env.VIRKI_PASSKEYS_ENABLED = "true";
  process.env.VIRKI_ADMIN_PASSKEYS_ENABLED = "true";
  t.after(() => {
    if (previousGlobal === undefined) delete process.env.VIRKI_PASSKEYS_ENABLED; else process.env.VIRKI_PASSKEYS_ENABLED = previousGlobal;
    if (previousAdmin === undefined) delete process.env.VIRKI_ADMIN_PASSKEYS_ENABLED; else process.env.VIRKI_ADMIN_PASSKEYS_ENABLED = previousAdmin;
  });

  const admin = await createTestUser({ label: "admin-passkey-elevated-only", role: "ADMIN", totpSecret: createTotpSecret() });
  const { sessionId, elevationId } = await seedAdminSessionWithElevation(admin.id, "ADMIN_CREDENTIAL_CHANGE");
  await prisma.securityElevation.update({ where: { id: elevationId }, data: { activatedAt: new Date() } });
  const browserNonce = createPasskeyBrowserToken();
  const options = await startPasskeyRegistration(admin.id, sessionId, "", browserNonce, "hub.biel.dev.br", "", "ADMIN", false, true);
  const key = authenticator();

  await finishPasskeyRegistration(admin.id, sessionId, browserNonce,
    registerResponse(key, options.challenge, 0x45, "hub.biel.dev.br", "https://hub.biel.dev.br"),
    "Elevated security key", "hub.biel.dev.br", "ADMIN", false, true);

  assert.equal(await prisma.passkeyCredential.count({ where: { userId: admin.id, rpID: "hub.biel.dev.br", revokedAt: null } }), 1);
});

test("ADMIN registration challenge is invalid after administrative credential rotation, even with fresh V2 elevation", integrationOptions, async (t) => {
  const previousGlobal = process.env.VIRKI_PASSKEYS_ENABLED;
  const previousAdmin = process.env.VIRKI_ADMIN_PASSKEYS_ENABLED;
  process.env.VIRKI_PASSKEYS_ENABLED = "true";
  process.env.VIRKI_ADMIN_PASSKEYS_ENABLED = "true";
  t.after(() => {
    if (previousGlobal === undefined) delete process.env.VIRKI_PASSKEYS_ENABLED; else process.env.VIRKI_PASSKEYS_ENABLED = previousGlobal;
    if (previousAdmin === undefined) delete process.env.VIRKI_ADMIN_PASSKEYS_ENABLED; else process.env.VIRKI_ADMIN_PASSKEYS_ENABLED = previousAdmin;
  });

  const adminTotpSecret = createTotpSecret();
  const admin = await createTestUser({ label: "admin-passkey-credential-rotation", role: "ADMIN", totpSecret: adminTotpSecret });
  const actor = { id: admin.id, role: "ADMIN" };
  const { sessionId, elevationId } = await seedAdminSessionWithElevation(admin.id, "ADMIN_CREDENTIAL_CHANGE");
  await prisma.securityElevation.update({ where: { id: elevationId }, data: { activatedAt: new Date() } });
  const originalCredential = await prisma.administrativeCredential.findUniqueOrThrow({
    where: { userId: admin.id }, select: { keyVersion: true, passwordHash: true }
  });
  const normalPasswordBefore = await prisma.user.findUniqueOrThrow({
    where: { id: admin.id }, select: { passwordHash: true, updatedAt: true }
  });

  const staleToken = createPasskeyBrowserToken();
  const stale = await startPasskeyRegistration(admin.id, sessionId, admin.password, staleToken, "hub.biel.dev.br", await freshTotpCodeForFixture(admin.id, adminTotpSecret), "ADMIN");
  const staleChallenge = await prisma.passkeyChallenge.findUniqueOrThrow({
    where: { challengeHash: hashPasskeyChallenge(stale.challenge) }
  });
  assert.equal(staleChallenge.consumedAt, null);
  assert.ok(staleChallenge.expiresAt > new Date(), "V1 ceremony must remain live when ADMIN credential rotates");

  const newAdminPassword = "Independent-Admin-Credential-V2-2026!";
  await changeAdministrativePassword(actor, sessionId, newAdminPassword);
  const rotatedCredential = await prisma.administrativeCredential.findUniqueOrThrow({
    where: { userId: admin.id }, select: { keyVersion: true, passwordHash: true }
  });
  assert.equal(rotatedCredential.keyVersion, originalCredential.keyVersion + 1);
  assert.notEqual(rotatedCredential.passwordHash, originalCredential.passwordHash);
  assert.equal((await prisma.securityElevation.findUniqueOrThrow({ where: { id: elevationId } })).status, "REVOKED");
  assert.deepEqual(await prisma.user.findUniqueOrThrow({
    where: { id: admin.id }, select: { passwordHash: true, updatedAt: true }
  }), normalPasswordBefore, "rotating the separate ADMIN credential must not itself invalidate the normal-password/TOTP digest");
  assert.equal((await prisma.session.findUniqueOrThrow({ where: { id: sessionId } })).revokedAt, null);

  // Obtain genuinely NEW V2 elevation using the rotated ADMIN password and its
  // independently emailed code, rather than inventing authorization in the test.
  const elevated = await startSecurityElevation({
    actor, sessionId, normalPassword: admin.password, administrativePassword: newAdminPassword,
    scope: "ADMIN_CREDENTIAL_CHANGE", duration: { kind: "TIMED", minutes: 15 }, locale: "pt-BR"
  });
  const emailProof = (await queuedEmails(admin.email)).filter(message => message.kind === "ADMIN_EMAIL_VERIFICATION").at(-1)?.code;
  assert.ok(emailProof, "the V2 elevation must have an actual queued independent email proof");
  await verifySecurityElevation({ actor, sessionId, requestKey: elevated.requestKey, code: emailProof });
  const freshElevation = await prisma.securityElevation.findUniqueOrThrow({ where: { requestKeyHash: hashRecoveryRequestKey(elevated.requestKey) } });
  assert.equal(freshElevation.status, "ACTIVE");
  assert.equal(freshElevation.credentialKeyVersion, rotatedCredential.keyVersion);
  const preservedV1 = await prisma.passkeyChallenge.findUnique({
    where: { challengeHash: hashPasskeyChallenge(stale.challenge) }
  });
  assert.ok(preservedV1 && preservedV1.consumedAt === null && preservedV1.expiresAt > new Date(),
    "V1 challenge must still physically exist, unconsumed and live after ADMIN rotation and new V2 elevation");

  const oldKey = authenticator();
  const outcomes = await Promise.allSettled([
    finishPasskeyRegistration(admin.id, sessionId, staleToken,
      registerResponse(oldKey, stale.challenge, 0x45, "hub.biel.dev.br", "https://hub.biel.dev.br"),
      "Pre-rotation ADMIN proof must fail", "hub.biel.dev.br", "ADMIN")
  ]);
  assert.equal(outcomes[0]?.status, "rejected",
    "a V1 WebAuthn challenge must not be accepted under a distinct V2 ADMIN credential, even with fresh V2 elevation");
  assert.equal(await prisma.passkeyCredential.count({ where: { userId: admin.id } }), 0);
  assert.equal(await prisma.auditLog.count({ where: { actorUserId: admin.id, eventType: "PASSKEY_REGISTERED", result: "SUCCESS" } }), 0);

  // A wholly new V2 challenge with the same real V2 elevation must still work.
  const currentToken = createPasskeyBrowserToken();
  const current = await startPasskeyRegistration(admin.id, sessionId, admin.password, currentToken, "hub.biel.dev.br", await freshTotpCodeForFixture(admin.id, adminTotpSecret), "ADMIN");
  const currentKey = authenticator();
  await finishPasskeyRegistration(admin.id, sessionId, currentToken,
    registerResponse(currentKey, current.challenge, 0x45, "hub.biel.dev.br", "https://hub.biel.dev.br"),
    "New V2 challenge", "hub.biel.dev.br", "ADMIN");
  assert.equal(await prisma.passkeyCredential.count({ where: { userId: admin.id } }), 1);
  assert.equal(await prisma.auditLog.count({ where: { actorUserId: admin.id, eventType: "PASSKEY_REGISTERED", result: "SUCCESS" } }), 1);
});

function assertion(key: ReturnType<typeof authenticator>, userId: string, challenge: string, overrides: { targetOrigin?: string; targetRpId?: string; uv?: boolean; counter?: number; userHandle?: string; flags?: number } = {}): AuthenticationResponseJSON {
  const data = Buffer.concat([sha(overrides.targetRpId ?? rpID), Buffer.from([overrides.flags ?? (overrides.uv === false ? 0x01 : 0x05)]), Buffer.from([0, 0, 0, overrides.counter ?? 1])]);
  const encodedClient = clientData("webauthn.get", challenge, overrides.targetOrigin);
  const signed = Buffer.concat([data, sha(Buffer.from(encodedClient, "base64url"))]);
  return {
    id: key.credentialId, rawId: key.credentialId, type: "public-key",
    response: {
      authenticatorData: data.toString("base64url"),
      clientDataJSON: encodedClient,
      signature: sign("sha256", signed, key.privateKey).toString("base64url"),
      userHandle: overrides.userHandle ?? Buffer.from(userId, "utf8").toString("base64url")
    },
    clientExtensionResults: {}, authenticatorAttachment: "platform"
  };
}

test("ADMIN Hub passkey login requires verified email and records the Hub factor proof", integrationOptions, async (t) => {
  const previousGlobal = process.env.VIRKI_PASSKEYS_ENABLED;
  const previousAdmin = process.env.VIRKI_ADMIN_PASSKEYS_ENABLED;
  process.env.VIRKI_PASSKEYS_ENABLED = "true";
  process.env.VIRKI_ADMIN_PASSKEYS_ENABLED = "true";
  t.after(() => {
    if (previousGlobal === undefined) delete process.env.VIRKI_PASSKEYS_ENABLED; else process.env.VIRKI_PASSKEYS_ENABLED = previousGlobal;
    if (previousAdmin === undefined) delete process.env.VIRKI_ADMIN_PASSKEYS_ENABLED; else process.env.VIRKI_ADMIN_PASSKEYS_ENABLED = previousAdmin;
  });

  const admin = await createTestUser({ role: "ADMIN", emailVerified: false, label: "admin-hub-passkey-login" });
  const key = authenticator();
  await prisma.passkeyCredential.create({ data: {
    userId: admin.id, credentialId: key.credentialId, rpID: "hub.biel.dev.br", publicKey: key.key,
    counter: 0n, transports: ["internal"], backupEligible: false, backupState: false, name: "Hub login fixture"
  } });

  const unverifiedToken = createPasskeyBrowserToken();
  const unverified = await startPasskeyAuthentication(unverifiedToken, "203.0.113.51", admin.email,
    "hub.biel.dev.br", admin.password, "ADMIN");
  await assert.rejects(finishPasskeyAuthentication(unverifiedToken,
    assertion(key, admin.id, unverified.challenge, { targetOrigin: "https://hub.biel.dev.br", targetRpId: "hub.biel.dev.br" }),
    "hub.biel.dev.br", "ADMIN"), "an ADMIN Hub passkey cannot bypass email verification");
  assert.equal(await prisma.session.count({ where: { userId: admin.id, revokedAt: null } }), 0,
    "unverified ADMIN credentials must not create a login session");

  await prisma.user.update({ where: { id: admin.id }, data: { emailVerifiedAt: new Date() } });
  const verifiedToken = createPasskeyBrowserToken();
  const verified = await startPasskeyAuthentication(verifiedToken, "203.0.113.52", admin.email,
    "hub.biel.dev.br", admin.password, "ADMIN");
  const login = await finishPasskeyAuthentication(verifiedToken,
    assertion(key, admin.id, verified.challenge, { targetOrigin: "https://hub.biel.dev.br", targetRpId: "hub.biel.dev.br" }),
    "hub.biel.dev.br", "ADMIN");
  const session = await prisma.session.findUniqueOrThrow({ where: { tokenHash: hashSessionToken(login.token) } });
  assert.deepEqual(session.authenticationMethods, ["pwd", "webauthn"], "ADMIN passkey login records the Hub factor used for privileged access");
});

test("signed backup eligibility is immutable while synced backup state and zero-counter assertions remain legal", integrationOptions, async () => {
  const user = await createTestUser({ label: "passkey-synced-flags" });
  const session = await prisma.session.create({ data: {
    userId: user.id, tokenHash: randomBytes(32).toString("hex"), expiresAt: new Date(Date.now() + 60_000)
  } });
  const isolated = authenticator();
  const isolatedToken = createPasskeyBrowserToken();
  const isolatedOptions = await startPasskeyRegistration(user.id, session.id, user.password, isolatedToken);
  await finishPasskeyRegistration(user.id, session.id, isolatedToken, registerResponse(isolated, isolatedOptions.challenge, 0x45), "Device-bound fixture");
  const before = await prisma.passkeyCredential.findUniqueOrThrow({ where: { credentialId: isolated.credentialId } });
  assert.equal(before.backupEligible, false);
  assert.equal(before.backupState, false);
  const wrongEligibility = createPasskeyBrowserToken();
  const wrongOptions = await startPasskeyAuthentication(wrongEligibility, "203.0.113.31");
  await assert.rejects(finishPasskeyAuthentication(wrongEligibility,
    assertion(isolated, user.id, wrongOptions.challenge, { flags: 0x1d, counter: 0 })),
  "A signature whose BE switches from 0 to 1 must never log in or change backupState");
  assert.equal(await prisma.session.count({ where: { userId: user.id } }), 1);
  const unchanged = await prisma.passkeyCredential.findUniqueOrThrow({ where: { credentialId: isolated.credentialId } });
  assert.equal(unchanged.backupEligible, false);
  assert.equal(unchanged.backupState, false);

  const synced = authenticator();
  const syncedToken = createPasskeyBrowserToken();
  const syncedOptions = await startPasskeyRegistration(user.id, session.id, user.password, syncedToken);
  await finishPasskeyRegistration(user.id, session.id, syncedToken, registerResponse(synced, syncedOptions.challenge, 0x4d), "Synced synthetic fixture");
  const initial = await prisma.passkeyCredential.findUniqueOrThrow({ where: { credentialId: synced.credentialId } });
  assert.equal(initial.backupEligible, true);
  assert.equal(initial.backupState, false);
  assert.equal(initial.counter, 0n);

  const backupOnToken = createPasskeyBrowserToken();
  const backupOn = await startPasskeyAuthentication(backupOnToken, "203.0.113.32");
  await finishPasskeyAuthentication(backupOnToken, assertion(synced, user.id, backupOn.challenge, { flags: 0x1d, counter: 0 }));
  assert.equal((await prisma.passkeyCredential.findUniqueOrThrow({ where: { credentialId: synced.credentialId } })).backupState, true);
  const backupOffToken = createPasskeyBrowserToken();
  const backupOff = await startPasskeyAuthentication(backupOffToken, "203.0.113.33");
  await finishPasskeyAuthentication(backupOffToken, assertion(synced, user.id, backupOff.challenge, { flags: 0x0d, counter: 0 }));
  assert.equal((await prisma.passkeyCredential.findUniqueOrThrow({ where: { credentialId: synced.credentialId } })).backupState, false);

  const leftToken = createPasskeyBrowserToken();
  const rightToken = createPasskeyBrowserToken();
  const [left, right] = await Promise.all([
    startPasskeyAuthentication(leftToken, "203.0.113.34"),
    startPasskeyAuthentication(rightToken, "203.0.113.35")
  ]);
  const revisionBeforeRace = (await prisma.passkeyCredential.findUniqueOrThrow({ where: { credentialId: synced.credentialId } })).revision;
  const sessionsBeforeRace = await prisma.session.count({ where: { userId: user.id } });
  const auditsBeforeRace = await prisma.auditLog.count({ where: { actorUserId: user.id, eventType: "PASSKEY_AUTHENTICATED" } });
  // Promise.all alone does not prove both functions read the SAME revision:
  // a fast request can commit before its peer reaches findUnique, allowing
  // two legitimate sequential zero-counter authentications. Keep the strict
  // CAS assertion, but create a *physical* User row barrier and observe BOTH
  // transactions blocked on that row before releasing it. Both have already
  // obtained the same pre-transaction credential snapshot at this point.
  let attempts: Promise<PromiseSettledResult<unknown>[]> | undefined;
  try {
    await prisma.$transaction(async (tx) => {
      const [holder] = await tx.$queryRaw<Array<{ pid: number }>>`SELECT pg_backend_pid()::int AS pid`;
      await tx.$queryRaw`SELECT "id" FROM "User" WHERE "id" = ${user.id} FOR UPDATE`;
      attempts = Promise.allSettled([
        finishPasskeyAuthentication(leftToken, assertion(synced, user.id, left.challenge, { flags: 0x1d, counter: 0 })),
        finishPasskeyAuthentication(rightToken, assertion(synced, user.id, right.challenge, { flags: 0x1d, counter: 0 }))
      ]);
      await awaitBlockedOn(holder!.pid, 2);
    }, { timeout: 20_000 });
  } finally {
    // Even if the contention precondition fails, release the holder and wait
    // for both workers; no background database operations outlive the test.
    if (attempts) await attempts;
  }
  assert.ok(attempts);
  const outcomes = await attempts;
  assert.equal(outcomes.filter(outcome => outcome.status === "fulfilled").length, 1,
    "two distinct signed zero-counter challenges must serialize via the persistent revision CAS");
  assert.equal((await prisma.passkeyCredential.findUniqueOrThrow({ where: { credentialId: synced.credentialId } })).revision,
    revisionBeforeRace + 1, "one matching stale revision may advance, never both");
  assert.equal(await prisma.session.count({ where: { userId: user.id } }), sessionsBeforeRace + 1,
    "losing stale assertion must not create a session");
  assert.equal(await prisma.auditLog.count({ where: { actorUserId: user.id, eventType: "PASSKEY_AUTHENTICATED" } }), auditsBeforeRace + 1,
    "losing stale assertion must not commit a success audit");
  for (const challenge of [left.challenge, right.challenge]) {
    const row = await prisma.passkeyChallenge.findUniqueOrThrow({ where: { challengeHash: hashPasskeyChallenge(challenge) } });
    assert.ok(row.consumedAt, "each distinct signed challenge must be consumed even if its revision loses CAS");
  }
  const beforeReverse = await prisma.passkeyCredential.findUniqueOrThrow({ where: { credentialId: synced.credentialId } });
  const reverseToken = createPasskeyBrowserToken();
  const reverse = await startPasskeyAuthentication(reverseToken, "203.0.113.36");
  await assert.rejects(finishPasskeyAuthentication(reverseToken,
    assertion(synced, user.id, reverse.challenge, { flags: 0x05, counter: 0 })),
  "A registered BE1 credential cannot silently regress to BE0");
  const afterReverse = await prisma.passkeyCredential.findUniqueOrThrow({ where: { credentialId: synced.credentialId } });
  assert.equal(afterReverse.revision, beforeReverse.revision);
  assert.equal(afterReverse.backupState, beforeReverse.backupState);
});

test("passkey cryptography, account binding, replay, UV, RP, origin, revocation and OIDC assurance on disposable PostgreSQL", integrationOptions, async () => {
  const user = await createTestUser({ label: "passkeys" });
  const session = await prisma.session.create({ data: { userId: user.id, tokenHash: randomBytes(32).toString("hex"), expiresAt: new Date(Date.now() + 60 * 60_000) } });
  const other = await createTestUser({ label: "passkeys-other" });
  const key = authenticator();
  const nonce = createPasskeyBrowserToken();

  const registration = await startPasskeyRegistration(user.id, session.id, user.password, nonce);
  await assert.rejects(finishPasskeyRegistration(other.id, session.id, nonce, registerResponse(key, registration.challenge), "intrusa"));
  assert.equal((await prisma.passkeyChallenge.findUniqueOrThrow({ where: { challengeHash: hashPasskeyChallenge(registration.challenge) } })).consumedAt !== null, true);
  await assert.rejects(finishPasskeyRegistration(user.id, session.id, nonce, registerResponse(key, registration.challenge), "replay"));

  const expiredToken = createPasskeyBrowserToken();
  const registration2 = await startPasskeyRegistration(user.id, session.id, user.password, expiredToken);
  const challenge2 = await prisma.passkeyChallenge.findUniqueOrThrow({ where: { challengeHash: hashPasskeyChallenge(registration2.challenge) } });
  await prisma.passkeyChallenge.update({ where: { id: challenge2.id }, data: { expiresAt: new Date(Date.now() - 1_000) } });
  await assert.rejects(finishPasskeyRegistration(user.id, session.id, expiredToken, registerResponse(key, registration2.challenge), "expired"));

  const regToken = createPasskeyBrowserToken();
  const options = await startPasskeyRegistration(user.id, session.id, user.password, regToken);
  assert.equal(options.authenticatorSelection?.residentKey, "required", "USER recovery enrollment must produce discoverable credentials");
  await finishPasskeyRegistration(user.id, session.id, regToken, registerResponse(key, options.challenge), "Chave A");
  assert.equal((await listUserPasskeys(user.id))[0]?.name, "Chave A");
  assert.equal((await listUserPasskeys(other.id)).length, 0);

  const loginToken = createPasskeyBrowserToken();
  const login = await startPasskeyAuthentication(loginToken, "203.0.113.12");
  assert.equal(login.allowCredentials, undefined, "discoverable login does not expose stable IDs");
  const valid = assertion(key, user.id, login.challenge);
  const startedAt = Date.now();
  const created = await finishPasskeyAuthentication(loginToken, valid);
  const issued = await prisma.session.findUniqueOrThrow({ where: { tokenHash: hashPasskeyChallenge(created.token) } });
  assert.ok(Math.abs(issued.createdAt.getTime() - startedAt) < 120_000,
    "Passkey login timestamp must represent the instant of authentication even under non-UTC PostgreSQL timezone");
  assert.deepEqual(issued.authenticationMethods, ["webauthn"]);
  assert.deepEqual(getOidcAuthenticationContext(issued.authenticationMethods), { amr: ["webauthn"], acr: "urn:virki:loa:1" });
  await assert.rejects(finishPasskeyAuthentication(loginToken, valid), "challenge replay blocked");

  for (const malformed of [
    { targetOrigin: "https://hub.biel.dev.br" },
    { targetRpId: "hub.biel.dev.br" },
    { uv: false },
    { userHandle: Buffer.from(other.id).toString("base64url") }
  ]) {
    const browserToken = createPasskeyBrowserToken();
    const options = await startPasskeyAuthentication(browserToken, "203.0.113.13");
    await assert.rejects(finishPasskeyAuthentication(browserToken, assertion(key, user.id, options.challenge, { ...malformed, counter: 2 })));
    await assert.rejects(finishPasskeyAuthentication(browserToken, assertion(key, user.id, options.challenge, { counter: 2 })), "invalid ceremony burns challenge");
  }

  await assert.rejects(startPasskeyAuthentication(createPasskeyBrowserToken(), "203.0.113.15", user.email, "portal.biel.dev.br", "wrong password"));
  const nonDiscoverableToken = createPasskeyBrowserToken();
  const namedOptions = await startPasskeyAuthentication(nonDiscoverableToken, "203.0.113.15", user.email, "portal.biel.dev.br", user.password);
  assert.equal(namedOptions.allowCredentials?.[0]?.id, key.credentialId);
  await finishPasskeyAuthentication(nonDiscoverableToken, assertion(key, user.id, namedOptions.challenge, { counter: 2 }));

  const concurrentToken = createPasskeyBrowserToken();
  const concurrent = await startPasskeyAuthentication(concurrentToken, "203.0.113.16");
  const simultaneous = await Promise.allSettled([finishPasskeyAuthentication(concurrentToken, assertion(key, user.id, concurrent.challenge, { counter: 3 })), finishPasskeyAuthentication(concurrentToken, assertion(key, user.id, concurrent.challenge, { counter: 3 }))]);
  assert.equal(simultaneous.filter(result => result.status === "fulfilled").length, 1, "only one same-challenge request succeeds");

  const rows = await listUserPasskeys(user.id);
  await assert.rejects(mutatePasskey(other.id, session.id, rows[0]!.id, other.password, "revoke"), "other account cannot revoke credential");
  await assert.rejects(mutatePasskey(user.id, session.id, rows[0]!.id, "bad password", "revoke"), "strong proof mandatory");
  await mutatePasskey(user.id, session.id, rows[0]!.id, user.password, "rename", "Renomeada");
  assert.equal((await listUserPasskeys(user.id))[0]?.name, "Renomeada");
  await assert.rejects(mutatePasskey(user.id, session.id, rows[0]!.id, user.password, "revoke"), "sixth strong-proof operation hits rate limiter");
  // Test fixture only: advance to a new proof window without changing production limits.
  await prisma.loginRateLimit.deleteMany({});
  await mutatePasskey(user.id, session.id, rows[0]!.id, user.password, "revoke");
  assert.equal((await listUserPasskeys(user.id)).length, 0);
  const revokedToken = createPasskeyBrowserToken();
  const revokedChallenge = await startPasskeyAuthentication(revokedToken, "203.0.113.17");
  await assert.rejects(finishPasskeyAuthentication(revokedToken, assertion(key, user.id, revokedChallenge.challenge, { counter: 4 })));
});

test("approved USER recovery rejects an old signed passkey both before and after opening a new login challenge", integrationOptions, async (t) => {
  const previousPasskeys = process.env.VIRKI_PASSKEYS_ENABLED;
  process.env.VIRKI_PASSKEYS_ENABLED = "true";
  t.after(() => { if (previousPasskeys === undefined) delete process.env.VIRKI_PASSKEYS_ENABLED; else process.env.VIRKI_PASSKEYS_ENABLED = previousPasskeys; });
  const user = await createTestUser({ label: "passkey-recovery-user" });
  const now = new Date();
  const session = await prisma.session.create({ data: { userId: user.id, tokenHash: randomBytes(32).toString("hex"), expiresAt: new Date(now.getTime() + 3_600_000) } });
  const key = authenticator();
  const registrationToken = createPasskeyBrowserToken();
  const registration = await startPasskeyRegistration(user.id, session.id, user.password, registrationToken);
  await finishPasskeyRegistration(user.id, session.id, registrationToken, registerResponse(key, registration.challenge), "Old authenticator");
  const pendingToken = createPasskeyBrowserToken();
  const pendingAssertion = await startPasskeyAuthentication(pendingToken, "203.0.113.41");

  const selected = { proofs: ["EMAIL" as const, "PASSKEY" as const], adminReview: false };
  const recovery = await startMultiMethodRecovery(user.email, "USER", selected, "pt-BR", now);
  const firstMail = (await queuedEmails(user.email)).filter((item) => item.kind === "ACCOUNT_RECOVERY").at(-1);
  assert.match(firstMail?.code ?? "", /^\d{6}$/u);
  await verifyMultiMethodRecoveryEmail(recovery.requestId, recovery.requestKey, recovery.browserToken, firstMail!.code!, "USER", now);
  const options = await startRecoveryPasskeyAssertion(recovery.requestId, recovery.requestKey, recovery.browserToken, "USER");
  await finishRecoveryPasskeyAssertion(recovery.requestId, recovery.requestKey, recovery.browserToken, assertion(key, user.id, options.challenge), "USER");
  const recoveredPassword = "fresh-user-password-after-recovery-1";
  await consumeApprovedAccountRecovery(recovery.requestId, recovery.requestKey, recoveredPassword, now, "USER", recovery.browserToken);

  await assert.rejects(finishPasskeyAuthentication(pendingToken, assertion(key, user.id, pendingAssertion.challenge)));
  const freshToken = createPasskeyBrowserToken();
  const freshChallenge = await startPasskeyAuthentication(freshToken, "203.0.113.42");
  await assert.rejects(finishPasskeyAuthentication(freshToken, assertion(key, user.id, freshChallenge.challenge)));
  assert.equal((await prisma.passkeyCredential.findUniqueOrThrow({ where: { credentialId: key.credentialId } })).revokedAt?.getTime(), now.getTime());
  assert.ok(await authenticateUser(user.email, recoveredPassword), "new password remains usable for protected email-based login");
});

test("challenge expiry while blocked by a physical PostgreSQL row lock cannot consume stale challenge", integrationOptions, async () => {
  await assert.rejects(startPasskeyAuthentication(createPasskeyBrowserToken(), "::bad,forged"), "forwarded source must be a valid single IP address");
  const browserNonce = createPasskeyBrowserToken();
  const options = await startPasskeyAuthentication(browserNonce, "203.0.113.21");
  const row = await prisma.passkeyChallenge.findUniqueOrThrow({ where: { challengeHash: hashPasskeyChallenge(options.challenge) } });
  await prisma.passkeyChallenge.update({ where: { id: row.id }, data: { expiresAt: new Date(Date.now() + 1200) } });
  let pending!: Promise<unknown>;
  await prisma.$transaction(async tx => {
    const [blocker] = await tx.$queryRaw<Array<{ pid: number }>>`SELECT pg_backend_pid()::int AS pid`;
    await tx.$queryRaw`SELECT "id" FROM "PasskeyChallenge" WHERE "id" = ${row.id} FOR UPDATE`;
    // No valid authenticator needed here: a stale challenge must be denied BEFORE
    // signature processing and must not be marked consumed after lock expiry.
    pending = finishPasskeyAuthentication(browserNonce, {
      id: randomBytes(32).toString("base64url"), rawId: randomBytes(32).toString("base64url"), type: "public-key",
      response: { clientDataJSON: clientData("webauthn.get", options.challenge), authenticatorData: "AA", signature: "AA" },
      clientExtensionResults: {}
    });
    await awaitBlockedOn(blocker!.pid);
    await new Promise(resolve => setTimeout(resolve, 1400));
  });
  await assert.rejects(pending);
  const after = await prisma.passkeyChallenge.findUniqueOrThrow({ where: { id: row.id } });
  assert.equal(after.consumedAt, null, "stale challenge must remain unclaimed when physical lock releases");
});

test("account lock delay cannot convert an expired or revoked acting session into a successful passkey mutation", integrationOptions, async () => {
  // The standard CI integration runner does not set a database timezone.
  // The dedicated non-UTC laboratory DOES, and must prove that precondition.
  if (process.env.VIRKI_PASSKEYS_NON_UTC_REQUIRED === "true") {
    const timezone = await prisma.$queryRaw<Array<{ zone: string }>>`SELECT current_setting('TimeZone') AS zone`;
    assert.equal(timezone[0]?.zone, "America/Porto_Velho", "dedicated non-UTC fixture must really exercise the configured timezone");
  }
  const user = await createTestUser({ label: "passkey-lock-expiry" });
  const session = await prisma.session.create({ data: { userId: user.id, tokenHash: randomBytes(32).toString("hex"), expiresAt: new Date(Date.now() + 60_000) } });
  const row = await prisma.passkeyCredential.create({ data: {
    userId: user.id, credentialId: randomBytes(32).toString("base64url"), rpID: "portal.biel.dev.br", publicKey: randomBytes(32), counter: 0n,
    transports: ["internal"], backupEligible: false, backupState: false, name: "Original"
  } });
  let pending!: Promise<unknown>;
  await prisma.$transaction(async tx => {
    const [blocker] = await tx.$queryRaw<Array<{ pid: number }>>`SELECT pg_backend_pid()::int AS pid`;
    await tx.$queryRaw`SELECT "id" FROM "User" WHERE "id" = ${user.id} FOR UPDATE`;
    pending = mutatePasskey(user.id, session.id, row.id, user.password, "rename", "Should never commit");
    await awaitBlockedOn(blocker!.pid);
    await tx.session.update({ where: { id: session.id }, data: { expiresAt: new Date(Date.now() - 1000), revokedAt: new Date() } });
  });
  await assert.rejects(pending);
  assert.equal((await prisma.passkeyCredential.findUniqueOrThrow({ where: { id: row.id } })).name, "Original");
});
