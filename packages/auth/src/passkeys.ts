import { createHash, randomBytes } from "node:crypto";
import { Prisma, prisma } from "@virki/database";
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse
} from "@simplewebauthn/server";
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from "@simplewebauthn/server";
import {
  authenticateUserWithRateLimit,
  consumeRateLimitAttemptInTransaction,
  generateSessionToken,
  getSessionExpiresAt,
  hashSessionToken,
  isTrustedClientAddress,
  rateLimitSource,
  normalizeEmail,
  verifyPassword
} from "./index";
import { writeAuditLogInTransaction } from "./audit";
import { assertSecurityElevationCurrentAfterWrite, requireSecurityElevationInTransaction } from "./elevation-authorization";
import { consumeSecurityProofAttempt, decryptTotpSecret, lockActiveLoginAccountInTransaction, verifyTotpCode } from "./security";
import { configuredPasskeyRPs, expectedConfiguredPasskeyRP } from "./surface-hostnames";

const CHALLENGE_TTL_MS = 5 * 60_000;
const MAX_PASSKEYS = 20;
const FAILURE = new Error("Passkey ceremony rejected.");

export const PASSKEY_BROWSER_COOKIE = "virki_passkey_browser";

type PasskeyRole = "USER" | "ADMIN";

type PasskeyRP = { rpID: string; origin: string };

function effectivePasskeyRPs(env: Readonly<Record<string, string | undefined>>): Record<PasskeyRole, PasskeyRP> {
  return configuredPasskeyRPs(env);
}

function localTestRP(env: Readonly<Record<string, string | undefined>>, host: string | undefined, role: PasskeyRole): PasskeyRP | null {
  if (env.NODE_ENV === "production" || env.VIRKI_PASSKEYS_LOCAL_TESTING !== "true") return null;
  if (host === "localhost") return { rpID: "localhost", origin: "http://localhost:3001" };
  const surface = role === "ADMIN" ? "hub" : "portal";
  const localHostname = `${surface}.localhost`;
  if (host === localHostname || (host === undefined && !env[role === "ADMIN" ? "VIRKI_HUB_HOSTNAME" : "VIRKI_PORTAL_HOSTNAME"])) {
    return { rpID: localHostname, origin: `https://${localHostname}:3001` };
  }
  return null;
}

function requireAdminPasskeyFlag(role: PasskeyRole) {
  if (role === "ADMIN" && (process.env.VIRKI_PASSKEYS_ENABLED !== "true" || process.env.VIRKI_ADMIN_PASSKEYS_ENABLED !== "true")) throw FAILURE;
}

export function expectedPasskeyRP(env: Readonly<Record<string, string | undefined>> = process.env, host?: string, role: PasskeyRole = "USER") {
  const local = localTestRP(env, host, role);
  if (local) return local;
  return expectedConfiguredPasskeyRP(env, host, role, FAILURE);
}

export function passkeysEnabledForRequest(surface: string, host: string, env: Readonly<Record<string, string | undefined>> = process.env, role: PasskeyRole = "USER") {
  if (localTestRP(env, host, role)) {
    if (role === "ADMIN") return env.VIRKI_PASSKEYS_ENABLED === "true" && env.VIRKI_ADMIN_PASSKEYS_ENABLED === "true" &&
      ((surface === "hub" && host === "hub.localhost") || (surface === "local" && host === "localhost"));
    return env.VIRKI_PASSKEYS_ENABLED === "true" &&
      ((surface === "portal" && host === "portal.localhost") || (surface === "local" && host === "localhost"));
  }
  let rps: Record<PasskeyRole, PasskeyRP>;
  try { rps = effectivePasskeyRPs(env); } catch { return false; }
  if (role === "ADMIN") return env.VIRKI_PASSKEYS_ENABLED === "true" && env.VIRKI_ADMIN_PASSKEYS_ENABLED === "true" && (
    (surface === "hub" && host === rps.ADMIN.rpID) ||
    (env.NODE_ENV !== "production" && env.VIRKI_PASSKEYS_LOCAL_TESTING === "true" && surface === "local" && host === "localhost") ||
    (env.NODE_ENV !== "production" && env.VIRKI_PASSKEYS_LOCAL_TESTING === "true" && surface === "hub" && host === "hub.localhost")
  );
  return env.VIRKI_PASSKEYS_ENABLED === "true" && (
    (surface === "portal" && host === rps.USER.rpID) ||
    (env.NODE_ENV !== "production" && env.VIRKI_PASSKEYS_LOCAL_TESTING === "true" && surface === "portal" && host === "portal.localhost") ||
    (env.NODE_ENV !== "production" && env.VIRKI_PASSKEYS_LOCAL_TESTING === "true" && surface === "local" && host === "localhost")
  );
}

export function createPasskeyBrowserToken(): string { return randomBytes(32).toString("base64url"); }
export function hashPasskeyChallenge(challenge: string): string { return createHash("sha256").update(challenge).digest("hex"); }
function browserDigest(token: string): string { return hashPasskeyChallenge(`browser:${token}`); }
export function hashPasskeyBrowserToken(token: string): string {
  requireBrowserToken(token);
  return browserDigest(token);
}

export function readClientChallenge(encoded: string, type: "webauthn.get" | "webauthn.create"): string | null {
  try {
    if (encoded.length > 8192 || !/^[A-Za-z0-9_-]+={0,2}$/u.test(encoded)) return null;
    const data = JSON.parse(Buffer.from(encoded, "base64url").toString("utf8")) as Record<string, unknown>;
    if (data.type !== type || typeof data.challenge !== "string" || !/^[A-Za-z0-9_-]{32,128}$/u.test(data.challenge)) return null;
    return data.challenge;
  } catch { return null; }
}

export function validatePasskeyName(name: string): string | null {
  if ([...name].some(character => { const point = character.codePointAt(0)!; return point <= 31 || point === 127; })) return null;
  const clean = name.trim();
  return clean.length > 0 && clean.length <= 80 ? clean : null;
}

function requireBrowserToken(token: string) {
  if (!/^[A-Za-z0-9_-]{43}$/u.test(token)) throw FAILURE;
}

async function checkActiveUser(userId: string, sessionId?: string, role: PasskeyRole = "USER") {
  const user = await prisma.user.findUnique({ where: { id: userId }, select: { id: true, email: true, passwordHash: true, isActive: true, accountStatus: true, role: true } });
  if (!user || !user.isActive || user.accountStatus !== "ACTIVE" || user.role !== role) throw FAILURE;
  if (sessionId) {
    const active = await prisma.session.count({ where: { id: sessionId, userId, revokedAt: null, expiresAt: { gt: new Date() } } });
    if (active !== 1) throw FAILURE;
  }
  return user;
}

// Enrollment needs a fresh independent ADMIN credential proof, in addition to
// the normal password and configured TOTP. Long-lived/manual elevations cannot
// be reused as a standing authority to add a recovery factor.
async function requireFreshAdminPasskeyElevation(tx: Prisma.TransactionClient, userId: string, sessionId: string) {
  const proofId = await requireSecurityElevationInTransaction(tx, userId, sessionId, "ADMIN_CREDENTIAL_CHANGE", new Date(), false);
  const checkedAt = new Date();
  const credential = await tx.administrativeCredential.findUnique({ where: { userId }, select: { keyVersion: true, status: true, revokedAt: true } });
  if (!credential || credential.status !== "ACTIVE" || credential.revokedAt || credential.keyVersion < 1) throw FAILURE;
  const recent = await tx.securityElevation.count({ where: {
    id: proofId, userId, sessionId, scope: "ADMIN_CREDENTIAL_CHANGE", status: "ACTIVE", revokedAt: null,
    credentialKeyVersion: credential.keyVersion,
    activatedAt: { gt: new Date(checkedAt.getTime() - 10 * 60_000), lte: checkedAt },
    OR: [{ manualUntilRevoked: true }, { expiresAt: { gt: checkedAt } }]
  } });
  if (recent < 1) throw FAILURE;
  return proofId;
}

async function consumeChallenge(challenge: string, ceremony: "REGISTRATION" | "AUTHENTICATION", token: string, sessionId: string | null, rpID: string, origin: string, now = new Date()) {
  requireBrowserToken(token);
  const digest = hashPasskeyChallenge(challenge);
  return prisma.$transaction(async (tx) => {
    const row = await tx.passkeyChallenge.findUnique({ where: { challengeHash: digest } });
    if (!row || row.ceremony !== ceremony || row.browserHash !== browserDigest(token) || row.rpID !== rpID || row.origin !== origin || row.sessionId !== sessionId) throw FAILURE;
    const consumed = await tx.passkeyChallenge.updateMany({
      where: { id: row.id, consumedAt: null, expiresAt: { gt: new Date() } },
      data: { consumedAt: now }
    });
    if (consumed.count !== 1) throw FAILURE;
    // A concurrent row lock can delay the UPDATE past expiry. Re-evaluate the
    // wall clock AFTER acquiring the write lock; throw rolls back the claim.
    if (row.expiresAt <= new Date()) throw FAILURE;
    return row;
  });
}

async function saveChallenge(challenge: string, ceremony: "REGISTRATION" | "AUTHENTICATION", token: string, rpID: string, origin: string, userId?: string, sessionId?: string, proofHash?: string) {
  requireBrowserToken(token);
  await prisma.passkeyChallenge.create({ data: {
    challengeHash: hashPasskeyChallenge(challenge), ceremony, browserHash: browserDigest(token),
    userId: userId ?? null, sessionId: sessionId ?? null, rpID, origin, proofHash: proofHash ?? null,
    expiresAt: new Date(Date.now() + CHALLENGE_TTL_MS)
  } });
  // Bounded maintenance: don't hold an authentication request on a full-table cleanup.
  const expired = await prisma.passkeyChallenge.findMany({ where: { expiresAt: { lte: new Date() } }, select: { id: true }, take: 64, orderBy: { expiresAt: "asc" } });
  if (expired.length) await prisma.passkeyChallenge.deleteMany({ where: { id: { in: expired.map(row => row.id) }, expiresAt: { lte: new Date() } } });
}

async function saveChallengeInTransaction(tx: Prisma.TransactionClient, challenge: string, ceremony: "REGISTRATION" | "AUTHENTICATION", token: string, rpID: string, origin: string, userId?: string, sessionId?: string, proofHash?: string) {
  requireBrowserToken(token);
  await tx.passkeyChallenge.create({ data: {
    challengeHash: hashPasskeyChallenge(challenge), ceremony, browserHash: browserDigest(token),
    userId: userId ?? null, sessionId: sessionId ?? null, rpID, origin, proofHash: proofHash ?? null,
    expiresAt: new Date(Date.now() + CHALLENGE_TTL_MS)
  } });
  const expired = await tx.passkeyChallenge.findMany({ where: { expiresAt: { lte: new Date() } }, select: { id: true }, take: 64, orderBy: { expiresAt: "asc" } });
  if (expired.length) await tx.passkeyChallenge.deleteMany({ where: { id: { in: expired.map(row => row.id) }, expiresAt: { lte: new Date() } } });
}

async function lockLiveSession(tx: Prisma.TransactionClient, userId: string, sessionId: string) {
  const sessions = await tx.$queryRaw<Array<{ id: string }>>`
    SELECT "id" FROM "Session"
    WHERE "id" = ${sessionId} AND "userId" = ${userId}
      AND "revokedAt" IS NULL AND "expiresAt" > (clock_timestamp() AT TIME ZONE 'UTC')
    FOR UPDATE
  `;
  if (sessions.length !== 1) throw FAILURE;
}

async function requireConfiguredTotpProof(tx: Prisma.TransactionClient, userId: string, code: string) {
  const account = await tx.user.findUnique({ where: { id: userId }, select: { secondFactorMethod: true } });
  if (account?.secondFactorMethod !== "TOTP") return;
  const factor = await tx.totpFactor.findUnique({ where: { userId }, select: { id: true, status: true, secretCiphertext: true, lastUsedStep: true } });
  if (factor?.status !== "ACTIVE") throw FAILURE;
  const step = verifyTotpCode(decryptTotpSecret(factor.secretCiphertext), code, new Date(), factor.lastUsedStep);
  if (step === null) throw FAILURE;
  const consumed = await tx.totpFactor.updateMany({ where: { id: factor.id, status: "ACTIVE", lastUsedStep: factor.lastUsedStep }, data: { lastUsedStep: step } });
  if (consumed.count !== 1) throw FAILURE;
}

// Bind a registration attempt to the actual factor policy and credential state
// after its password/TOTP proof. All supported factor mutations acquire the
// User lock before changing either User or TotpFactor. Exclude lastUsedStep:
// consuming a normal TOTP assertion must not invalidate an otherwise valid
// proof, while enabling, disabling or replacing the factor always must.
async function registrationProofBinding(tx: Prisma.TransactionClient, userId: string, role: PasskeyRole, adminEnrollmentOnly = false, adminElevationOnly = false) {
  const user = await tx.user.findUnique({ where: { id: userId }, select: {
    passwordHash: true, secondFactorMethod: true, updatedAt: true, role: true, emailVerifiedAt: true,
    totpFactor: { select: { id: true, status: true, secretCiphertext: true, confirmedAt: true } }
  } });
  if (!user?.passwordHash || user.role !== role) throw FAILURE;
  const factor = user.totpFactor;
  if (!adminEnrollmentOnly && user.secondFactorMethod === "TOTP" && factor?.status !== "ACTIVE") throw FAILURE;
  // An ADMIN credential rotation must invalidate enrollment challenges minted
  // with the previous credential generation, even when a new elevation in the
  // same session is subsequently authorized. The caller holds the User and
  // AdministrativeCredential locks before reading these fields.
  const administrative = role === "ADMIN" && !adminEnrollmentOnly
    ? await tx.administrativeCredential.findUnique({
      where: { userId }, select: { keyVersion: true, passwordHash: true, status: true, revokedAt: true }
    })
    : null;
  if (role === "ADMIN" && !adminEnrollmentOnly && (!administrative || administrative.status !== "ACTIVE" ||
    administrative.revokedAt || !Number.isSafeInteger(administrative.keyVersion) || administrative.keyVersion < 1 ||
    !administrative.passwordHash)) throw FAILURE;
  return {
    passwordHash: user.passwordHash,
    digest: hashPasskeyChallenge(JSON.stringify([
      adminEnrollmentOnly ? "admin-mfa-enrollment-v1" : adminElevationOnly ? "admin-passkey-stepup-v1" : role === "ADMIN" ? "passkey-registration-factor-policy-v4-admin" : "passkey-registration-factor-policy-v3",
      role, user.passwordHash, user.updatedAt.toISOString(),
      user.emailVerifiedAt?.toISOString() ?? null, user.secondFactorMethod, factor?.id ?? null, factor?.status ?? null,
      factor?.secretCiphertext ?? null, factor?.confirmedAt?.toISOString() ?? null,
      ...(role === "ADMIN" && !adminEnrollmentOnly ? [administrative!.keyVersion, administrative!.passwordHash] : [])
    ]))
  };
}

async function requireAdminMfaEnrollmentSession(tx: Prisma.TransactionClient, userId: string, sessionId: string, rpID: string) {
  const [session, user, activePasskeys] = await Promise.all([
    tx.session.findFirst({ where: { id: sessionId, userId, revokedAt: null, expiresAt: { gt: new Date() }, authenticationMethods: { has: "admin-enrollment" } }, select: { id: true } }),
    tx.user.findUnique({ where: { id: userId }, select: { role: true, emailVerifiedAt: true, totpFactor: { select: { status: true, confirmedAt: true } } } }),
    tx.passkeyCredential.count({ where: { userId, rpID, revokedAt: null } })
  ]);
  if (!session || user?.role !== "ADMIN" || !user.emailVerifiedAt ||
      (user.totpFactor?.status === "ACTIVE" && user.totpFactor.confirmedAt) || activePasskeys !== 0) throw FAILURE;
}

export async function startPasskeyRegistration(userId: string, sessionId: string, password: string, token: string, host?: string, totpCode = "", role: PasskeyRole = "USER", adminEnrollmentOnly = false, adminElevationOnly = false) {
  requireAdminPasskeyFlag(role);
  if (((adminEnrollmentOnly || adminElevationOnly) && role !== "ADMIN") || (adminEnrollmentOnly && adminElevationOnly)) throw FAILURE;
  requireBrowserToken(token);
  const { rpID, origin } = expectedPasskeyRP(process.env, host, role);
  await consumeSecurityProofAttempt(userId);
  const user = await checkActiveUser(userId, sessionId, role);
  if (!user.passwordHash || (!adminElevationOnly && !await verifyPassword(user.passwordHash, password))) throw FAILURE;
  const options = await prisma.$transaction(async (tx) => {
    if (!await lockActiveLoginAccountInTransaction(tx, userId, role)) throw FAILURE;
    if (role === "ADMIN") {
      if (adminEnrollmentOnly) await requireAdminMfaEnrollmentSession(tx, userId, sessionId, rpID);
      else await requireFreshAdminPasskeyElevation(tx, userId, sessionId);
    }
    const lockedUser = await tx.user.findUnique({ where: { id: userId }, select: { passwordHash: true } });
    if (!lockedUser?.passwordHash || lockedUser.passwordHash !== user.passwordHash) throw FAILURE;
    await lockLiveSession(tx, userId, sessionId);
    const existing = await tx.passkeyCredential.findMany({ where: { userId, rpID, revokedAt: null }, select: { credentialId: true, transports: true }, take: MAX_PASSKEYS });
    if (existing.length >= MAX_PASSKEYS) throw FAILURE;
    const options = await generateRegistrationOptions({
      rpName: "Virki", rpID, userID: Buffer.from(userId, "utf8"), userName: user.email,
      // Anonymous account recovery cannot enumerate credential IDs before an
      // independent proof. Every newly enrolled recovery-capable key must be
      // discoverable; older non-discoverable keys remain usable with the
      // proof-gated allowCredentials fallback in recovery-methods.ts.
      attestationType: "none", authenticatorSelection: { residentKey: "required", userVerification: "required" },
      excludeCredentials: existing.map((entry) => ({ id: entry.credentialId, transports: entry.transports as never })),
      supportedAlgorithmIDs: [-7, -257], timeout: CHALLENGE_TTL_MS
    });
    if (!adminEnrollmentOnly && !adminElevationOnly) await requireConfiguredTotpProof(tx, userId, totpCode);
    const binding = await registrationProofBinding(tx, userId, role, adminEnrollmentOnly, adminElevationOnly);
    if (binding.passwordHash !== user.passwordHash) throw FAILURE;
    await saveChallengeInTransaction(tx, options.challenge, "REGISTRATION", token, rpID, origin, userId, sessionId, binding.digest);
    return options;
  });
  return options;
}

export async function finishPasskeyRegistration(userId: string, sessionId: string, token: string, response: RegistrationResponseJSON, name: string, host?: string, role: PasskeyRole = "USER", adminEnrollmentOnly = false, adminElevationOnly = false) {
  requireAdminPasskeyFlag(role);
  if (((adminEnrollmentOnly || adminElevationOnly) && role !== "ADMIN") || (adminEnrollmentOnly && adminElevationOnly)) throw FAILURE;
  const safeName = validatePasskeyName(name);
  if (!safeName) throw FAILURE;
  const challenge = readClientChallenge(response?.response?.clientDataJSON, "webauthn.create");
  if (!challenge) throw FAILURE;
  const { rpID, origin } = expectedPasskeyRP(process.env, host, role);
  const row = await consumeChallenge(challenge, "REGISTRATION", token, sessionId, rpID, origin);
  if (row.userId !== userId) throw FAILURE;
  await checkActiveUser(userId, sessionId, role);
  const verification = await verifyRegistrationResponse({ response, expectedChallenge: challenge, expectedOrigin: origin, expectedRPID: rpID, requireUserVerification: true });
  if (!verification.verified || !verification.registrationInfo) throw FAILURE;
  if (row.expiresAt <= new Date()) throw FAILURE;
  const { credential, credentialDeviceType, credentialBackedUp } = verification.registrationInfo;
  return prisma.$transaction(async (tx) => {
    if (!await lockActiveLoginAccountInTransaction(tx, userId, role)) throw FAILURE;
    let passkeyElevationId: string | undefined;
    if (role === "ADMIN") {
      if (adminEnrollmentOnly) await requireAdminMfaEnrollmentSession(tx, userId, sessionId, rpID);
      else passkeyElevationId = await requireFreshAdminPasskeyElevation(tx, userId, sessionId);
    }
    if (row.expiresAt <= new Date()) throw FAILURE;
    await lockLiveSession(tx, userId, sessionId);
    if ((await registrationProofBinding(tx, userId, role, adminEnrollmentOnly, adminElevationOnly)).digest !== row.proofHash) throw FAILURE;
    if (await tx.passkeyCredential.count({ where: { userId, rpID, revokedAt: null } }) >= MAX_PASSKEYS) throw FAILURE;
    const passkey = await tx.passkeyCredential.create({ data: {
      credentialId: credential.id, publicKey: Buffer.from(credential.publicKey), counter: BigInt(credential.counter),
      transports: credential.transports ?? [], backupEligible: credentialDeviceType === "multiDevice", backupState: credentialBackedUp,
      userId, name: safeName, rpID
    }, select: { id: true, name: true, createdAt: true, lastUsedAt: true, backupEligible: true, backupState: true } });
    await writeAuditLogInTransaction(tx, { eventType: "PASSKEY_REGISTERED", result: "SUCCESS", actorUserId: userId, resource: "identity.passkey" });
    await lockLiveSession(tx, userId, sessionId);
    if ((await registrationProofBinding(tx, userId, role, adminEnrollmentOnly, adminElevationOnly)).digest !== row.proofHash) throw FAILURE;
    if (row.expiresAt <= new Date()) throw FAILURE;
    if (passkeyElevationId) await assertSecurityElevationCurrentAfterWrite(tx, userId, sessionId,
      "ADMIN_CREDENTIAL_CHANGE", undefined, 10 * 60_000, passkeyElevationId);
    return passkey;
  });
}

export async function startPasskeyAuthentication(token: string, source: string, email?: string, host?: string, password = "", role: PasskeyRole = "USER") {
  requireAdminPasskeyFlag(role);
  requireBrowserToken(token);
  if (source ? !isTrustedClientAddress(source) : process.env.NODE_ENV === "production") throw FAILURE;
  const limiter = await prisma.$transaction(tx => consumeRateLimitAttemptInTransaction(tx, `passkey-start:v1:${rateLimitSource(source)}`, new Date(), 30));
  if (!limiter.allowed) throw FAILURE;
  let userId: string | undefined;
  let proofHash: string | undefined;
  let allowCredentials: Array<{ id: string; transports: never }> | undefined;
  if (email) {
    if (email.length > 320 || password.length > 256 || !password) throw FAILURE;
    // Credential IDs/transports are stable metadata. Disclose only after a password proof,
    // so an arbitrary unauthenticated email cannot enumerate passkey enrollment.
    const normalizedEmail = normalizeEmail(email);
    // Share the role-specific login's source, account/source, and aggregate failure budget.
    const authentication = await authenticateUserWithRateLimit(normalizedEmail, password, () => new Date(), source, role);
    const actor = authentication.user;
    const user = actor?.role === role
      ? await prisma.user.findUnique({ where: { id: actor.id }, select: { id: true, passwordHash: true, isActive: true, accountStatus: true, role: true } })
      : null;
    if (user?.isActive && user.accountStatus === "ACTIVE" && user.role === role && user.passwordHash && await verifyPassword(user.passwordHash, password)) {
      userId = user.id;
      proofHash = hashPasskeyChallenge(user.passwordHash);
      const credentials = await prisma.passkeyCredential.findMany({ where: { userId, rpID: expectedPasskeyRP(process.env, host, role).rpID, revokedAt: null }, select: { credentialId: true, transports: true }, take: MAX_PASSKEYS });
      allowCredentials = credentials.map(credential => ({ id: credential.credentialId, transports: credential.transports as never }));
    } else throw FAILURE;
  }
  const { rpID, origin } = expectedPasskeyRP(process.env, host, role);
  const options = await generateAuthenticationOptions({
    rpID, userVerification: "required", timeout: CHALLENGE_TTL_MS,
    ...(email ? { allowCredentials: allowCredentials ?? [] } : {})
  });
  await saveChallenge(options.challenge, "AUTHENTICATION", token, rpID, origin, userId, undefined, proofHash);
  return options;
}

export async function finishPasskeyAuthentication(token: string, response: AuthenticationResponseJSON, host?: string, role: PasskeyRole = "USER") {
  requireAdminPasskeyFlag(role);
  const challenge = readClientChallenge(response?.response?.clientDataJSON, "webauthn.get");
  if (!challenge || !/^[A-Za-z0-9_-]{8,1400}$/u.test(response?.id ?? "")) throw FAILURE;
  const { rpID, origin } = expectedPasskeyRP(process.env, host, role);
  const row = await consumeChallenge(challenge, "AUTHENTICATION", token, null, rpID, origin);
  const credential = await prisma.passkeyCredential.findUnique({ where: { credentialId: response.id }, include: { user: { select: { isActive: true, accountStatus: true, role: true, emailVerifiedAt: true } } } });
  if (!credential || credential.revokedAt || credential.rpID !== rpID || credential.user.role !== role || !credential.user.isActive || credential.user.accountStatus !== "ACTIVE" || (role === "ADMIN" && !credential.user.emailVerifiedAt) || (row.userId && row.userId !== credential.userId)) throw FAILURE;
  if (response.response.userHandle !== undefined && response.response.userHandle !== null && response.response.userHandle !== Buffer.from(credential.userId, "utf8").toString("base64url")) throw FAILURE;
  if (credential.counter > BigInt(Number.MAX_SAFE_INTEGER)) throw FAILURE;
  const verified = await verifyAuthenticationResponse({
    response, expectedChallenge: challenge, expectedOrigin: origin, expectedRPID: rpID, requireUserVerification: true,
    credential: { id: credential.credentialId, publicKey: new Uint8Array(credential.publicKey), counter: Number(credential.counter), transports: credential.transports as never }
  });
  if (!verified.verified) throw FAILURE;
  // WebAuthn backup eligibility (BE) belongs to the credential and cannot
  // change after registration. Backup state (BS) may change on synced keys.
  // Keep signed assertion metadata consistent with our stored eligibility.
  if ((verified.authenticationInfo.credentialDeviceType === "multiDevice") !== credential.backupEligible) throw FAILURE;
  if (row.expiresAt <= new Date()) throw FAILURE;
  const newCounter = BigInt(verified.authenticationInfo.newCounter);
  // Authenticator counters can remain zero on synced passkeys. CAS revision also fences concurrent zero-counter assertions.
  if (newCounter < credential.counter || (credential.counter > 0n && newCounter <= credential.counter)) throw FAILURE;
  return prisma.$transaction(async (tx) => {
    if (!await lockActiveLoginAccountInTransaction(tx, credential.userId, role)) throw FAILURE;
    if (row.expiresAt <= new Date()) throw FAILURE;
    if (row.proofHash) {
      const user = await tx.user.findUnique({ where: { id: credential.userId }, select: { passwordHash: true } });
      if (!user?.passwordHash || hashPasskeyChallenge(user.passwordHash) !== row.proofHash) throw FAILURE;
    }
    const updated = await tx.passkeyCredential.updateMany({
      where: { id: credential.id, userId: credential.userId, rpID, revokedAt: null, revision: credential.revision, counter: credential.counter },
      data: { counter: newCounter, revision: { increment: 1 }, lastUsedAt: new Date(), backupState: verified.authenticationInfo.credentialBackedUp }
    });
    if (updated.count !== 1) throw FAILURE;
    const tokenValue = generateSessionToken();
    const expiresAt = getSessionExpiresAt();
    await tx.session.create({ data: { userId: credential.userId, sessionKey: randomBytes(24).toString("base64url"), tokenHash: hashSessionToken(tokenValue), authenticationMethods: row.proofHash ? ["pwd", "webauthn"] : ["webauthn"], createdAt: new Date(), expiresAt } });
    await writeAuditLogInTransaction(tx, { eventType: "PASSKEY_AUTHENTICATED", result: "SUCCESS", actorUserId: credential.userId, resource: "identity.passkey" });
    if (row.expiresAt <= new Date()) throw FAILURE;
    return { token: tokenValue, expiresAt };
  }, { isolationLevel: Prisma.TransactionIsolationLevel.ReadCommitted });
}

export async function listUserPasskeys(userId: string, role: PasskeyRole = "USER", host?: string) {
  const { rpID } = expectedPasskeyRP(process.env, host, role);
  return prisma.passkeyCredential.findMany({ where: { userId, rpID, revokedAt: null }, select: { id: true, name: true, createdAt: true, lastUsedAt: true, backupEligible: true, backupState: true }, orderBy: { createdAt: "desc" } });
}

export async function mutatePasskey(userId: string, sessionId: string, id: string, password: string, operation: "rename" | "revoke", name?: string, totpCode = "", role: PasskeyRole = "USER", host?: string, adminElevationOnly = false) {
  requireAdminPasskeyFlag(role);
  if (adminElevationOnly && role !== "ADMIN") throw FAILURE;
  const { rpID } = expectedPasskeyRP(process.env, host, role);
  if (!/^[A-Za-z0-9_-]{8,80}$/u.test(id)) throw FAILURE;
  const safeName = operation === "rename" ? validatePasskeyName(name ?? "") : null;
  if (operation === "rename" && !safeName) throw FAILURE;
  await consumeSecurityProofAttempt(userId);
  const user = await checkActiveUser(userId, sessionId, role);
  if (!user.passwordHash || (!adminElevationOnly && !await verifyPassword(user.passwordHash, password))) throw FAILURE;
  await prisma.$transaction(async (tx) => {
    if (!await lockActiveLoginAccountInTransaction(tx, userId, role)) throw FAILURE;
    const passkeyElevationId = role === "ADMIN" ? await requireFreshAdminPasskeyElevation(tx, userId, sessionId) : undefined;
    const lockedUser = await tx.user.findUnique({ where: { id: userId }, select: { passwordHash: true } });
    if (!lockedUser?.passwordHash || lockedUser.passwordHash !== user.passwordHash) throw FAILURE;
    await lockLiveSession(tx, userId, sessionId);
    if (!adminElevationOnly) await requireConfiguredTotpProof(tx, userId, totpCode);
    const result = await tx.passkeyCredential.updateMany({
      where: { id, userId, rpID, revokedAt: null },
      data: operation === "rename" ? { name: safeName! } : { revokedAt: new Date() }
    });
    if (result.count !== 1) throw FAILURE;
    await writeAuditLogInTransaction(tx, { eventType: operation === "rename" ? "PASSKEY_RENAMED" : "PASSKEY_REVOKED", result: "SUCCESS", actorUserId: userId, resource: "identity.passkey" });
    await lockLiveSession(tx, userId, sessionId);
    if (passkeyElevationId) await assertSecurityElevationCurrentAfterWrite(tx, userId, sessionId,
      "ADMIN_CREDENTIAL_CHANGE", undefined, 10 * 60_000, passkeyElevationId);
  });
}
