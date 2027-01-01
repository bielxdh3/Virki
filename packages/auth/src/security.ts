import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  randomBytes,
  randomInt,
  randomUUID,
  timingSafeEqual
} from "node:crypto";
import { isIP } from "node:net";
import { enqueueEmailMessageForClient, type EmailLocale } from "./email";
import { hashOidcIdentifier } from "./oidc-secrets";
import { decryptLoginCeremonySelector, encryptLoginCeremonySelector, hashRecoveryRequestKey, type SelectorStorageEnvironment } from "./selector-storage";
import {
  consumeRateLimitAttemptInTransaction,
  refundRateLimitAttemptInTransaction,
  generateSessionToken,
  getSessionExpiresAt,
  hashPassword,
  hashAuditIdentifier,
  hashAuditSessionReference,
  hashSessionToken,
  lockRateLimitIdentifierInTransaction,
  verifyPassword,
  writeAuditLogInTransaction
} from "./index";
import { prisma, Prisma, type PrismaClient } from "@virki/database";
import { assertSecurityElevationCurrentAfterWrite, lockAdministrativeCredentialInTransaction, requireSecurityElevationInTransaction } from "./elevation-authorization";
import { isRecoveryCapabilityAuthorized, consumeRecoveryBudget, needsRecoveryNewMailbox, recoveryReviewReady, requireLiveRecoveryProofsInTransaction } from "./recovery-methods";
import { createPendingRecoveryEmailChangeInTransaction } from "./recovery-email-rebind";
import { lockCurrentUserSessionInTransaction, revokeOtherAccountSessionsInTransaction } from "./session-revocation";
import { createLoginAccountRateLimitIdentifierHash, rateLimitSource, scopeLoginRateLimitEmail } from "./rate-limit-config";
import { configuredSurfaceHostname } from "./surface-hostnames";
import { GOOGLE_OIDC_ISSUER } from "./google-federation";
import { DEVICE_COOKIE_NAME } from "./constants";

export { DEVICE_COOKIE_NAME };
export { hashRecoveryRequestKey };
export const SECURITY_CEREMONY_TTL_MS = 10 * 60 * 1000;
export const DEVICE_TRUST_TTL_MS = 180 * 24 * 60 * 60 * 1000;
export const REMEMBERED_BROWSER_TTL_MS = 7 * 24 * 60 * 60 * 1000;
export const RECOVERY_REQUEST_COOLDOWN_MS = 60 * 1000;
// Anonymous recovery requests take at least this long whether or not the account exists.
export const RECOVERY_REQUEST_RESPONSE_FLOOR_MS = 500;
// Email-sending login ceremonies a password-correct caller may start per 15-minute window.
export const LOGIN_EMAIL_CEREMONY_ACCOUNT_LIMIT = 6;
export const LOGIN_EMAIL_CEREMONY_SOURCE_LIMIT = 20;
export const LOGIN_TOTP_CEREMONY_ACCOUNT_LIMIT = 12;
export const LOGIN_TOTP_CEREMONY_SOURCE_LIMIT = 60;
export const LOGIN_BACKUP_SOURCE_LIMIT = 20;
// A repeated start for the same browser within this window reuses the pending ceremony instead of mailing a new code.
export const LOGIN_EMAIL_CEREMONY_REUSE_MS = 60 * 1000;

const TOTP_KEY_VERSION = 1;
const TOTP_STEP_SECONDS = 30;
const TOTP_DIGITS = 6;
const RECOVERY_CODE_COUNT = 10;
const RECOVERY_CODE_BYTES = 9;
const RECOVERY_REQUEST_TTL_MS = 30 * 60 * 1000;

export type LoginCeremonyStart =
  | {
      kind: "CEREMONY";
      ceremonyId: string;
      factor: "EMAIL" | "TOTP";
      newDevice: boolean;
      deviceToken: string;
    }
  | {
      kind: "SESSION";
      deviceToken: string;
      session: CreatedLoginSession;
    };

export type FederatedEmailFactorPolicy = "REQUIRE" | "SKIP_IF_NO_FACTOR";

export class SecurityMutationError extends Error {
  constructor() {
    super("Security mutation rejected.");
    this.name = "SecurityMutationError";
  }
}

type SecurityClock = Date | (() => Date);
function readSecurityClock(clock: SecurityClock): Date { return typeof clock === "function" ? clock() : clock; }

/** Bound only by authenticated web actions; library fixtures may omit it. */
export type SecurityMutationSession = { id: string; role: "USER" | "ADMIN" };

async function lockSecurityMutationSession(
  transaction: Prisma.TransactionClient,
  userId: string,
  session: SecurityMutationSession | undefined
): Promise<void> {
  if (!session) return;
  // All callers acquire the User lock before the Session lock. A concurrent
  // logout or account/session revocation must serialize against this mutation.
  const rows = await transaction.$queryRaw<Array<{ id: string }>>`
    SELECT s."id" FROM "Session" s JOIN "User" u ON u."id" = s."userId"
    WHERE s."id" = ${session.id} AND s."userId" = ${userId}
      AND u."role" = ${session.role}::"UserRole"
      AND u."isActive" = TRUE AND u."accountStatus" = 'ACTIVE'::"AccountStatus"
      AND s."revokedAt" IS NULL
      AND s."expiresAt" > (clock_timestamp() AT TIME ZONE 'UTC')
    FOR UPDATE OF s
  `;
  if (rows.length !== 1) throw new SecurityMutationError();
}

async function assertSecurityMutationSessionCurrent(
  transaction: Prisma.TransactionClient,
  userId: string,
  session: SecurityMutationSession | undefined
): Promise<void> {
  if (!session) return;
  // A transaction can wait after its initial session lock; recheck DB time
  // after the last audit write so expiry rolls back the mutation and audit.
  const rows = await transaction.$queryRaw<Array<{ id: string }>>`
    SELECT s."id" FROM "Session" s JOIN "User" u ON u."id" = s."userId"
    WHERE s."id" = ${session.id} AND s."userId" = ${userId}
      AND u."role" = ${session.role}::"UserRole"
      AND u."isActive" = TRUE AND u."accountStatus" = 'ACTIVE'::"AccountStatus"
      AND s."revokedAt" IS NULL
      AND s."expiresAt" > (clock_timestamp() AT TIME ZONE 'UTC')
  `;
  if (rows.length !== 1) throw new SecurityMutationError();
}

async function assertSecurityMutationSessionRevokedByFactorDisable(
  transaction: Prisma.TransactionClient,
  userId: string,
  session: SecurityMutationSession | undefined,
  revokedAt: Date
): Promise<void> {
  if (!session) return;
  // Disabling TOTP intentionally revokes ALL sessions, including this one.
  // Validate that this transaction performed that revocation and that the
  // initiating session had not expired during the final audit write.
  const rows = await transaction.$queryRaw<Array<{ id: string }>>`
    SELECT s."id" FROM "Session" s JOIN "User" u ON u."id" = s."userId"
    WHERE s."id" = ${session.id} AND s."userId" = ${userId}
      AND u."role" = ${session.role}::"UserRole"
      AND u."isActive" = TRUE AND u."accountStatus" = 'ACTIVE'::"AccountStatus"
      AND s."revokedAt" = (${revokedAt} AT TIME ZONE 'UTC')
      AND s."expiresAt" > (clock_timestamp() AT TIME ZONE 'UTC')
  `;
  if (rows.length !== 1) throw new SecurityMutationError();
}

export type LoginCeremonyFailureStage =
  | "transaction-start"
  | "account-lookup"
  | "account-state"
  | "federated-factor-lookup"
  | "federated-identity-lookup"
  | "federated-session-create"
  | "account-lock-query"
  | "account-lock-no-match"
  | "account-password-recheck"
  | "trusted-device-lock"
  | "trusted-device-lookup"
  | "remembered-challenges-revoke"
  | "remembered-session-create"
  | "ceremony-rate-limited"
  | "challenge-revoke"
  | "challenge-code-hash"
  | "challenge-create"
  | "outbox-enqueue"
  | "transaction-commit";

export class LoginCeremonyStartError extends SecurityMutationError {
  constructor(readonly stage: LoginCeremonyFailureStage) {
    super();
  }
}

export function getLoginCeremonyFailureStage(error: unknown): LoginCeremonyFailureStage | undefined {
  return error instanceof LoginCeremonyStartError ? error.stage : undefined;
}

export type AccountRecoveryRole = "USER" | "ADMIN";
export type RequiredLoginRole = "USER" | "ADMIN";
export type LoginFactorSelection = "REGISTERED";
export type AccountRecoveryIdentity = { id: string; role: string; isActive: boolean; accountStatus: string };

export function isAcceptableRecoveryPassword(role: AccountRecoveryRole, password: string): boolean {
  const minimumLength = role === "ADMIN" ? 16 : 12;
  if (password.length < minimumLength || password.length > 256) return false;
  for (const character of password) {
    const code = character.charCodeAt(0);
    if (code <= 0x1f || (code >= 0x7f && code <= 0x9f)) return false;
  }
  return true;
}

export function isAccountRecoveryEligible(user: Omit<AccountRecoveryIdentity, "id"> | null | undefined, expectedRole: AccountRecoveryRole): boolean {
  return Boolean(user && user.role === expectedRole && user.isActive && user.accountStatus === "ACTIVE");
}

export function isPublicAccountRecoveryEligible(user: Omit<AccountRecoveryIdentity, "id"> | null | undefined): boolean {
  return isAccountRecoveryEligible(user, "USER");
}

export function canApproveAccountRecovery(actor: { id: string; role: string }, target: AccountRecoveryIdentity): boolean {
  return actor.role === "ADMIN" && actor.id !== target.id && isAccountRecoveryRole(target.role) && target.isActive && target.accountStatus === "ACTIVE";
}

export function generateDeviceToken(): string {
  return randomBytes(32).toString("base64url");
}

export function getLoginCeremonyDeviceCookieName(ceremonyId: string): string | null {
  if (!isCeremonyId(ceremonyId)) return null;
  const ceremonyHash = createHash("sha256").update(ceremonyId, "ascii").digest("hex");
  return `${DEVICE_COOKIE_NAME}_challenge_${ceremonyHash}`;
}

export function hashDeviceToken(deviceToken: string): string {
  return createHash("sha256").update(deviceToken, "utf8").digest("hex");
}

export function resolveLoginDeviceToken(
  candidate: string | undefined,
  trustedDevice: { status: string; revokedAt: Date | null } | null,
  hasActiveLoginChallenge = false
): { deviceToken: string; isTrusted: boolean } {
  if (candidate && isDeviceToken(candidate) && trustedDevice?.status === "TRUSTED" && trustedDevice.revokedAt === null) {
    return { deviceToken: candidate, isTrusted: true };
  }
  if (candidate && isDeviceToken(candidate) && !trustedDevice && hasActiveLoginChallenge) {
    return { deviceToken: candidate, isTrusted: false };
  }
  return { deviceToken: generateDeviceToken(), isTrusted: false };
}

export function generateNumericCode(): string {
  return String(randomInt(0, 1_000_000)).padStart(6, "0");
}

export function hashSecurityCode(code: string, env: NodeJS.ProcessEnv = process.env): string {
  const key = createHmac("sha256", getTotpKey(env)).update("Virki security code hash v2", "utf8").digest();
  return `h2:${createHmac("sha256", key).update(code.trim(), "utf8").digest("hex")}`;
}

// Only keyed (h2) hashes are accepted. Unkeyed SHA-256 codes predate h2 and every code TTL (at most 72 h).
export function verifySecurityCode(code: string, storedHash: string, env: NodeJS.ProcessEnv = process.env): boolean {
  return storedHash.startsWith("h2:") && safeEqual(hashSecurityCode(code, env), storedHash);
}

export function generateRecoveryCode(): string {
  return randomBytes(RECOVERY_CODE_BYTES).toString("hex").toUpperCase();
}

export function hashRecoveryCode(code: string): string {
  return createHash("sha256").update(code.replace(/[-\s]/g, "").toUpperCase(), "utf8").digest("hex");
}

export function normalizeRecoveryCodeInput(code: string): string {
  return code.replace(/[-\s]/gu, "").toUpperCase();
}

export function isValidRecoveryCodeInput(code: string): boolean {
  return code.length <= 32 && /^[A-F0-9]{18}$/u.test(normalizeRecoveryCodeInput(code));
}

export function createTotpSecret(): string {
  return encodeBase32(randomBytes(20));
}

export function createTotpUri(email: string, secret: string): string {
  return `otpauth://totp/Virki:${encodeURIComponent(email)}?secret=${secret}&issuer=Virki&algorithm=SHA1&digits=6&period=30`;
}

export function encryptTotpSecret(secret: string, env: NodeJS.ProcessEnv = process.env): string {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", getTotpKey(env), iv);
  const ciphertext = Buffer.concat([cipher.update(secret, "utf8"), cipher.final()]);
  return `v${TOTP_KEY_VERSION}:${iv.toString("base64url")}:${cipher.getAuthTag().toString("base64url")}:${ciphertext.toString("base64url")}`;
}

export function decryptTotpSecret(value: string, env: NodeJS.ProcessEnv = process.env): string {
  const [version, ivValue, tagValue, ciphertextValue] = value.split(":");
  if (version !== `v${TOTP_KEY_VERSION}` || !ivValue || !tagValue || !ciphertextValue) throw new SecurityMutationError();
  for (const key of getTotpDecryptionKeys(env)) {
    try {
      const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(ivValue, "base64url"), { authTagLength: 16 });
      decipher.setAuthTag(Buffer.from(tagValue, "base64url"));
      return Buffer.concat([decipher.update(Buffer.from(ciphertextValue, "base64url")), decipher.final()]).toString("utf8");
    } catch {
      // A previous key is accepted only during an explicit rotation overlap.
    }
  }
  throw new SecurityMutationError();
}

export function verifyTotpCode(secret: string, code: string, now = new Date(), lastUsedStep: number | null = null): number | null {
  if (!/^\d{6}$/.test(code)) return null;
  const currentStep = Math.floor(now.getTime() / 1_000 / TOTP_STEP_SECONDS);
  const candidate = Number(code);
  for (const step of [currentStep - 1, currentStep, currentStep + 1]) {
    if (lastUsedStep !== null && step <= lastUsedStep) continue;
    if (totpValue(secret, step) === candidate) return step;
  }
  return null;
}

export async function startTotpEnrollment(userId: string, email: string, session?: SecurityMutationSession): Promise<{ secret: string; uri: string }> {
  const secret = createTotpSecret();
  await prisma.$transaction(async (transaction) => {
    if (!await lockActiveLoginAccountInTransaction(transaction, userId)) throw new SecurityMutationError();
    await lockSecurityMutationSession(transaction, userId, session);
    const current = await transaction.totpFactor.findUnique({ where: { userId }, select: { status: true } });
    if (current?.status === "ACTIVE") throw new SecurityMutationError();
    await invalidateRememberedLoginGrants(transaction, userId);
    await revokeLoginChallenges(transaction, userId);
    await transaction.totpFactor.upsert({
      where: { userId },
      update: { secretCiphertext: encryptTotpSecret(secret), keyVersion: TOTP_KEY_VERSION, status: "PENDING", confirmedAt: null, lastUsedStep: null },
      create: { userId, secretCiphertext: encryptTotpSecret(secret), keyVersion: TOTP_KEY_VERSION, status: "PENDING" }
    });
    await writeAuditLogInTransaction(transaction, { eventType: "SECOND_FACTOR_ENROLLMENT_STARTED", result: "SUCCESS", actorUserId: userId, resource: "identity.2fa", message: "TOTP enrollment started." });
    await assertSecurityMutationSessionCurrent(transaction, userId, session);
  }, { isolationLevel: "Serializable" });
  return { secret, uri: createTotpUri(email, secret) };
}

export async function confirmTotpEnrollment(userId: string, code: string, now = new Date(), session?: SecurityMutationSession): Promise<string[]> {
  await consumeSecurityProofAttempt(userId, now);
  if (!/^\d{6}$/.test(code)) throw new SecurityMutationError();
  const recoveryCodes = await prisma.$transaction(async (transaction) => {
    if (!await lockActiveLoginAccountInTransaction(transaction, userId)) throw new SecurityMutationError();
    await lockSecurityMutationSession(transaction, userId, session);
    const factor = await transaction.totpFactor.findUnique({ where: { userId }, select: { id: true, secretCiphertext: true, status: true, lastUsedStep: true } });
    if (!factor || factor.status !== "PENDING") throw new SecurityMutationError();
    const step = verifyTotpCode(decryptTotpSecret(factor.secretCiphertext), code, now, factor.lastUsedStep);
    if (step === null) throw new SecurityMutationError();
    const recoveryCodes = Array.from({ length: RECOVERY_CODE_COUNT }, generateRecoveryCode);
    const confirmed = await transaction.totpFactor.updateMany({ where: { id: factor.id, status: "PENDING", lastUsedStep: factor.lastUsedStep }, data: { status: "ACTIVE", confirmedAt: now, lastUsedStep: step } });
    if (confirmed.count !== 1) throw new SecurityMutationError();
    await transaction.recoveryCode.deleteMany({ where: { userId } });
    await transaction.recoveryCode.createMany({ data: recoveryCodes.map((value) => ({ userId, codeHash: hashRecoveryCode(value) })) });
    await transaction.user.update({ where: { id: userId }, data: { secondFactorMethod: "TOTP" } });
    await invalidateRememberedLoginGrants(transaction, userId);
    await revokeLoginChallenges(transaction, userId);
    await writeAuditLogInTransaction(transaction, { eventType: "SECOND_FACTOR_ENROLLED", result: "SUCCESS", actorUserId: userId, resource: "identity.2fa", message: "TOTP second factor enrolled." });
    await assertSecurityMutationSessionCurrent(transaction, userId, session);
    return recoveryCodes;
  }, { isolationLevel: "Serializable" });
  return recoveryCodes;
}

export async function disableTotp(userId: string, code: string, now = new Date(), session?: SecurityMutationSession): Promise<void> {
  await consumeSecurityProofAttempt(userId, now);
  if (!/^\d{6}$/.test(code)) throw new SecurityMutationError();
  await prisma.$transaction(async (transaction) => {
    if (!await lockActiveLoginAccountInTransaction(transaction, userId)) throw new SecurityMutationError();
    await lockSecurityMutationSession(transaction, userId, session);
    const factor = await transaction.totpFactor.findUnique({ where: { userId }, select: { id: true, secretCiphertext: true, status: true, lastUsedStep: true } });
    if (!factor || factor.status !== "ACTIVE") throw new SecurityMutationError();
    const step = verifyTotpCode(decryptTotpSecret(factor.secretCiphertext), code, now, factor.lastUsedStep);
    if (step === null) throw new SecurityMutationError();
    const consumed = await transaction.totpFactor.updateMany({ where: { id: factor.id, status: "ACTIVE", lastUsedStep: factor.lastUsedStep }, data: { status: "REVOKED", lastUsedStep: step } });
    if (consumed.count !== 1) throw new SecurityMutationError();
    await transaction.user.update({ where: { id: userId }, data: { secondFactorMethod: "EMAIL" } });
    await transaction.recoveryCode.deleteMany({ where: { userId } });
    await invalidateRememberedLoginGrants(transaction, userId);
    await revokeLoginChallenges(transaction, userId);
    await transaction.securityElevation.updateMany({ where: { userId, status: { in: ["PENDING", "ACTIVE"] } }, data: { status: "REVOKED", revokedAt: now } });
    await transaction.session.updateMany({ where: { userId, revokedAt: null }, data: { revokedAt: now } });
    await revokeUserOidcArtifactsInTransaction(transaction, userId);
    await writeAuditLogInTransaction(transaction, { eventType: "SECOND_FACTOR_DISABLED", result: "SUCCESS", actorUserId: userId, resource: "identity.2fa", message: "TOTP second factor disabled." });
    await assertSecurityMutationSessionRevokedByFactorDisable(transaction, userId, session, now);
  });
}

export async function getAccountSecurityState(userId: string, now = new Date()) {
  const trustedSince = new Date(now.getTime() - DEVICE_TRUST_TTL_MS);
  const user = await prisma.user.findUnique({ where: { id: userId }, select: { secondFactorMethod: true, emailVerifiedAt: true, totpFactor: { select: { status: true, confirmedAt: true } }, _count: { select: { recoveryCodes: { where: { usedAt: null } }, trustedDevices: { where: { status: "TRUSTED", revokedAt: null, createdAt: { gt: trustedSince } } } } } } });
  return user ? { secondFactorMethod: user.secondFactorMethod, emailVerified: Boolean(user.emailVerifiedAt), totpStatus: user.totpFactor?.status ?? "NOT_CONFIGURED", totpConfirmedAt: user.totpFactor?.confirmedAt ?? null, recoveryCodeCount: user._count.recoveryCodes, trustedDeviceCount: user._count.trustedDevices } : null;
}

export async function regenerateRecoveryCodes(userId: string, code: string, now = new Date(), session?: SecurityMutationSession): Promise<string[]> {
  await consumeSecurityProofAttempt(userId, now);
  if (!/^\d{6}$/.test(code)) throw new SecurityMutationError();
  const recoveryCodes = Array.from({ length: RECOVERY_CODE_COUNT }, generateRecoveryCode);
  await prisma.$transaction(async (transaction) => {
    if (!await lockActiveLoginAccountInTransaction(transaction, userId)) throw new SecurityMutationError();
    await lockSecurityMutationSession(transaction, userId, session);
    const factor = await transaction.totpFactor.findUnique({ where: { userId }, select: { id: true, secretCiphertext: true, status: true, lastUsedStep: true } });
    if (!factor || factor.status !== "ACTIVE") throw new SecurityMutationError();
    const step = verifyTotpCode(decryptTotpSecret(factor.secretCiphertext), code, now, factor.lastUsedStep);
    if (step === null) throw new SecurityMutationError();
    const consumed = await transaction.totpFactor.updateMany({ where: { id: factor.id, status: "ACTIVE", lastUsedStep: factor.lastUsedStep }, data: { lastUsedStep: step } });
    if (consumed.count !== 1) throw new SecurityMutationError();
    await transaction.recoveryCode.deleteMany({ where: { userId } });
    await transaction.recoveryCode.createMany({ data: recoveryCodes.map((value) => ({ userId, codeHash: hashRecoveryCode(value) })) });
    await writeAuditLogInTransaction(transaction, { eventType: "RECOVERY_CODES_REGENERATED", result: "SUCCESS", actorUserId: userId, resource: "identity.recovery", message: "Recovery codes regenerated." });
    await assertSecurityMutationSessionCurrent(transaction, userId, session);
  });
  return recoveryCodes;
}

export async function verifyRecoveryCode(userId: string, code: string): Promise<boolean> {
  await consumeSecurityProofAttempt(userId);
  if (code.length > 64) throw new SecurityMutationError();
  const normalizedHash = hashRecoveryCode(code);
  return prisma.$transaction(async (transaction) => {
    if (!await lockActiveLoginAccountInTransaction(transaction, userId)) throw new SecurityMutationError();
    const row = await transaction.recoveryCode.findFirst({ where: { userId, codeHash: normalizedHash, usedAt: null }, select: { id: true } });
    if (!row) return false;
    const consumed = await transaction.recoveryCode.updateMany({ where: { id: row.id, usedAt: null }, data: { usedAt: new Date() } });
    if (consumed.count !== 1) return false;
    await writeAuditLogInTransaction(transaction, {
      eventType: "RECOVERY_CODE_CONSUMED",
      result: "SUCCESS",
      actorUserId: userId,
      resource: "identity.recovery",
      message: "Recovery code consumed.",
      metadata: { targetRef: hashAuditIdentifier(userId) }
    });
    return true;
  });
}

export async function consumeSecurityProofAttempt(userId: string, now = new Date()): Promise<void> {
  if (!isDatabaseId(userId)) throw new SecurityMutationError();
  const result = await prisma.$transaction((transaction) => consumeRateLimitAttemptInTransaction(transaction, `account-security-proof:${userId}`, now));
  if (!result.allowed) throw new SecurityMutationError();
}

export async function changeAccountPassword(userId: string, sessionId: string, currentPassword: string, newPassword: string): Promise<void> {
  if (!isDatabaseId(userId) || !currentPassword || currentPassword.length > 256 || !isAcceptableRecoveryPassword("USER", newPassword)) throw new SecurityMutationError();
  await consumeSecurityProofAttempt(userId);
  const user = await prisma.user.findUnique({ where: { id: userId }, select: { passwordHash: true, role: true, isActive: true, accountStatus: true } });
  if (!user || user.role !== "USER" || !user.isActive || user.accountStatus !== "ACTIVE" || !user.passwordHash || !await verifyPassword(user.passwordHash, currentPassword)) throw new SecurityMutationError();
  const replacementPasswordHash = await hashPassword(newPassword);
  const notificationKey = `account-password-changed:${randomUUID()}`;
  await prisma.$transaction(async (transaction) => {
    await lockCurrentUserSessionInTransaction(transaction, userId, sessionId);
    const current = await transaction.user.findUnique({ where: { id: userId }, select: { email: true, displayName: true, role: true, isActive: true, accountStatus: true, passwordHash: true } });
    if (!current || current.role !== "USER" || !current.isActive || current.accountStatus !== "ACTIVE" || current.passwordHash !== user.passwordHash) throw new SecurityMutationError();
    const changed = await transaction.user.updateMany({
      where: { id: userId, role: "USER", isActive: true, accountStatus: "ACTIVE", passwordHash: user.passwordHash },
      data: { passwordHash: replacementPasswordHash }
    });
    if (changed.count !== 1) throw new SecurityMutationError();
    await revokeLoginChallenges(transaction, userId);
    await enqueueEmailMessageForClient(transaction, {
      idempotencyKey: notificationKey,
      kind: "PASSWORD_CHANGED",
      recipientEmail: current.email,
      locale: "pt-BR",
      payload: { publicValues: { displayName: current.displayName ?? "" }, protectedValues: {} }
    });
    await writeAuditLogInTransaction(transaction, {
      eventType: "ACCOUNT_PASSWORD_CHANGED",
      result: "SUCCESS",
      actorUserId: userId,
      actorRole: "USER",
      sessionRef: hashAuditSessionReference(sessionId),
      resource: "identity.password",
      message: "Account password changed."
    });
    await revokeOtherAccountSessionsInTransaction(transaction, userId, sessionId);
  });
}

export async function startLoginCeremony(
  userId: string,
  deviceToken: string | undefined,
  locale: EmailLocale,
  now = new Date(),
  forceFreshProof = false,
  expectedRole?: RequiredLoginRole,
  trustedClientAddress?: string,
  factorSelection?: LoginFactorSelection,
  verifiedLoginPassword?: string,
  proofClock: () => Date = () => now,
  primaryAuthenticationMethod: "pwd" | "federated" = "pwd",
  federatedEmailFactorPolicy: FederatedEmailFactorPolicy = "REQUIRE"
): Promise<LoginCeremonyStart> {
  if (primaryAuthenticationMethod === "federated" &&
    (expectedRole !== "USER" || !forceFreshProof || verifiedLoginPassword !== undefined)) throw new LoginCeremonyStartError("account-state");
  if (federatedEmailFactorPolicy === "SKIP_IF_NO_FACTOR" && primaryAuthenticationMethod !== "federated") throw new LoginCeremonyStartError("account-state");
  const candidateToken = deviceToken && isDeviceToken(deviceToken) ? deviceToken : undefined;
  let stage: LoginCeremonyFailureStage = "transaction-start";
  for (let attempt = 0; attempt < 2; attempt += 1) {
    stage = "transaction-start";
    try {
      return await prisma.$transaction(async (transaction) => {
        stage = "account-lookup";
        const user = await transaction.user.findUnique({ where: { id: userId }, select: { id: true, email: true, emailNormalized: true, emailVerifiedAt: true, displayName: true, role: true, isActive: true, accountStatus: true, secondFactorMethod: true, totpFactor: { select: { status: true } } } });
        stage = "account-state";
        if (!user?.isActive || user.accountStatus !== "ACTIVE" || (expectedRole && user.role !== expectedRole)) throw new SecurityMutationError();
        stage = "account-lock-query";
        const accountLocked = await lockActiveLoginAccountInTransaction(transaction, userId, expectedRole);
        if (!accountLocked) {
          stage = "account-lock-no-match";
          throw new SecurityMutationError();
        }
        if (verifiedLoginPassword !== undefined) {
          // The API verified this password before entering the ceremony transaction.
          // Normal-account recovery may have committed a new password while the
          // request waited for the User lock. Reverify the current hash under
          // that lock before creating or reusing any login proof.
          stage = "account-password-recheck";
          const current = await transaction.user.findUnique({ where: { id: userId }, select: { passwordHash: true } });
          if (!current?.passwordHash || !await verifyPassword(current.passwordHash, verifiedLoginPassword)) throw new SecurityMutationError();
        }
        const candidateHash = candidateToken ? hashDeviceToken(candidateToken) : undefined;
        if (candidateHash) {
          stage = "trusted-device-lock";
          await transaction.$queryRaw<Array<{ id: string }>>`
            SELECT "id" FROM "TrustedDevice"
            WHERE "userId" = ${userId} AND "deviceIdHash" = ${candidateHash}
            FOR UPDATE
          `;
        }
        // A remembered USER browser grant is a time-bound substitute for a
        // fresh login factor. Its clock must be sampled after BOTH account and
        // trusted-device locks; a valid-at-request cookie is not sufficient
        // if those locks were held until after rememberedUntil.
        now = proofClock();
        stage = "trusted-device-lookup";
        await transaction.trustedDevice.updateMany({ where: { userId, status: "TRUSTED", createdAt: { lte: new Date(now.getTime() - DEVICE_TRUST_TTL_MS) } }, data: { status: "REVOKED", revokedAt: now, rememberedUntil: null, strongVerifiedAt: null } });
        const trusted = candidateHash ? await transaction.trustedDevice.findUnique({ where: { userId_deviceIdHash: { userId, deviceIdHash: candidateHash } }, select: { status: true, revokedAt: true, rememberedUntil: true, strongVerifiedAt: true } }) : null;
        const activeLoginChallenge = candidateHash && !trusted
          ? await transaction.deviceChallenge.findFirst({
            where: { userId, deviceIdHash: candidateHash, status: { in: ["PENDING", "VERIFIED"] }, consumedAt: null, expiresAt: { gt: now } },
            select: { id: true }
          })
          : null;
        const resolvedDevice = resolveLoginDeviceToken(candidateToken, trusted, Boolean(activeLoginChallenge));
        const resolvedDeviceToken = resolvedDevice.deviceToken;
        const deviceIdHash = hashDeviceToken(resolvedDeviceToken);
        const isTrusted = resolvedDevice.isTrusted;
        const totpActive = user.totpFactor?.status === "ACTIVE";
        if (user.secondFactorMethod === "TOTP" && !totpActive) throw new SecurityMutationError();
        const requiresTotp = user.role === "ADMIN" ? totpActive : user.secondFactorMethod === "TOTP";
        // ADMIN logins always complete a fresh second factor; a remembered browser never yields a password-only ADMIN session.
        const hasRememberedGrant = user.role !== "ADMIN" && Boolean(user.emailVerifiedAt) && isTrusted && isRememberedGrantActive(trusted, now);

        if (primaryAuthenticationMethod === "federated" && federatedEmailFactorPolicy === "SKIP_IF_NO_FACTOR") {
          stage = "federated-factor-lookup";
          const activePasskeys = await transaction.passkeyCredential.count({ where: { userId, revokedAt: null } });
          if (!totpActive && activePasskeys === 0) {
            stage = "federated-identity-lookup";
            const identity = await transaction.federatedIdentity.findUnique({
              where: { userId_issuer: { userId, issuer: GOOGLE_OIDC_ISSUER } },
              select: { id: true }
            });
            if (!identity) throw new SecurityMutationError();
            stage = "federated-session-create";
            const session = await createSessionInTransaction(transaction, userId, now, ["federated", "google"], deviceIdHash);
            stage = "transaction-commit";
            return { kind: "SESSION", deviceToken: resolvedDeviceToken, session };
          }
        }

        // Explicit REGISTERED chooses the factor only when a ceremony is needed.
        // It must not discard an existing USER remembered-browser grant: doing so
        // silently upgrades the ordinary OIDC password-only session to MFA.
        if (hasRememberedGrant && !forceFreshProof) {
          stage = "remembered-challenges-revoke";
          await revokeLoginChallenges(transaction, userId, deviceIdHash);
          // Reject if the grant ages out during any subsequent transaction
          // lock wait, before issuing an unchallenged password-only session.
          if (!isRememberedGrantActive(trusted, proofClock())) throw new SecurityMutationError();
          stage = "remembered-session-create";
          const session = await createSessionInTransaction(transaction, userId, now, ["pwd"], deviceIdHash);
          // Session INSERT may itself wait for a lock. Roll back that insert
          // if the remembered proof expires before the transaction returns.
          if (!isRememberedGrantActive(trusted, proofClock())) throw new SecurityMutationError();
          stage = "transaction-commit";
          return {
            kind: "SESSION",
            deviceToken: resolvedDeviceToken,
            session
          };
        }

        // Explicit login flows choose the account's enrolled factor after checking the
        // password. A TOTP code is sufficient possession proof on a new device;
        // an email message must never become a fallback around active TOTP.
        const factorChoice = factorSelection === "REGISTERED" ? (requiresTotp ? "TOTP" : "EMAIL") : null;
        const totpOnly = factorChoice === "TOTP" || (factorChoice === null && Boolean(user.emailVerifiedAt) && requiresTotp && isTrusted);
        stage = "challenge-revoke";
        // Each federated callback is a separate interaction, even when the
        // browser and enrolled factor are the same as another pending callback.
        const recent = primaryAuthenticationMethod === "federated" ? null : await transaction.deviceChallenge.findFirst({
          where: { userId, deviceIdHash, requiresTotp, factorChoice, primaryAuthenticationMethod, status: totpOnly ? "VERIFIED" : "PENDING", emailVerifiedAt: null, consumedAt: null, expiresAt: { gt: now }, createdAt: { gt: new Date(now.getTime() - LOGIN_EMAIL_CEREMONY_REUSE_MS), lte: now } },
          orderBy: { createdAt: "desc" },
          select: { ceremonyIdCiphertext: true, ceremonyIdHash: true }
        });
        if (recent) {
          stage = "transaction-commit";
          const ceremonyId = decryptLoginCeremonySelector(recent.ceremonyIdCiphertext, recent.ceremonyIdHash);
          return { kind: "CEREMONY", ceremonyId, factor: totpOnly ? "TOTP" : "EMAIL", newDevice: !isTrusted, deviceToken: resolvedDeviceToken };
        }

        if (factorChoice === "TOTP") {
          stage = "ceremony-rate-limited";
          if (!await consumeLoginTotpCeremonyQuota(transaction, userId, now, trustedClientAddress)) throw new SecurityMutationError();
        } else if (!totpOnly) {
          stage = "ceremony-rate-limited";
          if (!await consumeLoginEmailCeremonyQuota(transaction, userId, isTrusted ? deviceIdHash : null, now, trustedClientAddress)) throw new SecurityMutationError();
        }
        const code = totpOnly ? "totp-only" : generateNumericCode();
        const ceremonyId = randomBytes(24).toString("base64url");
        stage = "challenge-revoke";
        // Keep other federated callbacks on this device alive; password logins still replace them.
        await transaction.deviceChallenge.updateMany({
          where: {
            userId,
            deviceIdHash,
            status: { in: ["PENDING", "VERIFIED"] },
            ...(primaryAuthenticationMethod === "federated" ? { primaryAuthenticationMethod: "pwd" } : {})
          },
          data: { status: "REVOKED" }
        });
        stage = "challenge-code-hash";
        const codeHash = hashSecurityCode(code);
        stage = "challenge-create";
        const ceremonyIdHash = hashRecoveryRequestKey(ceremonyId);
        await transaction.deviceChallenge.create({ data: { userId, ceremonyIdHash, ceremonyIdCiphertext: encryptLoginCeremonySelector(ceremonyId, ceremonyIdHash), deviceIdHash, emailAddressHash: hashEmailAddress(user.emailNormalized ?? user.email), codeHash, requiresTotp, factorChoice, primaryAuthenticationMethod, status: totpOnly ? "VERIFIED" : "PENDING", expiresAt: new Date(now.getTime() + SECURITY_CEREMONY_TTL_MS), createdAt: now } });
        if (!totpOnly) {
          stage = "outbox-enqueue";
          await enqueueEmailMessageForClient(transaction, {
            idempotencyKey: `security-ceremony:${ceremonyIdHash}`,
            kind: isTrusted ? "EMAIL_TWO_FACTOR" : "NEW_DEVICE_VERIFICATION",
            recipientEmail: user.email,
            locale,
            payload: { publicValues: { displayName: user.displayName ?? "" }, protectedValues: { code } }
          });
        }
        stage = "transaction-commit";
        return { kind: "CEREMONY", ceremonyId, factor: totpOnly ? "TOTP" : "EMAIL", newDevice: !isTrusted, deviceToken: resolvedDeviceToken };
      }, { isolationLevel: "Serializable" });
    } catch (error) {
      if (attempt === 0 && isPrismaSerializationConflict(error)) continue;
      throw new LoginCeremonyStartError(stage);
    }
  }
  throw new LoginCeremonyStartError(stage);
}

function isPrismaSerializationConflict(error: unknown): boolean {
  if (typeof error !== "object" || error === null || !("code" in error)) return false;
  const prismaError = error as { code?: unknown; meta?: unknown };
  if (prismaError.code === "P2034") return true;
  if (prismaError.code !== "P2010" || typeof prismaError.meta !== "object" || prismaError.meta === null) return false;
  return "code" in prismaError.meta && (prismaError.meta as { code?: unknown }).code === "40001";
}

// A correct password must not let a caller mint unlimited TOTP challenges by
// rotating untrusted device cookies. Charge on creation; same-device reuse is free.
async function consumeLoginTotpCeremonyQuota(
  transaction: Prisma.TransactionClient, userId: string, now: SecurityClock, trustedClientAddress?: string
): Promise<boolean> {
  const account = await consumeRateLimitAttemptInTransaction(transaction, `login-totp-ceremony-account:${userId}`, now, LOGIN_TOTP_CEREMONY_ACCOUNT_LIMIT);
  if (!account.allowed) return false;
  if (trustedClientAddress === undefined) return true;
  if (!isTrustedClientAddress(trustedClientAddress)) return false;
  const source = await consumeRateLimitAttemptInTransaction(transaction, `login-totp-ceremony-source:${rateLimitSource(trustedClientAddress)}`, now, LOGIN_TOTP_CEREMONY_SOURCE_LIMIT);
  return source.allowed;
}

// Persistent budget for login ceremonies that mail a code, charged even after a correct password so a
// password holder cannot mail unbounded codes. Every device shares the account bucket; trusted devices
// also have their own bucket, and the per-source bucket applies when the client address is known.
async function consumeLoginEmailCeremonyQuota(transaction: Prisma.TransactionClient, userId: string, trustedDeviceIdHash: string | null, now: SecurityClock, trustedClientAddress?: string): Promise<boolean> {
  const account = await consumeRateLimitAttemptInTransaction(transaction, `login-email-ceremony-account:${userId}`, now, LOGIN_EMAIL_CEREMONY_ACCOUNT_LIMIT);
  if (!account.allowed) return false;
  if (trustedDeviceIdHash) {
    const device = await consumeRateLimitAttemptInTransaction(transaction, `login-email-ceremony-device:${userId}:${trustedDeviceIdHash}`, now, LOGIN_EMAIL_CEREMONY_ACCOUNT_LIMIT);
    if (!device.allowed) return false;
  }
  if (!isTrustedClientAddress(trustedClientAddress)) return true;
  const source = await consumeRateLimitAttemptInTransaction(transaction, `login-email-ceremony-source:${rateLimitSource(trustedClientAddress)}`, now, LOGIN_EMAIL_CEREMONY_SOURCE_LIMIT);
  return source.allowed;
}

function loginAuditSource(expectedRole?: RequiredLoginRole): string {
  return expectedRole === "ADMIN" ? "hub-login" : expectedRole === "USER" ? "portal-login" : "local-login";
}

export async function verifyLoginEmailCode(ceremonyId: string, code: string, deviceToken: string, now: SecurityClock = () => new Date(), expectedRole?: RequiredLoginRole): Promise<{ requiresTotp: boolean; adminMfaEnrollmentRequired?: true; session: CreatedLoginSession | null }> {
  if (!isCeremonyId(ceremonyId) || !isDeviceToken(deviceToken) || !/^\d{6}$/.test(code)) throw new SecurityMutationError();
  try {
    const result = await prisma.$transaction(async (transaction) => {
      const challenge = await transaction.deviceChallenge.findUnique({ where: { ceremonyIdHash: hashRecoveryRequestKey(ceremonyId) }, select: { id: true, userId: true, deviceIdHash: true, emailAddressHash: true, codeHash: true, requiresTotp: true, factorChoice: true, status: true, expiresAt: true, consumedAt: true, user: { select: { email: true, emailNormalized: true, role: true, isActive: true, accountStatus: true, secondFactorMethod: true, totpFactor: { select: { status: true } } } } } });
      const requiresTotpNow = challenge?.user.role === "ADMIN"
        ? challenge.user.totpFactor?.status === "ACTIVE"
        : challenge?.user.secondFactorMethod === "TOTP" && challenge.user.totpFactor?.status === "ACTIVE";
      if (!challenge || (challenge.factorChoice && challenge.factorChoice !== "EMAIL" && !(challenge.factorChoice === "TOTP" && challenge.status === "PENDING")) || (expectedRole && challenge.user.role !== expectedRole) || challenge.deviceIdHash !== hashDeviceToken(deviceToken) || challenge.emailAddressHash !== hashEmailAddress(challenge.user.emailNormalized ?? challenge.user.email) || !challenge.user.isActive || challenge.user.accountStatus !== "ACTIVE" || challenge.requiresTotp !== requiresTotpNow || challenge.status !== "PENDING" || challenge.consumedAt || !await lockActiveLoginAccountInTransaction(transaction, challenge.userId, expectedRole)) throw new SecurityMutationError();
      const lockedAt = readSecurityClock(now);
      if (challenge.expiresAt <= lockedAt) throw new SecurityMutationError();
      const accountAttempt = await consumeRateLimitAttemptInTransaction(transaction, `login-verification-user:${challenge.userId}`, now);
      const ceremonyAttempt = await consumeRateLimitAttemptInTransaction(transaction, `login-verification:${challenge.id}`, now);
      if (!accountAttempt.allowed || !ceremonyAttempt.allowed) return { kind: "REJECTED" as const };
      const verifiedAt = readSecurityClock(now);
      if (challenge.expiresAt <= verifiedAt) throw new SecurityMutationError();
      if (!verifySecurityCode(code, challenge.codeHash)) return { kind: "INVALID" as const };
      await refundRateLimitAttemptInTransaction(transaction, `login-verification-user:${challenge.userId}`, accountAttempt.windowStartedAt, 5);
      await refundRateLimitAttemptInTransaction(transaction, `login-verification:${challenge.id}`, ceremonyAttempt.windowStartedAt, 5);
      const verified = await transaction.deviceChallenge.updateMany({ where: { id: challenge.id, deviceIdHash: challenge.deviceIdHash, emailAddressHash: challenge.emailAddressHash, status: "PENDING", consumedAt: null, expiresAt: { gt: verifiedAt } }, data: { status: "VERIFIED", emailVerifiedAt: verifiedAt } });
      if (verified.count !== 1) throw new SecurityMutationError();
      await transaction.user.update({ where: { id: challenge.userId }, data: { emailVerifiedAt: verifiedAt } });
      // A TOTP account's device is trusted only after the TOTP step completes (verifyLoginTotpCode).
      const adminMfaEnrollmentRequired = challenge.user.role === "ADMIN" && !requiresTotpNow;
      if (!challenge.requiresTotp && challenge.user.role !== "ADMIN") await trustLoginDevice(transaction, challenge.userId, challenge.deviceIdHash, verifiedAt);
      const session = challenge.requiresTotp
        ? null
        : await consumeChallengeAndCreateSession(transaction, challenge.id, challenge.userId, challenge.deviceIdHash, verifiedAt,
          adminMfaEnrollmentRequired ? ["pwd", "otp", "admin-enrollment"] : ["pwd", "otp", "mfa"], !adminMfaEnrollmentRequired);
      await writeAuditLogInTransaction(transaction, {
        eventType: "DEVICE_VERIFIED",
        result: "SUCCESS",
        actorUserId: challenge.userId,
        resource: "identity.device",
        message: "Login security ceremony verified.",
        metadata: { source: loginAuditSource(expectedRole), ceremonyRef: hashAuditIdentifier(ceremonyId) }
      });
      if (challenge.expiresAt <= readSecurityClock(now)) throw new SecurityMutationError();
      return { kind: "SUCCESS" as const, value: {
        requiresTotp: challenge.requiresTotp,
        ...(adminMfaEnrollmentRequired ? { adminMfaEnrollmentRequired: true as const } : {}),
        session
      } };
    }, { isolationLevel: "Serializable" });
    if (result.kind !== "SUCCESS") throw new SecurityMutationError();
    return result.value;
  } catch {
    throw new SecurityMutationError();
  }
}

export async function verifyLoginTotpCode(ceremonyId: string, code: string, deviceToken: string, now: SecurityClock = () => new Date(), expectedRole?: RequiredLoginRole): Promise<CreatedLoginSession> {
  if (!isCeremonyId(ceremonyId) || !isDeviceToken(deviceToken)) throw new SecurityMutationError();
  try {
    const result = await prisma.$transaction(async (transaction) => {
      const challenge = await transaction.deviceChallenge.findUnique({ where: { ceremonyIdHash: hashRecoveryRequestKey(ceremonyId) }, select: { id: true, userId: true, deviceIdHash: true, emailAddressHash: true, emailVerifiedAt: true, requiresTotp: true, factorChoice: true, status: true, expiresAt: true, consumedAt: true, user: { select: { email: true, emailNormalized: true, role: true, isActive: true, accountStatus: true, secondFactorMethod: true, totpFactor: { select: { id: true, secretCiphertext: true, status: true, lastUsedStep: true } } } } } });
      if (!challenge || (challenge.factorChoice && challenge.factorChoice !== "TOTP") || (expectedRole && challenge.user.role !== expectedRole) || challenge.deviceIdHash !== hashDeviceToken(deviceToken) || challenge.emailAddressHash !== hashEmailAddress(challenge.user.emailNormalized ?? challenge.user.email) || !challenge.requiresTotp || !challenge.user.isActive || challenge.user.accountStatus !== "ACTIVE" || (challenge.user.role !== "ADMIN" && challenge.user.secondFactorMethod !== "TOTP") || challenge.status !== "VERIFIED" || challenge.consumedAt || challenge.user.totpFactor?.status !== "ACTIVE" || !await lockActiveLoginAccountInTransaction(transaction, challenge.userId, expectedRole)) throw new SecurityMutationError();
      const lockedAt = readSecurityClock(now);
      if (challenge.expiresAt <= lockedAt) throw new SecurityMutationError();
      const accountAttempt = await consumeRateLimitAttemptInTransaction(transaction, `login-verification-user:${challenge.userId}`, now);
      const ceremonyAttempt = await consumeRateLimitAttemptInTransaction(transaction, `login-verification:${challenge.id}`, now);
      if (!accountAttempt.allowed || !ceremonyAttempt.allowed) return { kind: "REJECTED" as const };
      const verifiedAt = readSecurityClock(now);
      if (challenge.expiresAt <= verifiedAt) throw new SecurityMutationError();
      const factor = challenge.user.totpFactor;
      const step = verifyTotpCode(decryptTotpSecret(factor.secretCiphertext), code, verifiedAt, factor.lastUsedStep);
      if (step === null) return { kind: "INVALID" as const };
      await refundRateLimitAttemptInTransaction(transaction, `login-verification-user:${challenge.userId}`, accountAttempt.windowStartedAt, 5);
      await refundRateLimitAttemptInTransaction(transaction, `login-verification:${challenge.id}`, ceremonyAttempt.windowStartedAt, 5);
      const claimed = await transaction.totpFactor.updateMany({ where: { id: factor.id, status: "ACTIVE", lastUsedStep: factor.lastUsedStep }, data: { lastUsedStep: step } });
      if (claimed.count !== 1) throw new SecurityMutationError();
      await trustLoginDevice(transaction, challenge.userId, challenge.deviceIdHash, verifiedAt);
      const methods = ["pwd", "otp", "mfa"];
      const session = await consumeChallengeAndCreateSession(transaction, challenge.id, challenge.userId, challenge.deviceIdHash, verifiedAt, methods);
      await writeAuditLogInTransaction(transaction, {
        eventType: "DEVICE_VERIFIED",
        result: "SUCCESS",
        actorUserId: challenge.userId,
        resource: "identity.2fa",
        message: "TOTP login verification succeeded.",
        metadata: { source: loginAuditSource(expectedRole), ceremonyRef: hashAuditIdentifier(ceremonyId) }
      });
      if (challenge.expiresAt <= readSecurityClock(now)) throw new SecurityMutationError();
      return { kind: "SUCCESS" as const, value: session };
    }, { isolationLevel: "Serializable" });
    if (result.kind !== "SUCCESS") throw new SecurityMutationError();
    return result.value;
  } catch {
    throw new SecurityMutationError();
  }
}

/** An offered backup code is a second factor, not a request to revoke the user's TOTP. */
export async function getLoginBackupOption(ceremonyId: string, deviceToken: string, expectedRole?: RequiredLoginRole): Promise<boolean> {
  if (!isCeremonyId(ceremonyId) || !isDeviceToken(deviceToken)) return false;
  const now = new Date();
  const challenge = await prisma.deviceChallenge.findUnique({
    where: { ceremonyIdHash: hashRecoveryRequestKey(ceremonyId) },
    select: {
      deviceIdHash: true, emailAddressHash: true, factorChoice: true, requiresTotp: true,
      status: true, consumedAt: true, expiresAt: true, emailVerifiedAt: true,
      user: {
        select: {
          id: true, email: true, emailNormalized: true, role: true, isActive: true,
          accountStatus: true, secondFactorMethod: true, totpFactor: { select: { status: true } },
          _count: { select: { recoveryCodes: { where: { usedAt: null } } } }
        }
      }
    }
  });
  return Boolean(challenge && challenge.factorChoice === "TOTP" && challenge.requiresTotp &&
    challenge.status === "VERIFIED" && !challenge.consumedAt && !challenge.emailVerifiedAt &&
    challenge.expiresAt > now && challenge.deviceIdHash === hashDeviceToken(deviceToken) &&
    challenge.emailAddressHash === hashEmailAddress(challenge.user.emailNormalized ?? challenge.user.email) &&
    (!expectedRole || challenge.user.role === expectedRole) && challenge.user.isActive && challenge.user.accountStatus === "ACTIVE" &&
    challenge.user.secondFactorMethod === "TOTP" && challenge.user.totpFactor?.status === "ACTIVE" &&
    challenge.user._count.recoveryCodes > 0);
}

/** The verification page reads the persisted choice, never trusting ?factor= from a URL. */
export async function getLoginChallengeFactor(
  ceremonyId: string, deviceToken: string, expectedRole?: RequiredLoginRole
): Promise<"email" | "totp" | "backup" | null> {
  if (!isCeremonyId(ceremonyId) || !isDeviceToken(deviceToken)) return null;
  const challenge = await prisma.deviceChallenge.findUnique({
    where: { ceremonyIdHash: hashRecoveryRequestKey(ceremonyId) },
    select: {
      deviceIdHash: true, factorChoice: true, requiresTotp: true, status: true, consumedAt: true, expiresAt: true,
      user: { select: { role: true, isActive: true, accountStatus: true } }
    }
  });
  if (!challenge || challenge.deviceIdHash !== hashDeviceToken(deviceToken) ||
    (expectedRole && challenge.user.role !== expectedRole) || !challenge.user.isActive ||
    challenge.user.accountStatus !== "ACTIVE" || challenge.consumedAt ||
    challenge.expiresAt <= new Date() ||
    (challenge.status !== "PENDING" && challenge.status !== "VERIFIED")) return null;
  if (challenge.factorChoice === "BACKUP" && challenge.status === "VERIFIED") return "backup";
  if (challenge.factorChoice === "TOTP") return challenge.status === "VERIFIED" ? "totp" : "email";
  if (challenge.factorChoice === "EMAIL" && challenge.status === "PENDING") return "email";
  // Existing password-validated ceremonies created before factorChoice was added
  // have NULL here. Retain only their original server-enforced EMAIL→TOTP flow:
  // pending means email, verified+requiresTotp means the TOTP/recovery screen.
  // A NULL row can never display the separate nondestructive BACKUP login.
  if (challenge.factorChoice === null) {
    if (challenge.status === "PENDING") return "email";
    if (challenge.status === "VERIFIED" && challenge.requiresTotp) return "totp";
  }
  return null;
}

/** A password-verified TOTP challenge can switch once to BACKUP while still unconsumed. */
export async function selectLoginBackupFactor(ceremonyId: string, deviceToken: string, expectedRole?: RequiredLoginRole): Promise<void> {
  if (!isCeremonyId(ceremonyId) || !isDeviceToken(deviceToken)) throw new SecurityMutationError();
  try {
    await prisma.$transaction(async (transaction) => {
      const initial = await transaction.deviceChallenge.findUnique({ where: { ceremonyIdHash: hashRecoveryRequestKey(ceremonyId) }, select: { userId: true } });
      if (!initial || !await lockActiveLoginAccountInTransaction(transaction, initial.userId, expectedRole)) throw new SecurityMutationError();
      const now = new Date();
      const challenge = await transaction.deviceChallenge.findUnique({
        where: { ceremonyIdHash: hashRecoveryRequestKey(ceremonyId) },
        select: {
          id: true, userId: true, deviceIdHash: true, emailAddressHash: true, factorChoice: true,
          requiresTotp: true, status: true, consumedAt: true, expiresAt: true, emailVerifiedAt: true,
          user: { select: { email: true, emailNormalized: true, role: true, isActive: true, accountStatus: true, secondFactorMethod: true, totpFactor: { select: { status: true } } } }
        }
      });
      if (!challenge || challenge.userId !== initial.userId || challenge.factorChoice !== "TOTP" ||
        !challenge.requiresTotp || challenge.status !== "VERIFIED" || challenge.emailVerifiedAt ||
        challenge.consumedAt || challenge.expiresAt <= now ||
        challenge.deviceIdHash !== hashDeviceToken(deviceToken) ||
        challenge.emailAddressHash !== hashEmailAddress(challenge.user.emailNormalized ?? challenge.user.email) ||
        (expectedRole && challenge.user.role !== expectedRole) || !challenge.user.isActive ||
        challenge.user.accountStatus !== "ACTIVE" || challenge.user.secondFactorMethod !== "TOTP" ||
        challenge.user.totpFactor?.status !== "ACTIVE" ||
        await transaction.recoveryCode.count({ where: { userId: challenge.userId, usedAt: null } }) < 1) throw new SecurityMutationError();
      const switched = await transaction.deviceChallenge.updateMany({
        where: {
          id: challenge.id, factorChoice: "TOTP", requiresTotp: true, status: "VERIFIED",
          consumedAt: null, emailVerifiedAt: null, expiresAt: { gt: now }
        },
        data: { factorChoice: "BACKUP" }
      });
      if (switched.count !== 1) throw new SecurityMutationError();
    }, { isolationLevel: "Serializable" });
  } catch {
    throw new SecurityMutationError();
  }
}

/** Verify one saved code with an atomic claim; no TOTP reset or global session revocation. */
export async function verifyLoginBackupCode(
  ceremonyId: string, code: string, deviceToken: string, now = new Date(),
  expectedRole?: RequiredLoginRole, trustedClientAddress?: string
): Promise<CreatedLoginSession> {
  if (!isCeremonyId(ceremonyId) || !isDeviceToken(deviceToken) || !isValidRecoveryCodeInput(code) ||
    (trustedClientAddress !== undefined && !isTrustedClientAddress(trustedClientAddress))) throw new SecurityMutationError();
  try {
    const result = await prisma.$transaction(async (transaction) => {
      const initial = await transaction.deviceChallenge.findUnique({ where: { ceremonyIdHash: hashRecoveryRequestKey(ceremonyId) }, select: { userId: true } });
      if (!initial || !await lockActiveLoginAccountInTransaction(transaction, initial.userId, expectedRole)) throw new SecurityMutationError();
      const checkedAt = new Date(Math.max(now.getTime(), Date.now()));
      const challenge = await transaction.deviceChallenge.findUnique({
        where: { ceremonyIdHash: hashRecoveryRequestKey(ceremonyId) },
        select: {
          id: true, userId: true, deviceIdHash: true, emailAddressHash: true, emailVerifiedAt: true,
          factorChoice: true, requiresTotp: true, status: true, consumedAt: true, expiresAt: true,
          user: { select: { email: true, emailNormalized: true, role: true, isActive: true, accountStatus: true, secondFactorMethod: true, totpFactor: { select: { status: true } } } }
        }
      });
      if (!challenge || challenge.userId !== initial.userId || challenge.factorChoice !== "BACKUP" ||
        !challenge.requiresTotp || challenge.status !== "VERIFIED" || challenge.consumedAt ||
        challenge.emailVerifiedAt || challenge.expiresAt <= checkedAt ||
        challenge.deviceIdHash !== hashDeviceToken(deviceToken) ||
        challenge.emailAddressHash !== hashEmailAddress(challenge.user.emailNormalized ?? challenge.user.email) ||
        (expectedRole && challenge.user.role !== expectedRole) || !challenge.user.isActive ||
        challenge.user.accountStatus !== "ACTIVE" || challenge.user.secondFactorMethod !== "TOTP" ||
        challenge.user.totpFactor?.status !== "ACTIVE") throw new SecurityMutationError();
      const account = await consumeRateLimitAttemptInTransaction(transaction, `login-verification-user:${challenge.userId}`, checkedAt);
      const ceremony = await consumeRateLimitAttemptInTransaction(transaction, `login-verification:${challenge.id}`, checkedAt);
      const source = trustedClientAddress
        ? await consumeRateLimitAttemptInTransaction(transaction, `login-backup-source:${rateLimitSource(trustedClientAddress)}`, checkedAt, LOGIN_BACKUP_SOURCE_LIMIT)
        : null;
      if (!account.allowed || !ceremony.allowed || (source && !source.allowed)) return null;
      const existing = await transaction.recoveryCode.findFirst({
        where: { userId: challenge.userId, codeHash: hashRecoveryCode(code), usedAt: null },
        select: { id: true }
      });
      if (!existing) return null;
      const claimed = await transaction.recoveryCode.updateMany({
        where: { id: existing.id, userId: challenge.userId, usedAt: null },
        data: { usedAt: checkedAt }
      });
      if (claimed.count !== 1) return null;
      await trustLoginDevice(transaction, challenge.userId, challenge.deviceIdHash, checkedAt);
      const session = await consumeChallengeAndCreateSession(
        transaction, challenge.id, challenge.userId, challenge.deviceIdHash, checkedAt,
        ["pwd", "otp", "mfa", "backup"]
      );
      await writeAuditLogInTransaction(transaction, {
        eventType: "DEVICE_VERIFIED", result: "SUCCESS", actorUserId: challenge.userId,
        resource: "identity.2fa", message: "One-time backup code accepted for login.",
        metadata: { source: loginAuditSource(expectedRole), verificationFactor: "backup", ceremonyRef: hashAuditIdentifier(ceremonyId) }
      });
      return session;
    }, { isolationLevel: "Serializable" });
    if (!result) throw new SecurityMutationError();
    return result;
  } catch {
    throw new SecurityMutationError();
  }
}

export async function verifyLoginRecoveryCode(ceremonyId: string, code: string, deviceToken: string, now: SecurityClock = () => new Date(), expectedRole?: RequiredLoginRole, trustedClientAddress?: string): Promise<{ kind: "EMAIL_REQUIRED" } | { kind: "RECOVERED"; session: CreatedLoginSession }> {
  if (!isCeremonyId(ceremonyId) || !isDeviceToken(deviceToken) || code.length > 32) throw new SecurityMutationError();
  const normalizedCode = normalizeRecoveryCodeInput(code);
  try {
    const result = await prisma.$transaction(async (transaction) => {
      const challenge = await transaction.deviceChallenge.findUnique({ where: { ceremonyIdHash: hashRecoveryRequestKey(ceremonyId) }, select: { id: true, userId: true, deviceIdHash: true, emailAddressHash: true, emailVerifiedAt: true, requiresTotp: true, factorChoice: true, status: true, expiresAt: true, consumedAt: true, user: { select: { email: true, emailNormalized: true, displayName: true, role: true, isActive: true, accountStatus: true, secondFactorMethod: true, totpFactor: { select: { id: true, status: true, lastUsedStep: true } } } } } });
      if (!challenge || (challenge.factorChoice && challenge.factorChoice !== "TOTP") || (expectedRole && challenge.user.role !== expectedRole) || challenge.deviceIdHash !== hashDeviceToken(deviceToken) || challenge.emailAddressHash !== hashEmailAddress(challenge.user.emailNormalized ?? challenge.user.email) || !challenge.requiresTotp || challenge.user.secondFactorMethod !== "TOTP" || !challenge.user.isActive || challenge.user.accountStatus !== "ACTIVE" || challenge.user.totpFactor?.status !== "ACTIVE" || challenge.status !== "VERIFIED" || challenge.consumedAt || !await lockActiveLoginAccountInTransaction(transaction, challenge.userId, expectedRole)) throw new SecurityMutationError();
      const lockedAt = readSecurityClock(now);
      if (challenge.expiresAt <= lockedAt) throw new SecurityMutationError();

      if (!challenge.emailVerifiedAt) {
        // This step is reachable only from a TOTP-only ceremony, i.e. a device that is already trusted.
        if (!isValidRecoveryCodeInput(code)) throw new SecurityMutationError();
        const accountAttempt = await consumeRateLimitAttemptInTransaction(transaction, `login-verification-user:${challenge.userId}`, now);
        const ceremonyAttempt = await consumeRateLimitAttemptInTransaction(transaction, `login-verification:${challenge.id}`, now);
        if (!accountAttempt.allowed || !ceremonyAttempt.allowed) return { kind: "REJECTED" as const };
        const verifiedAt = readSecurityClock(now);
        if (challenge.expiresAt <= verifiedAt) throw new SecurityMutationError();
        const recoveryCode = await transaction.recoveryCode.findFirst({ where: { userId: challenge.userId, codeHash: hashRecoveryCode(normalizedCode), usedAt: null }, select: { id: true } });
        if (!recoveryCode) return { kind: "INVALID" as const };
        await refundRateLimitAttemptInTransaction(transaction, `login-verification-user:${challenge.userId}`, accountAttempt.windowStartedAt, 5);
        await refundRateLimitAttemptInTransaction(transaction, `login-verification:${challenge.id}`, ceremonyAttempt.windowStartedAt, 5);
        if (!await consumeLoginEmailCeremonyQuota(transaction, challenge.userId, challenge.deviceIdHash, now, trustedClientAddress)) throw new SecurityMutationError();
        const emailChallengeAt = readSecurityClock(now);
        if (challenge.expiresAt <= emailChallengeAt) throw new SecurityMutationError();
        const emailCode = generateNumericCode();
        const reopened = await transaction.deviceChallenge.updateMany({ where: { id: challenge.id, deviceIdHash: challenge.deviceIdHash, status: "VERIFIED", emailVerifiedAt: null, consumedAt: null, expiresAt: { gt: emailChallengeAt } }, data: { codeHash: hashSecurityCode(emailCode), status: "PENDING" } });
        if (reopened.count !== 1) throw new SecurityMutationError();
        await enqueueEmailMessageForClient(transaction, {
          idempotencyKey: `security-ceremony-email-proof:${hashRecoveryRequestKey(randomBytes(18).toString("base64url"))}`,
          kind: "EMAIL_TWO_FACTOR",
          recipientEmail: challenge.user.email,
          locale: "pt-BR",
          payload: { publicValues: { displayName: challenge.user.displayName ?? "" }, protectedValues: { code: emailCode } }
        });
        if (challenge.expiresAt <= readSecurityClock(now)) throw new SecurityMutationError();
        return { kind: "EMAIL_REQUIRED" as const };
      }

      const accountAttempt = await consumeRateLimitAttemptInTransaction(transaction, `login-verification-user:${challenge.userId}`, now);
      const ceremonyAttempt = await consumeRateLimitAttemptInTransaction(transaction, `login-verification:${challenge.id}`, now);
      if (!accountAttempt.allowed || !ceremonyAttempt.allowed) return { kind: "REJECTED" as const };
      const verifiedAt = readSecurityClock(now);
      if (challenge.expiresAt <= verifiedAt) throw new SecurityMutationError();
      if (!isValidRecoveryCodeInput(code)) return { kind: "INVALID" as const };

      const factor = challenge.user.totpFactor;
      const recoveryCode = await transaction.recoveryCode.findFirst({ where: { userId: challenge.userId, codeHash: hashRecoveryCode(normalizedCode), usedAt: null }, select: { id: true } });
      if (!recoveryCode) return { kind: "INVALID" as const };
      const consumedCode = await transaction.recoveryCode.updateMany({ where: { id: recoveryCode.id, usedAt: null }, data: { usedAt: verifiedAt } });
      if (consumedCode.count !== 1) return { kind: "INVALID" as const };

      await refundRateLimitAttemptInTransaction(transaction, `login-verification-user:${challenge.userId}`, accountAttempt.windowStartedAt, 5);
      await refundRateLimitAttemptInTransaction(transaction, `login-verification:${challenge.id}`, ceremonyAttempt.windowStartedAt, 5);
      const disabled = await transaction.totpFactor.updateMany({ where: { id: factor.id, status: "ACTIVE", lastUsedStep: factor.lastUsedStep }, data: { status: "REVOKED" } });
      if (disabled.count !== 1) throw new SecurityMutationError();
      await transaction.user.update({ where: { id: challenge.userId }, data: { secondFactorMethod: "EMAIL" } });
      await transaction.recoveryCode.deleteMany({ where: { userId: challenge.userId } });
      await transaction.securityElevation.updateMany({ where: { userId: challenge.userId, status: { in: ["PENDING", "ACTIVE"] } }, data: { status: "REVOKED", revokedAt: verifiedAt } });
      await transaction.session.updateMany({ where: { userId: challenge.userId, revokedAt: null }, data: { revokedAt: verifiedAt } });
      await transaction.trustedDevice.updateMany({ where: { userId: challenge.userId, status: "TRUSTED" }, data: { status: "REVOKED", revokedAt: verifiedAt, rememberedUntil: null, strongVerifiedAt: null } });
      await revokeUserOidcArtifactsInTransaction(transaction, challenge.userId);
      await revokeLoginChallenges(transaction, challenge.userId, undefined, challenge.id);
      await writeAuditLogInTransaction(transaction, { eventType: "SECOND_FACTOR_RECOVERED", result: "SUCCESS", actorUserId: challenge.userId, resource: "identity.2fa", message: "Lost authenticator recovered with email proof and a one-time recovery code.", metadata: { targetRef: hashAuditIdentifier(challenge.userId), ceremonyRef: hashAuditIdentifier(ceremonyId) } });
      const session = await consumeChallengeAndCreateSession(transaction, challenge.id, challenge.userId, challenge.deviceIdHash, verifiedAt, ["pwd", "otp", "mfa"], false);
      if (challenge.expiresAt <= readSecurityClock(now)) throw new SecurityMutationError();
      return { kind: "RECOVERED" as const, session };
    }, { isolationLevel: "Serializable" });

    if (result.kind === "EMAIL_REQUIRED") return result;
    if (result.kind !== "RECOVERED") throw new SecurityMutationError();
    return result;
  } catch {
    throw new SecurityMutationError();
  }
}

export async function listTrustedDevices(userId: string, now = new Date()) {
  return prisma.trustedDevice.findMany({ where: { userId, status: "TRUSTED", revokedAt: null, createdAt: { gt: new Date(now.getTime() - DEVICE_TRUST_TTL_MS) } }, orderBy: { lastSeenAt: "desc" }, take: 25, select: { id: true, label: true, lastSeenAt: true, createdAt: true } });
}

export type TrustedDeviceSelector = { id: string } | { legacyDeviceKey: string };

export async function revokeTrustedDevice(userId: string, selector: TrustedDeviceSelector, session?: SecurityMutationSession): Promise<void> {
  const selectorWhere = "id" in selector
    ? isDatabaseId(selector.id) ? { id: selector.id, userId } : null
    : isCeremonyId(selector.legacyDeviceKey) ? { deviceKeyHash: hashRecoveryRequestKey(selector.legacyDeviceKey), userId } : null;
  if (!selectorWhere) throw new SecurityMutationError();
  const deviceRef = "id" in selector ? selector.id : selector.legacyDeviceKey;
  const now = new Date();
  await prisma.$transaction(async (transaction) => {
    // Production account actions require the stronger User -> Session lock to
    // serialize against deactivation and logout. Legacy internal fixture calls
    // retain the existing KEY SHARE device/login lock ordering.
    if (session) {
      if (!await lockActiveLoginAccountInTransaction(transaction, userId, session.role)) throw new SecurityMutationError();
    } else {
      await transaction.$queryRaw<Array<{ id: string }>>`
        SELECT "id" FROM "User" WHERE "id" = ${userId} FOR KEY SHARE
      `;
    }
    await lockSecurityMutationSession(transaction, userId, session);
    const device = await transaction.trustedDevice.findFirst({ where: selectorWhere, select: { id: true, deviceIdHash: true } });
    const revoked = device
      ? await transaction.trustedDevice.updateMany({ where: { id: device.id, userId, status: "TRUSTED" }, data: { status: "REVOKED", revokedAt: now, rememberedUntil: null, strongVerifiedAt: null } })
      : { count: 0 };
    if (!device || revoked.count !== 1) throw new SecurityMutationError();
    await transaction.session.updateMany({
      where: {
        userId,
        deviceIdHash: device.deviceIdHash,
        revokedAt: null,
        ...(session ? { id: { not: session.id } } : {})
      },
      data: { revokedAt: now }
    });
    await revokeLoginChallenges(transaction, userId, device.deviceIdHash);
    await writeAuditLogInTransaction(transaction, { eventType: "TRUSTED_DEVICE_REVOKED", result: "SUCCESS", actorUserId: userId, resource: "identity.device", message: "Trusted device revoked.", metadata: { deviceRef: hashAuditIdentifier(deviceRef) } });
    await assertSecurityMutationSessionCurrent(transaction, userId, session);
    if (session) {
      const actorRevoked = await transaction.session.updateMany({
        where: { id: session.id, userId, deviceIdHash: device.deviceIdHash, revokedAt: null },
        data: { revokedAt: now }
      });
      if (actorRevoked.count !== 1) throw new SecurityMutationError();
    }
  });
}

export async function backfillLegacyLoginCeremonySelectors(
  database: Pick<PrismaClient, "$transaction"> = prisma,
  env: SelectorStorageEnvironment = process.env
): Promise<number> {
  let reencrypted = 0;
  while (true) {
    let count: number;
    try {
      count = await database.$transaction(async (transaction) => {
        const legacy = await transaction.$queryRaw<Array<{ id: string; ceremonyIdHash: string; ceremonyIdCiphertext: string }>>`
          SELECT "id", "ceremonyIdHash", "ceremonyIdCiphertext"
          FROM "DeviceChallenge"
          WHERE "ceremonyIdCiphertext" NOT LIKE 'v1.%'
          ORDER BY "id"
          LIMIT 100
          FOR UPDATE
        `;
        for (const challenge of legacy) {
          const ceremonyIdCiphertext = encryptLoginCeremonySelector(challenge.ceremonyIdCiphertext, challenge.ceremonyIdHash, env);
          await transaction.deviceChallenge.update({ where: { id: challenge.id }, data: { ceremonyIdCiphertext } });
        }
        return legacy.length;
      });
    } catch {
      throw new SecurityMutationError();
    }
    if (count === 0) return reencrypted;
    reencrypted += count;
  }
}

export async function requestAccountRecovery(email: string, locale: EmailLocale, now: RecoveryClock = liveRecoveryNow, trustedClientAddress?: string): Promise<void> {
  return withResponseFloor(() => requestAccountRecoveryForRole("USER", email, locale, now, trustedClientAddress));
}

export async function requestAdministrativeAccountRecovery(email: string, locale: EmailLocale, now: RecoveryClock = liveRecoveryNow, trustedClientAddress?: string): Promise<void> {
  return withResponseFloor(() => requestAccountRecoveryForRole("ADMIN", email, locale, now, trustedClientAddress));
}

// Hides the extra database work done for an existing account behind a fixed minimum duration.
async function withResponseFloor(operation: () => Promise<void>): Promise<void> {
  const startedAt = Date.now();
  try {
    await operation();
  } finally {
    const remaining = startedAt + RECOVERY_REQUEST_RESPONSE_FLOOR_MS - Date.now();
    if (remaining > 0) await new Promise((resolve) => setTimeout(resolve, remaining));
  }
}

// Legacy mailbox recovery remains available for unproven requests, but cannot
// start, verify or receive ADMIN approval over an independent owner proof.
// Call only after locking the User row, including when a legacy request was
// created before the stronger proof.
async function hasProtectedSiblingRecoveryInTransaction(
  transaction: Prisma.TransactionClient, userId: string, now: Date, exceptRequestId?: string
): Promise<boolean> {
  return Boolean(await transaction.accountRecoveryRequest.findFirst({
    where: {
      userId, ...(exceptRequestId ? { id: { not: exceptRequestId } } : {}),
      status: { in: ["PENDING", "APPROVED"] }, expiresAt: { gt: now },
      OR: [
        { status: "APPROVED" },
        { emailVerifiedAt: { not: null } },
        { recoveryPasskeyVerifiedAt: { not: null } },
        { recoveryTotpVerifiedAt: { not: null } }
      ]
    },
    select: { id: true }
  }));
}

async function requestAccountRecoveryForRole(expectedRole: AccountRecoveryRole, email: string, locale: EmailLocale, now: RecoveryClock, trustedClientAddress?: string): Promise<void> {
  if (process.env.NODE_ENV === "production" && !isTrustedClientAddress(trustedClientAddress)) return;
  if (trustedClientAddress) {
    if (!isTrustedClientAddress(trustedClientAddress)) return;
    const sourceAttempt = await prisma.$transaction((transaction) => consumeRateLimitAttemptInTransaction(transaction, `recovery-source:${expectedRole}:${rateLimitSource(trustedClientAddress)}`, now, 30));
    if (!sourceAttempt.allowed) return;
  }
  const normalizedEmail = email.trim().toLowerCase();
  if (normalizedEmail.length > 320 || !/^\S+@\S+$/.test(normalizedEmail)) return;
  const addressAttempt = await prisma.$transaction((transaction) =>
    consumeRecoveryBudget(transaction, `account-recovery-address:${expectedRole}:${normalizedEmail}`, trustedClientAddress, now)
  );
  if (!addressAttempt) return;
  // Empty-proof email recovery is retired. Keep the generic response floor and
  // address/source throttles so callers cannot distinguish account existence.
  // Invitations remain separate, explicitly created and purpose-bound flows.
  void locale;
}

export async function getAccountRecoveryRequestId(requestKey: string, now = new Date(), expectedRole: AccountRecoveryRole = "USER"): Promise<{ id: string; expiresAt: Date; purpose: "RECOVERY" | "INVITATION" } | null> {
  if (!isCeremonyId(requestKey)) return null;
  const request = await prisma.accountRecoveryRequest.findUnique({ where: { requestKeyHash: hashRecoveryRequestKey(requestKey) }, select: { id: true, status: true, expiresAt: true, purpose: true, recoveryBrowserHash: true, recoveryProofs: true, user: { select: { role: true, isActive: true, accountStatus: true } } } });
  // The legacy email-link discovery route must not enumerate browser-bound
  // anonymous attempts. Their status is only read through the generic flow.
  if (!request || request.purpose !== "INVITATION" || request.recoveryBrowserHash || request.recoveryProofs.length || !isAccountRecoveryEligible(request.user, expectedRole) || request.status === "CONSUMED" || request.status === "REJECTED" || request.status === "EXPIRED" || request.expiresAt <= now) return null;
  return { id: request.id, expiresAt: request.expiresAt, purpose: request.purpose };
}

export async function getAccountRecoveryState(requestId: string, requestKey: string, now = new Date(), expectedRole: AccountRecoveryRole = "USER") {
  if (!isDatabaseId(requestId) || !isCeremonyId(requestKey)) return null;
  const request = await prisma.accountRecoveryRequest.findUnique({ where: { id: requestId }, select: { id: true, requestKeyHash: true, emailAddressHash: true, status: true, emailVerifiedAt: true, recoveryProofs: true, recoveryAdminReview: true, recoveryBrowserHash: true, recoveryPasskeyVerifiedAt: true, recoveryTotpVerifiedAt: true, expiresAt: true, purpose: true, user: { select: { emailNormalized: true, email: true, role: true, isActive: true, accountStatus: true } } } });
  if (!request || request.purpose !== "INVITATION" || request.recoveryBrowserHash || request.recoveryProofs.length || !safeEqual(request.requestKeyHash, hashRecoveryRequestKey(requestKey)) || request.emailAddressHash !== hashEmailAddress(request.user.emailNormalized ?? request.user.email) || !isAccountRecoveryEligible(request.user, expectedRole) || request.expiresAt <= now || request.status === "CONSUMED" || request.status === "REJECTED" || request.status === "EXPIRED") return null;
  return { id: request.id, status: request.status, emailVerified: Boolean(request.emailVerifiedAt), passkeyVerified: Boolean(request.recoveryPasskeyVerifiedAt), totpVerified: Boolean(request.recoveryTotpVerifiedAt), proofs: request.recoveryProofs, adminReview: request.recoveryAdminReview, expiresAt: request.expiresAt, purpose: request.purpose };
}

export async function verifyAccountRecoveryEmail(requestId: string, requestKey: string, code: string, now: RecoveryClock = liveRecoveryNow, expectedRole: AccountRecoveryRole = "USER"): Promise<void> {
  if (!isDatabaseId(requestId) || !isCeremonyId(requestKey) || !/^\d{6}$/.test(code)) throw new SecurityMutationError();
  try {
    const result = await prisma.$transaction(async (transaction) => {
      const initial = await transaction.accountRecoveryRequest.findUnique({ where: { id: requestId }, select: { userId: true, user: { select: { role: true } } } });
      if (!initial || initial.user.role !== expectedRole || !await lockActiveRecoveryAccountInTransaction(transaction, initial.userId, expectedRole)) throw new SecurityMutationError();
      const lockedAt = recoveryNow(now);
      const request = await transaction.accountRecoveryRequest.findUnique({ where: { id: requestId }, select: { id: true, userId: true, requestKeyHash: true, recoveryBrowserHash: true, recoveryProofs: true, emailAddressHash: true, emailChallengeHash: true, emailVerifiedAt: true, status: true, purpose: true, expiresAt: true, user: { select: { email: true, emailNormalized: true, role: true, isActive: true, accountStatus: true } } } });
      if (!request || request.purpose !== "INVITATION" || request.recoveryBrowserHash || request.recoveryProofs.length || !safeEqual(request.requestKeyHash, hashRecoveryRequestKey(requestKey)) || request.status !== "PENDING" || request.emailVerifiedAt || request.expiresAt <= lockedAt || request.emailAddressHash !== hashEmailAddress(request.user.emailNormalized ?? request.user.email) || !isAccountRecoveryEligible(request.user, expectedRole)) throw new SecurityMutationError();
      const accountAttempt = await consumeRateLimitAttemptInTransaction(transaction, `account-recovery-verification-user:${request.userId}`, now);
      const requestAttempt = await consumeRateLimitAttemptInTransaction(transaction, `account-recovery-verification:${request.id}`, now);
      if (!accountAttempt.allowed || !requestAttempt.allowed) return { kind: "REJECTED" as const };
      const verifiedAt = recoveryNow(now);
      if (request.expiresAt <= verifiedAt) throw new SecurityMutationError();
      if (!verifySecurityCode(code, request.emailChallengeHash)) return { kind: "INVALID" as const };
      if (await hasProtectedSiblingRecoveryInTransaction(transaction, request.userId, verifiedAt, request.id)) throw new SecurityMutationError();
      const verified = await transaction.accountRecoveryRequest.updateMany({ where: { id: request.id, requestKeyHash: request.requestKeyHash, status: "PENDING", emailVerifiedAt: null, expiresAt: { gt: verifiedAt } }, data: { emailVerifiedAt: verifiedAt } });
      if (verified.count !== 1) throw new SecurityMutationError();
      await transaction.accountRecoveryRequest.updateMany({ where: { userId: request.userId, id: { not: request.id }, status: "PENDING", emailVerifiedAt: null, recoveryPasskeyVerifiedAt: null, recoveryTotpVerifiedAt: null }, data: { status: "EXPIRED" } });
      await transaction.user.update({ where: { id: request.userId }, data: { emailVerifiedAt: verifiedAt } });
      await writeAuditLogInTransaction(transaction, { eventType: "ACCOUNT_RECOVERY_EMAIL_VERIFIED", result: "SUCCESS", resource: "identity.recovery", message: "Account recovery email verified.", metadata: { requestRef: hashAuditIdentifier(requestId) } });
      if (request.expiresAt <= recoveryNow(now)) throw new SecurityMutationError();
      return { kind: "SUCCESS" as const };
    });
    if (result.kind !== "SUCCESS") throw new SecurityMutationError();
  } catch {
    throw new SecurityMutationError();
  }
}

export async function listPendingAccountRecoveries(actor: { id: string; role: string }) {
  await requireAdmin(actor);
  return prisma.accountRecoveryRequest.findMany({
    where: getPendingAccountRecoveryQueueWhere(new Date(), actor.id),
    orderBy: { createdAt: "asc" },
    take: 50,
    select: { id: true, createdAt: true, expiresAt: true, emailVerifiedAt: true, recoveryProofs: true, recoveryAdminReview: true, recoveryPasskeyVerifiedAt: true, recoveryTotpVerifiedAt: true, recoveryCodeVerifiedAt: true, recoveryComment: true, user: { select: { emailNormalized: true, displayName: true, role: true } } }
  });
}

export function getPendingAccountRecoveryQueueWhere(now: Date, excludeTargetUserId?: string): Prisma.AccountRecoveryRequestWhereInput {
  return { status: "PENDING", OR: [
    { purpose: "INVITATION", recoveryProofs: { isEmpty: true }, emailVerifiedAt: { not: null } },
    { purpose: "RECOVERY", recoveryAdminReview: true, recoveryProofs: { has: "EMAIL" }, emailVerifiedAt: { not: null } },
    { purpose: "RECOVERY", recoveryAdminReview: true, recoveryProofs: { has: "TOTP" }, recoveryTotpVerifiedAt: { not: null } },
    { purpose: "RECOVERY", recoveryAdminReview: true, recoveryProofs: { has: "PASSKEY" }, recoveryPasskeyVerifiedAt: { not: null } },
    { purpose: "RECOVERY", recoveryRole: "USER", recoveryAdminReview: true, recoveryProofs: { has: "RECOVERY_CODE" }, recoveryCodeVerifiedAt: { not: null } }
  ], expiresAt: { gt: now }, user: { role: { in: ["USER", "ADMIN"] }, isActive: true, accountStatus: "ACTIVE", ...(excludeTargetUserId ? { id: { not: excludeTargetUserId } } : {}) } };
}

export function getApprovedAccountRecoveryExpiry(now: Date): Date {
  return new Date(now.getTime() + RECOVERY_REQUEST_TTL_MS);
}

// An omitted clock is live: it must never be frozen before Argon2 or a row lock.
// A supplied Date or factory remains deterministic for tests and simulations.
function liveRecoveryNow(): Date { return new Date(); }
type RecoveryClock = Date | (() => Date);
function recoveryNow(clock: RecoveryClock): Date { return clock instanceof Date ? clock : clock(); }
function recoverySqlNow(clock: RecoveryClock, sampledAt: Date): Prisma.Sql {
  return clock === liveRecoveryNow
    ? Prisma.sql`(clock_timestamp() AT TIME ZONE 'UTC')`
    : Prisma.sql`(${sampledAt} AT TIME ZONE 'UTC')`;
}

async function lockActiveRecoveryReviewerInTransaction(transaction: Prisma.TransactionClient, reviewerId: string): Promise<boolean> {
  // SHARE conflicts with concurrent role/active/status changes, but allows
  // another reader; acquire this before the recovered account's FOR UPDATE.
  const reviewers = await transaction.$queryRaw<Array<{ id: string }>>`
    SELECT "id" FROM "User"
    WHERE "id" = ${reviewerId}
      AND "role" = 'ADMIN'::"UserRole"
      AND "isActive" = TRUE
      AND "accountStatus" = 'ACTIVE'::"AccountStatus"
    FOR SHARE
  `;
  return reviewers.length === 1;
}

async function lockAccountRecoveryRequestInTransaction(transaction: Prisma.TransactionClient, requestId: string): Promise<boolean> {
  const rows = await transaction.$queryRaw<Array<{ id: string }>>`
    SELECT "id" FROM "AccountRecoveryRequest" WHERE "id" = ${requestId} FOR UPDATE
  `;
  return rows.length === 1;
}

export async function approveAccountRecovery(actor: { id: string; role: string }, sessionId: string, requestId: string, now: RecoveryClock = liveRecoveryNow): Promise<void> {
  await requireAdmin(actor);
  if (!isDatabaseId(requestId)) throw new SecurityMutationError();
  const requestKey = randomBytes(24).toString("base64url");
  const result = await prisma.$transaction(async (transaction) => {
    await requireSecurityElevationInTransaction(transaction, actor.id, sessionId, "ACCOUNT_STATE_CHANGE", recoveryNow(now));
    const initial = await transaction.accountRecoveryRequest.findUnique({ where: { id: requestId }, select: { userId: true, user: { select: { role: true } } } });
    if (!initial || !isAccountRecoveryRole(initial.user.role) || !await lockActiveRecoveryAccountInTransaction(transaction, initial.userId, initial.user.role) || !await lockAccountRecoveryRequestInTransaction(transaction, requestId)) throw new SecurityMutationError();
    const request = await transaction.accountRecoveryRequest.findUnique({ where: { id: requestId }, select: { id: true, requestKeyHash: true, emailAddressHash: true, userId: true, status: true, purpose: true, emailVerifiedAt: true, recoveryProofs: true, recoveryRole: true, recoveryAdminReview: true, recoveryBrowserHash: true, recoveryTotpBindingHash: true, recoveryTotpUsedStep: true, recoveryPasskeyCredentialId: true, recoveryPasskeyBindingHash: true, recoveryPasskeyVerifiedAt: true, recoveryTotpVerifiedAt: true, recoveryCodeId: true, recoveryCodeVerifiedAt: true, reviewedByUserId: true, expiresAt: true, user: { select: { email: true, emailNormalized: true, displayName: true, role: true, isActive: true, accountStatus: true } } } });
    const multiMethod = Boolean(request?.recoveryProofs.length);
    if (!request || request.status !== "PENDING" || !(multiMethod ? request.purpose === "RECOVERY" && request.recoveryRole === request.user.role && Boolean(request.recoveryBrowserHash) && recoveryReviewReady(request, request.recoveryRole) : request.purpose === "INVITATION" && !request.recoveryRole && !request.recoveryBrowserHash && Boolean(request.emailVerifiedAt)) || request.expiresAt <= recoveryNow(now) || request.emailAddressHash !== hashEmailAddress(request.user.emailNormalized ?? request.user.email) || !canApproveAccountRecovery(actor, { id: request.userId, ...request.user })) throw new SecurityMutationError();
    if (multiMethod) await requireLiveRecoveryProofsInTransaction(transaction, request);
    else if (await hasProtectedSiblingRecoveryInTransaction(transaction, request.userId, recoveryNow(now), request.id)) throw new SecurityMutationError();
    const actionBase = getRecoveryActionBaseUrl(request.user.role);
    if (!multiMethod && !actionBase) throw new SecurityMutationError();
    const approvalAt = recoveryNow(now);
    if (request.expiresAt <= approvalAt) throw new SecurityMutationError();
    // MATERIALIZED captures a single statement-time DB clock. PostgreSQL now()
    // would use transaction start time, so it is unsafe after a lock wait.
    const approvedCount = await transaction.$executeRaw(Prisma.sql`
      WITH recovery_time AS MATERIALIZED (SELECT ${recoverySqlNow(now, approvalAt)} AS "at")
      UPDATE "AccountRecoveryRequest" AS recovery SET
        "status" = 'APPROVED'::"RecoveryRequestStatus",
        "requestKeyHash" = ${multiMethod ? request.requestKeyHash : hashRecoveryRequestKey(requestKey)},
        "reviewedByUserId" = ${actor.id},
        "approvedAt" = recovery_time."at",
        "expiresAt" = recovery_time."at" + INTERVAL '30 minutes',
        "updatedAt" = recovery_time."at"
      FROM recovery_time
      WHERE recovery."id" = ${request.id}
        AND recovery."requestKeyHash" = ${request.requestKeyHash}
        AND recovery."status" = 'PENDING'::"RecoveryRequestStatus"
        AND (${multiMethod}::boolean OR recovery."emailVerifiedAt" IS NOT NULL)
        AND recovery."expiresAt" > recovery_time."at"
    `);
    if (approvedCount !== 1) throw new SecurityMutationError();
    await transaction.accountRecoveryRequest.updateMany({
      where: {
        userId: request.userId, id: { not: request.id }, status: "PENDING",
        ...(!multiMethod ? { recoveryPasskeyVerifiedAt: null, recoveryTotpVerifiedAt: null } : {})
      },
      data: { status: "EXPIRED" }
    });
    if (!multiMethod) {
      const actionUrl = new URL(`/recover/open?request=${encodeURIComponent(requestKey)}`, actionBase!).toString();
      await enqueueEmailMessageForClient(transaction, { idempotencyKey: `account-recovery-approved:${hashRecoveryRequestKey(randomBytes(24).toString("base64url"))}`, kind: "ACCOUNT_RECOVERY", recipientEmail: request.user.email, locale: "pt-BR", payload: { publicValues: { displayName: request.user.displayName ?? "" }, protectedValues: { actionUrl } } });
    }
    await writeAuditLogInTransaction(transaction, { eventType: "ACCOUNT_RECOVERY_APPROVED", result: "SUCCESS", actorUserId: actor.id, resource: "identity.recovery", message: "Account recovery approved.", metadata: { requestRef: hashAuditIdentifier(requestId) } });
    await assertSecurityElevationCurrentAfterWrite(transaction, actor.id, sessionId, "ACCOUNT_STATE_CHANGE");
    return approvedCount;
  }, { isolationLevel: "Serializable" });
  if (result !== 1) throw new SecurityMutationError();
}

export async function consumeApprovedAccountRecovery(requestId: string, requestKey: string, newPassword: string, now: RecoveryClock = liveRecoveryNow, expectedRole: AccountRecoveryRole = "USER", browserToken = ""): Promise<CreatedLoginSession | void> {
  if (!isDatabaseId(requestId) || !isCeremonyId(requestKey) || !isAcceptableRecoveryPassword(expectedRole, newPassword)) throw new SecurityMutationError();
  const requestKeyHash = hashRecoveryRequestKey(requestKey);
  const request = await prisma.accountRecoveryRequest.findUnique({ where: { id: requestId }, select: { id: true, requestKeyHash: true, userId: true, emailAddressHash: true, status: true, purpose: true, recoveryProofs: true, recoveryRole: true, recoveryAdminReview: true, recoveryBrowserHash: true, emailVerifiedAt: true, recoveryPasskeyVerifiedAt: true, recoveryTotpVerifiedAt: true, recoveryCodeVerifiedAt: true, recoveryCodeId: true, recoveryNewEmail: true, recoveryNewEmailVerifiedAt: true, reviewedByUserId: true, expiresAt: true, user: { select: { email: true, emailNormalized: true, role: true, isActive: true, accountStatus: true } } } });
  if (!request || !isAccountRecoveryEligible(request.user, expectedRole) || !safeEqual(request.requestKeyHash, requestKeyHash) || request.status !== "APPROVED" || request.expiresAt <= recoveryNow(now) || request.emailAddressHash !== hashEmailAddress(request.user.emailNormalized ?? request.user.email) || (!request.recoveryProofs.length && request.purpose !== "INVITATION")) throw new SecurityMutationError();
  if (Boolean(request.recoveryProofs.length) !== Boolean(request.recoveryBrowserHash) ||
    (request.recoveryProofs.length ? request.recoveryRole !== expectedRole || !isRecoveryCapabilityAuthorized(request, requestKey, browserToken, expectedRole) : Boolean(request.recoveryRole))) throw new SecurityMutationError();
  if (request.recoveryProofs.includes("PASSKEY") && (process.env.VIRKI_PASSKEYS_ENABLED !== "true" || (expectedRole === "ADMIN" && process.env.VIRKI_ADMIN_PASSKEYS_ENABLED !== "true"))) throw new SecurityMutationError();
  if (needsRecoveryNewMailbox(request.recoveryProofs) &&
    (!request.recoveryNewEmail || !request.recoveryNewEmailVerifiedAt)) throw new SecurityMutationError();
  const attempts = await prisma.$transaction(async (transaction) => {
    const attemptAt = recoveryNow(now);
    const account = await consumeRateLimitAttemptInTransaction(transaction, `account-recovery-completion-user:${request.userId}`, attemptAt);
    const ceremony = await consumeRateLimitAttemptInTransaction(transaction, `account-recovery-completion:${request.id}`, attemptAt);
    return account.allowed && ceremony.allowed;
  });
  if (!attempts) throw new SecurityMutationError();
  if (expectedRole === "ADMIN") {
    // The normal ADMIN password must stay independent from the administrative credential.
    const administrative = await prisma.administrativeCredential.findUnique({ where: { userId: request.userId }, select: { passwordHash: true, status: true } });
    if (administrative?.status === "ACTIVE" && await verifyPassword(administrative.passwordHash, newPassword)) throw new SecurityMutationError();
  }
  const newPasswordHash = await hashPassword(newPassword);
  // Each post-lock read needs a fresh snapshot: a concurrent credential rotation
  // can commit while this transaction waits for the User row.
  return prisma.$transaction(async (transaction) => {
    const reviewerId = request.recoveryProofs.length && request.recoveryAdminReview ? request.reviewedByUserId : null;
    if (request.recoveryProofs.length && request.recoveryAdminReview &&
      (!reviewerId || reviewerId === request.userId || !await lockActiveRecoveryReviewerInTransaction(transaction, reviewerId))) throw new SecurityMutationError();
    if (!await lockActiveRecoveryAccountInTransaction(transaction, request.userId, expectedRole)) throw new SecurityMutationError();
    if (expectedRole === "ADMIN") {
      const administrative = await lockAdministrativeCredentialInTransaction(transaction, request.userId);
      if (administrative?.status === "ACTIVE" && await verifyPassword(administrative.passwordHash, newPassword)) throw new SecurityMutationError();
    }
    await lockAndExpireSiblingAccountRecoveriesInTransaction(transaction, request.userId, request.id);
    if (!await lockAccountRecoveryRequestInTransaction(transaction, request.id)) throw new SecurityMutationError();
    const current = await transaction.accountRecoveryRequest.findUnique({ where: { id: request.id }, select: { userId: true, requestKeyHash: true, emailAddressHash: true, status: true, purpose: true, recoveryProofs: true, recoveryRole: true, recoveryAdminReview: true, recoveryBrowserHash: true, recoveryTotpBindingHash: true, recoveryTotpUsedStep: true, recoveryPasskeyCredentialId: true, recoveryPasskeyBindingHash: true, recoveryCodeId: true, emailVerifiedAt: true, recoveryPasskeyVerifiedAt: true, recoveryTotpVerifiedAt: true, recoveryCodeVerifiedAt: true, recoveryNewEmail: true, recoveryNewEmailVerifiedAt: true, recoveryNewEmailChallengeHash: true, recoveryNewEmailExpiresAt: true, reviewedByUserId: true, expiresAt: true, user: { select: { email: true, emailNormalized: true, displayName: true, role: true, isActive: true, accountStatus: true, recoveryEmailChangeDelayHours: true } } } });
    if (!current || current.userId !== request.userId || !safeEqual(current.requestKeyHash, requestKeyHash) || current.emailAddressHash !== hashEmailAddress(current.user.emailNormalized ?? current.user.email) || current.status !== "APPROVED" || current.expiresAt <= recoveryNow(now) || !isAccountRecoveryEligible(current.user, expectedRole)) throw new SecurityMutationError();
    if (Boolean(current.recoveryProofs.length) !== Boolean(current.recoveryBrowserHash) || (current.recoveryProofs.length ? current.purpose !== "RECOVERY" || current.recoveryRole !== expectedRole : current.purpose !== "INVITATION" || Boolean(current.recoveryRole))) throw new SecurityMutationError();
    if (current.recoveryProofs.includes("PASSKEY") && (process.env.VIRKI_PASSKEYS_ENABLED !== "true" || (expectedRole === "ADMIN" && process.env.VIRKI_ADMIN_PASSKEYS_ENABLED !== "true"))) throw new SecurityMutationError();
    const replacementRequired = needsRecoveryNewMailbox(current.recoveryProofs);
    if (replacementRequired && (!current.recoveryNewEmail || !current.recoveryNewEmailVerifiedAt ||
      !current.recoveryNewEmailChallengeHash || !current.recoveryNewEmailExpiresAt ||
      current.recoveryNewEmail === (current.user.emailNormalized ?? current.user.email.trim().toLowerCase()) ||
      await transaction.user.count({ where: { OR: [{ email: current.recoveryNewEmail }, { emailNormalized: current.recoveryNewEmail }] } }) !== 0)) throw new SecurityMutationError();
    if (current.recoveryProofs.length) {
      if (!isRecoveryCapabilityAuthorized(current, requestKey, browserToken, expectedRole)) throw new SecurityMutationError();
      if (current.recoveryAdminReview && (!reviewerId || current.reviewedByUserId !== reviewerId)) throw new SecurityMutationError();
      await requireLiveRecoveryProofsInTransaction(transaction, current);
    }
    const consumedAt = recoveryNow(now);
    if (current.expiresAt <= consumedAt) throw new SecurityMutationError();
    const claimedCount = await transaction.$executeRaw(Prisma.sql`
      WITH recovery_time AS MATERIALIZED (SELECT ${recoverySqlNow(now, consumedAt)} AS "at")
      UPDATE "AccountRecoveryRequest" AS recovery SET
        "status" = 'CONSUMED'::"RecoveryRequestStatus",
        "consumedAt" = recovery_time."at",
        "updatedAt" = recovery_time."at"
      FROM recovery_time
      WHERE recovery."id" = ${request.id}
        AND recovery."requestKeyHash" = ${requestKeyHash}
        AND recovery."emailAddressHash" = ${request.emailAddressHash}
        AND recovery."status" = 'APPROVED'::"RecoveryRequestStatus"
        AND (${!replacementRequired}::boolean OR
          (recovery."recoveryNewEmail" = ${current.recoveryNewEmail}
           AND recovery."recoveryNewEmailChallengeHash" = ${current.recoveryNewEmailChallengeHash}
           AND recovery."recoveryNewEmailVerifiedAt" IS NOT NULL
           AND recovery."recoveryNewEmailExpiresAt" IS NOT NULL))
        AND recovery."expiresAt" > recovery_time."at"
    `);
    if (claimedCount !== 1) throw new SecurityMutationError();
    await transaction.user.update({ where: { id: request.userId }, data: {
      passwordHash: newPasswordHash,
      // Non-email proofs are independent and must never attest mailbox ownership.
      ...(!replacementRequired && (!current.recoveryProofs.length || current.emailVerifiedAt) ? { emailVerifiedAt: consumedAt } : {}),
      // Both USER and ADMIN normal-password recovery replace login MFA. An
      // ADMIN who proved a hub passkey plus another ADMIN (or two independent
      // factors) may have lost TOTP; retaining that TOTP would permanently
      // lock them out after the recovery ceremony. The distinct privileged
      // administrative credential is never changed here.
      secondFactorMethod: "EMAIL" as const
    } });
    const loginAccountLimitHash = createLoginAccountRateLimitIdentifierHash(
      scopeLoginRateLimitEmail(current.user.emailNormalized ?? current.user.email.trim().toLowerCase(), expectedRole)
    );
    await transaction.loginRateLimit.deleteMany({ where: { identifierHash: loginAccountLimitHash } });
    await enqueueEmailMessageForClient(transaction, { idempotencyKey: `account-recovery-password-changed:${request.id}`, kind: current.purpose === "INVITATION" ? "ACCOUNT_ACTIVATED" : "PASSWORD_CHANGED", recipientEmail: current.user.email, locale: "pt-BR", payload: { publicValues: { displayName: current.user.displayName ?? "" }, protectedValues: {} } });
    if (replacementRequired) {
      await createPendingRecoveryEmailChangeInTransaction(transaction, {
        userId: request.userId, oldEmail: current.user.email, newEmail: current.recoveryNewEmail!,
        displayName: current.user.displayName ?? "", role: current.user.role,
        newEmailVerifiedAt: current.recoveryNewEmailVerifiedAt!, startedAt: consumedAt,
        delayHours: current.user.recoveryEmailChangeDelayHours
      });
    }
    await transaction.session.updateMany({ where: { userId: request.userId, revokedAt: null }, data: { revokedAt: consumedAt } });
    await transaction.securityElevation.updateMany({ where: { userId: request.userId, status: { in: ["PENDING", "ACTIVE"] } }, data: { status: "REVOKED", revokedAt: consumedAt } });
    await transaction.trustedDevice.updateMany({ where: { userId: request.userId, status: "TRUSTED" }, data: { status: "REVOKED", revokedAt: consumedAt, rememberedUntil: null, strongVerifiedAt: null } });
    await revokeLoginChallenges(transaction, request.userId);
    await revokeUserOidcArtifactsInTransaction(transaction, request.userId);
    // Recovery replaces the compromised/unknown possession state for either
    // login role. ADMIN hub-RP passkeys are also invalidated so the recovered
    // owner must freshly enroll them with an independent admin elevation.
    await transaction.passkeyCredential.updateMany({ where: { userId: request.userId, revokedAt: null }, data: { revokedAt: consumedAt } });
    await transaction.passkeyChallenge.updateMany({ where: { userId: request.userId, consumedAt: null }, data: { consumedAt: consumedAt } });
    await transaction.totpFactor.updateMany({ where: { userId: request.userId, status: { in: ["PENDING", "ACTIVE"] } }, data: { status: "REVOKED" } });
    await transaction.recoveryCode.deleteMany({ where: { userId: request.userId } });
    await writeAuditLogInTransaction(transaction, { eventType: "ACCOUNT_RECOVERY_CONSUMED", result: "SUCCESS", resource: "identity.recovery", message: "Account recovery consumed.", metadata: { requestRef: hashAuditIdentifier(requestId) } });
    // Recovery with independently verified browser-bound factors may bootstrap a
    // single new session after all previous sessions/devices have been revoked.
    // The caller must set the host-only HttpOnly session cookie from this token.
    if (current.recoveryProofs.length) {
      // Persist the exact session identity in the consumed request. The SQL
      // consumption clock and this JS session timestamp may differ.
      const bootstrap = await createSessionInTransaction(transaction, request.userId, consumedAt, ["recovery", ...current.recoveryProofs.map((proof) => proof.toLowerCase()), ...(expectedRole === "ADMIN" ? ["admin-enrollment"] : [])]);
      const bound = await transaction.accountRecoveryRequest.updateMany({
        where: { id: request.id, userId: request.userId, status: "CONSUMED", bootstrapSessionId: null },
        data: { bootstrapSessionId: bootstrap.id }
      });
      if (bound.count !== 1) throw new SecurityMutationError();
      return bootstrap;
    }
  }, { isolationLevel: "ReadCommitted" });
}

async function consumeChallengeAndCreateSession(transaction: Prisma.TransactionClient, challengeId: string, userId: string, deviceIdHash: string, now: Date, authenticationMethods: string[] = ["pwd"], rememberDevice = true): Promise<CreatedLoginSession> {
  const challenge = await transaction.deviceChallenge.findUnique({
    where: { id: challengeId },
    select: { primaryAuthenticationMethod: true, user: { select: { role: true } } }
  });
  if (!challenge || (challenge.primaryAuthenticationMethod === "federated" && challenge.user.role !== "USER")) throw new SecurityMutationError();
  if (challenge.primaryAuthenticationMethod === "federated") {
    const identity = await transaction.federatedIdentity.findUnique({
      where: { userId_issuer: { userId, issuer: GOOGLE_OIDC_ISSUER } },
      select: { id: true }
    });
    if (!identity) throw new SecurityMutationError();
  }
  const consumed = await transaction.deviceChallenge.updateMany({ where: { id: challengeId, status: "VERIFIED", consumedAt: null, expiresAt: { gt: now } }, data: { consumedAt: now } });
  if (consumed.count !== 1) throw new SecurityMutationError();
  if (rememberDevice) await establishRememberedLoginGrant(transaction, userId, deviceIdHash, now);
  const verifiedMethods = challenge.primaryAuthenticationMethod === "federated"
    ? ["federated", "google", ...authenticationMethods.filter((method) => method !== "pwd" && method !== "federated" && method !== "google")]
    : authenticationMethods;
  return createSessionInTransaction(transaction, userId, now, verifiedMethods, deviceIdHash);
}

async function createSessionInTransaction(transaction: Prisma.TransactionClient, userId: string, now: Date, authenticationMethods: string[] = ["pwd"], deviceIdHash?: string): Promise<CreatedLoginSession> {
  const token = generateSessionToken();
  const expiresAt = getSessionExpiresAt(now);
  const session = await transaction.session.create({ data: { sessionKey: randomBytes(24).toString("base64url"), userId, tokenHash: hashSessionToken(token), deviceIdHash: deviceIdHash ?? null, authenticationMethods, expiresAt, createdAt: now }, select: { id: true } });
  return { id: session.id, userId, token, expiresAt };
}

export type CreatedLoginSession = { id: string; userId: string; token: string; expiresAt: Date };

export async function invalidateRememberedLoginGrantsForUser(userId: string): Promise<void> {
  await prisma.$transaction(async (transaction) => {
    await invalidateRememberedLoginGrants(transaction, userId);
    await revokeLoginChallenges(transaction, userId);
  });
}

export async function invalidateRememberedLoginGrants(transaction: Prisma.TransactionClient, userId: string): Promise<void> {
  await transaction.trustedDevice.updateMany({ where: { userId }, data: { rememberedUntil: null, strongVerifiedAt: null } });
}

async function trustLoginDevice(transaction: Prisma.TransactionClient, userId: string, deviceIdHash: string, now: Date): Promise<void> {
  await transaction.trustedDevice.upsert({ where: { userId_deviceIdHash: { userId, deviceIdHash } }, update: { status: "TRUSTED", revokedAt: null, lastSeenAt: now, rememberedUntil: null, strongVerifiedAt: null }, create: { deviceKeyHash: hashRecoveryRequestKey(randomBytes(24).toString("base64url")), userId, deviceIdHash, status: "TRUSTED", lastSeenAt: now } });
}

async function establishRememberedLoginGrant(transaction: Prisma.TransactionClient, userId: string, deviceIdHash: string, now: Date): Promise<void> {
  const updated = await transaction.trustedDevice.updateMany({
    where: { userId, deviceIdHash, status: "TRUSTED", revokedAt: null },
    data: { rememberedUntil: new Date(now.getTime() + REMEMBERED_BROWSER_TTL_MS), strongVerifiedAt: now, lastSeenAt: now }
  });
  if (updated.count !== 1) throw new SecurityMutationError();
}

export async function revokeLoginChallenges(transaction: Prisma.TransactionClient, userId: string, deviceIdHash?: string, exceptChallengeId?: string): Promise<void> {
  await transaction.deviceChallenge.updateMany({
    where: {
      userId,
      ...(deviceIdHash ? { deviceIdHash } : {}),
      ...(exceptChallengeId ? { id: { not: exceptChallengeId } } : {}),
      status: { in: ["PENDING", "VERIFIED"] }
    },
    data: { status: "REVOKED" }
  });
}

// Deletes every stored OIDC artifact (provider sessions, grants, codes, opaque tokens) for the account.
// Callers hold the account row lock, and the issuer adapter requires the grant row to still exist when
// it stores a code or token, so an exchange racing this revocation cannot persist a fresh artifact.
// Already-issued signed ID tokens cannot be recalled; they expire on their own TTL.
export async function revokeUserOidcArtifactsInTransaction(transaction: Prisma.TransactionClient, userId: string): Promise<number> {
  const result = await transaction.oidcArtifact.deleteMany({ where: { accountIdHash: hashOidcIdentifier(userId) } });
  return result.count;
}

export async function revokeUserAuthenticationProofsInTransaction(transaction: Prisma.TransactionClient, userId: string, now: Date): Promise<void> {
  await transaction.trustedDevice.updateMany({
    where: { userId, status: "TRUSTED" },
    data: { status: "REVOKED", revokedAt: now, rememberedUntil: null, strongVerifiedAt: null }
  });
  await revokeLoginChallenges(transaction, userId);
  await transaction.accountRecoveryRequest.updateMany({
    where: { userId, status: { in: ["PENDING", "APPROVED"] } },
    data: { status: "EXPIRED" }
  });
}

export async function lockActiveRecoveryAccountInTransaction(transaction: Prisma.TransactionClient, userId: string, expectedRole: AccountRecoveryRole = "USER"): Promise<boolean> {
  const accounts = await transaction.$queryRaw<Array<{ id: string }>>`
    SELECT "id"
    FROM "User"
    WHERE "id" = ${userId}
      AND "role" = ${expectedRole}::"UserRole"
      AND "isActive" = TRUE
      AND "accountStatus" = 'ACTIVE'
    FOR UPDATE
  `;
  return accounts.length === 1;
}

export async function lockActiveLoginAccountInTransaction(transaction: Prisma.TransactionClient, userId: string, expectedRole?: RequiredLoginRole): Promise<boolean> {
  const accounts = expectedRole
    ? await transaction.$queryRaw<Array<{ id: string }>>`
      SELECT "id"
      FROM "User"
      WHERE "id" = ${userId}
        AND "role" = ${expectedRole}::"UserRole"
        AND "isActive" = TRUE
        AND "accountStatus" = 'ACTIVE'
      FOR UPDATE
    `
    : await transaction.$queryRaw<Array<{ id: string }>>`
      SELECT "id"
      FROM "User"
      WHERE "id" = ${userId}
        AND "isActive" = TRUE
        AND "accountStatus" = 'ACTIVE'
      FOR UPDATE
    `;
  return accounts.length === 1;
}

export async function lockAndExpireSiblingAccountRecoveriesInTransaction(transaction: Prisma.TransactionClient, userId: string, requestId: string): Promise<void> {
  await lockRateLimitIdentifierInTransaction(transaction, `account-recovery-completion-user:${userId}`);
  await transaction.accountRecoveryRequest.updateMany({
    where: { userId, id: { not: requestId }, status: { in: ["PENDING", "APPROVED"] } },
    data: { status: "EXPIRED" }
  });
}

function isRememberedGrantActive(
  trusted: { status: string; revokedAt: Date | null; rememberedUntil: Date | null; strongVerifiedAt: Date | null } | null,
  now: Date
): boolean {
  if (trusted?.status !== "TRUSTED" || trusted.revokedAt !== null || !trusted.rememberedUntil || !trusted.strongVerifiedAt) {
    return false;
  }

  return (
    trusted.strongVerifiedAt <= now &&
    trusted.rememberedUntil > now &&
    trusted.rememberedUntil.getTime() <= trusted.strongVerifiedAt.getTime() + REMEMBERED_BROWSER_TTL_MS
  );
}

function getTotpKey(env: NodeJS.ProcessEnv): Buffer {
  const configured = env.VIRKI_TOTP_ENCRYPTION_KEY?.trim();
  if (configured && /^[0-9a-f]{64}$/i.test(configured)) return Buffer.from(configured, "hex");
  if (env.NODE_ENV === "test") return createHash("sha256").update("virki-test-totp-key", "utf8").digest();
  throw new SecurityMutationError();
}

function getTotpDecryptionKeys(env: NodeJS.ProcessEnv): Buffer[] {
  const current = getTotpKey(env);
  const previousText = env.VIRKI_TOTP_ENCRYPTION_KEY_PREVIOUS?.trim();
  if (!previousText) return [current];
  if (!/^[0-9a-f]{64}$/iu.test(previousText)) throw new SecurityMutationError();
  const previous = Buffer.from(previousText, "hex");
  return previous.equals(current) ? [current] : [current, previous];
}

async function requireAdmin(actor: { id: string; role: string }): Promise<void> {
  if (actor.role !== "ADMIN") throw new SecurityMutationError();
  const persisted = await prisma.user.findUnique({ where: { id: actor.id }, select: { role: true, isActive: true, accountStatus: true } });
  if (!persisted?.isActive || persisted.accountStatus !== "ACTIVE" || persisted.role !== "ADMIN") throw new SecurityMutationError();
}

function totpValue(secret: string, step: number): number {
  const digest = createHmac("sha1", decodeBase32(secret)).update(Buffer.from(step.toString(16).padStart(16, "0"), "hex")).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  return (digest.readUInt32BE(offset) & 0x7fffffff) % 10 ** TOTP_DIGITS;
}

function encodeBase32(value: Buffer): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0;
  let buffer = 0;
  let output = "";
  for (const byte of value) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += alphabet[(buffer >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) output += alphabet[(buffer << (5 - bits)) & 31];
  return output;
}

function decodeBase32(value: string): Buffer {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0;
  let buffer = 0;
  const bytes: number[] = [];
  const normalized = value.toUpperCase();
  let end = normalized.length;
  while (end > 0 && normalized.charCodeAt(end - 1) === 61) end -= 1;
  for (let position = 0; position < end; position += 1) {
    const char = normalized[position];
    const index = alphabet.indexOf(char);
    if (index < 0) throw new SecurityMutationError();
    buffer = (buffer << 5) | index;
    bits += 5;
    if (bits >= 8) {
      bytes.push((buffer >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

function safeEqual(left: string, right: string): boolean {
  const a = Buffer.from(left, "utf8");
  const b = Buffer.from(right, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}

export function hashEmailAddress(email: string): string {
  return createHash("sha256").update(email.trim().toLowerCase(), "utf8").digest("hex");
}

function isDeviceToken(value: string): boolean {
  return /^[A-Za-z0-9_-]{32,100}$/u.test(value);
}

function isTrustedClientAddress(value: string | undefined): value is string {
  return Boolean(value && value.length <= 64 && value === value.trim() && !value.includes(",") && isIP(value));
}

export function getRecoveryActionBaseUrl(role: AccountRecoveryRole, env: Readonly<Record<string, string | undefined>> = process.env): URL | null {
  const expectedHost = configuredSurfaceHostname(env, role === "ADMIN" ? "hub" : "portal").toLowerCase();
  const configured = (role === "ADMIN" ? env.VIRKI_HUB_URL : env.VIRKI_PORTAL_URL)?.trim();
  if (!configured) return null;
  try {
    const url = new URL(configured);
    const production = env.NODE_ENV === "production";
    if ((url.protocol !== "https:" && (production || url.protocol !== "http:")) || url.username || url.password || url.search || url.hash || (url.pathname !== "/" && url.pathname !== "") || (production && (url.hostname.toLowerCase() !== expectedHost || url.port !== ""))) return null;
    return url;
  } catch {
    return null;
  }
}

function isAccountRecoveryRole(value: string): value is AccountRecoveryRole {
  return value === "USER" || value === "ADMIN";
}

function isDatabaseId(value: string): boolean {
  return /^[A-Za-z0-9_-]{8,64}$/u.test(value);
}

function isCeremonyId(value: string): boolean { return /^[A-Za-z0-9_-]{24,100}$/.test(value); }
