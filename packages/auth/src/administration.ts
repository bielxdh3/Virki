import { randomBytes, timingSafeEqual } from "node:crypto";
import { deleteExpiredAuthenticationRecords, expireActiveSecurityElevations, type ExpiredAuthenticationRecordCounts } from "./cleanup-expired-auth-records";
import { enqueueEmailMessageForClient, type EmailLocale } from "./email";
import { decryptTotpSecret, generateNumericCode, hashRecoveryRequestKey, hashSecurityCode, verifySecurityCode, verifyTotpCode } from "./security";
import { consumeRateLimitAttemptInTransaction, hashAuditIdentifier, hashAuditSessionReference, hashPassword, verifyPassword, writeAuditLogInTransaction, type AuditLogInput } from "./index";
import { prisma, type Prisma } from "@virki/database";
import { hashOidcIdentifier } from "./oidc-secrets";
import { ELEVATION_PROTOCOL_VERSION, ELEVATION_SCOPES, SUPER_ELEVATION_SCOPE, type ElevationScope } from "./elevation-scopes";
import { generateAuthenticationOptions, verifyAuthenticationResponse, type AuthenticationResponseJSON } from "@simplewebauthn/server";
import { expectedPasskeyRP, hashPasskeyBrowserToken, hashPasskeyChallenge, readClientChallenge } from "./passkeys";
import { AdministrationMutationError, assertAdminSessionCurrentInTransaction, assertSecurityElevationCurrentAfterWrite, lockAdminSessionInTransaction, lockAdministrativeCredentialInTransaction, requireSecurityElevationInTransaction } from "./elevation-authorization";

export { ELEVATION_PROTOCOL_VERSION, ELEVATION_SCOPES, ELEVATION_SCOPE_ACTIONS, UI_ELEVATION_SCOPES } from "./elevation-scopes";
export type { ElevationScope } from "./elevation-scopes";
export { AdministrationMutationError, assertAdminSessionCurrentInTransaction, assertSecurityElevationCurrentAfterWrite, lockAdminSessionInTransaction, requireSecurityElevationInTransaction } from "./elevation-authorization";

export type ElevationDuration = { kind: "TIMED"; minutes: 15 | 60 | 240 | 1440 } | { kind: "MANUAL"; confirmed: boolean };
export const ADMIN_SECURITY_FACTOR_ORDER = ["ADMIN_PASSWORD", "TOTP", "PASSKEY", "EMAIL"] as const;
export type AdminSecurityFactor = typeof ADMIN_SECURITY_FACTOR_ORDER[number];

export function selectAdminSecurityFactorPair(candidate: unknown): readonly [AdminSecurityFactor, AdminSecurityFactor] | null {
  if (!Array.isArray(candidate) || candidate.length !== 2 ||
      !candidate.every((factor): factor is AdminSecurityFactor => ADMIN_SECURITY_FACTOR_ORDER.includes(factor as AdminSecurityFactor)) ||
      new Set(candidate).size !== 2) return null;
  const selected = [...candidate] as AdminSecurityFactor[];
  selected.sort((left, right) => ADMIN_SECURITY_FACTOR_ORDER.indexOf(left) - ADMIN_SECURITY_FACTOR_ORDER.indexOf(right));
  return selected as [AdminSecurityFactor, AdminSecurityFactor];
}

const ADMIN_MIN_PASSWORD_LENGTH = 16;
const ELEVATION_CEREMONY_TTL_MS = 10 * 60 * 1000;
const MANUAL_EXPIRY = new Date("9999-12-31T23:59:59.000Z");
export const ADMIN_CREDENTIAL_SETUP_SCOPE = "ADMIN_CREDENTIAL_SETUP";
// This ceremony is deliberately NOT an ElevationScope: a setup proof must
// never be exchangeable for an active action-scoped ADMIN elevation.

export class AdministrativePasswordReuseError extends AdministrationMutationError {
  constructor() {
    super();
    this.name = "AdministrativePasswordReuseError";
  }
}

export async function startAdministrativeCredentialSetup(input: {
  actor: { id: string; role: string };
  sessionId: string;
  normalPassword: string;
  locale: EmailLocale;
  now?: Date;
}): Promise<string> {
  const now = input.now ?? new Date();
  await consumeAdminCredentialSetupStartAttempt(input.actor.id, now);
  const started = await startSecurityElevationWithFactors({
    actor: input.actor, sessionId: input.sessionId, proofMethods: ["ADMIN_PASSWORD", "EMAIL"],
    passwordFactorProof: input.normalPassword, scope: ADMIN_CREDENTIAL_SETUP_SCOPE,
    duration: { kind: "TIMED", minutes: 15 }, locale: input.locale, now
  });
  if (started.status !== "email-sent") throw new AdministrationMutationError();
  return started.requestKey;
}

export async function completeAdministrativeCredentialSetup(input: {
  actor: { id: string; role: string };
  sessionId: string;
  requestKey: string;
  code: string;
  proofMethods?: unknown;
  newPassword: string;
  now?: Date;
}): Promise<void> {
  const now = input.now ?? new Date();
  const admin = await requireAdminSession(input.actor, input.sessionId, now);
  const methods = selectAdminSecurityFactorPair(input.proofMethods ?? ["ADMIN_PASSWORD", "EMAIL"]);
  if (!methods) throw new AdministrationMutationError();
  const binding = adminCredentialSetupBinding(methods);
  assertAdminPassword(input.newPassword);
  await consumeAdministrativeProofAttempts(input.actor.id, input.requestKey, now);
  await assertNotNormalPassword(admin.passwordHash, input.newPassword);
  const passwordHash = await hashPassword(input.newPassword);
  await prisma.$transaction(async (transaction) => {
    // Lock the session together with the ADMIN row. A revoked/expired session
    // after the preliminary password check must not activate a credential.
    await lockAdminSessionInTransaction(transaction, input.actor.id, input.sessionId, now);
    const lockedAdmin = await transaction.$queryRaw<Array<{ id: string; passwordHash: string | null }>>`
      SELECT "id", "passwordHash"
      FROM "User"
      WHERE "id" = ${input.actor.id}
        AND "role" = 'ADMIN'::"UserRole"
        AND "isActive" = TRUE
        AND "accountStatus" = 'ACTIVE'::"AccountStatus"
      FOR UPDATE
    `;
    if (lockedAdmin.length !== 1) throw new AdministrationMutationError();
    await assertNotNormalPassword(lockedAdmin[0]!.passwordHash, input.newPassword);
    const credential = await lockAdministrativeCredentialInTransaction(transaction, input.actor.id);
    if (credential?.status === "ACTIVE") throw new AdministrationMutationError();

    const ceremony = await getPendingCeremony(transaction, input.requestKey, input.actor.id, input.sessionId, ADMIN_CREDENTIAL_SETUP_SCOPE, now);
    // A pending challenge can be locked by a concurrent writer. Under
    // Serializable, an unchanged locked row does not force a retry when its
    // OTP deadline passes, so validate fresh time only AFTER acquiring it.
    const locked = await transaction.$queryRaw<Array<{ id: string }>>`
      SELECT "id" FROM "SecurityElevation" WHERE "id" = ${ceremony.id} FOR UPDATE
    `;
    if (locked.length !== 1) throw new AdministrationMutationError();
    const checkedAt = new Date(Math.max(now.getTime(), Date.now()));
    await assertAdminSessionCurrentInTransaction(transaction, input.actor.id, input.sessionId, checkedAt);
    const currentCeremony = await getPendingCeremony(transaction, input.requestKey, input.actor.id, input.sessionId, ADMIN_CREDENTIAL_SETUP_SCOPE, checkedAt);
    const validProof = methods.includes("EMAIL")
      ? verifySecurityCode(`${input.code}:${binding}`, currentCeremony.challengeHash)
      : verifySecurityCode(binding, currentCeremony.challengeHash);
    if (currentCeremony.id !== ceremony.id || !validProof) throw new AdministrationMutationError();
    const consumed = await transaction.securityElevation.updateMany({ where: { id: ceremony.id, status: "PENDING" }, data: { status: "CONSUMED", consumedAt: checkedAt } });
    if (consumed.count !== 1) throw new AdministrationMutationError();
    await transaction.securityElevation.updateMany({
      where: { userId: input.actor.id, scope: ADMIN_CREDENTIAL_SETUP_SCOPE, status: "PENDING", id: { not: ceremony.id } },
      data: { status: "REVOKED", revokedAt: now }
    });

    if (credential) {
      const activated = await transaction.administrativeCredential.updateMany({
        where: { userId: input.actor.id, status: { in: ["NOT_CONFIGURED", "REVOKED"] } },
        data: { passwordHash, status: "ACTIVE", keyVersion: { increment: 1 }, revokedAt: null }
      });
      if (activated.count !== 1) throw new AdministrationMutationError();
    } else {
      await transaction.administrativeCredential.create({ data: { userId: input.actor.id, passwordHash, status: "ACTIVE" } });
    }
    // Keep the initial proof and session valid through the final credential mutation.
    const finalCheckedAt = new Date(Math.max(checkedAt.getTime(), Date.now()));
    await assertAdminSessionCurrentInTransaction(transaction, input.actor.id, input.sessionId, finalCheckedAt);
    if (!isElevationCeremonyOpen(currentCeremony, finalCheckedAt)) throw new AdministrationMutationError();
    await writeAuditLogInTransaction(transaction, { eventType: "ADMIN_CREDENTIAL_SETUP", result: "SUCCESS", actorUserId: input.actor.id, actorRole: "ADMIN", sessionRef: hashAuditSessionReference(input.sessionId), resource: "identity.admin", message: "Administrative credential configured." });
    const committedAt = new Date(Math.max(finalCheckedAt.getTime(), Date.now()));
    await assertAdminSessionCurrentInTransaction(transaction, input.actor.id, input.sessionId, committedAt);
    if (!isElevationCeremonyOpen(currentCeremony, committedAt)) throw new AdministrationMutationError();
  }, { isolationLevel: "Serializable" });
}

export type AdminSecurityElevationStart =
  | { status: "active"; requestKey: string; manualUntilRevoked: boolean; expiresAt: Date }
  | { status: "email-sent" | "setup-ready"; requestKey: string; manualUntilRevoked: boolean; expiresAt: Date };

function adminCredentialSetupBinding(methods: readonly AdminSecurityFactor[]): string {
  return JSON.stringify(["admin-credential-setup-v1", methods]);
}

function adminElevationProofBinding(methods: readonly AdminSecurityFactor[], scope: string): string {
  return JSON.stringify(["admin-elevation-proof-v2", scope, methods]);
}

async function createAdminCredentialSetupProofCeremony(
  actor: { id: string; role: string },
  sessionId: string,
  methods: readonly AdminSecurityFactor[],
  now: Date
): Promise<string> {
  const requestKey = randomBytes(24).toString("base64url");
  const binding = adminCredentialSetupBinding(methods);
  await prisma.$transaction(async (transaction) => {
    await lockAdminSessionInTransaction(transaction, actor.id, sessionId, now);
    const credential = await lockAdministrativeCredentialInTransaction(transaction, actor.id);
    if (credential?.status === "ACTIVE" && !credential.revokedAt) throw new AdministrationMutationError();
    const checkedAt = new Date(Math.max(now.getTime(), Date.now()));
    await assertAdminSessionCurrentInTransaction(transaction, actor.id, sessionId, checkedAt);
    await transaction.securityElevation.updateMany({
      where: { userId: actor.id, sessionId, scope: ADMIN_CREDENTIAL_SETUP_SCOPE, status: "PENDING" },
      data: { status: "REVOKED", revokedAt: checkedAt }
    });
    await transaction.securityElevation.create({
      data: {
        requestKeyHash: hashRecoveryRequestKey(requestKey), userId: actor.id, sessionId,
        protocolVersion: ELEVATION_PROTOCOL_VERSION, credentialKeyVersion: null, scope: ADMIN_CREDENTIAL_SETUP_SCOPE,
        challengeHash: hashSecurityCode(binding), status: "PENDING", manualUntilRevoked: false,
        expiresAt: new Date(checkedAt.getTime() + ELEVATION_CEREMONY_TTL_MS), createdAt: checkedAt
      }
    });
    await writeAuditLogInTransaction(transaction, {
      eventType: "ADMIN_CREDENTIAL_SETUP", result: "INFO", actorUserId: actor.id, actorRole: "ADMIN",
      sessionRef: hashAuditSessionReference(sessionId), resource: "identity.admin",
      message: "Administrative credential setup proof started.", metadata: { proofMethods: [...methods], requestRef: hashAuditIdentifier(requestKey) }
    });
    const committedAt = new Date(Math.max(checkedAt.getTime(), Date.now()));
    await assertAdminSessionCurrentInTransaction(transaction, actor.id, sessionId, committedAt);
  }, { isolationLevel: "Serializable" });
  return requestKey;
}

async function consumeAdminTotpFactorInTransaction(transaction: Prisma.TransactionClient, userId: string, code: string, checkedAt: Date) {
  if (!/^\d{6}$/u.test(code)) throw new AdministrationMutationError();
  const lockedRows = await transaction.$queryRaw<Array<{ id: string }>>`
    SELECT "id" FROM "TotpFactor" WHERE "userId" = ${userId} FOR UPDATE
  `;
  if (lockedRows.length !== 1) throw new AdministrationMutationError();
  const factor = await transaction.totpFactor.findUnique({
    where: { userId },
    select: { id: true, status: true, confirmedAt: true, secretCiphertext: true, keyVersion: true, lastUsedStep: true }
  });
  if (factor?.status !== "ACTIVE" || !factor.confirmedAt || !Number.isSafeInteger(factor.keyVersion) || factor.keyVersion < 1) {
    throw new AdministrationMutationError();
  }
  const secret = decryptTotpSecret(factor.secretCiphertext);
  const usedStep = verifyTotpCode(secret, code, checkedAt, factor.lastUsedStep);
  if (usedStep === null) throw new AdministrationMutationError();
  const consumed = await transaction.totpFactor.updateMany({
    where: { id: factor.id, status: "ACTIVE", confirmedAt: factor.confirmedAt, keyVersion: factor.keyVersion,
      secretCiphertext: factor.secretCiphertext, lastUsedStep: factor.lastUsedStep },
    data: { lastUsedStep: usedStep }
  });
  if (consumed.count !== 1) throw new AdministrationMutationError();
  return { factor, secret, usedStep };
}

async function issueActiveAdminElevationInTransaction(transaction: Prisma.TransactionClient, input: {
  userId: string;
  sessionId: string;
  requestKey: string;
  credentialKeyVersion: number;
  scope: ElevationScope | typeof SUPER_ELEVATION_SCOPE | typeof ADMIN_CREDENTIAL_SETUP_SCOPE;
  manualUntilRevoked: boolean;
  durationMinutes?: 15 | 60 | 240 | 1440;
  checkedAt: Date;
  proofMethods: readonly AdminSecurityFactor[];
}): Promise<{ expiresAt: Date }> {
  const expiresAt = input.manualUntilRevoked
    ? MANUAL_EXPIRY
    : new Date(input.checkedAt.getTime() + (input.durationMinutes ?? 0) * 60_000);
  if (expiresAt <= input.checkedAt) throw new AdministrationMutationError();
  await transaction.securityElevation.create({
    data: {
      requestKeyHash: hashRecoveryRequestKey(input.requestKey), userId: input.userId, sessionId: input.sessionId,
      protocolVersion: ELEVATION_PROTOCOL_VERSION, credentialKeyVersion: input.credentialKeyVersion,
      scope: input.scope, challengeHash: hashSecurityCode(input.requestKey), status: "ACTIVE",
      manualUntilRevoked: input.manualUntilRevoked, expiresAt, activatedAt: input.checkedAt, createdAt: input.checkedAt
    }
  });
  await writeAuditLogInTransaction(transaction, {
    eventType: "ADMIN_ELEVATION_ACTIVATED", result: "SUCCESS", actorUserId: input.userId,
    actorRole: "ADMIN", sessionRef: hashAuditSessionReference(input.sessionId), resource: "identity.elevation",
    message: "Administrative elevation activated.",
    metadata: { scope: input.scope, requestRef: hashAuditIdentifier(input.requestKey), proofMethods: [...input.proofMethods] }
  });
  return { expiresAt };
}

export async function startSecurityElevationWithFactors(input: {
  actor: { id: string; role: string };
  sessionId: string;
  proofMethods: unknown;
  passwordFactorProof?: string;
  totpCode?: string;
  scope: ElevationScope | typeof SUPER_ELEVATION_SCOPE | typeof ADMIN_CREDENTIAL_SETUP_SCOPE;
  duration: ElevationDuration;
  locale: EmailLocale;
  now?: Date;
}): Promise<AdminSecurityElevationStart> {
  const now = input.now ?? new Date();
  const methods = selectAdminSecurityFactorPair(input.proofMethods);
  if (!methods || methods.includes("PASSKEY")) throw new AdministrationMutationError();
  const setupMode = input.scope === ADMIN_CREDENTIAL_SETUP_SCOPE;
  if (!setupMode && input.scope !== SUPER_ELEVATION_SCOPE) assertScope(input.scope);
  if (input.scope === SUPER_ELEVATION_SCOPE &&
      (input.duration.kind !== "TIMED" || input.duration.minutes !== 60)) throw new AdministrationMutationError();
  const duration = resolveElevationDuration(input.duration, now);
  const admin = await requireAdminSession(input.actor, input.sessionId, now);
  await consumeAdminElevationStartAttempt(input.actor.id, now);
  if (!admin.emailVerifiedAt) throw new AdministrationMutationError();

  const credential = await prisma.administrativeCredential.findUnique({
    where: { userId: input.actor.id },
    select: { passwordHash: true, status: true, keyVersion: true, revokedAt: true }
  });
  const credentialIsActive = credential?.status === "ACTIVE" && !credential.revokedAt &&
    Number.isSafeInteger(credential.keyVersion) && credential.keyVersion > 0;
  if (setupMode ? credentialIsActive : !credentialIsActive) throw new AdministrationMutationError();
  const credentialKeyVersion = credentialIsActive ? credential.keyVersion : undefined;

  if (methods.includes("ADMIN_PASSWORD")) {
    if (typeof input.passwordFactorProof !== "string" || !input.passwordFactorProof || input.passwordFactorProof.length > 256 ||
        !(setupMode ? admin.passwordHash : credential?.passwordHash) ||
        !await verifyPassword(setupMode ? admin.passwordHash! : credential!.passwordHash, input.passwordFactorProof)) throw new AdministrationMutationError();
    if (!setupMode && input.scope !== "ADMIN_CREDENTIAL_CHANGE" && admin.passwordHash &&
        await verifyPassword(admin.passwordHash, input.passwordFactorProof)) throw new AdministrativePasswordReuseError();
  } else if (methods.includes("TOTP")) {
    if (typeof input.totpCode !== "string" || !/^\d{6}$/u.test(input.totpCode)) throw new AdministrationMutationError();
  }

  const hasEmail = methods.includes("EMAIL");
  const hasTotp = methods.includes("TOTP");
  if (hasTotp) {
    const consumed = await prisma.$transaction(async (transaction) => {
      await lockAdminSessionInTransaction(transaction, input.actor.id, input.sessionId, now);
      const currentAdmin = await transaction.user.findUnique({ where: { id: input.actor.id }, select: { passwordHash: true, secondFactorMethod: true } });
      const lockedCredential = await lockAdministrativeCredentialInTransaction(transaction, input.actor.id);
      const credentialMatches = setupMode
        ? lockedCredential?.status !== "ACTIVE"
        : lockedCredential?.status === "ACTIVE" && !lockedCredential.revokedAt &&
          lockedCredential.keyVersion === credentialKeyVersion && lockedCredential.passwordHash === credential?.passwordHash;
      if (currentAdmin?.passwordHash !== admin.passwordHash || currentAdmin.secondFactorMethod !== "TOTP" || !credentialMatches) {
        throw new AdministrationMutationError();
      }
      const checkedAt = new Date(Math.max(now.getTime(), Date.now()));
      await assertAdminSessionCurrentInTransaction(transaction, input.actor.id, input.sessionId, checkedAt);
      const proof = await consumeAdminTotpFactorInTransaction(transaction, input.actor.id, input.totpCode!, checkedAt);
      const committedAt = new Date(Math.max(checkedAt.getTime(), Date.now()));
      await assertAdminSessionCurrentInTransaction(transaction, input.actor.id, input.sessionId, committedAt);
      if (verifyTotpCode(proof.secret, input.totpCode!, committedAt, proof.factor.lastUsedStep) !== proof.usedStep) {
        throw new AdministrationMutationError();
      }
      return { ...proof, checkedAt };
    }, { isolationLevel: "Serializable" });

    if (hasEmail) {
      const requestKey = await createEmailElevationCeremony({
        userId: input.actor.id, sessionId: input.sessionId, scope: input.scope,
        kind: "ADMIN_EMAIL_VERIFICATION", recipientEmail: admin.email, displayName: admin.displayName,
        locale: input.locale, now, expiresAt: duration?.expiresAt,
        manualUntilRevoked: duration?.manualUntilRevoked ?? false, credentialKeyVersion,
        challengeBinding: setupMode ? adminCredentialSetupBinding(methods) : adminElevationProofBinding(methods, input.scope),
        audit: { eventType: "ADMIN_ELEVATION_STARTED", result: "INFO", actorUserId: input.actor.id,
          actorRole: "ADMIN", sessionRef: hashAuditSessionReference(input.sessionId), resource: "identity.elevation",
          message: "Administrative elevation started.", metadata: { scope: input.scope, proofMethods: [...methods] } }
      });
      return { status: "email-sent", requestKey, manualUntilRevoked: duration?.manualUntilRevoked ?? false,
        expiresAt: duration?.expiresAt ?? new Date(now.getTime() + ELEVATION_CEREMONY_TTL_MS) };
    }

    if (setupMode) {
      const requestKey = await createAdminCredentialSetupProofCeremony(input.actor, input.sessionId, methods, now);
      return { status: "setup-ready", requestKey, manualUntilRevoked: false, expiresAt: new Date(now.getTime() + ELEVATION_CEREMONY_TTL_MS) };
    }

    const requestKey = randomBytes(24).toString("base64url");
    const expiresAt = await prisma.$transaction(async (transaction) => {
      await lockAdminSessionInTransaction(transaction, input.actor.id, input.sessionId, now);
      const lockedCredential = await lockAdministrativeCredentialInTransaction(transaction, input.actor.id);
      if (lockedCredential?.status !== "ACTIVE" || lockedCredential.revokedAt ||
          lockedCredential.keyVersion !== credentialKeyVersion || lockedCredential.passwordHash !== credential?.passwordHash) {
        throw new AdministrationMutationError();
      }
      const checkedAt = new Date(Math.max(now.getTime(), Date.now()));
      await assertAdminSessionCurrentInTransaction(transaction, input.actor.id, input.sessionId, checkedAt);
      const result = await issueActiveAdminElevationInTransaction(transaction, {
        userId: input.actor.id, sessionId: input.sessionId, requestKey, credentialKeyVersion: lockedCredential.keyVersion,
        scope: input.scope, manualUntilRevoked: duration.manualUntilRevoked,
        durationMinutes: input.duration.kind === "TIMED" ? input.duration.minutes : undefined,
        checkedAt, proofMethods: methods
      });
      const committedAt = new Date(Math.max(checkedAt.getTime(), Date.now()));
      await assertAdminSessionCurrentInTransaction(transaction, input.actor.id, input.sessionId, committedAt);
      if (result.expiresAt <= committedAt || verifyTotpCode(consumed.secret, input.totpCode!, committedAt, consumed.factor.lastUsedStep) !== consumed.usedStep) {
        throw new AdministrationMutationError();
      }
      return result.expiresAt;
    }, { isolationLevel: "Serializable" });
    return { status: "active", requestKey, manualUntilRevoked: duration.manualUntilRevoked, expiresAt };
  }

  if (!methods.includes("ADMIN_PASSWORD") || !hasEmail || (!setupMode && !credentialKeyVersion)) throw new AdministrationMutationError();
  const requestKey = await createEmailElevationCeremony({
    userId: input.actor.id, sessionId: input.sessionId, scope: input.scope,
    kind: "ADMIN_EMAIL_VERIFICATION", recipientEmail: admin.email, displayName: admin.displayName,
    locale: input.locale, now, expiresAt: duration?.expiresAt,
    manualUntilRevoked: duration?.manualUntilRevoked ?? false, credentialKeyVersion,
    challengeBinding: setupMode ? adminCredentialSetupBinding(methods) : adminElevationProofBinding(methods, input.scope),
    audit: { eventType: "ADMIN_ELEVATION_STARTED", result: "INFO", actorUserId: input.actor.id,
      actorRole: "ADMIN", sessionRef: hashAuditSessionReference(input.sessionId), resource: "identity.elevation",
      message: "Administrative elevation started.", metadata: { scope: input.scope, proofMethods: [...methods] } }
  });
  return { status: "email-sent", requestKey, manualUntilRevoked: duration?.manualUntilRevoked ?? false,
    expiresAt: duration?.expiresAt ?? new Date(now.getTime() + ELEVATION_CEREMONY_TTL_MS) };
}

export async function startSecurityElevation(input: {
  actor: { id: string; role: string };
  sessionId: string;
  normalPassword?: string;
  administrativePassword: string;
  scope: ElevationScope;
  duration: ElevationDuration;
  locale: EmailLocale;
  now?: Date;
}): Promise<{ requestKey: string; manualUntilRevoked: boolean; expiresAt: Date }> {
  const started = await startSecurityElevationWithFactors({
    actor: input.actor, sessionId: input.sessionId, proofMethods: ["ADMIN_PASSWORD", "EMAIL"],
    passwordFactorProof: input.administrativePassword, scope: input.scope, duration: input.duration,
    locale: input.locale, now: input.now
  });
  if (started.status !== "email-sent") throw new AdministrationMutationError();
  return { requestKey: started.requestKey, manualUntilRevoked: started.manualUntilRevoked, expiresAt: started.expiresAt };
}

/** Grant every existing ADMIN elevation scope for at most one hour using a fresh ADMIN password and TOTP step. */
export async function startSuperSecurityElevation(input: {
  actor: { id: string; role: string };
  sessionId: string;
  administrativePassword: string;
  totpCode: string;
  now?: Date;
}): Promise<{ requestKey: string; expiresAt: Date }> {
  const now = input.now ?? new Date();
  const admin = await requireAdminSession(input.actor, input.sessionId, now);
  if (!isDatabaseId(input.actor.id) || !isDatabaseId(input.sessionId) ||
      typeof input.administrativePassword !== "string" || input.administrativePassword.length > 256 ||
      typeof input.totpCode !== "string" || !/^\d{6}$/.test(input.totpCode)) {
    throw new AdministrationMutationError();
  }
  await consumeAdminElevationStartAttempt(input.actor.id, now);

  const credential = await prisma.administrativeCredential.findUnique({
    where: { userId: input.actor.id },
    select: { passwordHash: true, status: true, keyVersion: true, revokedAt: true }
  });
  if (!admin.passwordHash || credential?.status !== "ACTIVE" || credential.revokedAt ||
      !Number.isSafeInteger(credential.keyVersion) || credential.keyVersion < 1 ||
      !await verifyPassword(credential.passwordHash, input.administrativePassword)) {
    throw new AdministrationMutationError();
  }
  if (await verifyPassword(admin.passwordHash, input.administrativePassword)) throw new AdministrativePasswordReuseError();

  const requestKey = randomBytes(24).toString("base64url");
  const expiresAt = await prisma.$transaction(async (transaction) => {
    await lockAdminSessionInTransaction(transaction, input.actor.id, input.sessionId, now);
    const currentAdmin = await transaction.user.findUnique({
      where: { id: input.actor.id },
      select: { passwordHash: true, secondFactorMethod: true }
    });
    const lockedCredential = await lockAdministrativeCredentialInTransaction(transaction, input.actor.id);
    if (!currentAdmin?.passwordHash || currentAdmin.passwordHash !== admin.passwordHash ||
        currentAdmin.secondFactorMethod !== "TOTP" || lockedCredential?.status !== "ACTIVE" ||
        lockedCredential.revokedAt || lockedCredential.keyVersion !== credential.keyVersion ||
        lockedCredential.passwordHash !== credential.passwordHash) throw new AdministrationMutationError();

    const lockedFactors = await transaction.$queryRaw<Array<{ id: string }>>`
      SELECT "id" FROM "TotpFactor" WHERE "userId" = ${input.actor.id} FOR UPDATE
    `;
    if (lockedFactors.length !== 1) throw new AdministrationMutationError();
    const factor = await transaction.totpFactor.findUnique({
      where: { userId: input.actor.id },
      select: { id: true, status: true, confirmedAt: true, secretCiphertext: true, keyVersion: true, lastUsedStep: true }
    });
    if (factor?.status !== "ACTIVE" || !factor.confirmedAt ||
        !Number.isSafeInteger(factor.keyVersion) || factor.keyVersion < 1) throw new AdministrationMutationError();

    const checkedAt = new Date(Math.max(now.getTime(), Date.now()));
    await assertAdminSessionCurrentInTransaction(transaction, input.actor.id, input.sessionId, checkedAt);
    const secret = decryptTotpSecret(factor.secretCiphertext);
    const usedStep = verifyTotpCode(secret, input.totpCode, checkedAt, factor.lastUsedStep);
    if (usedStep === null) throw new AdministrationMutationError();
    const consumed = await transaction.totpFactor.updateMany({
      where: {
        id: factor.id, status: "ACTIVE", confirmedAt: factor.confirmedAt,
        keyVersion: factor.keyVersion, secretCiphertext: factor.secretCiphertext,
        lastUsedStep: factor.lastUsedStep
      },
      data: { lastUsedStep: usedStep }
    });
    if (consumed.count !== 1) throw new AdministrationMutationError();

    const absoluteExpiresAt = await issueSuperElevationInTransaction(transaction, {
      userId: input.actor.id, sessionId: input.sessionId, requestKey,
      credentialKeyVersion: lockedCredential.keyVersion, checkedAt, factor: "totp"
    });

    const committedAt = new Date(Math.max(checkedAt.getTime(), Date.now()));
    await assertAdminSessionCurrentInTransaction(transaction, input.actor.id, input.sessionId, committedAt);
    if (absoluteExpiresAt <= committedAt || verifyTotpCode(secret, input.totpCode, committedAt, factor.lastUsedStep) !== usedStep) {
      throw new AdministrationMutationError();
    }
    return absoluteExpiresAt;
  }, { isolationLevel: "Serializable" });

  return { requestKey, expiresAt };
}

const SUPER_ELEVATION_TTL_MS = 60 * 60_000;
const SUPER_ELEVATION_PASSKEY_CEREMONY = "ADMIN_SUPER_ELEVATION";
const SUPER_ELEVATION_PASSKEY_TTL_MS = 5 * 60_000;
const MAX_ADMIN_PASSKEYS = 20;

async function issueSuperElevationInTransaction(transaction: Prisma.TransactionClient, input: {
  userId: string; sessionId: string; requestKey: string; credentialKeyVersion: number; checkedAt: Date; factor: "totp" | "webauthn";
}): Promise<Date> {
  const absoluteExpiresAt = new Date(input.checkedAt.getTime() + SUPER_ELEVATION_TTL_MS);
  await transaction.securityElevation.create({
    data: {
      requestKeyHash: hashRecoveryRequestKey(input.requestKey), userId: input.userId, sessionId: input.sessionId,
      protocolVersion: ELEVATION_PROTOCOL_VERSION, credentialKeyVersion: input.credentialKeyVersion,
      scope: SUPER_ELEVATION_SCOPE, challengeHash: hashSecurityCode(input.requestKey), status: "ACTIVE",
      manualUntilRevoked: false, expiresAt: absoluteExpiresAt, activatedAt: input.checkedAt, createdAt: input.checkedAt
    }
  });
  await writeAuditLogInTransaction(transaction, {
    eventType: "ADMIN_ELEVATION_ACTIVATED", result: "SUCCESS", actorUserId: input.userId,
    actorRole: "ADMIN", sessionRef: hashAuditSessionReference(input.sessionId),
    resource: "identity.elevation", message: "Administrative super elevation activated.",
    metadata: { scope: SUPER_ELEVATION_SCOPE, requestRef: hashAuditIdentifier(input.requestKey), verificationFactor: input.factor }
  });
  return absoluteExpiresAt;
}

function requireAdminPasskeysEnabled() {
  if (process.env.VIRKI_PASSKEYS_ENABLED !== "true" || process.env.VIRKI_ADMIN_PASSKEYS_ENABLED !== "true") throw new AdministrationMutationError();
}

// Binds a passkey ceremony to the ADMIN, the session, the normal password and
// the exact administrative credential generation that were proven when the
// challenge was issued. Any password change, credential rotation or session
// switch before the assertion invalidates it.
function superElevationPasskeyProof(userId: string, sessionId: string, normalPasswordHash: string, credential: { keyVersion: number; passwordHash: string }): string {
  return hashPasskeyChallenge(JSON.stringify(["admin-super-elevation-passkey-v1", userId, sessionId, normalPasswordHash, credential.keyVersion, credential.passwordHash]));
}

// First step of a super elevation proven by an ADMIN passkey of this Hub. The
// separate administrative password is verified here; the passkey assertion,
// with user verification, is the second factor checked by the finish step.
export async function startSuperSecurityElevationPasskey(input: {
  actor: { id: string; role: string };
  sessionId: string;
  administrativePassword: string;
  browserToken: string;
  host: string;
  now?: Date;
}) {
  const now = input.now ?? new Date();
  requireAdminPasskeysEnabled();
  const admin = await requireAdminSession(input.actor, input.sessionId, now);
  if (!isDatabaseId(input.actor.id) || !isDatabaseId(input.sessionId) ||
      typeof input.administrativePassword !== "string" || !input.administrativePassword || input.administrativePassword.length > 256) {
    throw new AdministrationMutationError();
  }
  const browserHash = hashPasskeyBrowserToken(input.browserToken);
  const { rpID, origin } = expectedPasskeyRP(process.env, input.host, "ADMIN");
  await consumeAdminElevationStartAttempt(input.actor.id, now);

  const credential = await prisma.administrativeCredential.findUnique({
    where: { userId: input.actor.id },
    select: { passwordHash: true, status: true, keyVersion: true, revokedAt: true }
  });
  if (!admin.passwordHash || credential?.status !== "ACTIVE" || credential.revokedAt ||
      !Number.isSafeInteger(credential.keyVersion) || credential.keyVersion < 1 ||
      !await verifyPassword(credential.passwordHash, input.administrativePassword)) {
    throw new AdministrationMutationError();
  }
  if (await verifyPassword(admin.passwordHash, input.administrativePassword)) throw new AdministrativePasswordReuseError();

  const passkeys = await prisma.passkeyCredential.findMany({
    where: { userId: input.actor.id, rpID, revokedAt: null },
    select: { credentialId: true, transports: true }, take: MAX_ADMIN_PASSKEYS
  });
  if (passkeys.length === 0) throw new AdministrationMutationError();
  const options = await generateAuthenticationOptions({
    rpID, userVerification: "required", timeout: SUPER_ELEVATION_PASSKEY_TTL_MS,
    allowCredentials: passkeys.map((passkey) => ({ id: passkey.credentialId, transports: passkey.transports as never }))
  });
  await prisma.passkeyChallenge.create({ data: {
    challengeHash: hashPasskeyChallenge(options.challenge), ceremony: SUPER_ELEVATION_PASSKEY_CEREMONY,
    browserHash, userId: input.actor.id, sessionId: input.sessionId, rpID, origin,
    proofHash: superElevationPasskeyProof(input.actor.id, input.sessionId, admin.passwordHash, credential),
    expiresAt: new Date(Date.now() + SUPER_ELEVATION_PASSKEY_TTL_MS)
  } });
  return options;
}

export async function finishSuperSecurityElevationPasskey(input: {
  actor: { id: string; role: string };
  sessionId: string;
  browserToken: string;
  response: AuthenticationResponseJSON;
  host: string;
  now?: Date;
}): Promise<{ requestKey: string; expiresAt: Date }> {
  const now = input.now ?? new Date();
  requireAdminPasskeysEnabled();
  await requireAdminSession(input.actor, input.sessionId, now);
  if (!isDatabaseId(input.actor.id) || !isDatabaseId(input.sessionId)) throw new AdministrationMutationError();
  const browserHash = hashPasskeyBrowserToken(input.browserToken);
  const challenge = readClientChallenge(input.response?.response?.clientDataJSON, "webauthn.get");
  if (!challenge || typeof input.response?.id !== "string" || !/^[A-Za-z0-9_-]{8,1400}$/u.test(input.response.id)) throw new AdministrationMutationError();
  const { rpID, origin } = expectedPasskeyRP(process.env, input.host, "ADMIN");

  const ceremony = await prisma.passkeyChallenge.findUnique({ where: { challengeHash: hashPasskeyChallenge(challenge) } });
  if (!ceremony || ceremony.ceremony !== SUPER_ELEVATION_PASSKEY_CEREMONY || ceremony.browserHash !== browserHash ||
      ceremony.userId !== input.actor.id || ceremony.sessionId !== input.sessionId || ceremony.rpID !== rpID ||
      ceremony.origin !== origin || !ceremony.proofHash || ceremony.consumedAt || ceremony.expiresAt <= new Date()) {
    throw new AdministrationMutationError();
  }
  const passkey = await prisma.passkeyCredential.findUnique({ where: { credentialId: input.response.id } });
  if (!passkey || passkey.userId !== input.actor.id || passkey.rpID !== rpID || passkey.revokedAt ||
      passkey.counter > BigInt(Number.MAX_SAFE_INTEGER)) throw new AdministrationMutationError();
  const userHandle = input.response.response.userHandle;
  if (userHandle !== undefined && userHandle !== null && userHandle !== Buffer.from(passkey.userId, "utf8").toString("base64url")) throw new AdministrationMutationError();
  let verified: Awaited<ReturnType<typeof verifyAuthenticationResponse>>;
  try {
    verified = await verifyAuthenticationResponse({
      response: input.response, expectedChallenge: challenge, expectedOrigin: origin, expectedRPID: rpID, requireUserVerification: true,
      credential: { id: passkey.credentialId, publicKey: new Uint8Array(passkey.publicKey), counter: Number(passkey.counter), transports: passkey.transports as never }
    });
  } catch { throw new AdministrationMutationError(); }
  if (!verified.verified || !verified.authenticationInfo.userVerified ||
      (verified.authenticationInfo.credentialDeviceType === "multiDevice") !== passkey.backupEligible) throw new AdministrationMutationError();
  const newCounter = BigInt(verified.authenticationInfo.newCounter);
  if (newCounter < passkey.counter || (passkey.counter > 0n && newCounter <= passkey.counter)) throw new AdministrationMutationError();

  const requestKey = randomBytes(24).toString("base64url");
  const expiresAt = await prisma.$transaction(async (transaction) => {
    const claimed = await transaction.passkeyChallenge.updateMany({
      where: { id: ceremony.id, ceremony: SUPER_ELEVATION_PASSKEY_CEREMONY, consumedAt: null, expiresAt: { gt: new Date() },
        userId: input.actor.id, sessionId: input.sessionId, browserHash, proofHash: ceremony.proofHash },
      data: { consumedAt: new Date() }
    });
    if (claimed.count !== 1) throw new AdministrationMutationError();
    await lockAdminSessionInTransaction(transaction, input.actor.id, input.sessionId, now);
    const currentAdmin = await transaction.user.findUnique({ where: { id: input.actor.id }, select: { passwordHash: true, role: true, isActive: true, accountStatus: true } });
    const lockedCredential = await lockAdministrativeCredentialInTransaction(transaction, input.actor.id);
    if (!currentAdmin?.passwordHash || currentAdmin.role !== "ADMIN" || !currentAdmin.isActive || currentAdmin.accountStatus !== "ACTIVE" ||
        lockedCredential?.status !== "ACTIVE" || lockedCredential.revokedAt ||
        !Number.isSafeInteger(lockedCredential.keyVersion) || lockedCredential.keyVersion < 1 ||
        superElevationPasskeyProof(input.actor.id, input.sessionId, currentAdmin.passwordHash, lockedCredential) !== ceremony.proofHash) {
      throw new AdministrationMutationError();
    }
    // Compare-and-swap on revision and counter: a concurrent assertion or a
    // revocation of this passkey makes this grant fail.
    const used = await transaction.passkeyCredential.updateMany({
      where: { id: passkey.id, userId: input.actor.id, rpID, revokedAt: null, revision: passkey.revision, counter: passkey.counter },
      data: { counter: newCounter, revision: { increment: 1 }, lastUsedAt: new Date(), backupState: verified.authenticationInfo.credentialBackedUp }
    });
    if (used.count !== 1) throw new AdministrationMutationError();

    const checkedAt = new Date(Math.max(now.getTime(), Date.now()));
    await assertAdminSessionCurrentInTransaction(transaction, input.actor.id, input.sessionId, checkedAt);
    const absoluteExpiresAt = await issueSuperElevationInTransaction(transaction, {
      userId: input.actor.id, sessionId: input.sessionId, requestKey,
      credentialKeyVersion: lockedCredential.keyVersion, checkedAt, factor: "webauthn"
    });
    const committedAt = new Date(Math.max(checkedAt.getTime(), Date.now()));
    await assertAdminSessionCurrentInTransaction(transaction, input.actor.id, input.sessionId, committedAt);
    if (absoluteExpiresAt <= committedAt || ceremony.expiresAt <= committedAt) throw new AdministrationMutationError();
    return absoluteExpiresAt;
  }, { isolationLevel: "Serializable" });

  return { requestKey, expiresAt };
}

const ADMIN_SECURITY_ELEVATION_PASSKEY_CEREMONY = "ADMIN_SECURITY_ELEVATION";

function securityElevationPasskeyProof(
  userId: string,
  sessionId: string,
  normalPasswordHash: string,
  credential: { keyVersion: number; passwordHash: string } | null,
  methods: readonly AdminSecurityFactor[],
  scope: string,
  duration: ElevationDuration
): string {
  const durationBinding = duration.kind === "MANUAL" ? ["MANUAL", duration.confirmed] : ["TIMED", duration.minutes];
  return hashPasskeyChallenge(JSON.stringify([
    "admin-security-elevation-passkey-v1", userId, sessionId, normalPasswordHash,
    credential ? [credential.keyVersion, credential.passwordHash] : null, methods, scope, durationBinding
  ]));
}

export async function startSecurityElevationPasskey(input: {
  actor: { id: string; role: string };
  sessionId: string;
  proofMethods: unknown;
  administrativePassword?: string;
  totpCode?: string;
  browserToken: string;
  host: string;
  scope: ElevationScope | typeof SUPER_ELEVATION_SCOPE | typeof ADMIN_CREDENTIAL_SETUP_SCOPE;
  duration: ElevationDuration;
  now?: Date;
}) {
  const now = input.now ?? new Date();
  const methods = selectAdminSecurityFactorPair(input.proofMethods);
  if (!methods || !methods.includes("PASSKEY")) throw new AdministrationMutationError();
  const setupMode = input.scope === ADMIN_CREDENTIAL_SETUP_SCOPE;
  if (!setupMode && input.scope !== SUPER_ELEVATION_SCOPE) assertScope(input.scope);
  if (input.scope === SUPER_ELEVATION_SCOPE &&
      (input.duration.kind !== "TIMED" || input.duration.minutes !== 60)) throw new AdministrationMutationError();
  resolveElevationDuration(input.duration, now);
  requireAdminPasskeysEnabled();
  const admin = await requireAdminSession(input.actor, input.sessionId, now);
  if (!isDatabaseId(input.actor.id) || !isDatabaseId(input.sessionId) || !admin.emailVerifiedAt) throw new AdministrationMutationError();
  await consumeAdminElevationStartAttempt(input.actor.id, now);

  const credential = await prisma.administrativeCredential.findUnique({
    where: { userId: input.actor.id },
    select: { passwordHash: true, status: true, keyVersion: true, revokedAt: true }
  });
  const credentialIsActive = credential?.status === "ACTIVE" && !credential.revokedAt &&
    Number.isSafeInteger(credential.keyVersion) && credential.keyVersion > 0;
  if (setupMode ? credentialIsActive : !credentialIsActive) throw new AdministrationMutationError();
  if (methods.includes("ADMIN_PASSWORD")) {
    const expectedPasswordHash = setupMode ? admin.passwordHash : credential?.passwordHash;
    if (typeof input.administrativePassword !== "string" || !input.administrativePassword || input.administrativePassword.length > 256 ||
        !expectedPasswordHash || !await verifyPassword(expectedPasswordHash, input.administrativePassword)) throw new AdministrationMutationError();
    if (!setupMode && input.scope !== "ADMIN_CREDENTIAL_CHANGE" && admin.passwordHash &&
        await verifyPassword(admin.passwordHash, input.administrativePassword)) throw new AdministrativePasswordReuseError();
  }
  if (methods.includes("TOTP") && (typeof input.totpCode !== "string" || !/^\d{6}$/u.test(input.totpCode))) {
    throw new AdministrationMutationError();
  }

  const browserHash = hashPasskeyBrowserToken(input.browserToken);
  const { rpID, origin } = expectedPasskeyRP(process.env, input.host, "ADMIN");
  const passkeys = await prisma.passkeyCredential.findMany({
    where: { userId: input.actor.id, rpID, revokedAt: null },
    select: { credentialId: true, transports: true }, take: MAX_ADMIN_PASSKEYS
  });
  if (passkeys.length === 0) throw new AdministrationMutationError();
  const options = await generateAuthenticationOptions({
    rpID, userVerification: "required", timeout: SUPER_ELEVATION_PASSKEY_TTL_MS,
    allowCredentials: passkeys.map((passkey) => ({ id: passkey.credentialId, transports: passkey.transports as never }))
  });
  await prisma.passkeyChallenge.create({ data: {
    challengeHash: hashPasskeyChallenge(options.challenge), ceremony: ADMIN_SECURITY_ELEVATION_PASSKEY_CEREMONY,
    browserHash, userId: input.actor.id, sessionId: input.sessionId, rpID, origin,
    proofHash: securityElevationPasskeyProof(input.actor.id, input.sessionId, admin.passwordHash!, credentialIsActive ? credential! : null, methods, input.scope, input.duration),
    expiresAt: new Date(Date.now() + SUPER_ELEVATION_PASSKEY_TTL_MS)
  } });
  return options;
}

export async function finishSecurityElevationPasskey(input: {
  actor: { id: string; role: string };
  sessionId: string;
  proofMethods: unknown;
  administrativePassword?: string;
  totpCode?: string;
  browserToken: string;
  response: AuthenticationResponseJSON;
  host: string;
  scope: ElevationScope | typeof SUPER_ELEVATION_SCOPE | typeof ADMIN_CREDENTIAL_SETUP_SCOPE;
  duration: ElevationDuration;
  locale: EmailLocale;
  now?: Date;
}): Promise<AdminSecurityElevationStart> {
  const now = input.now ?? new Date();
  const methods = selectAdminSecurityFactorPair(input.proofMethods);
  if (!methods || !methods.includes("PASSKEY")) throw new AdministrationMutationError();
  const setupMode = input.scope === ADMIN_CREDENTIAL_SETUP_SCOPE;
  if (!setupMode && input.scope !== SUPER_ELEVATION_SCOPE) assertScope(input.scope);
  if (input.scope === SUPER_ELEVATION_SCOPE &&
      (input.duration.kind !== "TIMED" || input.duration.minutes !== 60)) throw new AdministrationMutationError();
  resolveElevationDuration(input.duration, now);
  requireAdminPasskeysEnabled();
  const admin = await requireAdminSession(input.actor, input.sessionId, now);
  if (!isDatabaseId(input.actor.id) || !isDatabaseId(input.sessionId) || !admin.emailVerifiedAt) throw new AdministrationMutationError();
  if (methods.includes("TOTP") && (typeof input.totpCode !== "string" || !/^\d{6}$/u.test(input.totpCode))) {
    throw new AdministrationMutationError();
  }

  const browserHash = hashPasskeyBrowserToken(input.browserToken);
  const challenge = readClientChallenge(input.response?.response?.clientDataJSON, "webauthn.get");
  if (!challenge || typeof input.response?.id !== "string" || !/^[A-Za-z0-9_-]{8,1400}$/u.test(input.response.id)) {
    throw new AdministrationMutationError();
  }
  const { rpID, origin } = expectedPasskeyRP(process.env, input.host, "ADMIN");
  const ceremony = await prisma.passkeyChallenge.findUnique({ where: { challengeHash: hashPasskeyChallenge(challenge) } });
  const credential = await prisma.administrativeCredential.findUnique({
    where: { userId: input.actor.id },
    select: { passwordHash: true, status: true, keyVersion: true, revokedAt: true }
  });
  const credentialIsActive = credential?.status === "ACTIVE" && !credential.revokedAt &&
    Number.isSafeInteger(credential.keyVersion) && credential.keyVersion > 0;
  if (!admin.passwordHash || (setupMode ? credentialIsActive : !credentialIsActive) ||
      !ceremony || ceremony.ceremony !== ADMIN_SECURITY_ELEVATION_PASSKEY_CEREMONY ||
      ceremony.browserHash !== browserHash || ceremony.userId !== input.actor.id || ceremony.sessionId !== input.sessionId ||
      ceremony.rpID !== rpID || ceremony.origin !== origin || !ceremony.proofHash || ceremony.consumedAt || ceremony.expiresAt <= new Date() ||
      securityElevationPasskeyProof(input.actor.id, input.sessionId, admin.passwordHash,
        credentialIsActive ? credential! : null, methods, input.scope, input.duration) !== ceremony.proofHash) {
    throw new AdministrationMutationError();
  }

  const passkey = await prisma.passkeyCredential.findUnique({ where: { credentialId: input.response.id } });
  if (!passkey || passkey.userId !== input.actor.id || passkey.rpID !== rpID || passkey.revokedAt ||
      passkey.counter > BigInt(Number.MAX_SAFE_INTEGER)) throw new AdministrationMutationError();
  const userHandle = input.response.response.userHandle;
  if (userHandle !== undefined && userHandle !== null && userHandle !== Buffer.from(passkey.userId, "utf8").toString("base64url")) {
    throw new AdministrationMutationError();
  }
  let verified: Awaited<ReturnType<typeof verifyAuthenticationResponse>>;
  try {
    verified = await verifyAuthenticationResponse({
      response: input.response, expectedChallenge: challenge, expectedOrigin: origin, expectedRPID: rpID, requireUserVerification: true,
      credential: { id: passkey.credentialId, publicKey: new Uint8Array(passkey.publicKey), counter: Number(passkey.counter), transports: passkey.transports as never }
    });
  } catch { throw new AdministrationMutationError(); }
  if (!verified.verified || !verified.authenticationInfo.userVerified ||
      (verified.authenticationInfo.credentialDeviceType === "multiDevice") !== passkey.backupEligible) throw new AdministrationMutationError();
  const newCounter = BigInt(verified.authenticationInfo.newCounter);
  if (newCounter < passkey.counter || (passkey.counter > 0n && newCounter <= passkey.counter)) throw new AdministrationMutationError();

  const requestKey = randomBytes(24).toString("base64url");
  const result = await prisma.$transaction(async (transaction) => {
    const claimed = await transaction.passkeyChallenge.updateMany({
      where: { id: ceremony.id, ceremony: ADMIN_SECURITY_ELEVATION_PASSKEY_CEREMONY, consumedAt: null,
        expiresAt: { gt: new Date() }, userId: input.actor.id, sessionId: input.sessionId, browserHash, proofHash: ceremony.proofHash },
      data: { consumedAt: new Date() }
    });
    if (claimed.count !== 1) throw new AdministrationMutationError();
    await lockAdminSessionInTransaction(transaction, input.actor.id, input.sessionId, now);
    const currentAdmin = await transaction.user.findUnique({
      where: { id: input.actor.id }, select: { passwordHash: true, secondFactorMethod: true, email: true, displayName: true, emailVerifiedAt: true }
    });
    const lockedCredential = await lockAdministrativeCredentialInTransaction(transaction, input.actor.id);
    const credentialMatches = setupMode
      ? lockedCredential?.status !== "ACTIVE"
      : lockedCredential?.status === "ACTIVE" && !lockedCredential.revokedAt &&
        lockedCredential.keyVersion === credential?.keyVersion && lockedCredential.passwordHash === credential?.passwordHash;
    if (!currentAdmin?.emailVerifiedAt || currentAdmin.passwordHash !== admin.passwordHash || !credentialMatches) {
      throw new AdministrationMutationError();
    }
    const used = await transaction.passkeyCredential.updateMany({
      where: { id: passkey.id, userId: input.actor.id, rpID, revokedAt: null, revision: passkey.revision, counter: passkey.counter },
      data: { counter: newCounter, revision: { increment: 1 }, lastUsedAt: new Date(), backupState: verified.authenticationInfo.credentialBackedUp }
    });
    if (used.count !== 1) throw new AdministrationMutationError();
    const checkedAt = new Date(Math.max(now.getTime(), Date.now()));
    await assertAdminSessionCurrentInTransaction(transaction, input.actor.id, input.sessionId, checkedAt);

    if (methods.includes("TOTP")) {
      if (currentAdmin.secondFactorMethod !== "TOTP") throw new AdministrationMutationError();
      const factorProof = await consumeAdminTotpFactorInTransaction(transaction, input.actor.id, input.totpCode!, checkedAt);
      const committedAt = new Date(Math.max(checkedAt.getTime(), Date.now()));
      await assertAdminSessionCurrentInTransaction(transaction, input.actor.id, input.sessionId, committedAt);
      if (verifyTotpCode(factorProof.secret, input.totpCode!, committedAt, factorProof.factor.lastUsedStep) !== factorProof.usedStep) {
        throw new AdministrationMutationError();
      }
    }

    if (methods.includes("EMAIL")) return { kind: "email" as const };
    if (setupMode) {
      const binding = adminCredentialSetupBinding(methods);
      await transaction.securityElevation.updateMany({
        where: { userId: input.actor.id, sessionId: input.sessionId, scope: ADMIN_CREDENTIAL_SETUP_SCOPE, status: "PENDING" },
        data: { status: "REVOKED", revokedAt: checkedAt }
      });
      await transaction.securityElevation.create({
        data: {
          requestKeyHash: hashRecoveryRequestKey(requestKey), userId: input.actor.id, sessionId: input.sessionId,
          protocolVersion: ELEVATION_PROTOCOL_VERSION, credentialKeyVersion: null, scope: ADMIN_CREDENTIAL_SETUP_SCOPE,
          challengeHash: hashSecurityCode(binding), status: "PENDING", manualUntilRevoked: false,
          expiresAt: new Date(checkedAt.getTime() + ELEVATION_CEREMONY_TTL_MS), createdAt: checkedAt
        }
      });
      await writeAuditLogInTransaction(transaction, {
        eventType: "ADMIN_CREDENTIAL_SETUP", result: "INFO", actorUserId: input.actor.id, actorRole: "ADMIN",
        sessionRef: hashAuditSessionReference(input.sessionId), resource: "identity.admin",
        message: "Administrative credential setup proof started.", metadata: { proofMethods: [...methods], requestRef: hashAuditIdentifier(requestKey) }
      });
      const setupCommittedAt = new Date(Math.max(checkedAt.getTime(), Date.now()));
      await assertAdminSessionCurrentInTransaction(transaction, input.actor.id, input.sessionId, setupCommittedAt);
      if (ceremony.expiresAt <= setupCommittedAt) throw new AdministrationMutationError();
      return { kind: "setup" as const };
    }
    const active = await issueActiveAdminElevationInTransaction(transaction, {
      userId: input.actor.id, sessionId: input.sessionId, requestKey,
      credentialKeyVersion: lockedCredential.keyVersion, scope: input.scope,
      manualUntilRevoked: input.duration.kind === "MANUAL" && input.duration.confirmed,
      durationMinutes: input.duration.kind === "TIMED" ? input.duration.minutes : undefined,
      checkedAt, proofMethods: methods
    });
    const committedAt = new Date(Math.max(checkedAt.getTime(), Date.now()));
    await assertAdminSessionCurrentInTransaction(transaction, input.actor.id, input.sessionId, committedAt);
    if (active.expiresAt <= committedAt || ceremony.expiresAt <= committedAt) throw new AdministrationMutationError();
    return { kind: "active" as const, expiresAt: active.expiresAt };
  }, { isolationLevel: "Serializable" });

  if (result.kind === "email") {
    const started = await startSecurityElevationWithEmailOnlyAfterPasskey({
      actor: input.actor, sessionId: input.sessionId, admin,
      credential: credentialIsActive ? credential! : null, methods,
      scope: input.scope, duration: input.duration, locale: input.locale, now
    });
    return started;
  }
  if (result.kind === "setup") {
    return { status: "setup-ready", requestKey, manualUntilRevoked: false, expiresAt: new Date(now.getTime() + ELEVATION_CEREMONY_TTL_MS) };
  }
  return { status: "active", requestKey, manualUntilRevoked: input.duration.kind === "MANUAL", expiresAt: result.expiresAt };
}

async function startSecurityElevationWithEmailOnlyAfterPasskey(input: {
  actor: { id: string; role: string };
  sessionId: string;
  admin: { email: string; displayName: string | null };
  credential: { keyVersion: number; passwordHash: string } | null;
  methods: readonly AdminSecurityFactor[];
  scope: ElevationScope | typeof SUPER_ELEVATION_SCOPE | typeof ADMIN_CREDENTIAL_SETUP_SCOPE;
  duration: ElevationDuration;
  locale: EmailLocale;
  now: Date;
}): Promise<AdminSecurityElevationStart> {
  const duration = resolveElevationDuration(input.duration, input.now);
  const requestKey = await createEmailElevationCeremony({
    userId: input.actor.id, sessionId: input.sessionId, scope: input.scope,
    kind: "ADMIN_EMAIL_VERIFICATION", recipientEmail: input.admin.email, displayName: input.admin.displayName,
    locale: input.locale, now: input.now, expiresAt: input.scope === ADMIN_CREDENTIAL_SETUP_SCOPE ? undefined : duration.expiresAt,
    manualUntilRevoked: input.scope === ADMIN_CREDENTIAL_SETUP_SCOPE ? false : duration.manualUntilRevoked,
    credentialKeyVersion: input.credential?.keyVersion,
    challengeBinding: input.scope === ADMIN_CREDENTIAL_SETUP_SCOPE
      ? adminCredentialSetupBinding(input.methods) : adminElevationProofBinding(input.methods, input.scope),
    audit: { eventType: "ADMIN_ELEVATION_STARTED", result: "INFO", actorUserId: input.actor.id,
      actorRole: "ADMIN", sessionRef: hashAuditSessionReference(input.sessionId), resource: "identity.elevation",
      message: "Administrative elevation started.", metadata: { scope: input.scope, proofMethods: [...input.methods] } }
  });
  return { status: "email-sent", requestKey,
    manualUntilRevoked: input.scope === ADMIN_CREDENTIAL_SETUP_SCOPE ? false : duration.manualUntilRevoked,
    expiresAt: input.scope === ADMIN_CREDENTIAL_SETUP_SCOPE ? new Date(input.now.getTime() + ELEVATION_CEREMONY_TTL_MS) : duration.expiresAt };
}

export async function verifySecurityElevation(input: { actor: { id: string; role: string }; sessionId: string; requestKey: string; code: string; proofMethods?: unknown; now?: Date }): Promise<void> {
  const now = input.now ?? new Date();
  const methods = selectAdminSecurityFactorPair(input.proofMethods ?? ["ADMIN_PASSWORD", "EMAIL"]);
  if (!methods || !methods.includes("EMAIL")) throw new AdministrationMutationError();
  await requireAdminSession(input.actor, input.sessionId, now);
  await consumeAdministrativeProofAttempts(input.actor.id, input.requestKey, now);
  await prisma.$transaction(async (transaction) => {
    await lockAdminSessionInTransaction(transaction, input.actor.id, input.sessionId, now);
    const ceremony = await getPendingCeremony(transaction, input.requestKey, input.actor.id, input.sessionId, undefined, now);
    if (!isAllowedScope(ceremony.scope) && ceremony.scope !== SUPER_ELEVATION_SCOPE) throw new AdministrationMutationError();
    if (typeof ceremony.credentialKeyVersion !== "number" || !Number.isSafeInteger(ceremony.credentialKeyVersion) || ceremony.credentialKeyVersion < 1) throw new AdministrationMutationError();
    await lockActiveAdministrativeCredentialVersion(transaction, input.actor.id, ceremony.credentialKeyVersion);
    // The challenge must be locked before observing its deadline: a wait on
    // User, Session, credential, or the challenge itself must not extend an OTP.
    const locked = await transaction.$queryRaw<Array<{ id: string }>>`
      SELECT "id" FROM "SecurityElevation" WHERE "id" = ${ceremony.id} FOR UPDATE
    `;
    if (locked.length !== 1) throw new AdministrationMutationError();
    const checkedAt = new Date(Math.max(now.getTime(), Date.now()));
    // The session was checked before the credential/challenge locks. A later
    // wait may cross session expiry, so revalidate without changing lock order.
    await assertAdminSessionCurrentInTransaction(transaction, input.actor.id, input.sessionId, checkedAt);
    const currentCeremony = await getPendingCeremony(transaction, input.requestKey, input.actor.id, input.sessionId, undefined, checkedAt);
    if (currentCeremony.id !== ceremony.id || currentCeremony.scope !== ceremony.scope ||
        currentCeremony.credentialKeyVersion !== ceremony.credentialKeyVersion) throw new AdministrationMutationError();
    const binding = adminElevationProofBinding(methods, currentCeremony.scope);
    if (!verifySecurityCode(`${input.code}:${binding}`, currentCeremony.challengeHash)) throw new AdministrationMutationError();
    // Timed elevations last their full duration from activation, not from the moment the code was emailed.
    const activeExpiresAt = currentCeremony.manualUntilRevoked ? MANUAL_EXPIRY : new Date(checkedAt.getTime() + (currentCeremony.expiresAt.getTime() - currentCeremony.createdAt.getTime()));
    const updated = await transaction.securityElevation.updateMany({
      where: { id: ceremony.id, status: "PENDING", expiresAt: { gt: checkedAt }, createdAt: { gt: getElevationCeremonyOpenedAfter(checkedAt), lte: checkedAt } },
      data: { status: "ACTIVE", activatedAt: checkedAt, expiresAt: activeExpiresAt }
    });
    if (updated.count !== 1) throw new AdministrationMutationError();
    await writeAuditLogInTransaction(transaction, { eventType: "ADMIN_ELEVATION_ACTIVATED", result: "SUCCESS", actorUserId: input.actor.id, actorRole: "ADMIN", sessionRef: hashAuditSessionReference(input.sessionId), resource: "identity.elevation", message: "Administrative elevation activated.", metadata: { requestRef: hashAuditIdentifier(input.requestKey) } });
    const committedAt = new Date(Math.max(checkedAt.getTime(), Date.now()));
    await assertAdminSessionCurrentInTransaction(transaction, input.actor.id, input.sessionId, committedAt);
    if (!isElevationCeremonyOpen(currentCeremony, committedAt)) throw new AdministrationMutationError();
  });
}

export async function listActiveSecurityElevations(actor: { id: string; role: string }, sessionId: string, now = new Date()) {
  await requireAdminSession(actor, sessionId, now);
  await expireSecurityElevations(now);
  return prisma.$queryRaw<Array<{ id: string; scope: string; manualUntilRevoked: boolean; expiresAt: Date; activatedAt: Date | null }>>`
    SELECT e."id", e."scope", e."manualUntilRevoked", e."expiresAt", e."activatedAt"
    FROM "SecurityElevation" e
    JOIN "User" u ON u."id" = e."userId"
    JOIN "AdministrativeCredential" c ON c."userId" = e."userId"
    JOIN "Session" s ON s."id" = e."sessionId" AND s."userId" = e."userId"
    WHERE e."userId" = ${actor.id} AND e."sessionId" = ${sessionId}
      AND e."status" = 'ACTIVE'::"SecurityElevationStatus" AND e."revokedAt" IS NULL
      AND e."protocolVersion" = ${ELEVATION_PROTOCOL_VERSION}
      AND e."credentialKeyVersion" = c."keyVersion" AND c."keyVersion" > 0
      AND c."status" = 'ACTIVE'::"AdministrativeCredentialStatus" AND c."revokedAt" IS NULL
      AND u."role" = 'ADMIN'::"UserRole" AND u."isActive" = TRUE AND u."accountStatus" = 'ACTIVE'::"AccountStatus"
      AND s."revokedAt" IS NULL AND s."expiresAt" > (${now} AT TIME ZONE 'UTC')
      AND (e."manualUntilRevoked" = TRUE OR e."expiresAt" > (${now} AT TIME ZONE 'UTC'))
    ORDER BY e."createdAt" DESC LIMIT 20
  `;
}

export async function getAdministrativeCredentialState(userId: string) {
  return prisma.administrativeCredential.findUnique({ where: { userId }, select: { status: true, keyVersion: true, updatedAt: true } });
}

export async function hasActiveSecurityElevation(userId: string, sessionId: string, scope: string, now = new Date()): Promise<boolean> {
  if (!isDatabaseId(userId) || !isDatabaseId(sessionId) || !isAllowedScope(scope)) return false;
  await expireSecurityElevations(now);
  const rows = await prisma.$queryRaw<Array<{ id: string }>>`
    SELECT e."id" FROM "SecurityElevation" e
    JOIN "User" u ON u."id" = e."userId"
    JOIN "Session" s ON s."id" = e."sessionId" AND s."userId" = u."id"
    JOIN "AdministrativeCredential" c ON c."userId" = u."id"
    WHERE e."userId" = ${userId} AND e."sessionId" = ${sessionId}
      AND (e."scope" = ${scope} OR e."scope" = ${SUPER_ELEVATION_SCOPE})
      AND e."status" = 'ACTIVE'::"SecurityElevationStatus"
      AND e."revokedAt" IS NULL
      AND e."protocolVersion" = ${ELEVATION_PROTOCOL_VERSION}
      AND e."credentialKeyVersion" = c."keyVersion"
      AND c."keyVersion" > 0
      AND c."status" = 'ACTIVE'::"AdministrativeCredentialStatus" AND c."revokedAt" IS NULL
      AND u."role" = 'ADMIN'::"UserRole" AND u."isActive" = TRUE AND u."accountStatus" = 'ACTIVE'::"AccountStatus"
      AND s."revokedAt" IS NULL AND s."expiresAt" > (${now} AT TIME ZONE 'UTC')
      AND (e."manualUntilRevoked" = TRUE OR e."expiresAt" > (${now} AT TIME ZONE 'UTC'))
    LIMIT 1
  `;
  return rows.length === 1;
}

export async function requireSecurityElevation(userId: string, sessionId: string, scope: ElevationScope, now = new Date()): Promise<void> {
  if (!await hasActiveSecurityElevation(userId, sessionId, scope, now)) throw new AdministrationMutationError();
}

export async function revokeSecurityElevation(actor: { id: string; role: string }, sessionId: string, requestKey?: string, now = new Date()): Promise<void> {
  await requireAdminSession(actor, sessionId, now);
  if (requestKey && !isRequestKey(requestKey)) throw new AdministrationMutationError();
  await prisma.$transaction(async (transaction) => {
    await lockAdminSessionInTransaction(transaction, actor.id, sessionId, now);
    await transaction.securityElevation.updateMany({ where: { userId: actor.id, sessionId, status: { in: ["PENDING", "ACTIVE"] }, ...(requestKey ? { requestKeyHash: hashRecoveryRequestKey(requestKey) } : {}) }, data: { status: "REVOKED", revokedAt: now } });
    await writeAuditLogInTransaction(transaction, { eventType: "ADMIN_ELEVATION_REVOKED", result: "SUCCESS", actorUserId: actor.id, actorRole: "ADMIN", sessionRef: hashAuditSessionReference(sessionId), resource: "identity.elevation", message: "Administrative elevation revoked.", metadata: { requestRef: requestKey ? hashAuditIdentifier(requestKey) : null } });
  });
}

export async function expireSecurityElevations(now = new Date()): Promise<number> {
  return expireActiveSecurityElevations(prisma, now);
}

export async function cleanupExpiredAuthenticationRecords(now = new Date()): Promise<ExpiredAuthenticationRecordCounts> {
  return prisma.$transaction((transaction) => deleteExpiredAuthenticationRecords(transaction, now));
}

export async function changeAdministrativePassword(actor: { id: string; role: string }, sessionId: string, newPassword: string, now = new Date()): Promise<void> {
  const admin = await requireAdminSession(actor, sessionId, now);
  await requireSecurityElevation(actor.id, sessionId, "ADMIN_CREDENTIAL_CHANGE", now);
  assertAdminPassword(newPassword);
  // Budget the comparison so this path is not an unthrottled oracle for the normal password.
  const attempt = await prisma.$transaction((transaction) => consumeRateLimitAttemptInTransaction(transaction, `admin-credential-change:${actor.id}`, now));
  if (!attempt.allowed) throw new AdministrationMutationError();
  await assertNotNormalPassword(admin.passwordHash, newPassword);
  const passwordHash = await hashPassword(newPassword);
  await prisma.$transaction(async (transaction) => {
    const authorizationProofId = await requireSecurityElevationInTransaction(transaction, actor.id, sessionId, "ADMIN_CREDENTIAL_CHANGE", now);
    const currentAdmin = await transaction.user.findUnique({ where: { id: actor.id }, select: { passwordHash: true } });
    await assertNotNormalPassword(currentAdmin?.passwordHash ?? null, newPassword);
    const changed = await transaction.administrativeCredential.updateMany({ where: { userId: actor.id, status: "ACTIVE", revokedAt: null }, data: { passwordHash, keyVersion: { increment: 1 } } });
    if (changed.count !== 1) throw new AdministrationMutationError();
    await transaction.securityElevation.updateMany({ where: { userId: actor.id, status: { in: ["PENDING", "ACTIVE"] } }, data: { status: "REVOKED", revokedAt: now } });
    await writeAuditLogInTransaction(transaction, { eventType: "ADMIN_CREDENTIAL_CHANGED", result: "SUCCESS", actorUserId: actor.id, actorRole: "ADMIN", sessionRef: hashAuditSessionReference(sessionId), resource: "identity.admin", message: "Administrative credential changed." });
    await assertSecurityElevationCurrentAfterWrite(transaction, actor.id, sessionId, "ADMIN_CREDENTIAL_CHANGE", authorizationProofId);
  });
}

async function createEmailElevationCeremony(input: { userId: string; sessionId: string; scope: string; kind: "ADMIN_EMAIL_VERIFICATION"; recipientEmail: string; challengeBinding?: string; displayName: string | null; locale: EmailLocale; now: Date; expiresAt?: Date; manualUntilRevoked?: boolean; credentialKeyVersion?: number; audit?: AuditLogInput }): Promise<string> {
  // Initial ADMIN credential setup precedes existence of a credential and
  // legitimately has no version. Every other elevation must bind to the
  // currently locked credential key version, never write a silent null.
  if (input.scope === ADMIN_CREDENTIAL_SETUP_SCOPE) {
    if (input.credentialKeyVersion !== undefined) throw new AdministrationMutationError();
  } else if (!Number.isSafeInteger(input.credentialKeyVersion) ||
             typeof input.credentialKeyVersion !== "number" || input.credentialKeyVersion < 1) {
    throw new AdministrationMutationError();
  }
  const sendAttempt = await prisma.$transaction((transaction) => consumeRateLimitAttemptInTransaction(transaction, `admin-email-ceremony:${input.userId}`, input.now, 10));
  if (!sendAttempt.allowed) throw new AdministrationMutationError();
  const requestKey = randomBytes(24).toString("base64url");
  const code = generateNumericCode();
  const expiresAt = input.expiresAt ?? new Date(input.now.getTime() + ELEVATION_CEREMONY_TTL_MS);
  await prisma.$transaction(async (transaction) => {
    await lockAdminSessionInTransaction(transaction, input.userId, input.sessionId, input.now);
    if (input.credentialKeyVersion !== undefined) await lockActiveAdministrativeCredentialVersion(transaction, input.userId, input.credentialKeyVersion);
    await transaction.securityElevation.updateMany({ where: { userId: input.userId, sessionId: input.sessionId, status: "PENDING" }, data: { status: "REVOKED", revokedAt: input.now } });
    await transaction.securityElevation.create({ data: { requestKeyHash: hashRecoveryRequestKey(requestKey), userId: input.userId, sessionId: input.sessionId, protocolVersion: ELEVATION_PROTOCOL_VERSION, credentialKeyVersion: input.credentialKeyVersion ?? null, scope: input.scope, challengeHash: hashSecurityCode(input.challengeBinding === undefined ? code : `${code}:${input.challengeBinding}`), status: "PENDING", manualUntilRevoked: input.manualUntilRevoked ?? false, expiresAt, createdAt: input.now } });
    await enqueueEmailMessageForClient(transaction, { idempotencyKey: `admin-elevation:${hashRecoveryRequestKey(requestKey)}`, kind: input.kind, recipientEmail: input.recipientEmail, locale: input.locale, payload: { publicValues: { displayName: input.displayName ?? "" }, protectedValues: { code } } });
    if (input.audit) await writeAuditLogInTransaction(transaction, { ...input.audit, metadata: { ...input.audit.metadata, requestRef: hashAuditIdentifier(requestKey) } });
  });
  return requestKey;
}

async function getPendingCeremony(transaction: Prisma.TransactionClient, requestKey: string, userId: string, sessionId: string, scope: string | undefined, now: Date) {
  if (!isRequestKey(requestKey)) throw new AdministrationMutationError();
  const ceremony = await transaction.securityElevation.findUnique({ where: { requestKeyHash: hashRecoveryRequestKey(requestKey) }, select: { id: true, challengeHash: true, scope: true, status: true, expiresAt: true, createdAt: true, manualUntilRevoked: true, credentialKeyVersion: true, protocolVersion: true, userId: true, sessionId: true } });
  if (!ceremony || ceremony.protocolVersion !== ELEVATION_PROTOCOL_VERSION || ceremony.status !== "PENDING" || ceremony.userId !== userId || ceremony.sessionId !== sessionId || (scope && ceremony.scope !== scope) || !isElevationCeremonyOpen(ceremony, now)) throw new AdministrationMutationError();
  return ceremony;
}

async function lockActiveAdministrativeCredentialVersion(transaction: Prisma.TransactionClient, userId: string, expectedKeyVersion: number): Promise<void> {
  const credential = await lockAdministrativeCredentialInTransaction(transaction, userId);
  if (credential?.status !== "ACTIVE" || credential.revokedAt || credential.keyVersion !== expectedKeyVersion) throw new AdministrationMutationError();
}

// expiresAt is the lifetime of the elevation once activated (up to 24h, or forever for MANUAL);
// the emailed code itself is only accepted for ELEVATION_CEREMONY_TTL_MS after it was sent.
export function isElevationCeremonyOpen(ceremony: { createdAt: Date; expiresAt: Date }, now: Date): boolean {
  return ceremony.expiresAt > now && ceremony.createdAt > getElevationCeremonyOpenedAfter(now) && ceremony.createdAt <= now;
}

function getElevationCeremonyOpenedAfter(now: Date): Date {
  return new Date(now.getTime() - ELEVATION_CEREMONY_TTL_MS);
}

async function consumeAdministrativeProofAttempts(userId: string, requestKey: string, now: Date): Promise<void> {
  if (!isDatabaseId(userId) || !isRequestKey(requestKey)) throw new AdministrationMutationError();
  const result = await prisma.$transaction(async (transaction) => {
    const account = await consumeRateLimitAttemptInTransaction(transaction, `admin-proof-user:${userId}`, now);
    if (!account.allowed) return false;
    const ceremony = await consumeRateLimitAttemptInTransaction(transaction, `admin-proof-ceremony:${requestKey}`, now);
    return ceremony.allowed;
  });
  if (!result) throw new AdministrationMutationError();
}

async function consumeAdminCredentialSetupStartAttempt(userId: string, now: Date): Promise<void> {
  if (!isDatabaseId(userId)) throw new AdministrationMutationError();
  const result = await prisma.$transaction((transaction) => consumeRateLimitAttemptInTransaction(transaction, `admin-credential-setup-start:${userId}`, now));
  if (!result.allowed) throw new AdministrationMutationError();
}

async function consumeAdminElevationStartAttempt(userId: string, now: Date): Promise<void> {
  if (!isDatabaseId(userId)) throw new AdministrationMutationError();
  const result = await prisma.$transaction((transaction) => consumeRateLimitAttemptInTransaction(transaction, `admin-elevation-start:${userId}`, now));
  if (!result.allowed) throw new AdministrationMutationError();
}

async function requireAdminSession(actor: { id: string; role: string }, sessionId: string, now: Date) {
  if (actor.role !== "ADMIN" || !isDatabaseId(sessionId)) throw new AdministrationMutationError();
  const admin = await prisma.user.findUnique({ where: { id: actor.id }, select: { email: true, displayName: true, passwordHash: true, emailVerifiedAt: true, role: true, isActive: true, accountStatus: true } });
  const session = await prisma.session.findUnique({ where: { id: sessionId }, select: { userId: true, revokedAt: true, expiresAt: true } });
  if (!admin?.isActive || admin.accountStatus !== "ACTIVE" || admin.role !== "ADMIN" || !session || session.userId !== actor.id || session.revokedAt || session.expiresAt <= now) throw new AdministrationMutationError();
  return admin;
}

export function resolveElevationDuration(duration: ElevationDuration, now = new Date()): { manualUntilRevoked: boolean; expiresAt: Date } {
  if (duration.kind === "MANUAL") {
    if (duration.confirmed !== true) throw new AdministrationMutationError();
    return { manualUntilRevoked: true, expiresAt: MANUAL_EXPIRY };
  }
  if (![15, 60, 240, 1440].includes(duration.minutes)) throw new AdministrationMutationError();
  return { manualUntilRevoked: false, expiresAt: new Date(now.getTime() + duration.minutes * 60 * 1000) };
}

async function assertNotNormalPassword(normalPasswordHash: string | null, value: string): Promise<void> {
  if (normalPasswordHash && await verifyPassword(normalPasswordHash, value)) throw new AdministrativePasswordReuseError();
}

function passwordsMatch(left: string, right: string): boolean {
  const leftBytes = Buffer.from(left, "utf8");
  const rightBytes = Buffer.from(right, "utf8");
  return leftBytes.length === rightBytes.length && timingSafeEqual(leftBytes, rightBytes);
}

function assertAdminPassword(value: string): void {
  let hasControlCharacter = false;
  for (const character of value) {
    const code = character.charCodeAt(0);
    if (code <= 0x1f || (code >= 0x7f && code <= 0x9f)) hasControlCharacter = true;
  }
  if (value.length < ADMIN_MIN_PASSWORD_LENGTH || value.length > 256 || hasControlCharacter) throw new AdministrationMutationError();
}
function assertScope(value: string): asserts value is ElevationScope { if (!isAllowedScope(value)) throw new AdministrationMutationError(); }
function isAllowedScope(value: string): value is ElevationScope { return (ELEVATION_SCOPES as readonly string[]).includes(value); }
function isRequestKey(value: string): boolean { return /^[A-Za-z0-9_-]{32,100}$/.test(value); }
function isDatabaseId(value: string): boolean { return /^[A-Za-z0-9_-]{8,80}$/.test(value); }

export async function grantProjectAccess(actor: { id: string; role: string }, sessionId: string, userId: string, connectionId: string, now = new Date()): Promise<void> {
  if (actor.role !== "ADMIN") throw new AdministrationMutationError();
  await prisma.$transaction(async (transaction) => {
    await requireSecurityElevationInTransaction(transaction, actor.id, sessionId, "PROJECT_ACCESS_CHANGE", now);
    // Match issuer adapter and connection disable/deletion: acquire the
    // ProjectConnection row before account/grant rows. The old User-first
    // lock order deadlocked against concurrent OIDC artifact issuance (40P01).
    const connections = await transaction.$queryRaw<Array<{ id: string }>>`
      SELECT "id" FROM "ProjectConnection" WHERE "id" = ${connectionId} AND "enabled" = TRUE FOR UPDATE
    `;
    const users = await transaction.$queryRaw<Array<{ id: string }>>`
      SELECT "id" FROM "User" WHERE "id" = ${userId} AND "role" = 'USER'::"UserRole"
        AND "isActive" = TRUE AND "accountStatus" = 'ACTIVE'::"AccountStatus" FOR UPDATE
    `;
    if (users.length !== 1 || connections.length !== 1) throw new AdministrationMutationError();
    await transaction.userProjectGrant.upsert({ where: { userId_connectionId: { userId, connectionId } }, create: { userId, connectionId, grantedByUserId: actor.id }, update: { revokedAt: null, grantedByUserId: actor.id } });
    await writeAuditLogInTransaction(transaction, { eventType: "PROJECT_ACCESS_GRANTED", result: "SUCCESS", actorUserId: actor.id, actorRole: "ADMIN", sessionRef: hashAuditSessionReference(sessionId), resource: "project.access", message: "Project access granted.", metadata: { userRef: hashOidcIdentifier(userId), connectionRef: hashOidcIdentifier(connectionId) } });
    await assertSecurityElevationCurrentAfterWrite(transaction, actor.id, sessionId, "PROJECT_ACCESS_CHANGE");
  }, { isolationLevel: "Serializable" });
}

export async function revokeProjectAccess(actor: { id: string; role: string }, sessionId: string, grantId: string, now = new Date()): Promise<void> {
  if (actor.role !== "ADMIN") throw new AdministrationMutationError();
  // A waiting duplicate must observe the first revocation and exit without a second audit.
  await prisma.$transaction(async (transaction) => {
    await requireSecurityElevationInTransaction(transaction, actor.id, sessionId, "PROJECT_ACCESS_CHANGE", now);
    const grant = await transaction.userProjectGrant.findUnique({ where: { id: grantId }, select: { userId: true, connectionId: true, connection: { select: { clientId: true } } } });
    if (!grant) throw new AdministrationMutationError();
    const changed = await transaction.userProjectGrant.updateMany({ where: { id: grantId, revokedAt: null }, data: { revokedAt: now } });
    if (changed.count === 0) return;
    await transaction.oidcArtifact.deleteMany({ where: { clientIdHash: hashOidcIdentifier(grant.connection.clientId), accountIdHash: hashOidcIdentifier(grant.userId) } });
    await writeAuditLogInTransaction(transaction, { eventType: "PROJECT_ACCESS_REVOKED", result: "SUCCESS", actorUserId: actor.id, actorRole: "ADMIN", sessionRef: hashAuditSessionReference(sessionId), resource: "project.access", message: "Project access revoked and OIDC artifacts cleared.", metadata: { userRef: hashOidcIdentifier(grant.userId), connectionRef: hashOidcIdentifier(grant.connectionId) } });
    await assertSecurityElevationCurrentAfterWrite(transaction, actor.id, sessionId, "PROJECT_ACCESS_CHANGE");
  }, { isolationLevel: "ReadCommitted" });
}
