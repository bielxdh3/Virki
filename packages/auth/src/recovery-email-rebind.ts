import { createHash, randomBytes } from "node:crypto";
import { Prisma, prisma } from "@virki/database";
import { consumeRateLimitAttemptInTransaction, hashAuditIdentifier, isTrustedClientAddress, rateLimitSource, writeAuditLogInTransaction } from "./index";
import { isSingleMailboxAddress } from "./email-address";
import { enqueueEmailMessageForClient, getEmailEnqueueStatus } from "./email";
import {
  generateNumericCode, getRecoveryActionBaseUrl, hashEmailAddress, hashSecurityCode,
  lockActiveRecoveryAccountInTransaction, verifySecurityCode
} from "./security";

export type RecoveryEmailRebindActor = {
  id: string;
  createdAt: Date;
  expiresAt: Date;
  authenticationMethods: string[];
  user: { id: string; email: string; role: string };
};

export const RECOVERY_EMAIL_REBIND_WINDOW_MS = 20 * 60_000;
const CODE_TTL_MS = 10 * 60_000;
const ERROR = new Error("Recovery email verification rejected.");

export type RecoveryEmailChangeDelayHours = 24 | 48 | 72;

export function isRecoveryEmailChangeDelayHours(value: unknown): value is RecoveryEmailChangeDelayHours {
  return value === 24 || value === 48 || value === 72;
}

export function getRecoveryEmailHoldUntil(delayHours: number, startedAt: Date): Date | null {
  if (!isRecoveryEmailChangeDelayHours(delayHours) || !(startedAt instanceof Date) || !Number.isFinite(startedAt.getTime())) return null;
  return new Date(startedAt.getTime() + delayHours * 60 * 60_000);
}

export function isRecoveryEmailChangeCancellable(change: { newEmailVerifiedAt: Date | null; holdUntil: Date; cancelledAt: Date | null; finalizedAt?: Date | null }, now: Date): boolean {
  return Boolean(change.newEmailVerifiedAt && change.cancelledAt === null && change.finalizedAt == null &&
    change.holdUntil instanceof Date && Number.isFinite(change.holdUntil.getTime()) &&
    now instanceof Date && Number.isFinite(now.getTime()) && now < change.holdUntil);
}

export function isRecoveryEmailChangeFinalizable(change: { newEmailVerifiedAt: Date | null; holdUntil: Date; cancelledAt: Date | null; finalizedAt?: Date | null }, now: Date): boolean {
  return Boolean(change.newEmailVerifiedAt && change.cancelledAt === null && change.finalizedAt == null &&
    change.holdUntil instanceof Date && Number.isFinite(change.holdUntil.getTime()) &&
    now instanceof Date && Number.isFinite(now.getTime()) && now >= change.holdUntil);
}

function hashRecoveryEmailChangeToken(token: string): string {
  return createHash("sha256").update("Virki recovery email cancellation v1:").update(token, "utf8").digest("hex");
}

function hashRecoveryEmailCompletionToken(token: string): string {
  return createHash("sha256").update("Virki recovery email completion v1:").update(token, "utf8").digest("hex");
}

export async function createPendingRecoveryEmailChangeInTransaction(tx: Prisma.TransactionClient, input: {
  userId: string; oldEmail: string; newEmail: string; displayName: string; role: "USER" | "ADMIN";
  newEmailVerifiedAt: Date; startedAt: Date; delayHours: number; locale?: "pt-BR" | "en";
}): Promise<void> {
  const holdUntil = getRecoveryEmailHoldUntil(input.delayHours, input.startedAt);
  if (!holdUntil || !normalizeNewRecoveryEmail(input.newEmail) || input.newEmail !== input.newEmail.trim().toLowerCase() || !getRecoveryActionBaseUrl("USER")) throw ERROR;
  const oldEmailHash = hashEmailAddress(input.oldEmail);
  const token = randomBytes(32).toString("base64url");
  const actionUrl = new URL(`/recover/email-change/cancel?token=${encodeURIComponent(token)}`, getRecoveryActionBaseUrl("USER")!).toString();
  const completionToken = randomBytes(32).toString("base64url");
  const completionUrl = new URL(`/recover/email-change/complete?token=${encodeURIComponent(completionToken)}`, getRecoveryActionBaseUrl("USER")!).toString();
  const now = input.startedAt;
  await tx.recoveryEmailChange.updateMany({
    where: { userId: input.userId, cancelledAt: null, finalizedAt: null },
    data: { cancelledAt: now, cancellationTokenHash: null, finalizationTokenHash: null }
  });
  const request = await tx.recoveryEmailChange.create({ data: {
    userId: input.userId, oldEmailHash, newEmail: input.newEmail,
    newEmailVerifiedAt: input.newEmailVerifiedAt, holdUntil,
    cancellationTokenHash: hashRecoveryEmailChangeToken(token), finalizationTokenHash: hashRecoveryEmailCompletionToken(completionToken), createdAt: now
  } });
  await enqueueEmailMessageForClient(tx, {
    idempotencyKey: `recovery-email-change-cancel:${request.id}`,
    kind: "RECOVERY_EMAIL_CHANGE_CANCEL", recipientEmail: input.oldEmail,
    locale: input.locale ?? "pt-BR",
    payload: { publicValues: { displayName: input.displayName }, protectedValues: { actionUrl } }
  });
  await enqueueEmailMessageForClient(tx, {
    idempotencyKey: `recovery-email-change-complete:${request.id}`,
    kind: "RECOVERY_EMAIL_CHANGE_COMPLETE", recipientEmail: input.newEmail,
    locale: input.locale ?? "pt-BR",
    payload: { publicValues: { displayName: input.displayName }, protectedValues: { actionUrl: completionUrl } }
  });
  await writeAuditLogInTransaction(tx, {
    eventType: "ACCOUNT_RECOVERY_EMAIL_CHANGE_REQUESTED", result: "SUCCESS", actorUserId: input.userId,
    actorRole: input.role, resource: "identity.recovery", metadata: { requestRef: hashAuditIdentifier(request.id) },
    message: "Verified replacement email is held for a configured cancellation period."
  });
}

export async function getRecoveryEmailChangeSettings(userId: string) {
  const [user, pendingChange] = await Promise.all([
    prisma.user.findUnique({ where: { id: userId }, select: { recoveryEmailChangeDelayHours: true } }),
    prisma.recoveryEmailChange.findFirst({ where: { userId, cancelledAt: null, finalizedAt: null }, select: {
      id: true, newEmail: true, newEmailVerifiedAt: true, holdUntil: true, cancelledAt: true, finalizedAt: true
    }, orderBy: { createdAt: "desc" } })
  ]);
  return user ? {
    delayHours: isRecoveryEmailChangeDelayHours(user.recoveryEmailChangeDelayHours) ? user.recoveryEmailChangeDelayHours : 24,
    pendingChange
  } : null;
}

export async function setRecoveryEmailChangeDelay(userId: string, hours: number): Promise<void> {
  if (!isRecoveryEmailChangeDelayHours(hours)) throw ERROR;
  await prisma.$transaction(async tx => {
    const users = await tx.$queryRaw<Array<{ id: string }>>`
      SELECT "id" FROM "User" WHERE "id" = ${userId} AND "isActive" = TRUE
        AND "accountStatus" = 'ACTIVE'::"AccountStatus" FOR UPDATE
    `;
    if (users.length !== 1) throw ERROR;
    const updated = await tx.user.updateMany({ where: { id: userId, isActive: true, accountStatus: "ACTIVE" }, data: { recoveryEmailChangeDelayHours: hours } });
    if (updated.count !== 1) throw ERROR;
    await writeAuditLogInTransaction(tx, { eventType: "RECOVERY_EMAIL_CHANGE_DELAY_UPDATED", result: "SUCCESS", actorUserId: userId, resource: "identity.recovery", metadata: { delayHours: String(hours) } });
  }, { isolationLevel: "ReadCommitted" });
}

export async function cancelRecoveryEmailChange(token: string, sourceAddress?: string): Promise<void> {
  if (!/^[A-Za-z0-9_-]{43}$/u.test(token) || (sourceAddress && !isTrustedClientAddress(sourceAddress)) || (process.env.NODE_ENV === "production" && !isTrustedClientAddress(sourceAddress))) throw ERROR;
  const tokenHash = hashRecoveryEmailChangeToken(token);
  const allowed = await prisma.$transaction(async tx => {
    const address = await consumeRateLimitAttemptInTransaction(tx, `recovery-email-cancel-source:${rateLimitSource(sourceAddress ?? "unknown")}`, new Date(), 20);
    const capability = await consumeRateLimitAttemptInTransaction(tx, `recovery-email-cancel-token:${tokenHash}`, new Date(), 6);
    return address.allowed && capability.allowed;
  });
  if (!allowed) throw ERROR;
  const candidate = await prisma.recoveryEmailChange.findUnique({ where: { cancellationTokenHash: tokenHash }, select: { id: true, userId: true } });
  if (!candidate) throw ERROR;
  await prisma.$transaction(async tx => {
    const owner = await tx.user.findUnique({ where: { id: candidate.userId }, select: { role: true, email: true, emailNormalized: true, isActive: true, accountStatus: true } });
    if (!owner || (owner.role !== "USER" && owner.role !== "ADMIN") || !owner.isActive || owner.accountStatus !== "ACTIVE" ||
        !await lockActiveRecoveryAccountInTransaction(tx, candidate.userId, owner.role)) throw ERROR;
    const rows = await tx.$queryRaw<Array<{ id: string }>>`SELECT "id" FROM "RecoveryEmailChange" WHERE "id" = ${candidate.id} AND "userId" = ${candidate.userId} FOR UPDATE`;
    if (rows.length !== 1) throw ERROR;
    const change = await tx.recoveryEmailChange.findUnique({ where: { id: candidate.id }, select: { id: true, newEmailVerifiedAt: true, holdUntil: true, cancelledAt: true, finalizedAt: true, cancellationTokenHash: true } });
    if (!change || change.cancellationTokenHash !== tokenHash || !isRecoveryEmailChangeCancellable(change, new Date())) throw ERROR;
    const cancelled = await tx.$executeRaw`
      UPDATE "RecoveryEmailChange" SET "cancelledAt" = (clock_timestamp() AT TIME ZONE 'UTC'), "cancellationTokenHash" = NULL, "finalizationTokenHash" = NULL
      WHERE "id" = ${change.id} AND "userId" = ${candidate.userId}
        AND "cancellationTokenHash" = ${tokenHash} AND "cancelledAt" IS NULL AND "finalizedAt" IS NULL
        AND "holdUntil" > (clock_timestamp() AT TIME ZONE 'UTC')
    `;
    if (cancelled !== 1) throw ERROR;
    await writeAuditLogInTransaction(tx, { eventType: "ACCOUNT_RECOVERY_EMAIL_CHANGE_CANCELLED", result: "SUCCESS", actorUserId: candidate.userId, actorRole: owner.role, resource: "identity.recovery", metadata: { requestRef: hashAuditIdentifier(change.id) }, message: "Recovery email change was cancelled from the original mailbox." });
  }, { isolationLevel: "ReadCommitted" });
}

export async function finalizeRecoveryEmailChange(actor: { id: string; user: { id: string; role: string } }): Promise<void> {
  if ((actor.user.role !== "USER" && actor.user.role !== "ADMIN") || !/^[A-Za-z0-9_-]{8,80}$/u.test(actor.id)) throw ERROR;
  await prisma.$transaction(tx => finalizeRecoveryEmailChangeInTransaction(tx, {
    userId: actor.user.id, role: actor.user.role as "USER" | "ADMIN", actorSessionId: actor.id
  }), { isolationLevel: "ReadCommitted" });
}

export async function finalizeRecoveryEmailChangeByToken(token: string, sourceAddress?: string): Promise<void> {
  if (!/^[A-Za-z0-9_-]{43}$/u.test(token) || (sourceAddress && !isTrustedClientAddress(sourceAddress)) ||
      (process.env.NODE_ENV === "production" && !isTrustedClientAddress(sourceAddress))) throw ERROR;
  const tokenHash = hashRecoveryEmailCompletionToken(token);
  const allowed = await prisma.$transaction(async tx => {
    const address = await consumeRateLimitAttemptInTransaction(tx, `recovery-email-complete-source:${rateLimitSource(sourceAddress ?? "unknown")}`, new Date(), 20);
    const capability = await consumeRateLimitAttemptInTransaction(tx, `recovery-email-complete-token:${tokenHash}`, new Date(), 6);
    return address.allowed && capability.allowed;
  });
  if (!allowed) throw ERROR;
  const candidate = await prisma.recoveryEmailChange.findUnique({ where: { finalizationTokenHash: tokenHash }, select: { userId: true, user: { select: { role: true } } } });
  if (!candidate || (candidate.user.role !== "USER" && candidate.user.role !== "ADMIN")) throw ERROR;
  await prisma.$transaction(tx => finalizeRecoveryEmailChangeInTransaction(tx, {
    userId: candidate.userId, role: candidate.user.role, finalizationTokenHash: tokenHash
  }), { isolationLevel: "ReadCommitted" });
}

async function finalizeRecoveryEmailChangeInTransaction(tx: Prisma.TransactionClient, input: {
  userId: string;
  role: "USER" | "ADMIN";
  actorSessionId?: string;
  finalizationTokenHash?: string;
}): Promise<void> {
  if (Boolean(input.actorSessionId) === Boolean(input.finalizationTokenHash)) throw ERROR;
  if (!await lockActiveRecoveryAccountInTransaction(tx, input.userId, input.role)) throw ERROR;
  if (input.actorSessionId && !await lockLiveActingSession(tx, input.actorSessionId, input.userId)) throw ERROR;
  const user = await tx.user.findUnique({ where: { id: input.userId }, select: { email: true, emailNormalized: true, role: true, emailVerifiedAt: true } });
  if (!user || user.role !== input.role) throw ERROR;
  const changeCandidate = await tx.recoveryEmailChange.findFirst({
    where: {
      userId: input.userId, cancelledAt: null, finalizedAt: null,
      ...(input.finalizationTokenHash ? { finalizationTokenHash: input.finalizationTokenHash } : {})
    }, orderBy: { createdAt: "desc" }, select: { id: true }
  });
  if (!changeCandidate) throw ERROR;
  const rows = await tx.$queryRaw<Array<{ id: string }>>`SELECT "id" FROM "RecoveryEmailChange" WHERE "id" = ${changeCandidate.id} AND "userId" = ${input.userId} FOR UPDATE`;
  if (rows.length !== 1) throw ERROR;
  const change = await tx.recoveryEmailChange.findUnique({ where: { id: changeCandidate.id }, select: {
    id: true, newEmail: true, newEmailVerifiedAt: true, holdUntil: true,
    cancelledAt: true, finalizedAt: true, oldEmailHash: true, finalizationTokenHash: true
  } });
  if (!change || (input.finalizationTokenHash && change.finalizationTokenHash !== input.finalizationTokenHash) ||
      !isRecoveryEmailChangeFinalizable(change, new Date()) || change.oldEmailHash !== hashEmailAddress(user.emailNormalized ?? user.email) ||
      await tx.user.count({ where: { id: { not: input.userId }, OR: [{ email: change.newEmail }, { emailNormalized: change.newEmail }] } }) !== 0) throw ERROR;
  const tokenHash = input.finalizationTokenHash ?? null;
  const claimed = await tx.$executeRaw`
    UPDATE "RecoveryEmailChange" SET "finalizedAt" = (clock_timestamp() AT TIME ZONE 'UTC'), "cancellationTokenHash" = NULL, "finalizationTokenHash" = NULL
    WHERE "id" = ${change.id} AND "userId" = ${input.userId}
      AND "cancelledAt" IS NULL AND "finalizedAt" IS NULL
      AND "oldEmailHash" = ${change.oldEmailHash}
      AND (${tokenHash}::text IS NULL OR "finalizationTokenHash" = ${tokenHash})
      AND "holdUntil" <= (clock_timestamp() AT TIME ZONE 'UTC')
  `;
  if (claimed !== 1) throw ERROR;
  const rebound = await tx.user.updateMany({ where: {
    id: input.userId, role: user.role as "USER" | "ADMIN", email: user.email, emailNormalized: user.emailNormalized
  }, data: { email: change.newEmail, emailNormalized: change.newEmail, emailVerifiedAt: change.newEmailVerifiedAt } });
  if (rebound.count !== 1) throw ERROR;
  if (input.actorSessionId && !await lockLiveActingSession(tx, input.actorSessionId, input.userId)) throw ERROR;
  const now = new Date();
  await tx.deviceChallenge.updateMany({ where: { userId: input.userId, consumedAt: null }, data: { status: "REVOKED", consumedAt: now } });
  await tx.accountRecoveryRequest.updateMany({ where: { userId: input.userId, status: { in: ["PENDING", "APPROVED"] } }, data: { status: "EXPIRED" } });
  await tx.session.updateMany({ where: { userId: input.userId, revokedAt: null }, data: { revokedAt: now } });
  await enqueueEmailMessageForClient(tx, { idempotencyKey: `recovery-email-change-finalized:${change.id}`, kind: "RECOVERY_EMAIL_REBIND_NOTICE", recipientEmail: user.email, locale: "pt-BR", payload: { publicValues: {} } });
  await writeAuditLogInTransaction(tx, { eventType: "ACCOUNT_RECOVERY_EMAIL_CHANGE_FINALIZED", result: "SUCCESS", actorUserId: input.userId, actorRole: user.role, resource: "identity.recovery", metadata: { requestRef: hashAuditIdentifier(change.id) }, message: "Recovery email change finalized after its cancellation hold." });
}

async function lockLiveActingSession(tx: Prisma.TransactionClient, sessionId: string, userId: string): Promise<boolean> {
  const rows = await tx.$queryRaw<Array<{ id: string }>>`
    SELECT "id" FROM "Session"
    WHERE "id" = ${sessionId} AND "userId" = ${userId}
      AND "revokedAt" IS NULL
      AND "expiresAt" > (clock_timestamp() AT TIME ZONE 'UTC')
    FOR UPDATE
  `;
  return rows.length === 1;
}

// The regular session TTL is longer. Only the newly created recovery session
// may perform this one-time migration, and only during its first 20 minutes.
export function isRecoveryEmailRebindSession(session: RecoveryEmailRebindActor, now = new Date()): boolean {
  return (session.user.role === "USER" || session.user.role === "ADMIN") &&
    session.authenticationMethods.includes("recovery") &&
    session.createdAt instanceof Date && session.expiresAt instanceof Date &&
    Number.isFinite(session.createdAt.getTime()) &&
    session.createdAt <= now && session.expiresAt > now &&
    session.createdAt.getTime() + RECOVERY_EMAIL_REBIND_WINDOW_MS > now.getTime();
}

function eligibleRecoveryOriginWhere(userId: string, role: "USER" | "ADMIN", sessionId: string): Prisma.AccountRecoveryRequestWhereInput {
  return {
    userId, recoveryRole: role, purpose: "RECOVERY", status: "CONSUMED",
    consumedAt: { not: null }, bootstrapSessionId: sessionId,
    recoveryProofs: { isEmpty: false },
    NOT: { recoveryProofs: { has: "EMAIL" } },
    recoveryNewEmail: null, recoveryNewEmailChallengeHash: null,
    recoveryNewEmailExpiresAt: null, recoveryNewEmailVerifiedAt: null
  };
}

// Display-only hint. The mutation still takes User -> Session locks and checks
// the origin again, so a race between rendering and submission cannot grant access.
export async function canOfferRecoveryEmailRebind(actor: RecoveryEmailRebindActor, now = new Date()): Promise<boolean> {
  if (!isRecoveryEmailRebindSession(actor, now)) return false;
  const origin = await prisma.accountRecoveryRequest.findFirst({
    where: {
      ...eligibleRecoveryOriginWhere(actor.user.id, actor.user.role as "USER" | "ADMIN", actor.id),
      bootstrapSession: { is: {
        userId: actor.user.id, revokedAt: null, expiresAt: { gt: now },
        createdAt: actor.createdAt,
        authenticationMethods: { has: "recovery" }
      } },
      user: { is: {
        role: actor.user.role as "USER" | "ADMIN", email: actor.user.email,
        isActive: true, accountStatus: "ACTIVE"
      } }
    },
    select: { id: true }
  });
  return Boolean(origin);
}

export function normalizeNewRecoveryEmail(value: string): string | null {
  const normalized = value.trim().toLowerCase();
  return isSingleMailboxAddress(normalized) ? normalized : null;
}

async function requireBoundRecoverySession(tx: Prisma.TransactionClient, actor: RecoveryEmailRebindActor) {
  if (!isRecoveryEmailRebindSession(actor)) throw ERROR;
  if (!await lockActiveRecoveryAccountInTransaction(tx, actor.user.id, actor.user.role as "USER" | "ADMIN")) throw ERROR;
  // Use User -> Session lock order, as in all other account mutations.
  const locked = await tx.$queryRaw<Array<{ id: string }>>`
    SELECT "id" FROM "Session"
    WHERE "id" = ${actor.id} AND "userId" = ${actor.user.id}
      AND "revokedAt" IS NULL
      AND "expiresAt" > (clock_timestamp() AT TIME ZONE 'UTC')
      AND "createdAt" <= (clock_timestamp() AT TIME ZONE 'UTC')
      AND "createdAt" > (clock_timestamp() AT TIME ZONE 'UTC') - INTERVAL '20 minutes'
    FOR UPDATE
  `;
  if (locked.length !== 1) throw ERROR;
  const [session, user] = await Promise.all([
    tx.session.findUnique({ where: { id: actor.id }, select: {
      userId: true, createdAt: true, expiresAt: true, revokedAt: true, authenticationMethods: true
    } }),
    tx.user.findUnique({ where: { id: actor.user.id }, select: {
      id: true, email: true, emailNormalized: true, role: true, isActive: true, accountStatus: true, displayName: true,
      recoveryEmailChangeDelayHours: true
    } })
  ]);
  const freshNow = new Date();
  if (!session || !user || session.userId !== actor.user.id ||
    session.createdAt.getTime() !== actor.createdAt.getTime() ||
    session.revokedAt || !isRecoveryEmailRebindSession({ ...actor, createdAt: session.createdAt, expiresAt: session.expiresAt, authenticationMethods: session.authenticationMethods }, freshNow) ||
    !user.isActive || user.accountStatus !== "ACTIVE" || user.role !== actor.user.role ||
    user.email !== actor.user.email) throw ERROR;
  // Match the explicit one-to-one recovery origin. The database may record
  // the consumption clock separately from the session's creation time.
  // Proving the original EMAIL mailbox never authorizes replacing that mailbox
  // from a recovery bootstrap. For lost-mailbox recoveries, the replacement
  // must already be verified and applied atomically BEFORE password reset.
  // The old post-reset path remains only for legacy non-EMAIL origins without
  // any replacement-mailbox attempt; modern consumed recoveries cannot match.
  const provenance = await tx.accountRecoveryRequest.findFirst({
    where: eligibleRecoveryOriginWhere(user.id, user.role as "USER" | "ADMIN", actor.id),
    select: { id: true }
  });
  if (!provenance) throw ERROR;
  return { user, session };
}

async function consumeRebindLimit(actor: RecoveryEmailRebindActor, stage: "start" | "verify", additional: string): Promise<void> {
  const now = new Date();
  const allowed = await prisma.$transaction(async (tx) => {
    const user = await consumeRateLimitAttemptInTransaction(tx, `email-rebind-${stage}-user:${actor.user.id}`, now);
    const subject = await consumeRateLimitAttemptInTransaction(tx, `email-rebind-${stage}-subject:${additional}`, now);
    return user.allowed && subject.allowed;
  });
  if (!allowed) throw ERROR;
}

export async function startRecoveryEmailRebind(actor: RecoveryEmailRebindActor, proposedEmail: string): Promise<void> {
  const newEmail = normalizeNewRecoveryEmail(proposedEmail);
  if (!newEmail || !isRecoveryEmailRebindSession(actor) || getEmailEnqueueStatus().state !== "configured") throw ERROR;
  await consumeRebindLimit(actor, "start", hashEmailAddress(newEmail));
  await prisma.$transaction(async (tx) => {
    const { user, session } = await requireBoundRecoverySession(tx, actor);
    const original = user.emailNormalized ?? user.email.trim().toLowerCase();
    if (original === newEmail || await tx.user.count({ where: { OR: [{ email: newEmail }, { emailNormalized: newEmail }] } }) !== 0) throw ERROR;
    const now = new Date();
    const expiresAt = new Date(Math.min(now.getTime() + CODE_TTL_MS, session.createdAt.getTime() + RECOVERY_EMAIL_REBIND_WINDOW_MS));
    if (expiresAt <= now) throw ERROR;
    const code = generateNumericCode();
    await tx.recoveryEmailRebind.updateMany({ where: {
      userId: user.id, sessionId: actor.id, consumedAt: null, revokedAt: null
    }, data: { revokedAt: now } });
    const rebind = await tx.recoveryEmailRebind.create({ data: {
      userId: user.id, sessionId: actor.id, role: user.role, oldEmailHash: hashEmailAddress(original),
      newEmail, codeHash: hashSecurityCode(code), expiresAt, createdAt: now
    } });
    await enqueueEmailMessageForClient(tx, {
      idempotencyKey: `recovery-email-rebind:${rebind.id}`, kind: "RECOVERY_EMAIL_REBIND",
      recipientEmail: newEmail, locale: "pt-BR",
      payload: { publicValues: { displayName: user.displayName ?? "" }, protectedValues: { code } }
    });
    await writeAuditLogInTransaction(tx, {
      eventType: "ACCOUNT_RECOVERY_EMAIL_REBIND_STARTED", result: "SUCCESS",
      actorUserId: user.id, actorRole: user.role, resource: "identity.recovery",
      metadata: { requestRef: hashAuditIdentifier(rebind.id) },
      message: "New mailbox verification requested after recovery."
    });
    if (!isRecoveryEmailRebindSession({ ...actor, createdAt: session.createdAt, expiresAt: session.expiresAt }, new Date())) throw ERROR;
  }, { isolationLevel: "ReadCommitted" });
}

export async function completeRecoveryEmailRebind(actor: RecoveryEmailRebindActor, code: string): Promise<void> {
  if (!/^\d{6}$/u.test(code) || !isRecoveryEmailRebindSession(actor)) throw ERROR;
  await consumeRebindLimit(actor, "verify", actor.id);
  await prisma.$transaction(async (tx) => {
    const { user, session } = await requireBoundRecoverySession(tx, actor);
    const request = await tx.recoveryEmailRebind.findFirst({ where: {
      userId: user.id, sessionId: actor.id, role: user.role,
      consumedAt: null, revokedAt: null, expiresAt: { gt: new Date() }
    }, orderBy: [{ createdAt: "desc" }, { id: "desc" }] });
    if (!request || request.oldEmailHash !== hashEmailAddress(user.emailNormalized ?? user.email) ||
      !verifySecurityCode(code, request.codeHash)) throw ERROR;
    if (request.newEmail === (user.emailNormalized ?? user.email.trim().toLowerCase())) throw ERROR;
    if (await tx.user.count({ where: { OR: [{ email: request.newEmail }, { emailNormalized: request.newEmail }] } }) !== 0) throw ERROR;
    const now = new Date();
    // Prisma DateTime columns are TIMESTAMP WITHOUT TIME ZONE (UTC). Normalize
    // the live PostgreSQL clock explicitly to UTC, rather than relying on the
    // connection's session timezone for expiry/consumption comparisons.
    const claimed = await tx.$executeRaw`
      UPDATE "RecoveryEmailRebind"
      SET "consumedAt" = (clock_timestamp() AT TIME ZONE 'UTC')
      WHERE "id" = ${request.id} AND "userId" = ${user.id}
        AND "sessionId" = ${actor.id} AND "role" = ${user.role}::"UserRole"
        AND "codeHash" = ${request.codeHash}
        AND "oldEmailHash" = ${request.oldEmailHash}
        AND "consumedAt" IS NULL AND "revokedAt" IS NULL
        AND "expiresAt" > (clock_timestamp() AT TIME ZONE 'UTC')
    `;
    if (claimed !== 1) throw ERROR;
    await createPendingRecoveryEmailChangeInTransaction(tx, {
      userId: user.id, oldEmail: user.email, newEmail: request.newEmail,
      displayName: user.displayName ?? "", role: user.role, newEmailVerifiedAt: now,
      startedAt: now, delayHours: user.recoveryEmailChangeDelayHours
    });
    // Every old-inbox challenge and pending recovery becomes invalid.
    await tx.deviceChallenge.updateMany({ where: { userId: user.id, consumedAt: null },
      data: { status: "REVOKED", consumedAt: now } });
    await tx.accountRecoveryRequest.updateMany({ where: {
      userId: user.id, status: { in: ["PENDING", "APPROVED"] }
    }, data: { status: "EXPIRED" } });
    await tx.recoveryEmailRebind.updateMany({ where: {
      userId: user.id, id: { not: request.id }, consumedAt: null, revokedAt: null
    }, data: { revokedAt: now } });
    // A recovery bootstrap is one-time. Normal login must use the new email.
    await tx.session.updateMany({ where: { userId: user.id, revokedAt: null }, data: { revokedAt: now } });
    await writeAuditLogInTransaction(tx, {
      eventType: "ACCOUNT_RECOVERY_EMAIL_REBOUND", result: "SUCCESS",
      actorUserId: user.id, actorRole: user.role, resource: "identity.recovery",
      metadata: { requestRef: hashAuditIdentifier(request.id) },
      message: "Verified mailbox rebound; recovery sessions revoked."
    });
    if (request.expiresAt <= new Date() ||
      session.createdAt.getTime() + RECOVERY_EMAIL_REBIND_WINDOW_MS <= Date.now() ||
      session.expiresAt <= new Date()) throw ERROR;
  }, { isolationLevel: "ReadCommitted" });
}
