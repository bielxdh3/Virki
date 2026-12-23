import { createHash } from "node:crypto";
import { prisma, type Prisma } from "@virki/database";
import { consumeRateLimitAttemptInTransaction } from "./index";
import { writeAuditLogInTransaction } from "./audit";
import { isTrustedClientAddress } from "./rate-limit-config";
import type { GoogleOidcAttemptMaterial } from "./google-oidc";

export const GOOGLE_OIDC_ISSUER = "https://accounts.google.com" as const;
export const GOOGLE_OIDC_ATTEMPT_TTL_MS = 10 * 60 * 1_000;
export const GOOGLE_ACCOUNT_LINK_FRESH_PROOF_MS = 5 * 60 * 1_000;

export class GoogleFederationError extends Error {
  constructor() {
    super("Google sign-in could not be completed.");
    this.name = "GoogleFederationError";
  }
}

export function hashGoogleSubject(issuer: string, subject: string): string {
  if (issuer !== GOOGLE_OIDC_ISSUER || !/^[\x21-\x7e]{1,255}$/u.test(subject)) throw new GoogleFederationError();
  return createHash("sha256")
    .update("Virki Google federated subject v1\0", "utf8")
    .update(issuer, "utf8")
    .update("\0", "utf8")
    .update(subject, "ascii")
    .digest("hex");
}

export function isGoogleLoginAccountEligible(
  account: { role: string; isActive: boolean; accountStatus: string } | null | undefined
): boolean {
  return Boolean(account && account.role === "USER" && account.isActive && account.accountStatus === "ACTIVE");
}

export function hasRecentGoogleLinkProof(
  sessionCreatedAt: Date,
  authenticationMethods: readonly string[],
  now = new Date()
): boolean {
  const age = now.getTime() - sessionCreatedAt.getTime();
  return age >= 0 && age <= GOOGLE_ACCOUNT_LINK_FRESH_PROOF_MS &&
    (authenticationMethods.includes("mfa") || authenticationMethods.includes("webauthn"));
}

export type CreateGoogleOidcAttemptInput = {
  material: GoogleOidcAttemptMaterial;
  intent: "LOGIN" | "LINK";
  returnTo: string;
  now?: Date;
  reauth?: boolean;
  userId?: string;
  sessionId?: string;
  trustedClientAddress?: string;
};

export async function createGoogleOidcAttempt(input: CreateGoogleOidcAttemptInput): Promise<{ id: string; expiresAt: Date }> {
  if (!isAttemptMaterial(input.material) || !isSafePortalReturnTo(input.returnTo)) throw new GoogleFederationError();
  const now = input.now ?? new Date();
  const expiresAt = new Date(now.getTime() + GOOGLE_OIDC_ATTEMPT_TTL_MS);
  const link = input.intent === "LINK";
  if (link !== Boolean(input.userId && input.sessionId) || (!link && (input.userId || input.sessionId))) throw new GoogleFederationError();

  try {
    if (!link) {
      return await prisma.$transaction(async (transaction) => {
        await reserveGoogleOidcStartRateLimit(transaction, input.trustedClientAddress, now);
        return transaction.googleOidcAttempt.create({
          data: {
            stateHash: hashAttemptMaterial("state", input.material.state),
            nonceHash: hashAttemptMaterial("nonce", input.material.nonce),
            codeVerifierHash: hashAttemptMaterial("code-verifier", input.material.codeVerifier),
            intent: input.intent,
            returnTo: input.returnTo,
            reauth: input.reauth ?? false,
            expiresAt,
            createdAt: now
          },
          select: { id: true, expiresAt: true }
        });
      }, { isolationLevel: "Serializable" });
    }

    const userId = input.userId as string;
    const sessionId = input.sessionId as string;
    return await prisma.$transaction(async (transaction) => {
      const userLock = await transaction.$queryRaw<Array<{ id: string }>>`
        SELECT "id" FROM "User" WHERE "id" = ${userId}
          AND "role" = 'USER'::"UserRole" AND "isActive" = TRUE
          AND "accountStatus" = 'ACTIVE'::"AccountStatus"
        FOR UPDATE
      `;
      if (userLock.length !== 1) throw new GoogleFederationError();
      const sessionLock = await transaction.$queryRaw<Array<{ id: string }>>`
        SELECT "id" FROM "Session" WHERE "id" = ${sessionId} AND "userId" = ${userId}
          AND "revokedAt" IS NULL AND "expiresAt" > (${now} AT TIME ZONE 'UTC')
        FOR UPDATE
      `;
      if (sessionLock.length !== 1) throw new GoogleFederationError();
      const session = await transaction.session.findUnique({
        where: { id: sessionId },
        select: {
          id: true, userId: true, createdAt: true, expiresAt: true, revokedAt: true, authenticationMethods: true,
          user: { select: { role: true, isActive: true, accountStatus: true } }
        }
      });
      await reserveGoogleOidcStartRateLimit(transaction, input.trustedClientAddress, now);
      if (!session || session.userId !== userId || !isGoogleLoginAccountEligible(session.user) ||
        session.revokedAt || session.expiresAt <= now || !hasRecentGoogleLinkProof(session.createdAt, session.authenticationMethods, now)) {
        throw new GoogleFederationError();
      }
      return transaction.googleOidcAttempt.create({
        data: {
          stateHash: hashAttemptMaterial("state", input.material.state),
          nonceHash: hashAttemptMaterial("nonce", input.material.nonce),
          codeVerifierHash: hashAttemptMaterial("code-verifier", input.material.codeVerifier),
          intent: "LINK",
          userId,
          sessionId,
          returnTo: input.returnTo,
          expiresAt,
          createdAt: now
        },
        select: { id: true, expiresAt: true }
      });
    }, { isolationLevel: "Serializable" });
  } catch {
    throw new GoogleFederationError();
  }
}

export async function consumeGoogleOidcAttempt(
  material: GoogleOidcAttemptMaterial,
  now = new Date()
): Promise<{
  id: string;
  intent: "LOGIN" | "LINK";
  userId: string | null;
  sessionId: string | null;
  returnTo: string;
  reauth: boolean;
  createdAt: Date;
}> {
  if (!isAttemptMaterial(material)) throw new GoogleFederationError();
  const stateHash = hashAttemptMaterial("state", material.state);
  try {
    return await prisma.$transaction(async (transaction) => {
      const attempt = await transaction.googleOidcAttempt.findUnique({
        where: { stateHash },
        select: {
          id: true, stateHash: true, nonceHash: true, codeVerifierHash: true, intent: true,
          userId: true, sessionId: true, returnTo: true, reauth: true, expiresAt: true, consumedAt: true, createdAt: true
        }
      });
      if (!attempt || attempt.consumedAt || attempt.expiresAt <= now ||
        attempt.nonceHash !== hashAttemptMaterial("nonce", material.nonce) ||
        attempt.codeVerifierHash !== hashAttemptMaterial("code-verifier", material.codeVerifier)) throw new GoogleFederationError();
      const consumed = await transaction.googleOidcAttempt.updateMany({
        where: { id: attempt.id, stateHash, consumedAt: null, expiresAt: { gt: now } },
        data: { consumedAt: now }
      });
      if (consumed.count !== 1) throw new GoogleFederationError();
      return {
        id: attempt.id,
        intent: attempt.intent,
        userId: attempt.userId,
        sessionId: attempt.sessionId,
        returnTo: attempt.returnTo,
        reauth: attempt.reauth,
        createdAt: attempt.createdAt
      };
    }, { isolationLevel: "Serializable" });
  } catch {
    throw new GoogleFederationError();
  }
}

export async function findGoogleFederatedLoginUserId(issuer: string, subject: string): Promise<string | null> {
  const subjectHash = hashGoogleSubject(issuer, subject);
  const identity = await prisma.federatedIdentity.findUnique({
    where: { issuer_subjectHash: { issuer: GOOGLE_OIDC_ISSUER, subjectHash } },
    select: { userId: true, user: { select: { role: true, isActive: true, accountStatus: true } } }
  });
  return identity && isGoogleLoginAccountEligible(identity.user) ? identity.userId : null;
}

export async function completeGoogleIdentityLink(input: {
  attemptId: string;
  issuer: string;
  subject: string;
  now?: Date;
}): Promise<void> {
  const now = input.now ?? new Date();
  const subjectHash = hashGoogleSubject(input.issuer, input.subject);
  try {
    await prisma.$transaction(async (transaction) => {
      const attempt = await transaction.googleOidcAttempt.findUnique({
        where: { id: input.attemptId },
        select: { id: true, intent: true, userId: true, sessionId: true, expiresAt: true, consumedAt: true, createdAt: true }
      });
      if (!attempt || attempt.intent !== "LINK" || !attempt.userId || !attempt.sessionId ||
        !attempt.consumedAt || attempt.expiresAt <= now) throw new GoogleFederationError();
      const userLock = await transaction.$queryRaw<Array<{ id: string }>>`
        SELECT "id" FROM "User" WHERE "id" = ${attempt.userId}
          AND "role" = 'USER'::"UserRole" AND "isActive" = TRUE
          AND "accountStatus" = 'ACTIVE'::"AccountStatus"
        FOR UPDATE
      `;
      if (userLock.length !== 1) throw new GoogleFederationError();
      const attemptLock = await transaction.$queryRaw<Array<{ id: string }>>`
        SELECT "id" FROM "GoogleOidcAttempt"
        WHERE "id" = ${attempt.id} AND "userId" = ${attempt.userId} AND "sessionId" = ${attempt.sessionId}
          AND "intent" = 'LINK'::"GoogleOidcAttemptIntent" AND "consumedAt" IS NOT NULL
          AND "expiresAt" > (${now} AT TIME ZONE 'UTC')
        FOR UPDATE
      `;
      if (attemptLock.length !== 1) throw new GoogleFederationError();
      const sessionLock = await transaction.$queryRaw<Array<{ id: string }>>`
        SELECT "id" FROM "Session" WHERE "id" = ${attempt.sessionId} AND "userId" = ${attempt.userId}
          AND "revokedAt" IS NULL AND "expiresAt" > (${now} AT TIME ZONE 'UTC')
        FOR UPDATE
      `;
      if (sessionLock.length !== 1) throw new GoogleFederationError();
      const session = await transaction.session.findUnique({
        where: { id: attempt.sessionId },
        select: {
          id: true, userId: true, createdAt: true, expiresAt: true, revokedAt: true, authenticationMethods: true,
          user: { select: { role: true, isActive: true, accountStatus: true } }
        }
      });
      if (!session || session.userId !== attempt.userId || !isGoogleLoginAccountEligible(session.user) ||
        session.revokedAt || session.expiresAt <= now ||
        !hasRecentGoogleLinkProof(session.createdAt, session.authenticationMethods, attempt.createdAt)) {
        throw new GoogleFederationError();
      }
      await transaction.federatedIdentity.create({
        data: { userId: attempt.userId, issuer: GOOGLE_OIDC_ISSUER, subjectHash }
      });
      await writeAuditLogInTransaction(transaction, {
        eventType: "ACCOUNT_STATE_CHANGED",
        result: "SUCCESS",
        actorUserId: attempt.userId,
        resource: "identity.federated",
        message: "Google sign-in identity linked.",
        metadata: { provider: "google" }
      });
    }, { isolationLevel: "Serializable" });
  } catch {
    throw new GoogleFederationError();
  }
}

export async function getGoogleIdentityLinkedAt(userId: string): Promise<Date | null> {
  const identity = await prisma.federatedIdentity.findUnique({
    where: { userId_issuer: { userId, issuer: GOOGLE_OIDC_ISSUER } },
    select: { createdAt: true }
  });
  return identity?.createdAt ?? null;
}

export async function unlinkGoogleIdentity(input: {
  userId: string;
  sessionId: string;
  passkeyRpId?: string | null;
  now?: Date;
}): Promise<void> {
  const now = input.now ?? new Date();
  try {
    const rateLimit = await prisma.$transaction((transaction) =>
      consumeRateLimitAttemptInTransaction(transaction, `google-account-unlink:${input.userId}`, now)
    );
    if (!rateLimit.allowed) throw new GoogleFederationError();

    // Read statements after the User lock must see a federated session that completed while unlink waited.
    await prisma.$transaction(async (transaction) => {
      const userLock = await transaction.$queryRaw<Array<{ id: string }>>`
        SELECT "id" FROM "User" WHERE "id" = ${input.userId}
          AND "role" = 'USER'::"UserRole" AND "isActive" = TRUE
          AND "accountStatus" = 'ACTIVE'::"AccountStatus"
        FOR UPDATE
      `;
      if (userLock.length !== 1) throw new GoogleFederationError();
      const sessionLock = await transaction.$queryRaw<Array<{ id: string }>>`
        SELECT "id" FROM "Session" WHERE "id" = ${input.sessionId} AND "userId" = ${input.userId}
          AND "revokedAt" IS NULL AND "expiresAt" > (${now} AT TIME ZONE 'UTC')
        FOR UPDATE
      `;
      if (sessionLock.length !== 1) throw new GoogleFederationError();

      const session = await transaction.session.findUnique({
        where: { id: input.sessionId },
        select: {
          id: true, userId: true, createdAt: true, expiresAt: true, revokedAt: true, authenticationMethods: true,
          user: { select: { role: true, isActive: true, accountStatus: true, passwordHash: true } }
        }
      });
      if (!session || session.userId !== input.userId || !isGoogleLoginAccountEligible(session.user) ||
        session.revokedAt || session.expiresAt <= now || !hasRecentGoogleLinkProof(session.createdAt, session.authenticationMethods, now)) {
        throw new GoogleFederationError();
      }
      const passkeys = input.passkeyRpId
        ? await transaction.passkeyCredential.count({ where: { userId: input.userId, rpID: input.passkeyRpId, revokedAt: null } })
        : 0;
      if (!session.user.passwordHash && passkeys === 0) throw new GoogleFederationError();

      const identity = await transaction.federatedIdentity.deleteMany({
        where: { userId: input.userId, issuer: GOOGLE_OIDC_ISSUER }
      });
      if (identity.count !== 1) throw new GoogleFederationError();
      const attempts = await transaction.googleOidcAttempt.deleteMany({ where: { userId: input.userId, intent: "LINK" } });
      // Revoking the challenge row makes an in-flight Serializable verifier fail closed after unlink commits.
      await transaction.deviceChallenge.updateMany({
        where: {
          userId: input.userId,
          primaryAuthenticationMethod: "federated",
          status: { in: ["PENDING", "VERIFIED"] },
          consumedAt: null
        },
        data: { status: "REVOKED" }
      });
      const sessions = await transaction.session.updateMany({
        where: {
          userId: input.userId,
          id: { not: input.sessionId },
          authenticationMethods: { has: "federated" },
          revokedAt: null,
          expiresAt: { gt: now }
        },
        data: { revokedAt: now }
      });
      await writeAuditLogInTransaction(transaction, {
        eventType: "ACCOUNT_STATE_CHANGED",
        result: "SUCCESS",
        actorUserId: input.userId,
        actorRole: "USER",
        resource: "identity.federated",
        message: "Google sign-in identity unlinked.",
        metadata: { source: "google-account-unlink", deletedCount: attempts.count, revokedCount: sessions.count }
      });
    }, { isolationLevel: "ReadCommitted" });
  } catch {
    throw new GoogleFederationError();
  }
}

function hashAttemptMaterial(kind: string, value: string): string {
  return createHash("sha256").update(`Virki Google OIDC ${kind} v1\0`, "utf8").update(value, "utf8").digest("hex");
}

async function reserveGoogleOidcStartRateLimit(
  transaction: Prisma.TransactionClient,
  address: string | undefined,
  now: Date
): Promise<void> {
  if (!isTrustedClientAddress(address)) {
    if (process.env.NODE_ENV === "production") throw new GoogleFederationError();
    return;
  }
  const reservation = await consumeRateLimitAttemptInTransaction(transaction, `google-oidc-start:${address}`, now, 20);
  if (!reservation.allowed) throw new GoogleFederationError();
}

function isAttemptMaterial(value: GoogleOidcAttemptMaterial): boolean {
  return Boolean(value && /^[A-Za-z0-9_-]{43,128}$/u.test(value.state) &&
    /^[A-Za-z0-9_-]{43,128}$/u.test(value.nonce) &&
    /^[A-Za-z0-9._~-]{43,128}$/u.test(value.codeVerifier));
}

function isSafePortalReturnTo(value: string): boolean {
  if (!value || value.length > 2_048 || !value.startsWith("/") || value.startsWith("//") || value.includes("\\") || containsControlCharacters(value)) return false;
  try {
    const url = new URL(value, "https://portal.invalid");
    return url.origin === "https://portal.invalid" && !url.pathname.startsWith("/api/") && !url.pathname.startsWith("/admin/");
  } catch {
    return false;
  }
}

function containsControlCharacters(value: string): boolean {
  return [...value].some((character) => {
    const code = character.codePointAt(0) ?? 0;
    return code <= 0x1f || (code >= 0x7f && code <= 0x9f);
  });
}
