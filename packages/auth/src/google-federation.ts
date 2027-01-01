import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { prisma, type Prisma } from "@virki/database";
import { consumeRateLimitAttemptInTransaction } from "./index";
import { hashAuditEmail, writeAuditLogInTransaction } from "./audit";
import { hashOidcIdentifier } from "./oidc-secrets";
import { isTrustedClientAddress, rateLimitSource } from "./rate-limit-config";
import { isSingleMailboxAddress } from "./email-address";
import type { GoogleOidcAttemptMaterial } from "./google-oidc";

export const GOOGLE_OIDC_ISSUER = "https://accounts.google.com" as const;
export const GOOGLE_OIDC_ATTEMPT_TTL_MS = 10 * 60 * 1_000;
export const GOOGLE_ACCOUNT_LINK_FRESH_PROOF_MS = 5 * 60 * 1_000;
export const GOOGLE_SELF_REGISTRATION_SOURCE_LIMIT = 5;

export type GoogleOidcInteractionContext = {
  uid: string;
  clientId: string;
  startedAtMs: number;
  googleIdpHint: boolean;
  requiresMfa: boolean;
};

export function createGoogleOidcInteractionContextMarker(input: GoogleOidcInteractionContext, adapterKey: string): string {
  const key = deriveGoogleOidcInteractionContextKey(adapterKey);
  if (!key || !isValidGoogleOidcInteractionContext(input)) throw new GoogleFederationError();
  const payload = Buffer.from(JSON.stringify({ version: 1, ...input }), "utf8").toString("base64url");
  const signature = createHmac("sha256", key)
    .update("virki-google-oidc-interaction-context-v1\0")
    .update(payload)
    .digest("base64url");
  return `${payload}.${signature}`;
}

export function readGoogleOidcInteractionContextMarker(
  value: string | undefined,
  expectedUid: string,
  expectedClientId: string,
  adapterKey: string | undefined,
  nowMs = Date.now()
): GoogleOidcInteractionContext | null {
  const key = adapterKey ? deriveGoogleOidcInteractionContextKey(adapterKey) : null;
  if (!key || !value || value.length > 2_048 || !/^[A-Za-z0-9_-]{8,80}$/u.test(expectedUid) ||
    !isGoogleOidcClientId(expectedClientId)) return null;
  const separator = value.indexOf(".");
  if (separator <= 0 || separator !== value.lastIndexOf(".")) return null;
  const payload = value.slice(0, separator);
  const signatureText = value.slice(separator + 1);
  if (!/^[A-Za-z0-9_-]+$/u.test(payload) || !/^[A-Za-z0-9_-]{43}$/u.test(signatureText)) return null;

  const expectedSignature = createHmac("sha256", key)
    .update("virki-google-oidc-interaction-context-v1\0")
    .update(payload)
    .digest();
  const suppliedSignature = Buffer.from(signatureText, "base64url");
  if (suppliedSignature.length !== expectedSignature.length || !timingSafeEqual(suppliedSignature, expectedSignature)) return null;

  let decoded: unknown;
  try {
    decoded = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
  } catch {
    return null;
  }
  if (!decoded || typeof decoded !== "object" || Array.isArray(decoded)) return null;
  const marker = decoded as Record<string, unknown>;
  if (marker.version !== 1) return null;
  const context: GoogleOidcInteractionContext = {
    uid: typeof marker.uid === "string" ? marker.uid : "",
    clientId: typeof marker.clientId === "string" ? marker.clientId : "",
    startedAtMs: typeof marker.startedAtMs === "number" ? marker.startedAtMs : Number.NaN,
    googleIdpHint: marker.googleIdpHint === true,
    requiresMfa: marker.requiresMfa === true
  };
  if (!isValidGoogleOidcInteractionContext(context) || marker.googleIdpHint !== context.googleIdpHint ||
    marker.requiresMfa !== context.requiresMfa || context.uid !== expectedUid || context.clientId !== expectedClientId ||
    context.startedAtMs > nowMs || nowMs - context.startedAtMs > GOOGLE_OIDC_ATTEMPT_TTL_MS) return null;
  return context;
}

function deriveGoogleOidcInteractionContextKey(adapterKey: string): Buffer | null {
  if (!/^[a-f0-9]{64}$/iu.test(adapterKey)) return null;
  const root = Buffer.from(adapterKey, "hex");
  if (root.length !== 32) return null;
  return createHmac("sha256", root).update("virki-google-oidc-interaction-context-key-v1\0").digest();
}

function isValidGoogleOidcInteractionContext(input: unknown): input is GoogleOidcInteractionContext {
  if (!input || typeof input !== "object" || Array.isArray(input)) return false;
  const context = input as Record<string, unknown>;
  return typeof context.uid === "string" && /^[A-Za-z0-9_-]{8,80}$/u.test(context.uid) &&
    typeof context.clientId === "string" && isGoogleOidcClientId(context.clientId) &&
    typeof context.startedAtMs === "number" && Number.isSafeInteger(context.startedAtMs) && context.startedAtMs > 0 &&
    typeof context.googleIdpHint === "boolean" && typeof context.requiresMfa === "boolean";
}

function isGoogleOidcClientId(value: string): boolean {
  return value.length >= 1 && value.length <= 256 && /^[\x21-\x7e]+$/u.test(value);
}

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
      // Re-read after the row locks: the wait can outlive the session.
      const checkedAt = input.now ?? new Date();
      if (!session || session.userId !== userId || !isGoogleLoginAccountEligible(session.user) ||
        session.revokedAt || session.expiresAt <= checkedAt || !hasRecentGoogleLinkProof(session.createdAt, session.authenticationMethods, checkedAt)) {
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

export type ResolveGoogleFederatedLoginUserIdInput = {
  issuer: string;
  subject: string;
  email?: string;
  emailVerified: boolean;
  returnTo: string;
  trustedClientAddress?: string;
  now?: Date;
  clock?: () => Date;
};

export async function resolveGoogleFederatedLoginUserId(
  input: ResolveGoogleFederatedLoginUserIdInput
): Promise<string | null> {
  const context = readGoogleSignupOidcContext(input.returnTo);
  if (!context) return findGoogleFederatedLoginUserId(input.issuer, input.subject);

  const subjectHash = hashGoogleSubject(input.issuer, input.subject);
  const clock = input.clock ?? (() => input.now ?? new Date());
  let reserveSignupAttempt = false;

  try {
    reserveSignupAttempt = await prisma.$transaction(async (transaction) => {
      const connections = await transaction.$queryRaw<Array<{ id: string }>>`
        SELECT "id" FROM "ProjectConnection"
        WHERE "clientId" = ${context.clientId} AND "enabled" = TRUE AND "allowGoogleSignup" = TRUE
        FOR UPDATE
      `;
      if (connections.length !== 1) return false;

      const authorizationNow = clock();
      const activeInteraction = await transaction.oidcArtifact.findFirst({
        where: {
          model: "Interaction",
          uidHash: hashOidcIdentifier(context.uid),
          clientIdHash: hashOidcIdentifier(context.clientId),
          expiresAt: { gt: authorizationNow },
          consumedAt: null
        },
        select: { id: true }
      });
      if (!activeInteraction) return false;

      const identity = await transaction.federatedIdentity.findUnique({
        where: { issuer_subjectHash: { issuer: GOOGLE_OIDC_ISSUER, subjectHash } },
        select: { userId: true, user: { select: { role: true, isActive: true, accountStatus: true } } }
      });
      if (!identity) return true;
      if (!isGoogleLoginAccountEligible(identity.user)) return false;

      const userLock = await transaction.$queryRaw<Array<{ id: string }>>`
        SELECT "id" FROM "User" WHERE "id" = ${identity.userId}
          AND "role" = 'USER'::"UserRole" AND "isActive" = TRUE
          AND "accountStatus" = 'ACTIVE'::"AccountStatus"
        FOR UPDATE
      `;
      if (userLock.length !== 1) return false;

      const currentIdentity = await transaction.federatedIdentity.findUnique({
        where: { issuer_subjectHash: { issuer: GOOGLE_OIDC_ISSUER, subjectHash } },
        select: { userId: true, user: { select: { role: true, isActive: true, accountStatus: true } } }
      });
      if (!currentIdentity || currentIdentity.userId !== identity.userId || !isGoogleLoginAccountEligible(currentIdentity.user)) return false;

      const grant = await transaction.userProjectGrant.findUnique({
        where: { userId_connectionId: { userId: identity.userId, connectionId: connections[0].id } },
        select: { revokedAt: true }
      });
      return grant === null;
    }, { isolationLevel: "ReadCommitted" });

    if (reserveSignupAttempt) await reserveGoogleSelfRegistrationRateLimit(input.trustedClientAddress, clock());
  } catch {
    throw new GoogleFederationError();
  }

  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      return await prisma.$transaction(async (transaction) => {
        // Match the issuer adapter and admin grant path: serialize on the connection before account or grant rows.
        const connections = await transaction.$queryRaw<Array<{ id: string }>>`
          SELECT "id" FROM "ProjectConnection"
          WHERE "clientId" = ${context.clientId} AND "enabled" = TRUE AND "allowGoogleSignup" = TRUE
          FOR UPDATE
        `;
        if (connections.length !== 1) return findGoogleFederatedLoginUserIdInTransaction(transaction, subjectHash);

        const authorizationNow = clock();
        const activeInteraction = await transaction.oidcArtifact.findFirst({
          where: {
            model: "Interaction",
            uidHash: hashOidcIdentifier(context.uid),
            clientIdHash: hashOidcIdentifier(context.clientId),
            expiresAt: { gt: authorizationNow },
            consumedAt: null
          },
          select: { id: true }
        });
        if (!activeInteraction) return findGoogleFederatedLoginUserIdInTransaction(transaction, subjectHash);

        const identity = await transaction.federatedIdentity.findUnique({
          where: { issuer_subjectHash: { issuer: GOOGLE_OIDC_ISSUER, subjectHash } },
          select: { userId: true, user: { select: { role: true, isActive: true, accountStatus: true } } }
        });
        if (identity) {
          if (!isGoogleLoginAccountEligible(identity.user)) throw new GoogleFederationError();
          const userLock = await transaction.$queryRaw<Array<{ id: string }>>`
            SELECT "id" FROM "User" WHERE "id" = ${identity.userId}
              AND "role" = 'USER'::"UserRole" AND "isActive" = TRUE
              AND "accountStatus" = 'ACTIVE'::"AccountStatus"
            FOR UPDATE
          `;
          if (userLock.length !== 1) throw new GoogleFederationError();

          // Unlink and completion serialize on User; re-read the identity after the lock so unlink wins cleanly.
          const currentIdentity = await transaction.federatedIdentity.findUnique({
            where: { issuer_subjectHash: { issuer: GOOGLE_OIDC_ISSUER, subjectHash } },
            select: { userId: true, user: { select: { role: true, isActive: true, accountStatus: true } } }
          });
          if (!currentIdentity || currentIdentity.userId !== identity.userId || !isGoogleLoginAccountEligible(currentIdentity.user)) {
            throw new GoogleFederationError();
          }
          const grant = await transaction.userProjectGrant.findUnique({
            where: { userId_connectionId: { userId: identity.userId, connectionId: connections[0].id } },
            select: { revokedAt: true }
          });
          if (grant) {
            if (grant.revokedAt) throw new GoogleFederationError();
            return identity.userId;
          }

          if (!reserveSignupAttempt) return identity.userId;
          await transaction.userProjectGrant.create({
            data: { userId: identity.userId, connectionId: connections[0].id, grantedByUserId: null }
          });
          await writeGoogleSelfRegistrationGrantAudit(transaction, identity.userId, connections[0].id);
          return identity.userId;
        }

        if (!reserveSignupAttempt) return null;
        const email = input.email?.trim().toLowerCase();
        if (!input.emailVerified || !email || !isSingleMailboxAddress(email)) throw new GoogleFederationError();
        // Prisma turns an insensitive `equals` into ILIKE and does not escape its wildcards.
        const existingAccount = await transaction.user.findFirst({
          where: {
            OR: [
              { emailNormalized: email },
              { email: { equals: email.replace(/[\\%_]/gu, "\\$&"), mode: "insensitive" } }
            ]
          },
          select: { id: true }
        });
        if (existingAccount) throw new GoogleFederationError();

        const user = await transaction.user.create({
          data: {
            email,
            emailNormalized: email,
            displayName: null,
            passwordHash: null,
            role: "USER",
            isActive: true,
            accountStatus: "ACTIVE",
            emailVerifiedAt: authorizationNow,
            secondFactorMethod: "EMAIL"
          },
          select: { id: true }
        });
        await transaction.federatedIdentity.create({
          data: { userId: user.id, issuer: GOOGLE_OIDC_ISSUER, subjectHash }
        });
        await transaction.userProjectGrant.create({
          data: { userId: user.id, connectionId: connections[0].id, grantedByUserId: null }
        });
        await writeAuditLogInTransaction(transaction, {
          eventType: "ACCOUNT_CREATED",
          result: "SUCCESS",
          actorUserId: user.id,
          actorRole: "USER",
          resource: "account",
          message: "User account created through Google self-registration.",
          metadata: { emailRef: hashAuditEmail(email), provider: "google", connectionRef: hashOidcIdentifier(connections[0].id) }
        });
        await writeGoogleSelfRegistrationGrantAudit(transaction, user.id, connections[0].id);
        return user.id;
      }, { isolationLevel: "Serializable" });
    } catch (error) {
      if (attempt === 0 && isGoogleSignupTransactionConflict(error)) continue;
      throw new GoogleFederationError();
    }
  }
  throw new GoogleFederationError();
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
      // Re-read after the row locks: the wait can outlive the session.
      const checkedAt = input.now ?? new Date();
      if (!session || session.userId !== attempt.userId || !isGoogleLoginAccountEligible(session.user) ||
        attempt.expiresAt <= checkedAt || session.revokedAt || session.expiresAt <= checkedAt ||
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
      // Re-read after the row locks: the wait can outlive the session.
      const checkedAt = input.now ?? new Date();
      if (!session || session.userId !== input.userId || !isGoogleLoginAccountEligible(session.user) ||
        session.revokedAt || session.expiresAt <= checkedAt || !hasRecentGoogleLinkProof(session.createdAt, session.authenticationMethods, checkedAt)) {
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
  const reservation = await consumeRateLimitAttemptInTransaction(transaction, `google-oidc-start:${rateLimitSource(address)}`, now, 20);
  if (!reservation.allowed) throw new GoogleFederationError();
}

async function findGoogleFederatedLoginUserIdInTransaction(
  transaction: Prisma.TransactionClient,
  subjectHash: string
): Promise<string | null> {
  const identity = await transaction.federatedIdentity.findUnique({
    where: { issuer_subjectHash: { issuer: GOOGLE_OIDC_ISSUER, subjectHash } },
    select: { userId: true, user: { select: { role: true, isActive: true, accountStatus: true } } }
  });
  return identity && isGoogleLoginAccountEligible(identity.user) ? identity.userId : null;
}

function readGoogleSignupOidcContext(value: string): { uid: string; clientId: string } | null {
  if (!isSafePortalReturnTo(value)) return null;
  try {
    const returnTo = new URL(value, "https://portal.invalid");
    const match = /^\/interaction\/([A-Za-z0-9_-]{8,80})$/u.exec(returnTo.pathname);
    const clientIds = returnTo.searchParams.getAll("oidc_client_id");
    const clientId = clientIds[0];
    if (!match || clientIds.length !== 1 || !clientId || clientId.length > 256 || !/^[\x21-\x7e]+$/u.test(clientId)) return null;
    return { uid: match[1], clientId };
  } catch {
    return null;
  }
}

async function reserveGoogleSelfRegistrationRateLimit(
  address: string | undefined,
  now: Date
): Promise<void> {
  if (!isTrustedClientAddress(address)) {
    if (process.env.NODE_ENV === "production") throw new GoogleFederationError();
    return;
  }
  const reservation = await prisma.$transaction((transaction) =>
    consumeRateLimitAttemptInTransaction(
      transaction,
      `google-self-registration:${rateLimitSource(address)}`,
      now,
      GOOGLE_SELF_REGISTRATION_SOURCE_LIMIT
    ),
    { isolationLevel: "ReadCommitted" }
  );
  if (!reservation.allowed) throw new GoogleFederationError();
}

async function writeGoogleSelfRegistrationGrantAudit(
  transaction: Prisma.TransactionClient,
  userId: string,
  connectionId: string
): Promise<void> {
  await writeAuditLogInTransaction(transaction, {
    eventType: "PROJECT_ACCESS_GRANTED",
    result: "SUCCESS",
    actorUserId: userId,
    actorRole: "USER",
    resource: "project.access",
    message: "Project access granted through Google self-registration.",
    metadata: { connectionRef: hashOidcIdentifier(connectionId), source: "google-self-registration" }
  });
}

function isGoogleSignupTransactionConflict(error: unknown): boolean {
  if (typeof error !== "object" || error === null || !("code" in error)) return false;
  const prismaError = error as { code?: unknown; meta?: unknown };
  if (prismaError.code === "P2002" || prismaError.code === "P2034") return true;
  if (prismaError.code !== "P2010" || typeof prismaError.meta !== "object" || prismaError.meta === null || !("code" in prismaError.meta)) return false;
  return (prismaError.meta as { code?: unknown }).code === "40001";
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
