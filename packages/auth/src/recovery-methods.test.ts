import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { test } from "node:test";
import { prisma } from "@virki/database";
import type { Prisma } from "@virki/database";
import { canRetainMultiMethodRecoveryBrowser, finishRecoveryPasskeyAssertion, generateRecoveryPublicRequestId, getMultiMethodRecoveryState, hasIndependentAdministratorForRole, normalizeRecoveryPolicy, isRecoveryProofSatisfied, isRecoveryCapabilityAuthorized, sanitizeRecoveryComment, recoveryPasskeyBinding, recoveryTotpBinding, requireLiveRecoveryProofsInTransaction, recoveryReviewReady, restoreProvenMultiMethodRecoveryBrowser, startMultiMethodRecovery, startRecoveryPasskeyAssertion, verifyMultiMethodRecoveryEmail, verifyMultiMethodRecoveryTotp } from "./recovery-methods";
import { consumeApprovedAccountRecovery, hashEmailAddress, hashRecoveryRequestKey, hashSecurityCode } from "./security";
import { createRateLimitIdentifierHash } from "./rate-limit-config";

test("recovery-code policies require an explicitly USER-bound context", () => {
  const policy = { proofs: ["EMAIL", "RECOVERY_CODE"], adminReview: false };
  assert.equal(normalizeRecoveryPolicy(policy), null);
  assert.equal(normalizeRecoveryPolicy(policy, null), null);
  assert.deepEqual(normalizeRecoveryPolicy(policy, "USER"), policy);
  assert.equal(normalizeRecoveryPolicy(policy, "ADMIN"), null);
});

test("TOTP recovery checks the durable per-account quota as well as the request quota", async (context) => {
  const now = new Date();
  const userId = "totp-recovery-quota-owner";
  const email = "totp-recovery-quota@integration.invalid";
  const requestId = generateRecoveryPublicRequestId();
  const requestKey = randomBytes(24).toString("base64url");
  const browserToken = randomBytes(32).toString("base64url");
  const row = {
    id: requestId, userId, purpose: "RECOVERY", status: "PENDING", recoveryRole: "USER",
    recoveryProofs: ["EMAIL", "TOTP"], recoveryAdminReview: false,
    expiresAt: new Date(now.getTime() + 30 * 60_000),
    emailAddressHash: hashEmailAddress(email), requestKeyHash: hashRecoveryRequestKey(requestKey),
    recoveryBrowserHash: createHash("sha256").update("Virki recovery browser v1:").update(browserToken).digest("hex"),
    recoveryTotpVerifiedAt: null, recoveryPasskeyVerifiedAt: null, emailVerifiedAt: null,
    reviewedByUserId: null,
    user: { email, emailNormalized: email, role: "USER", isActive: true, accountStatus: "ACTIVE" }
  };
  const ownerHash = createRateLimitIdentifierHash(`account-recovery-totp-user:${userId}`);
  const requestHash = createRateLimitIdentifierHash(`account-recovery-totp:${requestId}`);
  const windowStartedAt = new Date(now.getTime() - 60_000);
  type RateLimitRow = { identifierHash: string; attempts: number; windowStartedAt: Date; blockedUntil: Date | null; expiresAt: Date };
  const rows = new Map<string, RateLimitRow>([[ownerHash, {
    identifierHash: ownerHash, attempts: 20, windowStartedAt,
    blockedUntil: new Date(windowStartedAt.getTime() + 15 * 60_000),
    expiresAt: new Date(now.getTime() + 24 * 60 * 60_000)
  }]]);
  const lookedUp: string[] = [];
  const tx = {
    $queryRaw: async () => [],
    loginRateLimit: {
      findUnique: async ({ where }: { where: { identifierHash: string } }) => {
        lookedUp.push(where.identifierHash);
        return rows.get(where.identifierHash) ?? null;
      },
      create: async ({ data }: { data: { identifierHash: string; attempts: number; windowStartedAt: Date; blockedUntil: Date | null; expiresAt: Date } }) => {
        rows.set(data.identifierHash, data);
        return data;
      },
      update: async ({ where, data }: { where: { identifierHash: string }; data: { attempts: number; windowStartedAt: Date; blockedUntil: Date | null; expiresAt: Date } }) => {
        const updated = { identifierHash: where.identifierHash, ...data };
        rows.set(where.identifierHash, updated);
        return updated;
      }
    },
    accountRecoveryRequest: { findUnique: async () => row }
  } as unknown as Prisma.TransactionClient;
  const originalNodeEnv = process.env.NODE_ENV;
  const originalRequestFind = Object.getOwnPropertyDescriptor(prisma.accountRecoveryRequest, "findUnique");
  const originalTransaction = Object.getOwnPropertyDescriptor(prisma, "$transaction");
  assert.ok(originalRequestFind && originalTransaction);
  process.env.NODE_ENV = "test";
  Object.defineProperty(prisma.accountRecoveryRequest, "findUnique", { ...originalRequestFind, value: async () => row });
  Object.defineProperty(prisma, "$transaction", {
    ...originalTransaction,
    value: async (operation: (transaction: Prisma.TransactionClient) => Promise<unknown>) => operation(tx)
  });
  context.after(() => {
    Object.defineProperty(prisma, "$transaction", originalTransaction);
    Object.defineProperty(prisma.accountRecoveryRequest, "findUnique", originalRequestFind);
    if (originalNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = originalNodeEnv;
  });

  await assert.rejects(verifyMultiMethodRecoveryTotp(requestId, requestKey, browserToken, "123456", "USER"));
  assert.deepEqual(lookedUp, [requestHash, createRateLimitIdentifierHash(`account-recovery-totp-user:${userId}:unknown`), ownerHash], "the request, source and account buckets are all checked for a bound recovery");
  assert.equal(rows.get(ownerHash)?.attempts, 20, "an exhausted durable account bucket remains at its cap");
  assert.equal(rows.get(requestHash)?.attempts, 1, "the existing request-level quota remains active");
});

test("modern recovery email proof expires while waiting for the User lock", async (context) => {
  const requestAt = new Date("2026-11-17T12:00:00.000Z");
  const expiresAt = new Date(requestAt.getTime() + 1_000);
  let afterLock = requestAt;
  let rateLimitReads = 0;
  const userId = "modern-recovery-expiry-owner";
  const email = "modern-recovery-expiry@integration.invalid";
  const requestId = generateRecoveryPublicRequestId();
  const requestKey = randomBytes(24).toString("base64url");
  const browserToken = randomBytes(32).toString("base64url");
  const code = "123456";
  const testEnv: NodeJS.ProcessEnv = { NODE_ENV: "test" };
  const row = {
    id: requestId, userId, purpose: "RECOVERY", status: "PENDING", recoveryRole: "USER",
    recoveryProofs: ["EMAIL"], recoveryAdminReview: false, expiresAt,
    emailAddressHash: hashEmailAddress(email), requestKeyHash: hashRecoveryRequestKey(requestKey),
    recoveryBrowserHash: createHash("sha256").update("Virki recovery browser v1:").update(browserToken).digest("hex"),
    emailChallengeHash: hashSecurityCode(code, testEnv), emailVerifiedAt: null,
    recoveryTotpVerifiedAt: null, recoveryPasskeyVerifiedAt: null, reviewedByUserId: null,
    user: { email, emailNormalized: email, role: "USER", isActive: true, accountStatus: "ACTIVE" }
  };
  const original = Object.getOwnPropertyDescriptor(prisma, "$transaction");
  assert.ok(original);
  const tx = {
    $queryRaw: async (strings: TemplateStringsArray) => {
      if (strings.join("").includes('FROM "User"')) {
        afterLock = new Date(expiresAt.getTime() + 1_000);
        return [{ id: userId }];
      }
      return [];
    },
    accountRecoveryRequest: { findUnique: async () => row },
    loginRateLimit: { findUnique: async () => { rateLimitReads++; return null; } }
  } as unknown as Prisma.TransactionClient;
  Object.defineProperty(prisma, "$transaction", {
    ...original, value: async (operation: (transaction: Prisma.TransactionClient) => Promise<unknown>) => operation(tx)
  });
  context.after(() => Object.defineProperty(prisma, "$transaction", original));

  await assert.rejects(verifyMultiMethodRecoveryEmail(requestId, requestKey, browserToken, code, "USER", () => afterLock));
  assert.equal(rateLimitReads, 0, "an expired browser-bound proof must be rejected before charging verification budgets");
});

test("recovery retention fails closed on revoked factor, but surfaces an indeterminate database read", async (context) => {
  const now = new Date();
  const email = "retention-indeterminate@integration.invalid";
  const existing = {
    requestId: generateRecoveryPublicRequestId(),
    requestKey: randomBytes(24).toString("base64url"),
    browserToken: randomBytes(32).toString("base64url")
  };
  const row = {
    id: existing.requestId, userId: "retention-indeterminate-user",
    purpose: "RECOVERY", status: "PENDING", recoveryRole: "USER",
    recoveryProofs: ["EMAIL", "TOTP"], recoveryAdminReview: false,
    expiresAt: new Date(now.getTime() + 30 * 60_000),
    emailAddressHash: hashEmailAddress(email),
    requestKeyHash: hashRecoveryRequestKey(existing.requestKey),
    recoveryBrowserHash: createHash("sha256").update("Virki recovery browser v1:")
      .update(existing.browserToken).digest("hex"),
    recoveryTotpVerifiedAt: now, recoveryPasskeyVerifiedAt: null,
    emailVerifiedAt: null, reviewedByUserId: null,
    recoveryTotpBindingHash: null, recoveryTotpUsedStep: 1,
    recoveryPasskeyCredentialId: null, recoveryPasskeyBindingHash: null,
    user: { email, emailNormalized: email, role: "USER", isActive: true, accountStatus: "ACTIVE" }
  };
  const outage = new Error("isolated simulated PostgreSQL read failure");
  let failRead = true;
  const tx = {
    accountRecoveryRequest: { findUnique: async () => row },
    totpFactor: { findUnique: async () => {
      if (failRead) throw outage;
      return null; // A definitively revoked factor must be denied, not retried.
    } },
    user: { findUnique: async () => ({ secondFactorMethod: "TOTP" }) }
  } as unknown as Prisma.TransactionClient;
  const original = Object.getOwnPropertyDescriptor(prisma, "$transaction");
  assert.ok(original);
  Object.defineProperty(prisma, "$transaction", {
    ...original, value: async (operation: (client: Prisma.TransactionClient) => Promise<unknown>) => operation(tx)
  });
  context.after(() => Object.defineProperty(prisma, "$transaction", original));
  const policy = { proofs: ["EMAIL" as const, "TOTP" as const], adminReview: false };
  await assert.rejects(canRetainMultiMethodRecoveryBrowser(existing, "USER", policy), (error: unknown) =>
    error === outage, "query failure must be indeterminate, not mistaken for invalid recovery");
  failRead = false;
  assert.equal(await canRetainMultiMethodRecoveryBrowser(existing, "USER", policy), false,
    "a definitively missing factor must fail closed");
});

test("non-discoverable recovery passkeys require the exact consumed code proof for this browser request", async (context) => {
  const now = new Date();
  const requestId = generateRecoveryPublicRequestId();
  const requestKey = randomBytes(24).toString("base64url");
  const browserToken = randomBytes(32).toString("base64url");
  const userId = "recovery-code-passkey-owner";
  const email = "recovery-code-passkey@integration.invalid";
  const codeId = "recovery-code-passkey-proof";
  const verifiedAt = new Date(now.getTime() - 1_000);
  const credentialId = Buffer.from("legacy-non-discoverable-credential").toString("base64url");
  const row = {
    id: requestId, userId, purpose: "RECOVERY", status: "PENDING", recoveryRole: "USER",
    recoveryProofs: ["PASSKEY", "RECOVERY_CODE"], recoveryAdminReview: false,
    expiresAt: new Date(now.getTime() + 30 * 60_000),
    emailAddressHash: hashEmailAddress(email), requestKeyHash: hashRecoveryRequestKey(requestKey),
    recoveryBrowserHash: createHash("sha256").update("Virki recovery browser v1:").update(browserToken).digest("hex"),
    emailVerifiedAt: null, recoveryTotpVerifiedAt: null, recoveryPasskeyVerifiedAt: null,
    recoveryCodeVerifiedAt: verifiedAt, recoveryCodeId: codeId, reviewedByUserId: null,
    user: { email, emailNormalized: email, role: "USER", isActive: true, accountStatus: "ACTIVE" }
  };
  let codeIsLive = false;
  let credentialListReads = 0;
  const requestFind = Object.getOwnPropertyDescriptor(prisma.accountRecoveryRequest, "findUnique");
  const codeFind = Object.getOwnPropertyDescriptor(prisma.recoveryCode, "findFirst");
  const credentialFind = Object.getOwnPropertyDescriptor(prisma.passkeyCredential, "findMany");
  const runTransaction = Object.getOwnPropertyDescriptor(prisma, "$transaction");
  assert.ok(requestFind && codeFind && credentialFind && runTransaction);
  const tx = {
    $queryRaw: async (strings: TemplateStringsArray) => strings.join("").includes('FROM "User"') ? [{ id: userId }] : [],
    loginRateLimit: { findUnique: async () => null, create: async () => ({}) },
    accountRecoveryRequest: { findUnique: async () => row },
    passkeyChallenge: { create: async () => ({}) }
  } as unknown as Prisma.TransactionClient;
  const envKeys = ["NODE_ENV", "VIRKI_PASSKEYS_ENABLED", "VIRKI_PASSKEYS_LOCAL_TESTING"] as const;
  const oldEnv = Object.fromEntries(envKeys.map(key => [key, process.env[key]]));
  process.env.NODE_ENV = "test";
  process.env.VIRKI_PASSKEYS_ENABLED = "true";
  process.env.VIRKI_PASSKEYS_LOCAL_TESTING = "true";
  Object.defineProperty(prisma.accountRecoveryRequest, "findUnique", { ...requestFind, value: async () => row });
  Object.defineProperty(prisma.recoveryCode, "findFirst", {
    ...codeFind,
    value: async ({ where }: { where: { id: string; userId: string; usedAt: Date } }) =>
      codeIsLive && where.id === codeId && where.userId === userId && where.usedAt.getTime() === verifiedAt.getTime()
        ? { id: codeId } : null
  });
  Object.defineProperty(prisma.passkeyCredential, "findMany", {
    ...credentialFind,
    value: async () => {
      credentialListReads++;
      return [{ credentialId, transports: [] }];
    }
  });
  Object.defineProperty(prisma, "$transaction", {
    ...runTransaction, value: async (operation: (transaction: Prisma.TransactionClient) => Promise<unknown>) => operation(tx)
  });
  context.after(() => {
    Object.defineProperty(prisma, "$transaction", runTransaction);
    Object.defineProperty(prisma.passkeyCredential, "findMany", credentialFind);
    Object.defineProperty(prisma.recoveryCode, "findFirst", codeFind);
    Object.defineProperty(prisma.accountRecoveryRequest, "findUnique", requestFind);
    for (const key of envKeys) {
      if (oldEnv[key] === undefined) delete process.env[key];
      else process.env[key] = oldEnv[key];
    }
  });

  const withoutLiveCode = await startRecoveryPasskeyAssertion(requestId, requestKey, browserToken, "USER", "localhost");
  assert.equal(withoutLiveCode.allowCredentials, undefined, "a missing consumed-code row must not reveal enrolled credential IDs");
  assert.equal(credentialListReads, 0);

  codeIsLive = true;
  const withLiveCode = await startRecoveryPasskeyAssertion(requestId, requestKey, browserToken, "USER", "localhost");
  assert.deepEqual(withLiveCode.allowCredentials?.map(credential => credential.id), [credentialId],
    "the exact request-bound recovery code is the second owner proof for a non-discoverable passkey");
  assert.equal(credentialListReads, 1);

  const otherBrowser = await startRecoveryPasskeyAssertion(requestId, requestKey, randomBytes(32).toString("base64url"), "USER", "localhost");
  assert.equal(otherBrowser.allowCredentials, undefined, "the original browser capability is still required");
  assert.equal(credentialListReads, 1, "a different browser must not trigger credential enumeration");
});

test("pending EMAIL_ADMIN recovery restores only after email proof and preserves the pending approval state", async (context) => {
  const now = new Date();
  const requestId = generateRecoveryPublicRequestId();
  const requestKey = randomBytes(24).toString("base64url");
  const browserToken = randomBytes(32).toString("base64url");
  const email = "email-admin-resume@integration.invalid";
  const verifiedAt = new Date(now.getTime() - 1_000);
  const row = {
    id: requestId, userId: "email-admin-resume-owner", purpose: "RECOVERY", status: "PENDING", recoveryRole: "USER",
    recoveryProofs: ["EMAIL"], recoveryAdminReview: true,
    expiresAt: new Date(now.getTime() + 30 * 60_000),
    emailAddressHash: hashEmailAddress(email), requestKeyHash: hashRecoveryRequestKey(requestKey),
    recoveryBrowserHash: createHash("sha256").update("Virki recovery browser v1:").update(browserToken).digest("hex"),
    emailVerifiedAt: verifiedAt as Date | null, recoveryTotpVerifiedAt: null, recoveryPasskeyVerifiedAt: null,
    recoveryCodeVerifiedAt: null, recoveryCodeId: null, reviewedByUserId: null,
    recoveryTotpBindingHash: null, recoveryTotpUsedStep: null,
    recoveryPasskeyCredentialId: null, recoveryPasskeyBindingHash: null,
    user: { email, emailNormalized: email, role: "USER", isActive: true, accountStatus: "ACTIVE" }
  };
  const candidate = { id: requestId, recoveryProofs: ["EMAIL"], recoveryAdminReview: true, expiresAt: row.expiresAt };
  const requestFindFirst = Object.getOwnPropertyDescriptor(prisma.accountRecoveryRequest, "findFirst");
  const requestFindUnique = Object.getOwnPropertyDescriptor(prisma.accountRecoveryRequest, "findUnique");
  const runTransaction = Object.getOwnPropertyDescriptor(prisma, "$transaction");
  assert.ok(requestFindFirst && requestFindUnique && runTransaction);
  const tx = { accountRecoveryRequest: { findUnique: async () => row } } as unknown as Prisma.TransactionClient;
  Object.defineProperty(prisma.accountRecoveryRequest, "findFirst", { ...requestFindFirst, value: async () => candidate });
  Object.defineProperty(prisma.accountRecoveryRequest, "findUnique", { ...requestFindUnique, value: async () => row });
  Object.defineProperty(prisma, "$transaction", {
    ...runTransaction, value: async (operation: (transaction: Prisma.TransactionClient) => Promise<unknown>) => operation(tx)
  });
  context.after(() => {
    Object.defineProperty(prisma, "$transaction", runTransaction);
    Object.defineProperty(prisma.accountRecoveryRequest, "findUnique", requestFindUnique);
    Object.defineProperty(prisma.accountRecoveryRequest, "findFirst", requestFindFirst);
  });

  const restored = await restoreProvenMultiMethodRecoveryBrowser(requestKey, browserToken, "USER");
  assert.deepEqual(restored, { requestId, policy: { proofs: ["EMAIL"], adminReview: true }, expiresAt: row.expiresAt },
    "the verified original mailbox proof restores EMAIL_ADMIN before independent approval without a URL ID");
  assert.equal(row.status, "PENDING");
  assert.equal(row.reviewedByUserId, null, "restoration cannot imply ADMIN approval");
  row.emailVerifiedAt = null;
  assert.equal(await restoreProvenMultiMethodRecoveryBrowser(requestKey, browserToken, "USER"), null,
    "unverified email alone cannot restore a pending EMAIL_ADMIN request");
});

test("a consumed legacy USER recovery code resumes only after revalidating it and adding independent ADMIN review", async (context) => {
  const now = new Date();
  const expiresAt = new Date(now.getTime() + 20 * 60_000);
  const verifiedAt = new Date(now.getTime() - 1_000);
  const userId = "legacy-code-resume-owner";
  const requestId = generateRecoveryPublicRequestId();
  const requestKey = randomBytes(24).toString("base64url");
  const browserToken = randomBytes(32).toString("base64url");
  const codeId = "legacy-consumed-code";
  const email = "legacy-code-resume@integration.invalid";
  let reviewerCredentials: Array<{ status: string; revokedAt: Date | null }> = [
    { status: "NOT_CONFIGURED", revokedAt: null },
    { status: "REVOKED", revokedAt: new Date(now.getTime() - 1_000) }
  ];
  const activeAdminCount = 2;
  const eligibleReviewerCount = (where: { administrativeCredential?: { is?: { status?: string; revokedAt?: Date | null } } }) => {
    const requiredCredential = where.administrativeCredential?.is;
    return requiredCredential
      ? reviewerCredentials.filter(credential =>
        credential.status === requiredCredential.status && credential.revokedAt === requiredCredential.revokedAt).length
      : activeAdminCount;
  };
  const row = {
    id: requestId, userId, purpose: "RECOVERY", status: "APPROVED", recoveryRole: "USER" as string,
    recoveryProofs: ["RECOVERY_CODE"], recoveryAdminReview: false,
    expiresAt, emailAddressHash: hashEmailAddress(email),
    requestKeyHash: hashRecoveryRequestKey(requestKey),
    recoveryBrowserHash: createHash("sha256").update("Virki recovery browser v1:").update(browserToken).digest("hex"),
    emailVerifiedAt: null, recoveryTotpVerifiedAt: null, recoveryPasskeyVerifiedAt: null,
    recoveryCodeVerifiedAt: verifiedAt, recoveryCodeId: codeId, reviewedByUserId: null as string | null,
    approvedAt: verifiedAt, recoveryNewEmail: null, recoveryNewEmailChallengeHash: null,
    recoveryNewEmailExpiresAt: null, recoveryNewEmailVerifiedAt: null,
    recoveryTotpBindingHash: null, recoveryTotpUsedStep: null,
    recoveryPasskeyCredentialId: null, recoveryPasskeyBindingHash: null,
    user: { email, emailNormalized: email, role: "USER" as string, isActive: true, accountStatus: "ACTIVE" }
  };
  const originalFindFirst = Object.getOwnPropertyDescriptor(prisma.accountRecoveryRequest, "findFirst");
  const originalTransaction = Object.getOwnPropertyDescriptor(prisma, "$transaction");
  const originalUserCount = Object.getOwnPropertyDescriptor(prisma.user, "count");
  assert.ok(originalFindFirst && originalTransaction && originalUserCount);
  Object.defineProperty(prisma.user, "count", {
    ...originalUserCount,
    value: async ({ where }: { where: { administrativeCredential?: { is?: { status?: string; revokedAt?: Date | null } } } }) => eligibleReviewerCount(where)
  });
  Object.defineProperty(prisma.accountRecoveryRequest, "findFirst", {
    ...originalFindFirst,
    value: async () => ({
      id: row.id, status: row.status, recoveryRole: row.recoveryRole,
      recoveryProofs: row.recoveryProofs, recoveryAdminReview: row.recoveryAdminReview, expiresAt: row.expiresAt
    })
  });
  const tx = {
    $queryRaw: async (strings: TemplateStringsArray) => strings.join("").includes('FROM "User"')
      ? [{ id: userId }]
      : strings.join("").includes('FROM "AccountRecoveryRequest"') ? [{ id: requestId }] : [],
    accountRecoveryRequest: {
      findUnique: async ({ where }: { where: { id: string } }) => where.id === requestId ? row : null,
      updateMany: async ({ where, data }: { where: { id: string; status?: string; recoveryAdminReview?: boolean }; data: Record<string, unknown> }) => {
        if (where.id !== requestId || (where.status && where.status !== row.status) ||
            (where.recoveryAdminReview !== undefined && where.recoveryAdminReview !== row.recoveryAdminReview)) return { count: 0 };
        Object.assign(row, data);
        return { count: 1 };
      }
    },
    recoveryCode: { findFirst: async ({ where }: { where: { id: string; userId: string; usedAt: Date } }) =>
      where.id === codeId && where.userId === userId && where.usedAt.getTime() === verifiedAt.getTime() ? { id: codeId } : null },
    user: { count: async ({ where }: { where: { administrativeCredential?: { is?: { status?: string; revokedAt?: Date | null } } } }) => eligibleReviewerCount(where) }
  } as unknown as Prisma.TransactionClient;
  Object.defineProperty(prisma, "$transaction", {
    ...originalTransaction,
    value: async (operation: (transaction: Prisma.TransactionClient) => Promise<unknown>) => operation(tx)
  });
  context.after(() => {
    Object.defineProperty(prisma, "$transaction", originalTransaction);
    Object.defineProperty(prisma.user, "count", originalUserCount);
    Object.defineProperty(prisma.accountRecoveryRequest, "findFirst", originalFindFirst);
  });

  assert.equal(await hasIndependentAdministratorForRole("USER"), false,
    "active ADMIN accounts without active credentials cannot review USER recovery");
  assert.equal(await hasIndependentAdministratorForRole("ADMIN"), false,
    "active ADMIN accounts without active credentials cannot review ADMIN recovery");
  const restored = await restoreProvenMultiMethodRecoveryBrowser(requestKey, browserToken, "USER", now);
  assert.equal(restored, null, "legacy code recovery must not transition when all distinct ADMINs lack active credentials");
  assert.equal(row.status, "APPROVED", "an unavailable reviewer must not downgrade the existing legacy request");
  assert.equal(row.recoveryAdminReview, false, "unavailable reviewers must not create an impossible approval wait");
  reviewerCredentials = [{ status: "ACTIVE", revokedAt: null }];
  assert.equal(await hasIndependentAdministratorForRole("USER"), true);
  assert.equal(await hasIndependentAdministratorForRole("ADMIN"), true);
  reviewerCredentials = [{ status: "ACTIVE", revokedAt: null }];
  const transition = await restoreProvenMultiMethodRecoveryBrowser(requestKey, browserToken, "USER", now);
  assert.deepEqual(transition, {
    requestId, policy: { proofs: ["RECOVERY_CODE"], adminReview: true }, expiresAt
  });
  assert.equal(row.status, "PENDING", "a formerly approved one-code request must return to independent review");
  assert.equal(row.approvedAt, null);
  assert.equal(row.recoveryProofs[0], "RECOVERY_CODE");
  assert.equal(row.recoveryCodeId, codeId);
  assert.equal(row.recoveryCodeVerifiedAt, verifiedAt, "the consumed code proof is preserved and is never requested again");
  assert.equal(isRecoveryCapabilityAuthorized(row, requestKey, browserToken, "USER"), false,
    "the consumed recovery code cannot authorize completion before the second method");
  assert.equal(recoveryReviewReady(row, "USER"), true, "the consumed code can enter independent ADMIN review");
  row.reviewedByUserId = "different-active-admin";
  assert.equal(isRecoveryCapabilityAuthorized(row, requestKey, browserToken, "USER"), true,
    "the original code and fresh independent ADMIN approval satisfy the transitioned policy");
  row.status = "APPROVED";
  row.recoveryAdminReview = false;
  row.reviewedByUserId = null;
  row.approvedAt = verifiedAt;
  row.recoveryCodeVerifiedAt = new Date(verifiedAt.getTime() + 1);
  assert.equal(await restoreProvenMultiMethodRecoveryBrowser(requestKey, browserToken, "USER", now), null,
    "a legacy request cannot transition when its consumed code timestamp no longer matches the code record");
  assert.equal(row.status, "APPROVED");
  assert.equal(row.recoveryAdminReview, false, "failed proof revalidation must not mutate the legacy request");
  row.recoveryRole = "USER";
  row.user.role = "USER";
  row.status = "APPROVED";
  row.recoveryProofs = ["RECOVERY_CODE"];
  row.recoveryAdminReview = false;
  row.recoveryCodeVerifiedAt = verifiedAt;
  row.recoveryCodeId = codeId;
  row.approvedAt = verifiedAt;
  row.reviewedByUserId = null;
  reviewerCredentials = [];
  assert.equal(await restoreProvenMultiMethodRecoveryBrowser(requestKey, browserToken, "USER", now), null,
    "without an eligible ADMIN, restoration must request a new valid pair instead of waiting for impossible approval");
  assert.equal(row.status, "APPROVED", "an unavailable reviewer must not downgrade an approved legacy request");
  assert.equal(row.recoveryAdminReview, false, "an unavailable reviewer must not create an approval wait");
  assert.deepEqual(row.recoveryProofs, ["RECOVERY_CODE"], "the consumed proof remains recorded when no reviewer exists");
  assert.equal(row.recoveryCodeVerifiedAt, verifiedAt);
  assert.equal(row.recoveryCodeId, codeId);
  reviewerCredentials = [{ status: "ACTIVE", revokedAt: null }];
  row.recoveryRole = "ADMIN";
  row.user.role = "ADMIN";
  assert.equal(recoveryReviewReady(row, "ADMIN"), false, "ADMIN recovery never treats a recovery code as a proof");
  assert.equal(isRecoveryCapabilityAuthorized(row, requestKey, browserToken, "ADMIN"), false);
  assert.equal(await restoreProvenMultiMethodRecoveryBrowser(requestKey, browserToken, "ADMIN", now), null,
    "a consumed code cannot restore an ADMIN recovery request");
});

test("ADMIN recovery availability uses active accounts when an uncredentialed owner has one eligible reviewer", async (context) => {
  let activeAdminCount = 2;
  let eligibleReviewerCount = 0;
  const countQueries: Array<Record<string, unknown>> = [];
  const originalUserCount = Object.getOwnPropertyDescriptor(prisma.user, "count");
  assert.ok(originalUserCount);
  Object.defineProperty(prisma.user, "count", {
    ...originalUserCount,
    value: async ({ where }: { where: Record<string, unknown> }) => {
      countQueries.push(where);
      return Object.hasOwn(where, "administrativeCredential") ? eligibleReviewerCount : activeAdminCount;
    }
  });
  context.after(() => Object.defineProperty(prisma.user, "count", originalUserCount));

  assert.equal(await hasIndependentAdministratorForRole("ADMIN"), false,
    "ADMIN recovery must not offer independent approval when no active reviewer credential exists");
  assert.equal(await hasIndependentAdministratorForRole("USER"), false,
    "USER recovery must not offer independent approval when no active reviewer credential exists");
  assert.deepEqual(countQueries[0], { role: "ADMIN", accountStatus: "ACTIVE", isActive: true },
    "anonymous availability must count active ADMIN accounts globally");
  assert.deepEqual(countQueries[1], {
    role: "ADMIN", accountStatus: "ACTIVE", isActive: true,
    administrativeCredential: { is: { status: "ACTIVE", revokedAt: null } }
  }, "eligible reviewer availability must use a global active-credential count without email lookup");

  eligibleReviewerCount = 1;
  assert.equal(await hasIndependentAdministratorForRole("ADMIN"), true,
    "two active ADMIN accounts and one eligible reviewer allow ADMIN approval without enumerating the owner");
  assert.equal(await hasIndependentAdministratorForRole("USER"), true,
    "one eligible reviewer allows USER approval");

  activeAdminCount = 1;
  assert.equal(await hasIndependentAdministratorForRole("ADMIN"), false,
    "ADMIN recovery still needs two active ADMIN accounts");
  assert.equal(await hasIndependentAdministratorForRole("USER"), true,
    "one active ADMIN account can potentially review a USER recovery");
  activeAdminCount = 0;
  assert.equal(await hasIndependentAdministratorForRole("USER"), false);
});

test("damaged intent is reconstructed only from the original browser pair and live enrolled proof", async (context) => {
  const now = new Date();
  const email = "restore-intent@integration.invalid";
  const requestId = generateRecoveryPublicRequestId();
  const requestKey = randomBytes(24).toString("base64url");
  const browserToken = randomBytes(32).toString("base64url");
  const expiry = new Date(now.getTime() + 20 * 60_000);
  const factor = {
    id: "restore-intent-factor", status: "ACTIVE", secretCiphertext: "encrypted-test-secret",
    keyVersion: 1, confirmedAt: now, lastUsedStep: 100
  };
  const row = {
    id: requestId, userId: "restore-intent-owner", purpose: "RECOVERY", status: "PENDING",
    recoveryRole: "USER", recoveryProofs: ["EMAIL", "TOTP"], recoveryAdminReview: false,
    expiresAt: expiry, emailAddressHash: hashEmailAddress(email),
    requestKeyHash: hashRecoveryRequestKey(requestKey),
    recoveryBrowserHash: createHash("sha256").update("Virki recovery browser v1:").update(browserToken).digest("hex"),
    recoveryTotpVerifiedAt: now as Date | null, recoveryTotpBindingHash: recoveryTotpBinding(factor),
    recoveryTotpUsedStep: 100, recoveryPasskeyVerifiedAt: null, recoveryPasskeyCredentialId: null,
    recoveryPasskeyBindingHash: null, emailVerifiedAt: null, reviewedByUserId: null,
    user: { email, emailNormalized: email, role: "USER", isActive: true, accountStatus: "ACTIVE" }
  };
  const originalFind = Object.getOwnPropertyDescriptor(prisma.accountRecoveryRequest, "findFirst");
  const originalTransaction = Object.getOwnPropertyDescriptor(prisma, "$transaction");
  assert.ok(originalFind && originalTransaction);
  let readFailure: Error | null = null;
  Object.defineProperty(prisma.accountRecoveryRequest, "findFirst", {
    ...originalFind,
    value: async ({ where }: { where: {
      requestKeyHash: string; recoveryBrowserHash: string; recoveryRole: string;
      purpose: string; status: { in: string[] }; expiresAt: { gt: Date };
    } }) => {
      if (readFailure) throw readFailure;
      return where.requestKeyHash === row.requestKeyHash &&
        where.recoveryBrowserHash === row.recoveryBrowserHash && where.recoveryRole === row.recoveryRole &&
        where.purpose === row.purpose && where.status.in.includes(row.status) &&
        row.expiresAt > where.expiresAt.gt ? row : null;
    }
  });
  const tx = {
    accountRecoveryRequest: { findUnique: async ({ where }: { where: { id: string } }) =>
      where.id === row.id ? row : null },
    totpFactor: { findUnique: async () => factor },
    user: { findUnique: async () => ({ secondFactorMethod: "TOTP" }) }
  } as unknown as Prisma.TransactionClient;
  Object.defineProperty(prisma, "$transaction", {
    ...originalTransaction, value: async (operation: (client: Prisma.TransactionClient) => Promise<unknown>) => operation(tx)
  });
  context.after(() => {
    Object.defineProperty(prisma, "$transaction", originalTransaction);
    Object.defineProperty(prisma.accountRecoveryRequest, "findFirst", originalFind);
  });
  assert.deepEqual(await restoreProvenMultiMethodRecoveryBrowser(requestKey, browserToken, "USER", now), {
    requestId, policy: { proofs: ["EMAIL", "TOTP"], adminReview: false }, expiresAt: expiry
  });
  assert.equal(await restoreProvenMultiMethodRecoveryBrowser(randomBytes(24).toString("base64url"), browserToken, "USER", now), null);
  assert.equal(await restoreProvenMultiMethodRecoveryBrowser(requestKey, randomBytes(32).toString("base64url"), "USER", now), null);
  assert.equal(await restoreProvenMultiMethodRecoveryBrowser(requestKey, browserToken, "ADMIN", now), null);
  assert.equal(await restoreProvenMultiMethodRecoveryBrowser(requestKey, browserToken, "USER", new Date(expiry.getTime() + 1)), null);
  row.recoveryTotpVerifiedAt = null;
  assert.equal(await restoreProvenMultiMethodRecoveryBrowser(requestKey, browserToken, "USER", now), null,
    "an unproven bearer pair must not disclose an account recovery ID");
  row.recoveryTotpVerifiedAt = now;
  factor.status = "REVOKED";
  assert.equal(await restoreProvenMultiMethodRecoveryBrowser(requestKey, browserToken, "USER", now), null,
    "a revoked independent factor must not restore a live recovery hint");
  factor.status = "ACTIVE";
  row.user.isActive = false;
  assert.equal(await restoreProvenMultiMethodRecoveryBrowser(requestKey, browserToken, "USER", now), null,
    "a suspended owner must not retain the old recovery");
  row.user.isActive = true;
  const outage = new Error("simulated PostgreSQL failure during capability lookup");
  readFailure = outage;
  await assert.rejects(restoreProvenMultiMethodRecoveryBrowser(requestKey, browserToken, "USER", now),
    (error: unknown) => error === outage, "indeterminate backend failure must remain an error");
});

test("public recovery request IDs use a cryptographic, database-compatible format", () => {
  const samples = Array.from({ length: 128 }, () => generateRecoveryPublicRequestId());
  assert.equal(new Set(samples).size, samples.length);
  for (const id of samples) {
    // Same pattern accepted by security.ts:isDatabaseId when consuming the request.
    assert.match(id, /^[A-Za-z0-9_-]{43}$/u);
    assert.match(id, /^[A-Za-z0-9_-]{8,64}$/u);
  }
});

test("existing and nonexistent recovery IDs have identical public formats and unproven GET state", async (context) => {
  const knownEmail = "known-recovery-id@integration.invalid";
  const user = { id: "recovery-public-id-user", email: knownEmail, emailNormalized: knownEmail, displayName: "Test", role: "USER", isActive: true, accountStatus: "ACTIVE" };
  const policy = { proofs: ["PASSKEY", "TOTP"] as ("PASSKEY" | "TOTP")[], adminReview: false };
  const now = new Date();
  const captured: Array<Record<string, unknown>> = [];
  let saved: Record<string, unknown> | null = null;
  let secondFactorMethod = "TOTP";
  const totpFactor: { status: string; confirmedAt: Date | null } = { status: "ACTIVE", confirmedAt: now };
  const transaction = {
    $queryRaw: async (literals: TemplateStringsArray) => literals.join("").includes('FROM "User"') ? [{ id: user.id }] : [],
    passkeyCredential: { count: async () => 1 },
    user: { findUnique: async () => ({ ...user, secondFactorMethod }) },
    totpFactor: { findUnique: async () => totpFactor },
    loginRateLimit: { findUnique: async () => null, create: async () => ({}) },
    accountRecoveryRequest: {
      findFirst: async () => null,
      findMany: async () => [],
      create: async ({ data }: { data: Record<string, unknown> }) => {
        captured.push(data);
        saved = {
          ...data, status: "PENDING", reviewedByUserId: null, emailVerifiedAt: null,
          recoveryTotpVerifiedAt: null, recoveryPasskeyVerifiedAt: null, user
        };
        return { id: data.id };
      }
    },
    auditLog: { create: async () => ({}) }
  } as unknown as Prisma.TransactionClient;
  const userFind = Object.getOwnPropertyDescriptor(prisma.user, "findUnique");
  const requestFind = Object.getOwnPropertyDescriptor(prisma.accountRecoveryRequest, "findUnique");
  const runTransaction = Object.getOwnPropertyDescriptor(prisma, "$transaction");
  assert.ok(userFind && requestFind && runTransaction);
  const oldNodeEnv = process.env.NODE_ENV;
  const oldPasskeyFlag = process.env.VIRKI_PASSKEYS_ENABLED;
  const oldPortalHostname = process.env.VIRKI_PORTAL_HOSTNAME;
  const oldHubHostname = process.env.VIRKI_HUB_HOSTNAME;
  process.env.NODE_ENV = "test";
  process.env.VIRKI_PASSKEYS_ENABLED = "true";
  process.env.VIRKI_PORTAL_HOSTNAME = "portal.example.test";
  process.env.VIRKI_HUB_HOSTNAME = "hub.example.test";
  Object.defineProperty(prisma.user, "findUnique", {
    ...userFind, value: async ({ where }: { where: { emailNormalized: string } }) => where.emailNormalized === knownEmail ? user : null
  });
  Object.defineProperty(prisma.accountRecoveryRequest, "findUnique", {
    ...requestFind, value: async ({ where }: { where: { id: string } }) => saved && saved.id === where.id ? saved : null
  });
  Object.defineProperty(prisma, "$transaction", {
    ...runTransaction, value: async (operation: (tx: Prisma.TransactionClient) => Promise<unknown>) => operation(transaction)
  });
  context.after(() => {
    Object.defineProperty(prisma, "$transaction", runTransaction);
    Object.defineProperty(prisma.accountRecoveryRequest, "findUnique", requestFind);
    Object.defineProperty(prisma.user, "findUnique", userFind);
    if (oldNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = oldNodeEnv;
    if (oldPasskeyFlag === undefined) delete process.env.VIRKI_PASSKEYS_ENABLED;
    else process.env.VIRKI_PASSKEYS_ENABLED = oldPasskeyFlag;
    if (oldPortalHostname === undefined) delete process.env.VIRKI_PORTAL_HOSTNAME;
    else process.env.VIRKI_PORTAL_HOSTNAME = oldPortalHostname;
    if (oldHubHostname === undefined) delete process.env.VIRKI_HUB_HOSTNAME;
    else process.env.VIRKI_HUB_HOSTNAME = oldHubHostname;
  });
  const real = await startMultiMethodRecovery(knownEmail, "USER", policy, "pt-BR", now);
  const fake = await startMultiMethodRecovery("absent-recovery-id@integration.invalid", "USER", policy, "pt-BR", now);
  assert.equal(captured.length, 1);
  assert.equal(captured[0]?.id, real.requestId, "real row MUST persist the public random ID, bypassing Prisma's CUID default");
  assert.match(real.requestId, /^[A-Za-z0-9_-]{43}$/u);
  assert.match(fake.requestId, /^[A-Za-z0-9_-]{43}$/u);
  assert.equal(real.requestId.length, fake.requestId.length);
  assert.notEqual(real.requestId, fake.requestId);
  assert.deepEqual(
    await getMultiMethodRecoveryState(real.requestId, real.requestKey, real.browserToken, "USER", policy, now),
    await getMultiMethodRecoveryState(fake.requestId, fake.requestKey, fake.browserToken, "USER", policy, now)
  );
  process.env.VIRKI_PASSKEYS_ENABLED = "false";
  const disabled = await startMultiMethodRecovery(knownEmail, "USER", policy, "pt-BR", now);
  assert.equal(captured.length, 1, "forged disabled PASSKEY method must not persist a request");
  assert.match(disabled.requestId, /^[A-Za-z0-9_-]{43}$/u);
  assert.deepEqual(
    await getMultiMethodRecoveryState(real.requestId, real.requestKey, real.browserToken, "USER", policy, now),
    await getMultiMethodRecoveryState(disabled.requestId, disabled.requestKey, disabled.browserToken, "USER", policy, now)
  );
  await assert.rejects(startRecoveryPasskeyAssertion(real.requestId, real.requestKey, real.browserToken, "USER"));
  await assert.rejects(finishRecoveryPasskeyAssertion(real.requestId, real.requestKey, real.browserToken, {} as never, "USER"));
  saved = { ...saved!, status: "APPROVED", recoveryPasskeyVerifiedAt: now, recoveryTotpVerifiedAt: now };
  await assert.rejects(consumeApprovedAccountRecovery(real.requestId, real.requestKey, "valid-new-recovery-password", now, "USER", real.browserToken),
    /Security mutation rejected/u, "a flag revoked after proof must prevent password reset");
  process.env.VIRKI_PASSKEYS_ENABLED = "true";
  totpFactor.status = "REVOKED";
  const revoked = await startMultiMethodRecovery(knownEmail, "USER", policy, "pt-BR", now);
  assert.equal(captured.length, 1, "revoked TOTP must not mint a real recovery request");
  totpFactor.status = "ACTIVE";
  secondFactorMethod = "EMAIL";
  const unselected = await startMultiMethodRecovery(knownEmail, "USER", policy, "pt-BR", now);
  assert.equal(captured.length, 1, "an ACTIVE factor not selected for account MFA must be ineligible");
  secondFactorMethod = "TOTP";
  totpFactor.confirmedAt = null;
  const unconfirmed = await startMultiMethodRecovery(knownEmail, "USER", policy, "pt-BR", now);
  assert.equal(captured.length, 1, "unconfirmed TOTP must not mint a real recovery request");
  for (const state of [revoked, unselected, unconfirmed]) {
    assert.match(state.requestId, /^[A-Za-z0-9_-]{43}$/u, "ineligible enrollments retain synthetic request format");
  }
});

test("recovery methods require exactly two distinct proofs or one proof plus independent ADMIN approval", () => {
  assert.deepEqual(normalizeRecoveryPolicy({ proofs: ["PASSKEY", "TOTP"], adminReview: false }), { proofs: ["PASSKEY", "TOTP"], adminReview: false });
  assert.deepEqual(normalizeRecoveryPolicy({ proofs: ["TOTP", "EMAIL"], adminReview: false }), { proofs: ["EMAIL", "TOTP"], adminReview: false });
  assert.deepEqual(normalizeRecoveryPolicy({ proofs: ["PASSKEY", "EMAIL"], adminReview: false }), { proofs: ["EMAIL", "PASSKEY"], adminReview: false });
  assert.deepEqual(normalizeRecoveryPolicy({ proofs: ["EMAIL", "RECOVERY_CODE"], adminReview: false }, "USER"), { proofs: ["EMAIL", "RECOVERY_CODE"], adminReview: false });
  assert.equal(normalizeRecoveryPolicy({ proofs: ["PASSKEY", "EMAIL", "TOTP"], adminReview: false }), null, "an undocumented three-factor combination must not be accepted through the backend");
  for (const proof of ["EMAIL", "PASSKEY", "TOTP", "RECOVERY_CODE"]) {
    const expectedRole = proof === "RECOVERY_CODE" ? "USER" : undefined;
    assert.deepEqual(normalizeRecoveryPolicy({ proofs: [proof], adminReview: true }, expectedRole), { proofs: [proof], adminReview: true });
  }
  for (const policy of [
    { proofs: ["EMAIL"], adminReview: false },
    { proofs: ["TOTP"], adminReview: false },
    { proofs: ["RECOVERY_CODE"], adminReview: false },
    { proofs: ["PASSKEY", "TOTP"], adminReview: true },
    { proofs: ["EMAIL", "EMAIL"], adminReview: false },
    { proofs: ["EMAIL", "PASSWORD"], adminReview: false },
    { proofs: [], adminReview: true },
    { proofs: ["PASSKEY", "TOTP", "EMAIL", "EMAIL"], adminReview: false },
  ]) assert.equal(normalizeRecoveryPolicy(policy), null);
  assert.equal(normalizeRecoveryPolicy({ proofs: ["RECOVERY_CODE"], adminReview: true }, "ADMIN"), null);
  assert.deepEqual(normalizeRecoveryPolicy({ proofs: ["RECOVERY_CODE"], adminReview: true }, "USER"),
    { proofs: ["RECOVERY_CODE"], adminReview: true });
});

test("recovery policy accepts exactly two distinct methods, counting independent ADMIN approval", () => {
  const pairs: Array<{ proofs: Array<"EMAIL" | "PASSKEY" | "TOTP" | "RECOVERY_CODE">; adminReview: boolean }> = [
    { proofs: ["EMAIL", "PASSKEY"], adminReview: false },
    { proofs: ["EMAIL", "TOTP"], adminReview: false },
    { proofs: ["PASSKEY", "TOTP"], adminReview: false },
    { proofs: ["EMAIL", "RECOVERY_CODE"], adminReview: false },
    { proofs: ["PASSKEY", "RECOVERY_CODE"], adminReview: false },
    { proofs: ["TOTP", "RECOVERY_CODE"], adminReview: false },
    { proofs: ["EMAIL"], adminReview: true },
    { proofs: ["PASSKEY"], adminReview: true },
    { proofs: ["TOTP"], adminReview: true },
    { proofs: ["RECOVERY_CODE"], adminReview: true }
  ];
  const at = new Date();
  for (const pair of pairs) {
    const expectedRole = pair.proofs.includes("RECOVERY_CODE") ? "USER" : undefined;
    assert.deepEqual(normalizeRecoveryPolicy(pair, expectedRole), { proofs: [...pair.proofs].sort(), adminReview: pair.adminReview });
    assert.equal(isRecoveryProofSatisfied(pair.proofs, pair.adminReview, {
      emailVerifiedAt: pair.proofs.includes("EMAIL") ? at : null,
      recoveryPasskeyVerifiedAt: pair.proofs.includes("PASSKEY") ? at : null,
      recoveryTotpVerifiedAt: pair.proofs.includes("TOTP") ? at : null,
      recoveryCodeVerifiedAt: pair.proofs.includes("RECOVERY_CODE") ? at : null,
      reviewedByUserId: pair.adminReview ? "independent-reviewer" : null
    }, expectedRole), true, `the server completion gate must accept ${pair.proofs.join("+")}${pair.adminReview ? "+ADMIN_REVIEW" : ""}`);
  }
  for (const policy of [
    { proofs: ["EMAIL"], adminReview: false },
    { proofs: ["RECOVERY_CODE"], adminReview: false },
    { proofs: ["EMAIL", "TOTP", "PASSKEY"], adminReview: false },
    { proofs: ["EMAIL", "TOTP"], adminReview: true }
  ]) assert.equal(normalizeRecoveryPolicy(policy), null);
});

test("ADMIN account recovery rejects code proofs at request and GET-state boundaries", async (context) => {
  const now = new Date();
  const requestId = generateRecoveryPublicRequestId();
  const requestKey = randomBytes(24).toString("base64url");
  const browserToken = randomBytes(32).toString("base64url");
  const email = "admin-code-recovery@integration.invalid";
  const at = new Date(now.getTime() - 1_000);
  const row = {
    id: requestId, userId: "admin-code-recovery-owner", purpose: "RECOVERY", status: "APPROVED", recoveryRole: "ADMIN",
    recoveryProofs: ["EMAIL", "RECOVERY_CODE"], recoveryAdminReview: false,
    expiresAt: new Date(now.getTime() + 20 * 60_000),
    emailAddressHash: hashEmailAddress(email), requestKeyHash: hashRecoveryRequestKey(requestKey),
    recoveryBrowserHash: createHash("sha256").update("Virki recovery browser v1:").update(browserToken).digest("hex"),
    emailVerifiedAt: at, recoveryPasskeyVerifiedAt: null, recoveryTotpVerifiedAt: null,
    recoveryCodeVerifiedAt: at, recoveryCodeId: "admin-recovery-code", reviewedByUserId: null,
    user: { email, emailNormalized: email, role: "ADMIN", isActive: true, accountStatus: "ACTIVE" }
  };
  const originalFind = Object.getOwnPropertyDescriptor(prisma.accountRecoveryRequest, "findUnique");
  const originalTransaction = Object.getOwnPropertyDescriptor(prisma, "$transaction");
  assert.ok(originalFind && originalTransaction);
  let transactionCalls = 0;
  Object.defineProperty(prisma.accountRecoveryRequest, "findUnique", { ...originalFind, value: async () => row });
  Object.defineProperty(prisma, "$transaction", {
    ...originalTransaction,
    value: async () => { transactionCalls++; throw new Error("forged ADMIN recovery policy reached persistence"); }
  });
  context.after(() => {
    Object.defineProperty(prisma, "$transaction", originalTransaction);
    Object.defineProperty(prisma.accountRecoveryRequest, "findUnique", originalFind);
  });

  await assert.rejects(getMultiMethodRecoveryState(requestId, requestKey, browserToken, "ADMIN",
    { proofs: ["EMAIL", "RECOVERY_CODE"], adminReview: false }, now),
  "a forged ADMIN code selector must be rejected at the GET-state boundary");
  const state = await getMultiMethodRecoveryState(requestId, requestKey, browserToken, "ADMIN",
    { proofs: ["EMAIL", "TOTP"], adminReview: false }, now);
  assert.equal(state.status, "PENDING", "a stored ADMIN code policy must return only the indistinguishable empty state");
  assert.deepEqual(state.proofs, ["EMAIL", "TOTP"]);
  assert.equal(state.recoveryCodeVerified, false);
  await assert.rejects(startMultiMethodRecovery(email, "ADMIN",
    { proofs: ["EMAIL", "RECOVERY_CODE"], adminReview: false }, "pt-BR"));
  assert.equal(transactionCalls, 0, "forged ADMIN code policies must fail before persistence");
});

test("proof checks require both selected methods, including email plus an independent ADMIN", () => {
  const at = new Date();
  assert.equal(isRecoveryProofSatisfied(["PASSKEY", "TOTP"], false, { emailVerifiedAt: at, recoveryPasskeyVerifiedAt: at, recoveryTotpVerifiedAt: null, reviewedByUserId: null }), false);
  assert.equal(isRecoveryProofSatisfied(["PASSKEY", "TOTP"], false, { emailVerifiedAt: null, recoveryPasskeyVerifiedAt: at, recoveryTotpVerifiedAt: at, reviewedByUserId: null }), true);
  assert.equal(isRecoveryProofSatisfied(["EMAIL"], true, { emailVerifiedAt: at, recoveryPasskeyVerifiedAt: null, recoveryTotpVerifiedAt: null, reviewedByUserId: null }), false);
  assert.equal(isRecoveryProofSatisfied(["EMAIL"], true, { emailVerifiedAt: at, recoveryPasskeyVerifiedAt: null, recoveryTotpVerifiedAt: null, reviewedByUserId: "other-admin" }), true);
  assert.equal(isRecoveryProofSatisfied(["RECOVERY_CODE"], false, { emailVerifiedAt: null, recoveryPasskeyVerifiedAt: null, recoveryTotpVerifiedAt: null, recoveryCodeVerifiedAt: at, reviewedByUserId: null }), false);
  assert.equal(isRecoveryProofSatisfied([], false, { emailVerifiedAt: at, recoveryPasskeyVerifiedAt: at, recoveryTotpVerifiedAt: at, reviewedByUserId: "other-admin" }), false);
});

test("an already-started recovery with only a recovery code cannot authorize password completion", () => {
  const requestKey = randomBytes(24).toString("base64url");
  const browserToken = randomBytes(32).toString("base64url");
  const at = new Date();
  const allowed = isRecoveryCapabilityAuthorized({
    recoveryProofs: ["RECOVERY_CODE"], recoveryAdminReview: false,
    recoveryBrowserHash: createHash("sha256").update("Virki recovery browser v1:").update(browserToken).digest("hex"),
    requestKeyHash: hashRecoveryRequestKey(requestKey), emailVerifiedAt: null,
    recoveryPasskeyVerifiedAt: null, recoveryTotpVerifiedAt: null,
    recoveryCodeVerifiedAt: at, reviewedByUserId: null
  }, requestKey, browserToken);

  assert.equal(allowed, false);
});

test("verified recovery-code state remains visible while its selected sibling proof is pending", async (context) => {
  const now = new Date();
  const userId = "recovery-code-pair-state-owner";
  const email = "recovery-code-pair-state@integration.invalid";
  const requestId = generateRecoveryPublicRequestId();
  const requestKey = randomBytes(24).toString("base64url");
  const browserToken = randomBytes(32).toString("base64url");
  const row = {
    id: requestId, userId, purpose: "RECOVERY", status: "PENDING", recoveryRole: "USER",
    recoveryProofs: ["EMAIL", "RECOVERY_CODE"], recoveryAdminReview: false,
    expiresAt: new Date(now.getTime() + 30 * 60_000),
    emailAddressHash: hashEmailAddress(email), requestKeyHash: hashRecoveryRequestKey(requestKey),
    recoveryBrowserHash: createHash("sha256").update("Virki recovery browser v1:").update(browserToken).digest("hex"),
    emailVerifiedAt: null, recoveryTotpVerifiedAt: null, recoveryPasskeyVerifiedAt: null,
    recoveryCodeVerifiedAt: now, recoveryCodeId: "used-recovery-code", reviewedByUserId: null,
    recoveryNewEmail: null, recoveryNewEmailExpiresAt: null, recoveryNewEmailVerifiedAt: null,
    user: { email, emailNormalized: email, role: "USER", isActive: true, accountStatus: "ACTIVE" }
  };
  const originalFind = Object.getOwnPropertyDescriptor(prisma.accountRecoveryRequest, "findUnique");
  assert.ok(originalFind);
  Object.defineProperty(prisma.accountRecoveryRequest, "findUnique", { ...originalFind, value: async () => row });
  context.after(() => Object.defineProperty(prisma.accountRecoveryRequest, "findUnique", originalFind));

  const state = await getMultiMethodRecoveryState(requestId, requestKey, browserToken, "USER",
    { proofs: ["EMAIL", "RECOVERY_CODE"], adminReview: false }, now);

  assert.equal(state.status, "PENDING");
  assert.equal(state.recoveryCodeVerified, true);
  assert.equal(state.emailVerified, false);
});

test("optional recovery comment rejects oversized and control-laden content", () => {
  assert.equal(sanitizeRecoveryComment("  Preciso recuperar minha conta  "), "Preciso recuperar minha conta");
  assert.equal(sanitizeRecoveryComment(" "), null);
  assert.throws(() => sanitizeRecoveryComment("a".repeat(301)));
  assert.equal(sanitizeRecoveryComment("🙂".repeat(300)), "🙂".repeat(300), "300 emoji are 300 Unicode characters");
  assert.throws(() => sanitizeRecoveryComment("🙂".repeat(301)), "301 emoji exceed the character limit");
  assert.throws(() => sanitizeRecoveryComment("texto\r\nperigoso"));
});

test("recovery passkey proof stays bound to exact credential and signing key, independent of changing counter", () => {
  const credential = { id: "credential-1", userId: "user-1", credentialId: "webauthn-id", publicKey: Buffer.from("public-key-v1"), rpID: "portal.biel.dev.br" };
  const initial = recoveryPasskeyBinding(credential);
  assert.equal(initial, recoveryPasskeyBinding({ ...credential, publicKey: Buffer.from("public-key-v1") }));
  assert.notEqual(initial, recoveryPasskeyBinding({ ...credential, publicKey: Buffer.from("different-key") }));
  assert.notEqual(initial, recoveryPasskeyBinding({ ...credential, rpID: "hub.biel.dev.br" }));
  assert.notEqual(initial, recoveryPasskeyBinding({ ...credential, userId: "different-user" }));
  assert.notEqual(initial, recoveryPasskeyBinding({ ...credential, id: "new-credential" }));
});

test("recovery TOTP proof stays bound to enrolled secret and confirmation epoch", () => {
  const factor = { id: "factor-1", secretCiphertext: "ciphertext-v1", keyVersion: 1, confirmedAt: new Date("2026-11-09T15:00:00.000Z") };
  const initial = recoveryTotpBinding(factor);
  assert.equal(initial, recoveryTotpBinding({ ...factor }));
  assert.notEqual(initial, recoveryTotpBinding({ ...factor, secretCiphertext: "rotated-secret" }));
  assert.notEqual(initial, recoveryTotpBinding({ ...factor, confirmedAt: new Date("2026-11-09T15:02:00.000Z") }));
  assert.notEqual(initial, recoveryTotpBinding({ ...factor, keyVersion: 2 }));
});

test("stale or revoked TOTP proof is rejected under recovery account lock", async () => {
  const factor = { id: "factor-1", secretCiphertext: "encrypted-secret", keyVersion: 1, confirmedAt: new Date(), lastUsedStep: 42, status: "ACTIVE" };
  const user = { secondFactorMethod: "TOTP" };
  const tx = {
    totpFactor: { findUnique: async () => factor },
    user: { findUnique: async () => user }
  } as unknown as Prisma.TransactionClient;
  const row = { userId: "user-1", recoveryProofs: ["TOTP"], recoveryTotpBindingHash: recoveryTotpBinding(factor), recoveryTotpUsedStep: 42, recoveryPasskeyCredentialId: null, recoveryPasskeyBindingHash: null };
  await assert.doesNotReject(requireLiveRecoveryProofsInTransaction(tx, row));
  factor.lastUsedStep = 41;
  await assert.rejects(requireLiveRecoveryProofsInTransaction(tx, row));
  factor.lastUsedStep = 42;
  factor.status = "REVOKED";
  await assert.rejects(requireLiveRecoveryProofsInTransaction(tx, row));
  factor.status = "ACTIVE";
  user.secondFactorMethod = "EMAIL";
  await assert.rejects(requireLiveRecoveryProofsInTransaction(tx, row));
  user.secondFactorMethod = "TOTP";
  factor.secretCiphertext = "rotated-secret";
  await assert.rejects(requireLiveRecoveryProofsInTransaction(tx, row));
});

test("passkey recovery proof is rejected after credential revocation or key rotation", async () => {
  const credential = { id: "credential-1", userId: "user-1", credentialId: "authenticator-id", publicKey: Buffer.from("public-key"), rpID: "portal.biel.dev.br", revokedAt: null as Date | null };
  const tx = {
    passkeyCredential: {
      findFirst: async ({ where }: { where: { id: string; userId: string; revokedAt: null } }) =>
        where.id === credential.id && where.userId === credential.userId && where.revokedAt === null && credential.revokedAt === null ? credential : null
    }
  } as unknown as Prisma.TransactionClient;
  const row = { userId: "user-1", recoveryProofs: ["PASSKEY"], recoveryTotpBindingHash: null, recoveryTotpUsedStep: null, recoveryPasskeyCredentialId: credential.id, recoveryPasskeyBindingHash: recoveryPasskeyBinding(credential) };
  await assert.doesNotReject(requireLiveRecoveryProofsInTransaction(tx, row));
  credential.revokedAt = new Date();
  await assert.rejects(requireLiveRecoveryProofsInTransaction(tx, row));
  credential.revokedAt = null;
  credential.publicKey = Buffer.from("rotated-key");
  await assert.rejects(requireLiveRecoveryProofsInTransaction(tx, row));
});

test("passkey recovery liveness uses the same configured role-specific RP as ceremonies", async (context) => {
  const names = [
    "NODE_ENV", "VIRKI_PORTAL_HOSTNAME", "VIRKI_HUB_HOSTNAME"
  ] as const;
  const previous = new Map(names.map(name => [name, process.env[name]]));
  context.after(() => {
    for (const [name, value] of previous) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  });
  Object.assign(process.env, {
    NODE_ENV: "production",
    VIRKI_PORTAL_HOSTNAME: "staging-portal.biel.dev.br",
    VIRKI_HUB_HOSTNAME: "staging-hub.biel.dev.br"
  });
  const credential = {
    id: "staging-credential", userId: "staging-user", credentialId: "staging-credential-id",
    publicKey: Buffer.from("owned-test-key"), rpID: "staging-portal.biel.dev.br", revokedAt: null
  };
  const tx = {
    passkeyCredential: { findFirst: async () => credential }
  } as unknown as Prisma.TransactionClient;
  const row = {
    userId: credential.userId, recoveryRole: "USER",
    recoveryProofs: ["PASSKEY"], recoveryTotpBindingHash: null, recoveryTotpUsedStep: null,
    recoveryPasskeyCredentialId: credential.id, recoveryPasskeyBindingHash: recoveryPasskeyBinding(credential)
  };
  await assert.doesNotReject(requireLiveRecoveryProofsInTransaction(tx, row),
    "configured USER credential is a live USER proof");

  row.recoveryRole = "ADMIN";
  await assert.rejects(requireLiveRecoveryProofsInTransaction(tx, row),
    "USER credential cannot serve as ADMIN proof");
  credential.rpID = "staging-hub.biel.dev.br";
  row.recoveryPasskeyBindingHash = recoveryPasskeyBinding(credential);
  await assert.doesNotReject(requireLiveRecoveryProofsInTransaction(tx, row),
    "configured ADMIN credential is a live ADMIN proof");

  row.recoveryRole = "USER";
  await assert.rejects(requireLiveRecoveryProofsInTransaction(tx, row),
    "ADMIN credential cannot serve as USER proof");
  credential.rpID = "portal.biel.dev.br";
  row.recoveryPasskeyBindingHash = recoveryPasskeyBinding(credential);
  await assert.rejects(requireLiveRecoveryProofsInTransaction(tx, row),
    "a credential from an unconfigured RP cannot serve as a USER proof");
});

test("administrator queue accepts one proven factor only when reviewer is still required", () => {
  const at = new Date();
  const pending = { recoveryProofs: ["PASSKEY", "TOTP"], recoveryAdminReview: false, emailVerifiedAt: null, recoveryPasskeyVerifiedAt: at, recoveryTotpVerifiedAt: at, reviewedByUserId: null };
  assert.equal(recoveryReviewReady(pending), false);
  assert.equal(recoveryReviewReady({ ...pending, recoveryProofs: ["PASSKEY"], recoveryAdminReview: true }), true);
  assert.equal(recoveryReviewReady({ ...pending, recoveryProofs: ["EMAIL"], recoveryAdminReview: true }), false,
    "unverified email must not enter the independent ADMIN queue");
  assert.equal(recoveryReviewReady({ ...pending, recoveryProofs: ["EMAIL"], recoveryAdminReview: true, emailVerifiedAt: at }), true);
  assert.equal(recoveryReviewReady({ ...pending, recoveryRole: "USER", recoveryProofs: ["RECOVERY_CODE"], recoveryAdminReview: true, recoveryCodeVerifiedAt: at }), true);
});

test("verified old mailbox alone cannot veto independent recovery; approved rivals remain protected", async (context) => {
  const email = "email-partial-lockout@integration.invalid";
  const owner = { id: "email-partial-owner", email, emailNormalized: email, displayName: "Owner", role: "USER", isActive: true, accountStatus: "ACTIVE" };
  const now = new Date();
  let rival: "EMAIL_ONLY" | "APPROVED" | "LEGACY_CODE_ONLY" = "EMAIL_ONLY";
  const persisted: string[] = [];
  const transaction = {
    $queryRaw: async (literals: TemplateStringsArray) => literals.join("").includes('FROM "User"') ? [{ id: owner.id }] : [],
    loginRateLimit: { findUnique: async () => null, create: async () => ({}) },
    user: { count: async () => 1, findUnique: async () => ({ ...owner, secondFactorMethod: "TOTP" }) },
    totpFactor: { findUnique: async () => ({ status: "ACTIVE", confirmedAt: now }) },
    accountRecoveryRequest: {
      findFirst: async ({ where, orderBy }: {
        where?: {
          status?: string;
          NOT?: { purpose?: string; recoveryRole?: string; recoveryProofs?: { equals?: string[] }; recoveryAdminReview?: boolean };
        };
        orderBy?: { createdAt: string };
      }) => {
        if (orderBy) return { createdAt: new Date(now.getTime() - 61_000) };
        if (where?.status !== "APPROVED") return null;
        if (rival === "APPROVED") return { id: "previous-recovery" };
        if (rival === "LEGACY_CODE_ONLY") {
          const excluded = where.NOT;
          return excluded?.purpose === "RECOVERY" && excluded.recoveryRole === "USER" &&
            excluded.recoveryAdminReview === false && excluded.recoveryProofs?.equals?.join(",") === "RECOVERY_CODE"
            ? null : { id: "previous-legacy-code-recovery" };
        }
        return null;
      },
      findMany: async () => [],
      create: async ({ data }: { data: { id: string } }) => { persisted.push(data.id); return { id: data.id }; }
    },
    auditLog: { create: async () => ({}) }
  } as unknown as Prisma.TransactionClient;
  const userFind = Object.getOwnPropertyDescriptor(prisma.user, "findUnique");
  const runTransaction = Object.getOwnPropertyDescriptor(prisma, "$transaction");
  assert.ok(userFind && runTransaction);
  const previousNodeEnv = process.env.NODE_ENV;
  process.env.NODE_ENV = "test";
  Object.defineProperty(prisma.user, "findUnique", { ...userFind, value: async () => owner });
  Object.defineProperty(prisma, "$transaction", { ...runTransaction, value: async (operation: (tx: Prisma.TransactionClient) => Promise<unknown>) => operation(transaction) });
  context.after(() => {
    Object.defineProperty(prisma, "$transaction", runTransaction);
    Object.defineProperty(prisma.user, "findUnique", userFind);
    if (previousNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = previousNodeEnv;
  });
  const policy = { proofs: ["TOTP" as const], adminReview: true };
  const created = await startMultiMethodRecovery(email, "USER", policy, "pt-BR", now);
  assert.deepEqual(persisted, [created.requestId], "EMAIL-only proof must not veto new TOTP+independent reviewer recovery");
  rival = "LEGACY_CODE_ONLY";
  const afterLegacyCode = await startMultiMethodRecovery(email, "USER", policy, "pt-BR", now);
  assert.equal(persisted.length, 2, "an unusable approved one-code request must not block a fresh valid two-method request");
  assert.ok(persisted.includes(afterLegacyCode.requestId));
  rival = "APPROVED";
  await startMultiMethodRecovery(email, "USER", policy, "pt-BR", now);
  assert.deepEqual(persisted, [created.requestId, afterLegacyCode.requestId], "a current valid APPROVED recovery MUST block a rival initiation");
});
