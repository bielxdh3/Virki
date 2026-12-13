import assert from "node:assert/strict";
import { test } from "node:test";
import { prisma, type Prisma } from "@virki/database";
import {
  hashEmailAddress, hashRecoveryRequestKey, hashSecurityCode,
  requestAccountRecovery, verifyAccountRecoveryEmail
} from "./security";

type Sibling = {
  id: string;
  status: "PENDING" | "APPROVED";
  purpose: "RECOVERY" | "INVITATION";
  emailVerifiedAt: Date | null;
  recoveryPasskeyVerifiedAt: Date | null;
  recoveryTotpVerifiedAt: Date | null;
  expiresAt: Date;
};

// Evaluate the Prisma where clauses, rather than returning a canned result
// for a particular query. An omitted proof check should actually miss the row.
function matchesSibling(where: Record<string, unknown>, sibling: Sibling): boolean {
  for (const [key, condition] of Object.entries(where)) {
    if (key === "OR") {
      if (!(condition as Record<string, unknown>[]).some(clause => matchesSibling(clause, sibling))) return false;
      continue;
    }
    if (key === "userId") continue;
    const value = sibling[key as keyof Sibling];
    if (condition && typeof condition === "object" && !Array.isArray(condition) && !(condition instanceof Date)) {
      const op = condition as { in?: string[]; gt?: Date; not?: unknown };
      if (op.in && !op.in.includes(String(value))) return false;
      if (op.gt && (!(value instanceof Date) || value <= op.gt)) return false;
      if (Object.hasOwn(op, "not") && value === op.not) return false;
    } else if (value !== condition) return false;
  }
  return true;
}

test("legacy email-only requests return generically without reading accounts or writing recoveries", async t => {
  const email = "legacy-crossflow@example.invalid";
  const previousNodeEnv = process.env.NODE_ENV;
  const originalFind = Object.getOwnPropertyDescriptor(prisma.user, "findUnique");
  const originalTransaction = Object.getOwnPropertyDescriptor(prisma, "$transaction");
  assert.ok(originalFind && originalTransaction);
  process.env.NODE_ENV = "test";
  let accountReads = 0;
  let recoveryReads = 0;
  let attemptedCreates = 0;
  const tx = {
    $queryRaw: async () => [],
    loginRateLimit: { findUnique: async () => null, create: async () => ({}) },
    accountRecoveryRequest: {
      findFirst: async () => { recoveryReads++; return null; },
      create: async () => { attemptedCreates++; throw Error("unsafe legacy creation reached"); }
    }
  } as unknown as Prisma.TransactionClient;
  Object.defineProperty(prisma.user, "findUnique", { ...originalFind, value: async () => { accountReads++; return null; } });
  Object.defineProperty(prisma, "$transaction", { ...originalTransaction, value: async (fn: (tx: Prisma.TransactionClient) => Promise<unknown>) => fn(tx) });
  t.after(() => {
    Object.defineProperty(prisma.user, "findUnique", originalFind);
    Object.defineProperty(prisma, "$transaction", originalTransaction);
    if (previousNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = previousNodeEnv;
  });
  const results = await Promise.all([
    requestAccountRecovery(email, "pt-BR"),
    requestAccountRecovery("absent@example.invalid", "pt-BR")
  ]);
  assert.deepEqual(results, [undefined, undefined], "known and unknown accounts receive the same generic result");
  assert.equal(accountReads, 0, "retired legacy recovery must not enumerate accounts");
  assert.equal(recoveryReads, 0, "retired legacy recovery must not inspect old requests");
  assert.equal(attemptedCreates, 0, "retired legacy recovery must not create email-only requests");
});

test("invitation verification cannot expire a pending strong proof or approved invitation", async t => {
  const now = new Date();
  const email = "legacy-verify-crossflow@example.invalid";
  const owner = { id: "owner-crossflow-verify", email, emailNormalized: email, role: "USER", isActive: true, accountStatus: "ACTIVE" };
  const code = "123456";
  const key = "R".repeat(32);
  const requestId = "legacy-crossflow-verify";
  const originalTransaction = Object.getOwnPropertyDescriptor(prisma, "$transaction");
  assert.ok(originalTransaction);
  const oldNodeEnv = process.env.NODE_ENV;
  process.env.NODE_ENV = "test";
  let expiredSiblingWrites = 0;
  let emailProofWrites = 0;
  let sibling: Sibling | null = {
    id: "strong", status: "PENDING", purpose: "RECOVERY",
    emailVerifiedAt: null, recoveryPasskeyVerifiedAt: null, recoveryTotpVerifiedAt: now,
    expiresAt: new Date(now.getTime() + 300_000)
  };
  const legacy = {
    id: requestId, userId: owner.id, requestKeyHash: hashRecoveryRequestKey(key),
    emailAddressHash: hashEmailAddress(email), emailChallengeHash: hashSecurityCode(code),
    status: "PENDING", purpose: "INVITATION", emailVerifiedAt: null, expiresAt: new Date(now.getTime() + 300_000),
    recoveryProofs: [], recoveryBrowserHash: null, user: owner
  };
  const tx = {
    $queryRaw: async () => [{ id: owner.id }],
    loginRateLimit: { findUnique: async () => null, create: async () => ({}) },
    accountRecoveryRequest: {
      findUnique: async () => legacy,
      findFirst: async ({ where }: { where: Record<string, unknown> }) =>
        sibling && matchesSibling(where, sibling) ? { id: sibling.id } : null,
      updateMany: async ({ where }: { where: Record<string, unknown> }) => {
        if (where.id === requestId) { emailProofWrites++; return { count: 1 }; }
        if (where.userId === owner.id) { expiredSiblingWrites++; return { count: 1 }; }
        return { count: 0 };
      }
    },
    user: { update: async () => ({}) },
    auditLog: { create: async () => ({}) }
  } as unknown as Prisma.TransactionClient;
  Object.defineProperty(prisma, "$transaction", { ...originalTransaction, value: async (fn: (tx: Prisma.TransactionClient) => Promise<unknown>) => fn(tx) });
  t.after(() => {
    Object.defineProperty(prisma, "$transaction", originalTransaction);
    if (oldNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = oldNodeEnv;
  });
  await assert.rejects(verifyAccountRecoveryEmail(requestId, key, code, now));
  sibling = { ...sibling!, recoveryTotpVerifiedAt: null, recoveryPasskeyVerifiedAt: now };
  await assert.rejects(verifyAccountRecoveryEmail(requestId, key, code, now));
  sibling = { ...sibling, status: "APPROVED", purpose: "INVITATION", recoveryPasskeyVerifiedAt: null };
  await assert.rejects(verifyAccountRecoveryEmail(requestId, key, code, now));
  assert.equal(emailProofWrites, 0, "a weaker legacy email must not write proof while strong/approved sibling exists");
  assert.equal(expiredSiblingWrites, 0, "a weaker legacy email must not expire another recovered request");
  sibling = { ...sibling, purpose: "RECOVERY", status: "PENDING" };
  await verifyAccountRecoveryEmail(requestId, key, code, now);
  assert.equal(emailProofWrites, 1, "ordinary legacy email verification still works");
  assert.equal(expiredSiblingWrites, 1, "ordinary legacy sibling clean-up still executes");
});

test("invitation verification expires while waiting for the User lock", async t => {
  const requestAt = new Date("2026-11-17T12:00:00.000Z");
  const expiresAt = new Date(requestAt.getTime() + 1_000);
  let afterLock = requestAt;
  let rateLimitReads = 0;
  const email = "legacy-expiry@example.invalid";
  const owner = { id: "owner-legacy-expiry", email, emailNormalized: email, role: "USER", isActive: true, accountStatus: "ACTIVE" };
  const key = "R".repeat(32);
  const code = "123456";
  const testEnv: NodeJS.ProcessEnv = { NODE_ENV: "test" };
  const requestId = "legacy-expiry-request";
  const recovery = {
    id: requestId, userId: owner.id, requestKeyHash: hashRecoveryRequestKey(key),
    emailAddressHash: hashEmailAddress(email), emailChallengeHash: hashSecurityCode(code, testEnv),
    status: "PENDING", purpose: "INVITATION", emailVerifiedAt: null, expiresAt,
    recoveryProofs: [], recoveryBrowserHash: null, user: owner
  };
  const original = Object.getOwnPropertyDescriptor(prisma, "$transaction");
  assert.ok(original);
  const transaction = {
    $queryRaw: async () => {
      afterLock = new Date(expiresAt.getTime() + 1_000);
      return [{ id: owner.id }];
    },
    accountRecoveryRequest: { findUnique: async () => recovery },
    loginRateLimit: { findUnique: async () => { rateLimitReads++; return null; } }
  } as unknown as Prisma.TransactionClient;
  Object.defineProperty(prisma, "$transaction", { ...original, value: async (run: (tx: Prisma.TransactionClient) => Promise<unknown>) => run(transaction) });
  t.after(() => Object.defineProperty(prisma, "$transaction", original));

  await assert.rejects(verifyAccountRecoveryEmail(requestId, key, code, () => afterLock, "USER"));
  assert.equal(rateLimitReads, 0, "expired recovery proof must stop before consuming verification budgets");
});
