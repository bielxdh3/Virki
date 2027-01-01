import assert from "node:assert/strict";
import test from "node:test";
import { prisma, type Prisma } from "@virki/database";
import { createRateLimitIdentifierHash } from "./rate-limit-config";
import { cancelRecoveryEmailChange, finalizeRecoveryEmailChangeByToken } from "./recovery-email-rebind";

test("email-change links count IPv6 sources by /64", async () => {
  const seen: string[] = [];
  const blocked = { attempts: 99, windowStartedAt: new Date(), blockedUntil: new Date(Date.now() + 60_000) };
  const tx = {
    $queryRaw: async () => [],
    loginRateLimit: {
      findUnique: async ({ where }: { where: { identifierHash: string } }) => { seen.push(where.identifierHash); return blocked; },
      create: async () => {},
      update: async () => {}
    }
  } as unknown as Prisma.TransactionClient;
  const client = prisma as unknown as { $transaction: (run: (transaction: Prisma.TransactionClient) => Promise<unknown>) => Promise<unknown> };
  const original = prisma.$transaction;
  client.$transaction = (run) => run(tx);
  try {
    const token = "a".repeat(43);
    await assert.rejects(cancelRecoveryEmailChange(token, "2001:db8:1:2::9"));
    await assert.rejects(finalizeRecoveryEmailChangeByToken(token, "2001:db8:1:2::9"));
  } finally {
    prisma.$transaction = original;
  }
  assert.ok(seen.includes(createRateLimitIdentifierHash("recovery-email-cancel-source:2001:db8:1:2::/64")));
  assert.ok(seen.includes(createRateLimitIdentifierHash("recovery-email-complete-source:2001:db8:1:2::/64")));
});
