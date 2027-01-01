import assert from "node:assert/strict";
import test from "node:test";
import { prisma, type Prisma } from "@virki/database";
import { authenticateUserWithRateLimit, hashPassword } from "./index";
import { createLoginAccountRateLimitIdentifierHash, createLoginAttemptRateLimitIdentifierHash, createRateLimitIdentifierHash, scopeLoginRateLimitEmail } from "./rate-limit-config";

type RateLimitRow = {
  identifierHash: string;
  attempts: number;
  windowStartedAt: Date;
  blockedUntil: Date | null;
  expiresAt: Date;
};

test("successful logins release their source reservations without clearing failed attempts", async () => {
  const now = new Date("2026-10-03T05:00:00.000Z");
  const sourceAddress = "203.0.113.20";
  const sourceIdentifier = `login-source-failure:v3:unscoped:${sourceAddress}`;
  const sourceHash = createRateLimitIdentifierHash(sourceIdentifier);
  const rows = new Map<string, RateLimitRow>([[sourceHash, {
    identifierHash: sourceHash,
    attempts: 29,
    windowStartedAt: now,
    blockedUntil: null,
    expiresAt: new Date(now.getTime() + 24 * 60 * 60 * 1000)
  }]]);
  const user = {
    id: "user-a",
    email: "member@example.invalid",
    displayName: "Member",
    passwordHash: await hashPassword("valid-login-test-password"),
    role: "USER",
    isActive: true,
    accountStatus: "ACTIVE"
  };
  const accountHash = createLoginAccountRateLimitIdentifierHash(user.email);
  rows.set(accountHash, {
    identifierHash: accountHash,
    attempts: 1,
    windowStartedAt: now,
    blockedUntil: null,
    expiresAt: new Date(now.getTime() + 24 * 60 * 60 * 1000)
  });
  const transaction = {
    $queryRaw: async () => [],
    loginRateLimit: {
      findUnique: async ({ where }: { where: { identifierHash: string } }) => rows.get(where.identifierHash) ?? null,
      create: async ({ data }: { data: RateLimitRow }) => { rows.set(data.identifierHash, data); },
      update: async ({ where, data }: { where: { identifierHash: string }; data: Partial<RateLimitRow> }) => {
        const existing = rows.get(where.identifierHash);
        if (!existing) throw new Error("Expected rate-limit row.");
        rows.set(where.identifierHash, { ...existing, ...data });
      },
      deleteMany: async ({ where }: { where: { identifierHash: { in: string[] } } }) => {
        let count = 0;
        for (const identifierHash of where.identifierHash.in) {
          if (rows.delete(identifierHash)) count += 1;
        }
        return { count };
      }
    },
    user: { findUnique: async () => user }
  } as unknown as Prisma.TransactionClient;
  const testPrisma = prisma as unknown as {
    $transaction: (callback: (client: Prisma.TransactionClient) => Promise<unknown>) => Promise<unknown>;
    loginRateLimit: { deleteMany: (args: unknown) => Promise<{ count: number }>; findMany?: () => Promise<unknown[]> };
    user: unknown;
  };
  const originalTransaction = prisma.$transaction;
  const originalRateLimitDelegate = prisma.loginRateLimit;
  const originalUserDelegate = prisma.user;
  let transactionCount = 0;
  testPrisma.$transaction = async (callback) => {
    transactionCount += 1;
    const result = await callback(transaction);
    // Per login: source reservation, attempt reservation, success clear.
    if (transactionCount === 6) throw new Error("Simulated lost commit acknowledgment.");
    return result;
  };
  testPrisma.loginRateLimit = { deleteMany: async () => ({ count: 0 }), findMany: async () => [] };
  testPrisma.user = { findUnique: async () => user };

  try {
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const result = await authenticateUserWithRateLimit(user.email, "valid-login-test-password", now, sourceAddress);
      if (attempt === 0) {
        assert.equal(result.user?.id, user.id);
      } else {
        assert.deepEqual(result, { user: null, failureMode: "limiter-unavailable" });
      }
      assert.equal(rows.get(accountHash)?.attempts, 1, "a successful password reservation is refunded without erasing another origin's failure");
      assert.deepEqual(rows.get(sourceHash), {
        identifierHash: sourceHash,
        attempts: 29,
        windowStartedAt: now,
        blockedUntil: null,
        expiresAt: new Date(now.getTime() + 24 * 60 * 60 * 1000)
      });
    }
  } finally {
    testPrisma.$transaction = originalTransaction as unknown as typeof testPrisma.$transaction;
    testPrisma.loginRateLimit = originalRateLimitDelegate as unknown as typeof testPrisma.loginRateLimit;
    testPrisma.user = originalUserDelegate;
  }
});

test("a surface-scoped login treats other roles as missing accounts and keeps separate counters", async () => {
  const now = new Date("2026-10-03T05:00:00.000Z");
  const sourceAddress = "203.0.113.27";
  const rows = new Map<string, RateLimitRow>();
  const admin = {
    id: "admin-a",
    email: "owner@example.invalid",
    displayName: "Owner",
    passwordHash: await hashPassword("correct-admin-password"),
    role: "ADMIN",
    isActive: true,
    accountStatus: "ACTIVE"
  };
  const transaction = {
    $queryRaw: async () => [],
    loginRateLimit: {
      findUnique: async ({ where }: { where: { identifierHash: string } }) => rows.get(where.identifierHash) ?? null,
      create: async ({ data }: { data: RateLimitRow }) => { rows.set(data.identifierHash, data); },
      update: async ({ where, data }: { where: { identifierHash: string }; data: Partial<RateLimitRow> }) => {
        const existing = rows.get(where.identifierHash);
        if (!existing) throw new Error("Expected rate-limit row.");
        rows.set(where.identifierHash, { ...existing, ...data });
      },
      deleteMany: async ({ where }: { where: { identifierHash: { in: string[] } } }) => {
        let count = 0;
        for (const identifierHash of where.identifierHash.in) if (rows.delete(identifierHash)) count += 1;
        return { count };
      }
    },
    user: { findUnique: async () => admin }
  } as unknown as Prisma.TransactionClient;
  const testPrisma = prisma as unknown as {
    $transaction: (callback: (client: Prisma.TransactionClient) => Promise<unknown>) => Promise<unknown>;
    loginRateLimit: { deleteMany: (args: unknown) => Promise<{ count: number }>; findMany?: () => Promise<unknown[]> };
    user: unknown;
  };
  const originalTransaction = prisma.$transaction;
  const originalRateLimitDelegate = prisma.loginRateLimit;
  const originalUserDelegate = prisma.user;
  testPrisma.$transaction = async (callback) => callback(transaction);
  testPrisma.loginRateLimit = { deleteMany: async () => ({ count: 0 }), findMany: async () => [] };
  testPrisma.user = { findUnique: async () => admin };

  try {
    const portal = await authenticateUserWithRateLimit(admin.email, "correct-admin-password", now, sourceAddress, "USER");
    assert.deepEqual(portal, { user: null, failureMode: "invalid-credentials" }, "the correct ADMIN password is rejected on the portal");

    const portalAccountHash = createLoginAccountRateLimitIdentifierHash(scopeLoginRateLimitEmail(admin.email, "USER"));
    const hubAccountHash = createLoginAccountRateLimitIdentifierHash(scopeLoginRateLimitEmail(admin.email, "ADMIN"));
    assert.notEqual(portalAccountHash, hubAccountHash);
    assert.equal(rows.get(portalAccountHash)?.attempts, 1, "the portal failure is counted on the portal scope");
    assert.equal(rows.has(hubAccountHash), false, "portal failures never touch the hub counter");
    const portalSourceHash = createRateLimitIdentifierHash(`login-source-failure:v3:USER:${sourceAddress}`);
    const hubSourceHash = createRateLimitIdentifierHash(`login-source-failure:v3:ADMIN:${sourceAddress}`);
    assert.equal(rows.get(portalSourceHash)?.attempts, 1, "portal failures use the portal source bucket");
    assert.equal(rows.has(hubSourceHash), false, "portal failures never touch the hub source bucket");

    const hub = await authenticateUserWithRateLimit(admin.email, "correct-admin-password", now, sourceAddress, "ADMIN");
    assert.equal(hub.user?.id, admin.id);
    assert.equal(rows.get(hubAccountHash)?.attempts, 0, "a hub success refunds its own account reservation");
    assert.equal(rows.get(portalAccountHash)?.attempts, 1, "a hub success does not reset portal counters");
    assert.equal(rows.get(portalSourceHash)?.attempts, 1, "a hub success does not reset portal source counters");
  } finally {
    testPrisma.$transaction = originalTransaction as unknown as typeof testPrisma.$transaction;
    testPrisma.loginRateLimit = originalRateLimitDelegate as unknown as typeof testPrisma.loginRateLimit;
    testPrisma.user = originalUserDelegate;
  }
});

test("a legacy blocked account denies every origin until expiry, then a correct password clears it", async () => {
  const now = new Date("2026-10-03T05:00:00.000Z");
  const sourceAddress = "203.0.113.42";
  const email = "blocked@example.invalid";
  const rateLimitEmail = scopeLoginRateLimitEmail(email, "USER").toLowerCase();
  const accountHash = createLoginAccountRateLimitIdentifierHash(rateLimitEmail);
  const attemptHash = createLoginAttemptRateLimitIdentifierHash(rateLimitEmail, sourceAddress);
  const sourceHash = createRateLimitIdentifierHash(`login-source-failure:v3:USER:${sourceAddress}`);
  const blockedAccount: RateLimitRow = {
    identifierHash: accountHash,
    attempts: 20,
    windowStartedAt: now,
    blockedUntil: new Date(now.getTime() + 15 * 60 * 1000),
    expiresAt: new Date(now.getTime() + 24 * 60 * 60 * 1000)
  };
  const rows = new Map<string, RateLimitRow>([[accountHash, blockedAccount], [sourceHash, {
    identifierHash: sourceHash,
    attempts: 9,
    windowStartedAt: now,
    blockedUntil: null,
    expiresAt: new Date(now.getTime() + 24 * 60 * 60 * 1000)
  }]]);
  const user = {
    id: "blocked-user",
    email,
    displayName: "Member",
    passwordHash: await hashPassword("valid-blocked-login-password"),
    role: "USER",
    isActive: true,
    accountStatus: "ACTIVE"
  };
  const transaction = {
    $queryRaw: async () => [],
    loginRateLimit: {
      findUnique: async ({ where }: { where: { identifierHash: string } }) => rows.get(where.identifierHash) ?? null,
      create: async ({ data }: { data: RateLimitRow }) => { rows.set(data.identifierHash, data); },
      update: async ({ where, data }: { where: { identifierHash: string }; data: Partial<RateLimitRow> }) => {
        const existing = rows.get(where.identifierHash);
        if (!existing) throw new Error("Expected rate-limit row.");
        rows.set(where.identifierHash, { ...existing, ...data });
      },
      deleteMany: async ({ where }: { where: { identifierHash: { in: string[] } } }) => {
        let count = 0;
        for (const identifierHash of where.identifierHash.in) if (rows.delete(identifierHash)) count += 1;
        return { count };
      }
    },
    user: { findUnique: async () => user }
  } as unknown as Prisma.TransactionClient;
  const testPrisma = prisma as unknown as {
    $transaction: (callback: (client: Prisma.TransactionClient) => Promise<unknown>) => Promise<unknown>;
    loginRateLimit: { deleteMany: (args: unknown) => Promise<{ count: number }>; findMany?: () => Promise<unknown[]> };
    user: unknown;
  };
  const originalTransaction = prisma.$transaction;
  const originalRateLimitDelegate = prisma.loginRateLimit;
  const originalUserDelegate = prisma.user;
  testPrisma.$transaction = async (callback) => callback(transaction);
  testPrisma.loginRateLimit = { deleteMany: async () => ({ count: 0 }), findMany: async () => [] };
  testPrisma.user = { findUnique: async () => user };

  try {
    const blocked = await authenticateUserWithRateLimit(email, "valid-blocked-login-password", now, sourceAddress, "USER");
    assert.deepEqual(blocked, { user: null, failureMode: "rate-limited" });
    assert.equal(rows.get(accountHash)?.attempts, 20, "an active legacy account block is not changed by another origin");
    assert.equal(rows.get(sourceHash)?.attempts, 9, "a denied account block releases the source reservation");
    assert.equal(rows.has(attemptHash), false, "a denied account block does not create an origin-specific password row");

    const successful = await authenticateUserWithRateLimit(email, "valid-blocked-login-password", blockedAccount.blockedUntil!, "203.0.113.44", "USER");
    assert.equal(successful.user?.id, user.id, "the correct password is accepted after the legacy fixed-window block expires");
    assert.equal(rows.get(accountHash)?.attempts, 0, "a valid password clears only its expired reservation after the legacy window");
    assert.equal(rows.has(attemptHash), false, "a denied origin-specific password row stays absent");
    assert.equal(rows.get(sourceHash)?.attempts, 9, "recovery does not erase another origin's source budget");
  } finally {
    testPrisma.$transaction = originalTransaction as unknown as typeof testPrisma.$transaction;
    testPrisma.loginRateLimit = originalRateLimitDelegate as unknown as typeof testPrisma.loginRateLimit;
    testPrisma.user = originalUserDelegate;
  }
});

test("account backoff is shared across origins, progresses, and eventually admits the correct password", async () => {
  const start = new Date("2026-10-03T06:00:00.000Z");
  const email = "backoff@example.invalid";
  const scopedEmail = scopeLoginRateLimitEmail(email, "USER").toLowerCase();
  const accountHash = createLoginAccountRateLimitIdentifierHash(scopedEmail);
  const user = {
    id: "backoff-user",
    email,
    displayName: "Member",
    passwordHash: await hashPassword("valid-backoff-login-password"),
    role: "USER",
    isActive: true,
    accountStatus: "ACTIVE"
  };
  const rows = new Map<string, RateLimitRow>([[accountHash, {
    identifierHash: accountHash,
    attempts: 19,
    windowStartedAt: start,
    blockedUntil: null,
    expiresAt: new Date(start.getTime() + 24 * 60 * 60 * 1000)
  }]]);
  const transaction = {
    $queryRaw: async () => [],
    loginRateLimit: {
      findUnique: async ({ where }: { where: { identifierHash: string } }) => rows.get(where.identifierHash) ?? null,
      create: async ({ data }: { data: RateLimitRow }) => { rows.set(data.identifierHash, data); },
      update: async ({ where, data }: { where: { identifierHash: string }; data: Partial<RateLimitRow> }) => {
        const existing = rows.get(where.identifierHash);
        if (!existing) throw new Error("Expected rate-limit row.");
        rows.set(where.identifierHash, { ...existing, ...data });
      },
      deleteMany: async ({ where }: { where: { identifierHash: { in: string[] } } }) => {
        let count = 0;
        for (const identifierHash of where.identifierHash.in) if (rows.delete(identifierHash)) count += 1;
        return { count };
      }
    },
    user: { findUnique: async () => user }
  } as unknown as Prisma.TransactionClient;
  const testPrisma = prisma as unknown as {
    $transaction: (callback: (client: Prisma.TransactionClient) => Promise<unknown>) => Promise<unknown>;
    loginRateLimit: { deleteMany: (args: unknown) => Promise<{ count: number }>; findMany?: () => Promise<unknown[]> };
    user: { findUnique: (args: unknown) => Promise<unknown> };
  };
  const originalTransaction = prisma.$transaction;
  const originalRateLimitDelegate = prisma.loginRateLimit;
  const originalUserDelegate = prisma.user;
  let passwordLookups = 0;
  testPrisma.$transaction = async (callback) => callback(transaction);
  testPrisma.loginRateLimit = { deleteMany: async () => ({ count: 0 }), findMany: async () => [] };
  testPrisma.user = { findUnique: async () => { passwordLookups += 1; return user; } };

  try {
    const firstWrong = await authenticateUserWithRateLimit(email, "wrong-20", start, "198.51.100.31", "USER");
    assert.deepEqual(firstWrong, { user: null, failureMode: "invalid-credentials" });
    assert.equal(rows.get(accountHash)?.attempts, 20);
    assert.equal(rows.get(accountHash)?.blockedUntil?.getTime(), start.getTime() + 30_000);
    assert.equal(passwordLookups, 1);

    const blockedDuringFirstBackoff = await authenticateUserWithRateLimit(
      email, "wrong-21", new Date(start.getTime() + 10_000), "198.51.100.32", "USER"
    );
    assert.deepEqual(blockedDuringFirstBackoff, { user: null, failureMode: "rate-limited" });
    assert.equal(rows.get(accountHash)?.attempts, 20, "another origin cannot verify a password during the shared cooldown");
    assert.equal(passwordLookups, 1);

    const recoveryProbe = await authenticateUserWithRateLimit(
      email, "wrong-21", new Date(start.getTime() + 30_000), "198.51.100.32", "USER"
    );
    assert.deepEqual(recoveryProbe, { user: null, failureMode: "invalid-credentials" });
    assert.equal(rows.get(accountHash)?.attempts, 21, "only one recovery probe is shared across every origin");
    assert.equal(rows.get(accountHash)?.blockedUntil?.getTime(), start.getTime() + 90_000);
    assert.equal(passwordLookups, 2);

    const blockedFromNewOrigin = await authenticateUserWithRateLimit(
      email, "valid-backoff-login-password", new Date(start.getTime() + 80_000), "198.51.100.33", "USER"
    );
    assert.deepEqual(blockedFromNewOrigin, { user: null, failureMode: "rate-limited" });
    assert.equal(passwordLookups, 2, "a second origin cannot bypass an active account backoff and run Argon2");

    const nextWrong = await authenticateUserWithRateLimit(
      email, "wrong-22", new Date(start.getTime() + 90_000), "198.51.100.33", "USER"
    );
    assert.deepEqual(nextWrong, { user: null, failureMode: "invalid-credentials" });
    assert.equal(rows.get(accountHash)?.attempts, 22);
    assert.equal(rows.get(accountHash)?.blockedUntil?.getTime(), start.getTime() + 210_000);
    assert.equal(passwordLookups, 3);

    const stillBlocked = await authenticateUserWithRateLimit(
      email, "valid-backoff-login-password", new Date(start.getTime() + 200_000), "198.51.100.34", "USER"
    );
    assert.deepEqual(stillBlocked, { user: null, failureMode: "rate-limited" });
    assert.equal(passwordLookups, 3);

    const eventualAccess = await authenticateUserWithRateLimit(
      email, "valid-backoff-login-password", new Date(start.getTime() + 210_000), "198.51.100.35", "USER"
    );
    assert.equal(eventualAccess.user?.id, user.id, "a correct password succeeds after the finite backoff expires");
    assert.equal(rows.has(accountHash), false, "success clears the account backoff");
    assert.equal(passwordLookups, 4);

    const legacyWindowStartedAt = new Date(start.getTime() + 200_000);
    const legacyBlockedUntil = new Date(legacyWindowStartedAt.getTime() + 15 * 60 * 1000);
    rows.set(accountHash, {
      identifierHash: accountHash,
      attempts: 20,
      windowStartedAt: legacyWindowStartedAt,
      blockedUntil: legacyBlockedUntil,
      expiresAt: new Date(legacyWindowStartedAt.getTime() + 24 * 60 * 60 * 1000)
    });
    const legacyBlock = await authenticateUserWithRateLimit(
      email, "valid-backoff-login-password", new Date(legacyWindowStartedAt.getTime() + 1_000), "198.51.100.34", "USER"
    );
    assert.deepEqual(legacyBlock, { user: null, failureMode: "rate-limited" });
    assert.equal(passwordLookups, 4, "legacy active blocks also avoid password verification across origins");

    const legacyRecovery = await authenticateUserWithRateLimit(
      email, "valid-backoff-login-password", legacyBlockedUntil, "198.51.100.35", "USER"
    );
    assert.equal(legacyRecovery.user?.id, user.id, "an existing fixed-window block expires instead of becoming permanent");
    assert.equal(rows.get(accountHash)?.attempts, 0, "a legacy fixed-window block clears after expiry");
    assert.equal(passwordLookups, 5);
  } finally {
    testPrisma.$transaction = originalTransaction as unknown as typeof testPrisma.$transaction;
    testPrisma.loginRateLimit = originalRateLimitDelegate as unknown as typeof testPrisma.loginRateLimit;
    testPrisma.user = originalUserDelegate as unknown as typeof testPrisma.user;
  }
});

test("a blocked IPv6 source stays blocked when it moves to another address in its /64", async () => {
  const now = new Date("2026-10-03T05:00:00.000Z");
  const sourceHash = createRateLimitIdentifierHash("login-source-failure:v3:unscoped:2001:db8:1:2::/64");
  const blocked = {
    identifierHash: sourceHash,
    attempts: 30,
    windowStartedAt: now,
    blockedUntil: new Date(now.getTime() + 60_000),
    expiresAt: new Date(now.getTime() + 24 * 60 * 60 * 1000)
  };
  const transaction = {
    $queryRaw: async () => [],
    loginRateLimit: {
      findUnique: async ({ where }: { where: { identifierHash: string } }) => where.identifierHash === sourceHash ? blocked : null,
      create: async () => {},
      update: async () => {}
    }
  } as unknown as Prisma.TransactionClient;
  const testPrisma = prisma as unknown as { $transaction: (callback: (client: Prisma.TransactionClient) => Promise<unknown>) => Promise<unknown> };
  const originalTransaction = prisma.$transaction;
  testPrisma.$transaction = (callback) => callback(transaction);
  try {
    const result = await authenticateUserWithRateLimit("member@example.invalid", "wrong", () => now, "2001:db8:1:2:ffff::1");
    assert.equal(result.failureMode, "rate-limited");
  } finally {
    prisma.$transaction = originalTransaction;
  }
});
