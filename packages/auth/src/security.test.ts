import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { prisma } from "@virki/database";
import {
  createTotpSecret,
  canApproveAccountRecovery,
  consumeApprovedAccountRecovery,
  decryptTotpSecret,
  disableTotp,
  encryptTotpSecret,
  getLoginCeremonyFailureStage,
  getApprovedAccountRecoveryExpiry,
  getPendingAccountRecoveryQueueWhere,
  getRecoveryActionBaseUrl,
  hashDeviceToken,
  hashEmailAddress,
  hashRecoveryRequestKey,
  hashRecoveryCode,
  hashSecurityCode,
  isAccountRecoveryEligible,
  isPublicAccountRecoveryEligible,
  isValidRecoveryCodeInput,
  getAccountSecurityState,
  listTrustedDevices,
  LoginCeremonyStartError,
  SecurityMutationError,
  lockActiveLoginAccountInTransaction,
  lockActiveRecoveryAccountInTransaction,
  lockAndExpireSiblingAccountRecoveriesInTransaction,
  revokeUserAuthenticationProofsInTransaction,
  revokeTrustedDevice,
  resolveLoginDeviceToken,
  startTotpEnrollment,
  verifySecurityCode,
  verifyLoginRecoveryCode,
  verifyTotpCode
} from "./security";
import {
  createLoginAccountRateLimitIdentifierHash,
  createLoginAttemptRateLimitIdentifierHash,
  createRateLimitIdentifierHash,
  scopeLoginRateLimitEmail
} from "./rate-limit-config";

test("login ceremony diagnostics expose only fixed failure stages", () => {
  assert.equal(getLoginCeremonyFailureStage(new LoginCeremonyStartError("outbox-enqueue")), "outbox-enqueue");
  assert.equal(getLoginCeremonyFailureStage(new Error("private database detail")), undefined);
});

test("recovery action URLs bind to configured installed surface hosts", () => {
  const hosts = { NODE_ENV: "production", VIRKI_PORTAL_HOSTNAME: "portal.example.test", VIRKI_HUB_HOSTNAME: "hub.example.test" };
  assert.equal(getRecoveryActionBaseUrl("USER", { ...hosts, VIRKI_PORTAL_URL: "https://portal.example.test" })?.origin,
    "https://portal.example.test");
  assert.equal(getRecoveryActionBaseUrl("ADMIN", { ...hosts, VIRKI_HUB_URL: "https://hub.example.test" })?.origin,
    "https://hub.example.test");
  assert.equal(getRecoveryActionBaseUrl("ADMIN", { ...hosts, VIRKI_HUB_URL: "https://wrong.example.test" }), null);
  assert.throws(() => getRecoveryActionBaseUrl("ADMIN", {
    NODE_ENV: "production", VIRKI_PORTAL_HOSTNAME: "portal.example.test", VIRKI_HUB_URL: "https://hub.example.test"
  }), /VIRKI_HUB_HOSTNAME is required in production/u);
});

test("session-bound TOTP enrollment refuses revoked sessions and rechecks expiry after success audit", async (context) => {
  const originalTransaction = Object.getOwnPropertyDescriptor(prisma, "$transaction");
  assert.ok(originalTransaction);
  const oldEnv = process.env.NODE_ENV;
  process.env.NODE_ENV = "test";
  context.after(() => {
    Object.defineProperty(prisma, "$transaction", originalTransaction);
    if (oldEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = oldEnv;
  });
  let mode: "revoked" | "valid" | "expires-after-audit" = "revoked";
  let sessionChecks = 0;
  const writes: string[] = [];
  const transaction = {
    $queryRaw: async (query: TemplateStringsArray, ...params: unknown[]) => {
      const statement = query.join("?");
      if (statement.includes('FROM "Session"')) {
        sessionChecks += 1;
        assert.deepEqual(params, ["session-1", "user-1", "USER"]);
        assert.match(statement, /"revokedAt" IS NULL[\s\S]*clock_timestamp\(\)/u);
        return mode === "revoked" || (mode === "expires-after-audit" && sessionChecks === 2) ? [] : [{ id: "session-1" }];
      }
      assert.match(statement, /FROM "User"[\s\S]*FOR UPDATE/u);
      return [{ id: "user-1" }];
    },
    totpFactor: {
      findUnique: async () => null,
      upsert: async () => { writes.push("totp-write"); return {}; }
    },
    trustedDevice: { updateMany: async () => { writes.push("device-invalidation"); return { count: 0 }; } },
    deviceChallenge: { updateMany: async () => { writes.push("challenge-revocation"); return { count: 0 }; } },
    auditLog: { create: async () => { writes.push("success-audit"); return {}; } }
  };
  Object.defineProperty(prisma, "$transaction", {
    ...originalTransaction,
    value: async (operation: (tx: never) => Promise<unknown>) => operation(transaction as never)
  });
  const bound = { id: "session-1", role: "USER" } as const;
  await assert.rejects(startTotpEnrollment("user-1", "user@example.invalid", bound), SecurityMutationError);
  assert.deepEqual(writes, [], "a revoked session cannot stage a factor write or success audit");
  assert.equal(sessionChecks, 1);

  mode = "valid";
  sessionChecks = 0;
  const enrollment = await startTotpEnrollment("user-1", "user@example.invalid", bound);
  assert.match(enrollment.uri, /^otpauth:\/\/totp\//u);
  assert.deepEqual(writes, ["device-invalidation", "challenge-revocation", "totp-write", "success-audit"]);
  assert.equal(sessionChecks, 2, "session must be locked and checked again after audit");

  mode = "expires-after-audit";
  sessionChecks = 0;
  writes.length = 0;
  await assert.rejects(startTotpEnrollment("user-1", "user@example.invalid", bound), SecurityMutationError);
  assert.deepEqual(writes, ["device-invalidation", "challenge-revocation", "totp-write", "success-audit"],
    "the final session check must reject even after all writes were staged in the transaction");
  assert.equal(sessionChecks, 2);
});

test("session-bound trusted-device revocation checks current actor session before and after audit", async (context) => {
  const originalTransaction = Object.getOwnPropertyDescriptor(prisma, "$transaction");
  assert.ok(originalTransaction);
  context.after(() => Object.defineProperty(prisma, "$transaction", originalTransaction));
  let sessionValid = false;
  let sessionReads = 0;
  const operations: string[] = [];
  let selectorWhere: unknown;
  const sessionRevocations: Array<{ where: Record<string, unknown>; data: { revokedAt: unknown } }> = [];
  const transaction = {
    $queryRaw: async (query: TemplateStringsArray, ...params: unknown[]) => {
      const statement = query.join("?");
      if (statement.includes('FROM "Session"')) {
        sessionReads += 1;
        assert.deepEqual(params, ["session-2", "user-2", "ADMIN"]);
        return sessionValid ? [{ id: "session-2" }] : [];
      }
      assert.match(statement, /FROM "User"[\s\S]*FOR UPDATE/u);
      assert.deepEqual(params, ["user-2", "ADMIN"]);
      return [{ id: "user-2" }];
    },
    trustedDevice: {
      findFirst: async (args: { where: unknown }) => { selectorWhere = args.where; return { id: "device-id", deviceIdHash: "device-hash" }; },
      updateMany: async () => { operations.push("revoke-device"); return { count: 1 }; }
    },
    session: {
      updateMany: async (args: { where: Record<string, unknown>; data: { revokedAt: unknown } }) => {
        sessionRevocations.push(args);
        operations.push(typeof args.where.id === "string" ? "revoke-actor-session" : "revoke-device-sessions");
        return { count: 1 };
      }
    },
    deviceChallenge: { updateMany: async () => { operations.push("revoke-challenges"); return { count: 1 }; } },
    auditLog: { create: async () => { operations.push("success-audit"); return {}; } }
  };
  Object.defineProperty(prisma, "$transaction", {
    ...originalTransaction,
    value: async (operation: (tx: never) => Promise<unknown>) => operation(transaction as never)
  });
  const args = ["user-2", { legacyDeviceKey: "D".repeat(32) }, { id: "session-2", role: "ADMIN" }] as const;
  await assert.rejects(revokeTrustedDevice(...args), SecurityMutationError);
  assert.deepEqual(operations, []);
  assert.equal(sessionReads, 1);

  sessionValid = true;
  sessionReads = 0;
  await revokeTrustedDevice(...args);
  assert.deepEqual(selectorWhere, { deviceKeyHash: hashRecoveryRequestKey("D".repeat(32)), userId: "user-2" },
    "legacy forms must be resolved by a digest without querying a plaintext selector column");
  assert.deepEqual(operations, ["revoke-device", "revoke-device-sessions", "revoke-challenges", "success-audit", "revoke-actor-session"]);
  assert.deepEqual(sessionRevocations.map(({ where }) => where), [
    { userId: "user-2", deviceIdHash: "device-hash", revokedAt: null, id: { not: "session-2" } },
    { id: "session-2", userId: "user-2", deviceIdHash: "device-hash", revokedAt: null }
  ]);
  assert.ok(sessionRevocations.every(({ data }) => data.revokedAt instanceof Date));
  assert.equal(sessionReads, 2);
});

test("TOTP disable accepts its own atomic session revocation but rejects expiry after the audit", async (context) => {
  const originalTransaction = Object.getOwnPropertyDescriptor(prisma, "$transaction");
  assert.ok(originalTransaction);
  const previousNodeEnv = process.env.NODE_ENV;
  process.env.NODE_ENV = "test";
  context.after(() => {
    Object.defineProperty(prisma, "$transaction", originalTransaction);
    if (previousNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = previousNodeEnv;
  });
  const now = new Date(0);
  const factorCiphertext = encryptTotpSecret("JBSWY3DPEHPK3PXP", { NODE_ENV: "test" });
  const actions: string[] = [];
  let expireAfterAudit = false;
  let sessionReads = 0;
  const transaction = {
    $queryRaw: async (query: TemplateStringsArray, ...params: unknown[]) => {
      const statement = query.join("?");
      if (statement.includes('FROM "Session"')) {
        sessionReads += 1;
        assert.deepEqual(params.slice(0, 3), ["session-disable", "user-disable", "USER"]);
        if (sessionReads === 1) assert.match(statement, /"revokedAt" IS NULL[\s\S]*FOR UPDATE OF s/u);
        if (sessionReads === 2) {
          assert.deepEqual(params[3], now, "post-audit check must bind the own revocation timestamp");
          assert.match(statement, /"revokedAt" = \(\? AT TIME ZONE 'UTC'\)[\s\S]*clock_timestamp\(\)/u);
        }
        return expireAfterAudit && sessionReads === 2 ? [] : [{ id: "session-disable" }];
      }
      if (statement.includes('FROM "User"')) return [{ id: "user-disable" }];
      return [{ locked: true }]; // disposable mock for the security-proof limiter
    },
    loginRateLimit: { findUnique: async () => null, create: async () => ({}) },
    totpFactor: {
      findUnique: async () => ({ id: "totp-1", secretCiphertext: factorCiphertext, status: "ACTIVE", lastUsedStep: null }),
      updateMany: async () => { actions.push("factor-revoked"); return { count: 1 }; }
    },
    user: { update: async () => ({}) },
    recoveryCode: { deleteMany: async () => ({ count: 0 }) },
    trustedDevice: { updateMany: async () => ({ count: 0 }) },
    deviceChallenge: { updateMany: async () => ({ count: 0 }) },
    securityElevation: { updateMany: async () => ({ count: 0 }) },
    session: { updateMany: async () => { actions.push("session-self-revoked"); return { count: 1 }; } },
    oidcArtifact: { deleteMany: async () => ({ count: 0 }) },
    auditLog: { create: async () => { actions.push("success-audit"); return {}; } }
  };
  Object.defineProperty(prisma, "$transaction", {
    ...originalTransaction,
    value: async (operation: (tx: never) => Promise<unknown>) => operation(transaction as never)
  });
  const session = { id: "session-disable", role: "USER" } as const;
  await disableTotp("user-disable", "282760", now, session);
  assert.deepEqual(actions, ["factor-revoked", "session-self-revoked", "success-audit"]);
  assert.equal(sessionReads, 2);

  expireAfterAudit = true;
  sessionReads = 0;
  actions.length = 0;
  await assert.rejects(disableTotp("user-disable", "282760", now, session), SecurityMutationError);
  assert.deepEqual(actions, ["factor-revoked", "session-self-revoked", "success-audit"]);
  assert.equal(sessionReads, 2);
});

test("TOTP secrets are encrypted and never returned from ciphertext", () => {
  const secret = createTotpSecret();
  const encrypted = encryptTotpSecret(secret, { NODE_ENV: "test" });
  assert.notEqual(encrypted, secret);
  assert.equal(decryptTotpSecret(encrypted, { NODE_ENV: "test" }), secret);
  assert.match(hashDeviceToken("opaque-device-token"), /^[a-f0-9]{64}$/);
});

test("TOTP secrets remain readable only during a configured one-key rotation overlap", () => {
  const previousKey = "12".repeat(32);
  const currentKey = "34".repeat(32);
  const previousEnv = { NODE_ENV: "production", VIRKI_TOTP_ENCRYPTION_KEY: previousKey } as NodeJS.ProcessEnv;
  const rotatingEnv = {
    NODE_ENV: "production",
    VIRKI_TOTP_ENCRYPTION_KEY: currentKey,
    VIRKI_TOTP_ENCRYPTION_KEY_PREVIOUS: previousKey
  } as NodeJS.ProcessEnv;
  const legacyCiphertext = encryptTotpSecret("legacy-totp-seed", previousEnv);

  assert.equal(decryptTotpSecret(legacyCiphertext, rotatingEnv), "legacy-totp-seed");

  const currentCiphertext = encryptTotpSecret("current-totp-seed", rotatingEnv);
  assert.equal(decryptTotpSecret(currentCiphertext, {
    NODE_ENV: "production",
    VIRKI_TOTP_ENCRYPTION_KEY: currentKey
  } as NodeJS.ProcessEnv), "current-totp-seed");
  assert.throws(() => decryptTotpSecret(legacyCiphertext, {
    NODE_ENV: "production",
    VIRKI_TOTP_ENCRYPTION_KEY: currentKey
  } as NodeJS.ProcessEnv), SecurityMutationError);
});

test("TOTP decryption rejects a malformed configured previous key", () => {
  const env = {
    NODE_ENV: "production",
    VIRKI_TOTP_ENCRYPTION_KEY: "56".repeat(32),
    VIRKI_TOTP_ENCRYPTION_KEY_PREVIOUS: "not-a-valid-key"
  } as NodeJS.ProcessEnv;
  const ciphertext = encryptTotpSecret("synthetic-totp-seed", {
    NODE_ENV: "production",
    VIRKI_TOTP_ENCRYPTION_KEY: env.VIRKI_TOTP_ENCRYPTION_KEY
  } as NodeJS.ProcessEnv);

  assert.throws(() => decryptTotpSecret(ciphertext, env), SecurityMutationError);
});

test("TOTP ciphertexts reject shortened authentic GCM tags", () => {
  const env = { NODE_ENV: "test" };
  const parts = encryptTotpSecret(createTotpSecret(), env).split(":");
  parts[2] = Buffer.from(parts[2], "base64url").subarray(0, 4).toString("base64url");
  assert.throws(() => decryptTotpSecret(parts.join(":"), env));
});

test("login replaces an unknown caller-selected device token before it can be trusted", () => {
  const attackerToken = "A".repeat(48);
  const resolved = resolveLoginDeviceToken(attackerToken, null);

  assert.equal(resolved.isTrusted, false);
  assert.notEqual(resolved.deviceToken, attackerToken);
  assert.match(resolved.deviceToken, /^[A-Za-z0-9_-]{32,100}$/u);
});

test("login replaces revoked or malformed device tokens and reuses only an active trusted device", () => {
  const knownToken = "T".repeat(48);
  const revoked = resolveLoginDeviceToken(knownToken, { status: "TRUSTED", revokedAt: new Date() });
  const malformed = resolveLoginDeviceToken("bad", { status: "TRUSTED", revokedAt: null });
  const trusted = resolveLoginDeviceToken(knownToken, { status: "TRUSTED", revokedAt: null });

  assert.equal(revoked.isTrusted, false);
  assert.notEqual(revoked.deviceToken, knownToken);
  assert.equal(malformed.isTrusted, false);
  assert.notEqual(malformed.deviceToken, "bad");
  assert.deepEqual(trusted, { deviceToken: knownToken, isTrusted: true });
});

test("TOTP confirmation accepts the RFC vector and rejects same-window replay", () => {
  const secret = "JBSWY3DPEHPK3PXP";
  const now = new Date(0);
  assert.equal(verifyTotpCode(secret, "282760", now, null), 0);
  assert.equal(verifyTotpCode(`${secret}====`, "282760", now, null), 0);
  assert.equal(verifyTotpCode(secret, "282760", now, 0), null);
  assert.equal(verifyTotpCode(secret, "000000", now, null), null);
});

test("short security codes accept only the keyed versioned digest while recovery codes stay normalized", () => {
  const env = { NODE_ENV: "test" };
  const stored = hashSecurityCode("123456", env);
  assert.match(stored, /^h2:[a-f0-9]{64}$/u);
  assert.equal(verifySecurityCode("123456", stored, env), true);
  assert.equal(verifySecurityCode("654321", stored, env), false);
  // Unkeyed legacy SHA-256 code hashes are no longer accepted.
  assert.equal(verifySecurityCode("123456", "8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92", env), false);
  assert.equal(hashRecoveryCode("ab-cd"), hashRecoveryCode("AB CD"));
});

test("recovery-code format is checked before starting the email-proof step", () => {
  assert.equal(isValidRecoveryCodeInput("A1B2C3D4E5F6071829"), true);
  assert.equal(isValidRecoveryCodeInput("A1B2-C3D4-E5F6-0718-29"), true);
  assert.equal(isValidRecoveryCodeInput("A1B2C3D4E5F60718"), false);
  assert.equal(isValidRecoveryCodeInput("A1B2C3D4E5F60718XZ"), false);
});

test("login recovery checks the unused code before email proof and rate-limits failed code checks", async (context) => {
  const oldEnv = process.env.NODE_ENV;
  process.env.NODE_ENV = "test";
  context.after(() => {
    if (oldEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = oldEnv;
  });
  const userId = "user-recovery-123";
  const ceremonyId = "ceremony-recovery-123456789";
  const deviceToken = "D".repeat(48);
  const email = "recovery-user@example.test";
  const emailNormalized = email.toLowerCase();
  const now = new Date("2026-10-19T12:00:00.000Z");
  const challenge = {
    id: "challenge-recovery-1",
    userId,
    deviceIdHash: hashDeviceToken(deviceToken),
    emailAddressHash: hashEmailAddress(emailNormalized),
    emailVerifiedAt: null as Date | null,
    requiresTotp: true,
    status: "VERIFIED",
    expiresAt: new Date(now.getTime() + 60_000),
    consumedAt: null,
    user: {
      email,
      emailNormalized,
      displayName: "Recovery user",
      role: "USER",
      isActive: true,
      accountStatus: "ACTIVE",
      secondFactorMethod: "TOTP",
      totpFactor: { id: "factor-recovery-1", status: "ACTIVE", lastUsedStep: null }
    }
  };
  const rateLimits = new Map<string, { attempts: number; windowStartedAt: Date; blockedUntil: Date | null; expiresAt: Date }>();
  let challengeUpdates = 0;
  let emailsQueued = 0;
  let recoveryLookups = 0;
  const recoveryCode = "A1B2C3D4E5F6071829";
  const transaction = {
    $queryRaw: async (strings: TemplateStringsArray) => strings.join("").includes('FROM "User"') ? [{ id: userId }] : [],
    deviceChallenge: {
      findUnique: async () => challenge,
      updateMany: async () => { challengeUpdates += 1; return { count: 1 }; }
    },
    loginRateLimit: {
      findUnique: async ({ where }: { where: { identifierHash: string } }) => rateLimits.get(where.identifierHash) ?? null,
      create: async ({ data }: { data: { identifierHash: string; attempts: number; windowStartedAt: Date; blockedUntil: Date | null; expiresAt: Date } }) => {
        const row = { ...data };
        rateLimits.set(data.identifierHash, row);
        return row;
      },
      update: async ({ where, data }: { where: { identifierHash: string }; data: Partial<{ attempts: number; windowStartedAt: Date; blockedUntil: Date | null; expiresAt: Date }> }) => {
        const row = rateLimits.get(where.identifierHash)!;
        Object.assign(row, data);
        return row;
      }
    },
    emailOutboxMessage: { upsert: async () => { emailsQueued += 1; return { id: "email-1" }; } },
    recoveryCode: {
      findFirst: async ({ where }: { where: { userId: string; codeHash: string; usedAt: null } }) => {
        recoveryLookups += 1;
        assert.equal(where.userId, userId);
        assert.equal(where.usedAt, null);
        return where.codeHash === hashRecoveryCode(recoveryCode) ? { id: "recovery-code-1" } : null;
      }
    }
  };
  const originalTransaction = Object.getOwnPropertyDescriptor(prisma, "$transaction");
  assert.ok(originalTransaction);
  Object.defineProperty(prisma, "$transaction", {
    ...originalTransaction,
    value: async (operation: (value: never) => Promise<unknown>) => operation(transaction as never)
  });
  context.after(() => Object.defineProperty(prisma, "$transaction", originalTransaction));

  await assert.rejects(verifyLoginRecoveryCode(ceremonyId, "anything", deviceToken, now), SecurityMutationError);
  assert.equal(challengeUpdates, 0);
  assert.equal(emailsQueued, 0);
  assert.equal(rateLimits.size, 0);
  assert.equal(recoveryLookups, 0, "malformed input does not perform a recovery-code lookup");

  await assert.rejects(verifyLoginRecoveryCode(ceremonyId, "0".repeat(18), deviceToken, now, "USER", "192.0.2.10"), SecurityMutationError);
  assert.equal(challengeUpdates, 0);
  assert.equal(emailsQueued, 0, "an unknown recovery code cannot reopen the challenge or queue email");
  assert.equal(rateLimits.size, 2, "failed recovery-code proof spends account and ceremony verification attempts only");
  assert.deepEqual([...rateLimits.values()].map(({ attempts }) => attempts), [1, 1]);
  assert.equal(recoveryLookups, 1);

  assert.deepEqual(await verifyLoginRecoveryCode(ceremonyId, recoveryCode, deviceToken, now, "USER", "192.0.2.10"), { kind: "EMAIL_REQUIRED" });
  assert.equal(challengeUpdates, 1);
  assert.equal(emailsQueued, 1, "valid code proof allows the existing email step");
  assert.equal(rateLimits.size, 5, "email sending keeps account, trusted-device, and source quotas");
  assert.deepEqual([...rateLimits.keys()].sort(), [
    `login-email-ceremony-account:${userId}`,
    `login-email-ceremony-device:${userId}:${challenge.deviceIdHash}`,
    "login-email-ceremony-source:192.0.2.10",
    `login-verification:${challenge.id}`,
    `login-verification-user:${userId}`
  ].map((identifier) => createRateLimitIdentifierHash(identifier)).sort());
  assert.deepEqual([...rateLimits.values()].map(({ attempts }) => attempts), [1, 1, 1, 1, 1], "a valid proof is refunded from verification buckets");
  assert.equal(recoveryLookups, 2);

  challenge.emailVerifiedAt = now;
  await assert.rejects(verifyLoginRecoveryCode(ceremonyId, "anything", deviceToken, now), SecurityMutationError);
  assert.equal(challengeUpdates, 1);
  assert.equal(emailsQueued, 1);
  assert.equal(rateLimits.size, 5);
  assert.deepEqual([...rateLimits.values()].map(({ attempts }) => attempts), [2, 2, 1, 1, 1]);
  assert.equal(recoveryLookups, 2);
});

test("security counts exclude used recovery codes and devices beyond the trust lifetime", async () => {
  const now = new Date("2026-10-19T12:00:00.000Z");
  const userFindUnique = prisma.user.findUnique;
  const deviceFindMany = prisma.trustedDevice.findMany;
  let userQuery: unknown;
  let deviceQuery: unknown;
  prisma.user.findUnique = (async (args: unknown) => {
    userQuery = args;
    return { secondFactorMethod: "TOTP", emailVerifiedAt: now, totpFactor: { status: "ACTIVE", confirmedAt: now }, _count: { recoveryCodes: 4, trustedDevices: 2 } };
  }) as unknown as typeof userFindUnique;
  prisma.trustedDevice.findMany = (async (args: unknown) => {
    deviceQuery = args;
    return [];
  }) as typeof deviceFindMany;
  try {
    await getAccountSecurityState("user-1", now);
    await listTrustedDevices("user-1", now);
    const userSelect = (userQuery as { select: { _count: { select: Record<string, unknown> } } }).select;
    assert.deepEqual(userSelect._count.select.recoveryCodes, { where: { usedAt: null } });
    assert.deepEqual(userSelect._count.select.trustedDevices, {
      where: { status: "TRUSTED", revokedAt: null, createdAt: { gt: new Date(now.getTime() - 180 * 24 * 60 * 60 * 1000) } }
    });
    assert.deepEqual((deviceQuery as { where: unknown }).where, {
      userId: "user-1",
      status: "TRUSTED",
      revokedAt: null,
      createdAt: { gt: new Date(now.getTime() - 180 * 24 * 60 * 60 * 1000) }
    });
    assert.deepEqual((deviceQuery as { select: unknown }).select, { id: true, label: true, lastSeenAt: true, createdAt: true },
      "the account security page must receive only the row ID needed for revocation, never the selector digest or legacy key");
  } finally {
    prisma.user.findUnique = userFindUnique;
    prisma.trustedDevice.findMany = deviceFindMany;
  }
});

test("administrator recovery queue excludes requests at or past expiry", () => {
  const now = new Date("2026-10-02T12:00:00.000Z");
  const predicate = getPendingAccountRecoveryQueueWhere(now);
  assert.equal(predicate.status, "PENDING");
  assert.deepEqual(predicate.expiresAt, { gt: now });
  assert.deepEqual(predicate.OR, [
    { purpose: "INVITATION", recoveryProofs: { isEmpty: true }, emailVerifiedAt: { not: null } },
    { purpose: "RECOVERY", recoveryAdminReview: true, recoveryProofs: { has: "EMAIL" }, emailVerifiedAt: { not: null } },
    { purpose: "RECOVERY", recoveryAdminReview: true, recoveryProofs: { has: "TOTP" }, recoveryTotpVerifiedAt: { not: null } },
    { purpose: "RECOVERY", recoveryAdminReview: true, recoveryProofs: { has: "PASSKEY" }, recoveryPasskeyVerifiedAt: { not: null } },
    { purpose: "RECOVERY", recoveryRole: "USER", recoveryAdminReview: true, recoveryProofs: { has: "RECOVERY_CODE" }, recoveryCodeVerifiedAt: { not: null } }
  ]);
  assert.deepEqual(predicate.user, { role: { in: ["USER", "ADMIN"] }, isActive: true, accountStatus: "ACTIVE" });
  assert.deepEqual(getPendingAccountRecoveryQueueWhere(now, "admin-1").user, {
    role: { in: ["USER", "ADMIN"] }, isActive: true, accountStatus: "ACTIVE", id: { not: "admin-1" }
  });
});

test("recovery role policy isolates portal requests and requires a different active Admin to approve", () => {
  const activeUser = { id: "user-1", role: "USER", isActive: true, accountStatus: "ACTIVE" };
  const activeAdmin = { id: "admin-1", role: "ADMIN", isActive: true, accountStatus: "ACTIVE" };
  const reviewer = { id: "admin-2", role: "ADMIN" };

  assert.equal(isPublicAccountRecoveryEligible(activeUser), true);
  assert.equal(isPublicAccountRecoveryEligible(activeAdmin), false);
  assert.equal(isAccountRecoveryEligible(activeAdmin, "ADMIN"), true);
  assert.equal(isAccountRecoveryEligible(activeUser, "ADMIN"), false);
  assert.equal(isPublicAccountRecoveryEligible({ ...activeUser, isActive: false }), false);
  assert.equal(isPublicAccountRecoveryEligible({ ...activeUser, accountStatus: "SUSPENDED" }), false);
  assert.equal(canApproveAccountRecovery(reviewer, activeUser), true);
  assert.equal(canApproveAccountRecovery(reviewer, activeAdmin), true);
  assert.equal(canApproveAccountRecovery({ id: activeUser.id, role: "ADMIN" }, activeUser), false);
  assert.equal(canApproveAccountRecovery({ id: activeAdmin.id, role: "ADMIN" }, activeAdmin), false);
  assert.equal(canApproveAccountRecovery(reviewer, { ...activeAdmin, isActive: false }), false);
});

test("approved account recovery gets a fresh completion window", () => {
  const approvedAt = new Date("2026-10-02T12:00:00.000Z");

  assert.equal(getApprovedAccountRecoveryExpiry(approvedAt).toISOString(), "2026-10-02T12:30:00.000Z");
});

test("recovery state transitions serialize on the active account row", async () => {
  let query = "";
  let values: unknown[] = [];
  const transaction = {
    $queryRaw: async (strings: TemplateStringsArray, ...parameters: unknown[]) => {
      query = strings.join("?");
      values = parameters;
      return [{ id: "user-a" }];
    }
  } as never;

  assert.equal(await lockActiveRecoveryAccountInTransaction(transaction, "user-a"), true);
  assert.match(query, /"role" = \?::"UserRole"[\s\S]*"isActive" = TRUE[\s\S]*"accountStatus" = 'ACTIVE'[\s\S]*FOR UPDATE/u);
  assert.deepEqual(values, ["user-a", "USER"]);
  values = [];
  await lockActiveRecoveryAccountInTransaction(transaction, "admin-a", "ADMIN");
  assert.deepEqual(values, ["admin-a", "ADMIN"]);
});

for (const role of ["USER", "ADMIN"] as const) {
test(`approved ${role} password recovery atomically invalidates old passkeys, TOTP and recovery codes`, async (context) => {
  type MutationArgs = { data?: Record<string, unknown> };
  const userId = `${role.toLowerCase()}-recovery-1`;
  const requestId = "recovery-request-1";
  const requestKey = "R".repeat(32);
  const email = `recovery-${role.toLowerCase()}@example.test`;
  const emailNormalized = email.toLowerCase();
  const now = new Date("2026-10-05T12:00:00.000Z");
  const totpFactor = { id: "totp-factor-1", userId, status: "ACTIVE", secretCiphertext: "encrypted-test-factor", keyVersion: 1, lastUsedStep: 123 };
  const recoveryCodes = [
    { id: "recovery-code-1", userId, codeHash: "recovery-hash-1", usedAt: null },
    { id: "recovery-code-2", userId, codeHash: "recovery-hash-2", usedAt: null }
  ];
  const user = {
    email,
    emailNormalized,
    displayName: "Recovery user",
    role,
    isActive: true,
    accountStatus: "ACTIVE",
    secondFactorMethod: "TOTP",
    totpFactor,
    recoveryCodes
  };
  const request = {
    id: requestId,
    requestKeyHash: createHash("sha256").update(requestKey, "utf8").digest("hex"),
    userId,
    emailAddressHash: createHash("sha256").update(emailNormalized, "utf8").digest("hex"),
    purpose: "INVITATION",
    status: "APPROVED",
    recoveryProofs: [],
    recoveryBrowserHash: null,
    recoveryAdminReview: true,
    emailVerifiedAt: now,
    expiresAt: new Date(now.getTime() + 60_000),
    user
  };
  const mfaOperations: string[] = [];
  const revocations = { sessions: 0, elevations: 0, devices: 0, challenges: 0, oidcArtifacts: 0, passkeys: 0, passkeyChallenges: 0 };
  const scopedLoginEmail = scopeLoginRateLimitEmail(email, role).toLowerCase();
  const accountLoginLimitHash = createLoginAccountRateLimitIdentifierHash(scopedLoginEmail);
  const sourceLoginLimitHash = createLoginAttemptRateLimitIdentifierHash(scopedLoginEmail, "203.0.113.25");
  const loginRateLimitRows = new Map<string, { identifierHash: string; attempts: number; windowStartedAt: Date; blockedUntil: Date | null; expiresAt: Date }>([
    [accountLoginLimitHash, { identifierHash: accountLoginLimitHash, attempts: 25, windowStartedAt: now, blockedUntil: new Date(now.getTime() + 60_000), expiresAt: new Date(now.getTime() + 24 * 60 * 60 * 1000) }],
    [sourceLoginLimitHash, { identifierHash: sourceLoginLimitHash, attempts: 3, windowStartedAt: now, blockedUntil: null, expiresAt: new Date(now.getTime() + 24 * 60 * 60 * 1000) }]
  ]);
  let oidcAccountIdHash: unknown;
  let requestStatus = "APPROVED";
  let passwordHash = "old-password-hash";
  let userUpdateData: Record<string, unknown> | undefined;
  let auditEvent = "";

  const transaction = {
    $queryRaw: async (query: TemplateStringsArray) =>
      query.join("").includes('FROM "User"') || query.join("").includes('FROM "AccountRecoveryRequest"')
        ? [{ id: userId }] : [],
    $executeRaw: async () => {
      requestStatus = "CONSUMED";
      return 1;
    },
    loginRateLimit: {
      findUnique: async ({ where }: { where: { identifierHash: string } }) => loginRateLimitRows.get(where.identifierHash) ?? null,
      create: async ({ data }: { data: { identifierHash: string; attempts: number; windowStartedAt: Date; blockedUntil: Date | null; expiresAt: Date } }) => {
        loginRateLimitRows.set(data.identifierHash, data);
        return data;
      },
      update: async ({ where, data }: { where: { identifierHash: string }; data: Partial<{ attempts: number; windowStartedAt: Date; blockedUntil: Date | null; expiresAt: Date }> }) => {
        const current = loginRateLimitRows.get(where.identifierHash);
        if (!current) throw new Error("Expected rate-limit row.");
        loginRateLimitRows.set(where.identifierHash, { ...current, ...data });
        return { count: 1 };
      },
      deleteMany: async ({ where }: { where: { identifierHash: string | { in: string[] } } }) => {
        const identifiers = typeof where.identifierHash === "string" ? [where.identifierHash] : where.identifierHash.in;
        let count = 0;
        for (const identifierHash of identifiers) if (loginRateLimitRows.delete(identifierHash)) count += 1;
        return { count };
      }
    },
    accountRecoveryRequest: {
      findUnique: async () => ({ ...request, status: requestStatus }),
      updateMany: async ({ data }: MutationArgs) => {
        if (data?.status === "CONSUMED") requestStatus = "CONSUMED";
        return { count: 1 };
      }
    },
    user: {
      update: async ({ data }: MutationArgs) => {
        userUpdateData = data;
        passwordHash = String(data?.passwordHash ?? "");
        return { id: userId };
      }
    },
    emailOutboxMessage: { upsert: async () => ({ id: "outbox-message-1" }) },
    session: {
      updateMany: async () => { revocations.sessions += 1; return { count: 1 }; }
    },
    securityElevation: {
      updateMany: async () => { revocations.elevations += 1; return { count: 1 }; }
    },
    trustedDevice: {
      updateMany: async () => { revocations.devices += 1; return { count: 1 }; }
    },
    deviceChallenge: {
      updateMany: async () => { revocations.challenges += 1; return { count: 1 }; }
    },
    oidcArtifact: {
      deleteMany: async ({ where }: { where: { accountIdHash?: unknown } }) => { revocations.oidcArtifacts += 1; oidcAccountIdHash = where.accountIdHash; return { count: 2 }; }
    },
    passkeyCredential: {
      updateMany: async () => { revocations.passkeys += 1; return { count: 1 }; }
    },
    passkeyChallenge: {
      updateMany: async () => { revocations.passkeyChallenges += 1; return { count: 1 }; }
    },
    totpFactor: {
      updateMany: async () => { mfaOperations.push("totp-update"); totpFactor.status = "REVOKED"; return { count: 1 }; },
      deleteMany: async () => { mfaOperations.push("totp-delete"); return { count: 1 }; }
    },
    recoveryCode: {
      updateMany: async () => { mfaOperations.push("recovery-code-update"); return { count: 1 }; },
      deleteMany: async () => { mfaOperations.push("recovery-code-delete"); recoveryCodes.length = 0; return { count: 1 }; }
    },
    auditLog: {
      create: async ({ data }: MutationArgs) => {
        auditEvent = String(data?.eventType ?? "");
        return { id: "audit-entry-1" };
      }
    }
  };

  const recoveryRequestDelegate = prisma.accountRecoveryRequest;
  const adminCredentialDelegate = prisma.administrativeCredential;
  const originalFindUnique = Object.getOwnPropertyDescriptor(recoveryRequestDelegate, "findUnique");
  const originalAdminFindUnique = Object.getOwnPropertyDescriptor(adminCredentialDelegate, "findUnique");
  const originalTransaction = Object.getOwnPropertyDescriptor(prisma, "$transaction");
  assert.ok(originalFindUnique && originalAdminFindUnique && originalTransaction);
  let purposeWasSelected = false;
  Object.defineProperty(recoveryRequestDelegate, "findUnique", {
    ...originalFindUnique,
    value: async (input: { select?: { purpose?: boolean } }) => {
      purposeWasSelected = input.select?.purpose === true;
      return request;
    }
  });
  // Normal ADMIN password recovery may not reuse the separately protected
  // administrative credential; this fixture models no active admin credential.
  Object.defineProperty(adminCredentialDelegate, "findUnique", { ...originalAdminFindUnique, value: async () => null });
  Object.defineProperty(prisma, "$transaction", {
    ...originalTransaction,
    value: async (operation: (value: never) => Promise<unknown>) => operation(transaction as never)
  });
  context.after(() => {
    Object.defineProperty(recoveryRequestDelegate, "findUnique", originalFindUnique);
    Object.defineProperty(adminCredentialDelegate, "findUnique", originalAdminFindUnique);
    Object.defineProperty(prisma, "$transaction", originalTransaction);
  });

  await consumeApprovedAccountRecovery(requestId, requestKey, "new password for recovery", now, role);

  assert.equal(purposeWasSelected, true, "invitation completion must select the persisted purpose it validates");
  assert.equal(requestStatus, "CONSUMED");
  assert.notEqual(passwordHash, "old-password-hash");
  assert.deepEqual(Object.keys(userUpdateData ?? {}).sort(), ["emailVerifiedAt", "passwordHash", "secondFactorMethod"]);
  assert.equal(userUpdateData?.emailVerifiedAt, now);
  assert.equal(userUpdateData?.secondFactorMethod, "EMAIL");
  assert.deepEqual(revocations, { sessions: 1, elevations: 1, devices: 1, challenges: 1, oidcArtifacts: 1, passkeys: 1, passkeyChallenges: 1 });
  assert.equal(oidcAccountIdHash, createHash("sha256").update(userId, "utf8").digest("hex"));
  assert.deepEqual(mfaOperations, ["totp-update", "recovery-code-delete"]);
  assert.equal(totpFactor.status, "REVOKED");
  assert.equal(userUpdateData?.secondFactorMethod, "EMAIL");
  assert.deepEqual(recoveryCodes, []);
  assert.equal(loginRateLimitRows.has(accountLoginLimitHash), false, "password recovery clears the account-wide password backoff");
  assert.equal(loginRateLimitRows.has(sourceLoginLimitHash), true, "recovery preserves the existing origin-specific request budget");
  assert.equal(auditEvent, "ACCOUNT_RECOVERY_CONSUMED");
});
}

test("login verification locks the account under the role allowed by its current surface", async () => {
  let query = "";
  let values: unknown[] = [];
  const transaction = {
    $queryRaw: async (strings: TemplateStringsArray, ...parameters: unknown[]) => {
      query = strings.join("?");
      values = parameters;
      return [{ id: "admin-a" }];
    }
  } as never;

  assert.equal(await lockActiveLoginAccountInTransaction(transaction, "admin-a", "ADMIN"), true);
  assert.match(query, /"role" = \?::"UserRole"[\s\S]*"isActive" = TRUE[\s\S]*"accountStatus" = 'ACTIVE'[\s\S]*FOR UPDATE/u);
  assert.deepEqual(values, ["admin-a", "ADMIN"]);
  assert.equal(await lockActiveLoginAccountInTransaction(transaction, "user-a", "USER"), true);
  assert.deepEqual(values, ["user-a", "USER"]);
});

test("recovery completion locks per account and expires every pending or approved sibling", async () => {
  const operations: string[] = [];
  const requests = [
    { id: "current", userId: "user-a", status: "APPROVED" },
    { id: "pending", userId: "user-a", status: "PENDING" },
    { id: "approved", userId: "user-a", status: "APPROVED" },
    { id: "consumed", userId: "user-a", status: "CONSUMED" },
    { id: "other-user", userId: "user-b", status: "PENDING" }
  ];
  const transaction = {
    $queryRaw: async () => { operations.push("lock"); return []; },
    accountRecoveryRequest: {
      updateMany: async ({ where, data }: { where: { userId: string; id: { not: string }; status: { in: string[] } }; data: { status: string } }) => {
        operations.push("invalidate");
        let count = 0;
        for (const request of requests) {
          if (request.userId === where.userId && request.id !== where.id.not && where.status.in.includes(request.status)) {
            request.status = data.status;
            count += 1;
          }
        }
        return { count };
      }
    }
  } as never;

  await lockAndExpireSiblingAccountRecoveriesInTransaction(transaction, "user-a", "current");

  assert.deepEqual(operations, ["lock", "lock", "invalidate"]);
  assert.deepEqual(requests.map(({ id, status }) => [id, status]), [
    ["current", "APPROVED"],
    ["pending", "EXPIRED"],
    ["approved", "EXPIRED"],
    ["consumed", "CONSUMED"],
    ["other-user", "PENDING"]
  ]);
});

test("account deactivation revokes remembered devices and active login challenges", async () => {
  const now = new Date("2026-10-02T12:00:00.000Z");
  const devices = [
    { userId: "user-a", status: "TRUSTED", revokedAt: null as Date | null, rememberedUntil: new Date("2026-10-09T12:00:00.000Z") as Date | null, strongVerifiedAt: new Date("2026-10-02T11:00:00.000Z") as Date | null },
    { userId: "user-a", status: "REVOKED", revokedAt: now, rememberedUntil: null, strongVerifiedAt: null },
    { userId: "user-b", status: "TRUSTED", revokedAt: null, rememberedUntil: new Date("2026-10-09T12:00:00.000Z"), strongVerifiedAt: new Date("2026-10-02T11:00:00.000Z") }
  ];
  const challenges = [
    { userId: "user-a", status: "PENDING" },
    { userId: "user-a", status: "VERIFIED" },
    { userId: "user-a", status: "EXPIRED" },
    { userId: "user-b", status: "PENDING" }
  ];
  let expiredRecoveries: unknown;
  const transaction = {
    trustedDevice: {
      updateMany: async ({ where, data }: { where: { userId: string; status: string }; data: { status: string; revokedAt: Date; rememberedUntil: null; strongVerifiedAt: null } }) => {
        let count = 0;
        for (const device of devices) {
          if (device.userId === where.userId && device.status === where.status) {
            Object.assign(device, data);
            count += 1;
          }
        }
        return { count };
      }
    },
    deviceChallenge: {
      updateMany: async ({ where, data }: { where: { userId: string; status: { in: string[] } }; data: { status: string } }) => {
        for (const challenge of challenges) {
          if (challenge.userId === where.userId && where.status.in.includes(challenge.status)) challenge.status = data.status;
        }
        return { count: 0 };
      }
    },
    accountRecoveryRequest: {
      updateMany: async (args: unknown) => { expiredRecoveries = args; return { count: 2 }; }
    }
  } as never;

  await revokeUserAuthenticationProofsInTransaction(transaction, "user-a", now);

  assert.deepEqual(devices.map((device) => [device.status, device.revokedAt, device.rememberedUntil, device.strongVerifiedAt]), [
    ["REVOKED", now, null, null],
    ["REVOKED", now, null, null],
    ["TRUSTED", null, new Date("2026-10-09T12:00:00.000Z"), new Date("2026-10-02T11:00:00.000Z")]
  ]);
  assert.deepEqual(challenges.map(({ userId, status }) => [userId, status]), [
    ["user-a", "REVOKED"],
    ["user-a", "REVOKED"],
    ["user-a", "EXPIRED"],
    ["user-b", "PENDING"]
  ]);
  assert.deepEqual(expiredRecoveries, {
    where: { userId: "user-a", status: { in: ["PENDING", "APPROVED"] } },
    data: { status: "EXPIRED" }
  });
});
