import assert from "node:assert/strict";
import test from "node:test";
import { prisma } from "@virki/database";
import {
  generateDeviceToken, hashDeviceToken, hashEmailAddress, hashSecurityCode,
  startLoginCeremony, verifyLoginEmailCode, SecurityMutationError
} from "./security";
import { encryptLoginCeremonySelector, hashRecoveryRequestKey } from "./selector-storage";

test("USER remembered grant expired during User lock cannot mint a password-only session", async (context) => {
  const original = Object.getOwnPropertyDescriptor(prisma, "$transaction");
  assert.ok(original);
  context.after(() => Object.defineProperty(prisma, "$transaction", original));

  const requestAt = new Date("2026-11-17T12:00:00.000Z");
  const expiresAt = new Date(requestAt.getTime() + 1_000);
  const verifiedAt = new Date(requestAt.getTime() - 60_000);
  const previousAdapterKey = process.env.VIRKI_OIDC_ADAPTER_KEY;
  const selectorEnvironment = { VIRKI_OIDC_ADAPTER_KEY: "42".repeat(32) };
  process.env.VIRKI_OIDC_ADAPTER_KEY = selectorEnvironment.VIRKI_OIDC_ADAPTER_KEY;
  context.after(() => {
    if (previousAdapterKey === undefined) delete process.env.VIRKI_OIDC_ADAPTER_KEY;
    else process.env.VIRKI_OIDC_ADAPTER_KEY = previousAdapterKey;
  });
  let afterLock = requestAt;
  let mintedPasswordOnlySession = 0;
  const lockOrder: string[] = [];
  const cookie = generateDeviceToken();
  const recentCeremonyId = "fresh-totp-required_abcdefghijklmnopqrstuv";
  const recentCeremonyHash = hashRecoveryRequestKey(recentCeremonyId);
  const transaction = {
    user: { findUnique: async () => ({
      id: "user-grant-expired-at-lock", email: "user@example.invalid", emailNormalized: "user@example.invalid",
      displayName: "Test", emailVerifiedAt: verifiedAt, role: "USER", isActive: true,
      accountStatus: "ACTIVE", secondFactorMethod: "TOTP", totpFactor: { status: "ACTIVE" }
    }) },
    $queryRaw: async (strings: TemplateStringsArray, ...values: unknown[]) => {
      const sql = strings.join("");
      if (sql.includes('FROM "User"')) {
        assert.match(sql, /"role"\s*=/u);
        assert.match(sql, /::"UserRole"/u);
        assert.match(sql, /"isActive"\s*=\s*TRUE/u);
        assert.match(sql, /"accountStatus"\s*=\s*'ACTIVE'/u);
        assert.match(sql, /FOR UPDATE/u);
        assert.deepEqual(values, ["user-grant-expired-at-lock", "USER"], "the lock must target the active USER account");
        lockOrder.push("user");
        // Simulates the real FOR UPDATE acquisition completing after the grant's deadline.
        afterLock = new Date(expiresAt.getTime() + 1_000);
        return [{ id: "user-grant-expired-at-lock" }];
      }
      assert.match(sql, /FROM "TrustedDevice"/u);
      assert.match(sql, /FOR UPDATE/u);
      assert.deepEqual(lockOrder, ["user"], "the remembered device lock must follow the account lock");
      lockOrder.push("trusted-device");
      assert.equal(values[0], "user-grant-expired-at-lock");
      return [];
    },
    trustedDevice: {
      updateMany: async () => ({ count: 0 }),
      findUnique: async () => ({ status: "TRUSTED", revokedAt: null, rememberedUntil: expiresAt, strongVerifiedAt: verifiedAt })
    },
    deviceChallenge: {
      findFirst: async () => ({ ceremonyIdHash: recentCeremonyHash, ceremonyIdCiphertext: encryptLoginCeremonySelector(recentCeremonyId, recentCeremonyHash, selectorEnvironment) }),
      updateMany: async () => ({ count: 0 })
    },
    session: { create: async () => {
      mintedPasswordOnlySession++;
      return { id: "unexpected-weak-session" };
    } }
  };
  Object.defineProperty(prisma, "$transaction", { ...original, value: async (run: (tx: never) => Promise<unknown>) => run(transaction as never) });

  const result = await startLoginCeremony(
    "user-grant-expired-at-lock", cookie, "pt-BR", requestAt,
    false, "USER", undefined, undefined, undefined, () => afterLock
  );
  assert.equal(result.kind, "CEREMONY", "the grant must be checked at the live post-lock clock, not the pre-lock request clock");
  assert.equal(mintedPasswordOnlySession, 0, "no password-only session may be minted after remembered-grant expiry");
  assert.deepEqual(lockOrder, ["user", "trusted-device"]);
});

test("email login proof expires while waiting for the User lock", async (context) => {
  const original = Object.getOwnPropertyDescriptor(prisma, "$transaction");
  assert.ok(original);
  context.after(() => Object.defineProperty(prisma, "$transaction", original));

  const requestAt = new Date("2026-11-17T12:00:00.000Z");
  const expiresAt = new Date(requestAt.getTime() + 1_000);
  let afterLock = requestAt;
  let rateLimitReads = 0;
  const email = "login-time@example.invalid";
  const token = generateDeviceToken();
  const testEnv: NodeJS.ProcessEnv = { NODE_ENV: "test" };
  const challenge = {
    id: "challenge", userId: "login-time-user", deviceIdHash: hashDeviceToken(token),
    emailAddressHash: hashEmailAddress(email), emailChallengeHash: hashSecurityCode("123456", testEnv),
    codeHash: hashSecurityCode("123456", testEnv), requiresTotp: false, factorChoice: "EMAIL",
    status: "PENDING", expiresAt, consumedAt: null,
    user: { email, emailNormalized: email, role: "USER", isActive: true, accountStatus: "ACTIVE", secondFactorMethod: "EMAIL", totpFactor: null }
  };
  const transaction = {
    $queryRaw: async (strings: TemplateStringsArray) => {
      if (strings.join("").includes('FROM "User"')) {
        afterLock = new Date(expiresAt.getTime() + 1_000);
        return [{ id: challenge.userId }];
      }
      return [];
    },
    deviceChallenge: { findUnique: async () => challenge },
    loginRateLimit: {
      findUnique: async () => { rateLimitReads++; return null; },
      create: async () => ({})
    }
  };
  Object.defineProperty(prisma, "$transaction", { ...original, value: async (run: (tx: never) => Promise<unknown>) => run(transaction as never) });

  await assert.rejects(
    verifyLoginEmailCode("A".repeat(32), "123456", token, () => afterLock, "USER"),
    SecurityMutationError
  );
  assert.equal(rateLimitReads, 0, "an expired challenge must be rejected using the post-lock clock before mutating its budgets");
});
