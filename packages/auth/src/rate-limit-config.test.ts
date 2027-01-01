import assert from "node:assert/strict";
import test from "node:test";

import {
  createLoginAccountRateLimitIdentifierHash,
  createLoginAttemptRateLimitIdentifierHash,
  createLoginRateLimitIdentifierHash,
  getLoginRateLimitRefundState,
  getLoginRateLimitConfigurationState,
  isTrustedClientAddress,
  rateLimitSource
} from "./rate-limit-config";

const syntheticDatabaseUrl = "postgresql://example.invalid/synthetic-test";
const syntheticSecret = "replace-with-test-secret";

test("production requires a dedicated non-empty rate-limit key", () => {
  assert.deepEqual(
    getLoginRateLimitConfigurationState({
      NODE_ENV: "production",
      VIRKI_RATE_LIMIT_HASH_SECRET: syntheticSecret
    }),
    { available: true, source: "environment" }
  );
  assert.deepEqual(getLoginRateLimitConfigurationState({ NODE_ENV: "production" }), {
    available: false,
    source: "missing-production-secret"
  });
  assert.deepEqual(
    getLoginRateLimitConfigurationState({
      NODE_ENV: "production",
      VIRKI_RATE_LIMIT_HASH_SECRET: "   "
    }),
    { available: false, source: "missing-production-secret" }
  );
});

test("production never derives the rate-limit key from the database target", () => {
  const env = {
    NODE_ENV: "production",
    DATABASE_URL: syntheticDatabaseUrl
  };

  assert.deepEqual(getLoginRateLimitConfigurationState(env), {
    available: false,
    source: "missing-production-secret"
  });
  assert.throws(
    () => createLoginRateLimitIdentifierHash("member@example.invalid", env),
    (error: unknown) => {
      assert.equal(error instanceof Error, true);
      const message = error instanceof Error ? error.message : String(error);
      assert.equal(message, "Login rate limiter configuration unavailable.");
      assert.equal(message.includes(syntheticDatabaseUrl), false);
      assert.equal(message.includes("VIRKI_RATE_LIMIT_HASH_SECRET"), false);
      return true;
    }
  );
});

test("development and test use a deterministic synthetic fallback", () => {
  const developmentHash = createLoginRateLimitIdentifierHash("member@example.invalid", {
    NODE_ENV: "development",
    DATABASE_URL: syntheticDatabaseUrl
  });
  const testHash = createLoginRateLimitIdentifierHash("member@example.invalid", {
    NODE_ENV: "test",
    DATABASE_URL: "postgresql://different.example.invalid/ignored"
  });

  assert.deepEqual(getLoginRateLimitConfigurationState({ NODE_ENV: "test" }), {
    available: true,
    source: "synthetic"
  });
  assert.equal(developmentHash, testHash);
  assert.match(testHash, /^[a-f0-9]{64}$/);
});

test("an explicit non-production key overrides the synthetic fallback", () => {
  const configuredHash = createLoginRateLimitIdentifierHash("member@example.invalid", {
    NODE_ENV: "test",
    VIRKI_RATE_LIMIT_HASH_SECRET: syntheticSecret
  });
  const fallbackHash = createLoginRateLimitIdentifierHash("member@example.invalid", {
    NODE_ENV: "test"
  });

  assert.deepEqual(
    getLoginRateLimitConfigurationState({
      NODE_ENV: "development",
      VIRKI_RATE_LIMIT_HASH_SECRET: syntheticSecret
    }),
    { available: true, source: "environment" }
  );
  assert.notEqual(configuredHash, fallbackHash);
});

test("login attempt limits are HMAC-scoped to both normalized email and source address", () => {
  const env = { NODE_ENV: "test", VIRKI_RATE_LIMIT_HASH_SECRET: syntheticSecret };
  const first = createLoginAttemptRateLimitIdentifierHash("Member@example.invalid", "203.0.113.10", env);

  assert.equal(first, createLoginAttemptRateLimitIdentifierHash(" member@example.invalid ", "203.0.113.10", env));
  assert.notEqual(first, createLoginAttemptRateLimitIdentifierHash("member@example.invalid", "203.0.113.11", env));
  assert.notEqual(first, createLoginRateLimitIdentifierHash("member@example.invalid", env));
  assert.match(first, /^[a-f0-9]{64}$/);
});

test("login account limit identifiers are normalized and independent of source address", () => {
  const env = { NODE_ENV: "test", VIRKI_RATE_LIMIT_HASH_SECRET: syntheticSecret };
  const accountHash = createLoginAccountRateLimitIdentifierHash("Member@example.invalid", env);

  assert.equal(accountHash, createLoginAccountRateLimitIdentifierHash(" member@example.invalid ", env));
  assert.notEqual(accountHash, createLoginAttemptRateLimitIdentifierHash("member@example.invalid", "203.0.113.10", env));
  assert.notEqual(accountHash, createLoginAccountRateLimitIdentifierHash("other@example.invalid", env));
});

test("a successful login refunds only its reservation in the same source window", () => {
  const windowStartedAt = new Date("2026-10-03T05:00:00.000Z");
  const blockedUntil = new Date("2026-10-03T05:15:00.000Z");

  assert.deepEqual(
    getLoginRateLimitRefundState(
      { attempts: 30, windowStartedAt, blockedUntil },
      windowStartedAt,
      30
    ),
    { attempts: 29, blockedUntil: null }
  );
  assert.equal(
    getLoginRateLimitRefundState(
      { attempts: 10, windowStartedAt, blockedUntil: null },
      new Date("2026-10-03T05:15:00.000Z"),
      30
    ),
    null
  );
});

test("trusted client addresses reject ambiguous forwarding values", () => {
  assert.equal(isTrustedClientAddress("203.0.113.10"), true);
  assert.equal(isTrustedClientAddress("2001:db8::1"), true);
  assert.equal(isTrustedClientAddress("203.0.113.10, 203.0.113.11"), false);
  assert.equal(isTrustedClientAddress(" 203.0.113.10"), false);
  assert.equal(isTrustedClientAddress("example.invalid"), false);
});

test("IPv6 sources share one budget per /64 so rotating addresses does not reset limits", () => {
  const source = rateLimitSource("2001:db8:1:2::1");
  assert.equal(rateLimitSource("2001:0DB8:0001:0002:ffff:ffff:ffff:ffff"), source);
  assert.notEqual(rateLimitSource("2001:db8:1:3::1"), source);
  assert.equal(rateLimitSource("198.51.100.9"), "198.51.100.9");
  assert.equal(rateLimitSource("::ffff:198.51.100.9"), "198.51.100.9");
  assert.equal(rateLimitSource("unknown"), "unknown");
});
