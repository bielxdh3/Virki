import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { prisma } from "@virki/database";
import { createGoogleOidcAttemptMaterial } from "./google-oidc";

let federation: typeof import("./google-federation") | undefined;
try {
  federation = await import("./google-federation");
} catch {
  // Keep the initial RED result focused on the missing federation contract.
}

test("Google identity hashes are stable and bound to the canonical issuer and subject", () => {
  const hash = federation?.hashGoogleSubject;
  if (!hash) {
    assert.fail("Google federated subjects must have a canonical opaque storage hash");
    return;
  }

  assert.match(hash("https://accounts.google.com", "stable-google-subject"), /^[a-f0-9]{64}$/u);
  assert.equal(hash("https://accounts.google.com", "stable-google-subject"), hash("https://accounts.google.com", "stable-google-subject"));
  assert.notEqual(hash("https://accounts.google.com", "stable-google-subject"), hash("https://accounts.google.com", "different-google-subject"));
  assert.throws(() => hash("https://attacker.invalid", "stable-google-subject"));
  assert.throws(() => hash("https://accounts.google.com", ""));
});

test("Google account linking requires a recent local MFA or passkey session", () => {
  const hasProof = federation?.hasRecentGoogleLinkProof;
  if (!hasProof) {
    assert.fail("Google account linking must require recent Virki MFA or passkey proof");
    return;
  }

  const now = new Date("2026-12-18T19:00:00.000Z");
  const recent = new Date(now.getTime() - 4 * 60_000);
  const stale = new Date(now.getTime() - 6 * 60_000);
  assert.equal(hasProof(recent, ["pwd", "otp", "mfa"], now), true);
  assert.equal(hasProof(recent, ["webauthn"], now), true);
  assert.equal(hasProof(recent, ["federated", "email", "mfa"], now), true);
  assert.equal(hasProof(recent, ["pwd"], now), false);
  assert.equal(hasProof(stale, ["pwd", "otp", "mfa"], now), false);
  assert.equal(hasProof(new Date(now.getTime() + 1), ["webauthn"], now), false);
});

test("only active USER accounts can complete Google federated login", () => {
  const eligible = federation?.isGoogleLoginAccountEligible;
  if (!eligible) {
    assert.fail("Google federated login must fail closed for ADMIN and inactive accounts");
    return;
  }

  assert.equal(eligible({ role: "USER", isActive: true, accountStatus: "ACTIVE" }), true);
  assert.equal(eligible({ role: "ADMIN", isActive: true, accountStatus: "ACTIVE" }), false);
  assert.equal(eligible({ role: "USER", isActive: false, accountStatus: "ACTIVE" }), false);
  assert.equal(eligible({ role: "USER", isActive: true, accountStatus: "BLOCKED" }), false);
  assert.equal(eligible(null), false);
});

test("Google authorization attempts are consumed once and reject replay", async () => {
  const consume = federation?.consumeGoogleOidcAttempt;
  if (!consume) {
    assert.fail("Google authorization attempts must be single-use");
    return;
  }
  const material = createGoogleOidcAttemptMaterial();
  const now = new Date("2026-12-18T19:00:00.000Z");
  const attempt: {
    id: string;
    stateHash: string;
    nonceHash: string;
    codeVerifierHash: string;
    intent: string;
    userId: string | null;
    sessionId: string | null;
    returnTo: string;
    reauth: boolean;
    expiresAt: Date;
    consumedAt: Date | null;
    createdAt: Date;
  } = {
    id: "attempt-215",
    stateHash: hashAttempt("state", material.state),
    nonceHash: hashAttempt("nonce", material.nonce),
    codeVerifierHash: hashAttempt("code-verifier", material.codeVerifier),
    intent: "LOGIN",
    userId: null,
    sessionId: null,
    returnTo: "/",
    reauth: false,
    expiresAt: new Date(now.getTime() + 60_000),
    consumedAt: null,
    createdAt: now
  };
  const originalTransaction = prisma.$transaction;
  const transaction = {
    googleOidcAttempt: {
      findUnique: async ({ where }: { where: { stateHash: string } }) => where.stateHash === attempt.stateHash ? { ...attempt } : null,
      updateMany: async ({ where, data }: { where: { id: string; stateHash: string; consumedAt: null }; data: { consumedAt: Date } }) => {
        if (where.id !== attempt.id || where.stateHash !== attempt.stateHash || attempt.consumedAt) return { count: 0 };
        attempt.consumedAt = data.consumedAt;
        return { count: 1 };
      }
    }
  };
  prisma.$transaction = (async (operation: unknown) => {
    if (typeof operation !== "function") throw new Error("Expected callback transaction");
    return operation(transaction);
  }) as typeof originalTransaction;
  try {
    const result = await consume(material, now);
    assert.equal(result.id, attempt.id);
    assert.equal(result.intent, "LOGIN");
    assert.equal(attempt.consumedAt?.getTime(), now.getTime());
    await assert.rejects(consume(material, now), /Google sign-in could not be completed/u);
  } finally {
    prisma.$transaction = originalTransaction;
  }
});

test("Google login lookup uses issuer plus subject only and never falls back to email", async () => {
  const find = federation?.findGoogleFederatedLoginUserId;
  if (!find) {
    assert.fail("Google login must resolve only an explicitly linked issuer and subject");
    return;
  }
  const original = prisma.federatedIdentity.findUnique;
  let args: unknown;
  prisma.federatedIdentity.findUnique = (async (input: unknown) => {
    args = input;
    return null;
  }) as typeof original;
  try {
    assert.equal(await find("https://accounts.google.com", "stable-google-subject"), null);
    const query = args as { where: { issuer_subjectHash?: { issuer: string; subjectHash: string } }; select?: Record<string, unknown> };
    assert.equal(query.where.issuer_subjectHash?.issuer, "https://accounts.google.com");
    assert.match(query.where.issuer_subjectHash?.subjectHash ?? "", /^[a-f0-9]{64}$/u);
    assert.deepEqual(query.select, { userId: true, user: { select: { role: true, isActive: true, accountStatus: true } } });
  } finally {
    prisma.federatedIdentity.findUnique = original;
  }
});

test("Google identity linking rejects a session owned by another account", async () => {
  const complete = federation?.completeGoogleIdentityLink;
  if (!complete) {
    assert.fail("Google account linking must remain bound to its initiating Virki session");
    return;
  }
  const originalTransaction = prisma.$transaction;
  let federatedCreateCalled = false;
  const now = new Date("2026-12-18T19:00:00.000Z");
  prisma.$transaction = (async (operation: unknown) => {
    const transaction = {
      googleOidcAttempt: {
        findUnique: async () => ({
          id: "attempt-215", intent: "LINK", userId: "user-expected", sessionId: "session-current",
          expiresAt: new Date(now.getTime() + 60_000), consumedAt: now, createdAt: now
        })
      },
      $queryRaw: async () => [{ id: "locked" }],
      session: {
        findUnique: async () => ({
          id: "session-current", userId: "different-user", createdAt: now, expiresAt: new Date(now.getTime() + 60_000),
          revokedAt: null, authenticationMethods: ["pwd", "otp", "mfa"],
          user: { role: "USER", isActive: true, accountStatus: "ACTIVE" }
        })
      },
      federatedIdentity: { create: async () => { federatedCreateCalled = true; return {}; } }
    };
    if (typeof operation !== "function") throw new Error("Expected callback transaction");
    return operation(transaction);
  }) as typeof originalTransaction;
  try {
    await assert.rejects(complete({ attemptId: "attempt-215", issuer: "https://accounts.google.com", subject: "subject", now }), /Google sign-in could not be completed/u);
    assert.equal(federatedCreateCalled, false);
  } finally {
    prisma.$transaction = originalTransaction;
  }
});

test("Google identity collision fails without changing an existing provider link", async () => {
  const complete = federation?.completeGoogleIdentityLink;
  if (!complete) {
    assert.fail("Google identity uniqueness conflicts must fail without taking over an account");
    return;
  }
  const hashSubject = federation?.hashGoogleSubject;
  if (!hashSubject) {
    assert.fail("Google identity collision verification requires the canonical subject hash");
    return;
  }
  const originalTransaction = prisma.$transaction;
  const now = new Date("2026-12-18T19:00:00.000Z");
  let insertData: unknown;
  prisma.$transaction = (async (operation: unknown) => {
    const transaction = {
      googleOidcAttempt: {
        findUnique: async () => ({
          id: "attempt-215", intent: "LINK", userId: "user-current", sessionId: "session-current",
          expiresAt: new Date(now.getTime() + 60_000), consumedAt: now, createdAt: now
        })
      },
      $queryRaw: async () => [{ id: "locked" }],
      session: {
        findUnique: async () => ({
          id: "session-current", userId: "user-current", createdAt: now, expiresAt: new Date(now.getTime() + 60_000),
          revokedAt: null, authenticationMethods: ["pwd", "otp", "mfa"],
          user: { role: "USER", isActive: true, accountStatus: "ACTIVE" }
        })
      },
      federatedIdentity: {
        create: async ({ data }: { data: unknown }) => {
          insertData = data;
          throw Object.assign(new Error("unique provider collision"), { code: "P2002" });
        }
      }
    };
    if (typeof operation !== "function") throw new Error("Expected callback transaction");
    return operation(transaction);
  }) as typeof originalTransaction;
  try {
    await assert.rejects(complete({ attemptId: "attempt-215", issuer: "https://accounts.google.com", subject: "already-linked", now }), /Google sign-in could not be completed/u);
    assert.deepEqual(insertData, {
      userId: "user-current",
      issuer: "https://accounts.google.com",
      subjectHash: hashSubject("https://accounts.google.com", "already-linked")
    });
  } finally {
    prisma.$transaction = originalTransaction;
  }
});

function hashAttempt(kind: string, value: string): string {
  return createHash("sha256").update(`Virki Google OIDC ${kind} v1\0`, "utf8").update(value, "utf8").digest("hex");
}
