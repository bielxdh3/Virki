import assert from "node:assert/strict";
import test, { type TestContext } from "node:test";
import { prisma } from "@virki/database";
import {
  completeGoogleIdentityLink, createGoogleOidcAttempt, GoogleFederationError,
  GOOGLE_OIDC_ISSUER, unlinkGoogleIdentity
} from "./google-federation";
import { createGoogleOidcAttemptMaterial } from "./google-oidc";

const requestAt = new Date("2026-11-17T12:00:00.000Z");
const expiresAt = new Date(requestAt.getTime() + 1_000);

// The session is valid when the request starts and expires while FOR UPDATE waits.
function sessionExpiringDuringLock(context: TestContext) {
  const original = Object.getOwnPropertyDescriptor(prisma, "$transaction");
  assert.ok(original);
  context.after(() => Object.defineProperty(prisma, "$transaction", original));
  context.mock.timers.enable({ apis: ["Date"], now: requestAt });

  const writes: string[] = [];
  const write = (name: string, result: unknown = { count: 1 }) => async () => { writes.push(name); return result; };
  const session = {
    id: "session", userId: "user", createdAt: new Date(requestAt.getTime() - 1_000), expiresAt, revokedAt: null,
    authenticationMethods: ["pwd", "otp", "mfa"],
    user: { role: "USER", isActive: true, accountStatus: "ACTIVE", passwordHash: "hash" }
  };
  const transaction = {
    $queryRaw: async (strings: TemplateStringsArray) => {
      if (strings.join("").includes('FROM "Session"')) context.mock.timers.setTime(expiresAt.getTime() + 1_000);
      return [{ id: "locked" }];
    },
    $executeRaw: async () => 1,
    session: { findUnique: async () => session, updateMany: write("session.updateMany") },
    loginRateLimit: { findUnique: async () => null, create: async () => ({}), update: async () => ({}) },
    googleOidcAttempt: {
      findUnique: async () => ({
        id: "attempt", intent: "LINK", userId: "user", sessionId: "session",
        expiresAt: new Date(requestAt.getTime() + 60_000), consumedAt: requestAt, createdAt: requestAt
      }),
      create: write("attempt.create", { id: "attempt", expiresAt }),
      deleteMany: write("attempt.deleteMany")
    },
    federatedIdentity: { create: write("identity.create"), deleteMany: write("identity.deleteMany") },
    deviceChallenge: { updateMany: write("challenge.updateMany") },
    passkeyCredential: { count: async () => 0 },
    auditLog: { create: write("audit.create") }
  };
  Object.defineProperty(prisma, "$transaction", { ...original, value: async (run: (tx: never) => Promise<unknown>) => run(transaction as never) });
  return writes;
}

test("Google link start rejects a session that expired while waiting for its lock", async (context) => {
  const writes = sessionExpiringDuringLock(context);
  await assert.rejects(createGoogleOidcAttempt({
    material: createGoogleOidcAttemptMaterial(), intent: "LINK", returnTo: "/account/security",
    userId: "user", sessionId: "session"
  }), GoogleFederationError);
  assert.deepEqual(writes, []);
});

test("Google link completion rejects a session that expired while waiting for its lock", async (context) => {
  const writes = sessionExpiringDuringLock(context);
  await assert.rejects(completeGoogleIdentityLink({
    attemptId: "attempt", issuer: GOOGLE_OIDC_ISSUER, subject: "subject"
  }), GoogleFederationError);
  assert.deepEqual(writes, []);
});

test("Google unlink rejects a session that expired while waiting for its lock", async (context) => {
  const writes = sessionExpiringDuringLock(context);
  await assert.rejects(unlinkGoogleIdentity({ userId: "user", sessionId: "session" }), GoogleFederationError);
  assert.deepEqual(writes, []);
});
