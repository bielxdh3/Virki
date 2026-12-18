import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { prisma } from "@virki/database";
import { createGoogleOidcAttemptMaterial, encodeGoogleOidcAttemptCookie, GOOGLE_OIDC_ATTEMPT_COOKIE_NAME } from "@virki/auth/google-oidc";
import { GET } from "./route";

test("Google provider cancellation consumes state and a replay cannot restart it", async () => {
  const keys = ["NODE_ENV", "VIRKI_PORTAL_URL", "VIRKI_PORTAL_HOSTNAME", "VIRKI_HUB_HOSTNAME"] as const;
  const before = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
  const originalTransaction = prisma.$transaction;
  const originalAuditCreate = prisma.auditLog.create;
  const material = createGoogleOidcAttemptMaterial();
  const now = new Date();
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
    id: "google-cancel-attempt",
    stateHash: hashAttempt("state", material.state),
    nonceHash: hashAttempt("nonce", material.nonce),
    codeVerifierHash: hashAttempt("code-verifier", material.codeVerifier),
    intent: "LOGIN", userId: null, sessionId: null, returnTo: "/", reauth: false,
    expiresAt: new Date(now.getTime() + 60_000), consumedAt: null, createdAt: now
  };
  let consumeCount = 0;
  prisma.$transaction = (async (operation: unknown) => {
    const transaction = {
      googleOidcAttempt: {
        findUnique: async ({ where }: { where: { stateHash: string } }) => where.stateHash === attempt.stateHash ? { ...attempt } : null,
        updateMany: async ({ where, data }: { where: { id: string; stateHash: string; consumedAt: null }; data: { consumedAt: Date } }) => {
          if (where.id !== attempt.id || where.stateHash !== attempt.stateHash || attempt.consumedAt) return { count: 0 };
          attempt.consumedAt = data.consumedAt;
          consumeCount += 1;
          return { count: 1 };
        }
      }
    };
    if (typeof operation !== "function") throw new Error("Expected callback transaction");
    return operation(transaction);
  }) as typeof originalTransaction;
  prisma.auditLog.create = (async () => ({})) as unknown as typeof originalAuditCreate;
  try {
    Object.assign(process.env, {
      NODE_ENV: "development",
      VIRKI_PORTAL_URL: "https://portal.example.test",
      VIRKI_PORTAL_HOSTNAME: "portal.example.test",
      VIRKI_HUB_HOSTNAME: "hub.example.test"
    });
    const cookie = `${GOOGLE_OIDC_ATTEMPT_COOKIE_NAME}=${encodeGoogleOidcAttemptCookie(material)}`;
    const callback = new Request(`https://portal.example.test/api/login/google/callback?state=${material.state}&error=access_denied`, {
      headers: { host: "portal.example.test", cookie }
    });
    const cancelled = await GET(callback);
    assert.equal(cancelled.status, 303);
    assert.equal(new URL(cancelled.headers.get("location")!).searchParams.get("error"), "google-login");
    assert.ok(attempt.consumedAt && attempt.consumedAt <= attempt.expiresAt);
    assert.equal(consumeCount, 1);
    assert.match(cancelled.headers.get("set-cookie") ?? "", /Max-Age=0/u);

    const replay = await GET(callback);
    assert.equal(replay.status, 303);
    assert.equal(new URL(replay.headers.get("location")!).searchParams.get("error"), "google-login");
    assert.equal(consumeCount, 1, "replay cannot consume or restart the already used attempt");
  } finally {
    prisma.$transaction = originalTransaction;
    prisma.auditLog.create = originalAuditCreate;
    for (const key of keys) {
      if (before[key] === undefined) delete process.env[key];
      else Reflect.set(process.env, key, before[key]);
    }
  }
});

test("Google callback with invalid browser state fails before reading provider tokens", async () => {
  const keys = ["NODE_ENV", "VIRKI_PORTAL_URL", "VIRKI_PORTAL_HOSTNAME", "VIRKI_HUB_HOSTNAME"] as const;
  const before = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
  try {
    Object.assign(process.env, {
      NODE_ENV: "development",
      VIRKI_PORTAL_URL: "https://portal.example.test",
      VIRKI_PORTAL_HOSTNAME: "portal.example.test",
      VIRKI_HUB_HOSTNAME: "hub.example.test"
    });
    const response = await GET(new Request("https://portal.example.test/api/login/google/callback?code=attacker-controlled", {
      headers: { host: "portal.example.test" }
    }));
    assert.equal(response.status, 303);
    assert.equal(new URL(response.headers.get("location")!).searchParams.get("error"), "google-login");
    assert.equal(response.headers.get("cache-control"), "no-store");
  } finally {
    for (const key of keys) {
      if (before[key] === undefined) delete process.env[key];
      else Reflect.set(process.env, key, before[key]);
    }
  }
});

function hashAttempt(kind: string, value: string): string {
  return createHash("sha256").update(`Virki Google OIDC ${kind} v1\0`, "utf8").update(value, "utf8").digest("hex");
}
