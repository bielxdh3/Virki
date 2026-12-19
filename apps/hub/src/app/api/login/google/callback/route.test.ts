import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { after, test } from "node:test";
import { prisma } from "@virki/database";
import { createGoogleOidcAttemptMaterial, encodeGoogleOidcAttemptCookie, GOOGLE_OIDC_ATTEMPT_COOKIE_NAME } from "@virki/auth/google-oidc";
import { GET } from "./route";

after(async () => {
  await prisma.$disconnect();
});

test("Google provider cancellation consumes state and a replay cannot restart it", { timeout: 20_000 }, async () => {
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
    intent: "LOGIN", userId: null, sessionId: null, returnTo: "/workspace/goal?tab=review", reauth: true,
    expiresAt: new Date(now.getTime() + 60_000), consumedAt: null, createdAt: now
  };
  let consumeCount = 0;
  let auditCreateCount = 0;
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
  prisma.auditLog.create = (async () => { auditCreateCount += 1; return {}; }) as unknown as typeof originalAuditCreate;
  try {
    Object.assign(process.env, {
      NODE_ENV: "development",
      VIRKI_PORTAL_URL: "https://portal.example.test",
      VIRKI_PORTAL_HOSTNAME: "portal.example.test",
      VIRKI_HUB_HOSTNAME: "hub.example.test"
    });
    const cookie = `${GOOGLE_OIDC_ATTEMPT_COOKIE_NAME}=${encodeGoogleOidcAttemptCookie(material)}; virki_session=known-active-session`;
    const callback = new Request(`https://portal.example.test/api/login/google/callback?state=${material.state}&error=access_denied`, {
      headers: { host: "portal.example.test", cookie }
    });
    const cancelled = await GET(callback);
    assert.equal(cancelled.status, 303);
    assert.ok(attempt.consumedAt && attempt.consumedAt <= attempt.expiresAt);
    assert.equal(consumeCount, 1);
    assert.equal(auditCreateCount, 1, "the failure audit must use the test stub");
    const loginUrl = new URL(cancelled.headers.get("location")!);
    assert.equal(loginUrl.searchParams.get("error"), "google-login");
    assert.equal(loginUrl.searchParams.get("returnTo"), "/workspace/goal?tab=review");
    assert.equal(loginUrl.searchParams.get("reauth"), "1", "an active session must stay in the requested reauthentication flow");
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

test("Google callback from an older attempt preserves the current attempt cookie", { timeout: 20_000 }, async () => {
  const keys = ["NODE_ENV", "VIRKI_PORTAL_URL", "VIRKI_PORTAL_HOSTNAME", "VIRKI_HUB_HOSTNAME"] as const;
  const before = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
  const originalTransaction = prisma.$transaction;
  const originalAuditCreate = prisma.auditLog.create;
  const material = createGoogleOidcAttemptMaterial();
  const staleMaterial = createGoogleOidcAttemptMaterial();
  const now = new Date();
  const attempt = {
    id: "google-current-attempt",
    stateHash: hashAttempt("state", material.state),
    nonceHash: hashAttempt("nonce", material.nonce),
    codeVerifierHash: hashAttempt("code-verifier", material.codeVerifier),
    intent: "LOGIN",
    userId: null,
    sessionId: null,
    returnTo: "/workspace/goal?tab=review",
    reauth: true,
    expiresAt: new Date(now.getTime() + 60_000),
    consumedAt: null as Date | null,
    createdAt: now
  };
  let consumeCount = 0;
  let auditCreateCount = 0;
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
  prisma.auditLog.create = (async () => { auditCreateCount += 1; return {}; }) as unknown as typeof originalAuditCreate;
  try {
    Object.assign(process.env, {
      NODE_ENV: "development",
      VIRKI_PORTAL_URL: "https://portal.example.test",
      VIRKI_PORTAL_HOSTNAME: "portal.example.test",
      VIRKI_HUB_HOSTNAME: "hub.example.test"
    });
    const cookie = `${GOOGLE_OIDC_ATTEMPT_COOKIE_NAME}=${encodeGoogleOidcAttemptCookie(material)}; virki_session=known-active-session`;
    const staleCallback = await GET(new Request(`https://portal.example.test/api/login/google/callback?state=${staleMaterial.state}&error=access_denied`, {
      headers: { host: "portal.example.test", cookie }
    }));
    assert.equal(staleCallback.status, 303);
    assert.equal(new URL(staleCallback.headers.get("location")!).searchParams.get("error"), "google-login");
    assert.equal(staleCallback.headers.get("set-cookie"), null, "an older callback must not expire the current attempt cookie");
    assert.equal(attempt.consumedAt, null);
    assert.equal(consumeCount, 0);
    assert.equal(auditCreateCount, 0, "an unmatched state must not be audited as a consumed attempt");

    const currentCallback = await GET(new Request(`https://portal.example.test/api/login/google/callback?state=${material.state}&error=access_denied`, {
      headers: { host: "portal.example.test", cookie }
    }));
    assert.equal(currentCallback.status, 303);
    const consumedAt = attempt.consumedAt as Date | null;
    assert.ok(consumedAt && consumedAt <= attempt.expiresAt);
    assert.equal(consumeCount, 1);
    assert.equal(auditCreateCount, 1);
    assert.match(currentCallback.headers.get("set-cookie") ?? "", /Max-Age=0/u);
  } finally {
    prisma.$transaction = originalTransaction;
    prisma.auditLog.create = originalAuditCreate;
    for (const key of keys) {
      if (before[key] === undefined) delete process.env[key];
      else Reflect.set(process.env, key, before[key]);
    }
  }
});

test("Google callback with invalid browser state fails before reading provider tokens", { timeout: 20_000 }, async () => {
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
