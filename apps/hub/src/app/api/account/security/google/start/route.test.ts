import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { SESSION_COOKIE_NAME } from "@virki/auth";
import { CSRF_FORM_FIELD_NAME } from "@virki/auth/csrf";
import { prisma } from "@virki/database";
import { createSessionCsrfTokenFor } from "../../../../../../lib/session-csrf";
import { POST } from "./route";

test("Google account linking rejects a same-origin request without a session-bound security token", async () => {
  const keys = ["NODE_ENV", "VIRKI_PORTAL_URL", "VIRKI_PORTAL_HOSTNAME", "VIRKI_HUB_HOSTNAME"] as const;
  const before = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
  try {
    Object.assign(process.env, {
      NODE_ENV: "development",
      VIRKI_PORTAL_URL: "https://portal.example.test",
      VIRKI_PORTAL_HOSTNAME: "portal.example.test",
      VIRKI_HUB_HOSTNAME: "hub.example.test"
    });
    const form = new FormData();
    form.set("csrf", "not-a-session-bound-token");
    const response = await POST(new Request("https://portal.example.test/api/account/security/google/start", {
      method: "POST",
      headers: { host: "portal.example.test", origin: "https://portal.example.test" },
      body: form
    }));
    assert.equal(response.status, 403);
    assert.equal(response.headers.get("location"), null);
    assert.equal(response.headers.get("set-cookie"), null);
  } finally {
    for (const key of keys) {
      if (before[key] === undefined) delete process.env[key];
      else Reflect.set(process.env, key, before[key]);
    }
  }
});

for (const expiresWhileWaiting of [true, false]) test(expiresWhileWaiting
  ? "Google link start route does not redirect a session that expired while waiting for its lock"
  : "Google link start route binds the attempt cookie to its own state", async (context) => {
  const requestAt = new Date("2026-11-17T12:00:00.000Z");
  const expiresAt = new Date(requestAt.getTime() + 1_000);
  const env = {
    NODE_ENV: "development",
    VIRKI_PORTAL_URL: "https://portal.example.test",
    VIRKI_PORTAL_HOSTNAME: "portal.example.test",
    VIRKI_HUB_HOSTNAME: "hub.example.test",
    VIRKI_GOOGLE_OIDC_CLIENT_ID: "test-client",
    VIRKI_GOOGLE_OIDC_CLIENT_SECRET: "test-only-value"
  };
  const before = Object.fromEntries(Object.keys(env).map((key) => [key, process.env[key]]));
  const originalTransaction = Object.getOwnPropertyDescriptor(prisma, "$transaction")!;
  const originalFindSession = prisma.session.findUnique;
  const originalFetch = globalThis.fetch;
  context.after(() => {
    Object.defineProperty(prisma, "$transaction", originalTransaction);
    prisma.session.findUnique = originalFindSession;
    globalThis.fetch = originalFetch;
    for (const [key, value] of Object.entries(before)) {
      if (value === undefined) delete process.env[key];
      else Reflect.set(process.env, key, value);
    }
  });
  Object.assign(process.env, env);
  context.mock.timers.enable({ apis: ["Date"], now: requestAt });
  const session = {
    id: "session", userId: "user", createdAt: new Date(requestAt.getTime() - 1_000), expiresAt, revokedAt: null,
    authenticationMethods: ["pwd", "otp", "mfa"],
    user: { id: "user", email: "user@example.invalid", displayName: null, role: "USER", isActive: true, accountStatus: "ACTIVE" }
  };
  prisma.session.findUnique = (async () => session) as unknown as typeof originalFindSession;
  globalThis.fetch = async () => Response.json({
    issuer: "https://accounts.google.com",
    authorization_endpoint: "https://accounts.google.com/o/oauth2/v2/auth",
    token_endpoint: "https://oauth2.googleapis.com/token",
    jwks_uri: "https://www.googleapis.com/oauth2/v3/certs",
    response_types_supported: ["code"],
    subject_types_supported: ["public"],
    scopes_supported: ["openid"],
    code_challenge_methods_supported: ["S256"],
    id_token_signing_alg_values_supported: ["RS256"],
    token_endpoint_auth_methods_supported: ["client_secret_post"]
  });
  let attempts = 0;
  let sessionLocks = 0;
  const transaction = {
    $queryRaw: async (strings: TemplateStringsArray) => {
      if (strings.join("").includes('FROM "Session"')) {
        sessionLocks += 1;
        if (expiresWhileWaiting) context.mock.timers.setTime(expiresAt.getTime() + 1_000);
      }
      return [{ id: "locked" }];
    },
    $executeRaw: async () => 1,
    session: { findUnique: async () => session },
    loginRateLimit: { findUnique: async () => null, create: async () => ({}) },
    googleOidcAttempt: { create: async () => { attempts += 1; return { id: "attempt", expiresAt }; } }
  };
  Object.defineProperty(prisma, "$transaction", { ...originalTransaction, value: async (run: (tx: never) => Promise<unknown>) => run(transaction as never) });

  const form = new FormData();
  form.set(CSRF_FORM_FIELD_NAME, createSessionCsrfTokenFor("session-token", "account-security"));
  const response = await POST(new Request("https://portal.example.test/api/account/security/google/start", {
    method: "POST",
    headers: { host: "portal.example.test", origin: "https://portal.example.test", cookie: `${SESSION_COOKIE_NAME}=session-token` },
    body: form
  }));

  assert.equal(sessionLocks, 1, "the request must reach the session lock");
  if (!expiresWhileWaiting) {
    const state = new URL(response.headers.get("location")!).searchParams.get("state") ?? "";
    const name = `virki_google_oidc_attempt_${createHash("sha256").update(state, "ascii").digest("hex")}`;
    assert.ok(response.headers.get("set-cookie")?.startsWith(`${name}=`), "the callback only looks for the cookie named after its state");
    assert.equal(attempts, 1);
    return;
  }
  assert.equal(new URL(response.headers.get("location")!).searchParams.get("error"), "google-link");
  assert.equal(response.headers.get("set-cookie"), null);
  assert.equal(attempts, 0);
});
