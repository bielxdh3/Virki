import assert from "node:assert/strict";
import { after, test } from "node:test";
import { prisma } from "@virki/database";
import { createGoogleOidcInteractionContextMarker } from "@virki/auth/google-federation";
import { parseGoogleOidcAttemptCookie } from "@virki/auth/google-oidc";
import { GET } from "./route";

after(async () => {
  await prisma.$disconnect();
});

test("Google login start preserves returnTo and reauth while disabled without credentials", { timeout: 20_000 }, async () => {
  const keys = ["NODE_ENV", "VIRKI_PORTAL_URL", "VIRKI_PORTAL_HOSTNAME", "VIRKI_HUB_HOSTNAME", "VIRKI_GOOGLE_OIDC_CLIENT_ID", "VIRKI_GOOGLE_OIDC_CLIENT_SECRET"] as const;
  const before = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
  try {
    Object.assign(process.env, {
      NODE_ENV: "development",
      VIRKI_PORTAL_URL: "https://portal.example.test",
      VIRKI_PORTAL_HOSTNAME: "portal.example.test",
      VIRKI_HUB_HOSTNAME: "hub.example.test"
    });
    delete process.env.VIRKI_GOOGLE_OIDC_CLIENT_ID;
    delete process.env.VIRKI_GOOGLE_OIDC_CLIENT_SECRET;
    const returnTo = "/interaction/interaction-nohint?virki_auth_request=signed.marker&oidc_client_id=project-client&tab=review";
    const response = await GET(new Request(`https://portal.example.test/api/login/google/start?returnTo=${encodeURIComponent(returnTo)}&reauth=1`, {
      headers: { host: "portal.example.test" }
    }));
    assert.equal(response.status, 303);
    const loginUrl = new URL(response.headers.get("location")!);
    assert.equal(loginUrl.searchParams.get("error"), "google-unavailable");
    assert.equal(loginUrl.searchParams.get("returnTo"), returnTo);
    assert.equal(loginUrl.searchParams.get("reauth"), "1");
    assert.equal(response.headers.get("cache-control"), "no-store");
    assert.equal(response.headers.get("set-cookie"), null);
  } finally {
    for (const key of keys) {
      if (before[key] === undefined) delete process.env[key];
      else Reflect.set(process.env, key, before[key]);
    }
  }
});

test("Google login start returns a failed project hint to its OIDC interaction without rendering Virki login", { timeout: 20_000 }, async () => {
  const keys = ["NODE_ENV", "VIRKI_PORTAL_URL", "VIRKI_PORTAL_HOSTNAME", "VIRKI_HUB_HOSTNAME", "VIRKI_GOOGLE_OIDC_CLIENT_ID", "VIRKI_GOOGLE_OIDC_CLIENT_SECRET", "VIRKI_OIDC_ADAPTER_KEY"] as const;
  const before = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
  const adapterKey = "cd".repeat(32);
  try {
    Object.assign(process.env, {
      NODE_ENV: "development",
      VIRKI_PORTAL_URL: "https://portal.example.test",
      VIRKI_PORTAL_HOSTNAME: "portal.example.test",
      VIRKI_HUB_HOSTNAME: "hub.example.test",
      VIRKI_OIDC_ADAPTER_KEY: adapterKey
    });
    delete process.env.VIRKI_GOOGLE_OIDC_CLIENT_ID;
    delete process.env.VIRKI_GOOGLE_OIDC_CLIENT_SECRET;
    const contextMarker = createGoogleOidcInteractionContextMarker({
      uid: "interaction-12345678",
      clientId: "project-client",
      startedAtMs: Date.now(),
      googleIdpHint: true,
      requiresMfa: true
    }, adapterKey);
    const returnTo = `/interaction/interaction-12345678?virki_auth_request=signed.marker&oidc_client_id=project-client&virki_google_context=${encodeURIComponent(contextMarker)}`;
    const response = await GET(new Request(`https://portal.example.test/api/login/google/start?returnTo=${encodeURIComponent(returnTo)}`, {
      headers: { host: "portal.example.test" }
    }));
    assert.equal(response.status, 303);
    const failure = new URL(response.headers.get("location")!);
    assert.equal(failure.pathname, "/interaction/interaction-12345678");
    assert.equal(failure.searchParams.get("virki_auth_request"), "signed.marker");
    assert.equal(failure.searchParams.get("oidc_client_id"), "project-client");
    assert.equal(failure.searchParams.get("virki_login_error"), "google");
    assert.equal(response.headers.get("cache-control"), "no-store");
    assert.equal(response.headers.get("set-cookie"), null);
  } finally {
    for (const key of keys) {
      if (before[key] === undefined) delete process.env[key];
      else Reflect.set(process.env, key, before[key]);
    }
  }
});

test("Google login start remains unavailable on the ADMIN surface", async () => {
  const keys = ["VIRKI_PORTAL_HOSTNAME", "VIRKI_HUB_HOSTNAME"] as const;
  const before = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
  try {
    process.env.VIRKI_PORTAL_HOSTNAME = "portal.example.test";
    process.env.VIRKI_HUB_HOSTNAME = "hub.example.test";
    const response = await GET(new Request("https://hub.example.test/api/login/google/start", {
      headers: { host: "hub.example.test" }
    }));
    assert.equal(response.status, 404);
    assert.equal(response.headers.get("location"), null);
  } finally {
    for (const key of keys) {
      if (before[key] === undefined) delete process.env[key];
      else Reflect.set(process.env, key, before[key]);
    }
  }
});

test("Google login starts in two tabs set separate cookies for their pending interactions", { timeout: 20_000 }, async () => {
  const keys = ["NODE_ENV", "VIRKI_PORTAL_URL", "VIRKI_PORTAL_HOSTNAME", "VIRKI_HUB_HOSTNAME", "VIRKI_GOOGLE_OIDC_CLIENT_ID", "VIRKI_GOOGLE_OIDC_CLIENT_SECRET"] as const;
  const before = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
  const originalFetch = globalThis.fetch;
  const originalTransaction = prisma.$transaction;
  const createdReturnTos: string[] = [];
  const transaction = {
    googleOidcAttempt: {
      create: async ({ data }: { data: { returnTo: string } }) => {
        createdReturnTos.push(data.returnTo);
        return { id: `attempt-${createdReturnTos.length}`, expiresAt: new Date(Date.now() + 600_000) };
      }
    }
  };
  const jsonResponse = (value: unknown) => new Response(JSON.stringify(value), {
    status: 200,
    headers: { "content-type": "application/json", "cache-control": "no-store" }
  });
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
    assert.equal(url.href, "https://accounts.google.com/.well-known/openid-configuration");
    return jsonResponse({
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
  }) as typeof globalThis.fetch;
  prisma.$transaction = (async (operation: unknown) => {
    if (typeof operation !== "function") throw new Error("Expected callback transaction");
    return (operation as (value: never) => Promise<unknown>)(transaction as never);
  }) as typeof originalTransaction;
  try {
    Object.assign(process.env, {
      NODE_ENV: "development",
      VIRKI_PORTAL_URL: "https://portal.example.test",
      VIRKI_PORTAL_HOSTNAME: "portal.example.test",
      VIRKI_HUB_HOSTNAME: "hub.example.test",
      VIRKI_GOOGLE_OIDC_CLIENT_ID: "google-test-client",
      VIRKI_GOOGLE_OIDC_CLIENT_SECRET: "test-only-secret"
    });
    const returnTos = [
      "/interaction/project-a-12345678?virki_auth_request=project-a",
      "/interaction/project-b-87654321?virki_auth_request=project-b"
    ];
    const responses = await Promise.all(returnTos.map((returnTo) => GET(new Request(
      `https://portal.example.test/api/login/google/start?returnTo=${encodeURIComponent(returnTo)}`,
      { headers: { host: "portal.example.test" } }
    ))));
    const cookieNames = responses.map((response) => response.headers.get("set-cookie")?.split("=", 1)[0]);
    assert.ok(cookieNames.every((name) => name?.startsWith("virki_google_oidc_attempt_")));
    assert.notEqual(cookieNames[0], cookieNames[1], "each tab must receive a separate browser cookie");
    const states = responses.map((response) => new URL(response.headers.get("location")!).searchParams.get("state"));
    assert.ok(states.every(Boolean));
    assert.notEqual(states[0], states[1]);
    for (const response of responses) {
      const setCookie = response.headers.get("set-cookie") ?? "";
      assert.match(setCookie, /; Path=\/api\/login\/google/u);
      assert.match(setCookie, /; HttpOnly/u);
      assert.match(setCookie, /; SameSite=lax/iu);
    }
    for (const [index, response] of responses.entries()) {
      const cookiePair = (response.headers.get("set-cookie") ?? "").split(";", 1)[0] ?? "";
      const separator = cookiePair.indexOf("=");
      const material = parseGoogleOidcAttemptCookie(separator >= 0 ? cookiePair.slice(separator + 1) : undefined);
      assert.equal(material?.state, states[index], "each tab's cookie must be bound to the state in its own authorization URL");
    }
    assert.deepEqual(new Set(createdReturnTos), new Set(returnTos));
  } finally {
    prisma.$transaction = originalTransaction;
    globalThis.fetch = originalFetch;
    for (const key of keys) {
      if (before[key] === undefined) delete process.env[key];
      else Reflect.set(process.env, key, before[key]);
    }
  }
});
