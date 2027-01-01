import assert from "node:assert/strict";
import { createHash, createSign, generateKeyPairSync } from "node:crypto";
import { after, test } from "node:test";
import { prisma } from "@virki/database";
import { createGoogleOidcAttemptMaterial, encodeGoogleOidcAttemptCookie } from "@virki/auth/google-oidc";
import { createGoogleOidcInteractionContextMarker } from "@virki/auth/google-federation";
import { SESSION_COOKIE_NAME } from "@virki/auth";
import { DEVICE_COOKIE_NAME, hashDeviceToken } from "@virki/auth/security";
import { GET } from "./route";

const googleKeys = generateKeyPairSync("rsa", { modulusLength: 2048 });
const attemptCookieName = (state: string) => `virki_google_oidc_attempt_${createHash("sha256").update(state, "ascii").digest("hex")}`;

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
    const cookie = `${attemptCookieName(material.state)}=${encodeGoogleOidcAttemptCookie(material)}; virki_session=known-active-session`;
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

test("production callback only reads the host-only attempt cookie", { timeout: 20_000 }, async () => {
  const env = {
    NODE_ENV: "production",
    VIRKI_PORTAL_URL: "https://portal.example.test",
    VIRKI_PORTAL_HOSTNAME: "portal.example.test",
    VIRKI_HUB_HOSTNAME: "hub.example.test"
  };
  const before = Object.fromEntries(Object.keys(env).map((key) => [key, process.env[key]]));
  const originalTransaction = prisma.$transaction;
  const originalAuditCreate = prisma.auditLog.create;
  const material = createGoogleOidcAttemptMaterial();
  let consumed = 0;
  prisma.$transaction = (async (operation: (transaction: unknown) => Promise<unknown>) => operation({
    googleOidcAttempt: {
      findUnique: async () => ({
        id: "google-host-only-attempt",
        stateHash: hashAttempt("state", material.state),
        nonceHash: hashAttempt("nonce", material.nonce),
        codeVerifierHash: hashAttempt("code-verifier", material.codeVerifier),
        intent: "LOGIN", userId: null, sessionId: null, returnTo: "/", reauth: false,
        expiresAt: new Date(Date.now() + 60_000), consumedAt: null, createdAt: new Date()
      }),
      updateMany: async () => { consumed += 1; return { count: 1 }; }
    }
  })) as unknown as typeof originalTransaction;
  prisma.auditLog.create = (async () => ({})) as unknown as typeof originalAuditCreate;
  const callback = (cookieName: string) => GET(new Request(`https://portal.example.test/api/login/google/callback?state=${material.state}&error=access_denied`, {
    headers: { host: "portal.example.test", cookie: `${cookieName}=${encodeGoogleOidcAttemptCookie(material)}` }
  }));
  try {
    Object.assign(process.env, env);
    for (const name of ["virki_google_oidc_attempt", attemptCookieName(material.state)]) {
      const response = await callback(name);
      assert.equal(new URL(response.headers.get("location")!).searchParams.get("error"), "google-login");
      assert.equal(consumed, 0, `${name} is not the production cookie name`);
    }
    const own = await callback(`__Host-${attemptCookieName(material.state)}`);
    assert.equal(consumed, 1, "the host-only cookie still identifies the browser that started the login");
    const cleared = own.headers.get("set-cookie") ?? "";
    assert.ok(cleared.startsWith(`__Host-${attemptCookieName(material.state)}=;`));
    assert.match(cleared, /; Path=\/(?:;|$)/u);
    assert.match(cleared, /; Secure/u);
  } finally {
    prisma.$transaction = originalTransaction;
    prisma.auditLog.create = originalAuditCreate;
    for (const [key, value] of Object.entries(before)) {
      if (value === undefined) delete process.env[key];
      else Reflect.set(process.env, key, value);
    }
  }
});

test("Google callback failure returns a project interaction with an OIDC error marker", { timeout: 20_000 }, async () => {
  const keys = ["NODE_ENV", "VIRKI_PORTAL_URL", "VIRKI_PORTAL_HOSTNAME", "VIRKI_HUB_HOSTNAME", "VIRKI_OIDC_ADAPTER_KEY"] as const;
  const before = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
  const originalTransaction = prisma.$transaction;
  const originalAuditCreate = prisma.auditLog.create;
  const material = createGoogleOidcAttemptMaterial();
  const now = new Date();
  const adapterKey = "ef".repeat(32);
  const contextMarker = createGoogleOidcInteractionContextMarker({
    uid: "interaction-12345678",
    clientId: "project-client",
    startedAtMs: Date.now(),
    googleIdpHint: true,
    requiresMfa: true
  }, adapterKey);
  const returnTo = `/interaction/interaction-12345678?virki_auth_request=signed.marker&oidc_client_id=project-client&virki_google_context=${encodeURIComponent(contextMarker)}`;
  const attempt = {
    id: "google-project-failure-attempt",
    stateHash: hashAttempt("state", material.state),
    nonceHash: hashAttempt("nonce", material.nonce),
    codeVerifierHash: hashAttempt("code-verifier", material.codeVerifier),
    intent: "LOGIN", userId: null, sessionId: null, returnTo, reauth: false,
    expiresAt: new Date(now.getTime() + 60_000), consumedAt: null as Date | null, createdAt: now
  };
  prisma.$transaction = (async (operation: unknown) => {
    const transaction = {
      googleOidcAttempt: {
        findUnique: async () => ({ ...attempt }),
        updateMany: async ({ data }: { data: { consumedAt: Date } }) => {
          if (attempt.consumedAt) return { count: 0 };
          attempt.consumedAt = data.consumedAt;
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
      VIRKI_HUB_HOSTNAME: "hub.example.test",
      VIRKI_OIDC_ADAPTER_KEY: adapterKey
    });
    const response = await GET(new Request(`https://portal.example.test/api/login/google/callback?state=${material.state}&error=access_denied`, {
      headers: { host: "portal.example.test", cookie: `${attemptCookieName(material.state)}=${encodeGoogleOidcAttemptCookie(material)}` }
    }));
    assert.equal(response.status, 303);
    const destination = new URL(response.headers.get("location")!);
    assert.equal(destination.pathname, "/interaction/interaction-12345678");
    assert.equal(destination.searchParams.get("virki_auth_request"), "signed.marker");
    assert.equal(destination.searchParams.get("oidc_client_id"), "project-client");
    assert.equal(destination.searchParams.get("virki_login_error"), "google");
    assert.doesNotMatch(destination.pathname, /^\/login$/u);
    assert.match(response.headers.get("set-cookie") ?? "", /Max-Age=0/u);
  } finally {
    prisma.$transaction = originalTransaction;
    prisma.auditLog.create = originalAuditCreate;
    for (const key of keys) {
      if (before[key] === undefined) delete process.env[key];
      else Reflect.set(process.env, key, before[key]);
    }
  }
});

test("Google callback remains unavailable on the ADMIN surface", async () => {
  const keys = ["VIRKI_PORTAL_HOSTNAME", "VIRKI_HUB_HOSTNAME"] as const;
  const before = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
  try {
    process.env.VIRKI_PORTAL_HOSTNAME = "portal.example.test";
    process.env.VIRKI_HUB_HOSTNAME = "hub.example.test";
    const response = await GET(new Request("https://hub.example.test/api/login/google/callback?state=synthetic", {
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
    const cookie = `${attemptCookieName(material.state)}=${encodeGoogleOidcAttemptCookie(material)}; virki_session=known-active-session`;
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

test("overlapping Google callbacks from two tabs preserve each interaction and require fresh TOTP proof", { timeout: 20_000 }, async () => {
  const keys = ["NODE_ENV", "VIRKI_PORTAL_URL", "VIRKI_PORTAL_HOSTNAME", "VIRKI_HUB_HOSTNAME", "VIRKI_GOOGLE_OIDC_CLIENT_ID", "VIRKI_GOOGLE_OIDC_CLIENT_SECRET", "VIRKI_OIDC_ADAPTER_KEY", "VIRKI_TOTP_ENCRYPTION_KEY"] as const;
  const before = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
  const originalFetch = globalThis.fetch;
  const originalTransaction = prisma.$transaction;
  const originalAuditCreate = prisma.auditLog.create;
  const originalFederatedIdentityFind = prisma.federatedIdentity.findUnique;
  const userId = "google-login-device-user";
  const materials = [createGoogleOidcAttemptMaterial(), createGoogleOidcAttemptMaterial()];
  const returnTos = [
    "/interaction/project-a-12345678?virki_auth_request=project-a",
    "/interaction/project-b-87654321?virki_auth_request=project-b"
  ];
  const now = new Date();
  const attempts = new Map(materials.map((material, index) => {
    const attempt = {
      id: `google-device-login-attempt-${index}`,
      stateHash: hashAttempt("state", material.state),
      nonceHash: hashAttempt("nonce", material.nonce),
      codeVerifierHash: hashAttempt("code-verifier", material.codeVerifier),
      intent: "LOGIN",
      userId: null,
      sessionId: null,
      returnTo: returnTos[index]!,
      reauth: true,
      expiresAt: new Date(now.getTime() + 60_000),
      consumedAt: null as Date | null,
      createdAt: now
    };
    return [hashAttempt("state", material.state), attempt] as const;
  }));
  const materialsByCode = new Map([["first-google-code", materials[0]], ["second-google-code", materials[1]]]);
  const createdChallenges: Array<Record<string, unknown>> = [];
  const returnedDeviceHashes: string[] = [];
  const providerRequests: string[] = [];
  let accountLookups = 0;
  let federatedIdentityLookups = 0;
  const { privateKey, publicKey } = googleKeys;
  const publicJwk = publicKey.export({ format: "jwk" });
  const clientId = "virki-google-test-client";
  const signIdToken = (nonce: string) => {
    const issuedAt = Math.floor(Date.now() / 1_000);
    const encodedHeader = Buffer.from(JSON.stringify({ alg: "RS256", kid: "virki-google-test-key", typ: "JWT" })).toString("base64url");
    const encodedPayload = Buffer.from(JSON.stringify({
      iss: "https://accounts.google.com",
      aud: clientId,
      exp: issuedAt + 300,
      iat: issuedAt,
      sub: "stable-google-subject",
      nonce
    })).toString("base64url");
    const signingInput = `${encodedHeader}.${encodedPayload}`;
    const signature = createSign("RSA-SHA256").update(signingInput).sign(privateKey).toString("base64url");
    return `${signingInput}.${signature}`;
  };
  const jsonResponse = (value: unknown) => new Response(JSON.stringify(value), {
    status: 200,
    headers: { "content-type": "application/json", "cache-control": "max-age=1" }
  });
  const transaction = {
    googleOidcAttempt: {
      findUnique: async ({ where }: { where: { stateHash: string } }) => {
        const attempt = attempts.get(where.stateHash);
        return attempt ? { ...attempt } : null;
      },
      updateMany: async ({ where, data }: { where: { id: string; stateHash: string }; data: { consumedAt: Date } }) => {
        const attempt = attempts.get(where.stateHash);
        if (!attempt || attempt.id !== where.id || attempt.consumedAt) return { count: 0 };
        attempt.consumedAt = data.consumedAt;
        return { count: 1 };
      }
    },
    user: {
      findUnique: async () => {
        accountLookups += 1;
        return {
          id: userId,
          email: "google-user@example.test",
          emailNormalized: "google-user@example.test",
          emailVerifiedAt: now,
          displayName: "Google Test User",
          role: "USER",
          isActive: true,
          accountStatus: "ACTIVE",
          secondFactorMethod: "TOTP",
          totpFactor: { status: "ACTIVE" }
        };
      }
    },
    $queryRaw: async () => [{ id: userId }],
    trustedDevice: {
      updateMany: async () => ({ count: 0 }),
      findUnique: async () => null
    },
    deviceChallenge: {
      findFirst: async () => null,
      updateMany: async () => ({ count: 1 }),
      create: async ({ data }: { data: Record<string, unknown> }) => {
        createdChallenges.push(data);
        return { id: `google-device-challenge-${createdChallenges.length}` };
      }
    },
    loginRateLimit: {
      findUnique: async () => null,
      create: async () => ({}),
      update: async () => ({})
    }
  };
  prisma.$transaction = (async (operation: unknown) => {
    if (typeof operation !== "function") throw new Error("Expected callback transaction");
    return (operation as (value: never) => Promise<unknown>)(transaction as never);
  }) as typeof originalTransaction;
  prisma.auditLog.create = (async () => ({ id: "google-login-audit" })) as unknown as typeof originalAuditCreate;
  prisma.federatedIdentity.findUnique = (async () => {
    federatedIdentityLookups += 1;
    return { userId, user: { role: "USER", isActive: true, accountStatus: "ACTIVE" } };
  }) as unknown as typeof originalFederatedIdentityFind;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const requestUrl = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
    providerRequests.push(requestUrl.href);
    if (requestUrl.href === "https://accounts.google.com/.well-known/openid-configuration") {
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
    }
    if (requestUrl.href === "https://oauth2.googleapis.com/token") {
      const code = new URLSearchParams(String(init?.body ?? "")).get("code") ?? "";
      const material = materialsByCode.get(code);
      if (!material) throw new Error("Unexpected Google authorization code in test.");
      return jsonResponse({ id_token: signIdToken(material.nonce) });
    }
    if (requestUrl.href === "https://www.googleapis.com/oauth2/v3/certs") {
      return jsonResponse({ keys: [{ ...publicJwk, kid: "virki-google-test-key", alg: "RS256", use: "sig" }] });
    }
    throw new Error("Unexpected Google OIDC test endpoint.");
  }) as typeof globalThis.fetch;
  try {
    Object.assign(process.env, {
      NODE_ENV: "development",
      VIRKI_PORTAL_URL: "https://portal.example.test",
      VIRKI_PORTAL_HOSTNAME: "portal.example.test",
      VIRKI_HUB_HOSTNAME: "hub.example.test",
      VIRKI_GOOGLE_OIDC_CLIENT_ID: clientId,
      VIRKI_GOOGLE_OIDC_CLIENT_SECRET: "test-only-secret",
      VIRKI_OIDC_ADAPTER_KEY: "ab".repeat(32),
      VIRKI_TOTP_ENCRYPTION_KEY: "cd".repeat(32)
    });
    const browserCookies = [
      ...materials.map((material) => `${attemptCookieName(material.state)}=${encodeGoogleOidcAttemptCookie(material)}`)
    ].join("; ");
    const responses = await Promise.all(materials.map((material, index) => {
      const code = index === 0 ? "first-google-code" : "second-google-code";
      return GET(new Request(`https://portal.example.test/api/login/google/callback?state=${material.state}&code=${code}`, {
        headers: { host: "portal.example.test", cookie: browserCookies }
      }));
    }));
    for (const [index, response] of responses.entries()) {
      assert.equal(response.status, 303);
      const verifyUrl = new URL(response.headers.get("location")!);
      assert.equal(verifyUrl.pathname, "/login/verify",
        `Google callback did not reach fresh proof: ${JSON.stringify({ providerRequests, accountLookups, federatedIdentityLookups, createdChallenges: createdChallenges.length })}`);
      assert.equal(verifyUrl.searchParams.get("factor"), "totp", "each federated login must keep the required TOTP step");
      assert.equal(verifyUrl.searchParams.get("returnTo"), returnTos[index]);
      assert.equal(verifyUrl.searchParams.get("reauth"), "1");
      const ceremonyId = verifyUrl.searchParams.get("ceremony");
      assert.ok(ceremonyId);
      const challengeDeviceCookieName = `${DEVICE_COOKIE_NAME}_challenge_${createHash("sha256").update(ceremonyId, "ascii").digest("hex")}`;
      const challengeDeviceToken = response.cookies.get(challengeDeviceCookieName)?.value;
      assert.ok(challengeDeviceToken, "each callback must bind its verification ceremony to its own device cookie");
      returnedDeviceHashes.push(hashDeviceToken(challengeDeviceToken));
      assert.equal(response.cookies.get(attemptCookieName(materials[index]!.state))?.value, "",
        "a callback must clear only its own tab's state cookie");
      assert.equal(response.cookies.get(attemptCookieName(materials[1 - index]!.state)), undefined,
        "a callback must preserve the other tab's pending state cookie");
      assert.equal(response.cookies.get(DEVICE_COOKIE_NAME), undefined,
        "a pending second-factor flow must not overwrite the browser's shared device cookie");
    }
    assert.equal(createdChallenges.length, 2, "successive Google logins each create a fresh proof ceremony");
    assert.deepEqual(new Set(returnedDeviceHashes), new Set(createdChallenges.map((challenge) => challenge.deviceIdHash)),
      "each pending proof ceremony must be retrievable with the device token in its own response");
    for (const challenge of createdChallenges) {
      assert.equal(challenge.factorChoice, "TOTP");
      assert.equal(challenge.primaryAuthenticationMethod, "federated");
      assert.equal(challenge.requiresTotp, true);
    }
    assert.notEqual(createdChallenges[0]?.ceremonyIdHash, createdChallenges[1]?.ceremonyIdHash,
      "each Google login must start a distinct fresh proof ceremony");
  } finally {
    prisma.$transaction = originalTransaction;
    prisma.auditLog.create = originalAuditCreate;
    prisma.federatedIdentity.findUnique = originalFederatedIdentityFind;
    globalThis.fetch = originalFetch;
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

for (const scenario of [
  { name: "links when the initiating Virki session returns", cookieSession: "link-session", tokenStatus: 200, linked: true },
  { name: "rejects a planted link attempt in another Virki session", cookieSession: "victim-session", tokenStatus: 200, linked: false },
  { name: "rejects a link attempt without a Virki session", cookieSession: null, tokenStatus: 200, linked: false },
  { name: "fails closed when Google's token endpoint fails", cookieSession: "link-session", tokenStatus: 503, linked: false }
]) {
  test(`Google account link callback ${scenario.name}`, { timeout: 20_000 }, async () => {
    const keys = ["NODE_ENV", "VIRKI_PORTAL_URL", "VIRKI_PORTAL_HOSTNAME", "VIRKI_HUB_HOSTNAME", "VIRKI_GOOGLE_OIDC_CLIENT_ID", "VIRKI_GOOGLE_OIDC_CLIENT_SECRET"] as const;
    const before = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
    const originalFetch = globalThis.fetch;
    const originalTransaction = prisma.$transaction;
    const originalAuditCreate = prisma.auditLog.create;
    const originalSessionFind = prisma.session.findUnique;
    const material = createGoogleOidcAttemptMaterial();
    const now = new Date();
    const clientId = "virki-google-test-client";
    const user = { id: "link-user", role: "USER", isActive: true, accountStatus: "ACTIVE" };
    const session = (id: string) => ({
      id, userId: user.id, createdAt: now, expiresAt: new Date(now.getTime() + 60_000),
      revokedAt: null, authenticationMethods: ["pwd", "otp", "mfa"], user
    });
    const attempt = {
      id: "google-link-attempt",
      stateHash: hashAttempt("state", material.state),
      nonceHash: hashAttempt("nonce", material.nonce),
      codeVerifierHash: hashAttempt("code-verifier", material.codeVerifier),
      intent: "LINK", userId: user.id, sessionId: "link-session", returnTo: "/account/security", reauth: false,
      expiresAt: new Date(now.getTime() + 60_000), consumedAt: null as Date | null, createdAt: now
    };
    const links: unknown[] = [];
    const transaction = {
      googleOidcAttempt: {
        findUnique: async () => ({ ...attempt }),
        updateMany: async ({ data }: { data: { consumedAt: Date } }) => {
          attempt.consumedAt = data.consumedAt;
          return { count: 1 };
        }
      },
      $queryRaw: async () => [{ id: "locked" }],
      session: { findUnique: async () => session("link-session") },
      federatedIdentity: { create: async ({ data }: { data: unknown }) => { links.push(data); return {}; } },
      auditLog: { create: async () => ({ id: "link-audit" }) }
    };
    prisma.$transaction = (async (operation: unknown) =>
      (operation as (value: never) => Promise<unknown>)(transaction as never)) as typeof originalTransaction;
    prisma.auditLog.create = (async () => ({ id: "link-audit" })) as unknown as typeof originalAuditCreate;
    prisma.session.findUnique = (async () => scenario.cookieSession ? session(scenario.cookieSession) : null) as unknown as typeof originalSessionFind;
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      const url = new URL(input instanceof Request ? input.url : String(input));
      if (url.pathname === "/.well-known/openid-configuration") return fakeGoogleDiscovery();
      if (url.href === "https://oauth2.googleapis.com/token") {
        return Response.json({ id_token: signGoogleIdToken(clientId, material.nonce) }, { status: scenario.tokenStatus });
      }
      return Response.json({ keys: [{ ...googleKeys.publicKey.export({ format: "jwk" }), kid: "virki-google-test-key", alg: "RS256", use: "sig" }] });
    }) as typeof globalThis.fetch;
    try {
      Object.assign(process.env, {
        NODE_ENV: "development",
        VIRKI_PORTAL_URL: "https://portal.example.test",
        VIRKI_PORTAL_HOSTNAME: "portal.example.test",
        VIRKI_HUB_HOSTNAME: "hub.example.test",
        VIRKI_GOOGLE_OIDC_CLIENT_ID: clientId,
        VIRKI_GOOGLE_OIDC_CLIENT_SECRET: "test-only-secret"
      });
      const cookie = [`${attemptCookieName(material.state)}=${encodeGoogleOidcAttemptCookie(material)}`,
        ...(scenario.cookieSession ? [`${SESSION_COOKIE_NAME}=session-token`] : [])].join("; ");
      const response = await GET(new Request(`https://portal.example.test/api/login/google/callback?state=${material.state}&code=link-code`, {
        headers: { host: "portal.example.test", cookie }
      }));
      const location = new URL(response.headers.get("location")!);
      assert.equal(location.pathname, "/account/security");
      assert.equal(location.searchParams.get("status"), scenario.linked ? "google-linked" : null);
      assert.equal(location.searchParams.get("error"), scenario.linked ? null : "google-link");
      assert.equal(links.length, scenario.linked ? 1 : 0);
    } finally {
      prisma.$transaction = originalTransaction;
      prisma.auditLog.create = originalAuditCreate;
      prisma.session.findUnique = originalSessionFind;
      globalThis.fetch = originalFetch;
      for (const key of keys) {
        if (before[key] === undefined) delete process.env[key];
        else Reflect.set(process.env, key, before[key]);
      }
    }
  });
}

function fakeGoogleDiscovery(): Response {
  return Response.json({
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
  }, { headers: { "cache-control": "max-age=1" } });
}

function signGoogleIdToken(clientId: string, nonce: string): string {
  const issuedAt = Math.floor(Date.now() / 1_000);
  const signingInput = [
    { alg: "RS256", kid: "virki-google-test-key", typ: "JWT" },
    { iss: "https://accounts.google.com", aud: clientId, exp: issuedAt + 300, iat: issuedAt, sub: "stable-google-subject", nonce }
  ].map((part) => Buffer.from(JSON.stringify(part)).toString("base64url")).join(".");
  return `${signingInput}.${createSign("RSA-SHA256").update(signingInput).sign(googleKeys.privateKey).toString("base64url")}`;
}

function hashAttempt(kind: string, value: string): string {
  return createHash("sha256").update(`Virki Google OIDC ${kind} v1\0`, "utf8").update(value, "utf8").digest("hex");
}
