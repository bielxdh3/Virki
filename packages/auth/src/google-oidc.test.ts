import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createLocalJWKSet, exportJWK, generateKeyPair, SignJWT } from "jose";
import test from "node:test";

let googleOidc: typeof import("./google-oidc") | undefined;
try {
  googleOidc = await import("./google-oidc");
} catch {
  // Keep the first RED run focused on the missing Google OIDC configuration contract.
}

function oversizedOidcJsonResponse(contentLength?: string): {
  response: Response;
  state: { pulls: number; cancelled: boolean; cancelReason: unknown };
} {
  const json = Buffer.from(JSON.stringify({ value: "x".repeat(70 * 1024) }), "utf8");
  const chunks = Array.from({ length: Math.ceil(json.byteLength / 32_768) }, (_, index) =>
    json.subarray(index * 32_768, (index + 1) * 32_768));
  const state = { pulls: 0, cancelled: false, cancelReason: undefined as unknown };
  const body = new ReadableStream<Uint8Array>({
    pull(controller) {
      state.pulls += 1;
      const chunk = chunks.shift();
      if (chunk) controller.enqueue(chunk);
      else controller.close();
    },
    cancel(reason) {
      state.cancelled = true;
      state.cancelReason = reason;
    }
  }, { highWaterMark: 0 });
  return {
    response: new Response(body, {
      status: 200,
      headers: { "content-type": "application/json", ...(contentLength ? { "content-length": contentLength } : {}) }
    }),
    state
  };
}

test("Google OIDC stays disabled until both non-empty credentials are configured", () => {
  const read = googleOidc?.readGoogleOidcCredentials;
  if (!read) {
    assert.fail("Google OIDC credential configuration must be implemented");
    return;
  }

  assert.equal(read({}), null);
  assert.equal(read({ VIRKI_GOOGLE_OIDC_CLIENT_ID: "test-client-id" }), null);
  assert.equal(read({ VIRKI_GOOGLE_OIDC_CLIENT_SECRET: "test-only-secret" }), null);
  assert.equal(read({
    VIRKI_GOOGLE_OIDC_CLIENT_ID: "  ",
    VIRKI_GOOGLE_OIDC_CLIENT_SECRET: "test-only-secret"
  }), null);
  assert.deepEqual(read({
    VIRKI_GOOGLE_OIDC_CLIENT_ID: "test-client-id.apps.googleusercontent.com",
    VIRKI_GOOGLE_OIDC_CLIENT_SECRET: "test-only-secret"
  }), {
    clientId: "test-client-id.apps.googleusercontent.com",
    clientSecret: "test-only-secret"
  });
});

test("Google OIDC discovery accepts only HTTPS Google metadata with code, RS256, and S256 support", async () => {
  const discover = googleOidc?.readGoogleOidcMetadata;
  if (!discover) {
    assert.fail("Google OIDC discovery metadata validation must be implemented");
    return;
  }

  const metadata = {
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
  };
  const fetcher: typeof fetch = async (input, init) => {
    assert.equal(String(input), "https://accounts.google.com/.well-known/openid-configuration");
    assert.equal(init?.redirect, "error");
    return Response.json(metadata, { headers: { "cache-control": "public, max-age=600" } });
  };

  const discovered = await discover(fetcher);
  assert.equal(discovered.issuer, "https://accounts.google.com");
  assert.equal(discovered.authorizationEndpoint.href, "https://accounts.google.com/o/oauth2/v2/auth");
  assert.equal(discovered.tokenEndpoint.href, "https://oauth2.googleapis.com/token");
  assert.equal(discovered.jwksUri.href, "https://www.googleapis.com/oauth2/v3/certs");
});

test("Google OIDC discovery rejects a non-Google endpoint and missing S256 support", async () => {
  const discover = googleOidc?.readGoogleOidcMetadata;
  if (!discover) {
    assert.fail("Google OIDC discovery metadata validation must be implemented");
    return;
  }

  const metadata = {
    issuer: "https://accounts.google.com",
    authorization_endpoint: "https://accounts.google.com/o/oauth2/v2/auth",
    token_endpoint: "https://oauth2.googleapis.com/token",
    jwks_uri: "https://attacker.invalid/keys",
    response_types_supported: ["code"],
    subject_types_supported: ["public"],
    scopes_supported: ["openid"],
    code_challenge_methods_supported: ["plain"],
    id_token_signing_alg_values_supported: ["RS256"],
    token_endpoint_auth_methods_supported: ["client_secret_post"]
  };
  const fetcher: typeof fetch = async () => Response.json(metadata);
  await assert.rejects(discover(fetcher), /provider is unavailable/u);
});

test("Google OIDC discovery cancels a response stream when its byte limit is exceeded", { timeout: 20_000 }, async () => {
  const discover = googleOidc?.readGoogleOidcMetadata;
  if (!discover) {
    assert.fail("Google OIDC discovery metadata validation must be implemented");
    return;
  }

  const oversized = oversizedOidcJsonResponse();
  await assert.rejects(discover(async () => oversized.response), /provider is unavailable/u);
  assert.equal(oversized.response.headers.get("content-length"), null);
  assert.equal(oversized.state.cancelled, true);
  assert.equal(oversized.state.cancelReason, "OIDC response exceeds 64 KiB");
  assert.ok(oversized.state.pulls <= 3, `expected cancellation by the third 32 KiB chunk, got ${oversized.state.pulls} pulls`);
});

test("Google authorization uses a stateful code flow with S256 and no offline access", () => {
  const build = googleOidc?.createGoogleAuthorizationUrl;
  if (!build) {
    assert.fail("Google authorization URL construction must be implemented");
    return;
  }

  const url = build(
    { clientId: "test-client-id", clientSecret: "test-only-secret" },
    {
      issuer: "https://accounts.google.com",
      authorizationEndpoint: new URL("https://accounts.google.com/o/oauth2/v2/auth"),
      tokenEndpoint: new URL("https://oauth2.googleapis.com/token"),
      jwksUri: new URL("https://www.googleapis.com/oauth2/v3/certs")
    },
    {
      redirectUri: "https://portal.example.com/api/login/google/callback",
      state: "s".repeat(43),
      nonce: "n".repeat(43),
      codeVerifier: "v".repeat(43)
    }
  );

  assert.equal(url.origin + url.pathname, "https://accounts.google.com/o/oauth2/v2/auth");
  assert.equal(url.searchParams.get("client_id"), "test-client-id");
  assert.equal(url.searchParams.get("redirect_uri"), "https://portal.example.com/api/login/google/callback");
  assert.equal(url.searchParams.get("response_type"), "code");
  assert.equal(url.searchParams.get("scope"), "openid email");
  assert.equal(url.searchParams.get("state"), "s".repeat(43));
  assert.equal(url.searchParams.get("nonce"), "n".repeat(43));
  assert.equal(url.searchParams.get("code_challenge_method"), "S256");
  assert.equal(url.searchParams.get("code_challenge"), createHash("sha256").update("v".repeat(43)).digest("base64url"));
  assert.equal(url.searchParams.get("prompt"), "select_account");
  assert.equal(url.searchParams.has("client_secret"), false);
  assert.equal(url.searchParams.has("access_type"), false);
});

test("Google authorization-code exchange keeps client credentials server-side and returns only the ID token", async () => {
  const exchange = googleOidc?.exchangeGoogleAuthorizationCode;
  if (!exchange) {
    assert.fail("Google authorization-code exchange must be implemented");
    return;
  }

  const redirectUri = "https://portal.example.com/api/login/google/callback";
  const result = await exchange(
    { clientId: "test-client-id", clientSecret: "test-only-secret" },
    {
      issuer: "https://accounts.google.com",
      authorizationEndpoint: new URL("https://accounts.google.com/o/oauth2/v2/auth"),
      tokenEndpoint: new URL("https://oauth2.googleapis.com/token"),
      jwksUri: new URL("https://www.googleapis.com/oauth2/v3/certs")
    },
    { code: "one-time-test-code", redirectUri, codeVerifier: "v".repeat(43) },
    async (input, init) => {
      assert.equal(String(input), "https://oauth2.googleapis.com/token");
      assert.equal(init?.method, "POST");
      assert.equal(init?.redirect, "error");
      const body = new URLSearchParams(String(init?.body));
      assert.equal(body.get("client_id"), "test-client-id");
      assert.equal(body.get("client_secret"), "test-only-secret");
      assert.equal(body.get("code"), "one-time-test-code");
      assert.equal(body.get("redirect_uri"), redirectUri);
      assert.equal(body.get("grant_type"), "authorization_code");
      assert.equal(body.get("code_verifier"), "v".repeat(43));
      return Response.json({
        id_token: "header.payload.signature",
        access_token: "access-placeholder",
        refresh_token: "refresh-placeholder"
      });
    }
  );

  assert.deepEqual(result, { idToken: "header.payload.signature" });
});

test("Google OIDC code exchange cancels a response stream when its byte limit is exceeded", { timeout: 20_000 }, async () => {
  const exchange = googleOidc?.exchangeGoogleAuthorizationCode;
  if (!exchange) {
    assert.fail("Google authorization-code exchange must be implemented");
    return;
  }

  const oversized = oversizedOidcJsonResponse("1024");
  await assert.rejects(exchange(
    { clientId: "test-client-id", clientSecret: "test-only-secret" },
    {
      issuer: "https://accounts.google.com",
      authorizationEndpoint: new URL("https://accounts.google.com/o/oauth2/v2/auth"),
      tokenEndpoint: new URL("https://oauth2.googleapis.com/token"),
      jwksUri: new URL("https://www.googleapis.com/oauth2/v3/certs")
    },
    { code: "one-time-test-code", redirectUri: "https://portal.example.com/api/login/google/callback", codeVerifier: "v".repeat(43) },
    async () => oversized.response
  ), /provider is unavailable/u);
  assert.equal(oversized.response.headers.get("content-length"), "1024");
  assert.equal(oversized.state.cancelled, true);
  assert.equal(oversized.state.cancelReason, "OIDC response exceeds 64 KiB");
  assert.ok(oversized.state.pulls <= 3, `expected cancellation by the third 32 KiB chunk, got ${oversized.state.pulls} pulls`);
});

test("Google ID-token verification checks signature, issuer, audience, expiry, nonce, and stable subject", async () => {
  const verify = googleOidc?.verifyGoogleIdToken;
  if (!verify) {
    assert.fail("Google ID-token verification must be implemented");
    return;
  }

  const now = new Date("2026-12-18T12:00:00.000Z");
  const nowSeconds = Math.floor(now.getTime() / 1_000);
  const { privateKey, publicKey } = await generateKeyPair("RS256");
  const publicJwk = await exportJWK(publicKey);
  const keySet = createLocalJWKSet({ keys: [{ ...publicJwk, kid: "google-test-key", alg: "RS256", use: "sig" }] });
  const metadata = {
    issuer: "https://accounts.google.com" as const,
    authorizationEndpoint: new URL("https://accounts.google.com/o/oauth2/v2/auth"),
    tokenEndpoint: new URL("https://oauth2.googleapis.com/token"),
    jwksUri: new URL("https://www.googleapis.com/oauth2/v3/certs")
  };
  const issue = async (claims: {
    issuer?: string;
    audience?: string | string[];
    subject?: string;
    nonce?: string;
    email?: string | null;
    emailVerified?: boolean | null | string;
    issuedAt?: number;
    expiresAt?: number;
    authorizedParty?: string;
  } = {}, key = privateKey, kid = "google-test-key") => {
    const payload: Record<string, unknown> = {
      nonce: claims.nonce ?? "n".repeat(43),
      ...(claims.email === null ? {} : { email: claims.email ?? "google-user@example.test" }),
      ...(claims.emailVerified === null ? {} : { email_verified: claims.emailVerified ?? true }),
      ...(claims.authorizedParty ? { azp: claims.authorizedParty } : {})
    };
    const token = new SignJWT(payload).setProtectedHeader({ alg: "RS256", kid });
    token.setIssuer(claims.issuer ?? "https://accounts.google.com");
    token.setAudience(claims.audience ?? "test-client-id");
    const subject = Object.hasOwn(claims, "subject") ? claims.subject : "1234567890";
    if (subject !== undefined) token.setSubject(subject);
    token.setIssuedAt(claims.issuedAt ?? nowSeconds);
    token.setExpirationTime(claims.expiresAt ?? nowSeconds + 300);
    return token.sign(key);
  };

  const valid = await issue();
  assert.deepEqual(await verify(valid, "test-client-id", "n".repeat(43), metadata, { now, keySet }), {
    issuer: "https://accounts.google.com",
    subject: "1234567890",
    email: "google-user@example.test",
    emailVerified: true
  });
  assert.deepEqual(await verify(await issue({ emailVerified: false }), "test-client-id", "n".repeat(43), metadata, { now, keySet }), {
    issuer: "https://accounts.google.com",
    subject: "1234567890",
    email: "google-user@example.test",
    emailVerified: false
  }, "unverified Google email may identify an already linked subject but cannot establish a new account email");
  assert.deepEqual(await verify(await issue({ email: null, emailVerified: null }), "test-client-id", "n".repeat(43), metadata, { now, keySet }), {
    issuer: "https://accounts.google.com",
    subject: "1234567890",
    emailVerified: false
  }, "legacy linked-subject login remains possible when Google omits email claims");
  await assert.rejects(verify(await issue({ emailVerified: "true" }), "test-client-id", "n".repeat(43), metadata, { now, keySet }), /identity token is invalid/u,
    "malformed claim types must not be trusted as a verified email");
  await assert.rejects(verify(await issue({ issuer: "https://attacker.invalid" }), "test-client-id", "n".repeat(43), metadata, { now, keySet }));
  await assert.rejects(verify(await issue({ audience: "other-client" }), "test-client-id", "n".repeat(43), metadata, { now, keySet }));
  await assert.rejects(verify(await issue({ nonce: "x".repeat(43) }), "test-client-id", "n".repeat(43), metadata, { now, keySet }));
  await assert.rejects(verify(await issue({ expiresAt: nowSeconds - 10 }), "test-client-id", "n".repeat(43), metadata, { now, keySet }));
  await assert.rejects(verify(await issue({ subject: "" }), "test-client-id", "n".repeat(43), metadata, { now, keySet }));
  await assert.rejects(verify(await issue({ audience: ["test-client-id", "other-client"] }), "test-client-id", "n".repeat(43), metadata, { now, keySet }));
  assert.deepEqual(await verify(await issue({ audience: ["test-client-id", "other-client"], authorizedParty: "test-client-id" }), "test-client-id", "n".repeat(43), metadata, { now, keySet }), {
    issuer: "https://accounts.google.com",
    subject: "1234567890",
    email: "google-user@example.test",
    emailVerified: true
  });
  await assert.rejects(verify(await issue({ authorizedParty: "other-client" }), "test-client-id", "n".repeat(43), metadata, { now, keySet }));
  await assert.rejects(verify(await issue({}, privateKey, "unknown-key"), "test-client-id", "n".repeat(43), metadata, { now, keySet }));
});

test("Google OIDC browser state is random, bounded, and round-trips through its HttpOnly cookie payload", () => {
  const create = googleOidc?.createGoogleOidcAttemptMaterial;
  const encode = googleOidc?.encodeGoogleOidcAttemptCookie;
  const parse = googleOidc?.parseGoogleOidcAttemptCookie;
  if (!create || !encode || !parse) {
    assert.fail("Google OIDC browser-bound attempt material must be implemented");
    return;
  }

  const material = create();
  assert.match(material.state, /^[A-Za-z0-9_-]{43}$/u);
  assert.match(material.nonce, /^[A-Za-z0-9_-]{43}$/u);
  assert.match(material.codeVerifier, /^[A-Za-z0-9_-]{43}$/u);
  const cookieValue = encode(material);
  assert.deepEqual(parse(cookieValue), material);
  assert.equal(parse("not-a-cookie"), null);
  assert.equal(parse("x".repeat(2_049)), null);
  const forgedPayload = JSON.parse(Buffer.from(cookieValue, "base64url").toString("utf8")) as Record<string, unknown>;
  forgedPayload.state = "forged";
  assert.equal(parse(Buffer.from(JSON.stringify(forgedPayload), "utf8").toString("base64url")), null);
});

test("the Google attempt cookie uses the host-only name and attributes in production", () => {
  const state = "s".repeat(43);
  const name = `virki_google_oidc_attempt_${createHash("sha256").update(state, "ascii").digest("hex")}`;
  assert.equal(googleOidc?.getGoogleOidcAttemptCookieName(state, { NODE_ENV: "production" }), `__Host-${name}`);
  assert.equal(googleOidc?.getGoogleOidcAttemptCookieName(state, { NODE_ENV: "development" }), name);
  assert.equal(googleOidc?.getGoogleOidcAttemptCookieName("short", { NODE_ENV: "production" }), null);
  // Browsers only accept the __Host- prefix on a Secure cookie with Path=/ and no Domain.
  assert.deepEqual(googleOidc?.getGoogleOidcAttemptCookieOptions(600, { NODE_ENV: "production" }), {
    httpOnly: true, sameSite: "lax", secure: true, path: "/", maxAge: 600
  });
});
