// Drives a real in-process oidc-provider (configured like server.ts) through the real PrismaOidcAdapter
// against the disposable PostgreSQL. It must not import server.ts, which starts a listener at import.
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomBytes, randomUUID } from "node:crypto";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { after, before, test } from "node:test";
import { createTestUser, integrationOptions } from "../../../packages/auth/src/integration-fixtures";
import { decryptOidcPayload, encryptOidcClientSecret, encryptOidcPayload, hashOidcIdentifier } from "@virki/auth/oidc-secrets";
import { revokeUserOidcArtifactsInTransaction } from "@virki/auth/security";
import { prisma } from "@virki/database";
import Provider from "oidc-provider";
import { deleteExpiredOidcArtifacts, PrismaOidcAdapter } from "./adapter";
import { OIDC_DISCOVERY_CONFIGURATION, OIDC_PROVIDER_CLAIMS } from "./authorization-policy";
import { OIDC_PROVIDER_SECURITY_CONFIGURATION } from "./provider-security-config";
import { createPairwiseIdentifier, PAIRWISE_SUBJECT_ACCESS_TOKEN_VERSION, type PairwiseSubjectDatabase } from "./pairwise-subject";
import { issuerCorsResponsePolicyMiddleware } from "./http-security";

let server: Server;
let provider: Provider;
let origin: string;
const redirectUri = "https://project.integration.invalid/callback";
const clientSecret = randomBytes(24).toString("base64url");
const verifier = randomBytes(32).toString("base64url");
const challenge = createHash("sha256").update(verifier).digest("base64url");
const clientSubjectTypeOverrides = new Map<string, "public" | "pairwise">();

before(async () => {
  if (integrationOptions.skip) return;
  server = createServer((request, response) => void provider.callback()(request, response));
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const jwk = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey.export({ format: "jwk" });
  provider = new Provider(origin, {
    ...OIDC_DISCOVERY_CONFIGURATION,
    subjectTypes: ["public", "pairwise"],
    adapter: (model) => {
      const adapter = new PrismaOidcAdapter(model);
      if (model !== "Client") return adapter;
      return {
        find: async (clientId: string) => {
          const client = await adapter.find(clientId);
          const subjectType = clientSubjectTypeOverrides.get(clientId);
          return client && subjectType ? { ...client, subject_type: subjectType } : client;
        }
      } as never;
    },
    pairwiseIdentifier: createPairwiseIdentifier(prisma as unknown as PairwiseSubjectDatabase),
    clientBasedCORS: OIDC_PROVIDER_SECURITY_CONFIGURATION.clientBasedCORS,
    clients: [],
    clientDefaults: { grant_types: ["authorization_code"], response_types: ["code"], token_endpoint_auth_method: "client_secret_basic", id_token_signed_response_alg: "ES256" },
    scopes: ["openid", "profile", "email"],
    claims: OIDC_PROVIDER_CLAIMS,
    features: { ...OIDC_PROVIDER_SECURITY_CONFIGURATION.features, devInteractions: { enabled: false }, clientCredentials: { enabled: false }, registration: { enabled: false }, registrationManagement: { enabled: false }, ...OIDC_DISCOVERY_CONFIGURATION.features, deviceFlow: { enabled: false }, introspection: { enabled: false }, revocation: { enabled: true } },
    pkce: OIDC_PROVIDER_SECURITY_CONFIGURATION.pkce,
    ttl: { AuthorizationCode: 90, AccessToken: 300 },
    cookies: { keys: [randomBytes(32).toString("base64url")] },
    jwks: { keys: [{ ...jwk, kid: "test", use: "sig", alg: "ES256" }] },
    findAccount: async (_context, id) => ({ accountId: id, claims: async () => ({ sub: id }) })
  });
  provider.proxy = true;
  provider.use(issuerCorsResponsePolicyMiddleware);
  provider.on("server_error", () => undefined);
});

after(async () => {
  if (server) await new Promise((resolve) => server.close(resolve));
  await prisma.$disconnect();
});

async function seed() {
  const user = await createTestUser({ label: "oidc-provider" });
  const clientId = `client-${randomUUID()}`;
  const connection = await prisma.projectConnection.create({
    data: { name: "Integration", slug: clientId, origin: "https://project.integration.invalid", clientId, clientSecretCiphertext: encryptOidcClientSecret(clientSecret), redirectUris: [redirectUri] }
  });
  await prisma.userProjectGrant.create({ data: { userId: user.id, connectionId: connection.id } });
  return { userId: user.id, clientId };
}

async function issueCode({ userId, clientId }: { userId: string; clientId: string }) {
  const client = await provider.Client.find(clientId);
  assert.ok(client, "client loads through the adapter");
  const grant = new provider.Grant({ accountId: userId, clientId });
  grant.addOIDCScope("openid");
  const grantId = await grant.save();
  const code = await new provider.AuthorizationCode({ accountId: userId, client, grantId, gty: "authorization_code", redirectUri, scope: "openid", codeChallenge: challenge, codeChallengeMethod: "S256" }).save();
  return { code, grantId };
}

async function exchange(clientId: string, code: string, codeVerifier: string | null = verifier) {
  const body = new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri: redirectUri });
  if (codeVerifier !== null) body.set("code_verifier", codeVerifier);
  const response = await fetch(`${origin}/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", authorization: `Basic ${Buffer.from(`${clientId}:${clientSecret}`).toString("base64")}` },
    body
  });
  const json = (await response.json()) as { access_token?: string; id_token?: string; error?: string };
  return { status: response.status, json };
}

const userinfo = (accessToken: string, requestOrigin?: string) => fetch(`${origin}/me`, {
  headers: { authorization: `Bearer ${accessToken}`, ...(requestOrigin ? { Origin: requestOrigin } : {}) }
});
const purge = (userId: string) => prisma.$transaction((transaction) => revokeUserOidcArtifactsInTransaction(transaction, userId));

async function restorePreTransitionAccessTokenPayload(accessToken: string) {
  const where = { model_idHash: { model: "AccessToken", idHash: hashOidcIdentifier(accessToken) } };
  const artifact = await prisma.oidcArtifact.findUnique({ where, select: { payloadCiphertext: true } });
  assert.ok(artifact, "the issued access token is persisted before the transition");
  const payload = JSON.parse(decryptOidcPayload(artifact.payloadCiphertext)) as { extra?: Record<string, unknown> };
  if (payload.extra) delete payload.extra[PAIRWISE_SUBJECT_ACCESS_TOKEN_VERSION];
  await prisma.oidcArtifact.update({ where, data: { payloadCiphertext: encryptOidcPayload(JSON.stringify(payload)) } });
}

test("production-equivalent discovery advertises only authorization_code and code", integrationOptions, async () => {
  const response = await fetch(`${origin}/.well-known/openid-configuration`);
  assert.equal(response.status, 200);
  const metadata = await response.json() as { grant_types_supported?: string[]; response_types_supported?: string[]; scopes_supported?: string[] };
  assert.deepEqual(metadata.grant_types_supported, ["authorization_code"]);
  assert.deepEqual(metadata.response_types_supported, ["code"]);
  assert.deepEqual(metadata.scopes_supported, ["openid", "profile", "email"]);
});

test("artifact storage removes nonpositive TTL rewrites and cleanup includes the exact expiry boundary", integrationOptions, async () => {
  const fixture = await seed();
  const adapter = new PrismaOidcAdapter("Interaction");
  const interactionPayload = { params: { client_id: fixture.clientId } } as never;
  const expiredId = randomUUID();
  await adapter.upsert(expiredId, interactionPayload, 300);
  await adapter.upsert(expiredId, interactionPayload, 0);
  assert.equal(await adapter.find(expiredId), undefined);
  assert.equal(await prisma.oidcArtifact.count({ where: { idHash: hashOidcIdentifier(expiredId) } }), 0);

  const cutoff = new Date(Date.now() + 3_000);
  const identifiers = [randomUUID(), randomUUID(), randomUUID()];
  for (const [index, id] of identifiers.entries()) {
    await adapter.upsert(id, interactionPayload, 300);
    await prisma.oidcArtifact.update({ where: { model_idHash: { model: "Interaction", idHash: hashOidcIdentifier(id) } }, data: { expiresAt: new Date(cutoff.getTime() + index - 1) } });
  }
  await deleteExpiredOidcArtifacts(prisma, cutoff);
  const remaining = await prisma.oidcArtifact.findMany({ where: { idHash: { in: identifiers.map(hashOidcIdentifier) } }, select: { idHash: true } });
  assert.deepEqual(remaining, [{ idHash: hashOidcIdentifier(identifiers[2]) }]);
  await adapter.destroy(identifiers[2]);
});

test("positive control: registered client CORS allows only its redirect origin at /me", integrationOptions, async () => {
  const seeded = await seed();
  const { code } = await issueCode(seeded);
  const result = await exchange(seeded.clientId, code);
  assert.equal(result.status, 200);
  assert.ok(result.json.access_token);
  const allowedOrigin = "https://project.integration.invalid";
  const me = await userinfo(result.json.access_token, allowedOrigin);
  assert.equal(me.status, 200);
  assert.equal(me.headers.get("access-control-allow-origin"), allowedOrigin);
  assert.equal(me.headers.get("access-control-allow-credentials"), null);
  const userInfo = await me.json() as { sub?: string };
  assert.ok(userInfo.sub);
  assert.notEqual(userInfo.sub, seeded.userId, "pairwise clients must not receive the internal account ID");

  const attackerOrigin = "https://attacker.example";
  const denied = await userinfo(result.json.access_token, attackerOrigin);
  assert.equal(denied.status, 400);
  assert.equal(denied.headers.get("access-control-allow-origin"), null);
  assert.equal(denied.headers.get("access-control-allow-credentials"), null);

  const preflight = await fetch(`${origin}/me`, {
    method: "OPTIONS",
    headers: { Origin: attackerOrigin, "Access-Control-Request-Method": "GET", "Access-Control-Request-Headers": "authorization" }
  });
  assert.equal(preflight.status, 204);
  assert.equal(preflight.headers.get("access-control-allow-origin"), attackerOrigin);
  assert.equal(preflight.headers.get("access-control-allow-credentials"), null);

  const invalid = await userinfo("invalid", attackerOrigin);
  assert.equal(invalid.status, 401);
  assert.equal(invalid.headers.get("access-control-allow-origin"), null);
  assert.equal(invalid.headers.get("access-control-allow-credentials"), null);
});

test("UserInfo preserves the signed subject for a valid token issued before the pairwise transition", integrationOptions, async () => {
  const seeded = await seed();
  clientSubjectTypeOverrides.set(seeded.clientId, "public");
  try {
    const { code } = await issueCode(seeded);
    const legacyPair = await exchange(seeded.clientId, code);
    assert.equal(legacyPair.status, 200);
    assert.ok(legacyPair.json.access_token);
    assert.ok(legacyPair.json.id_token);
    const legacyClient = await provider.Client.find(seeded.clientId);
    assert.ok(legacyClient);
    const { payload: legacyClaims } = await provider.IdToken.validate(legacyPair.json.id_token, legacyClient) as { payload: { sub?: string } };
    assert.equal(legacyClaims.sub, seeded.userId, "the pre-transition ID Token carries the public subject");

    clientSubjectTypeOverrides.delete(seeded.clientId);
    // The encrypted row shape reflects an Access Token persisted before this adapter added the pairwise-version marker.
    await restorePreTransitionAccessTokenPayload(legacyPair.json.access_token);
    const legacyUserInfo = await userinfo(legacyPair.json.access_token);
    assert.equal(legacyUserInfo.status, 200);
    assert.equal((await legacyUserInfo.json() as { sub?: string }).sub, legacyClaims.sub,
      "a still-valid pre-transition access token must keep UserInfo bound to its signed ID Token subject");
    await prisma.oidcArtifact.update({
      where: { model_idHash: { model: "AccessToken", idHash: hashOidcIdentifier(legacyPair.json.access_token) } },
      data: { expiresAt: new Date(Date.now() - 1_000) }
    });
    assert.equal((await userinfo(legacyPair.json.access_token)).status, 401,
      "legacy subject compatibility must end when the stored access token expires");

    const { code: freshCode } = await issueCode(seeded);
    const freshPair = await exchange(seeded.clientId, freshCode);
    assert.equal(freshPair.status, 200);
    assert.ok(freshPair.json.access_token);
    assert.ok(freshPair.json.id_token);
    const freshClient = await provider.Client.find(seeded.clientId);
    assert.ok(freshClient);
    const { payload: freshClaims } = await provider.IdToken.validate(freshPair.json.id_token, freshClient) as { payload: { sub?: string } };
    assert.ok(freshClaims.sub);
    assert.notEqual(freshClaims.sub, seeded.userId, "fresh pairwise ID Tokens must not expose the internal account ID");
    const freshUserInfo = await userinfo(freshPair.json.access_token);
    assert.equal(freshUserInfo.status, 200);
    assert.equal((await freshUserInfo.json() as { sub?: string }).sub, freshClaims.sub,
      "fresh pairwise UserInfo must match the new ID Token subject");
  } finally {
    clientSubjectTypeOverrides.delete(seeded.clientId);
  }
});

test("a redirect removed after authorization-code issuance cannot redeem the older code", integrationOptions, async () => {
  const seeded = await seed();
  const { code } = await issueCode(seeded);
  await prisma.projectConnection.update({
    where: { clientId: seeded.clientId },
    data: { redirectUris: ["https://project.integration.invalid/new-callback"] }
  });
  const result = await exchange(seeded.clientId, code);
  assert.equal(result.status, 400);
  assert.equal(result.json.error, "invalid_grant");
  assert.equal(result.json.access_token, undefined);
});

test("missing or wrong code_verifier is rejected and the code stays usable", integrationOptions, async () => {
  const seeded = await seed();
  const { code } = await issueCode(seeded);
  const missing = await exchange(seeded.clientId, code, null);
  const wrong = await exchange(seeded.clientId, code, randomBytes(32).toString("base64url"));
  assert.equal(missing.status, 400);
  assert.equal(wrong.status, 400);
  assert.equal((await exchange(seeded.clientId, code)).status, 200);
});

test("an expired authorization code is rejected by the real token endpoint", integrationOptions, async () => {
  const seeded = await seed();
  const { code } = await issueCode(seeded);
  const expired = await prisma.oidcArtifact.updateMany({
    where: { model: "AuthorizationCode", idHash: hashOidcIdentifier(code) },
    data: { expiresAt: new Date(Date.now() - 60_000) }
  });
  assert.equal(expired.count, 1, "the issued code must be present before its expiry is advanced");

  const result = await exchange(seeded.clientId, code);
  assert.equal(result.status, 400);
  assert.equal(result.json.error, "invalid_grant");
  assert.equal(result.json.access_token, undefined);
});

test("concurrent exchanges issue at most one token, and every replay is rejected", integrationOptions, async () => {
  for (let round = 0; round < 36; round += 1) {
    const seeded = await seed();
    const { code, grantId } = await issueCode(seeded);
    const results = await Promise.all([exchange(seeded.clientId, code), exchange(seeded.clientId, code), exchange(seeded.clientId, code)]);
    const winners = results.filter((result) => result.status === 200);
    assert.ok(winners.length <= 1, `round ${round}: at most one exchange succeeds: ${JSON.stringify(results.map(result => [result.status, result.json.error]))}`);
    assert.ok(results.every((result) => result.status === 200 || (result.status === 400 && result.json.error === "invalid_grant")), `losers get invalid_grant, never a 500: ${JSON.stringify(results.map((result) => [result.status, result.json.error]))}`);
    if (winners.length === 0) {
      assert.equal(
        await prisma.oidcArtifact.count({ where: { model: "AccessToken", grantHash: hashOidcIdentifier(grantId) } }),
        0,
        "a fully denied race must not leave a bearer token persisted"
      );
    }
    const third = await exchange(seeded.clientId, code);
    assert.equal(third.status, 400);
    assert.equal(third.json.error, "invalid_grant");
  }
});

test("a purge before the exchange rejects it, and a late token upsert cannot persist", integrationOptions, async () => {
  const seeded = await seed();
  const { code, grantId } = await issueCode(seeded);
  await purge(seeded.userId);
  const result = await exchange(seeded.clientId, code);
  assert.notEqual(result.status, 200);
  assert.equal(result.json.access_token, undefined);
  await assert.rejects(() => new PrismaOidcAdapter("AccessToken").upsert(randomUUID(), { accountId: seeded.userId, clientId: seeded.clientId, grantId } as never, 300), /invalid_grant/u);
  await assert.rejects(() => new PrismaOidcAdapter("AuthorizationCode").upsert(randomUUID(), { accountId: seeded.userId, clientId: seeded.clientId, grantId, redirectUri } as never, 90), /invalid_grant/u);
});

test("a purge after issuance makes the opaque access token unusable at /me", integrationOptions, async () => {
  const seeded = await seed();
  const { code } = await issueCode(seeded);
  const result = await exchange(seeded.clientId, code);
  assert.equal(result.status, 200);
  const issued = result.json.access_token as string;
  assert.equal((await userinfo(issued)).status, 200);
  await purge(seeded.userId);
  const after = await userinfo(issued);
  assert.equal(after.status, 401);
});
