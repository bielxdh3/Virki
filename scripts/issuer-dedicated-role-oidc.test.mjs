import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { after, test } from "node:test";
import { PrismaClient, prisma } from "@virki/database";
import { hashOidcIdentifier } from "@virki/auth/oidc-secrets";
import { PrismaOidcAdapter } from "../apps/issuer/src/adapter.ts";

function verifiedUrl(value, role) {
  const url = new URL(value ?? "");
  if (url.hostname !== "postgres" || url.port !== "5432" || url.pathname !== "/virki_roles_test" || url.username !== role) {
    throw new Error(`Refusing non-fixture ${role} database URL.`);
  }
  return url;
}

if (process.env.VIRKI_CORE_TEST_DATABASE_CONFIRM !== "disposable") {
  throw new Error("The dedicated issuer OIDC regression requires an explicitly confirmed disposable database.");
}

const fixtureUrl = verifiedUrl(process.env.DATABASE_URL, "virki_runtime_test");
const issuerUrl = verifiedUrl(process.env.VIRKI_ISSUER_TEST_DATABASE_URL, "virki_issuer");
const issuer = new PrismaClient({ datasources: { db: { url: issuerUrl.href } } });

after(async () => {
  await Promise.all([prisma.$disconnect(), issuer.$disconnect()]);
});

test("dedicated issuer login creates an Interaction and issues an AuthorizationCode without table UPDATE grants", async () => {
  assert.equal(fixtureUrl.username, "virki_runtime_test");
  const clientId = `issuer-lock-${randomUUID()}`;
  const redirectUri = "https://project.integration.invalid/callback";
  const email = `issuer-${randomUUID()}@integration.invalid`;
  let userId;
  let connectionId;

  try {
    const session = await issuer.$queryRaw`SELECT current_user AS role, session_user AS login`;
    assert.deepEqual(session, [{ role: "virki_issuer", login: "virki_issuer" }], "The adapter must use the dedicated issuer database login.");

    const user = await prisma.user.create({
      data: { email, emailNormalized: email, displayName: "Dedicated issuer regression", emailVerifiedAt: new Date() },
      select: { id: true }
    });
    userId = user.id;
    const connection = await prisma.projectConnection.create({
      data: {
        name: "Dedicated issuer row-lock regression",
        slug: clientId,
        origin: "https://project.integration.invalid",
        clientId,
        clientSecretCiphertext: "fixture-ciphertext-not-used-by-the-adapter",
        redirectUris: [redirectUri]
      },
      select: { id: true }
    });
    connectionId = connection.id;
    await prisma.userProjectGrant.create({ data: { userId, connectionId } });

    const noUpdate = await prisma.$queryRaw`
      SELECT NOT has_table_privilege('virki_issuer', 'public."ProjectConnection"', 'UPDATE')
        AND NOT has_any_column_privilege('virki_issuer', 'public."ProjectConnection"', 'UPDATE')
        AND NOT has_table_privilege('virki_issuer', 'public."UserProjectGrant"', 'UPDATE')
        AND NOT has_any_column_privilege('virki_issuer', 'public."UserProjectGrant"', 'UPDATE')
        AND NOT has_table_privilege('virki_issuer', 'public."User"', 'UPDATE')
        AND NOT has_any_column_privilege('virki_issuer', 'public."User"', 'UPDATE') AS allowed
    `;
    assert.equal(noUpdate[0].allowed, true, "The issuer must not receive direct table or column UPDATE privileges for row locking.");

    const interactionId = randomBytes(24).toString("base64url");
    await new PrismaOidcAdapter("Interaction", issuer).upsert(interactionId, { params: { client_id: clientId } }, 300);
    const interaction = await prisma.oidcArtifact.findUnique({
      where: { model_idHash: { model: "Interaction", idHash: hashOidcIdentifier(interactionId) } },
      select: { clientIdHash: true }
    });
    assert.equal(interaction?.clientIdHash, hashOidcIdentifier(clientId), "The dedicated issuer login must persist the locked Interaction.");

    const grantId = randomBytes(24).toString("base64url");
    await new PrismaOidcAdapter("Grant", issuer).upsert(grantId, { accountId: userId, clientId }, 300);
    const authorizationCode = randomBytes(24).toString("base64url");
    await new PrismaOidcAdapter("AuthorizationCode", issuer).upsert(authorizationCode, {
      accountId: userId,
      clientId,
      grantId,
      redirectUri
    }, 90);
    const issuedCode = await prisma.oidcArtifact.findUnique({
      where: { model_idHash: { model: "AuthorizationCode", idHash: hashOidcIdentifier(authorizationCode) } },
      select: { clientIdHash: true, grantHash: true }
    });
    assert.deepEqual(issuedCode, {
      clientIdHash: hashOidcIdentifier(clientId),
      grantHash: hashOidcIdentifier(grantId)
    }, "The dedicated issuer login must persist an authorization code after locking the active connection, grant, and user.");

    for (const [name, query] of [
      ["ProjectConnection", () => issuer.$queryRaw`SELECT "id" FROM public."ProjectConnection" WHERE "id" = ${connectionId} FOR UPDATE`],
      ["UserProjectGrant", () => issuer.$queryRaw`SELECT "id" FROM public."UserProjectGrant" WHERE "connectionId" = ${connectionId} FOR UPDATE`],
      ["User", () => issuer.$queryRaw`SELECT "id" FROM public."User" WHERE "id" = ${userId} FOR UPDATE`]
    ]) {
      await assert.rejects(query, /permission denied/iu, `The issuer must not lock ${name} directly outside the scoped capability.`);
    }
  } finally {
    if (connectionId) {
      await prisma.oidcArtifact.deleteMany({ where: { clientIdHash: hashOidcIdentifier(clientId) } });
      await prisma.projectConnection.deleteMany({ where: { id: connectionId } });
    }
    if (userId) await prisma.user.deleteMany({ where: { id: userId } });
  }
});
