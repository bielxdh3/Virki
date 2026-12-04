import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from "node:crypto";
import { after, before, test } from "node:test";
import { isoCBOR } from "@simplewebauthn/server/helpers";
import type { AuthenticationResponseJSON } from "@simplewebauthn/server";
import { prisma } from "@virki/database";
import { AdministrationMutationError, finishSuperSecurityElevationPasskey, requireSecurityElevationInTransaction, startSuperSecurityElevationPasskey } from "./administration";
import { createTestUser, integrationOptions } from "./integration-fixtures";
import { hashPassword } from "./index";
import { createPasskeyBrowserToken } from "./passkeys";

const ADMIN = "test-separate-admin-credential-2026";
const HOST = "hub.localhost";
const ORIGIN = "https://hub.localhost:3001";
const flags = ["VIRKI_PASSKEYS_ENABLED", "VIRKI_ADMIN_PASSKEYS_ENABLED", "VIRKI_PASSKEYS_LOCAL_TESTING"] as const;
const previous = Object.fromEntries(flags.map((key) => [key, process.env[key]]));
before(() => { for (const key of flags) process.env[key] = "true"; });
after(async () => {
  for (const key of flags) {
    if (previous[key] === undefined) delete process.env[key];
    else process.env[key] = previous[key];
  }
  await prisma.$disconnect();
});

const b64url = (value: Buffer | Uint8Array) => Buffer.from(value).toString("base64url");

// Minimal ES256 software authenticator: enough to produce real WebAuthn
// assertions verified by @simplewebauthn/server, independent of the browser.
function softwarePasskey() {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = publicKey.export({ format: "jwk" }) as { x: string; y: string };
  const cose = isoCBOR.encode(new Map<number, number | Uint8Array>([
    [1, 2], [3, -7], [-1, 1], [-2, Buffer.from(jwk.x, "base64url")], [-3, Buffer.from(jwk.y, "base64url")]
  ]));
  return { id: b64url(randomBytes(32)), privateKey, cose: Buffer.from(cose), counter: 0 };
}

function assertion(key: { id: string; privateKey: KeyObject; counter: number }, challenge: string, userId: string,
  options: { userVerified?: boolean; rpID?: string } = {}): AuthenticationResponseJSON {
  key.counter += 1;
  const flagsByte = 0x01 | (options.userVerified === false ? 0 : 0x04);
  const counter = Buffer.alloc(4);
  counter.writeUInt32BE(key.counter);
  const authenticatorData = Buffer.concat([createHash("sha256").update(options.rpID ?? HOST).digest(), Buffer.from([flagsByte]), counter]);
  const clientDataJSON = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge, origin: ORIGIN, crossOrigin: false }));
  const signature = sign("sha256", Buffer.concat([authenticatorData, createHash("sha256").update(clientDataJSON).digest()]), key.privateKey);
  return {
    id: key.id, rawId: key.id, type: "public-key", clientExtensionResults: {},
    response: { authenticatorData: b64url(authenticatorData), clientDataJSON: b64url(clientDataJSON), signature: b64url(signature), userHandle: b64url(Buffer.from(userId, "utf8")) }
  };
}

async function adminWithPasskey(label: string) {
  const admin = await createTestUser({ role: "ADMIN", label });
  await prisma.administrativeCredential.create({ data: { userId: admin.id, status: "ACTIVE", passwordHash: await hashPassword(ADMIN) } });
  const session = await prisma.session.create({ data: {
    userId: admin.id, sessionKey: randomBytes(24).toString("base64url"), tokenHash: randomBytes(32).toString("hex"),
    createdAt: new Date(), expiresAt: new Date(Date.now() + 3_600_000)
  } });
  const key = softwarePasskey();
  await prisma.passkeyCredential.create({ data: {
    credentialId: key.id, publicKey: key.cose, counter: 0n, transports: ["internal"], backupEligible: false, backupState: false,
    userId: admin.id, name: "integration", rpID: HOST
  } });
  return { admin, actor: { id: admin.id, role: "ADMIN" }, sessionId: session.id, key };
}

async function start(fixture: Awaited<ReturnType<typeof adminWithPasskey>>, browserToken = createPasskeyBrowserToken(), administrativePassword = ADMIN) {
  const options = await startSuperSecurityElevationPasskey({ actor: fixture.actor, sessionId: fixture.sessionId, administrativePassword, browserToken, host: HOST });
  return { options, browserToken };
}

const superRows = (userId: string) => prisma.securityElevation.findMany({ where: { userId, scope: "ADMIN_SUPER_ELEVATION" } });

test("passkey super elevation: separate ADMIN password plus a user-verified Hub passkey grants one bounded, audited elevation", integrationOptions, async () => {
  const fixture = await adminWithPasskey("super-passkey-ok");
  const { options, browserToken } = await start(fixture);
  assert.equal(options.userVerification, "required");
  assert.deepEqual(options.allowCredentials?.map((item) => item.id), [fixture.key.id]);
  const response = assertion(fixture.key, options.challenge, fixture.admin.id);
  const grant = await finishSuperSecurityElevationPasskey({ actor: fixture.actor, sessionId: fixture.sessionId, browserToken, response, host: HOST });
  const rows = await superRows(fixture.admin.id);
  assert.equal(rows.length, 1);
  assert.equal(rows[0]!.sessionId, fixture.sessionId);
  assert.equal(rows[0]!.status, "ACTIVE");
  assert.ok(rows[0]!.expiresAt.getTime() - rows[0]!.activatedAt!.getTime() <= 60 * 60_000);
  assert.equal(rows[0]!.expiresAt.getTime(), grant.expiresAt.getTime());
  const audit = await prisma.auditLog.findFirstOrThrow({ where: { actorUserId: fixture.admin.id, eventType: "ADMIN_ELEVATION_ACTIVATED" } });
  assert.deepEqual({ scope: (audit.metadata as Record<string, unknown>).scope, factor: (audit.metadata as Record<string, unknown>).verificationFactor }, { scope: "ADMIN_SUPER_ELEVATION", factor: "webauthn" });
  assert.ok((await prisma.passkeyCredential.findUniqueOrThrow({ where: { credentialId: fixture.key.id } })).lastUsedAt);

  // The grant covers ordinary scopes but never the direct proof required to enroll ADMIN passkeys.
  await prisma.$transaction((tx) => requireSecurityElevationInTransaction(tx, fixture.admin.id, fixture.sessionId, "ACCOUNT_STATE_CHANGE", new Date()));
  await assert.rejects(prisma.$transaction((tx) => requireSecurityElevationInTransaction(tx, fixture.admin.id, fixture.sessionId, "ADMIN_CREDENTIAL_CHANGE", new Date(), false)), AdministrationMutationError);

  // Replaying the same signed assertion, even with the original browser binding, is refused.
  await assert.rejects(finishSuperSecurityElevationPasskey({ actor: fixture.actor, sessionId: fixture.sessionId, browserToken, response, host: HOST }), AdministrationMutationError);
  assert.equal((await superRows(fixture.admin.id)).length, 1);
});

test("passkey super elevation rejects a wrong or reused password, no passkey, another session or browser, missing UV and credential rotation", integrationOptions, async () => {
  const fixture = await adminWithPasskey("super-passkey-deny");
  await assert.rejects(start(fixture, createPasskeyBrowserToken(), "wrong-admin-credential-2026"), AdministrationMutationError);
  assert.equal(await prisma.passkeyChallenge.count({ where: { userId: fixture.admin.id } }), 0);

  // Another session of the same ADMIN cannot finish this ceremony.
  const other = await prisma.session.create({ data: {
    userId: fixture.admin.id, sessionKey: randomBytes(24).toString("base64url"), tokenHash: randomBytes(32).toString("hex"),
    createdAt: new Date(), expiresAt: new Date(Date.now() + 3_600_000)
  } });
  let ceremony = await start(fixture);
  await assert.rejects(finishSuperSecurityElevationPasskey({ actor: fixture.actor, sessionId: other.id, browserToken: ceremony.browserToken,
    response: assertion(fixture.key, ceremony.options.challenge, fixture.admin.id), host: HOST }), AdministrationMutationError);
  // Another browser cannot finish it either.
  ceremony = await start(fixture);
  await assert.rejects(finishSuperSecurityElevationPasskey({ actor: fixture.actor, sessionId: fixture.sessionId, browserToken: createPasskeyBrowserToken(),
    response: assertion(fixture.key, ceremony.options.challenge, fixture.admin.id), host: HOST }), AdministrationMutationError);
  // An assertion without user verification is refused.
  ceremony = await start(fixture);
  await assert.rejects(finishSuperSecurityElevationPasskey({ actor: fixture.actor, sessionId: fixture.sessionId, browserToken: ceremony.browserToken,
    response: assertion(fixture.key, ceremony.options.challenge, fixture.admin.id, { userVerified: false }), host: HOST }), AdministrationMutationError);
  // Rotating the administrative credential between start and finish invalidates the ceremony.
  ceremony = await start(fixture);
  await prisma.administrativeCredential.update({ where: { userId: fixture.admin.id }, data: { keyVersion: { increment: 1 } } });
  await assert.rejects(finishSuperSecurityElevationPasskey({ actor: fixture.actor, sessionId: fixture.sessionId, browserToken: ceremony.browserToken,
    response: assertion(fixture.key, ceremony.options.challenge, fixture.admin.id), host: HOST }), AdministrationMutationError);
  assert.equal((await superRows(fixture.admin.id)).length, 0);

  // A revoked passkey leaves nothing to assert with.
  await prisma.passkeyCredential.updateMany({ where: { userId: fixture.admin.id }, data: { revokedAt: new Date() } });
  await assert.rejects(start(fixture), AdministrationMutationError);

  // The normal account password is never accepted as the separate credential.
  const reused = await adminWithPasskey("super-passkey-reuse");
  await prisma.administrativeCredential.update({ where: { userId: reused.admin.id }, data: { passwordHash: await hashPassword(reused.admin.password) } });
  await assert.rejects(start(reused, createPasskeyBrowserToken(), reused.admin.password), AdministrationMutationError);
});
