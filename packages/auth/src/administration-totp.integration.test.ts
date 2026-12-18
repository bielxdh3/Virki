import assert from "node:assert/strict";
import { createHmac, randomBytes } from "node:crypto";
import { after, test } from "node:test";
import { prisma } from "@virki/database";
import { AdministrationMutationError, hasActiveSecurityElevation, requireSecurityElevationInTransaction, revokeSecurityElevation, startSuperSecurityElevation } from "./administration";
import { createTestUser, integrationOptions, queuedEmails } from "./integration-fixtures";
import { hashPassword } from "./index";
import { createTotpSecret } from "./security";

after(async () => { await prisma.$disconnect(); });

const NORMAL = "test-login-normal-credential-2026";
const ADMIN = "test-separate-admin-credential-2026";
const DAY = 86_400_000;

// Independent RFC 6238 calculator, not the application's verifier.
function totpAt(secret: string, at = new Date()): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bytes: number[] = [];
  let buffer = 0;
  let bits = 0;
  for (const character of secret) {
    buffer = (buffer << 5) | alphabet.indexOf(character);
    bits += 5;
    if (bits >= 8) {
      bytes.push((buffer >>> (bits - 8)) & 255);
      bits -= 8;
      buffer &= (1 << bits) - 1;
    }
  }
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(at.getTime() / 30_000)));
  const digest = createHmac("sha1", Buffer.from(bytes)).update(counter).digest();
  const offset = digest[digest.length - 1]! & 15;
  return String((digest.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

async function createAdmin(withTotp = true) {
  const secret = createTotpSecret();
  const user = await createTestUser({
    role: "ADMIN", label: "admin-totp-credential-recovery", password: NORMAL,
    ...(withTotp ? { totpSecret: secret } : {})
  });
  const session = await prisma.session.create({
    data: { userId: user.id, tokenHash: randomBytes(32).toString("base64url"), expiresAt: new Date(Date.now() + DAY) }
  });
  await prisma.administrativeCredential.create({
    data: { userId: user.id, passwordHash: await hashPassword(ADMIN), status: "ACTIVE" }
  });
  return { userId: user.id, actor: { id: user.id, role: "ADMIN" }, sessionId: session.id, secret, email: user.email };
}

test("super elevation requires the separate ADMIN password and a one-use active TOTP step", integrationOptions, async () => {
  const admin = await createAdmin();
  const code = totpAt(admin.secret);
  const start = Date.now();

  await assert.rejects(startSuperSecurityElevation({
    actor: admin.actor, sessionId: admin.sessionId, administrativePassword: "wrong-administrative-password", totpCode: code
  }), AdministrationMutationError);
  await assert.rejects(startSuperSecurityElevation({
    actor: admin.actor, sessionId: admin.sessionId, administrativePassword: NORMAL, totpCode: code
  }), AdministrationMutationError);

  const elevation = await startSuperSecurityElevation({
    actor: admin.actor, sessionId: admin.sessionId, administrativePassword: ADMIN, totpCode: code
  });
  assert.ok(elevation.expiresAt.getTime() >= start + 60 * 60_000);
  assert.ok(elevation.expiresAt.getTime() <= Date.now() + 60 * 60_000);
  const proof = await prisma.$transaction((transaction) =>
    requireSecurityElevationInTransaction(transaction, admin.userId, admin.sessionId, "ACCOUNT_STATE_CHANGE", new Date())
  );
  assert.equal(typeof proof, "string");

  for (const scope of [
    "ACCOUNT_STATE_CHANGE", "PROJECT_ACCESS_CHANGE", "PROJECT_CONNECTION_MANAGE",
    "ADMIN_CREDENTIAL_CHANGE"
  ]) {
    assert.equal(await hasActiveSecurityElevation(admin.userId, admin.sessionId, scope), true, `${scope} is covered`);
  }

  const otherSession = await prisma.session.create({
    data: { userId: admin.userId, tokenHash: randomBytes(32).toString("base64url"), expiresAt: new Date(Date.now() + DAY) }
  });
  assert.equal(await hasActiveSecurityElevation(admin.userId, otherSession.id, "ACCOUNT_STATE_CHANGE"), false);
  await assert.rejects(startSuperSecurityElevation({
    actor: admin.actor, sessionId: admin.sessionId, administrativePassword: ADMIN, totpCode: code
  }), AdministrationMutationError, "a TOTP step cannot be replayed to start another aggregate grant");

  await revokeSecurityElevation(admin.actor, admin.sessionId, elevation.requestKey);
  for (const scope of ["ACCOUNT_STATE_CHANGE", "ADMIN_CREDENTIAL_CHANGE"]) {
    assert.equal(await hasActiveSecurityElevation(admin.userId, admin.sessionId, scope), false, `${scope} is denied after revocation`);
  }
});

test("super elevation rejects an account without an active configured TOTP factor", integrationOptions, async () => {
  const admin = await createAdmin(false);
  await assert.rejects(startSuperSecurityElevation({
    actor: admin.actor, sessionId: admin.sessionId, administrativePassword: ADMIN, totpCode: totpAt(admin.secret)
  }), AdministrationMutationError);
  assert.equal(await hasActiveSecurityElevation(admin.userId, admin.sessionId, "ACCOUNT_STATE_CHANGE"), false);
});
