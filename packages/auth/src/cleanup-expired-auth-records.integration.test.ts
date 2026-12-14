import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import test from "node:test";
import { prisma } from "@virki/database";
import { deleteExpiredOidcArtifacts } from "../../../apps/issuer/src/adapter";
import { cleanupExpiredAuthenticationRecords } from "./administration";
import { createTestUser, integrationOptions } from "./integration-fixtures";

test("disposable cleanup removes expired artifacts without deleting live grants, accounts, sessions, or audit rows", integrationOptions, async () => {
  const now = new Date();
  const expired = new Date(now.getTime() - 60_000);
  const future = new Date(now.getTime() + 60 * 60_000);
  const user = await createTestUser({ label: "expired-auth-cleanup" });
  const session = await prisma.session.create({
    data: { userId: user.id, tokenHash: randomBytes(32).toString("base64url"), expiresAt: future },
    select: { id: true }
  });
  const connection = await prisma.projectConnection.create({
    data: {
      name: "Cleanup fixture",
      slug: `cleanup-${randomUUID()}`,
      origin: "https://cleanup.integration.invalid",
      clientId: `cleanup-${randomUUID()}`,
      clientSecretCiphertext: "disposable-fixture-ciphertext",
      redirectUris: ["https://cleanup.integration.invalid/callback"]
    },
    select: { id: true }
  });
  const grant = await prisma.userProjectGrant.create({ data: { userId: user.id, connectionId: connection.id }, select: { id: true } });
  const auditCount = await prisma.auditLog.count();
  const rows = {
    expiredPasskeyChallenge: await prisma.passkeyChallenge.create({ data: {
      challengeHash: randomBytes(32).toString("hex"), ceremony: "AUTHENTICATION", userId: user.id, sessionId: null,
      browserHash: randomBytes(32).toString("hex"), rpID: "portal.biel.dev.br", origin: "https://portal.biel.dev.br", expiresAt: expired
    }, select: { id: true } }),
    validPasskeyChallenge: await prisma.passkeyChallenge.create({ data: {
      challengeHash: randomBytes(32).toString("hex"), ceremony: "AUTHENTICATION", userId: user.id, sessionId: null,
      browserHash: randomBytes(32).toString("hex"), rpID: "portal.biel.dev.br", origin: "https://portal.biel.dev.br", expiresAt: future
    }, select: { id: true } }),
    expiredDeviceChallenge: await prisma.deviceChallenge.create({ data: {
      userId: user.id, ceremonyIdHash: randomBytes(32).toString("hex"), ceremonyIdCiphertext: "fixture-ciphertext",
      deviceIdHash: randomBytes(32).toString("hex"), emailAddressHash: randomBytes(32).toString("hex"),
      codeHash: randomBytes(32).toString("hex"), expiresAt: expired
    }, select: { id: true } }),
    validDeviceChallenge: await prisma.deviceChallenge.create({ data: {
      userId: user.id, ceremonyIdHash: randomBytes(32).toString("hex"), ceremonyIdCiphertext: "fixture-ciphertext",
      deviceIdHash: randomBytes(32).toString("hex"), emailAddressHash: randomBytes(32).toString("hex"),
      codeHash: randomBytes(32).toString("hex"), expiresAt: future
    }, select: { id: true } }),
    expiredRecoveryRequest: await prisma.accountRecoveryRequest.create({ data: {
      userId: user.id, requestKeyHash: randomBytes(32).toString("hex"), emailAddressHash: randomBytes(32).toString("hex"),
      emailChallengeHash: randomBytes(32).toString("hex"), expiresAt: expired
    }, select: { id: true } }),
    liveRecoveryRequestWithExpiredSubchallenge: await prisma.accountRecoveryRequest.create({ data: {
      userId: user.id, requestKeyHash: randomBytes(32).toString("hex"), emailAddressHash: randomBytes(32).toString("hex"),
      emailChallengeHash: randomBytes(32).toString("hex"), recoveryNewEmailExpiresAt: expired, expiresAt: future
    }, select: { id: true } }),
    expiredRebind: await prisma.recoveryEmailRebind.create({ data: {
      userId: user.id, sessionId: session.id, role: "USER", oldEmailHash: randomBytes(32).toString("hex"),
      newEmail: "new-inbox@integration.invalid", codeHash: randomBytes(32).toString("hex"), expiresAt: expired
    }, select: { id: true } }),
    validRebind: await prisma.recoveryEmailRebind.create({ data: {
      userId: user.id, sessionId: session.id, role: "USER", oldEmailHash: randomBytes(32).toString("hex"),
      newEmail: "valid-inbox@integration.invalid", codeHash: randomBytes(32).toString("hex"), expiresAt: future
    }, select: { id: true } }),
    expiredRememberedDevice: await prisma.trustedDevice.create({ data: {
      userId: user.id, deviceKeyHash: randomBytes(32).toString("hex"), deviceIdHash: randomBytes(32).toString("hex"),
      status: "TRUSTED", strongVerifiedAt: expired, rememberedUntil: expired
    }, select: { id: true } }),
    expiredRevokedRememberedDevice: await prisma.trustedDevice.create({ data: {
      userId: user.id, deviceKeyHash: randomBytes(32).toString("hex"), deviceIdHash: randomBytes(32).toString("hex"),
      status: "REVOKED", revokedAt: expired, rememberedUntil: expired
    }, select: { id: true } }),
    activeRememberedDevice: await prisma.trustedDevice.create({ data: {
      userId: user.id, deviceKeyHash: randomBytes(32).toString("hex"), deviceIdHash: randomBytes(32).toString("hex"),
      status: "TRUSTED", strongVerifiedAt: now, rememberedUntil: future
    }, select: { id: true } }),
    unboundedTrustedDevice: await prisma.trustedDevice.create({ data: {
      userId: user.id, deviceKeyHash: randomBytes(32).toString("hex"), deviceIdHash: randomBytes(32).toString("hex"),
      status: "TRUSTED", rememberedUntil: null
    }, select: { id: true } }),
    expiredFiniteElevation: await prisma.securityElevation.create({ data: {
      userId: user.id, sessionId: session.id, requestKeyHash: randomBytes(32).toString("hex"), protocolVersion: 1,
      scope: "ACCOUNT_STATE_CHANGE", challengeHash: randomBytes(32).toString("hex"), status: "ACTIVE", expiresAt: expired
    }, select: { id: true } }),
    manualActiveElevation: await prisma.securityElevation.create({ data: {
      userId: user.id, sessionId: session.id, requestKeyHash: randomBytes(32).toString("hex"), protocolVersion: 1,
      scope: "ACCOUNT_STATE_CHANGE", challengeHash: randomBytes(32).toString("hex"), status: "ACTIVE",
      manualUntilRevoked: true, expiresAt: new Date("9999-12-31T23:59:59.000Z")
    }, select: { id: true } }),
    expiredRevokedElevation: await prisma.securityElevation.create({ data: {
      userId: user.id, sessionId: session.id, requestKeyHash: randomBytes(32).toString("hex"), protocolVersion: 1,
      scope: "ACCOUNT_STATE_CHANGE", challengeHash: randomBytes(32).toString("hex"), status: "REVOKED", expiresAt: expired
    }, select: { id: true } }),
    holdOnlyRecoveryChange: await prisma.recoveryEmailChange.create({ data: {
      userId: user.id, oldEmailHash: randomBytes(32).toString("hex"), newEmail: "held-inbox@integration.invalid",
      newEmailVerifiedAt: now, holdUntil: expired
    }, select: { id: true } }),
    expiredOidcArtifact: await prisma.oidcArtifact.create({ data: {
      model: "Interaction", idHash: randomBytes(32).toString("hex"), payloadCiphertext: "expired-fixture", expiresAt: expired
    }, select: { id: true } }),
    futureOidcArtifact: await prisma.oidcArtifact.create({ data: {
      model: "Interaction", idHash: randomBytes(32).toString("hex"), payloadCiphertext: "future-fixture", expiresAt: future
    }, select: { id: true } }),
    noExpiryGrantArtifact: await prisma.oidcArtifact.create({ data: {
      model: "Grant", idHash: randomBytes(32).toString("hex"), payloadCiphertext: "active-grant-fixture", expiresAt: null
    }, select: { id: true } })
  };

  try {
    await cleanupExpiredAuthenticationRecords(now);
    await deleteExpiredOidcArtifacts(prisma, now);
    assert.equal(await prisma.passkeyChallenge.count({ where: { id: rows.expiredPasskeyChallenge.id } }), 0);
    assert.equal(await prisma.deviceChallenge.count({ where: { id: rows.expiredDeviceChallenge.id } }), 0);
    assert.equal(await prisma.accountRecoveryRequest.count({ where: { id: rows.expiredRecoveryRequest.id } }), 0);
    assert.equal(await prisma.recoveryEmailRebind.count({ where: { id: rows.expiredRebind.id } }), 0);
    assert.equal(await prisma.trustedDevice.count({ where: { id: rows.expiredRememberedDevice.id } }), 0);
    assert.equal(await prisma.trustedDevice.count({ where: { id: rows.expiredRevokedRememberedDevice.id } }), 0);
    assert.equal(await prisma.securityElevation.count({ where: { id: rows.expiredFiniteElevation.id } }), 0);
    assert.equal(await prisma.securityElevation.count({ where: { id: rows.expiredRevokedElevation.id } }), 0);
    assert.equal(await prisma.oidcArtifact.count({ where: { id: rows.expiredOidcArtifact.id } }), 0);
    assert.equal(await prisma.passkeyChallenge.count({ where: { id: rows.validPasskeyChallenge.id } }), 1);
    assert.equal(await prisma.deviceChallenge.count({ where: { id: rows.validDeviceChallenge.id } }), 1);
    assert.equal(await prisma.accountRecoveryRequest.count({ where: { id: rows.liveRecoveryRequestWithExpiredSubchallenge.id } }), 1);
    assert.equal(await prisma.recoveryEmailRebind.count({ where: { id: rows.validRebind.id } }), 1);
    assert.equal(await prisma.trustedDevice.count({ where: { id: rows.activeRememberedDevice.id } }), 1);
    assert.equal(await prisma.trustedDevice.count({ where: { id: rows.unboundedTrustedDevice.id } }), 1);
    assert.equal(await prisma.securityElevation.count({ where: { id: rows.manualActiveElevation.id } }), 1);
    assert.equal(await prisma.recoveryEmailChange.count({ where: { id: rows.holdOnlyRecoveryChange.id } }), 1);
    assert.equal(await prisma.oidcArtifact.count({ where: { id: rows.futureOidcArtifact.id } }), 1);
    assert.equal(await prisma.oidcArtifact.count({ where: { id: rows.noExpiryGrantArtifact.id } }), 1);
    assert.equal(await prisma.user.count({ where: { id: user.id } }), 1, "cleanup must preserve accounts");
    assert.equal(await prisma.session.count({ where: { id: session.id } }), 1, "cleanup must preserve unexpired sessions and their parent row");
    assert.equal(await prisma.userProjectGrant.count({ where: { id: grant.id, revokedAt: null } }), 1, "cleanup must preserve active project grants");
    assert.equal(await prisma.auditLog.count(), auditCount, "security cleanup must not change audit logs");
  } finally {
    await prisma.oidcArtifact.deleteMany({ where: { id: { in: [rows.expiredOidcArtifact.id, rows.futureOidcArtifact.id, rows.noExpiryGrantArtifact.id] } } });
    await prisma.user.deleteMany({ where: { id: user.id } });
    await prisma.projectConnection.deleteMany({ where: { id: connection.id } });
  }
});
