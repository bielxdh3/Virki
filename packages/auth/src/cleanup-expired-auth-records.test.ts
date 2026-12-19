import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

let cleanupModule: typeof import("./cleanup-expired-auth-records") | undefined;
try {
  cleanupModule = await import("./cleanup-expired-auth-records");
} catch {
  // The RED run must reach the assertion below before the implementation exists.
}

test("expired auth cleanup prunes only persisted-expired records and preserves protected records", async () => {
  const cleanup = (cleanupModule as unknown as {
    deleteExpiredAuthenticationRecords?: (transaction: never, now: Date) => Promise<Record<string, number>>
  } | undefined)?.deleteExpiredAuthenticationRecords;
  if (!cleanup) {
    assert.fail("cleanup must delete rows only when their persisted expiresAt is at or before the cutoff");
    return;
  }

  const now = new Date("2026-12-13T12:00:00.000Z");
  const expired = new Date(now.getTime() - 1);
  const future = new Date(now.getTime() + 1);
  const tables = {
    passkeyChallenge: [{ id: "expired", expiresAt: expired }, { id: "boundary", expiresAt: now }, { id: "future", expiresAt: future }],
    deviceChallenge: [{ id: "expired", expiresAt: expired }, { id: "future", expiresAt: future }],
    googleOidcAttempt: [{ id: "expired", expiresAt: expired }, { id: "boundary", expiresAt: now }, { id: "future", expiresAt: future }],
    accountRecoveryRequest: [
      { id: "expired", expiresAt: expired },
      { id: "boundary", expiresAt: now },
      { id: "expired-subchallenge-only", expiresAt: future, recoveryNewEmailExpiresAt: expired }
    ],
    recoveryEmailRebind: [{ id: "expired", expiresAt: expired }, { id: "future", expiresAt: future }],
    trustedDevice: [
      { id: "expired-remembered-grant", status: "TRUSTED", rememberedUntil: expired },
      { id: "active-remembered-grant", status: "TRUSTED", rememberedUntil: future },
      { id: "unbounded-trusted-device", status: "TRUSTED", rememberedUntil: null },
      { id: "revoked-expired-device", status: "REVOKED", rememberedUntil: expired },
      { id: "revoked-valid-device", status: "REVOKED", rememberedUntil: future }
    ],
    securityElevation: [
      { id: "expired-finite-active", expiresAt: expired, status: "ACTIVE", manualUntilRevoked: false },
      { id: "expired-manual-active", expiresAt: expired, status: "ACTIVE", manualUntilRevoked: true },
      { id: "future-active", expiresAt: future, status: "ACTIVE", manualUntilRevoked: false }
    ]
  };
  const calls: Array<{ model: string; where: unknown }> = [];
  const deleteExpired = (model: string, rows: Array<{ id: string; expiresAt: Date; status?: string }>, requireInactive = false) => ({
    deleteMany: async ({ where }: { where: { expiresAt: { lte: Date }; status?: { not: string } } }) => {
      calls.push({ model, where });
      const shouldDelete = (row: { expiresAt: Date; status?: string }) => row.expiresAt <= where.expiresAt.lte && (!requireInactive || row.status !== "ACTIVE");
      const count = rows.filter(shouldDelete).length;
      for (let index = rows.length - 1; index >= 0; index -= 1) if (shouldDelete(rows[index])) rows.splice(index, 1);
      return { count };
    }
  });
  const deleteExpiredRememberedGrants = {
    deleteMany: async ({ where }: { where: { rememberedUntil: { lte: Date } } }) => {
      calls.push({ model: "trustedDevice", where });
      const shouldDelete = (row: { status: string; rememberedUntil: Date | null }) => row.rememberedUntil !== null && row.rememberedUntil <= where.rememberedUntil.lte;
      const count = tables.trustedDevice.filter(shouldDelete).length;
      for (let index = tables.trustedDevice.length - 1; index >= 0; index -= 1) if (shouldDelete(tables.trustedDevice[index])) tables.trustedDevice.splice(index, 1);
      return { count };
    }
  };
  const transaction = {
    passkeyChallenge: deleteExpired("passkeyChallenge", tables.passkeyChallenge),
    deviceChallenge: deleteExpired("deviceChallenge", tables.deviceChallenge),
    googleOidcAttempt: deleteExpired("googleOidcAttempt", tables.googleOidcAttempt),
    accountRecoveryRequest: deleteExpired("accountRecoveryRequest", tables.accountRecoveryRequest),
    recoveryEmailRebind: deleteExpired("recoveryEmailRebind", tables.recoveryEmailRebind),
    trustedDevice: deleteExpiredRememberedGrants,
    securityElevation: {
      updateMany: async ({ where, data }: { where: { status: string; manualUntilRevoked: boolean; expiresAt: { lte: Date } }; data: { status: string } }) => {
        calls.push({ model: "securityElevation.expire", where });
        let count = 0;
        for (const row of tables.securityElevation) {
          if (row.status === where.status && row.manualUntilRevoked === where.manualUntilRevoked && row.expiresAt <= where.expiresAt.lte) {
            row.status = data.status;
            count += 1;
          }
        }
        return { count };
      },
      ...deleteExpired("securityElevation", tables.securityElevation, true)
    }
  };

  const result = await cleanup(transaction as never, now);
  assert.deepEqual(result, { passkeyChallenges: 2, deviceChallenges: 1, googleOidcAttempts: 2, accountRecoveryRequests: 2, recoveryEmailRebinds: 1, trustedDevices: 2, securityElevations: 1 });
  assert.deepEqual(tables.passkeyChallenge.map(({ id }) => id), ["future"]);
  assert.deepEqual(tables.deviceChallenge.map(({ id }) => id), ["future"]);
  assert.deepEqual(tables.googleOidcAttempt.map(({ id }) => id), ["future"]);
  assert.deepEqual(tables.accountRecoveryRequest.map(({ id }) => id), ["expired-subchallenge-only"]);
  assert.deepEqual(tables.recoveryEmailRebind.map(({ id }) => id), ["future"]);
  assert.deepEqual(tables.trustedDevice.map(({ id }) => id), ["active-remembered-grant", "unbounded-trusted-device", "revoked-valid-device"]);
  assert.deepEqual(tables.securityElevation.map(({ id, status }) => [id, status]), [["expired-manual-active", "ACTIVE"], ["future-active", "ACTIVE"]]);
  assert.deepEqual(calls.filter(({ model }) => model !== "securityElevation.expire").map(({ where }) => where), [
    { expiresAt: { lte: now } }, { expiresAt: { lte: now } }, { expiresAt: { lte: now } }, { expiresAt: { lte: now } },
    { expiresAt: { lte: now } }, { rememberedUntil: { lte: now } },
    { expiresAt: { lte: now }, status: { not: "ACTIVE" } }
  ]);
});

test("issuer schedules transactional auth-record cleanup with its existing 15-minute security purge", () => {
  const administration = readFileSync(new URL("./administration.ts", import.meta.url), "utf8");
  const issuer = readFileSync(new URL("../../../apps/issuer/src/server.ts", import.meta.url), "utf8");
  assert.match(administration, /prisma\.\$transaction\(\(transaction\)\s*=>\s*deleteExpiredAuthenticationRecords\(transaction, now\)\)/u);
  assert.match(issuer, /cleanupExpiredAuthenticationRecords\(now\)/u);
  assert.match(issuer, /setInterval\(\(\)\s*=>\s*void cleanupExpiredSecurityData\(\), 15 \* 60 \* 1_000\)/u);
});
