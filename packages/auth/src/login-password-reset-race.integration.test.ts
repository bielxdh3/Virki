import assert from "node:assert/strict";
import { after, test } from "node:test";
import { prisma, PrismaClient } from "@virki/database";
import { authenticateUserWithRateLimit, hashPassword } from "./index";
import { createTestUser, integrationOptions, queuedEmails } from "./integration-fixtures";
import { startLoginCeremony } from "./security";

const lockObserver = new PrismaClient();
after(async () => { await Promise.all([prisma.$disconnect(), lockObserver.$disconnect()]); });

async function waitForBlockedLoginUserLock(blockerPid: number): Promise<void> {
  const deadline = Date.now() + 8_000;
  while (Date.now() < deadline) {
    const blocked = await lockObserver.$queryRaw<Array<{ waiters: number }>>`
      SELECT count(*)::int AS waiters
      FROM pg_stat_activity
      WHERE datname = current_database()
        AND wait_event_type = 'Lock'
        AND pg_blocking_pids(pid) @> ARRAY[${blockerPid}]::integer[]
        AND query LIKE '%FROM "User"%'
        AND query LIKE '%FOR UPDATE%'
    `;
    if ((blocked[0]?.waiters ?? 0) > 0) return;
    await new Promise<void>((resolve) => setTimeout(resolve, 20));
  }
  throw new Error("Login ceremony did not physically wait on the held User row.");
}

test("real PostgreSQL: stale ADMIN login waits for and rejects a committed password reset", integrationOptions, async () => {
  const admin = await createTestUser({ role: "ADMIN", label: "login-reset-race" });
  const source = "203.0.113.231";
  const verified = await authenticateUserWithRateLimit(admin.email, admin.password, new Date(), source, "ADMIN");
  assert.equal(verified.user?.id, admin.id, "old password must have been accepted before the reset");

  const replacement = "new-normal-admin-password-for-reset-race";
  const replacementHash = await hashPassword(replacement);
  let signalLocked!: () => void;
  const locked = new Promise<void>((resolve) => { signalLocked = resolve; });
  let releaseHolder!: () => void;
  const gate = new Promise<void>((resolve) => { releaseHolder = resolve; });
  let holderPid = 0;
  const holder = prisma.$transaction(async (transaction) => {
    const rows = await transaction.$queryRaw<Array<{ pid: number }>>`SELECT pg_backend_pid()::int AS pid`;
    holderPid = rows[0]!.pid;
    await transaction.$queryRaw`SELECT "id" FROM "User" WHERE "id" = ${admin.id} FOR UPDATE`;
    signalLocked();
    await gate;
    // Apply the real reset while holding the row lock, then commit before the
    // waiting login can perform its in-transaction password recheck.
    await transaction.user.update({ where: { id: admin.id }, data: { passwordHash: replacementHash, secondFactorMethod: "EMAIL" } });
    await transaction.deviceChallenge.updateMany({ where: { userId: admin.id, status: { in: ["PENDING", "VERIFIED"] } }, data: { status: "REVOKED" } });
    await transaction.session.updateMany({ where: { userId: admin.id, revokedAt: null }, data: { revokedAt: new Date() } });
  }, { timeout: 30_000 });
  await locked;
  const staleAttempt = startLoginCeremony(admin.id, undefined, "pt-BR", new Date(), false, "ADMIN", source, "REGISTERED", admin.password);
  let waitError: unknown;
  try { await waitForBlockedLoginUserLock(holderPid); }
  catch (error) { waitError = error; }
  finally { releaseHolder(); }
  await holder;

  await assert.rejects(staleAttempt, "a stale password must be rechecked and rejected after the held account row is released");
  if (waitError) throw waitError;
  assert.equal(await prisma.deviceChallenge.count({ where: { userId: admin.id } }), 0);
  assert.equal(await prisma.session.count({ where: { userId: admin.id, revokedAt: null } }), 0);

  const current = await authenticateUserWithRateLimit(admin.email, replacement, new Date(), source, "ADMIN");
  assert.equal(current.user?.id, admin.id, "the new password must remain accepted");
  const started = await startLoginCeremony(admin.id, undefined, "pt-BR", new Date(), false, "ADMIN", source, "REGISTERED", replacement);
  assert.equal(started.kind, "CEREMONY");
  if (started.kind !== "CEREMONY") return;
  assert.equal(started.factor, "EMAIL", "ADMIN always requires a fresh second factor after reset");
  const code = (await queuedEmails(admin.email)).filter((message) => message.kind === "NEW_DEVICE_VERIFICATION").at(-1)?.code;
  assert.match(code ?? "", /^\d{6}$/u);
  // This race regression proves the new password reaches fresh MFA; completion
  // and cookie issuance are exercised by the dedicated login ceremony tests.
});
