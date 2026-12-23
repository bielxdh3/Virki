import assert from "node:assert/strict";
import { createHmac, randomBytes } from "node:crypto";
import { after, test } from "node:test";
import { prisma, PrismaClient } from "@virki/database";
import { GOOGLE_OIDC_ISSUER, hashGoogleSubject, unlinkGoogleIdentity } from "./google-federation";
import { hashRecoveryRequestKey } from "./selector-storage";
import { createTestUser, integrationOptions } from "./integration-fixtures";
import { createTotpSecret, SecurityMutationError, startLoginCeremony, verifyLoginTotpCode } from "./security";

const lockObserver = new PrismaClient();

after(async () => {
  await Promise.all([prisma.$disconnect(), lockObserver.$disconnect()]);
});

type Outcome<T> = { ok: true; value: T } | { ok: false; error: unknown };

function capture<T>(promise: Promise<T>): Promise<Outcome<T>> {
  return promise.then(
    (value) => ({ ok: true as const, value }),
    (error: unknown) => ({ ok: false as const, error })
  );
}

async function waitForBlockedUserQueries(blockerPid: number, expected: number): Promise<void> {
  const deadline = Date.now() + 5_000;
  while (Date.now() < deadline) {
    type BlockedQuery = { pid: number; query: string; blockingPids: number[]; eventType: string | null };
    const blocked = await lockObserver.$queryRaw<BlockedQuery[]>`
      SELECT pid, query, pg_blocking_pids(pid) AS "blockingPids",
        wait_event_type AS "eventType"
      FROM pg_stat_activity
      WHERE datname = current_database() AND state = 'active'
        AND wait_event_type = 'Lock' AND pid <> pg_backend_pid()
    `;
    const byPid = new Map(blocked.map((row) => [row.pid, row]));
    function reachesBlocker(pid: number, visited = new Set<number>()): boolean {
      if (pid === blockerPid) return true;
      if (visited.has(pid)) return false;
      visited.add(pid);
      return (byPid.get(pid)?.blockingPids ?? []).some((blockedBy) => reachesBlocker(blockedBy, visited));
    }
    const waiters = blocked.filter((row) => row.eventType === "Lock" && /FROM\s+"User"/u.test(row.query) &&
      /FOR\s+UPDATE/u.test(row.query) && reachesBlocker(row.pid));
    if (waiters.length >= expected) return;
    await new Promise<void>((resolve) => setImmediate(resolve));
  }
  throw new Error(`Timed out waiting for ${expected} account-lock waiter(s).`);
}

function base32Decode(value: string): Buffer {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bytes: number[] = [];
  let buffer = 0;
  let bits = 0;
  for (const char of value) {
    buffer = ((buffer << 5) | alphabet.indexOf(char)) & 0xffff;
    bits += 5;
    if (bits >= 8) {
      bytes.push((buffer >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

function totpAt(secret: string, when: Date): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(when.getTime() / 1_000 / 30)));
  const digest = createHmac("sha1", base32Decode(secret)).update(counter).digest();
  const offset = digest[digest.length - 1]! & 0x0f;
  const binary = ((digest[offset]! & 0x7f) << 24) | (digest[offset + 1]! << 16) | (digest[offset + 2]! << 8) | digest[offset + 3]!;
  return String(binary % 1_000_000).padStart(6, "0");
}

async function linkedGoogleLoginFixture(label: string) {
  const now = new Date();
  const secret = createTotpSecret();
  const user = await createTestUser({ totpSecret: secret, label });
  await prisma.federatedIdentity.create({
    data: {
      userId: user.id,
      issuer: GOOGLE_OIDC_ISSUER,
      subjectHash: hashGoogleSubject(GOOGLE_OIDC_ISSUER, randomBytes(24).toString("base64url"))
    }
  });
  const currentSession = await prisma.session.create({
    data: {
      userId: user.id,
      tokenHash: randomBytes(32).toString("hex"),
      authenticationMethods: ["pwd", "mfa"],
      expiresAt: new Date(now.getTime() + 60_000),
      createdAt: now
    },
    select: { id: true }
  });
  const start = await startLoginCeremony(
    user.id, undefined, "pt-BR", now, true, "USER", undefined, "REGISTERED", undefined, () => now, "federated"
  );
  assert.equal(start.kind, "CEREMONY");
  if (start.kind !== "CEREMONY") throw new Error("Google login must wait for the registered Virki second factor.");
  return { userId: user.id, sessionId: currentSession.id, secret, now, ceremonyId: start.ceremonyId, deviceToken: start.deviceToken };
}

async function lockAccountUntilReleased(userId: string) {
  let blockerPid = 0;
  let locked!: () => void;
  let release!: () => void;
  const ready = new Promise<void>((resolve) => { locked = resolve; });
  const gate = new Promise<void>((resolve) => { release = resolve; });
  const blocker = prisma.$transaction(async (transaction) => {
    [{ pid: blockerPid }] = await transaction.$queryRaw<Array<{ pid: number }>>`SELECT pg_backend_pid() AS pid`;
    await transaction.$queryRaw`SELECT "id" FROM "User" WHERE "id" = ${userId} FOR NO KEY UPDATE`;
    locked();
    await gate;
  }, { timeout: 15_000 });
  await ready;
  return { blockerPid, blocker, release };
}

test("Google unlink wins the User lock before a pending federated second factor and blocks session creation", integrationOptions, async () => {
  const fixture = await linkedGoogleLoginFixture("google-unlink-before-factor");
  const lock = await lockAccountUntilReleased(fixture.userId);
  const unlinking = capture(unlinkGoogleIdentity({ userId: fixture.userId, sessionId: fixture.sessionId, now: fixture.now }));
  let verification: Promise<Outcome<Awaited<ReturnType<typeof verifyLoginTotpCode>>>> | undefined;
  try {
    await waitForBlockedUserQueries(lock.blockerPid, 1);
    verification = capture(verifyLoginTotpCode(
      fixture.ceremonyId, totpAt(fixture.secret, fixture.now), fixture.deviceToken, fixture.now, "USER"
    ));
    await waitForBlockedUserQueries(lock.blockerPid, 2);
  } finally {
    lock.release();
    await lock.blocker;
  }
  const unlinkOutcome = await unlinking;
  const verificationOutcome = verification ? await verification : undefined;

  assert.equal(unlinkOutcome.ok, true, "the unlink transaction holding the first account-lock place must complete");
  assert.equal(verificationOutcome?.ok, false, "a ceremony completed after unlink must not create a federated session");
  if (verificationOutcome && !verificationOutcome.ok) assert.ok(verificationOutcome.error instanceof SecurityMutationError);
  assert.equal(await prisma.federatedIdentity.count({ where: { userId: fixture.userId, issuer: GOOGLE_OIDC_ISSUER } }), 0);
  assert.equal(await prisma.session.count({ where: { userId: fixture.userId, authenticationMethods: { has: "federated" } } }), 0);
  const challenge = await prisma.deviceChallenge.findUniqueOrThrow({
    where: { ceremonyIdHash: hashRecoveryRequestKey(fixture.ceremonyId) },
    select: { status: true, consumedAt: true }
  });
  assert.equal(challenge.status, "REVOKED");
  assert.equal(challenge.consumedAt, null);
});

test("federated second factor winning the User lock first is followed by unlink revoking its session", integrationOptions, async () => {
  const fixture = await linkedGoogleLoginFixture("google-factor-before-unlink");
  const lock = await lockAccountUntilReleased(fixture.userId);
  const verification = capture(verifyLoginTotpCode(
    fixture.ceremonyId, totpAt(fixture.secret, fixture.now), fixture.deviceToken, fixture.now, "USER"
  ));
  let unlinking: Promise<Outcome<void>> | undefined;
  try {
    await waitForBlockedUserQueries(lock.blockerPid, 1);
    unlinking = capture(unlinkGoogleIdentity({ userId: fixture.userId, sessionId: fixture.sessionId, now: fixture.now }));
    await waitForBlockedUserQueries(lock.blockerPid, 2);
  } finally {
    lock.release();
    await lock.blocker;
  }
  const verificationOutcome = await verification;
  const unlinkOutcome = await unlinking;

  assert.equal(verificationOutcome?.ok, true, "the federated ceremony holding the first account-lock place may finish");
  assert.equal(unlinkOutcome?.ok, true, "unlink must follow the completed ceremony");
  if (!verificationOutcome?.ok) return;
  const session = await prisma.session.findUniqueOrThrow({
    where: { id: verificationOutcome.value.id },
    select: { authenticationMethods: true, revokedAt: true }
  });
  assert.ok(session.authenticationMethods.includes("federated"));
  assert.ok(session.revokedAt, "unlink must revoke the session created by the earlier ceremony");
  assert.equal(await prisma.federatedIdentity.count({ where: { userId: fixture.userId, issuer: GOOGLE_OIDC_ISSUER } }), 0);
});
