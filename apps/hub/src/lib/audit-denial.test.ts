import assert from "node:assert/strict";
import test from "node:test";
import { hashAuditSessionReference, hashSessionToken, SESSION_COOKIE_NAME } from "@virki/auth";
import { prisma } from "@virki/database";
import * as auditDenial from "./audit-denial";
import { recordSecurityDenial } from "./audit-denial";
import { createBoundedDenialSessionLookup } from "./denial-session-lookup";

test("hostile plausible cookies cannot create unbounded session SELECTs or hold responses open", async () => {
  let current = 100;
  let started = 0;
  let release: (() => void) | undefined;
  const blocked = new Promise<void>((resolve) => { release = resolve; });
  const warnings: string[] = [];
  const lookup = createBoundedDenialSessionLookup(async () => {
    started += 1;
    await blocked;
    return { id: "fixture-session" };
  }, { maxPending: 2, maxLookups: 3, windowMs: 1_000, waitMs: 5,
    now: () => current, warn: (message) => { warnings.push(message); } });
  const plausible = (index: number) => `${"A".repeat(38)}${String(index).padStart(5, "0")}`;
  const denied = await Promise.all(Array.from({ length: 50 }, (_, i) => lookup(plausible(i))));
  assert.ok(denied.every((session) => session === null), "timeout or saturation cannot grant a session");
  assert.equal(started, 2, "the in-flight SELECT ceiling must hold even after response timeout");
  assert.equal(warnings.length, 1);
  assert.doesNotMatch(warnings[0], /A{20}|cookie|token/u);
  assert.equal(await lookup(plausible(51)), null, "timed-out DB reads keep their slots");
  assert.equal(started, 2);
  release?.();
  await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(await lookup(plausible(52)), { id: "fixture-session" });
  assert.equal(started, 3);
  assert.equal(await lookup(plausible(53)), null, "per-window quota also limits fast DB SELECTs");
  assert.equal(started, 3);
  current += 1_001;
  assert.deepEqual(await lookup(plausible(54)), { id: "fixture-session" });
  assert.equal(started, 4, "next window must resume attribution");
  assert.equal(await lookup("not-a-session"), null);
  assert.equal(started, 4, "malformed cookies never hit the DB");
});

test("CSRF and role denial envelope contains verified pseudonyms and no request body/forwarded data", async () => {
  const original = prisma.auditLog.create;
  const data: Record<string, unknown>[] = [];
  prisma.auditLog.create = (async (input: { data: Record<string, unknown> }) => { data.push(input.data); return {}; }) as unknown as typeof original;
  try {
    await recordSecurityDenial(new Headers({ "x-virki-audit-request-id": "c2245041-0904-4fa1-a6a8-053df5241d90", "x-forwarded-for": "203.0.113.1", authorization: "Bearer synthetic", cookie: "synthetic" }), "admin-account-state", "csrf", { id: "session-1", createdAt: new Date(), expiresAt: new Date(), authenticationMethods: ["pwd"], user: { id: "user-1", role: "USER", email: "private@example.invalid", displayName: "Private" } });
    assert.equal(data[0].eventType, "CSRF_DENIED");
    assert.equal(data[0].result, "DENIED");
    assert.equal(data[0].actorRole, "USER");
    assert.match(String(data[0].sessionRef), /^[a-f0-9]{64}$/u);
    assert.equal(data[0].requestId, "c2245041-0904-4fa1-a6a8-053df5241d90");
    assert.doesNotMatch(JSON.stringify(data), /private@example|203\.0\.113|Bearer|synthetic|session-1/u);
  } finally { prisma.auditLog.create = original; }
});

test("ADMIN MFA denial stores its fixed reason and verified actor without private data", async () => {
  const original = prisma.auditLog.create;
  let row: Record<string, unknown> | undefined;
  prisma.auditLog.create = (async (input: { data: Record<string, unknown> }) => { row = input.data; return {}; }) as unknown as typeof original;
  try {
    await recordSecurityDenial(new Headers({ host: "hub.example.invalid", "x-virki-audit-request-id": "fa2eae8b-f949-4d35-b5f8-1c49b55e4c79" }), "account-security", "mfa", {
      id: "session-1", createdAt: new Date(), expiresAt: new Date(), authenticationMethods: ["pwd"],
      user: { id: "admin-1", role: "ADMIN", email: "admin@example.invalid", displayName: "Admin" }
    });
    assert.equal(row?.eventType, "SECURITY_PROOF_REJECTED");
    assert.equal(row?.reason, "mfa");
    assert.equal(row?.actorUserId, "admin-1");
    assert.equal(row?.actorRole, "ADMIN");
    assert.doesNotMatch(JSON.stringify(row), /admin@example|session-1/u);
  } finally {
    prisma.auditLog.create = original;
  }
});

test("CSRF denial attribution requires a live session lookup and skips missing cookies", async () => {
  type SessionCsrfDenialRecorder = (requestHeaders: Pick<Headers, "get">, source: string, sessionToken?: string) => Promise<void>;
  const recordSessionCsrfDenial = (auditDenial as unknown as { recordSessionCsrfDenial?: SessionCsrfDenialRecorder }).recordSessionCsrfDenial;
  assert.equal(typeof recordSessionCsrfDenial, "function");
  if (!recordSessionCsrfDenial) return;

  const originalAuditCreate = prisma.auditLog.create;
  const originalSessionLookup = prisma.session.findUnique;
  const auditRows: Record<string, unknown>[] = [];
  const validToken = "A".repeat(43);
  const unknownToken = "C".repeat(43);
  const expiredToken = "B".repeat(43);
  let sessionLookups = 0;

  prisma.auditLog.create = (async (input: { data: Record<string, unknown> }) => { auditRows.push(input.data); return {}; }) as unknown as typeof originalAuditCreate;
  prisma.session.findUnique = (async (input: { where: { tokenHash: string } }) => {
    sessionLookups += 1;
    if (input.where.tokenHash === hashSessionToken(validToken)) {
      return {
        id: "verified-session",
        createdAt: new Date("2026-01-01T00:00:00Z"),
        expiresAt: new Date(Date.now() + 60_000),
        revokedAt: null,
        authenticationMethods: ["pwd"],
        user: { id: "verified-user", email: "private@example.invalid", displayName: "Private", role: "ADMIN", isActive: true, accountStatus: "ACTIVE" }
      };
    }
    if (input.where.tokenHash === hashSessionToken(expiredToken)) {
      return {
        id: "expired-session",
        createdAt: new Date("2026-01-01T00:00:00Z"),
        expiresAt: new Date("2026-01-02T00:00:00Z"),
        revokedAt: null,
        authenticationMethods: ["pwd"],
        user: { id: "expired-user", email: "expired@example.invalid", displayName: "Expired", role: "USER", isActive: true, accountStatus: "ACTIVE" }
      };
    }
    return null;
  }) as unknown as typeof originalSessionLookup;

  try {
    const headers = new Headers({ cookie: `${SESSION_COOKIE_NAME}=${validToken}`, origin: "https://hub.example.invalid", host: "hub.example.invalid" });
    await recordSessionCsrfDenial(headers, "account-security", validToken);
    await recordSessionCsrfDenial(new Headers({ cookie: `${SESSION_COOKIE_NAME}=attacker-controlled`, origin: "https://hub.example.invalid", host: "hub.example.invalid" }), "account-security", "attacker-controlled");
    await recordSessionCsrfDenial(new Headers({ cookie: `${SESSION_COOKIE_NAME}=${unknownToken}`, origin: "https://hub.example.invalid", host: "hub.example.invalid" }), "account-security", unknownToken);
    await recordSessionCsrfDenial(new Headers({ origin: "https://hub.example.invalid", host: "hub.example.invalid" }), "account-security");
    await recordSessionCsrfDenial(new Headers({ cookie: `${SESSION_COOKIE_NAME}=${expiredToken}`, origin: "https://hub.example.invalid", host: "hub.example.invalid" }), "account-security", expiredToken);

    assert.equal(sessionLookups, 3);
    assert.equal(auditRows.length, 5);
    assert.equal(auditRows[0].eventType, "CSRF_DENIED");
    assert.equal(auditRows[0].actorUserId, "verified-user");
    assert.equal(auditRows[0].actorRole, "ADMIN");
    assert.equal(auditRows[0].sessionRef, hashAuditSessionReference("verified-session"));
    assert.equal(auditRows[1].actorUserId, undefined);
    assert.equal(auditRows[2].actorUserId, undefined);
    assert.equal(auditRows[3].actorUserId, undefined);
    assert.equal(auditRows[4].actorUserId, undefined);
    assert.doesNotMatch(JSON.stringify(auditRows), /A{43}|attacker-controlled|B{43}|C{43}|private@example|expired@example/u);
  } finally {
    prisma.auditLog.create = originalAuditCreate;
    prisma.session.findUnique = originalSessionLookup;
  }
});

test("native Hub admin/account denials bound preauth session reads and audit writes", async () => {
  type SessionCsrfDenialRecorder = (requestHeaders: Pick<Headers, "get">, source: string, sessionToken?: string) => Promise<void>;
  const recordSessionCsrfDenial = (auditDenial as unknown as { recordSessionCsrfDenial?: SessionCsrfDenialRecorder }).recordSessionCsrfDenial;
  assert.equal(typeof recordSessionCsrfDenial, "function");
  if (!recordSessionCsrfDenial) return;

  const originalMode = process.env.VIRKI_HUB_PERIMETER_MODE;
  const originalHostname = process.env.VIRKI_HUB_HOSTNAME;
  const originalAuditCreate = prisma.auditLog.create;
  const originalSessionLookup = prisma.session.findUnique;
  let lookups = 0;
  let auditWrites = 0;
  let releaseLookup!: () => void;
  const lookupGate = new Promise<void>((resolve) => { releaseLookup = resolve; });
  let releaseAudit!: () => void;
  let auditGate = new Promise<void>((resolve) => { releaseAudit = resolve; });
  const headers = new Headers({ host: "hub.example.invalid", origin: "https://untrusted.invalid" });
  process.env.VIRKI_HUB_PERIMETER_MODE = "native";
  process.env.VIRKI_HUB_HOSTNAME = "hub.example.invalid";
  prisma.session.findUnique = (async () => {
    lookups += 1;
    await lookupGate;
    return null;
  }) as unknown as typeof originalSessionLookup;
  prisma.auditLog.create = (async () => {
    auditWrites += 1;
    await auditGate;
    return {};
  }) as unknown as typeof originalAuditCreate;

  let work: Promise<void> | undefined;
  try {
    work = Promise.all(Array.from({ length: 24 }, (_, index) => recordSessionCsrfDenial(
      headers,
      index % 2 === 0 ? "admin-mutation" : "account-security",
      `${"A".repeat(38)}${String(index).padStart(5, "0")}`
    ))).then(() => undefined);
    let completed = false;
    await Promise.race([
      work.then(() => { completed = true; }),
      new Promise<void>((resolve) => setTimeout(resolve, 3_500))
    ]);
    assert.equal(completed, true, "bounded native Hub denial work must settle despite slow session and audit storage");
    assert.equal(lookups, 8, "admin/account preauth attribution must retain the shared eight-query ceiling");

    releaseLookup();
    await work;
    releaseAudit();
    await new Promise<void>((resolve) => setImmediate(resolve));
    const before = auditWrites;
    auditGate = new Promise<void>((resolve) => { releaseAudit = resolve; });
    await Promise.all(Array.from({ length: 24 }, (_, index) => recordSecurityDenial(
      headers,
      index % 2 === 0 ? "admin-mutation" : "account-security",
      "csrf"
    )));
    assert.equal(auditWrites - before, 8, "the bounded preauth audit writer must cap slow writes at eight occupied slots");
  } finally {
    releaseLookup();
    releaseAudit();
    if (work) await Promise.allSettled([work]);
    await new Promise<void>((resolve) => setImmediate(resolve));
    prisma.auditLog.create = originalAuditCreate;
    prisma.session.findUnique = originalSessionLookup;
    if (originalMode === undefined) delete process.env.VIRKI_HUB_PERIMETER_MODE;
    else process.env.VIRKI_HUB_PERIMETER_MODE = originalMode;
    if (originalHostname === undefined) delete process.env.VIRKI_HUB_HOSTNAME;
    else process.env.VIRKI_HUB_HOSTNAME = originalHostname;
  }
});
