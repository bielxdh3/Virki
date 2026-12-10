import assert from "node:assert/strict";
import test from "node:test";
import { buildReadOnlyAuditQuery, projectReadOnlyAuditEvent } from "./audit-observability";

test("read-only audit query requires a bounded date range and rejects unsupported selectors", () => {
  const query = buildReadOnlyAuditQuery({
    from: "2026-01-01",
    to: "2026-01-31",
    event: "AUTH_LOGIN_FAILURE",
    category: "AUTH",
    result: "FAILURE",
    sort: "oldest",
    page: "20"
  });

  assert.deepEqual(query.where.createdAt, {
    gte: new Date("2026-01-01T04:00:00Z"),
    lt: new Date("2026-02-01T04:00:00Z")
  });
  assert.equal(query.where.eventType, "AUTH_LOGIN_FAILURE");
  assert.equal(query.where.category, "AUTH");
  assert.equal(query.where.result, "FAILURE");
  assert.equal(query.skip, 950);
  assert.equal(query.take, 51);
  assert.deepEqual(query.orderBy, [{ createdAt: "asc" }, { id: "asc" }]);
  assert.deepEqual(query.select, {
    createdAt: true,
    eventType: true,
    result: true,
    category: true,
    severity: true,
    action: true,
    actorRole: true
  });

  for (const params of [
    { from: "2026-01-01" },
    { from: "2026-01-01", to: "2026-02-01" },
    { from: "2026-01-01", to: "2026-01-31", page: "21" },
    { from: "2026-01-01", to: "2026-01-31", q: "AUTH" },
    { from: "2026-01-01", to: "2026-01-31", actor: "system" },
    { from: "2026-01-01", to: "2026-01-31", actorRole: "ADMIN" },
    { from: "2026-01-01", to: "2026-01-31", resource: "hub" },
    { from: "2026-01-01", to: "2026-01-31", id: "event-12345678" },
    { from: "2026-01-01", to: "2026-01-31", result: ["FAILURE", "SUCCESS"] }
  ]) {
    assert.throws(() => buildReadOnlyAuditQuery(params));
  }
  const inheritedFilters = Object.create({ from: "2026-01-01", to: "2026-01-02" }) as Record<string, string>;
  assert.throws(() => buildReadOnlyAuditQuery(inheritedFilters));
});

test("audit projection returns only validated structured fields and drops raw identifiers and text", () => {
  const event = projectReadOnlyAuditEvent({
    createdAt: new Date("2026-01-02T03:04:05.000Z"),
    eventType: "AUTH_LOGIN_FAILURE",
    result: "FAILURE",
    category: "AUTH",
    severity: "WARNING",
    action: "auth.login.failure",
    actorRole: "USER",
    id: "synthetic-event-id",
    actorUserId: "synthetic-actor-id",
    actorEmailHash: "synthetic-email-hash",
    actorRef: "synthetic-actor-ref",
    sessionRef: "synthetic-session-ref",
    message: "password=synthetic-secret",
    metadata: { token: "synthetic-token" },
    beforeState: { enabled: false },
    afterState: { enabled: true },
    untrustedExtra: "synthetic-untrusted-value"
  });

  assert.deepEqual(event, {
    occurredAt: "2026-01-02T03:04:05.000Z",
    eventType: "AUTH_LOGIN_FAILURE",
    result: "FAILURE",
    category: "AUTH",
    severity: "WARNING",
    action: "auth.login.failure",
    actorRole: "USER"
  });
  const serialized = JSON.stringify(event);
  for (const excluded of [
    "synthetic-event-id",
    "synthetic-actor-id",
    "synthetic-email-hash",
    "synthetic-actor-ref",
    "synthetic-session-ref",
    "synthetic-secret",
    "synthetic-token",
    "synthetic-untrusted-value"
  ]) {
    assert.equal(serialized.includes(excluded), false);
  }
});

test("malformed required audit fields fail without echoing the stored value", () => {
  assert.throws(
    () => projectReadOnlyAuditEvent({
      createdAt: new Date("invalid"),
      eventType: "token=synthetic-secret",
      result: "FAILURE"
    }),
    (error: unknown) => error instanceof Error && error.message === "Invalid audit event record."
  );
});
