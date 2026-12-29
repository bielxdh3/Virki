import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const route = readFileSync(new URL("./route.ts", import.meta.url), "utf8");

function assertInOrder(source: string, markers: string[]): void {
  let previous = -1;
  for (const marker of markers) {
    const position = source.indexOf(marker);
    assert.notEqual(position, -1, `route must include ${marker}`);
    assert.ok(position > previous, `${marker} must appear after the previous guard step`);
    previous = position;
  }
}

test("audit export authorizes ADMIN with perimeter, origin, CSRF, MFA and role before querying or auditing", () => {
  assertInOrder(route, [
    "isHubAdminMutationSurface(surface)",
    "validateHubCloudflareAccess(requestHeaders, \"admin-audit-export\")",
    "isAdminRequestAllowed(surface, accessValid)",
    "hasSameOrigin(requestHeaders)",
    "validateSessionCsrfTokenFor(sessionToken, csrf, \"admin-audit\")",
    "getCurrentSession()",
    "isAdminRole(session.user.role)",
    "adminMfaReady(session.user.id, session.authenticationMethods)",
    "isAdminMfaEnrollmentSession(session.authenticationMethods)",
    "parseAuditFilters(",
    "prisma.auditLog.findMany(",
    "writeAuditLogRequired("
  ]);
  assert.match(route, /eventType: "AUDIT_LOG_EXPORTED"/u);
  assert.match(route, /exportFormat: format/u);
  assert.match(route, /exportedCount: records\.length/u);
  assert.match(route, /truncated/u);
});

test("audit export queries every filtered page up to the explicit limit and returns safe download headers", () => {
  assert.match(route, /AUDIT_EXPORT_MAX_ROWS/u);
  assert.match(route, /take: AUDIT_EXPORT_MAX_ROWS \+ 1/u);
  assert.match(route, /skip: 0/u);
  assert.match(route, /select: auditSelect/u);
  assert.match(route, /page: 1/u);
  assert.match(route, /Content-Disposition/u);
  assert.match(route, /Cache-Control/u);
  assert.match(route, /no-store/u);
  assert.match(route, /X-Content-Type-Options/u);
  assert.match(route, /renderAuditExport\(/u);
});
