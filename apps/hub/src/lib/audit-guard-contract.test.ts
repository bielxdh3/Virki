import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const recovery = readFileSync(new URL("../app/recover/actions.ts", import.meta.url), "utf8");
const recoveryAccess = readFileSync(new URL("../app/recover/recovery-access.ts", import.meta.url), "utf8");
const accountSecurity = readFileSync(new URL("../app/account/security/actions.ts", import.meta.url), "utf8");
const adminMutation = readFileSync(new URL("./admin-mutation.ts", import.meta.url), "utf8");
const logout = readFileSync(new URL("../app/api/logout/route.ts", import.meta.url), "utf8");
const forbiddenPage = readFileSync(new URL("../app/forbidden.tsx", import.meta.url), "utf8");
const admin = readFileSync(new URL("../app/admin/actions.ts", import.meta.url), "utf8");

function guardBranch(source: string, start: string, end: string): string {
  const startAt = source.indexOf(start);
  assert.notEqual(startAt, -1, `guard found: ${start}`);
  const endAt = source.indexOf(end, startAt);
  assert.notEqual(endAt, -1, `guard boundary found: ${end}`);
  return source.slice(startAt, endAt);
}

test("recovery approval checks Hub/Access before origin, CSRF, and session authorization", () => {
  const approval = guardBranch(recovery, "export async function approveRecoveryAction", "async function requireRecoveryAccess");
  assertInOrder(approval, ["getSurface(requestHeaders)", "validateHubCloudflareAccess(requestHeaders, \"account-recovery-approve\")", "hasSameOrigin(requestHeaders)", "validateSessionCsrfTokenFor(", "recordSessionCsrfDenial(", "getCurrentSession()", "adminMfaReady(session.user.id, session.authenticationMethods)", "approveAccountRecovery("]);
  assert.match(approval, /surface !== "hub"[\s\S]*recordSecurityDenial\(requestHeaders, "account-recovery-approve", "role"\)[\s\S]*forbidden\(\)/u);
  assert.match(approval, /!hasSameOrigin\(requestHeaders\)[\s\S]*recordSecurityDenial\(requestHeaders, "account-recovery-approve", "csrf"\)[\s\S]*forbidden\(\)/u);
  assert.match(approval, /validateSessionCsrfTokenFor\([\s\S]*recordSessionCsrfDenial\(requestHeaders, "account-recovery-approve"[\s\S]*forbidden\(\)/u);
  assert.match(approval, /!session \|\| session\.user\.role !== "ADMIN"[\s\S]*recordSecurityDenial\(requestHeaders, "account-recovery-approve", "role", session\)[\s\S]*forbidden\(\)/u);
  assert.match(approval, /!await adminMfaReady\(session\.user\.id, session\.authenticationMethods\) \|\| isAdminMfaEnrollmentSession\(session\.authenticationMethods\)[\s\S]*recordSecurityDenial\(requestHeaders, "account-recovery-approve", "mfa", session\)[\s\S]*forbidden\(\)/u);
  assert.match(approval, /redirect\("\/admin\/security\?status=recovery#admin-content"\)/u);
});

test("Hub recovery actions check Cloudflare Access before origin and anonymous CSRF", () => {
  const guard = guardBranch(recovery, "async function requireRecoveryAccess", "function read(");
  assertInOrder(guard, [
    "resolveRecoveryExpectedRole(requestHeaders, requiredSurface)",
    "expectedRole === \"ADMIN\" && !isCloudflareAccessAllowed",
    "validateHubCloudflareAccess(requestHeaders, \"account-recovery\")",
    "hasValidRecoveryActionCsrf(requestHeaders, formData, csrfScope)"
  ]);
  const surfaceRejection = guard.indexOf("if (!expectedRole)");
  const hubAccessCheck = guard.indexOf("if (expectedRole === \"ADMIN\"");
  assert.ok(surfaceRejection !== -1 && surfaceRejection < hubAccessCheck, "disallowed recovery surfaces must be rejected before Hub Access and request CSRF checks");
  assert.match(guard, /if \(!expectedRole\)[\s\S]*recordSecurityDenial\(requestHeaders, "account-recovery-access", "role"\)[\s\S]*forbidden\(\)/u);
  assert.match(guard, /if \(expectedRole === "ADMIN" && !isCloudflareAccessAllowed[\s\S]*recordSecurityDenial\(requestHeaders, "account-recovery-access", "role"\)[\s\S]*forbidden\(\)/u);
  assert.match(guard, /if \(!hasValidRecoveryActionCsrf\([\s\S]*recordSecurityDenial\(requestHeaders, "account-recovery-access", "csrf"\)[\s\S]*forbidden\(\)/u);
  assertInOrder(recoveryAccess, [
    "const surface = getSurface(requestHeaders, env);",
    "expectedSurface === \"unknown\"",
    "if (!hasSameOrigin(requestHeaders)) return false;",
    "validateCsrfToken("
  ]);
});

test("public recovery rejects Origin/CSRF before parsing email or calling the recovery backend", () => {
  const action = guardBranch(recovery, "export async function requestRecoveryAction", "export async function requestAdministrativeRecoveryAction");
  assertInOrder(action, [
    'requireRecoveryAccess(formData, "recovery-request", "portal")',
    'readBoundedFormString(formData, "email", EMAIL_INPUT_MAX_LENGTH)',
    "requestAccountRecovery("
  ]);
  assert.match(recoveryAccess, /if \(!hasSameOrigin\(requestHeaders\)\) return false;/u);
});

test("account security mutation guard checks surface/Access, origin, CSRF, and session/role in order", () => {
  const guard = guardBranch(accountSecurity, "async function requireAccountMutation", "function read(");
  assertInOrder(guard, ["getSurface(requestHeaders)", "validateHubCloudflareAccess(requestHeaders, source)", "hasSameOrigin(requestHeaders)", "validateSessionCsrfTokenFor(", "recordSessionCsrfDenial(", "getCurrentSession()"]);
  assert.match(guard, /surface === "unknown"[\s\S]*recordSecurityDenial\(requestHeaders, source, "role"\)[\s\S]*forbidden\(\)/u);
  assert.match(guard, /!hasSameOrigin\(requestHeaders\)[\s\S]*recordSecurityDenial\(requestHeaders, source, "csrf"\)[\s\S]*forbidden\(\)/u);
  assert.match(guard, /validateSessionCsrfTokenFor\([\s\S]*recordSessionCsrfDenial\(requestHeaders, source[\s\S]*forbidden\(\)/u);
  assert.match(guard, /!session[\s\S]*recordSecurityDenial\(requestHeaders, source, "role"\)[\s\S]*forbidden\(\)/u);
});

test("shared Hub admin mutation guard attributes CSRF denials only after Access and origin checks", () => {
  const guard = guardBranch(adminMutation, "export async function requireAdminMutation", "function getAdminCsrfScope");
  assertInOrder(guard, ["getSurface(requestHeaders)", "validateHubCloudflareAccess(requestHeaders, source)", "hasSameOrigin(requestHeaders)", "validateSessionCsrfTokenFor(", "recordSessionCsrfDenial(", "getCurrentSession()"]);
  assert.match(guard, /!hasSameOrigin\(requestHeaders\)[\s\S]*recordSecurityDenial\(requestHeaders, source, "csrf"\)[\s\S]*forbidden\(\)/u);
  assert.match(guard, /recordSessionCsrfDenial\(requestHeaders, source, sessionToken\)[\s\S]*forbidden\(\)/u);
  assert.match(guard, /!session \|\| !isAdminRole\(session\.user\.role\)[\s\S]*recordSecurityDenial\(requestHeaders, source, "role", session\)[\s\S]*forbidden\(\)/u);
});

test("generic action readers apply the shared field cap to trimmed and raw strings", () => {
  assert.match(adminMutation, /return readActionFormString\(formData, key\);/u);
  assert.match(adminMutation, /return readActionFormRawString\(formData, key\);/u);
  assert.match(recovery, /function read\(formData: FormData, key: string\): string\s*\{\s*return readActionFormString\(formData, key\);/u);
  assert.match(recovery, /function readRaw\(formData: FormData, key: string\): string\s*\{\s*return readActionFormRawString\(formData, key\);/u);
  assert.match(accountSecurity, /function read\(formData: FormData, key: string\): string\s*\{\s*return readActionFormString\(formData, key\);/u);
});

test("account and connection state mutations validate bounded booleans after authorization before writing", () => {
  const accountState = guardBranch(admin, "export async function setAccountStateAction", "export async function grantProjectAccessAction");
  assertInOrder(accountState, [
    'requireAdminMutation(formData, "admin-account-state")',
    'requireSecurityElevation(actor.user.id, actor.id, "ACCOUNT_STATE_CHANGE")',
    'readBoundedFormBoolean(formData, "enabled")',
    'if (enabled === null) throw new Error("Invalid account state input.")',
    "prisma.$transaction(async (transaction) => {"
  ]);

  const connectionState = guardBranch(admin, "export async function setProjectConnectionEnabledAction", "export async function deleteProjectConnectionAction");
  assertInOrder(connectionState, [
    'requireAdminMutation(formData, "admin-project-connection-state")',
    'requireSecurityElevation(actor.user.id, actor.id, "PROJECT_CONNECTION_MANAGE")',
    'readBoundedFormBoolean(formData, "enabled")',
    'if (enabled === null) throw new Error("Invalid connection state input.")',
    "prisma.$transaction(async (transaction) => {"
  ]);
});

test("logout CSRF failures use validated-cookie attribution and an explicit 403 response", () => {
  const denial = guardBranch(logout, "if (!csrfResult.valid)", "const currentSession");
  assert.match(denial, /recordSessionCsrfDenial\(request\.headers, "logout-csrf", sessionToken\)/u);
  assert.match(denial, /new NextResponse\("Forbidden", \{ status: 403 \}\)/u);
  assert.match(forbiddenPage, /<h1>Acesso negado<\/h1>/u);
  assert.doesNotMatch(forbiddenPage, /<p\b/u);
  assert.doesNotMatch(forbiddenPage, /sess[aã]o administrativa/u);
});

function assertInOrder(source: string, markers: string[]): void {
  let previous = -1;
  for (const marker of markers) {
    const position = source.indexOf(marker);
    assert.notEqual(position, -1, `guard includes ${marker}`);
    assert.ok(position > previous, `guard orders ${marker} after its prior check`);
    previous = position;
  }
}

test("successful connection mutation writers persist verified ADMIN role and session reference", () => {
  const writes = admin.match(/writeAuditLogInTransaction\(transaction, \{ eventType: "PROJECT_CONNECTION_[A-Z]+"[\s\S]*?\}\);/gu) ?? [];
  assert.equal(writes.length, 4);
  for (const write of writes) {
    assert.match(write, /actorRole: "ADMIN"/u);
    assert.match(write, /sessionRef: hashAuditSessionReference\(actor\.id\)/u);
  }
  assert.match(admin, /actorRole: "ADMIN",\s*sessionRef: hashAuditSessionReference\(actor\.id\)/u);
});
