import assert from "node:assert/strict";
import test from "node:test";
import { isAdminMfaBootstrapAllowed, isAdminMfaEnrollmentSession, isAdminMfaProofSatisfied, isAdminMfaReady, isAdminPageRequestAllowed, isAdminRequestAllowed, isAdminRole, isHubAdminMutationSurface } from "./admin-policy";

test("ADMIN routes require the exact hub surface and a valid Access assertion", () => {
  assert.equal(isAdminRequestAllowed("hub", true), true);
  assert.equal(isAdminRequestAllowed("hub", false), false);
  assert.equal(isAdminRequestAllowed("portal", true), false);
  assert.equal(isAdminRequestAllowed("unknown", true), false);
});

test("only proxy-bound internal Hub page rerenders can use a loopback Host", () => {
  assert.equal(isAdminPageRequestAllowed("hub", true, false), true);
  assert.equal(isAdminPageRequestAllowed("local", true, true), true);
  assert.equal(isAdminPageRequestAllowed("local", true, false), false);
  assert.equal(isAdminPageRequestAllowed("local", false, true), false);
  assert.equal(isAdminPageRequestAllowed("portal", true, true), false);
  assert.equal(isAdminPageRequestAllowed("unknown", true, true), false);
});

test("only the ADMIN role can enter the control plane", () => {
  assert.equal(isAdminRole("ADMIN"), true);
  assert.equal(isAdminRole("USER"), false);
  assert.equal(isAdminRole(null), false);
  assert.equal(isAdminRole(undefined), false);
});

test("Hub Access validation is only reached for requests on the Hub surface", () => {
  assert.equal(isHubAdminMutationSurface("hub"), true);
  assert.equal(isHubAdminMutationSurface("portal"), false);
  assert.equal(isHubAdminMutationSurface("unknown"), false);
});

test("ADMIN privilege needs verified email and an active TOTP or Hub passkey", () => {
  assert.equal(isAdminMfaReady({ emailVerified: false, totpActive: true, passkeyActive: true }), false);
  assert.equal(isAdminMfaReady({ emailVerified: true, totpActive: false, passkeyActive: false }), false);
  assert.equal(isAdminMfaReady({ emailVerified: true, totpActive: true, passkeyActive: false }), true);
  assert.equal(isAdminMfaReady({ emailVerified: true, totpActive: false, passkeyActive: true }), true);
  assert.equal(isAdminMfaEnrollmentSession(["pwd", "otp", "admin-enrollment"]), true);
  assert.equal(isAdminMfaEnrollmentSession(["pwd", "mfa"]), false);
});

test("ADMIN session proof must match the enrolled factor and cannot be enrollment-only", () => {
  assert.equal(isAdminMfaProofSatisfied({ totpActive: true, passkeyActive: false }, ["pwd", "otp", "mfa"]), true,
    "a fresh TOTP login carries the ADMIN factor proof");
  assert.equal(isAdminMfaProofSatisfied({ totpActive: false, passkeyActive: true }, ["pwd", "webauthn"]), true,
    "a Hub passkey login carries the ADMIN factor proof");
  assert.equal(isAdminMfaProofSatisfied({ totpActive: true, passkeyActive: false }, ["pwd", "otp"]), false,
    "email-only proof cannot stand in for TOTP");
  assert.equal(isAdminMfaProofSatisfied({ totpActive: false, passkeyActive: true }, ["pwd", "mfa"]), false,
    "TOTP proof cannot stand in for a Hub passkey");
  assert.equal(isAdminMfaProofSatisfied({ totpActive: true, passkeyActive: true }, ["pwd", "mfa", "admin-enrollment"]), false,
    "restricted enrollment sessions never enter privileged ADMIN routes");
});

test("email-only ADMIN bootstrap may enroll only the first TOTP or passkey factor", () => {
  const enrollment = ["pwd", "otp", "admin-enrollment"];
  assert.equal(isAdminMfaBootstrapAllowed({ emailVerified: true, totpActive: false, passkeyActive: false }, enrollment), true);
  assert.equal(isAdminMfaBootstrapAllowed({ emailVerified: true, totpActive: true, passkeyActive: false }, enrollment), false,
    "email-only bootstrap cannot replace a missing TOTP proof");
  assert.equal(isAdminMfaBootstrapAllowed({ emailVerified: true, totpActive: false, passkeyActive: true }, enrollment), false,
    "email-only bootstrap cannot bypass an already enrolled Hub passkey");
  assert.equal(isAdminMfaBootstrapAllowed({ emailVerified: false, totpActive: false, passkeyActive: false }, enrollment), false);
  assert.equal(isAdminMfaBootstrapAllowed({ emailVerified: true, totpActive: false, passkeyActive: false }, ["pwd", "otp"]), false);
});
