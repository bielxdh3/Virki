import assert from "node:assert/strict";
import test from "node:test";
import { createGoogleLoginFailureUrl, isGoogleProjectInteractionReturnTo } from "./google-login-return-to";

const baseUrl = new URL("https://portal.example.test");

test("Google login failure returns a marked OIDC interaction for the issuer to finish", () => {
  const returnTo = "/interaction/interaction-12345678?virki_auth_request=signed.marker&oidc_client_id=project-client&tab=one";
  assert.equal(isGoogleProjectInteractionReturnTo(returnTo, baseUrl), true);
  const failure = createGoogleLoginFailureUrl(returnTo, baseUrl);
  assert.ok(failure);
  assert.equal(failure.origin, baseUrl.origin);
  assert.equal(failure.pathname, "/interaction/interaction-12345678");
  assert.equal(failure.searchParams.get("virki_auth_request"), "signed.marker");
  assert.equal(failure.searchParams.get("oidc_client_id"), "project-client");
  assert.equal(failure.searchParams.get("tab"), "one");
  assert.equal(failure.searchParams.get("virki_login_error"), "google");
});

test("Google login failure leaves unrelated, incomplete, or cross-origin return targets on the Virki login path", () => {
  const failures = [
    "/account/security",
    "/interaction/interaction-12345678?virki_auth_request=signed.marker",
    "/interaction/interaction-12345678?oidc_client_id=project-client",
    "//project.example.test/callback",
    "https://project.example.test/callback"
  ];
  for (const value of failures) {
    assert.equal(isGoogleProjectInteractionReturnTo(value, baseUrl), false, value);
    assert.equal(createGoogleLoginFailureUrl(value, baseUrl), null, value);
  }
});
