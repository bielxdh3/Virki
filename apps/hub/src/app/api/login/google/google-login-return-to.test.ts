import assert from "node:assert/strict";
import test from "node:test";
import { createGoogleOidcInteractionContextMarker } from "@virki/auth/google-federation";
import { createGoogleLoginFailureUrl, isGoogleProjectInteractionReturnTo } from "./google-login-return-to";

const baseUrl = new URL("https://portal.example.test");
const adapterKey = "ab".repeat(32);

function createProjectReturnTo(googleIdpHint: boolean, requiresMfa: boolean): string {
  const marker = createGoogleOidcInteractionContextMarker({
    uid: "interaction-12345678",
    clientId: "project-client",
    startedAtMs: Date.now(),
    googleIdpHint,
    requiresMfa
  }, adapterKey);
  return `/interaction/interaction-12345678?virki_auth_request=signed.marker&oidc_client_id=project-client&virki_google_context=${encodeURIComponent(marker)}&tab=one`;
}

test("Google login failure returns a marked OIDC interaction for the issuer to finish", () => {
  const returnTo = createProjectReturnTo(true, true);
  assert.equal(isGoogleProjectInteractionReturnTo(returnTo, baseUrl), true);
  const failure = createGoogleLoginFailureUrl(returnTo, baseUrl, adapterKey);
  assert.ok(failure);
  assert.equal(failure.origin, baseUrl.origin);
  assert.equal(failure.pathname, "/interaction/interaction-12345678");
  assert.equal(failure.searchParams.get("virki_auth_request"), "signed.marker");
  assert.equal(failure.searchParams.get("oidc_client_id"), "project-client");
  assert.ok(failure.searchParams.get("virki_google_context"));
  assert.equal(failure.searchParams.get("tab"), "one");
  assert.equal(failure.searchParams.get("virki_login_error"), "google");
});

test("Google login failure leaves unrelated, incomplete, or cross-origin return targets on the Virki login path", () => {
  const noGoogleHint = "/interaction/interaction-12345678?virki_auth_request=signed.marker&oidc_client_id=project-client";
  assert.equal(isGoogleProjectInteractionReturnTo(noGoogleHint, baseUrl), true);
  assert.equal(createGoogleLoginFailureUrl(noGoogleHint, baseUrl, adapterKey), null);
  assert.equal(createGoogleLoginFailureUrl(createProjectReturnTo(false, false), baseUrl, adapterKey), null);

  const failures = [
    "/account/security",
    "/interaction/interaction-12345678?virki_auth_request=signed.marker",
    "/interaction/interaction-12345678?oidc_client_id=project-client",
    "//project.example.test/callback",
    "https://project.example.test/callback"
  ];
  for (const value of failures) {
    assert.equal(isGoogleProjectInteractionReturnTo(value, baseUrl), false, value);
    assert.equal(createGoogleLoginFailureUrl(value, baseUrl, adapterKey), null, value);
  }
});

test("no-factor Google shortcut requires a valid signed project hint with no MFA-only assurance", async () => {
  const returns = await import("./google-login-return-to") as unknown as {
    canSkipGoogleEmailProof?: (value: string, baseUrl: URL, adapterKey: string | undefined, reauth?: boolean) => boolean;
  };
  const federation = await import("@virki/auth/google-federation") as unknown as {
    createGoogleOidcInteractionContextMarker?: (input: Record<string, unknown>, key: string) => string;
  };
  assert.equal(typeof returns.canSkipGoogleEmailProof, "function",
    "the Hub must verify the issuer-signed project Google context before bypassing email proof");
  assert.equal(typeof federation.createGoogleOidcInteractionContextMarker, "function");
  if (!returns.canSkipGoogleEmailProof || !federation.createGoogleOidcInteractionContextMarker) return;

  const key = "ab".repeat(32);
  const context = { uid: "interaction_google_123", clientId: "project-client", startedAtMs: Date.now(), googleIdpHint: true, requiresMfa: false };
  const createReturnTo = (overrides: Partial<typeof context> = {}) => {
    const value = federation.createGoogleOidcInteractionContextMarker!({ ...context, ...overrides }, key);
    return `/interaction/${context.uid}?virki_auth_request=signed.marker&oidc_client_id=${context.clientId}&virki_google_context=${encodeURIComponent(value)}`;
  };
  assert.equal(returns.canSkipGoogleEmailProof(createReturnTo(), baseUrl, key), true);
  assert.equal(returns.canSkipGoogleEmailProof(createReturnTo({ googleIdpHint: false }), baseUrl, key), false);
  assert.equal(returns.canSkipGoogleEmailProof(createReturnTo({ requiresMfa: true }), baseUrl, key), false);
  assert.equal(returns.canSkipGoogleEmailProof(createReturnTo(), baseUrl, key, true), false);
  assert.equal(returns.canSkipGoogleEmailProof(createReturnTo(), baseUrl, "cd".repeat(32)), false);
  assert.equal(returns.canSkipGoogleEmailProof("/interaction/interaction_google_123?virki_auth_request=fake&oidc_client_id=project-client", baseUrl, key), false);
});
