import assert from "node:assert/strict";
import test from "node:test";
import { isAuthenticationResponseJSON } from "./passkey-response.ts";

const validAssertion = {
  id: "credential_id_123",
  rawId: "credential_id_123",
  type: "public-key",
  response: {
    clientDataJSON: "Y2xpZW50",
    authenticatorData: "YXV0aGVudGljYXRvci",
    signature: "c2lnbmF0dXJl",
    userHandle: null
  },
  clientExtensionResults: {}
};

test("accepts a structurally valid WebAuthn authentication response", () => {
  assert.equal(isAuthenticationResponseJSON(validAssertion), true);
});

test("rejects malformed WebAuthn response shapes", () => {
  const malformed = [
    { ...validAssertion, rawId: undefined },
    { ...validAssertion, type: "webauthn.get" },
    { ...validAssertion, clientExtensionResults: [] },
    { ...validAssertion, response: { ...validAssertion.response, authenticatorData: undefined } },
    { ...validAssertion, response: { ...validAssertion.response, signature: undefined } },
    { ...validAssertion, response: { ...validAssertion.response, userHandle: 42 } }
  ];

  for (const response of malformed) assert.equal(isAuthenticationResponseJSON(response), false);
});
