import assert from "node:assert/strict";
import { registerHooks } from "node:module";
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

test("recovery rejects malformed passkey assertions before database lookup", async () => {
  const lookups = [];
  globalThis.__virkiRecoveryPasskeyTestPrisma = {
    accountRecoveryRequest: { findUnique: async () => { lookups.push("recovery"); return null; } },
    passkeyChallenge: { findUnique: async () => { lookups.push("challenge"); return null; } },
    passkeyCredential: { findUnique: async () => { lookups.push("credential"); return null; } }
  };

  const modules = new Map([
    ["@virki/database", `
      export const Prisma = { TransactionIsolationLevel: { ReadCommitted: "ReadCommitted", Serializable: "Serializable" } };
      export const prisma = globalThis.__virkiRecoveryPasskeyTestPrisma;
    `],
    ["@simplewebauthn/server", `
      export const generateAuthenticationOptions = async () => ({});
      export const verifyAuthenticationResponse = async () => ({ verified: false });
    `],
    ["./email", `export const enqueueEmailMessageForClient = async () => {}; export const getEmailEnqueueStatus = () => {};`],
    ["./email-address", `export const isSingleMailboxAddress = () => true;`],
    ["./index", `
      export const consumeRateLimitAttemptInTransaction = async () => ({ allowed: true });
      export const hashAuditIdentifier = value => value;
      export const isTrustedClientAddress = () => true;
      export const lockRateLimitIdentifierInTransaction = async () => {};
      export const writeAuditLogInTransaction = async () => {};
    `],
    ["./security", `
      export const decryptTotpSecret = () => null;
      export const generateNumericCode = () => "123456";
      export const getApprovedAccountRecoveryExpiry = () => new Date();
      export const getRecoveryActionBaseUrl = () => "https://example.test";
      export const hashEmailAddress = value => value;
      export const hashRecoveryCode = value => value;
      export const hashRecoveryRequestKey = value => value;
      export const hashSecurityCode = value => value;
      export const isValidRecoveryCodeInput = () => true;
      export const normalizeRecoveryCodeInput = value => value;
      export const isAccountRecoveryEligible = () => true;
      export const lockActiveRecoveryAccountInTransaction = async () => true;
      export const verifySecurityCode = () => true;
      export const verifyTotpCode = () => true;
    `],
    ["./passkeys", `
      export const expectedPasskeyRP = () => ({ rpID: "portal.example.test", origin: "https://portal.example.test" });
      export const hashPasskeyChallenge = value => value;
      export const passkeysEnabledForRequest = () => true;
      export const readClientChallenge = (encoded, type) => {
        try {
          const data = JSON.parse(Buffer.from(encoded, "base64url").toString("utf8"));
          return data.type === type && typeof data.challenge === "string" ? data.challenge : null;
        } catch { return null; }
      };
    `],
    ["./surface-hostnames", `export const configuredSurfaceHostname = () => "portal.example.test";`]
  ]);
  registerHooks({
    resolve(specifier, context, nextResolve) {
      const source = modules.get(specifier);
      if (source !== undefined) return { url: `data:text/javascript,${encodeURIComponent(source)}`, shortCircuit: true };
      if (specifier === "./passkey-response") return nextResolve("./passkey-response.ts", context);
      return nextResolve(specifier, context);
    }
  });

  const { finishRecoveryPasskeyAssertion } = await import("./recovery-methods.ts");
  const challenge = "c".repeat(43);
  const malformedAssertion = JSON.parse(JSON.stringify({
    id: "credential_id_123",
    rawId: "credential_id_123",
    type: "public-key",
    response: {
      clientDataJSON: Buffer.from(JSON.stringify({ type: "webauthn.get", challenge })).toString("base64url"),
      authenticatorData: "YXV0aGVudGljYXRvci",
      userHandle: null
    },
    clientExtensionResults: {}
  }));

  await assert.rejects(finishRecoveryPasskeyAssertion(
    "A".repeat(43), "k".repeat(32), "b".repeat(43), malformedAssertion, "USER", "portal.example.test"
  ));
  assert.deepEqual(lookups, [], "malformed assertions must be rejected before recovery, challenge, or credential lookup");
});
