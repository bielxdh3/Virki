import assert from "node:assert/strict";
import { createHash } from "node:crypto";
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

test("registration rejects malformed responses before consuming the enrollment challenge", async () => {
  const token = "A".repeat(43);
  const challenge = "c".repeat(43);
  let challengeLookups = 0;
  let challengeConsumes = 0;
  let verificationCalls = 0;
  const rpID = "portal.example.test";
  const origin = `https://${rpID}`;
  const row = {
    id: "challenge-row", ceremony: "REGISTRATION", browserHash: createHash("sha256").update(`browser:${token}`).digest("hex"),
    rpID, origin, sessionId: "session-id", userId: "user-id", proofHash: null,
    expiresAt: new Date(Date.now() + 60_000)
  };
  const prisma = {
    $transaction: async callback => callback(prisma),
    passkeyChallenge: {
      findUnique: async () => { challengeLookups += 1; return row; },
      updateMany: async () => { challengeConsumes += 1; return { count: 1 }; }
    },
    user: { findUnique: async () => ({ id: "user-id", email: "user@example.test", passwordHash: "hash", isActive: true, accountStatus: "ACTIVE", role: "USER" }) },
    session: { count: async () => 1 }
  };
  globalThis.__virkiPasskeyRegistrationTest = { prisma, setVerificationCalls: () => { verificationCalls += 1; } };

  const modules = new Map([
    ["@virki/database", `
      export const Prisma = { TransactionIsolationLevel: { ReadCommitted: "ReadCommitted", Serializable: "Serializable" } };
      export const prisma = globalThis.__virkiPasskeyRegistrationTest.prisma;
    `],
    ["@simplewebauthn/server", `
      export const generateAuthenticationOptions = async () => ({});
      export const generateRegistrationOptions = async () => ({});
      export const verifyAuthenticationResponse = async () => ({ verified: false });
      export const verifyRegistrationResponse = async () => {
        globalThis.__virkiPasskeyRegistrationTest.setVerificationCalls();
        return { verified: false };
      };
    `],
    ["./index", `
      export const authenticateUserWithRateLimit = async () => ({});
      export const consumeRateLimitAttemptInTransaction = async () => ({ allowed: true });
      export const generateSessionToken = () => "session-token";
      export const getSessionExpiresAt = () => new Date();
      export const hashSessionToken = value => value;
      export const isTrustedClientAddress = () => true;
      export const normalizeEmail = value => value;
      export const verifyPassword = async () => true;
    `],
    ["./audit", `export const writeAuditLogInTransaction = async () => {};`],
    ["./elevation-authorization", `
      export const assertSecurityElevationCurrentAfterWrite = async () => {};
      export const requireSecurityElevationInTransaction = async () => "proof";
    `],
    ["./security", `
      export const consumeSecurityProofAttempt = async () => {};
      export const decryptTotpSecret = () => null;
      export const lockActiveLoginAccountInTransaction = async () => true;
      export const verifyTotpCode = () => null;
    `],
    ["./surface-hostnames", `
      export const configuredPasskeyRPs = () => ({ USER: { rpID: "portal.example.test", origin: "https://portal.example.test" }, ADMIN: { rpID: "hub.example.test", origin: "https://hub.example.test" } });
      export const expectedConfiguredPasskeyRP = (_env, host) => ({ rpID: host, origin: "https://" + host });
    `]
  ]);
  registerHooks({
    resolve(specifier, context, nextResolve) {
      const source = modules.get(specifier);
      if (source !== undefined) return { url: `data:text/javascript,${encodeURIComponent(source)}`, shortCircuit: true };
      if (specifier === "./passkey-response") return nextResolve("./passkey-response.ts", context);
      return nextResolve(specifier, context);
    }
  });

  try {
    const { finishPasskeyRegistration } = await import("./passkeys.ts");
    const malformedResponse = {
      id: "credential_id_123",
      rawId: "credential_id_123",
      type: "public-key",
      response: {
        clientDataJSON: Buffer.from(JSON.stringify({ type: "webauthn.create", challenge, origin })).toString("base64url"),
        transports: ["internal"]
      },
      clientExtensionResults: {}
    };

    await assert.rejects(finishPasskeyRegistration("user-id", "session-id", token, malformedResponse, "Synthetic key", rpID));
    assert.equal(challengeLookups, 0, "malformed registration responses must not reach the enrollment challenge");
    assert.equal(challengeConsumes, 0, "malformed registration responses must not consume an enrollment challenge");
    assert.equal(verificationCalls, 0, "malformed registration responses must not reach WebAuthn verification");
  } finally {
    delete globalThis.__virkiPasskeyRegistrationTest;
  }
});
