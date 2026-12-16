import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { registerHooks } from "node:module";
import test from "node:test";

const token = "A".repeat(43);
const challenge = "c".repeat(43);
const rpID = "portal.example.test";
const origin = `https://${rpID}`;
const user = {
  id: "user-id",
  email: "user@example.test",
  passwordHash: "test-password-hash",
  isActive: true,
  accountStatus: "ACTIVE",
  role: "USER",
  updatedAt: new Date("2025-01-01T00:00:00.000Z"),
  emailVerifiedAt: null,
  secondFactorMethod: null,
  totpFactor: null
};
const state = { challengeLookups: 0, challengeConsumes: 0, verificationCalls: 0, credentialCreates: 0, savedCredential: null, verificationResult: "invalid" };
const proofHash = createHash("sha256").update(JSON.stringify([
  "passkey-registration-factor-policy-v3", "USER", user.passwordHash,
  user.updatedAt.toISOString(), null, null, null, null, null, null
])).digest("hex");
const challengeRow = {
  id: "challenge-row",
  ceremony: "REGISTRATION",
  browserHash: createHash("sha256").update(`browser:${token}`).digest("hex"),
  rpID,
  origin,
  sessionId: "session-id",
  userId: user.id,
  proofHash,
  expiresAt: new Date()
};
const prisma = {
  $transaction: async callback => callback(prisma),
  $queryRaw: async () => [{ id: "session-id" }],
  passkeyChallenge: {
    findUnique: async () => { state.challengeLookups += 1; return challengeRow; },
    updateMany: async () => { state.challengeConsumes += 1; return { count: 1 }; }
  },
  user: { findUnique: async () => user },
  session: { count: async () => 1 },
  passkeyCredential: {
    count: async () => 0,
    create: async ({ data }) => { state.credentialCreates += 1; state.savedCredential = data; return data; }
  }
};
globalThis.__virkiPasskeyRegistrationBoundaryTest = { prisma, state };

const modules = new Map([
  ["@virki/database", `
    export const Prisma = { TransactionIsolationLevel: { ReadCommitted: "ReadCommitted", Serializable: "Serializable" } };
    export const prisma = globalThis.__virkiPasskeyRegistrationBoundaryTest.prisma;
  `],
  ["@simplewebauthn/server", `
    export const generateAuthenticationOptions = async () => ({});
    export const generateRegistrationOptions = async () => ({});
    export const verifyAuthenticationResponse = async () => ({ verified: false });
    export const verifyRegistrationResponse = async () => {
      const state = globalThis.__virkiPasskeyRegistrationBoundaryTest.state;
      state.verificationCalls += 1;
      if (state.verificationResult === "invalid") return { verified: false };
      return { verified: true, registrationInfo: {
        credential: { id: "AQIDBAUGBwg", publicKey: new Uint8Array([1, 2, 3]), counter: 0, transports: ["internal"] },
        credentialDeviceType: "singleDevice", credentialBackedUp: false
      } };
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

const { finishPasskeyRegistration } = await import("./passkeys.ts");

function resetState(verificationResult) {
  state.challengeLookups = 0;
  state.challengeConsumes = 0;
  state.verificationCalls = 0;
  state.credentialCreates = 0;
  state.savedCredential = null;
  state.verificationResult = verificationResult;
  challengeRow.expiresAt = new Date(Date.now() + 60_000);
}

function registrationResponse({ includeAttestation = true } = {}) {
  return {
    id: "AQIDBAUGBwg",
    rawId: "AQIDBAUGBwg",
    type: "public-key",
    response: {
      clientDataJSON: Buffer.from(JSON.stringify({ type: "webauthn.create", challenge, origin })).toString("base64url"),
      ...(includeAttestation ? { attestationObject: "AQIDBAUGBwg=" } : {}),
      transports: ["internal"]
    },
    clientExtensionResults: {}
  };
}

test("malformed registration responses are rejected before challenge access or WebAuthn verification", async () => {
  resetState("invalid");
  await assert.rejects(finishPasskeyRegistration(
    user.id, "session-id", token, registrationResponse({ includeAttestation: false }), "Synthetic key", rpID
  ));
  assert.equal(state.challengeLookups, 0, "malformed responses must not reach the enrollment challenge");
  assert.equal(state.challengeConsumes, 0, "malformed responses must not consume an enrollment challenge");
  assert.equal(state.verificationCalls, 0, "malformed responses must not reach WebAuthn verification");
  assert.equal(state.credentialCreates, 0, "malformed responses must not create credentials");
});

test("a normal registration response consumes its challenge and saves the verified credential", async () => {
  resetState("valid");
  await finishPasskeyRegistration(user.id, "session-id", token, registrationResponse(), "Synthetic key", rpID);
  assert.equal(state.challengeLookups, 1);
  assert.equal(state.challengeConsumes, 1);
  assert.equal(state.verificationCalls, 1);
  assert.equal(state.credentialCreates, 1);
  assert.equal(state.savedCredential?.credentialId, "AQIDBAUGBwg");
});
