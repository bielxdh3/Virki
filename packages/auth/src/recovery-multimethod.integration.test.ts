import assert from "node:assert/strict";
import { createHash, createHmac, generateKeyPairSync, randomBytes, randomUUID, sign } from "node:crypto";
import { after, test } from "node:test";
import { isoCBOR } from "@simplewebauthn/server/helpers";
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from "@simplewebauthn/server";
import { prisma } from "@virki/database";
import { createTestUser, integrationOptions, queuedEmails, seedAdminSessionWithElevation, uniqueEmail } from "./integration-fixtures";
import {
  canRetainMultiMethodRecoveryBrowser,
  getMultiMethodRecoveryState,
  finishRecoveryPasskeyAssertion,
  startMultiMethodRecovery,
  startRecoveryNewMailbox,
  startRecoveryPasskeyAssertion,
  verifyMultiMethodRecoveryCode,
  verifyMultiMethodRecoveryEmail,
  verifyMultiMethodRecoveryTotp,
  verifyRecoveryNewMailbox
} from "./recovery-methods";
import { approveAccountRecovery, confirmTotpEnrollment, consumeApprovedAccountRecovery, createTotpSecret, generateNumericCode, hashEmailAddress, hashRecoveryCode, hashRecoveryRequestKey, hashSecurityCode, requestAccountRecovery, startTotpEnrollment, verifyAccountRecoveryEmail } from "./security";
import { hashPassword, verifyPassword } from "./index";
import { createPasskeyBrowserToken, finishPasskeyRegistration, startPasskeyRegistration } from "./passkeys";
import { createRateLimitIdentifierHash } from "./rate-limit-config";

after(() => prisma.$disconnect());

// Independent RFC 6238 code generation for the test account's enrolled TOTP secret.
function totpAt(secret: string, date = new Date()): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bytes: number[] = [];
  let buffer = 0;
  let bits = 0;
  for (const character of secret) {
    buffer = (buffer << 5) | alphabet.indexOf(character);
    bits += 5;
    if (bits >= 8) {
      bytes.push((buffer >>> (bits - 8)) & 255);
      bits -= 8;
      buffer &= (1 << bits) - 1;
    }
  }
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(date.getTime() / 30_000)));
  const digest = createHmac("sha1", Buffer.from(bytes)).update(counter).digest();
  const offset = digest[digest.length - 1]! & 15;
  return String((digest.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

function isolatedSource(): string {
  const uuid = randomUUID().replaceAll("-", "");
  return `2001:db8:${uuid.slice(0, 4)}:${uuid.slice(4, 8)}:${uuid.slice(8, 12)}:${uuid.slice(12, 16)}:${uuid.slice(16, 20)}:${uuid.slice(20, 24)}`;
}

async function requireStep(label: string, fn: () => Promise<unknown>): Promise<void> {
  try {
    await fn();
  } catch (error) {
    assert.fail(`integration stage ${label}: ${error instanceof Error ? error.name : "unknown error"}`);
  }
}

const recoveryRp = "portal.biel.dev.br";
const recoveryOrigin = "https://portal.biel.dev.br";
const sha256 = (value: Buffer | string) => createHash("sha256").update(value).digest();

// Real ECDSA P-256 COSE public key + WebAuthn CBOR and signed authenticatorData.
// No mocked verification, browser profile, production request or real email send.
function recoveryAuthenticator() {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const jwk = publicKey.export({ format: "jwk" });
  const cose = isoCBOR.encode(new Map<number, number | Uint8Array>([
    [1, 2], [3, -7], [-1, 1], [-2, Buffer.from(jwk.x!, "base64url")], [-3, Buffer.from(jwk.y!, "base64url")]
  ]));
  return { id: randomBytes(32).toString("base64url"), cose, privateKey };
}

type RecoverySigner = ReturnType<typeof recoveryAuthenticator>;

function signedRecoveryClientData(type: "webauthn.create" | "webauthn.get", challenge: string, origin = recoveryOrigin) {
  return Buffer.from(JSON.stringify({ type, challenge, origin, crossOrigin: false })).toString("base64url");
}

function signedRecoveryRegistration(signer: RecoverySigner, challenge: string): RegistrationResponseJSON {
  const credentialId = Buffer.from(signer.id, "base64url");
  const authenticatorData = Buffer.concat([
    sha256(recoveryRp), Buffer.from([0x45, 0, 0, 0, 0]), Buffer.alloc(16),
    Buffer.from([credentialId.length >> 8, credentialId.length & 255]), credentialId, Buffer.from(signer.cose)
  ]);
  const attestation = isoCBOR.encode(new Map<string, string | Map<string, never> | Uint8Array>([
    ["fmt", "none"], ["attStmt", new Map<string, never>()], ["authData", authenticatorData]
  ]));
  return {
    id: signer.id, rawId: signer.id, type: "public-key",
    response: {
      clientDataJSON: signedRecoveryClientData("webauthn.create", challenge),
      attestationObject: Buffer.from(attestation).toString("base64url"), transports: ["internal"]
    }, clientExtensionResults: {}, authenticatorAttachment: "platform"
  };
}

function signedRecoveryAssertion(signer: RecoverySigner, userId: string, challenge: string, overrides: { rpID?: string; origin?: string; flags?: number; counter?: number } = {}): AuthenticationResponseJSON {
  const authenticatorData = Buffer.concat([
    sha256(overrides.rpID ?? recoveryRp), Buffer.from([overrides.flags ?? 0x05]),
    Buffer.from([0, 0, 0, overrides.counter ?? 1])
  ]);
  const clientData = signedRecoveryClientData("webauthn.get", challenge, overrides.origin);
  const signed = Buffer.concat([authenticatorData, sha256(Buffer.from(clientData, "base64url"))]);
  return {
    id: signer.id, rawId: signer.id, type: "public-key",
    response: {
      authenticatorData: authenticatorData.toString("base64url"), clientDataJSON: clientData,
      signature: sign("sha256", signed, signer.privateKey).toString("base64url"),
      userHandle: Buffer.from(userId, "utf8").toString("base64url")
    }, clientExtensionResults: {}, authenticatorAttachment: "platform"
  };
}

async function enrollSignedRecoveryPasskey(owner: { id: string; password: string }) {
  const session = await prisma.session.create({
    data: { userId: owner.id, tokenHash: randomBytes(32).toString("hex"), expiresAt: new Date(Date.now() + 60_000) }
  });
  const browserToken = createPasskeyBrowserToken();
  const signer = recoveryAuthenticator();
  const options = await startPasskeyRegistration(owner.id, session.id, owner.password, browserToken, recoveryRp);
  await finishPasskeyRegistration(owner.id, session.id, browserToken, signedRecoveryRegistration(signer, options.challenge), "Recovery integration signer", recoveryRp);
  assert.equal(await prisma.passkeyCredential.count({ where: { userId: owner.id, credentialId: signer.id, rpID: recoveryRp, revokedAt: null } }), 1);
  return signer;
}

async function signAndVerifyRecoveryProof(request: { requestId: string; requestKey: string; browserToken: string }, signer: RecoverySigner, userId: string) {
  const options = await startRecoveryPasskeyAssertion(request.requestId, request.requestKey, request.browserToken, "USER", recoveryRp);
  const wrongRp = signedRecoveryAssertion(signer, userId, options.challenge, { rpID: "hub.biel.dev.br" });
  await assert.rejects(finishRecoveryPasskeyAssertion(request.requestId, request.requestKey, request.browserToken, wrongRp, "USER", recoveryRp),
    "genuinely signed assertion with wrong RP hash cannot satisfy recovery");
  const wrongOrigin = signedRecoveryAssertion(signer, userId, options.challenge, { origin: "https://hub.biel.dev.br" });
  await assert.rejects(finishRecoveryPasskeyAssertion(request.requestId, request.requestKey, request.browserToken, wrongOrigin, "USER", recoveryRp),
    "genuinely signed assertion with wrong clientData origin cannot satisfy recovery");
  const noUv = signedRecoveryAssertion(signer, userId, options.challenge, { flags: 0x01 });
  await assert.rejects(finishRecoveryPasskeyAssertion(request.requestId, request.requestKey, request.browserToken, noUv, "USER", recoveryRp),
    "signed but non-user-verified authenticatorData must be rejected");
  const signed = signedRecoveryAssertion(signer, userId, options.challenge);
  await assert.rejects(finishRecoveryPasskeyAssertion(request.requestId, request.requestKey, createPasskeyBrowserToken(), signed, "USER", recoveryRp),
    "a signed assertion cannot be stolen by another recovery browser capability");
  const challengeHash = sha256(options.challenge).toString("hex");
  assert.equal((await prisma.passkeyChallenge.findUniqueOrThrow({ where: { challengeHash } })).consumedAt, null,
    "wrong RP/origin/UV/browser must never consume a legitimate challenge");
  await finishRecoveryPasskeyAssertion(request.requestId, request.requestKey, request.browserToken, signed, "USER", recoveryRp);
  assert.ok((await prisma.passkeyChallenge.findUniqueOrThrow({ where: { challengeHash } })).consumedAt,
    "valid recovery ceremony must consume exactly its own challenge");
  await assert.rejects(finishRecoveryPasskeyAssertion(request.requestId, request.requestKey, request.browserToken, signed, "USER", recoveryRp),
    "cryptographically valid response cannot replay a consumed recovery ceremony");
  assert.ok((await prisma.accountRecoveryRequest.findUniqueOrThrow({ where: { id: request.requestId } })).recoveryPasskeyVerifiedAt);
}

async function assertSingleResetWinner(request: { requestId: string; requestKey: string; browserToken: string }, owner: { id: string }, label: string) {
  const candidates = [`${label}-new-password-first-2026`, `${label}-new-password-second-2026`];
  const results = await Promise.allSettled(candidates.map(password =>
    consumeApprovedAccountRecovery(request.requestId, request.requestKey, password, new Date(), "USER", request.browserToken)));
  assert.equal(results.filter(result => result.status === "fulfilled").length, 1, "only one concurrent reset may win");
  assert.equal(results.filter(result => result.status === "rejected").length, 1, "the duplicate reset must fail closed");
  assert.equal((await prisma.accountRecoveryRequest.findUniqueOrThrow({ where: { id: request.requestId } })).status, "CONSUMED");
  const saved = await prisma.user.findUniqueOrThrow({ where: { id: owner.id }, select: { passwordHash: true } });
  assert.equal((await Promise.all(candidates.map(password => verifyPassword(saved.passwordHash ?? "", password)))).filter(Boolean).length, 1);
}

for (const secondProof of ["EMAIL", "TOTP", "RECOVERY_CODE"] as const) {
  test(`real PostgreSQL: legacy non-discoverable USER passkey IDs require independent ${secondProof} proof`, integrationOptions, async (t) => {
    const previous = process.env.VIRKI_PASSKEYS_ENABLED;
    process.env.VIRKI_PASSKEYS_ENABLED = "true";
    t.after(() => { if (previous === undefined) delete process.env.VIRKI_PASSKEYS_ENABLED; else process.env.VIRKI_PASSKEYS_ENABLED = previous; });

    const owner = await createTestUser({ label: `recovery-nondiscoverable-${secondProof.toLowerCase()}` });
    const signer = await enrollSignedRecoveryPasskey(owner);
    let totpSecret: string | undefined;
    if (secondProof === "TOTP") {
      const enrollment = await startTotpEnrollment(owner.id, owner.email);
      totpSecret = enrollment.secret;
      const previousWindow = new Date(Date.now() - 30_000);
      await confirmTotpEnrollment(owner.id, totpAt(totpSecret, previousWindow), previousWindow);
    }
    const recoveryCode = secondProof === "RECOVERY_CODE" ? randomBytes(9).toString("hex").toUpperCase() : null;
    if (recoveryCode) await prisma.recoveryCode.create({ data: { userId: owner.id, codeHash: hashRecoveryCode(recoveryCode) } });
    const policy = { proofs: ["PASSKEY" as const, secondProof], adminReview: false };
    const request = await startMultiMethodRecovery(owner.email, "USER", policy, "pt-BR", new Date(), isolatedSource());
    const synthetic = await startMultiMethodRecovery(uniqueEmail("recovery-unknown-passkey"), "USER", policy, "pt-BR", new Date(), isolatedSource());
    assert.equal((await startRecoveryPasskeyAssertion(request.requestId, request.requestKey, request.browserToken, "USER", recoveryRp)).allowCredentials, undefined,
      "real pending recovery must not enumerate keys before another factor is verified");
    assert.equal((await startRecoveryPasskeyAssertion(synthetic.requestId, synthetic.requestKey, synthetic.browserToken, "USER", recoveryRp)).allowCredentials, undefined,
      "synthetic recovery must never expose account-selected credential IDs");

    if (secondProof === "EMAIL") {
      const code = (await queuedEmails(owner.email)).filter(message => message.kind === "ACCOUNT_RECOVERY").at(-1)?.code;
      assert.match(code ?? "", /^\d{6}$/u);
      await verifyMultiMethodRecoveryEmail(request.requestId, request.requestKey, request.browserToken, code!, "USER");
    } else if (secondProof === "TOTP") {
      await verifyMultiMethodRecoveryTotp(request.requestId, request.requestKey, request.browserToken, totpAt(totpSecret!), "USER");
    } else {
      await verifyMultiMethodRecoveryCode(request.requestId, request.requestKey, request.browserToken, recoveryCode!, "USER");
    }
    const options = await startRecoveryPasskeyAssertion(request.requestId, request.requestKey, request.browserToken, "USER", recoveryRp);
    assert.deepEqual(options.allowCredentials?.map(credential => credential.id), [signer.id],
      "only after independent owner proof may legacy non-discoverable passkey IDs be selected");
    assert.equal((await startRecoveryPasskeyAssertion(request.requestId, request.requestKey, createPasskeyBrowserToken(), "USER", recoveryRp)).allowCredentials, undefined,
      "another browser capability must not enumerate even after the owner verified a factor");
    const signed = signedRecoveryAssertion(signer, owner.id, options.challenge);
    await finishRecoveryPasskeyAssertion(request.requestId, request.requestKey, request.browserToken, signed, "USER", recoveryRp);
    await assert.rejects(finishRecoveryPasskeyAssertion(request.requestId, request.requestKey, request.browserToken, signed, "USER", recoveryRp),
      "the selected legacy passkey assertion must remain one-use");
    assert.equal((await prisma.accountRecoveryRequest.findUniqueOrThrow({ where: { id: request.requestId } })).status, "APPROVED");
  });
}

test("real PostgreSQL: signed PASSKEY + independent EMAIL proof gates one-winner USER reset", integrationOptions, async (t) => {
  const previous = process.env.VIRKI_PASSKEYS_ENABLED;
  process.env.VIRKI_PASSKEYS_ENABLED = "true";
  t.after(() => { if (previous === undefined) delete process.env.VIRKI_PASSKEYS_ENABLED; else process.env.VIRKI_PASSKEYS_ENABLED = previous; });

  const owner = await createTestUser({ label: "multimethod-signed-passkey-email" });
  const signer = await enrollSignedRecoveryPasskey(owner);
  const selected = { proofs: ["PASSKEY" as const, "EMAIL" as const], adminReview: false };
  const request = await startMultiMethodRecovery(owner.email, "USER", selected, "pt-BR", new Date(), isolatedSource());
  assert.equal(await prisma.accountRecoveryRequest.count({ where: { id: request.requestId, userId: owner.id } }), 1);
  await signAndVerifyRecoveryProof(request, signer, owner.id);

  const passkeyOnly = await getMultiMethodRecoveryState(request.requestId, request.requestKey, request.browserToken, "USER", selected);
  assert.equal(passkeyOnly.passkeyVerified, true);
  assert.equal(passkeyOnly.emailVerified, false);
  assert.equal(passkeyOnly.status, "PENDING", "a verified passkey is insufficient without independent email proof");
  await assert.rejects(consumeApprovedAccountRecovery(request.requestId, request.requestKey, "passkey-alone-never-approves", new Date(), "USER", request.browserToken));

  const emailCode = (await queuedEmails(owner.email)).filter(message => message.kind === "ACCOUNT_RECOVERY").at(-1)?.code;
  assert.match(emailCode ?? "", /^\d{6}$/u, "second proof must come from the test-only outbox");
  await assert.rejects(verifyMultiMethodRecoveryEmail(request.requestId, request.requestKey, createPasskeyBrowserToken(), emailCode!, "USER"));
  await verifyMultiMethodRecoveryEmail(request.requestId, request.requestKey, request.browserToken, emailCode!, "USER");
  const approved = await getMultiMethodRecoveryState(request.requestId, request.requestKey, request.browserToken, "USER", selected);
  assert.equal(approved.status, "APPROVED");
  assert.equal(approved.emailVerified, true);
  await assertSingleResetWinner(request, owner, "signed-passkey-email");
  assert.equal(await prisma.passkeyCredential.count({ where: { userId: owner.id, revokedAt: null } }), 0,
    "reset invalidates the previously signed recovery passkey");
});

test("real PostgreSQL: signed PASSKEY + independent TOTP requires new mailbox and one-winner USER reset", integrationOptions, async (t) => {
  const previous = process.env.VIRKI_PASSKEYS_ENABLED;
  process.env.VIRKI_PASSKEYS_ENABLED = "true";
  t.after(() => { if (previous === undefined) delete process.env.VIRKI_PASSKEYS_ENABLED; else process.env.VIRKI_PASSKEYS_ENABLED = previous; });

  const owner = await createTestUser({ label: "multimethod-signed-passkey-totp" });
  const signer = await enrollSignedRecoveryPasskey(owner);
  const enrollment = await startTotpEnrollment(owner.id, owner.email);
  const previousWindow = new Date(Date.now() - 30_000);
  await confirmTotpEnrollment(owner.id, totpAt(enrollment.secret, previousWindow), previousWindow);
  const selected = { proofs: ["PASSKEY" as const, "TOTP" as const], adminReview: false };
  const request = await startMultiMethodRecovery(owner.email, "USER", selected, "pt-BR", new Date(), isolatedSource());
  assert.equal(await prisma.accountRecoveryRequest.count({ where: { id: request.requestId, userId: owner.id } }), 1);
  await signAndVerifyRecoveryProof(request, signer, owner.id);

  const passkeyOnly = await getMultiMethodRecoveryState(request.requestId, request.requestKey, request.browserToken, "USER", selected);
  assert.equal(passkeyOnly.passkeyVerified, true);
  assert.equal(passkeyOnly.totpVerified, false);
  assert.equal(passkeyOnly.status, "PENDING");
  await assert.rejects(consumeApprovedAccountRecovery(request.requestId, request.requestKey, "passkey-without-totp-denied", new Date(), "USER", request.browserToken));

  await assert.rejects(verifyMultiMethodRecoveryTotp(request.requestId, request.requestKey, createPasskeyBrowserToken(), totpAt(enrollment.secret), "USER"),
    "valid TOTP from another browser capability cannot complete recovery");
  const totpAccountLimiterHash = createRateLimitIdentifierHash(`account-recovery-totp-user:${owner.id}`);
  assert.equal(await prisma.loginRateLimit.findUnique({ where: { identifierHash: totpAccountLimiterHash } }), null,
    "another browser must not spend the account's five TOTP verification attempts");
  const totpLimiterHash = createRateLimitIdentifierHash(`account-recovery-totp:${request.requestId}`);
  assert.equal(await prisma.loginRateLimit.findUnique({ where: { identifierHash: totpLimiterHash } }), null,
    "another browser must not spend the owner's five TOTP verification attempts");
  const wrongTotp = totpAt(enrollment.secret) === "000000" ? "999999" : "000000";
  await assert.rejects(verifyMultiMethodRecoveryTotp(request.requestId, request.requestKey, request.browserToken, wrongTotp, "USER"));
  assert.equal((await prisma.loginRateLimit.findUniqueOrThrow({ where: { identifierHash: totpLimiterHash } })).attempts, 1,
    "a wrong code from the valid browser still spends an attempt");
  await verifyMultiMethodRecoveryTotp(request.requestId, request.requestKey, request.browserToken, totpAt(enrollment.secret), "USER");
  const approved = await getMultiMethodRecoveryState(request.requestId, request.requestKey, request.browserToken, "USER", selected);
  assert.equal(approved.status, "APPROVED");
  assert.equal(approved.totpVerified, true);
  assert.equal(approved.newMailboxRequired, true);
  await assert.rejects(consumeApprovedAccountRecovery(request.requestId, request.requestKey, "two-proofs-still-require-new-mail", new Date(), "USER", request.browserToken));

  const replacement = uniqueEmail("multimethod-signed-passkey-totp-new-mail");
  const replacementStartSubject = createRateLimitIdentifierHash(`recovery-new-mail-start-subject:${hashEmailAddress(replacement)}`);
  await assert.rejects(startRecoveryNewMailbox(request.requestId, request.requestKey, createPasskeyBrowserToken(), "USER", replacement));
  assert.equal(await prisma.loginRateLimit.findUnique({ where: { identifierHash: replacementStartSubject } }), null,
    "invalid browser cannot spend the replacement recipient's shared delivery budget");
  await startRecoveryNewMailbox(request.requestId, request.requestKey, request.browserToken, "USER", replacement);
  assert.equal((await prisma.loginRateLimit.findUniqueOrThrow({ where: { identifierHash: replacementStartSubject } })).attempts, 1);
  const mailboxCode = (await queuedEmails(replacement)).filter(message => message.kind === "RECOVERY_EMAIL_REBIND").at(-1)?.code;
  assert.match(mailboxCode ?? "", /^\d{6}$/u);
  const replacementVerifySubject = createRateLimitIdentifierHash(`recovery-new-mail-verify-subject:${hashRecoveryRequestKey(request.requestKey)}`);
  await assert.rejects(verifyRecoveryNewMailbox(request.requestId, request.requestKey, createPasskeyBrowserToken(), "USER", mailboxCode!));
  assert.equal(await prisma.loginRateLimit.findUnique({ where: { identifierHash: replacementVerifySubject } }), null,
    "invalid browser cannot spend replacement OTP attempts");
  const wrongMailboxCode = mailboxCode === "000000" ? "999999" : "000000";
  await assert.rejects(verifyRecoveryNewMailbox(request.requestId, request.requestKey, request.browserToken, "USER", wrongMailboxCode));
  assert.equal((await prisma.loginRateLimit.findUniqueOrThrow({ where: { identifierHash: replacementVerifySubject } })).attempts, 1,
    "a wrong new-mail OTP from the bound browser still spends an attempt");
  await verifyRecoveryNewMailbox(request.requestId, request.requestKey, request.browserToken, "USER", mailboxCode!);
  await assertSingleResetWinner(request, owner, "signed-passkey-totp");
  const stored = await prisma.user.findUniqueOrThrow({ where: { id: owner.id }, select: { emailNormalized: true, secondFactorMethod: true } });
  assert.equal(stored.emailNormalized, owner.email, "verified replacement waits through the configured cancellation hold");
  assert.equal(stored.secondFactorMethod, "EMAIL");
  const pendingEmailChange = await prisma.recoveryEmailChange.findFirst({ where: { userId: owner.id, cancelledAt: null, finalizedAt: null } });
  assert.equal(pendingEmailChange?.newEmail, replacement);
  assert.ok(pendingEmailChange?.holdUntil && pendingEmailChange.holdUntil > new Date());
  assert.equal((await prisma.totpFactor.findUniqueOrThrow({ where: { userId: owner.id } })).status, "REVOKED");
  assert.equal(await prisma.passkeyCredential.count({ where: { userId: owner.id, revokedAt: null } }), 0);
});

test("real PostgreSQL: revoked TOTP cannot approve recovery or expire a viable sibling", integrationOptions, async () => {
  const secret = createTotpSecret();
  const owner = await createTestUser({ label: "recovery-revoked-before-second-proof", totpSecret: secret });
  const selected = { proofs: ["EMAIL" as const, "TOTP" as const], adminReview: false };
  const first = await startMultiMethodRecovery(owner.email, "USER", selected, "pt-BR", new Date(), isolatedSource());
  assert.equal(await prisma.accountRecoveryRequest.count({ where: { id: first.requestId } }), 1);
  const later = new Date(Date.now() + 61_000);
  const sibling = await startMultiMethodRecovery(owner.email, "USER", selected, "pt-BR", later, isolatedSource());
  assert.equal(await prisma.accountRecoveryRequest.count({ where: { id: sibling.requestId } }), 1);
  await verifyMultiMethodRecoveryTotp(first.requestId, first.requestKey, first.browserToken, totpAt(secret), "USER");
  await prisma.totpFactor.update({ where: { userId: owner.id }, data: { status: "REVOKED" } });
  const firstCode = (await queuedEmails(owner.email)).filter(message => message.kind === "ACCOUNT_RECOVERY")[0]?.code;
  assert.match(firstCode ?? "", /^\d{6}$/u);
  await assert.rejects(verifyMultiMethodRecoveryEmail(first.requestId, first.requestKey, first.browserToken, firstCode!, "USER"),
    "a revoked prior factor cannot be elevated into an approved recovery");
  const [stale, viable] = await Promise.all([
    prisma.accountRecoveryRequest.findUniqueOrThrow({ where: { id: first.requestId } }),
    prisma.accountRecoveryRequest.findUniqueOrThrow({ where: { id: sibling.requestId } })
  ]);
  assert.equal(stale.status, "PENDING");
  assert.equal(stale.emailVerifiedAt, null, "failed approval must roll back the final email proof");
  assert.equal(viable.status, "PENDING", "failed approval must preserve independent pending recovery");
});

test("real PostgreSQL: TOTP recovery quota persists per account across requests and isolates accounts", integrationOptions, async () => {
  const secret = createTotpSecret();
  const otherSecret = createTotpSecret();
  const owner = await createTestUser({ label: "recovery-totp-account-quota", totpSecret: secret });
  const otherOwner = await createTestUser({ label: "recovery-totp-account-quota-other", totpSecret: otherSecret });
  const selected = { proofs: ["EMAIL" as const, "TOTP" as const], adminReview: false };
  const now = new Date();
  const first = await startMultiMethodRecovery(owner.email, "USER", selected, "pt-BR", now, isolatedSource());
  const sibling = await startMultiMethodRecovery(owner.email, "USER", selected, "pt-BR", new Date(now.getTime() + 61_000), isolatedSource());
  const separate = await startMultiMethodRecovery(otherOwner.email, "USER", selected, "pt-BR", now, isolatedSource());
  const ownerLimitHash = createRateLimitIdentifierHash(`account-recovery-totp-user:${owner.id}`);
  const otherLimitHash = createRateLimitIdentifierHash(`account-recovery-totp-user:${otherOwner.id}`);
  const firstRequestLimitHash = createRateLimitIdentifierHash(`account-recovery-totp:${first.requestId}`);
  const siblingRequestLimitHash = createRateLimitIdentifierHash(`account-recovery-totp:${sibling.requestId}`);
  const windowStartedAt = new Date();
  await prisma.loginRateLimit.create({ data: {
    identifierHash: ownerLimitHash,
    attempts: 19,
    windowStartedAt,
    blockedUntil: null,
    expiresAt: new Date(windowStartedAt.getTime() + 24 * 60 * 60 * 1000)
  } });

  const wrongTotp = totpAt(secret) === "000000" ? "999999" : "000000";
  await assert.rejects(verifyMultiMethodRecoveryTotp(first.requestId, first.requestKey, first.browserToken, wrongTotp, "USER"));
  await assert.rejects(verifyMultiMethodRecoveryTotp(sibling.requestId, sibling.requestKey, sibling.browserToken, totpAt(secret), "USER"),
    "a different request must share the exhausted account TOTP quota");
  assert.equal((await prisma.loginRateLimit.findUniqueOrThrow({ where: { identifierHash: ownerLimitHash } })).attempts, 20);
  assert.equal((await prisma.loginRateLimit.findUniqueOrThrow({ where: { identifierHash: firstRequestLimitHash } })).attempts, 1);
  assert.equal((await prisma.loginRateLimit.findUniqueOrThrow({ where: { identifierHash: siblingRequestLimitHash } })).attempts, 1);
  assert.equal(await prisma.loginRateLimit.findUnique({ where: { identifierHash: otherLimitHash } }), null);
  assert.equal((await prisma.accountRecoveryRequest.findUniqueOrThrow({ where: { id: sibling.requestId } })).recoveryTotpVerifiedAt, null);

  await verifyMultiMethodRecoveryTotp(separate.requestId, separate.requestKey, separate.browserToken, totpAt(otherSecret), "USER");
  assert.equal((await prisma.loginRateLimit.findUniqueOrThrow({ where: { identifierHash: otherLimitHash } })).attempts, 1);
});

test("real PostgreSQL: EMAIL plus TOTP requires both proofs, then concurrent reset has one winner", integrationOptions, async () => {
  const secret = createTotpSecret();
  const owner = await createTestUser({ label: "multimethod-email-totp", totpSecret: secret });
  const policy = { proofs: ["EMAIL", "TOTP"] as const, adminReview: false };
  const selected = { proofs: [...policy.proofs], adminReview: false };
  const now = new Date();
  const real = await startMultiMethodRecovery(owner.email, "USER", selected, "pt-BR", now, isolatedSource());
  const synthetic = await startMultiMethodRecovery(uniqueEmail("absent-multimethod"), "USER", selected, "pt-BR", now, isolatedSource());
  assert.match(real.requestId, /^[A-Za-z0-9_-]{43}$/u);
  assert.match(synthetic.requestId, /^[A-Za-z0-9_-]{43}$/u);
  assert.equal(real.requestId.length, synthetic.requestId.length);
  assert.deepEqual(await getMultiMethodRecoveryState(real.requestId, real.requestKey, real.browserToken, "USER", selected),
    await getMultiMethodRecoveryState(synthetic.requestId, synthetic.requestKey, synthetic.browserToken, "USER", selected),
    "GET cannot enumerate a real unverified request");
  assert.equal(await prisma.accountRecoveryRequest.count({ where: { id: synthetic.requestId } }), 0);

  const emailCode = (await queuedEmails(owner.email)).filter((message) => message.kind === "ACCOUNT_RECOVERY").at(-1)?.code;
  assert.match(emailCode ?? "", /^\d{6}$/u);
  await assert.rejects(verifyMultiMethodRecoveryEmail(real.requestId, real.requestKey, synthetic.browserToken, emailCode!, "USER"));
  await verifyMultiMethodRecoveryEmail(real.requestId, real.requestKey, real.browserToken, emailCode!, "USER");
  const beforeTotp = await getMultiMethodRecoveryState(real.requestId, real.requestKey, real.browserToken, "USER", selected);
  assert.equal(beforeTotp.emailVerified, true);
  assert.equal(beforeTotp.totpVerified, false);
  assert.equal(beforeTotp.status, "PENDING");
  await assert.rejects(consumeApprovedAccountRecovery(real.requestId, real.requestKey, "cannot-reset-after-email-alone", new Date(), "USER", real.browserToken));
  await verifyMultiMethodRecoveryTotp(real.requestId, real.requestKey, real.browserToken, totpAt(secret), "USER");
  assert.equal((await getMultiMethodRecoveryState(real.requestId, real.requestKey, real.browserToken, "USER", selected)).status, "APPROVED");

  const candidates = ["strong-multimethod-reset-pass-a", "strong-multimethod-reset-pass-b"];
  const results = await Promise.allSettled(candidates.map((password) =>
    consumeApprovedAccountRecovery(real.requestId, real.requestKey, password, new Date(), "USER", real.browserToken)));
  assert.equal(results.filter((result) => result.status === "fulfilled").length, 1);
  assert.equal(results.filter((result) => result.status === "rejected").length, 1);
  assert.equal((await prisma.accountRecoveryRequest.findUniqueOrThrow({ where: { id: real.requestId } })).status, "CONSUMED");
  const user = await prisma.user.findUniqueOrThrow({ where: { id: owner.id }, select: { passwordHash: true, secondFactorMethod: true } });
  assert.equal((await Promise.all(candidates.map((password) => verifyPassword(user.passwordHash ?? "", password)))).filter(Boolean).length, 1);
  assert.equal(user.secondFactorMethod, "EMAIL");
  assert.equal((await prisma.totpFactor.findUniqueOrThrow({ where: { userId: owner.id } })).status, "REVOKED");
});

test("real PostgreSQL: an existing TOTP+EMAIL browser may resume only its own live partially-proven recovery", integrationOptions, async () => {
  const secret = createTotpSecret();
  const owner = await createTestUser({ label: "multimethod-same-browser-resume", totpSecret: secret });
  const policy = { proofs: ["EMAIL" as const, "TOTP" as const], adminReview: false };
  const original = await startMultiMethodRecovery(owner.email, "USER", policy, "pt-BR", new Date(), isolatedSource());
  assert.equal(await prisma.accountRecoveryRequest.count({ where: { id: original.requestId, userId: owner.id } }), 1);
  assert.equal(await canRetainMultiMethodRecoveryBrowser(original, "USER", policy), false,
    "anonymous pre-proof recovery cannot be retained as proof of identity");
  await verifyMultiMethodRecoveryTotp(original.requestId, original.requestKey, original.browserToken, totpAt(secret), "USER");
  const partial = await prisma.accountRecoveryRequest.findUniqueOrThrow({ where: { id: original.requestId } });
  assert.equal(partial.status, "PENDING");
  assert.ok(partial.recoveryTotpVerifiedAt);
  assert.equal(partial.emailVerifiedAt, null);
  const retry = await startMultiMethodRecovery(owner.email, "USER", policy, "pt-BR", new Date(), isolatedSource());
  assert.notEqual(retry.requestId, original.requestId, "backend retry is non-authorizing synthetic state");
  assert.equal(await prisma.accountRecoveryRequest.count({ where: { userId: owner.id } }), 1,
    "retry may not mint a sibling request");
  assert.equal(await canRetainMultiMethodRecoveryBrowser(original, "USER", policy), true);
  assert.equal(await canRetainMultiMethodRecoveryBrowser(retry, "USER", policy), false);
  assert.equal(await canRetainMultiMethodRecoveryBrowser({ ...original, requestKey: retry.requestKey }, "USER", policy), false);
  assert.equal(await canRetainMultiMethodRecoveryBrowser({ ...original, browserToken: retry.browserToken }, "USER", policy), false);
  assert.equal(await canRetainMultiMethodRecoveryBrowser(original, "ADMIN", policy), false);
  assert.equal(await canRetainMultiMethodRecoveryBrowser(original, "USER", { proofs: ["EMAIL", "PASSKEY"], adminReview: false }), false);
  const code = (await queuedEmails(owner.email)).filter(message => message.kind === "ACCOUNT_RECOVERY").at(-1)?.code;
  assert.match(code ?? "", /^\d{6}$/u);
  await verifyMultiMethodRecoveryEmail(original.requestId, original.requestKey, original.browserToken, code!, "USER");
  assert.equal(await canRetainMultiMethodRecoveryBrowser(original, "USER", policy), true,
    "fully approved unconsumed same-browser request remains usable");
  await prisma.totpFactor.update({ where: { userId: owner.id }, data: { status: "REVOKED" } });
  assert.equal(await canRetainMultiMethodRecoveryBrowser(original, "USER", policy), false,
    "proof revoked after verification is no longer live");
  await prisma.totpFactor.update({ where: { userId: owner.id }, data: { status: "ACTIVE" } });
  await consumeApprovedAccountRecovery(original.requestId, original.requestKey, "recovered-password-change-v1", new Date(), "USER", original.browserToken);
  assert.equal(await canRetainMultiMethodRecoveryBrowser(original, "USER", policy), false,
    "consumed recovery never resumes");
});

test("real PostgreSQL: independent ADMIN review plus TOTP requires verified replacement inbox before reset", integrationOptions, async () => {
  const secret = createTotpSecret();
  const owner = await createTestUser({ role: "ADMIN", label: "multimethod-admin-owner", totpSecret: secret });
  const reviewer = await createTestUser({ role: "ADMIN", label: "multimethod-admin-reviewer" });
  const { sessionId } = await seedAdminSessionWithElevation(reviewer.id, "ACCOUNT_STATE_CHANGE");
  const separateAdminPassword = "independent-administrator-privileged-secret";
  await prisma.administrativeCredential.create({ data: { userId: owner.id, passwordHash: await hashPassword(separateAdminPassword), status: "ACTIVE" } });
  const selected = { proofs: ["TOTP" as const], adminReview: true };
  const request = await startMultiMethodRecovery(owner.email, "ADMIN", selected, "pt-BR", new Date(), isolatedSource(), "Perdi acesso ao email");
  assert.equal(await prisma.accountRecoveryRequest.count({ where: { id: request.requestId } }), 1);
  await assert.rejects(approveAccountRecovery({ id: reviewer.id, role: "ADMIN" }, sessionId, request.requestId));
  await requireStep("ADMIN TOTP proof", () => verifyMultiMethodRecoveryTotp(request.requestId, request.requestKey, request.browserToken, totpAt(secret), "ADMIN"));
  assert.equal((await getMultiMethodRecoveryState(request.requestId, request.requestKey, request.browserToken, "ADMIN", selected)).status, "PENDING");
  await requireStep("independent ADMIN approval", () => approveAccountRecovery({ id: reviewer.id, role: "ADMIN" }, sessionId, request.requestId));
  await assert.rejects(consumeApprovedAccountRecovery(request.requestId, request.requestKey, "new-normal-admin-password-for-review", new Date(), "ADMIN", request.browserToken));
  const replacement = uniqueEmail("multimethod-admin-replacement");
  await requireStep("new mailbox challenge", () => startRecoveryNewMailbox(request.requestId, request.requestKey, request.browserToken, "ADMIN", replacement));
  const mailboxCode = (await queuedEmails(replacement)).filter((message) => message.kind === "RECOVERY_EMAIL_REBIND").at(-1)?.code;
  assert.match(mailboxCode ?? "", /^\d{6}$/u);
  await assert.rejects(verifyRecoveryNewMailbox(request.requestId, request.requestKey, request.browserToken, "ADMIN", "000000"));
  await requireStep("new mailbox proof", () => verifyRecoveryNewMailbox(request.requestId, request.requestKey, request.browserToken, "ADMIN", mailboxCode!));
  await requireStep("admin normal credential reset", () => consumeApprovedAccountRecovery(request.requestId, request.requestKey, "new-normal-admin-password-for-review", new Date(), "ADMIN", request.browserToken));

  const stored = await prisma.user.findUniqueOrThrow({ where: { id: owner.id }, select: { email: true, emailNormalized: true, emailVerifiedAt: true, passwordHash: true, secondFactorMethod: true } });
  assert.equal(stored.email, owner.email);
  assert.equal(stored.emailNormalized, owner.email);
  assert.ok(stored.emailVerifiedAt);
  assert.equal(await verifyPassword(stored.passwordHash ?? "", "new-normal-admin-password-for-review"), true);
  assert.equal(stored.secondFactorMethod, "EMAIL");
  assert.equal((await prisma.totpFactor.findUniqueOrThrow({ where: { userId: owner.id } })).status, "REVOKED");
  const administrative = await prisma.administrativeCredential.findUniqueOrThrow({ where: { userId: owner.id }, select: { passwordHash: true } });
  assert.equal(await verifyPassword(administrative.passwordHash, separateAdminPassword), true);
  const cancellationNotice = (await queuedEmails(owner.email)).filter(message => message.kind === "RECOVERY_EMAIL_CHANGE_CANCEL").at(-1);
  assert.ok(cancellationNotice?.actionUrl, "the original mailbox receives a cancellation link during the configured hold");
  const pendingEmailChange = await prisma.recoveryEmailChange.findFirst({ where: { userId: owner.id, cancelledAt: null, finalizedAt: null } });
  assert.equal(pendingEmailChange?.newEmail, replacement);
  assert.ok(pendingEmailChange?.holdUntil && pendingEmailChange.holdUntil > new Date());
});

test("real PostgreSQL: reviewer demotion invalidates prior approval before reset", integrationOptions, async () => {
  const secret = createTotpSecret();
  const owner = await createTestUser({ totpSecret: secret, label: "multimethod-demoted-owner" });
  const reviewer = await createTestUser({ role: "ADMIN", label: "multimethod-demoted-reviewer" });
  const { sessionId } = await seedAdminSessionWithElevation(reviewer.id, "ACCOUNT_STATE_CHANGE");
  const selected = { proofs: ["TOTP" as const], adminReview: true };
  const request = await startMultiMethodRecovery(owner.email, "USER", selected, "pt-BR", new Date(), isolatedSource());
  await verifyMultiMethodRecoveryTotp(request.requestId, request.requestKey, request.browserToken, totpAt(secret), "USER");
  await approveAccountRecovery({ id: reviewer.id, role: "ADMIN" }, sessionId, request.requestId);
  const replacement = uniqueEmail("multimethod-demoted-replacement");
  await startRecoveryNewMailbox(request.requestId, request.requestKey, request.browserToken, "USER", replacement);
  const replacementCode = (await queuedEmails(replacement)).filter((message) => message.kind === "RECOVERY_EMAIL_REBIND").at(-1)?.code;
  assert.match(replacementCode ?? "", /^\d{6}$/u);
  await verifyRecoveryNewMailbox(request.requestId, request.requestKey, request.browserToken, "USER", replacementCode!);
  await prisma.user.update({ where: { id: reviewer.id }, data: { role: "USER" } });
  await assert.rejects(consumeApprovedAccountRecovery(request.requestId, request.requestKey, "demoted-admin-must-not-authorize", new Date(), "USER", request.browserToken));
  assert.equal((await prisma.accountRecoveryRequest.findUniqueOrThrow({ where: { id: request.requestId } })).status, "APPROVED");
  assert.equal(await verifyPassword((await prisma.user.findUniqueOrThrow({ where: { id: owner.id } })).passwordHash ?? "", "demoted-admin-must-not-authorize"), false);
});

test("real PostgreSQL: verified old EMAIL alone cannot starve concurrent PASSKEY+TOTP recovery", integrationOptions, async (t) => {
  const previous = process.env.VIRKI_PASSKEYS_ENABLED;
  process.env.VIRKI_PASSKEYS_ENABLED = "true";
  t.after(() => { if (previous === undefined) delete process.env.VIRKI_PASSKEYS_ENABLED; else process.env.VIRKI_PASSKEYS_ENABLED = previous; });

  const owner = await createTestUser({ label: "mailbox-partial-user" });
  const signer = await enrollSignedRecoveryPasskey(owner);
  const enrolled = await startTotpEnrollment(owner.id, owner.email);
  const totpSecret = enrolled.secret;
  const previousStep = new Date(Date.now() - 30_000);
  await confirmTotpEnrollment(owner.id, totpAt(totpSecret, previousStep), previousStep);
  const attackerPolicy = { proofs: ["EMAIL" as const, "TOTP" as const], adminReview: false };
  const attacker = await startMultiMethodRecovery(owner.email, "USER", attackerPolicy, "pt-BR", new Date(), isolatedSource());
  const attackerCode = (await queuedEmails(owner.email)).filter(message => message.kind === "ACCOUNT_RECOVERY").at(-1)?.code;
  assert.match(attackerCode ?? "", /^\d{6}$/u);
  await verifyMultiMethodRecoveryEmail(attacker.requestId, attacker.requestKey, attacker.browserToken, attackerCode!, "USER");
  assert.deepEqual((await prisma.accountRecoveryRequest.findUniqueOrThrow({ where: { id: attacker.requestId }, select: { status: true, emailVerifiedAt: true, recoveryTotpVerifiedAt: true } })).status, "PENDING");
  // The ordinary sixty-second initiation cooldown has elapsed, but the
  // old-mailbox-only partial proof remains live for the entire thirty minutes.
  await prisma.accountRecoveryRequest.update({ where: { id: attacker.requestId }, data: { createdAt: new Date(Date.now() - 61_000) } });

  const ownerPolicy = { proofs: ["PASSKEY" as const, "TOTP" as const], adminReview: false };
  const attempted = await Promise.allSettled([
    startMultiMethodRecovery(owner.email, "USER", ownerPolicy, "pt-BR", new Date(), isolatedSource()),
    startMultiMethodRecovery(owner.email, "USER", ownerPolicy, "pt-BR", new Date(), isolatedSource())
  ]);
  const candidates = attempted.filter((result): result is PromiseFulfilledResult<Awaited<ReturnType<typeof startMultiMethodRecovery>>> => result.status === "fulfilled");
  assert.ok(candidates.length >= 1, "at least one contender must finish a real initiation");
  const rows = await prisma.accountRecoveryRequest.findMany({ where: { userId: owner.id }, select: { id: true, status: true } });
  assert.equal(rows.length, 2, "old EMAIL partial may not block a fresh owner recovery, while concurrent starts admit only one");
  const accepted = candidates.map(result => result.value).find(candidate => rows.some(row => row.id === candidate.requestId));
  assert.ok(accepted, "one real browser-bound owner request must be persisted");
  await assert.rejects(consumeApprovedAccountRecovery(attacker.requestId, attacker.requestKey, "attacker-email-alone-must-not-reset", new Date(), "USER", attacker.browserToken));

  await verifyMultiMethodRecoveryTotp(accepted.requestId, accepted.requestKey, accepted.browserToken, totpAt(totpSecret), "USER");
  await signAndVerifyRecoveryProof(accepted, signer, owner.id);
  assert.equal((await prisma.accountRecoveryRequest.findUniqueOrThrow({ where: { id: accepted.requestId } })).status, "APPROVED");
  assert.equal((await prisma.accountRecoveryRequest.findUniqueOrThrow({ where: { id: attacker.requestId } })).status, "EXPIRED",
    "completed strong owner proof must expire the attacker's partial email recovery");
  await assert.rejects(verifyMultiMethodRecoveryTotp(attacker.requestId, attacker.requestKey, attacker.browserToken, totpAt(totpSecret), "USER"),
    "superseded old-mailbox recovery cannot resume with a stolen second factor");
});

test("real PostgreSQL: signed PASSKEY proof survives legacy EMAIL verification attempts and empty-proof starts", integrationOptions, async (t) => {
  const previous = process.env.VIRKI_PASSKEYS_ENABLED;
  process.env.VIRKI_PASSKEYS_ENABLED = "true";
  t.after(() => { if (previous === undefined) delete process.env.VIRKI_PASSKEYS_ENABLED; else process.env.VIRKI_PASSKEYS_ENABLED = previous; });

  const owner = await createTestUser({ label: "legacy-crossflow-signed-passkey" });
  const signer = await enrollSignedRecoveryPasskey(owner);
  const enrollment = await startTotpEnrollment(owner.id, owner.email);
  const previousWindow = new Date(Date.now() - 30_000);
  await confirmTotpEnrollment(owner.id, totpAt(enrollment.secret, previousWindow), previousWindow);
  const legacyKey = randomBytes(24).toString("base64url");
  const legacyCode = generateNumericCode();
  const legacy = await prisma.accountRecoveryRequest.create({ data: {
    userId: owner.id,
    requestKeyHash: hashRecoveryRequestKey(legacyKey),
    emailAddressHash: hashEmailAddress(owner.email),
    emailChallengeHash: hashSecurityCode(legacyCode),
    purpose: "RECOVERY",
    status: "PENDING",
    expiresAt: new Date(Date.now() + 30 * 60_000),
    createdAt: new Date(Date.now() - 61_000)
  }, select: { id: true } });

  const strong = await startMultiMethodRecovery(owner.email, "USER", { proofs: ["PASSKEY", "TOTP"], adminReview: false }, "pt-BR", new Date(), isolatedSource());
  assert.equal(await prisma.accountRecoveryRequest.count({ where: { id: strong.requestId, userId: owner.id } }), 1);
  await signAndVerifyRecoveryProof(strong, signer, owner.id);
  const strongRow = await prisma.accountRecoveryRequest.findUniqueOrThrow({ where: { id: strong.requestId } });
  assert.equal(strongRow.status, "PENDING");
  assert.ok(strongRow.recoveryPasskeyVerifiedAt);
  await assert.rejects(verifyAccountRecoveryEmail(legacy.id, legacyKey, legacyCode),
    "a legacy request started before the cryptographically verified passkey cannot invalidate it");
  assert.equal((await prisma.accountRecoveryRequest.findUniqueOrThrow({ where: { id: legacy.id } })).emailVerifiedAt, null);
  assert.equal((await prisma.accountRecoveryRequest.findUniqueOrThrow({ where: { id: strong.requestId } })).status, "PENDING");

  await prisma.accountRecoveryRequest.update({ where: { id: strong.requestId }, data: { createdAt: new Date(Date.now() - 61_000) } });
  await requestAccountRecovery(owner.email, "pt-BR");
  assert.equal(await prisma.accountRecoveryRequest.count({ where: { userId: owner.id } }), 2,
    "no fresh legacy recovery may start once a signed passkey proof exists");
});

test("real PostgreSQL: old EMAIL alone cannot block independent ADMIN-reviewed TOTP recovery", integrationOptions, async () => {
  const totpSecret = createTotpSecret();
  const owner = await createTestUser({ role: "ADMIN", label: "mailbox-partial-admin", totpSecret });
  const reviewer = await createTestUser({ role: "ADMIN", label: "mailbox-partial-reviewer" });
  const { sessionId } = await seedAdminSessionWithElevation(reviewer.id, "ACCOUNT_STATE_CHANGE");
  const attackerPolicy = { proofs: ["EMAIL" as const, "TOTP" as const], adminReview: false };
  const attacker = await startMultiMethodRecovery(owner.email, "ADMIN", attackerPolicy, "pt-BR", new Date(), isolatedSource());
  const attackerCode = (await queuedEmails(owner.email)).filter(message => message.kind === "ACCOUNT_RECOVERY").at(-1)?.code;
  assert.match(attackerCode ?? "", /^\d{6}$/u);
  await verifyMultiMethodRecoveryEmail(attacker.requestId, attacker.requestKey, attacker.browserToken, attackerCode!, "ADMIN");
  assert.equal((await prisma.accountRecoveryRequest.findUniqueOrThrow({ where: { id: attacker.requestId } })).status, "PENDING");
  await prisma.accountRecoveryRequest.update({ where: { id: attacker.requestId }, data: { createdAt: new Date(Date.now() - 61_000) } });

  const ownerPolicy = { proofs: ["TOTP" as const], adminReview: true };
  const ownerRequest = await startMultiMethodRecovery(owner.email, "ADMIN", ownerPolicy, "pt-BR", new Date(), isolatedSource());
  assert.equal(await prisma.accountRecoveryRequest.count({ where: { id: ownerRequest.requestId, userId: owner.id } }), 1,
    "old-mailbox proof must not gate independent reviewer-based recovery");
  await assert.rejects(consumeApprovedAccountRecovery(ownerRequest.requestId, ownerRequest.requestKey, "before-any-proof-rejected", new Date(), "ADMIN", ownerRequest.browserToken));
  await verifyMultiMethodRecoveryTotp(ownerRequest.requestId, ownerRequest.requestKey, ownerRequest.browserToken, totpAt(totpSecret), "ADMIN");
  await approveAccountRecovery({ id: reviewer.id, role: "ADMIN" }, sessionId, ownerRequest.requestId);
  assert.equal((await prisma.accountRecoveryRequest.findUniqueOrThrow({ where: { id: ownerRequest.requestId } })).status, "APPROVED");
  assert.equal((await prisma.accountRecoveryRequest.findUniqueOrThrow({ where: { id: attacker.requestId } })).status, "EXPIRED");
  await assert.rejects(approveAccountRecovery({ id: reviewer.id, role: "ADMIN" }, sessionId, attacker.requestId),
    "an expired email partial cannot be approved by any reviewer after the owner's strong recovery wins");
});

for (const role of ["USER", "ADMIN"] as const) {
  test(`real PostgreSQL ${role}: retired approved email-only recovery cannot block or authorize a new independent proof`, integrationOptions, async () => {
    const totpSecret = createTotpSecret();
    const owner = await createTestUser({ role, label: `retired-approved-email-${role.toLowerCase()}`, totpSecret });
    const reviewer = await createTestUser({ role: "ADMIN", label: `retired-approved-email-reviewer-${role.toLowerCase()}` });
    const createdAt = new Date(Date.now() - 61_000);
    const legacyKey = randomBytes(24).toString("base64url");
    const legacy = await prisma.accountRecoveryRequest.create({ data: {
      userId: owner.id,
      requestKeyHash: hashRecoveryRequestKey(legacyKey),
      emailAddressHash: hashEmailAddress(owner.email),
      emailChallengeHash: hashSecurityCode("123456"),
      status: "APPROVED",
      purpose: "RECOVERY",
      emailVerifiedAt: createdAt,
      reviewedByUserId: reviewer.id,
      approvedAt: createdAt,
      createdAt,
      expiresAt: new Date(Date.now() + 25 * 60_000)
    }, select: { id: true } });

    const modern = await startMultiMethodRecovery(owner.email, role, { proofs: ["TOTP"], adminReview: true }, "pt-BR", new Date(), isolatedSource());
    const row = await prisma.accountRecoveryRequest.findUniqueOrThrow({ where: { id: modern.requestId } });
    assert.equal(row.userId, owner.id);
    assert.equal(row.purpose, "RECOVERY");
    assert.equal(row.recoveryRole, role);
    assert.deepEqual(row.recoveryProofs, ["TOTP"]);
    assert.equal(row.recoveryAdminReview, true);
    assert.equal(row.status, "PENDING");
    assert.ok(row.recoveryBrowserHash);
    assert.equal((await prisma.accountRecoveryRequest.findUniqueOrThrow({ where: { id: legacy.id } })).status, "APPROVED");
    await assert.rejects(
      consumeApprovedAccountRecovery(legacy.id, legacyKey, "Legacy-email-only-must-not-reset-123", new Date(), role),
      "an approved email-only recovery must not authorize password reset"
    );
  });
}

test("real PostgreSQL: one anonymous source cannot block the owner from starting recovery", integrationOptions, async () => {
  const owner = await createTestUser({ label: "recovery-start-lockout", totpSecret: createTotpSecret() });
  const selected = { proofs: ["EMAIL" as const, "TOTP" as const], adminReview: false };
  const now = new Date();
  const attacker = isolatedSource();
  for (let i = 0; i < 12; i += 1) await startMultiMethodRecovery(owner.email, "USER", selected, "pt-BR", now, attacker);

  const request = await startMultiMethodRecovery(owner.email, "USER", selected, "pt-BR", new Date(now.getTime() + 61_000), isolatedSource());
  assert.equal(await prisma.accountRecoveryRequest.count({ where: { id: request.requestId, userId: owner.id } }), 1);
});

test("real PostgreSQL: wrong codes from one anonymous source cannot reject the owner's correct codes", integrationOptions, async () => {
  const secret = createTotpSecret();
  const owner = await createTestUser({ label: "recovery-verify-lockout", totpSecret: secret });
  const selected = { proofs: ["EMAIL" as const, "TOTP" as const], adminReview: false };
  const now = new Date();
  const attacker = isolatedSource();
  const ownerSource = isolatedSource();
  const own = await startMultiMethodRecovery(owner.email, "USER", selected, "pt-BR", now, attacker);
  const sentCode = async () => (await queuedEmails(owner.email)).filter(message => message.kind === "ACCOUNT_RECOVERY").at(-1)!.code!;
  const attackerCode = await sentCode();
  const wrongEmail = attackerCode === "000000" ? "999999" : "000000";
  const wrongTotp = totpAt(secret) === "000000" ? "999999" : "000000";
  for (let i = 0; i < 12; i += 1) {
    await assert.rejects(verifyMultiMethodRecoveryEmail(own.requestId, own.requestKey, own.browserToken, wrongEmail, "USER", undefined, attacker));
    await assert.rejects(verifyMultiMethodRecoveryTotp(own.requestId, own.requestKey, own.browserToken, wrongTotp, "USER", undefined, attacker));
  }

  const request = await startMultiMethodRecovery(owner.email, "USER", selected, "pt-BR", new Date(now.getTime() + 61_000), ownerSource);
  await verifyMultiMethodRecoveryEmail(request.requestId, request.requestKey, request.browserToken, await sentCode(), "USER", undefined, ownerSource);
  await verifyMultiMethodRecoveryTotp(request.requestId, request.requestKey, request.browserToken, totpAt(secret), "USER", undefined, ownerSource);
});

test("real PostgreSQL: the retired request path cannot spend the owner's recovery start budget", integrationOptions, async () => {
  const owner = await createTestUser({ label: "recovery-legacy-lockout", totpSecret: createTotpSecret() });
  const selected = { proofs: ["EMAIL" as const, "TOTP" as const], adminReview: false };
  const now = new Date();
  const attacker = isolatedSource();
  for (let i = 0; i < 12; i += 1) await requestAccountRecovery(owner.email, "pt-BR", now, attacker);

  const request = await startMultiMethodRecovery(owner.email, "USER", selected, "pt-BR", now, isolatedSource());
  assert.equal(await prisma.accountRecoveryRequest.count({ where: { id: request.requestId, userId: owner.id } }), 1);
});
