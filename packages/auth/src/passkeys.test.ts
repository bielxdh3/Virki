import test, { type TestContext } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash, createHmac } from "node:crypto";
import { prisma } from "@virki/database";
import { hashPassword } from "./index";
import { createTotpSecret, encryptTotpSecret } from "./security";
import { createLoginAccountRateLimitIdentifierHash, createRateLimitIdentifierHash, scopeLoginRateLimitEmail } from "./rate-limit-config";
import {
  createPasskeyBrowserToken,
  passkeysEnabledForRequest,
  expectedPasskeyRP,
  hashPasskeyChallenge,
  readClientChallenge,
  startPasskeyRegistration,
  finishPasskeyRegistration,
  startPasskeyAuthentication,
  validatePasskeyName
} from "./passkeys";

test("passkey password proof defers the rate-limit clock until account locks are acquired", () => {
  const source = readFileSync(new URL("./passkeys.ts", import.meta.url), "utf8");
  assert.match(source,
    /authenticateUserWithRateLimit\(normalizedEmail, password, \(\) => new Date\(\), source, role\)/u);
});

test("production passkey RPs use the configured install hosts and preserve existing credentials", () => {
  const installations = [
    {
      env: { NODE_ENV: "production", VIRKI_PORTAL_HOSTNAME: "portal.biel.dev.br", VIRKI_HUB_HOSTNAME: "hub.biel.dev.br", VIRKI_PASSKEYS_ENABLED: "true" },
      portal: "portal.biel.dev.br",
      hub: "hub.biel.dev.br"
    },
    {
      env: { NODE_ENV: "production", VIRKI_PORTAL_HOSTNAME: "portal.example.test", VIRKI_HUB_HOSTNAME: "hub.example.test", VIRKI_PASSKEYS_ENABLED: "true" },
      portal: "portal.example.test",
      hub: "hub.example.test"
    }
  ] as const;

  for (const { env, portal, hub } of installations) {
    assert.deepEqual(expectedPasskeyRP(env, portal, "USER"), { rpID: portal, origin: `https://${portal}` });
    assert.deepEqual(expectedPasskeyRP(env, hub, "ADMIN"), { rpID: hub, origin: `https://${hub}` });
    assert.equal(passkeysEnabledForRequest("portal", portal, env, "USER"), true);
    assert.equal(passkeysEnabledForRequest("hub", hub, env, "ADMIN"), false,
      "ADMIN passkeys remain disabled until both existing feature gates are enabled");
  }

  assert.throws(() => expectedPasskeyRP({ NODE_ENV: "production", VIRKI_HUB_HOSTNAME: "hub.example.test" }, "portal.biel.dev.br"),
    /VIRKI_PORTAL_HOSTNAME is required in production/u);
  assert.throws(() => expectedPasskeyRP({ NODE_ENV: "production", VIRKI_PORTAL_HOSTNAME: "portal.example.test" }, "portal.example.test"),
    /VIRKI_HUB_HOSTNAME is required in production/u);
  assert.throws(() => expectedPasskeyRP({
    NODE_ENV: "production", VIRKI_PORTAL_HOSTNAME: "auth.example.test", VIRKI_HUB_HOSTNAME: "hub.auth.example.test"
  }, "auth.example.test"), /non-overlapping/u);
});

test("WebAuthn cannot expand the USER origin to the ADMIN subdomain", () => {
  const env = {
    NODE_ENV: "production", VIRKI_PASSKEYS_ENABLED: "true",
    VIRKI_PORTAL_HOSTNAME: "portal.biel.dev.br", VIRKI_HUB_HOSTNAME: "hub.biel.dev.br"
  };
  assert.deepEqual(expectedPasskeyRP(env), { rpID: "portal.biel.dev.br", origin: "https://portal.biel.dev.br" });
  assert.equal(passkeysEnabledForRequest("portal", "portal.biel.dev.br", env), true);
  for (const [surface, host] of [["hub", "hub.biel.dev.br"], ["local", "localhost"], ["portal", "evil.portal.biel.dev.br"]]) {
    assert.equal(passkeysEnabledForRequest(surface, host, env), false);
  }
  assert.equal(passkeysEnabledForRequest("portal", "portal.biel.dev.br", { ...env, VIRKI_PASSKEYS_ENABLED: "false" }), false);
  assert.deepEqual(expectedPasskeyRP({ NODE_ENV: "test", VIRKI_PASSKEYS_LOCAL_TESTING: "true" }, "portal.localhost"), { rpID: "portal.localhost", origin: "https://portal.localhost:3001" });
  assert.equal(passkeysEnabledForRequest("portal", "portal.localhost", { ...env, NODE_ENV: "test", VIRKI_PASSKEYS_LOCAL_TESTING: "true" }), true);
  assert.equal(passkeysEnabledForRequest("portal", "portal.localhost", { ...env, NODE_ENV: "production", VIRKI_PASSKEYS_LOCAL_TESTING: "true" }), false);
});

test("ADMIN WebAuthn requires a separate hub RP, separate rollout flag and role", async (context) => {
  const env = {
    NODE_ENV: "production", VIRKI_PASSKEYS_ENABLED: "true", VIRKI_ADMIN_PASSKEYS_ENABLED: "true",
    VIRKI_PORTAL_HOSTNAME: "portal.biel.dev.br", VIRKI_HUB_HOSTNAME: "hub.biel.dev.br"
  };
  assert.deepEqual(expectedPasskeyRP(env, "hub.biel.dev.br", "ADMIN"), { rpID: "hub.biel.dev.br", origin: "https://hub.biel.dev.br" });
  assert.equal(passkeysEnabledForRequest("hub", "hub.biel.dev.br", env, "ADMIN"), true);
  assert.equal(passkeysEnabledForRequest("hub", "hub.biel.dev.br", env, "USER"), false);
  assert.equal(passkeysEnabledForRequest("portal", "portal.biel.dev.br", env, "ADMIN"), false);
  assert.equal(passkeysEnabledForRequest("hub", "evil.hub.biel.dev.br", env, "ADMIN"), false);
  assert.equal(passkeysEnabledForRequest("hub", "hub.biel.dev.br", { ...env, VIRKI_ADMIN_PASSKEYS_ENABLED: "false" }, "ADMIN"), false);
  assert.throws(() => expectedPasskeyRP(env, "portal.biel.dev.br", "ADMIN"), /Passkey ceremony rejected/u);
  assert.throws(() => expectedPasskeyRP(env, "hub.biel.dev.br", "USER"), /Passkey ceremony rejected/u);
  assert.throws(() => expectedPasskeyRP(env, "attacker.invalid", "ADMIN"), /Passkey ceremony rejected/u);
  assert.deepEqual(expectedPasskeyRP({ ...env, NODE_ENV: "test", VIRKI_PASSKEYS_LOCAL_TESTING: "true" }, "localhost", "ADMIN"), { rpID: "localhost", origin: "http://localhost:3001" });
  assert.throws(() => expectedPasskeyRP({ ...env, VIRKI_PASSKEYS_LOCAL_TESTING: "true" }, "localhost", "ADMIN"));

  const oldFlag = process.env.VIRKI_ADMIN_PASSKEYS_ENABLED;
  process.env.VIRKI_ADMIN_PASSKEYS_ENABLED = "false";
  context.after(() => { if (oldFlag === undefined) delete process.env.VIRKI_ADMIN_PASSKEYS_ENABLED; else process.env.VIRKI_ADMIN_PASSKEYS_ENABLED = oldFlag; });
  // Feature-disabled direct callers must not mint or consume a database challenge.
  await assert.rejects(startPasskeyRegistration("user-id", "session-id", "password", createPasskeyBrowserToken(), "hub.biel.dev.br", "", "ADMIN"));
  await assert.rejects(finishPasskeyRegistration("user-id", "session-id", createPasskeyBrowserToken(), {} as never, "key", "hub.biel.dev.br", "ADMIN"));
});

const stagingPasskeyEnv = {
  NODE_ENV: "production",
  VIRKI_PORTAL_HOSTNAME: "staging-portal.biel.dev.br",
  VIRKI_HUB_HOSTNAME: "staging-hub.biel.dev.br",
  VIRKI_PASSKEYS_ENABLED: "true",
  VIRKI_ADMIN_PASSKEYS_ENABLED: "true",
  VIRKI_PASSKEYS_LOCAL_TESTING: "true"
};

function useConfiguredPasskeyHosts(context: TestContext) {
  const keys = ["VIRKI_PORTAL_HOSTNAME", "VIRKI_HUB_HOSTNAME"] as const;
  const before = Object.fromEntries(keys.map((key) => [key, process.env[key]])) as Record<typeof keys[number], string | undefined>;
  Object.assign(process.env, {
    VIRKI_PORTAL_HOSTNAME: "portal.biel.dev.br",
    VIRKI_HUB_HOSTNAME: "hub.biel.dev.br"
  });
  context.after(() => {
    for (const key of keys) {
      const value = before[key];
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  });
}

test("a failed passkey registration challenge write does not consume the USER TOTP step", async (context) => {
  useConfiguredPasskeyHosts(context);
  const savedPasskeyFlag = process.env.VIRKI_PASSKEYS_ENABLED;
  const savedTotpKey = process.env.VIRKI_TOTP_ENCRYPTION_KEY;
  process.env.VIRKI_PASSKEYS_ENABLED = "true";
  process.env.VIRKI_TOTP_ENCRYPTION_KEY = "abcdef0123456789".repeat(4);
  context.after(() => {
    if (savedPasskeyFlag === undefined) delete process.env.VIRKI_PASSKEYS_ENABLED;
    else process.env.VIRKI_PASSKEYS_ENABLED = savedPasskeyFlag;
    if (savedTotpKey === undefined) delete process.env.VIRKI_TOTP_ENCRYPTION_KEY;
    else process.env.VIRKI_TOTP_ENCRYPTION_KEY = savedTotpKey;
  });

  const userId = "00000000-0000-4000-8000-000000000011";
  const sessionId = "00000000-0000-4000-8000-000000000012";
  const verifiedPasswordProof = "previous-password-verified-by-argon2";
  const passwordHash = "$argon2id$v=19$m=65536,t=3,p=1$dmlya2ktdGVzdC1zYWx0LTAwMQ$uGKgtIg2zofX//5kRG09Xay1VBo11mEMISzDOqZnBjA";
  const secret = createTotpSecret();
  const secretCiphertext = encryptTotpSecret(secret);
  const now = new Date();
  const confirmedAt = new Date(now.getTime() - 60_000);
  const totpCode = passkeyTotpCodeAt(secret, Math.floor(now.getTime() / 30_000));
  let lastUsedStep: number | null = null;
  let challengeWrites = 0;

  function replaceMethod(target: object, name: string, method: unknown) {
    const original = Reflect.get(target, name);
    Object.defineProperty(target, name, { value: method, configurable: true, writable: true });
    context.after(() => Object.defineProperty(target, name, { value: original, configurable: true, writable: true }));
  }

  replaceMethod(prisma.user, "findUnique", async () => ({
    id: userId, email: "user@example.invalid", passwordHash, isActive: true, accountStatus: "ACTIVE", role: "USER"
  }));
  replaceMethod(prisma.session, "count", async () => 1);
  replaceMethod(prisma.passkeyCredential, "findMany", async () => []);
  replaceMethod(prisma.passkeyChallenge, "create", async () => {
    challengeWrites += 1;
    throw new Error("simulated registration challenge persistence failure");
  });
  replaceMethod(prisma, "$transaction", async (callback: (transaction: never) => Promise<unknown>) => {
    const staged = { lastUsedStep };
    const transaction = {
      $queryRaw: async (parts: TemplateStringsArray) => {
        const sql = parts.join("");
        if (sql.includes('FROM "User"')) return [{ id: userId }];
        if (sql.includes('FROM "Session"')) return [{ id: sessionId }];
        return [];
      },
      loginRateLimit: { findUnique: async () => null, create: async () => ({}), update: async () => ({}) },
      user: { findUnique: async () => ({
        passwordHash, secondFactorMethod: "TOTP", updatedAt: confirmedAt, role: "USER", emailVerifiedAt: null,
        totpFactor: { id: "factor", status: "ACTIVE", secretCiphertext, confirmedAt }
      }) },
      totpFactor: {
        findUnique: async () => ({ id: "factor", status: "ACTIVE", secretCiphertext, lastUsedStep: staged.lastUsedStep }),
        updateMany: async ({ where, data }: { where: { lastUsedStep: number | null }; data: { lastUsedStep: number } }) => {
          if (where.lastUsedStep !== staged.lastUsedStep) return { count: 0 };
          staged.lastUsedStep = data.lastUsedStep;
          return { count: 1 };
        }
      },
      passkeyCredential: { findMany: async () => [] },
      passkeyChallenge: {
        create: async () => {
          challengeWrites += 1;
          throw new Error("simulated registration challenge persistence failure");
        },
        findMany: async () => [],
        deleteMany: async () => ({ count: 0 })
      }
    };
    const result = await callback(transaction as never);
    lastUsedStep = staged.lastUsedStep;
    return result;
  });

  const start = () => startPasskeyRegistration(
    userId, sessionId, verifiedPasswordProof, createPasskeyBrowserToken(), "portal.biel.dev.br", totpCode
  );
  await assert.rejects(start(), /simulated registration challenge persistence failure/u);
  assert.equal(lastUsedStep, null, "the failed challenge write must roll back the TOTP step claim");
  await assert.rejects(start(), /simulated registration challenge persistence failure/u,
    "the same TOTP code should remain usable to retry the failed challenge write");
  assert.equal(challengeWrites, 2);
});

test("configured install hosts use distinct exact HTTPS USER and ADMIN relying parties", () => {
  const env = stagingPasskeyEnv;
  assert.deepEqual(expectedPasskeyRP(env, env.VIRKI_PORTAL_HOSTNAME, "USER"), {
    rpID: env.VIRKI_PORTAL_HOSTNAME, origin: "https://staging-portal.biel.dev.br"
  });
  assert.deepEqual(expectedPasskeyRP(env, env.VIRKI_HUB_HOSTNAME, "ADMIN"), {
    rpID: env.VIRKI_HUB_HOSTNAME, origin: "https://staging-hub.biel.dev.br"
  });
  assert.equal(passkeysEnabledForRequest("portal", env.VIRKI_PORTAL_HOSTNAME, env, "USER"), true);
  assert.equal(passkeysEnabledForRequest("hub", env.VIRKI_HUB_HOSTNAME, env, "ADMIN"), true);

  for (const [surface, host, role] of [
    ["hub", env.VIRKI_PORTAL_HOSTNAME, "USER"],
    ["portal", env.VIRKI_HUB_HOSTNAME, "ADMIN"],
    ["portal", env.VIRKI_HUB_HOSTNAME, "USER"],
    ["hub", env.VIRKI_PORTAL_HOSTNAME, "ADMIN"],
    ["portal", "portal.biel.dev.br", "USER"],
    ["hub", "hub.biel.dev.br", "ADMIN"],
    ["portal", `evil.${env.VIRKI_PORTAL_HOSTNAME}`, "USER"],
    ["hub", `evil.${env.VIRKI_HUB_HOSTNAME}`, "ADMIN"],
    ["hub", env.VIRKI_HUB_HOSTNAME, "USER"],
    ["portal", env.VIRKI_PORTAL_HOSTNAME, "ADMIN"],
    ["local", "localhost", "USER"],
    ["local", "localhost", "ADMIN"]
  ] as const) {
    assert.equal(passkeysEnabledForRequest(surface, host, env, role), false, `${role} ${surface}/${host}`);
  }
  assert.throws(() => expectedPasskeyRP(env, env.VIRKI_HUB_HOSTNAME, "USER"), /Passkey ceremony rejected/u);
  assert.throws(() => expectedPasskeyRP(env, env.VIRKI_PORTAL_HOSTNAME, "ADMIN"), /Passkey ceremony rejected/u);
  assert.throws(() => expectedPasskeyRP(env, "portal.biel.dev.br", "USER"), /Passkey ceremony rejected/u);
  assert.throws(() => expectedPasskeyRP(env, "hub.biel.dev.br", "ADMIN"), /Passkey ceremony rejected/u);
  assert.throws(() => expectedPasskeyRP(env, "localhost", "ADMIN"), /Passkey ceremony rejected/u);
  assert.equal(passkeysEnabledForRequest("portal", env.VIRKI_PORTAL_HOSTNAME, {
    ...env, VIRKI_PASSKEYS_ENABLED: "false"
  }), false);
  assert.equal(passkeysEnabledForRequest("hub", env.VIRKI_HUB_HOSTNAME, {
    ...env, VIRKI_ADMIN_PASSKEYS_ENABLED: "false"
  }, "ADMIN"), false);
  assert.equal(passkeysEnabledForRequest("hub", env.VIRKI_HUB_HOSTNAME, {
    ...env, VIRKI_PASSKEYS_ENABLED: "false"
  }, "ADMIN"), false);
});

test("configured RP IDs cannot enclose the other role", () => {
  // Browsers may use a parent domain as a WebAuthn RP ID for a subdomain.
  // Therefore exact origin verification alone does not isolate credentials
  // when one configured role is an ancestor of the other.
  const overlapping: Array<[string, Record<string, string>]> = [
    ["USER encloses ADMIN", {
      VIRKI_PORTAL_HOSTNAME: "staging.biel.dev.br",
      VIRKI_HUB_HOSTNAME: "hub.staging.biel.dev.br"
    }],
    ["ADMIN encloses USER", {
      VIRKI_PORTAL_HOSTNAME: "portal.staging.biel.dev.br",
      VIRKI_HUB_HOSTNAME: "staging.biel.dev.br"
    }],
    ["USER is common parent", { VIRKI_PORTAL_HOSTNAME: "biel.dev.br" }],
    ["ADMIN is common parent", { VIRKI_HUB_HOSTNAME: "biel.dev.br" }]
  ];
  for (const [reason, override] of overlapping) {
    const env = { ...stagingPasskeyEnv, ...override };
    for (const [role, host, surface] of [
      ["USER", env.VIRKI_PORTAL_HOSTNAME, "portal"],
      ["ADMIN", env.VIRKI_HUB_HOSTNAME, "hub"]
    ] as const) {
      assert.throws(() => expectedPasskeyRP(env, host, role), /non-overlapping/u,
        `${reason}: ${role} should fail closed even at the explicitly configured Host`);
      assert.equal(passkeysEnabledForRequest(surface, host, env, role), false,
        `${reason}: ${role} should be disabled, not fall back to production`);
    }
    assert.throws(() => expectedPasskeyRP(env, "portal.biel.dev.br", "USER"),
      /non-overlapping|Passkey ceremony rejected/u, `${reason}: no production USER fallback`);
    assert.throws(() => expectedPasskeyRP(env, "hub.biel.dev.br", "ADMIN"),
      /non-overlapping|Passkey ceremony rejected/u, `${reason}: no production ADMIN fallback`);
  }

  // Sibling staging origins are deliberately allowed: they do not have
  // parent/child RP relationships even if they share a DNS zone.
  const siblings = {
    ...stagingPasskeyEnv,
    VIRKI_PORTAL_HOSTNAME: "portal.stage.biel.dev.br",
    VIRKI_HUB_HOSTNAME: "hub.stage.biel.dev.br"
  };
  assert.deepEqual(expectedPasskeyRP(siblings, siblings.VIRKI_PORTAL_HOSTNAME, "USER"), {
    rpID: siblings.VIRKI_PORTAL_HOSTNAME, origin: `https://${siblings.VIRKI_PORTAL_HOSTNAME}`
  });
  assert.deepEqual(expectedPasskeyRP(siblings, siblings.VIRKI_HUB_HOSTNAME, "ADMIN"), {
    rpID: siblings.VIRKI_HUB_HOSTNAME, origin: `https://${siblings.VIRKI_HUB_HOSTNAME}`
  });
});

test("configured production RP hosts fail closed when missing, malformed, or overlapping", () => {
  const invalid: Array<[string, Record<string, string | undefined>]> = [
    ["missing portal", { VIRKI_PORTAL_HOSTNAME: undefined }],
    ["missing hub", { VIRKI_HUB_HOSTNAME: undefined }],
    ["empty portal", { VIRKI_PORTAL_HOSTNAME: "" }],
    ["same host", { VIRKI_HUB_HOSTNAME: stagingPasskeyEnv.VIRKI_PORTAL_HOSTNAME }],
    ["shared parent", { VIRKI_PORTAL_HOSTNAME: "biel.dev.br" }],
    ["upper case", { VIRKI_PORTAL_HOSTNAME: "Staging-Portal.biel.dev.br" }],
    ["trailing dot", { VIRKI_PORTAL_HOSTNAME: "staging-portal.biel.dev.br." }],
    ["leading dot", { VIRKI_PORTAL_HOSTNAME: ".staging.biel.dev.br" }],
    ["extra port", { VIRKI_PORTAL_HOSTNAME: "staging-portal.biel.dev.br:443" }],
    ["scheme", { VIRKI_HUB_HOSTNAME: "https://staging-hub.biel.dev.br" }],
    ["wildcard", { VIRKI_PORTAL_HOSTNAME: "*.biel.dev.br" }],
    ["IP", { VIRKI_PORTAL_HOSTNAME: "192.0.2.12" }],
    ["bracketed IPv6", { VIRKI_HUB_HOSTNAME: "[2001:db8::1]" }],
    ["localhost", { VIRKI_PORTAL_HOSTNAME: "localhost" }],
    ["localhost suffix", { VIRKI_PORTAL_HOSTNAME: "portal.localhost" }],
    ["unicode", { VIRKI_PORTAL_HOSTNAME: "portál.staging.example" }],
    ["punycode IDN", { VIRKI_PORTAL_HOSTNAME: "xn--portl-4sa.example" }],
    ["control", { VIRKI_PORTAL_HOSTNAME: "staging\nhost.example" }],
    ["space", { VIRKI_PORTAL_HOSTNAME: "staging host.example" }],
    ["invalid label", { VIRKI_PORTAL_HOSTNAME: "-staging.example" }],
    ["single label", { VIRKI_PORTAL_HOSTNAME: "staging" }],
  ];
  for (const [reason, overrides] of invalid) {
    const env = { ...stagingPasskeyEnv, ...overrides };
    for (const [role, host, surface] of [
      ["USER", "staging-portal.biel.dev.br", "portal"],
      ["ADMIN", "staging-hub.biel.dev.br", "hub"]
    ] as const) {
      assert.throws(() => expectedPasskeyRP(env, host, role), /VIRKI_|Passkey ceremony rejected|non-overlapping|valid lowercase DNS hostname|public DNS hostnames/u, `${reason}, ${role}`);
      assert.equal(passkeysEnabledForRequest(surface, host, env, role), false, `${reason}, ${role}`);
    }
    assert.throws(() => expectedPasskeyRP(env, "portal.biel.dev.br", "USER"),
      /VIRKI_|Passkey ceremony rejected|non-overlapping|valid lowercase DNS hostname|public DNS hostnames/u, `${reason}: no production fallback`);
    assert.throws(() => expectedPasskeyRP(env, "hub.biel.dev.br", "ADMIN"),
      /VIRKI_|Passkey ceremony rejected|non-overlapping|valid lowercase DNS hostname|public DNS hostnames/u, `${reason}: no production ADMIN fallback`);
    assert.equal(passkeysEnabledForRequest("local", "localhost", env, "USER"), false,
      `${reason}: no localhost bypass`);
  }
});

test("clientData only supplies an exact, bounded challenge; stored digest matches original", () => {
  const challenge = "f".repeat(43);
  const data = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge, origin: "https://portal.biel.dev.br" })).toString("base64url");
  assert.equal(readClientChallenge(data, "webauthn.get"), challenge);
  assert.equal(readClientChallenge(data, "webauthn.create"), null);
  assert.equal(readClientChallenge("!", "webauthn.get"), null);
  assert.equal(readClientChallenge(Buffer.from(JSON.stringify({ type: "webauthn.get", challenge: "x" })).toString("base64url"), "webauthn.get"), null);
  assert.equal(hashPasskeyChallenge(challenge), createHash("sha256").update(challenge).digest("hex"));
});

test("passkey labels are bounded and cannot carry control characters", () => {
  assert.equal(validatePasskeyName("  Meu celular  "), "Meu celular");
  assert.equal(validatePasskeyName("\nmalicioso"), null);
  assert.equal(validatePasskeyName("x".repeat(81)), null);
});

test("password-assisted passkey start rejects a verifier rotated after the password was checked", async (t) => {
  useConfiguredPasskeyHosts(t);
  const email = "rotated-verifier@integration.invalid";
  const oldPassword = "previous-password-verified-by-argon2";
  const newPassword = "unrelated-replacement-password";
  const originalHash = "$argon2id$v=19$m=65536,t=3,p=1$dmlya2ktdGVzdC1zYWx0LTAwMQ$uGKgtIg2zofX//5kRG09Xay1VBo11mEMISzDOqZnBjA";
  const rotatedHash = "$argon2id$v=19$m=65536,t=3,p=1$dmlya2ktdGVzdC1zYWx0LTAwMg$j6bZ0W5WrLhNUbjwPUgdULlCV25JcQxtHRFl+XTmLkQ";
  const actor = { id: "rotating-user", email, displayName: "Rotation", role: "USER" as const, isActive: true, accountStatus: "ACTIVE" as const };
  let userReads = 0;
  let credentialReads = 0;
  let savedChallenges = 0;
  let persistedProofHash: string | undefined;
  function replaceMethod(target: object, name: string, method: unknown) {
    // Prisma delegates are proxies whose descriptors do not work with t.mock.method.
    const original = Reflect.get(target, name);
    Object.defineProperty(target, name, { value: method, configurable: true, writable: true });
    t.after(() => Object.defineProperty(target, name, { value: original, configurable: true, writable: true }));
  }

  // Deterministically rotate the stored verifier at the exact second read:
  // authenticateUser has already verified oldPassword using originalHash.
  replaceMethod(prisma.user, "findUnique", async () => {
    userReads++;
    return { ...actor, passwordHash: userReads === 1 ? originalHash : rotatedHash };
  });
  replaceMethod(prisma, "$transaction", async (callback: (tx: unknown) => Promise<unknown>) => callback({
    $queryRaw: async () => [],
    loginRateLimit: {
      findUnique: async () => null,
      create: async () => ({}),
      deleteMany: async () => ({ count: 1 })
    }
  }));
  replaceMethod(prisma, "passkeyCredential", { findMany: async () => {
    credentialReads++;
    return [{ credentialId: "leaked-credential-id", transports: ["internal"] }];
  } });
  replaceMethod(prisma, "passkeyChallenge", {
    create: async (request: { data: { proofHash?: string } }) => {
      savedChallenges++;
      persistedProofHash = request.data.proofHash;
      return {};
    },
    findMany: async () => []
  });

  await assert.rejects(
    startPasskeyAuthentication(createPasskeyBrowserToken(), "203.0.113.125", email, "portal.biel.dev.br", oldPassword),
    /Passkey ceremony rejected/
  );
  assert.equal(userReads, 2, "rotation occurred after the first password verifier lookup");
  assert.equal(credentialReads, 0, "rotated credentials must not be enumerated");
  assert.equal(savedChallenges, 0, "rotated proof must not mint an authentication challenge");

  const current = await startPasskeyAuthentication(createPasskeyBrowserToken(), "203.0.113.126", email, "portal.biel.dev.br", newPassword);
  assert.equal(current.allowCredentials?.[0]?.id, "leaked-credential-id", "the replacement password still works");
  assert.equal(credentialReads, 1);
  assert.equal(savedChallenges, 1);
  assert.equal(persistedProofHash, hashPasskeyChallenge(rotatedHash), "successful proof is pinned to the actually verified hash");

  await assert.rejects(startPasskeyAuthentication(createPasskeyBrowserToken(), "203.0.113.127", email, "portal.biel.dev.br", "wrong-password"), /Passkey ceremony rejected/);
  assert.equal(credentialReads, 1, "bad password still cannot enumerate credentials");
  assert.equal(savedChallenges, 1, "bad password still cannot create a challenge");
});

test("passkey password proof shares the login account budget and preserves recovery from another source", async (t) => {
  useConfiguredPasskeyHosts(t);
  const email = "Lookup-Budget@Example.invalid";
  const normalizedEmail = "lookup-budget@example.invalid";
  const firstSource = "203.0.113.81";
  const secondSource = "203.0.113.82";
  const now = new Date();
  const sharedEmailHash = createRateLimitIdentifierHash(`passkey-lookup:v1:${normalizedEmail}`);
  const accountHash = createLoginAccountRateLimitIdentifierHash(scopeLoginRateLimitEmail(normalizedEmail, "USER"));
  const firstSourceHash = createRateLimitIdentifierHash(`login-source-failure:v3:USER:${firstSource}`);
  const password = "local-validation-only";
  const actor = {
    id: "passkey-lookup-user",
    email: normalizedEmail,
    displayName: "Member",
    passwordHash: await hashPassword(password),
    role: "USER",
    isActive: true,
    accountStatus: "ACTIVE"
  };
  type RateLimitRow = {
    identifierHash: string;
    attempts: number;
    windowStartedAt: Date;
    blockedUntil: Date | null;
    expiresAt: Date;
  };
  const rows = new Map<string, RateLimitRow>([
    [sharedEmailHash, {
      identifierHash: sharedEmailHash,
      attempts: 8,
      windowStartedAt: now,
      blockedUntil: new Date(now.getTime() + 15 * 60_000),
      expiresAt: new Date(now.getTime() + 24 * 60 * 60_000)
    }],
    [accountHash, {
      identifierHash: accountHash,
      attempts: 19,
      windowStartedAt: now,
      blockedUntil: null,
      expiresAt: new Date(now.getTime() + 24 * 60 * 60_000)
    }]
  ]);
  let userLookups = 0;
  let credentialReads = 0;
  let savedChallenges = 0;
  let savedProofHash: string | undefined;
  function replaceMethod(target: object, name: string, method: unknown) {
    const original = Reflect.get(target, name);
    Object.defineProperty(target, name, { value: method, configurable: true, writable: true });
    t.after(() => Object.defineProperty(target, name, { value: original, configurable: true, writable: true }));
  }

  replaceMethod(prisma, "$transaction", async (callback: (tx: unknown) => Promise<unknown>) => callback({
    $queryRaw: async () => [],
    loginRateLimit: {
      findUnique: async (request: { where: { identifierHash: string } }) => rows.get(request.where.identifierHash) ?? null,
      create: async (request: { data: RateLimitRow }) => {
        rows.set(request.data.identifierHash, request.data);
        return request.data;
      },
      update: async (request: { where: { identifierHash: string }; data: Partial<RateLimitRow> }) => {
        const row = rows.get(request.where.identifierHash);
        if (!row) throw new Error("rate-limit row was not seeded");
        const updated = { ...row, ...request.data };
        rows.set(request.where.identifierHash, updated);
        return updated;
      },
      deleteMany: async (request: { where: { identifierHash: { in: string[] } } }) => {
        for (const identifierHash of request.where.identifierHash.in) rows.delete(identifierHash);
        return { count: request.where.identifierHash.in.length };
      }
    }
  }));
  replaceMethod(prisma.user, "findUnique", async () => { userLookups++; return actor; });
  replaceMethod(prisma, "passkeyCredential", {
    findMany: async () => {
      credentialReads++;
      return [{ credentialId: "listed-credential-id", transports: ["internal"] }];
    }
  });
  replaceMethod(prisma, "passkeyChallenge", {
    create: async (request: { data: { proofHash?: string } }) => {
      savedChallenges++;
      savedProofHash = request.data.proofHash;
      return {};
    },
    findMany: async () => []
  });

  await assert.rejects(
    startPasskeyAuthentication(createPasskeyBrowserToken(), firstSource, email, "portal.biel.dev.br", "wrong-password"),
    /Passkey ceremony rejected/u
  );
  assert.equal(rows.get(accountHash)?.attempts, 20, "a failed passkey password proof consumes the shared login account budget");
  assert.ok(rows.get(accountHash)?.blockedUntil && rows.get(accountHash)!.blockedUntil! > now, "the existing login threshold blocks the account after its final allowed failure");
  assert.equal(userLookups, 1);
  assert.equal(credentialReads, 0, "a failed password proof cannot enumerate credentials");
  assert.equal(savedChallenges, 0, "a failed password proof cannot create a challenge");

  rows.get(accountHash)!.blockedUntil = new Date(Date.now() - 1);
  const options = await startPasskeyAuthentication(createPasskeyBrowserToken(), secondSource, email, "portal.biel.dev.br", password);
  assert.equal(options.allowCredentials?.[0]?.id, "listed-credential-id", "a correct password can recover the same account from another source after its shared cooldown");
  assert.equal(userLookups, 3, "the shared login verifier and current-password recheck both ran");
  assert.equal(credentialReads, 1);
  assert.equal(savedChallenges, 1);
  assert.equal(savedProofHash, hashPasskeyChallenge(actor.passwordHash));
  assert.equal(rows.get(sharedEmailHash)?.attempts, 8, "the legacy email-only bucket cannot block a valid proof from another source");
  assert.equal(rows.has(accountHash), false, "valid password recovery clears the existing account-wide login block");
  assert.equal(rows.get(firstSourceHash)?.attempts, 1, "the original failed proof remains counted in the shared source budget");
});

function passkeyTotpCodeAt(secret: string, step: number): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0;
  let buffer = 0;
  const bytes: number[] = [];
  for (const character of secret) {
    buffer = (buffer << 5) | alphabet.indexOf(character);
    bits += 5;
    if (bits >= 8) {
      bytes.push((buffer >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  const digest = createHmac("sha1", Buffer.from(bytes)).update(Buffer.from(step.toString(16).padStart(16, "0"), "hex")).digest();
  const offset = digest[digest.length - 1]! & 0x0f;
  const value = digest.readUInt32BE(offset) & 0x7fffffff;
  return String(value % 1_000_000).padStart(6, "0");
}
