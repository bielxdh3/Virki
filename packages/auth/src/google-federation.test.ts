import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { prisma } from "@virki/database";
import { createGoogleOidcAttemptMaterial } from "./google-oidc";
import { hashDeviceToken, hashEmailAddress, hashSecurityCode, SecurityMutationError, verifyLoginEmailCode } from "./security";

let federation: typeof import("./google-federation") | undefined;
try {
  federation = await import("./google-federation");
} catch {
  // Keep the initial RED result focused on the missing federation contract.
}

test("Google identity hashes are stable and bound to the canonical issuer and subject", () => {
  const hash = federation?.hashGoogleSubject;
  if (!hash) {
    assert.fail("Google federated subjects must have a canonical opaque storage hash");
    return;
  }

  assert.match(hash("https://accounts.google.com", "stable-google-subject"), /^[a-f0-9]{64}$/u);
  assert.equal(hash("https://accounts.google.com", "stable-google-subject"), hash("https://accounts.google.com", "stable-google-subject"));
  assert.notEqual(hash("https://accounts.google.com", "stable-google-subject"), hash("https://accounts.google.com", "different-google-subject"));
  assert.throws(() => hash("https://attacker.invalid", "stable-google-subject"));
  assert.throws(() => hash("https://accounts.google.com", ""));
});

test("Google account linking requires a recent local MFA or passkey session", () => {
  const hasProof = federation?.hasRecentGoogleLinkProof;
  if (!hasProof) {
    assert.fail("Google account linking must require recent Virki MFA or passkey proof");
    return;
  }

  const now = new Date("2026-12-18T19:00:00.000Z");
  const recent = new Date(now.getTime() - 4 * 60_000);
  const stale = new Date(now.getTime() - 6 * 60_000);
  assert.equal(hasProof(recent, ["pwd", "otp", "mfa"], now), true);
  assert.equal(hasProof(recent, ["webauthn"], now), true);
  assert.equal(hasProof(recent, ["federated", "email", "mfa"], now), true);
  assert.equal(hasProof(recent, ["pwd"], now), false);
  assert.equal(hasProof(stale, ["pwd", "otp", "mfa"], now), false);
  assert.equal(hasProof(new Date(now.getTime() + 1), ["webauthn"], now), false);
});

test("Google OIDC interaction context markers bind the project hint, assurance, client, and interaction", () => {
  const create = (federation as unknown as { createGoogleOidcInteractionContextMarker?: (input: Record<string, unknown>, key: string) => string } | undefined)?.createGoogleOidcInteractionContextMarker;
  const read = (federation as unknown as { readGoogleOidcInteractionContextMarker?: (value: string, uid: string, clientId: string, key: string, nowMs?: number) => unknown } | undefined)?.readGoogleOidcInteractionContextMarker;
  if (!create || !read) {
    assert.fail("Google skip-email decisions must use an issuer-signed interaction context");
    return;
  }

  const key = "ab".repeat(32);
  const startedAtMs = Date.parse("2026-12-29T16:00:00.000Z");
  const input = {
    uid: "interaction_google_123",
    clientId: "project-client",
    startedAtMs,
    googleIdpHint: true,
    requiresMfa: false
  };
  const marker = create(input, key);
  assert.deepEqual(read(marker, input.uid, input.clientId, key, startedAtMs + 1_000), input);
  assert.equal(read(marker, "interaction_other_123", input.clientId, key, startedAtMs + 1_000), null);
  assert.equal(read(marker, input.uid, "another-project", key, startedAtMs + 1_000), null);
  assert.equal(read(marker, input.uid, input.clientId, "cd".repeat(32), startedAtMs + 1_000), null);
  assert.equal(read(`${marker.slice(0, -1)}A`, input.uid, input.clientId, key, startedAtMs + 1_000), null);
  assert.equal(read(marker, input.uid, input.clientId, key, startedAtMs + 10 * 60_000 + 1), null);
});

test("only active USER accounts can complete Google federated login", () => {
  const eligible = federation?.isGoogleLoginAccountEligible;
  if (!eligible) {
    assert.fail("Google federated login must fail closed for ADMIN and inactive accounts");
    return;
  }

  assert.equal(eligible({ role: "USER", isActive: true, accountStatus: "ACTIVE" }), true);
  assert.equal(eligible({ role: "ADMIN", isActive: true, accountStatus: "ACTIVE" }), false);
  assert.equal(eligible({ role: "USER", isActive: false, accountStatus: "ACTIVE" }), false);
  assert.equal(eligible({ role: "USER", isActive: true, accountStatus: "BLOCKED" }), false);
  assert.equal(eligible(null), false);
});

test("Google authorization attempts are consumed once and reject replay", async () => {
  const consume = federation?.consumeGoogleOidcAttempt;
  if (!consume) {
    assert.fail("Google authorization attempts must be single-use");
    return;
  }
  const material = createGoogleOidcAttemptMaterial();
  const now = new Date("2026-12-18T19:00:00.000Z");
  const attempt: {
    id: string;
    stateHash: string;
    nonceHash: string;
    codeVerifierHash: string;
    intent: string;
    userId: string | null;
    sessionId: string | null;
    returnTo: string;
    reauth: boolean;
    expiresAt: Date;
    consumedAt: Date | null;
    createdAt: Date;
  } = {
    id: "attempt-215",
    stateHash: hashAttempt("state", material.state),
    nonceHash: hashAttempt("nonce", material.nonce),
    codeVerifierHash: hashAttempt("code-verifier", material.codeVerifier),
    intent: "LOGIN",
    userId: null,
    sessionId: null,
    returnTo: "/",
    reauth: false,
    expiresAt: new Date(now.getTime() + 60_000),
    consumedAt: null,
    createdAt: now
  };
  const originalTransaction = prisma.$transaction;
  const transaction = {
    googleOidcAttempt: {
      findUnique: async ({ where }: { where: { stateHash: string } }) => where.stateHash === attempt.stateHash ? { ...attempt } : null,
      updateMany: async ({ where, data }: { where: { id: string; stateHash: string; consumedAt: null }; data: { consumedAt: Date } }) => {
        if (where.id !== attempt.id || where.stateHash !== attempt.stateHash || attempt.consumedAt) return { count: 0 };
        attempt.consumedAt = data.consumedAt;
        return { count: 1 };
      }
    }
  };
  prisma.$transaction = (async (operation: unknown) => {
    if (typeof operation !== "function") throw new Error("Expected callback transaction");
    return operation(transaction);
  }) as typeof originalTransaction;
  try {
    const result = await consume(material, now);
    assert.equal(result.id, attempt.id);
    assert.equal(result.intent, "LOGIN");
    assert.equal(attempt.consumedAt?.getTime(), now.getTime());
    await assert.rejects(consume(material, now), /Google sign-in could not be completed/u);
  } finally {
    prisma.$transaction = originalTransaction;
  }
});

test("Google login lookup uses issuer plus subject only and never falls back to email", async () => {
  const find = federation?.findGoogleFederatedLoginUserId;
  if (!find) {
    assert.fail("Google login must resolve only an explicitly linked issuer and subject");
    return;
  }
  const original = prisma.federatedIdentity.findUnique;
  let args: unknown;
  prisma.federatedIdentity.findUnique = (async (input: unknown) => {
    args = input;
    return null;
  }) as typeof original;
  try {
    assert.equal(await find("https://accounts.google.com", "stable-google-subject"), null);
    const query = args as { where: { issuer_subjectHash?: { issuer: string; subjectHash: string } }; select?: Record<string, unknown> };
    assert.equal(query.where.issuer_subjectHash?.issuer, "https://accounts.google.com");
    assert.match(query.where.issuer_subjectHash?.subjectHash ?? "", /^[a-f0-9]{64}$/u);
    assert.deepEqual(query.select, { userId: true, user: { select: { role: true, isActive: true, accountStatus: true } } });
  } finally {
    prisma.federatedIdentity.findUnique = original;
  }
});

test("verified Google self-signup creates a USER and grants only the active OIDC connection", async () => {
  const resolve = (federation as unknown as { resolveGoogleFederatedLoginUserId?: (input: Record<string, unknown>) => Promise<string | null> } | undefined)?.resolveGoogleFederatedLoginUserId;
  if (!resolve) {
    assert.fail("Google self-registration must be bound to an active opted-in OIDC connection");
    return;
  }

  const now = new Date("2026-12-23T19:00:00.000Z");
  await withGoogleSignupScenario({}, async (observed) => {
    const userId = await resolve({
      issuer: "https://accounts.google.com",
      subject: "new-google-subject",
      email: "New.Google.User@example.test",
      emailVerified: true,
      returnTo: "/interaction/interaction-123456?oidc_client_id=client-project-a",
      trustedClientAddress: "198.51.100.10",
      now
    });

    assert.equal(userId, "new-google-user");
    assert.equal(observed.userCreates.length, 1);
    assert.deepEqual(observed.userCreates[0], {
      email: "new.google.user@example.test",
      emailNormalized: "new.google.user@example.test",
      displayName: null,
      passwordHash: null,
      role: "USER",
      isActive: true,
      accountStatus: "ACTIVE",
      emailVerifiedAt: now,
      secondFactorMethod: "EMAIL"
    });
    assert.deepEqual(observed.identityCreates, [{
      userId: "new-google-user",
      issuer: "https://accounts.google.com",
      subjectHash: federation!.hashGoogleSubject("https://accounts.google.com", "new-google-subject")
    }]);
    assert.deepEqual(observed.grantCreates, [{ userId: "new-google-user", connectionId: "connection-project-a", grantedByUserId: null }]);
    assert.deepEqual(observed.auditCreates.map((entry) => entry.eventType), ["ACCOUNT_CREATED", "PROJECT_ACCESS_GRANTED"]);
    assert.deepEqual(observed.writeOrder, ["reservation", "user", "identity", "grant", "audit", "audit"]);
    assert.doesNotMatch(JSON.stringify(observed.auditCreates), /new\.google\.user@example\.test|new-google-subject/u,
      "the registration audit must not store the raw email or Google subject");
  });
});

test("Google self-registration rejects unverified email and never links an existing account by email", async () => {
  const resolve = (federation as unknown as { resolveGoogleFederatedLoginUserId?: (input: Record<string, unknown>) => Promise<string | null> } | undefined)?.resolveGoogleFederatedLoginUserId;
  if (!resolve) {
    assert.fail("Google self-registration must require a verified email without linking an existing account by email");
    return;
  }

  for (const scenario of [
    { label: "unverified address", input: { email: "new@example.test", emailVerified: false }, emailAccount: null },
    { label: "existing Virki account", input: { email: "existing@example.test", emailVerified: true }, emailAccount: { id: "existing-user" } }
  ]) {
    await withGoogleSignupScenario({ emailAccount: scenario.emailAccount }, async (observed) => {
      await assert.rejects(resolve({
        issuer: "https://accounts.google.com",
        subject: `google-${scenario.label}`,
        ...scenario.input,
        returnTo: "/interaction/interaction-123456?oidc_client_id=client-project-a",
        trustedClientAddress: "198.51.100.10"
      }), /Google sign-in could not be completed/u, scenario.label);
      assert.equal(observed.userCreates.length, 0, `${scenario.label} cannot create a Virki account`);
      assert.equal(observed.identityCreates.length, 0, `${scenario.label} cannot create a federated link`);
      assert.equal(observed.grantCreates.length, 0, `${scenario.label} cannot receive project access`);
    });
  }
});

test("Google signup attempts spend the source budget before rejecting account claims", async () => {
  const resolve = (federation as unknown as { resolveGoogleFederatedLoginUserId?: (input: Record<string, unknown>) => Promise<string | null> } | undefined)?.resolveGoogleFederatedLoginUserId;
  if (!resolve) {
    assert.fail("Google self-registration attempts must spend their source budget before rejectable account checks");
    return;
  }

  const scenarios = [
    { label: "unverified email", input: { email: "new@example.test", emailVerified: false }, emailAccount: null },
    { label: "malformed email", input: { email: "not-an-email", emailVerified: true }, emailAccount: null },
    { label: "existing account email", input: { email: "existing@example.test", emailVerified: true }, emailAccount: { id: "existing-user" } }
  ];
  const now = new Date("2026-12-23T19:00:00.000Z");
  for (const scenario of scenarios) {
    await withGoogleSignupScenario({ emailAccount: scenario.emailAccount }, async (observed) => {
      await assert.rejects(resolve({
        issuer: "https://accounts.google.com",
        subject: `google-${scenario.label.replace(/ /gu, "-")}`,
        ...scenario.input,
        returnTo: "/interaction/interaction-123456?oidc_client_id=client-project-a",
        trustedClientAddress: "198.51.100.10",
        now
      }), /Google sign-in could not be completed/u, scenario.label);
      assert.equal(observed.rateLimitChecks, 1, `${scenario.label} consumes one persisted signup attempt`);
      assert.equal(observed.rateLimitAttempts, 1, `${scenario.label} remains counted after the signup is rejected`);
      assert.equal(observed.userCreates.length, 0, `${scenario.label} cannot create an account`);
      assert.equal(observed.identityCreates.length, 0, `${scenario.label} cannot create a federated link`);
      assert.equal(observed.grantCreates.length, 0, `${scenario.label} cannot receive project access`);
    });
  }
});

test("the sixth rejected Google signup attempt is blocked after five attempts persist", async () => {
  const resolve = (federation as unknown as { resolveGoogleFederatedLoginUserId?: (input: Record<string, unknown>) => Promise<string | null> } | undefined)?.resolveGoogleFederatedLoginUserId;
  if (!resolve) {
    assert.fail("Google signup attempts must retain a five-attempt source budget across rejected requests");
    return;
  }

  await withGoogleSignupScenario({}, async (observed) => {
    const now = new Date("2026-12-23T19:00:00.000Z");
    for (let attempt = 0; attempt < 6; attempt += 1) {
      await assert.rejects(resolve({
        issuer: "https://accounts.google.com",
        subject: `unverified-google-subject-${attempt}`,
        email: `unverified-${attempt}@example.test`,
        emailVerified: false,
        returnTo: "/interaction/interaction-123456?oidc_client_id=client-project-a",
        trustedClientAddress: "198.51.100.10",
        now
      }), /Google sign-in could not be completed/u);
    }
    assert.equal(observed.rateLimitChecks, 6);
    assert.equal(observed.rateLimitAttempts, 5, "the blocked sixth attempt must not change the persisted budget");
    assert.equal(observed.userCreates.length, 0);
    assert.equal(observed.identityCreates.length, 0);
    assert.equal(observed.grantCreates.length, 0);
    assert.equal(observed.auditCreates.length, 0);
  });
});

test("a failed account transaction does not refund a persisted Google signup attempt", async () => {
  const resolve = (federation as unknown as { resolveGoogleFederatedLoginUserId?: (input: Record<string, unknown>) => Promise<string | null> } | undefined)?.resolveGoogleFederatedLoginUserId;
  if (!resolve) {
    assert.fail("Google signup attempts must persist outside the account creation transaction");
    return;
  }

  await withGoogleSignupScenario({ failUserCreate: true }, async (observed) => {
    await assert.rejects(resolve({
      issuer: "https://accounts.google.com",
      subject: "database-failure-google-subject",
      email: "database-failure@example.test",
      emailVerified: true,
      returnTo: "/interaction/interaction-123456?oidc_client_id=client-project-a",
      trustedClientAddress: "198.51.100.10"
    }), /Google sign-in could not be completed/u);
    assert.equal(observed.rateLimitAttempts, 1, "the independently committed attempt survives a later transaction rollback");
    assert.equal(observed.userCreates.length, 0);
    assert.equal(observed.identityCreates.length, 0);
    assert.equal(observed.grantCreates.length, 0);
    assert.equal(observed.auditCreates.length, 0);
  });
});

test("expired Google signup interactions are rejected before writes after reservation and on retry", async () => {
  const resolve = (federation as unknown as { resolveGoogleFederatedLoginUserId?: (input: Record<string, unknown>) => Promise<string | null> } | undefined)?.resolveGoogleFederatedLoginUserId;
  if (!resolve) {
    assert.fail("Google self-registration must recheck interaction expiry at each write attempt");
    return;
  }

  const beforeExpiry = new Date("2026-12-23T19:00:00.000Z");
  const expiresAt = new Date(beforeExpiry.getTime() + 1_000);
  const afterExpiry = new Date(expiresAt.getTime() + 1);
  const scenarios = [
    {
      label: "between quota reservation and the first write",
      clockValues: [beforeExpiry, beforeExpiry, afterExpiry]
    },
    {
      label: "before a serializable retry",
      clockValues: [beforeExpiry, beforeExpiry, beforeExpiry, afterExpiry],
      conflictFirstWriteTransaction: true
    }
  ];

  for (const scenario of scenarios) {
    let clockIndex = 0;
    await withGoogleSignupScenario({
      interactionExpiresAt: expiresAt,
      conflictFirstWriteTransaction: scenario.conflictFirstWriteTransaction
    }, async (observed) => {
      const userId = await resolve({
        issuer: "https://accounts.google.com",
        subject: `expired-interaction-${scenario.label.replace(/ /gu, "-")}`,
        email: "expired-interaction@example.test",
        emailVerified: true,
        returnTo: "/interaction/interaction-123456?oidc_client_id=client-project-a",
        trustedClientAddress: "198.51.100.10",
        now: beforeExpiry,
        clock: () => scenario.clockValues[Math.min(clockIndex++, scenario.clockValues.length - 1)]
      });

      assert.equal(userId, null, scenario.label);
      assert.equal(observed.rateLimitAttempts, 1, "the already committed quota reservation is retained");
      assert.equal(observed.userCreates.length, 0, "an expired interaction cannot create a USER");
      assert.equal(observed.identityCreates.length, 0, "an expired interaction cannot create a Google identity link");
      assert.equal(observed.grantCreates.length, 0, "an expired interaction cannot grant project access");
      assert.equal(observed.auditCreates.length, 0, "an expired interaction cannot record account or access success");
    });
  }
});

test("Google signup compares the e-mail literally, not as an ILIKE pattern", async () => {
  await withGoogleSignupScenario({ storedEmail: "johnXdoe@example.test" }, async (observed) => {
    const userId = await federation!.resolveGoogleFederatedLoginUserId({
      issuer: "https://accounts.google.com",
      subject: "underscore-google-subject",
      email: "john_doe@example.test",
      emailVerified: true,
      returnTo: "/interaction/interaction-123456?oidc_client_id=client-project-a",
      trustedClientAddress: "198.51.100.10"
    });
    assert.equal(userId, "new-google-user", "another person's address must not count as this one");
    assert.equal(observed.userCreates.length, 1);
  });

  await withGoogleSignupScenario({ storedEmail: "John_Doe@example.test" }, async (observed) => {
    await assert.rejects(federation!.resolveGoogleFederatedLoginUserId({
      issuer: "https://accounts.google.com",
      subject: "case-collision-google-subject",
      email: "john_doe@example.test",
      emailVerified: true,
      returnTo: "/interaction/interaction-123456?oidc_client_id=client-project-a",
      trustedClientAddress: "198.51.100.10"
    }), /Google sign-in could not be completed/u);
    assert.equal(observed.userCreates.length, 0, "the same address in another case still collides");
  });
});

function matchesIlike(value: string, pattern: string): boolean {
  const source = pattern.replace(/\\(.)|([%_])|([.*+?^${}()|[\]\\])/gu, (_match, escaped, wildcard, special) =>
    wildcard ? (wildcard === "%" ? ".*" : ".") : special ? `\\${special}` : /[.*+?^${}()|[\]\\]/u.test(escaped) ? `\\${escaped}` : escaped);
  return new RegExp(`^${source}$`, "iu").test(value);
}

test("an existing Google-linked user with an active grant does not spend signup attempts", async () => {
  const resolve = (federation as unknown as { resolveGoogleFederatedLoginUserId?: (input: Record<string, unknown>) => Promise<string | null> } | undefined)?.resolveGoogleFederatedLoginUserId;
  if (!resolve) {
    assert.fail("an existing Google login must not consume the self-registration source budget");
    return;
  }

  await withGoogleSignupScenario({
    identity: { userId: "linked-user", user: { role: "USER", isActive: true, accountStatus: "ACTIVE" } },
    existingGrant: { revokedAt: null }
  }, async (observed) => {
    const userId = await resolve({
      issuer: "https://accounts.google.com",
      subject: "existing-linked-google-subject",
      emailVerified: false,
      returnTo: "/interaction/interaction-123456?oidc_client_id=client-project-a",
      trustedClientAddress: "198.51.100.10",
      now: new Date("2026-12-23T19:00:00.000Z")
    });
    assert.equal(userId, "linked-user");
    assert.equal(observed.rateLimitChecks, 0);
    assert.equal(observed.rateLimitAttempts, 0);
    assert.equal(observed.grantCreates.length, 0);
  });
});

test("Google OIDC starts keep their independent twenty-attempt source limit", async () => {
  const createAttempt = federation?.createGoogleOidcAttempt;
  if (!createAttempt) {
    assert.fail("Google OIDC starts must retain a separate source rate limit");
    return;
  }

  const originalTransaction = prisma.$transaction;
  const now = new Date("2026-12-23T19:00:00.000Z");
  let attempts = 19;
  let createdAttempts = 0;
  prisma.$transaction = (async (operation: unknown) => {
    const transaction = {
      $queryRaw: async () => [],
      loginRateLimit: {
        findUnique: async () => ({ attempts, windowStartedAt: now, blockedUntil: attempts >= 20 ? new Date(now.getTime() + 60_000) : null }),
        update: async ({ data }: { data: { attempts: number } }) => { attempts = data.attempts; return {}; }
      },
      googleOidcAttempt: {
        create: async ({ data }: { data: { expiresAt: Date } }) => {
          createdAttempts += 1;
          return { id: `google-attempt-${createdAttempts}`, expiresAt: data.expiresAt };
        }
      }
    };
    if (typeof operation !== "function") throw new Error("Expected callback transaction");
    return operation(transaction);
  }) as typeof originalTransaction;
  try {
    await createAttempt({
      material: createGoogleOidcAttemptMaterial(), intent: "LOGIN", returnTo: "/",
      trustedClientAddress: "198.51.100.10", now
    });
    assert.equal(attempts, 20);
    assert.equal(createdAttempts, 1);
    await assert.rejects(createAttempt({
      material: createGoogleOidcAttemptMaterial(), intent: "LOGIN", returnTo: "/",
      trustedClientAddress: "198.51.100.10", now
    }), /Google sign-in could not be completed/u);
    assert.equal(attempts, 20);
    assert.equal(createdAttempts, 1, "the twenty-first start is rejected before an OIDC attempt is created");
  } finally {
    prisma.$transaction = originalTransaction;
  }
});

test("an existing linked USER without a grant receives this connection only, while a revoked grant stays revoked", async () => {
  const resolve = (federation as unknown as { resolveGoogleFederatedLoginUserId?: (input: Record<string, unknown>) => Promise<string | null> } | undefined)?.resolveGoogleFederatedLoginUserId;
  if (!resolve) {
    assert.fail("Google self-registration must grant an opted-in connection to an existing linked USER without reviving revoked access");
    return;
  }

  const linkedIdentity = { userId: "linked-user", user: { role: "USER", isActive: true, accountStatus: "ACTIVE" } };
  await withGoogleSignupScenario({ identity: linkedIdentity }, async (observed) => {
    const userId = await resolve({
      issuer: "https://accounts.google.com", subject: "linked-google-subject", emailVerified: false,
      returnTo: "/interaction/interaction-123456?oidc_client_id=client-project-a",
      trustedClientAddress: "198.51.100.10"
    });
    assert.equal(userId, "linked-user");
    assert.deepEqual(observed.grantCreates, [{ userId: "linked-user", connectionId: "connection-project-a", grantedByUserId: null }]);
    assert.equal(observed.userCreates.length, 0);
    assert.deepEqual(observed.auditCreates.map((entry) => entry.eventType), ["PROJECT_ACCESS_GRANTED"]);
    assert.equal(observed.rateLimitAttempts, 1, "granting an unprovisioned connection counts as one signup attempt");
    assert.deepEqual(observed.writeOrder, ["reservation", "grant", "audit"]);
  });

  await withGoogleSignupScenario({ identity: linkedIdentity, existingGrant: { revokedAt: new Date("2026-12-22T12:00:00.000Z") } }, async (observed) => {
    await assert.rejects(resolve({
      issuer: "https://accounts.google.com", subject: "linked-google-subject", email: "linked@example.test", emailVerified: true,
      returnTo: "/interaction/interaction-123456?oidc_client_id=client-project-a",
      trustedClientAddress: "198.51.100.10"
    }), /Google sign-in could not be completed/u);
    assert.equal(observed.grantCreates.length, 0);
    assert.equal(observed.grantUpdates, 0, "self-signup must never clear a grant revocation");
    assert.equal(observed.auditCreates.length, 0);
    assert.equal(observed.rateLimitAttempts, 0, "a revoked grant cannot spend the self-registration budget");
  });
});

test("suspended linked accounts cannot be revived through an opted-in connection", async () => {
  const resolve = (federation as unknown as { resolveGoogleFederatedLoginUserId?: (input: Record<string, unknown>) => Promise<string | null> } | undefined)?.resolveGoogleFederatedLoginUserId;
  if (!resolve) {
    assert.fail("Google self-registration must fail closed for suspended linked accounts");
    return;
  }

  await withGoogleSignupScenario({
    identity: { userId: "suspended-user", user: { role: "USER", isActive: false, accountStatus: "INACTIVE" } },
    accountActive: false
  }, async (observed) => {
    await assert.rejects(resolve({
      issuer: "https://accounts.google.com", subject: "suspended-google-subject", email: "suspended@example.test", emailVerified: true,
      returnTo: "/interaction/interaction-123456?oidc_client_id=client-project-a",
      trustedClientAddress: "198.51.100.10"
    }), /Google sign-in could not be completed/u);
    assert.equal(observed.userCreates.length, 0);
    assert.equal(observed.grantCreates.length, 0);
  });
});

test("a disabled or mismatched OIDC signup context keeps the current linked-login behavior", async () => {
  const resolve = (federation as unknown as { resolveGoogleFederatedLoginUserId?: (input: Record<string, unknown>) => Promise<string | null> } | undefined)?.resolveGoogleFederatedLoginUserId;
  if (!resolve) {
    assert.fail("Google self-registration must require a matching opted-in OIDC interaction");
    return;
  }

  const linkedIdentity = { userId: "linked-user", user: { role: "USER", isActive: true, accountStatus: "ACTIVE" } };
  await withGoogleSignupScenario({ connectionAllowed: false, identity: linkedIdentity }, async (observed) => {
    assert.equal(await resolve({
      issuer: "https://accounts.google.com", subject: "linked-google-subject", email: "linked@example.test", emailVerified: true,
      returnTo: "/interaction/interaction-123456?oidc_client_id=client-project-a",
      trustedClientAddress: "198.51.100.10"
    }), "linked-user");
    assert.equal(observed.grantCreates.length, 0);
  });

  await withGoogleSignupScenario({ interactionExists: false }, async (observed) => {
    assert.equal(await resolve({
      issuer: "https://accounts.google.com", subject: "unlinked-google-subject", email: "new@example.test", emailVerified: true,
      returnTo: "/interaction/interaction-123456?oidc_client_id=client-project-a",
      trustedClientAddress: "198.51.100.10"
    }), null);
    assert.equal(observed.userCreates.length, 0, "a caller cannot self-register against a forged or expired interaction");
  });
});

test("Google signup does not provision when the connection is enabled after a no-reservation precheck", async () => {
  const resolve = (federation as unknown as { resolveGoogleFederatedLoginUserId?: (input: Record<string, unknown>) => Promise<string | null> } | undefined)?.resolveGoogleFederatedLoginUserId;
  if (!resolve) {
    assert.fail("Google signup must not provision without a confirmed quota reservation");
    return;
  }

  await withGoogleSignupScenario({ connectionAllowed: false, enableConnectionAfterPrecheck: true }, async (observed) => {
    const userId = await resolve({
      issuer: "https://accounts.google.com",
      subject: "late-enabled-google-subject",
      email: "late-enabled@example.test",
      emailVerified: true,
      returnTo: "/interaction/interaction-123456?oidc_client_id=client-project-a",
      trustedClientAddress: "198.51.100.10",
      now: new Date()
    });

    assert.equal(userId, null);
    assert.equal(observed.rateLimitChecks, 0);
    assert.equal(observed.userCreates.length, 0);
    assert.equal(observed.identityCreates.length, 0);
    assert.equal(observed.grantCreates.length, 0);
    assert.equal(observed.auditCreates.length, 0);
    assert.deepEqual(observed.writeOrder, []);
  });

  await withGoogleSignupScenario({
    connectionAllowed: false,
    enableConnectionAfterPrecheck: true,
    identity: { userId: "linked-user", user: { role: "USER", isActive: true, accountStatus: "ACTIVE" } }
  }, async (observed) => {
    const userId = await resolve({
      issuer: "https://accounts.google.com",
      subject: "late-enabled-linked-google-subject",
      emailVerified: false,
      returnTo: "/interaction/interaction-123456?oidc_client_id=client-project-a",
      trustedClientAddress: "198.51.100.10",
      now: new Date()
    });

    assert.equal(userId, "linked-user");
    assert.equal(observed.rateLimitAttempts, 0);
    assert.equal(observed.userCreates.length, 0);
    assert.equal(observed.identityCreates.length, 0);
    assert.equal(observed.grantCreates.length, 0);
    assert.equal(observed.auditCreates.length, 0);
    assert.deepEqual(observed.writeOrder, []);
  });
});

test("Google self-registration is rate-limited before account, identity, grant, or audit writes", async () => {
  const resolve = (federation as unknown as { resolveGoogleFederatedLoginUserId?: (input: Record<string, unknown>) => Promise<string | null> } | undefined)?.resolveGoogleFederatedLoginUserId;
  if (!resolve) {
    assert.fail("Google self-registration must have a separate bounded source rate limit");
    return;
  }

  await withGoogleSignupScenario({ rateLimitAttempts: 5 }, async (observed) => {
    await assert.rejects(resolve({
      issuer: "https://accounts.google.com", subject: "rate-limited-google-subject", email: "rate-limited@example.test", emailVerified: true,
      returnTo: "/interaction/interaction-123456?oidc_client_id=client-project-a",
    trustedClientAddress: "198.51.100.10",
    now: new Date("2026-12-23T19:00:00.000Z")
    }), /Google sign-in could not be completed/u);
    assert.equal(observed.userCreates.length, 0);
    assert.equal(observed.identityCreates.length, 0);
    assert.equal(observed.grantCreates.length, 0);
    assert.equal(observed.auditCreates.length, 0);
  });
});

test("Google identity linking rejects a session owned by another account", async () => {
  const complete = federation?.completeGoogleIdentityLink;
  if (!complete) {
    assert.fail("Google account linking must remain bound to its initiating Virki session");
    return;
  }
  const originalTransaction = prisma.$transaction;
  let federatedCreateCalled = false;
  const now = new Date("2026-12-18T19:00:00.000Z");
  prisma.$transaction = (async (operation: unknown) => {
    const transaction = {
      googleOidcAttempt: {
        findUnique: async () => ({
          id: "attempt-215", intent: "LINK", userId: "user-expected", sessionId: "session-current",
          expiresAt: new Date(now.getTime() + 60_000), consumedAt: now, createdAt: now
        })
      },
      $queryRaw: async () => [{ id: "locked" }],
      session: {
        findUnique: async () => ({
          id: "session-current", userId: "different-user", createdAt: now, expiresAt: new Date(now.getTime() + 60_000),
          revokedAt: null, authenticationMethods: ["pwd", "otp", "mfa"],
          user: { role: "USER", isActive: true, accountStatus: "ACTIVE" }
        })
      },
      federatedIdentity: { create: async () => { federatedCreateCalled = true; return {}; } }
    };
    if (typeof operation !== "function") throw new Error("Expected callback transaction");
    return operation(transaction);
  }) as typeof originalTransaction;
  try {
    await assert.rejects(complete({ attemptId: "attempt-215", issuer: "https://accounts.google.com", subject: "subject", now }), /Google sign-in could not be completed/u);
    assert.equal(federatedCreateCalled, false);
  } finally {
    prisma.$transaction = originalTransaction;
  }
});

test("Google identity collision fails without changing an existing provider link", async () => {
  const complete = federation?.completeGoogleIdentityLink;
  if (!complete) {
    assert.fail("Google identity uniqueness conflicts must fail without taking over an account");
    return;
  }
  const hashSubject = federation?.hashGoogleSubject;
  if (!hashSubject) {
    assert.fail("Google identity collision verification requires the canonical subject hash");
    return;
  }
  const originalTransaction = prisma.$transaction;
  const now = new Date("2026-12-18T19:00:00.000Z");
  let insertData: unknown;
  prisma.$transaction = (async (operation: unknown) => {
    const transaction = {
      googleOidcAttempt: {
        findUnique: async () => ({
          id: "attempt-215", intent: "LINK", userId: "user-current", sessionId: "session-current",
          expiresAt: new Date(now.getTime() + 60_000), consumedAt: now, createdAt: now
        })
      },
      $queryRaw: async () => [{ id: "locked" }],
      session: {
        findUnique: async () => ({
          id: "session-current", userId: "user-current", createdAt: now, expiresAt: new Date(now.getTime() + 60_000),
          revokedAt: null, authenticationMethods: ["pwd", "otp", "mfa"],
          user: { role: "USER", isActive: true, accountStatus: "ACTIVE" }
        })
      },
      federatedIdentity: {
        create: async ({ data }: { data: unknown }) => {
          insertData = data;
          throw Object.assign(new Error("unique provider collision"), { code: "P2002" });
        }
      }
    };
    if (typeof operation !== "function") throw new Error("Expected callback transaction");
    return operation(transaction);
  }) as typeof originalTransaction;
  try {
    await assert.rejects(complete({ attemptId: "attempt-215", issuer: "https://accounts.google.com", subject: "already-linked", now }), /Google sign-in could not be completed/u);
    assert.deepEqual(insertData, {
      userId: "user-current",
      issuer: "https://accounts.google.com",
      subjectHash: hashSubject("https://accounts.google.com", "already-linked")
    });
  } finally {
    prisma.$transaction = originalTransaction;
  }
});

test("Google link callback rejects an attempt removed while unlinking", async () => {
  const complete = federation?.completeGoogleIdentityLink;
  if (!complete) {
    assert.fail("Google identity links must revalidate their pending attempt after taking the account lock");
    return;
  }
  const originalTransaction = prisma.$transaction;
  const now = new Date("2026-12-18T19:00:00.000Z");
  let pendingAttemptLockChecked = false;
  let federatedCreateCalled = false;
  const queries: string[] = [];
  prisma.$transaction = (async (operation: unknown) => {
    const transaction = {
      googleOidcAttempt: {
        findUnique: async () => ({
          id: "attempt-unlinked", intent: "LINK", userId: "user-current", sessionId: "session-current",
          expiresAt: new Date(now.getTime() + 60_000), consumedAt: now, createdAt: now
        })
      },
      $queryRaw: async (parts: { join: (separator?: string) => string }) => {
        const query = parts.join("");
        queries.push(query);
        if (query.includes('FROM "User"')) return [{ id: "user-current" }];
        if (query.includes('FROM "GoogleOidcAttempt"')) {
          pendingAttemptLockChecked = true;
          return [];
        }
        if (query.includes('FROM "Session"')) return [{ id: "session-current" }];
        return [{ id: "locked" }];
      },
      session: {
        findUnique: async () => ({
          id: "session-current", userId: "user-current", createdAt: now, expiresAt: new Date(now.getTime() + 60_000),
          revokedAt: null, authenticationMethods: ["federated", "otp", "mfa"],
          user: { role: "USER", isActive: true, accountStatus: "ACTIVE" }
        })
      },
      federatedIdentity: { create: async () => { federatedCreateCalled = true; return {}; } },
      auditLog: { create: async () => ({ id: "audit-link" }) }
    };
    if (typeof operation !== "function") throw new Error("Expected callback transaction");
    return operation(transaction);
  }) as typeof originalTransaction;
  try {
    await assert.rejects(
      complete({ attemptId: "attempt-unlinked", issuer: "https://accounts.google.com", subject: "subject", now }),
      /Google sign-in could not be completed/u
    );
    assert.equal(pendingAttemptLockChecked, true, `the callback must lock and revalidate its attempt after locking the user: ${queries.join(" | ")}`);
    assert.equal(federatedCreateCalled, false);
  } finally {
    prisma.$transaction = originalTransaction;
  }
});

test("Google identity unlink rejects a session without recent MFA or passkey proof", async () => {
  const unlink = federation?.unlinkGoogleIdentity;
  if (!unlink) {
    assert.fail("Google identity unlink must be available only through a verified account session");
    return;
  }

  const now = new Date("2026-12-18T19:00:00.000Z");
  let identityDeleteCalls = 0;
  await withGoogleUnlinkTransactions({
    $queryRaw: async () => [{ id: "locked" }],
    session: {
      findUnique: async () => ({
        id: "session-current", userId: "user-current", createdAt: now, expiresAt: new Date(now.getTime() + 60_000),
        revokedAt: null, authenticationMethods: ["pwd"],
        user: { role: "USER", isActive: true, accountStatus: "ACTIVE", passwordHash: "password-hash" }
      })
    },
    federatedIdentity: {
      deleteMany: async () => { identityDeleteCalls += 1; return { count: 1 }; }
    }
  }, async () => {
    await assert.rejects(
      unlink({ userId: "user-current", sessionId: "session-current", now }),
      /Google sign-in could not be completed/u
    );
  });
  assert.equal(identityDeleteCalls, 0, "a session without recent Virki factor proof must keep the Google identity linked");
});

test("Google identity unlink refuses to remove the last available sign-in method", async () => {
  const unlink = federation?.unlinkGoogleIdentity;
  if (!unlink) {
    assert.fail("Google identity unlink must preserve another usable sign-in method");
    return;
  }
  const now = new Date("2026-12-18T19:00:00.000Z");
  let identityDeleteCalls = 0;
  await withGoogleUnlinkTransactions({
    $queryRaw: async () => [{ id: "locked" }],
    session: {
      findUnique: async () => ({
        id: "session-current", userId: "user-current", createdAt: now, expiresAt: new Date(now.getTime() + 60_000),
        revokedAt: null, authenticationMethods: ["federated", "mfa"],
        user: { role: "USER", isActive: true, accountStatus: "ACTIVE", passwordHash: null }
      })
    },
    passkeyCredential: { count: async () => 0 },
    federatedIdentity: { deleteMany: async () => { identityDeleteCalls += 1; return { count: 1 }; } }
  }, async () => {
    await assert.rejects(
      unlink({ userId: "user-current", sessionId: "session-current", passkeyRpId: "portal.example.test", now }),
      /Google sign-in could not be completed/u
    );
  });
  assert.equal(identityDeleteCalls, 0);
});

test("Google identity unlink cannot target an identity through another account's session", async () => {
  const unlink = federation?.unlinkGoogleIdentity;
  if (!unlink) {
    assert.fail("Google identity unlink must bind its account to the active Virki session");
    return;
  }
  const now = new Date("2026-12-18T19:00:00.000Z");
  let sessionLookupCalls = 0;
  let identityDeleteCalls = 0;
  await withGoogleUnlinkTransactions({
    $queryRaw: async () => sessionLookupCalls++ === 0 ? [{ id: "locked-account" }] : [],
    session: { findUnique: async () => { throw new Error("The mismatched account must fail before loading the session"); } },
    federatedIdentity: { deleteMany: async () => { identityDeleteCalls += 1; return { count: 1 }; } }
  }, async () => {
    await assert.rejects(
      unlink({ userId: "user-other-account", sessionId: "session-current", now }),
      /Google sign-in could not be completed/u
    );
  });
  assert.equal(identityDeleteCalls, 0);
});

test("Google identity unlink removes pending links, revokes other federated sessions, and rejects repetition", async () => {
  const unlink = federation?.unlinkGoogleIdentity;
  if (!unlink) {
    assert.fail("Google identity unlink must revoke stale link attempts and other Google sessions");
    return;
  }
  const envKeys = ["VIRKI_GOOGLE_OIDC_CLIENT_ID", "VIRKI_GOOGLE_OIDC_CLIENT_SECRET"] as const;
  const before = Object.fromEntries(envKeys.map((key) => [key, process.env[key]]));
  const now = new Date("2026-12-18T19:00:00.000Z");
  let linked = true;
  let pendingAttemptFilter: unknown;
  let federatedCeremonyFilter: unknown;
  let sessionRevocationFilter: unknown;
  let auditData: unknown;
  let auditEvents = 0;
  await withGoogleUnlinkTransactions({
    $queryRaw: async () => [{ id: "locked" }],
    session: {
      findUnique: async () => ({
        id: "session-current", userId: "user-current", createdAt: now, expiresAt: new Date(now.getTime() + 60_000),
        revokedAt: null, authenticationMethods: ["federated", "otp", "mfa"],
        user: { role: "USER", isActive: true, accountStatus: "ACTIVE", passwordHash: "password-hash" }
      }),
      updateMany: async ({ where }: { where: unknown }) => { sessionRevocationFilter = where; return { count: 2 }; }
    },
    federatedIdentity: {
      deleteMany: async () => {
        if (!linked) return { count: 0 };
        linked = false;
        return { count: 1 };
      }
    },
    googleOidcAttempt: {
      deleteMany: async ({ where }: { where: unknown }) => { pendingAttemptFilter = where; return { count: 3 }; }
    },
    deviceChallenge: {
      updateMany: async ({ where }: { where: unknown }) => { federatedCeremonyFilter = where; return { count: 2 }; }
    },
    auditLog: { create: async ({ data }: { data: unknown }) => { auditEvents += 1; auditData = data; return { id: "audit-1" }; } }
  }, async () => {
    for (const key of envKeys) delete process.env[key];
    try {
      await unlink({ userId: "user-current", sessionId: "session-current", now });
      await assert.rejects(unlink({ userId: "user-current", sessionId: "session-current", now }), /Google sign-in could not be completed/u);
    } finally {
      for (const key of envKeys) {
        if (before[key] === undefined) delete process.env[key];
        else Reflect.set(process.env, key, before[key]);
      }
    }
  });
  assert.equal(linked, false);
  assert.deepEqual(pendingAttemptFilter, { userId: "user-current", intent: "LINK" });
  assert.deepEqual(federatedCeremonyFilter, {
    userId: "user-current", primaryAuthenticationMethod: "federated",
    status: { in: ["PENDING", "VERIFIED"] }, consumedAt: null
  });
  assert.deepEqual(sessionRevocationFilter, {
    userId: "user-current", id: { not: "session-current" }, authenticationMethods: { has: "federated" }, revokedAt: null,
    expiresAt: { gt: now }
  });
  assert.equal(auditEvents, 1, "only the first unlink is recorded as a successful account change");
  assert.equal((auditData as { eventType?: string }).eventType, "ACCOUNT_STATE_CHANGED");
  assert.equal((auditData as { result?: string }).result, "SUCCESS");
  assert.equal((auditData as { actorUserId?: string }).actorUserId, "user-current");
  assert.equal((auditData as { resource?: string }).resource, "identity.federated");
});

test("Google identity unlink accepts an active passkey as the remaining sign-in method", async () => {
  const unlink = federation?.unlinkGoogleIdentity;
  if (!unlink) {
    assert.fail("An active USER passkey must count as another usable sign-in method");
    return;
  }
  const now = new Date("2026-12-18T19:00:00.000Z");
  let passkeyQuery: unknown;
  await withGoogleUnlinkTransactions({
    $queryRaw: async () => [{ id: "locked" }],
    session: {
      findUnique: async () => ({
        id: "session-current", userId: "user-current", createdAt: now, expiresAt: new Date(now.getTime() + 60_000),
        revokedAt: null, authenticationMethods: ["webauthn"],
        user: { role: "USER", isActive: true, accountStatus: "ACTIVE", passwordHash: null }
      }),
      updateMany: async () => ({ count: 0 })
    },
    passkeyCredential: { count: async (input: unknown) => { passkeyQuery = input; return 1; } },
    federatedIdentity: { deleteMany: async () => ({ count: 1 }) },
    googleOidcAttempt: { deleteMany: async () => ({ count: 0 }) },
    auditLog: { create: async () => ({ id: "audit-unlink" }) }
  }, async () => {
    await unlink({ userId: "user-current", sessionId: "session-current", passkeyRpId: "portal.example.test", now });
  });
  assert.deepEqual(passkeyQuery, { where: { userId: "user-current", rpID: "portal.example.test", revokedAt: null } });
});

test("Google identity unlink rate-limits repeated requests per account", async () => {
  const unlink = federation?.unlinkGoogleIdentity;
  if (!unlink) {
    assert.fail("Google identity unlink must limit repeated requests per account");
    return;
  }
  const now = new Date("2026-12-18T19:00:00.000Z");
  let accountAndSessionQueries = 0;
  await withGoogleUnlinkTransactions({
    $queryRaw: async () => { accountAndSessionQueries += 1; return [{ id: "locked" }]; },
    session: {
      findUnique: async () => ({
        id: "session-current", userId: "user-current", createdAt: now, expiresAt: new Date(now.getTime() + 60_000),
        revokedAt: null, authenticationMethods: ["pwd"],
        user: { role: "USER", isActive: true, accountStatus: "ACTIVE", passwordHash: "password-hash" }
      })
    }
  }, async () => {
    for (let attempt = 0; attempt < 6; attempt += 1) {
      await assert.rejects(
        unlink({ userId: "user-current", sessionId: "session-current", now }),
        /Google sign-in could not be completed/u
      );
    }
  });
  assert.equal(accountAndSessionQueries, 10, "the sixth request must be rejected before the account/session transaction");
});

test("federated second-factor verification rejects a ceremony after its Google identity is unlinked", async () => {
  const originalTransaction = prisma.$transaction;
  const originalNodeEnv = process.env.NODE_ENV;
  process.env.NODE_ENV = "test";
  const now = new Date("2026-12-23T12:00:00.000Z");
  const ceremonyId = "google-unlink-ceremony-abcdefghijkl";
  const deviceToken = createGoogleOidcAttemptMaterial().state;
  const userId = "google-unlink-user";
  const email = "google-unlink@example.invalid";
  const challenge = {
    id: "google-unlink-challenge",
    userId,
    deviceIdHash: hashDeviceToken(deviceToken),
    emailAddressHash: hashEmailAddress(email),
    codeHash: hashSecurityCode("123456"),
    requiresTotp: false,
    factorChoice: "EMAIL",
    primaryAuthenticationMethod: "federated",
    status: "PENDING",
    expiresAt: new Date(now.getTime() + 60_000),
    consumedAt: null,
    user: {
      email,
      emailNormalized: email,
      role: "USER",
      isActive: true,
      accountStatus: "ACTIVE",
      secondFactorMethod: "EMAIL",
      totpFactor: null
    }
  };
  const rateLimits = new Map<string, Record<string, unknown>>();
  let identityLookups = 0;
  let sessionsCreated = 0;
  const transaction = {
    $queryRaw: async (query: TemplateStringsArray) =>
      query.join("").includes('FROM "User"') ? [{ id: userId }] : [],
    user: { update: async () => ({}) },
    deviceChallenge: {
      findUnique: async () => challenge,
      updateMany: async ({ data }: { data: Record<string, unknown> }) => {
        Object.assign(challenge, data);
        return { count: 1 };
      }
    },
    loginRateLimit: {
      findUnique: async ({ where }: { where: { identifierHash: string } }) => rateLimits.get(where.identifierHash) ?? null,
      create: async ({ data }: { data: Record<string, unknown> & { identifierHash: string } }) => {
        rateLimits.set(data.identifierHash, data);
        return data;
      },
      update: async ({ where, data }: { where: { identifierHash: string }; data: Record<string, unknown> }) => {
        const next = { ...rateLimits.get(where.identifierHash), ...data };
        rateLimits.set(where.identifierHash, next);
        return next;
      }
    },
    trustedDevice: {
      upsert: async () => ({}),
      updateMany: async () => ({ count: 1 })
    },
    federatedIdentity: {
      findUnique: async () => { identityLookups += 1; return null; }
    },
    session: {
      create: async () => { sessionsCreated += 1; return { id: "unexpected-federated-session" }; }
    },
    auditLog: { create: async () => ({ id: "audit-login" }) }
  };
  prisma.$transaction = (async (operation: unknown) => {
    if (typeof operation !== "function") throw new Error("Expected callback transaction");
    return operation(transaction);
  }) as typeof originalTransaction;
  try {
    await assert.rejects(
      verifyLoginEmailCode(ceremonyId, "123456", deviceToken, now, "USER"),
      SecurityMutationError
    );
    assert.equal(identityLookups, 1, "session issuance must recheck the active Google identity");
    assert.equal(sessionsCreated, 0, "a ceremony cannot create a session after unlink commits");
  } finally {
    prisma.$transaction = originalTransaction;
    if (originalNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = originalNodeEnv;
  }
});

function hashAttempt(kind: string, value: string): string {
  return createHash("sha256").update(`Virki Google OIDC ${kind} v1\0`, "utf8").update(value, "utf8").digest("hex");
}

async function withGoogleUnlinkTransactions<T>(mainTransaction: Record<string, unknown>, operation: () => Promise<T>): Promise<T> {
  const originalTransaction = prisma.$transaction;
  let transactionCount = 0;
  let rateLimit: { attempts: number; windowStartedAt: Date; blockedUntil: Date | null; expiresAt: Date } | null = null;
  const rateLimitTransaction = {
    $queryRaw: async () => [],
    loginRateLimit: {
      findUnique: async () => rateLimit,
      create: async ({ data }: { data: typeof rateLimit & Record<string, unknown> }) => {
        rateLimit = data as NonNullable<typeof rateLimit>;
        return rateLimit;
      },
      update: async ({ data }: { data: Partial<NonNullable<typeof rateLimit>> }) => {
        rateLimit = { ...rateLimit!, ...data };
        return rateLimit;
      }
    }
  };
  prisma.$transaction = (async (transactionOperation: unknown) => {
    const suppliedDeviceChallenge = mainTransaction.deviceChallenge;
    const deviceChallenge = typeof suppliedDeviceChallenge === "object" && suppliedDeviceChallenge !== null
      ? suppliedDeviceChallenge as Record<string, unknown>
      : {};
    const transaction = transactionCount++ % 2 === 0 ? rateLimitTransaction : {
      ...mainTransaction,
      deviceChallenge: { updateMany: async () => ({ count: 0 }), ...deviceChallenge }
    };
    if (typeof transactionOperation !== "function") throw new Error("Expected callback transaction");
    return transactionOperation(transaction);
  }) as typeof originalTransaction;
  try {
    return await operation();
  } finally {
    prisma.$transaction = originalTransaction;
  }
}

type GoogleSignupScenario = {
  storedEmail?: string;
  interactionExists?: boolean;
  interactionExpiresAt?: Date;
  connectionAllowed?: boolean;
  enableConnectionAfterPrecheck?: boolean;
  conflictFirstWriteTransaction?: boolean;
  identity?: { userId: string; user: { role: string; isActive: boolean; accountStatus: string } } | null;
  accountActive?: boolean;
  emailAccount?: { id: string } | null;
  existingGrant?: { revokedAt: Date | null } | null;
  rateLimitAttempts?: number;
  failUserCreate?: boolean;
};

type GoogleSignupObserved = {
  userCreates: Array<Record<string, unknown>>;
  identityCreates: Array<Record<string, unknown>>;
  grantCreates: Array<Record<string, unknown>>;
  grantUpdates: number;
  auditCreates: Array<Record<string, unknown>>;
  interactionLookups: unknown[];
  rateLimitChecks: number;
  rateLimitAttempts: number;
  writeOrder: string[];
};

async function withGoogleSignupScenario<T>(scenario: GoogleSignupScenario, operation: (observed: GoogleSignupObserved) => Promise<T>): Promise<T> {
  const originalTransaction = prisma.$transaction;
  const originalIdentityFind = prisma.federatedIdentity.findUnique;
  const originalNodeEnv = process.env.NODE_ENV;
  const now = new Date("2026-12-23T19:00:00.000Z");
  const interactionExpiresAt = scenario.interactionExpiresAt ?? new Date(Date.now() + 60_000);
  const identity = scenario.identity ?? null;
  let connectionAllowed = scenario.connectionAllowed !== false;
  let transactionCount = 0;
  let rateLimitAttempts = scenario.rateLimitAttempts ?? 0;
  let hasRateLimitEntry = scenario.rateLimitAttempts !== undefined;
  const observed: GoogleSignupObserved = {
    userCreates: [],
    identityCreates: [],
    grantCreates: [],
    grantUpdates: 0,
    auditCreates: [],
    interactionLookups: [],
    rateLimitChecks: 0,
    rateLimitAttempts,
    writeOrder: []
  };
  const transaction = {
    $queryRaw: async (parts: TemplateStringsArray) => {
      const query = parts.join("");
      if (query.includes('FROM "ProjectConnection"')) {
        return connectionAllowed ? [{ id: "connection-project-a" }] : [];
      }
      if (query.includes('FROM "User"')) {
        return scenario.accountActive === false ? [] : [{ id: identity?.userId ?? "new-google-user" }];
      }
      return [];
    },
    oidcArtifact: {
      findFirst: async (input: { where: { expiresAt: { gt: Date } } }) => {
        observed.interactionLookups.push(input);
        const lookupNumber = observed.interactionLookups.length;
        if (scenario.conflictFirstWriteTransaction && lookupNumber === 2) {
          throw Object.assign(new Error("simulated serializable conflict"), { code: "P2034" });
        }
        return scenario.interactionExists === false || interactionExpiresAt <= input.where.expiresAt.gt
          ? null
          : { id: "active-oidc-interaction" };
      }
    },
    projectConnection: {
      findUnique: async () => !connectionAllowed
        ? null
        : { id: "connection-project-a", clientId: "client-project-a", enabled: true, allowGoogleSignup: true }
    },
    federatedIdentity: {
      findUnique: async () => identity,
      create: async ({ data }: { data: Record<string, unknown> }) => {
        observed.writeOrder.push("identity");
        observed.identityCreates.push(data);
        return data;
      }
    },
    user: {
      findFirst: async (input: { where: { OR: [unknown, { email: { equals: string } }] } }) => scenario.storedEmail
        // Prisma sends an insensitive `equals` to PostgreSQL as ILIKE without escaping it.
        ? matchesIlike(scenario.storedEmail, input.where.OR[1].email.equals) ? { id: "other-account" } : null
        : scenario.emailAccount ?? null,
      create: async ({ data }: { data: Record<string, unknown> }) => {
        if (scenario.failUserCreate) throw new Error("simulated account transaction failure");
        observed.writeOrder.push("user");
        observed.userCreates.push(data);
        return { id: "new-google-user" };
      }
    },
    userProjectGrant: {
      findUnique: async () => scenario.existingGrant ?? null,
      create: async ({ data }: { data: Record<string, unknown> }) => {
        observed.writeOrder.push("grant");
        observed.grantCreates.push(data);
        return data;
      },
      update: async () => {
        observed.grantUpdates += 1;
        return {};
      }
    },
    loginRateLimit: {
      findUnique: async () => {
        observed.rateLimitChecks += 1;
        if (!hasRateLimitEntry) return null;
        return {
          attempts: rateLimitAttempts,
          windowStartedAt: now,
          blockedUntil: rateLimitAttempts >= 5 ? new Date(now.getTime() + 60_000) : null
        };
      },
      create: async ({ data }: { data: Record<string, unknown> }) => {
        hasRateLimitEntry = true;
        rateLimitAttempts = data.attempts as number;
        observed.rateLimitAttempts = rateLimitAttempts;
        observed.writeOrder.push("reservation");
        return data;
      },
      update: async ({ data }: { data: Record<string, unknown> }) => {
        rateLimitAttempts = data.attempts as number;
        observed.rateLimitAttempts = rateLimitAttempts;
        observed.writeOrder.push("reservation");
        return data;
      }
    },
    auditLog: {
      create: async ({ data }: { data: Record<string, unknown> }) => {
        observed.writeOrder.push("audit");
        observed.auditCreates.push(data);
        return { id: `google-signup-audit-${observed.auditCreates.length}` };
      }
    }
  };

  process.env.NODE_ENV = "test";
  prisma.federatedIdentity.findUnique = (async () => identity) as unknown as typeof originalIdentityFind;
  prisma.$transaction = (async (operation: unknown) => {
    if (typeof operation !== "function") throw new Error("Expected callback transaction");
    const firstTransaction = transactionCount++ === 0;
    const previousAttempts = rateLimitAttempts;
    const previousEntry = hasRateLimitEntry;
    try {
      const result = await operation(transaction);
      if (firstTransaction && scenario.enableConnectionAfterPrecheck) connectionAllowed = true;
      return result;
    } catch (error) {
      rateLimitAttempts = previousAttempts;
      hasRateLimitEntry = previousEntry;
      observed.rateLimitAttempts = rateLimitAttempts;
      throw error;
    }
  }) as typeof originalTransaction;
  try {
    return await operation(observed);
  } finally {
    prisma.$transaction = originalTransaction;
    prisma.federatedIdentity.findUnique = originalIdentityFind;
    if (originalNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = originalNodeEnv;
  }
}
