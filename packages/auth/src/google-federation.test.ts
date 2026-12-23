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
