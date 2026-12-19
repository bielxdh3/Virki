import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import * as elevationAuthorization from "./elevation-authorization";
import {
  AdministrationMutationError,
  AdministrativePasswordReuseError,
  ELEVATION_SCOPES,
  ELEVATION_SCOPE_ACTIONS,
  UI_ELEVATION_SCOPES,
  isElevationCeremonyOpen,
  requireSecurityElevationInTransaction,
  resolveElevationDuration
} from "./administration";

test("raw administrative expiry checks normalize timestamptz parameters to UTC for Prisma timestamp columns", () => {
  // Prisma persists DateTime as TIMESTAMP(3) without a time zone. Raw Date
  // parameters are timestamptz: a non-UTC PostgreSQL TimeZone otherwise
  // shifts expiration boundaries and can grant stale security elevation.
  const files = [
    ["./elevation-authorization.ts", 3],
    ["./administration.ts", 4]
  ] as const;
  for (const [file, expectedChecks] of files) {
    const source = readFileSync(new URL(file, import.meta.url), "utf8");
    const safeChecks = source.match(/"expiresAt"\s*>\s*\(\$\{(?:now|checkedAt)\} AT TIME ZONE 'UTC'\)/gu) ?? [];
    assert.equal(safeChecks.length, expectedChecks, `${file} must normalize every raw security expiry comparison`);
    assert.doesNotMatch(source, /"expiresAt"\s*>\s*\$\{(?:now|checkedAt)\}/u, "raw expiry checks must not depend on PostgreSQL server timezone");
  }
});

test("an elevation email code expires after ten minutes even when the elevation itself is long-lived", () => {
  const sentAt = new Date("2026-08-01T10:00:00.000Z");
  const manual = resolveElevationDuration({ kind: "MANUAL", confirmed: true }, sentAt);
  const day = resolveElevationDuration({ kind: "TIMED", minutes: 1440 }, sentAt);
  for (const { expiresAt } of [manual, day]) {
    const ceremony = { createdAt: sentAt, expiresAt };
    assert.equal(isElevationCeremonyOpen(ceremony, new Date("2026-08-01T10:09:59.000Z")), true);
    assert.equal(isElevationCeremonyOpen(ceremony, new Date("2026-08-01T10:10:00.000Z")), false);
    assert.equal(isElevationCeremonyOpen(ceremony, new Date("2026-08-02T09:00:00.000Z")), false);
  }
  assert.equal(isElevationCeremonyOpen({ createdAt: sentAt, expiresAt: new Date("2026-08-01T10:05:00.000Z") }, new Date("2026-08-01T10:06:00.000Z")), false);
});

test("elevation duration requires explicit bounded or confirmed manual mode", () => {
  const now = new Date("2026-08-01T10:00:00.000Z");
  assert.deepEqual(resolveElevationDuration({ kind: "TIMED", minutes: 60 }, now), { manualUntilRevoked: false, expiresAt: new Date("2026-08-01T11:00:00.000Z") });
  assert.equal(resolveElevationDuration({ kind: "MANUAL", confirmed: true }, now).manualUntilRevoked, true);
  assert.throws(() => resolveElevationDuration({ kind: "MANUAL", confirmed: false }, now));
  assert.throws(() => resolveElevationDuration({ kind: "TIMED", minutes: 30 as never }, now));
});

test("elevation scope map exposes only implemented UI actions", () => {
  assert.deepEqual(ELEVATION_SCOPES, [
    "ACCOUNT_STATE_CHANGE",
    "PROJECT_ACCESS_CHANGE",
    "PROJECT_CONNECTION_MANAGE",
    "ADMIN_CREDENTIAL_CHANGE"
  ]);
  assert.deepEqual(UI_ELEVATION_SCOPES, ELEVATION_SCOPES);
  assert.equal(ELEVATION_SCOPE_ACTIONS.PROJECT_ACCESS_CHANGE.ui, true);
  assert.equal(ELEVATION_SCOPE_ACTIONS.PROJECT_CONNECTION_MANAGE.ui, true);
  assert.equal(ELEVATION_SCOPE_ACTIONS.ADMIN_CREDENTIAL_CHANGE.ui, true);
});

test("administrative password reuse is a specific mutation rejection", () => {
  const error = new AdministrativePasswordReuseError();
  assert.ok(error instanceof AdministrationMutationError);
  assert.equal(error.name, "AdministrativePasswordReuseError");
});

for (const lockTarget of ["session", "elevation"] as const) test(`transactional elevation rechecks ${lockTarget} expiry after a lock wait`, async () => {
  const now = new Date();
  const expiresAt = new Date(Date.now() + 120);
  const sessionExpiresAt = lockTarget === "session" ? expiresAt : new Date(Date.now() + 60_000);
  const elevationExpiresAt = lockTarget === "elevation" ? expiresAt : new Date(Date.now() + 60_000);
  const waitUntilExpired = async () => {
    const remaining = expiresAt.getTime() - Date.now() + 10;
    if (remaining > 0) await new Promise((resolve) => setTimeout(resolve, remaining));
  };
  const transaction = {
    $queryRaw: async (parts: TemplateStringsArray, ...values: unknown[]) => {
      const sql = parts.join("");
      if (sql.includes('FROM "User" WHERE "id"') && sql.includes("FOR UPDATE")) return [{ id: "admin-id" }];
      if (sql.includes('FROM "AdministrativeCredential"')) return [{ passwordHash: "fixture", keyVersion: 1, status: "ACTIVE", revokedAt: null }];
      if (sql.includes('FROM "User" u JOIN "Session"') && sql.includes("FOR UPDATE OF u, s")) {
        if (lockTarget === "session") await waitUntilExpired();
        return [{ id: "session" }]; // The SELECT predicate was evaluated before its row-lock wait.
      }
      if (sql.includes('FROM "User" u JOIN "Session"')) {
        const checkedAt = values.filter((value): value is Date => value instanceof Date).at(-1) ?? now;
        return sessionExpiresAt > checkedAt ? [{ id: "session" }] : [];
      }
      if (sql.includes('FROM "SecurityElevation"') && sql.includes("FOR UPDATE")) {
        if (lockTarget === "elevation") await waitUntilExpired();
        return [{ id: "elevation", credentialKeyVersion: 1 }]; // The SELECT predicate was evaluated before its row-lock wait.
      }
      if (sql.includes('FROM "SecurityElevation"')) {
        const checkedAt = values.filter((value): value is Date => value instanceof Date).at(-1) ?? now;
        return elevationExpiresAt > checkedAt ? [{ id: "elevation" }] : [];
      }
      throw new Error("Unexpected SQL in the elevation authorization test.");
    }
  };

  await assert.rejects(
    requireSecurityElevationInTransaction(transaction as never, "admin-id", "session-id", "ADMIN_CREDENTIAL_CHANGE", now),
    AdministrationMutationError
  );
});

for (const credentialState of ["current", "rotated", "revoked", "missing-version"] as const) test(`transactional elevation checks ${credentialState} administrative credential`, async () => {
  const transaction = {
    $queryRaw: async (parts: TemplateStringsArray) => {
      const sql = parts.join("");
      if (sql.includes('FROM "User" WHERE "id"')) return [{ id: "admin-id" }];
      if (sql.includes('FROM "User" u JOIN "Session"')) return [{ id: "session-id" }];
      if (sql.includes('FROM "AdministrativeCredential"')) return [{ passwordHash: "fixture", keyVersion: credentialState === "rotated" ? 2 : 1, status: credentialState === "revoked" ? "REVOKED" : "ACTIVE", revokedAt: credentialState === "revoked" ? new Date() : null }];
      if (sql.includes('FROM "SecurityElevation"') && sql.includes("FOR UPDATE")) return [{ id: "elevation-id", credentialKeyVersion: credentialState === "missing-version" ? null : 1 }];
      if (sql.includes('FROM "SecurityElevation"')) return [{ id: "elevation-id" }];
      throw new Error(`Unexpected SQL: ${sql}`);
    }
  };
  const authorization = requireSecurityElevationInTransaction(transaction as never, "admin-id", "session-id", "ADMIN_CREDENTIAL_CHANGE", new Date());
  if (credentialState === "current") await authorization;
  else await assert.rejects(authorization, AdministrationMutationError);
});

test("ADMIN elevation must be rechecked with fresh DB time after blocking mutation writes", async () => {
  type LateGuard = (tx: never, userId: string, sessionId: string, scope: string) => Promise<void>;
  const guard = (elevationAuthorization as unknown as { assertSecurityElevationCurrentAfterWrite?: LateGuard })
    .assertSecurityElevationCurrentAfterWrite;
  assert.equal(typeof guard, "function", "a final live elevation guard must exist after potentially blocking writes");
  if (!guard) return;
  const queries: string[] = [];
  const transaction = {
    $queryRaw: async (parts: TemplateStringsArray) => {
      const sql = parts.join("");
      queries.push(sql);
      if (sql.includes('FROM "User" u JOIN "Session"')) return [{ id: "session-id" }];
      if (sql.includes('FROM "SecurityElevation"')) return [];
      throw new Error(`Unexpected SQL: ${sql}`);
    }
  };
  await assert.rejects(guard(transaction as never, "admin-id", "session-id", "ACCOUNT_STATE_CHANGE"),
    AdministrationMutationError, "an elevation expired during a blocked writer must roll back its mutation");
  assert.ok(queries.some(sql => sql.includes("clock_timestamp()")),
    "the post-write deadline must use PostgreSQL's current clock, not transaction-start now()");
});

test("initial elevation selects the live matching proof instead of an earlier expired same-scope proof", async () => {
  const transaction = {
    $queryRaw: async (parts: TemplateStringsArray) => {
      const sql = parts.join("");
      if (sql.includes('FROM "User" WHERE "id"')) return [{ id: "admin-id" }];
      if (sql.includes('FROM "User" u JOIN "Session"')) return [{ id: "session-id" }];
      if (sql.includes('FROM "AdministrativeCredential"')) return [{
        passwordHash: "fixture", keyVersion: 3, status: "ACTIVE", revokedAt: null
      }];
      if (sql.includes('FROM "SecurityElevation"') && sql.includes("FOR UPDATE")) return [
        { id: "expired-proof", credentialKeyVersion: 3 },
        { id: "live-proof", credentialKeyVersion: 3 }
      ];
      if (sql.includes('FROM "SecurityElevation"')) return [{ id: "live-proof" }];
      throw new Error(`Unexpected SQL: ${sql}`);
    }
  };
  assert.equal(await requireSecurityElevationInTransaction(transaction as never,
    "admin-id", "session-id", "ADMIN_CREDENTIAL_CHANGE", new Date()), "live-proof");
});

test("ADMIN passkey pre-write elevation guard can require the direct scope", async () => {
  const queries: { sql: string; values: unknown[] }[] = [];
  const transaction = {
    $queryRaw: async (parts: TemplateStringsArray, ...values: unknown[]) => {
      const sql = parts.join("");
      queries.push({ sql, values });
      if (sql.includes('FROM "User" WHERE "id"')) return [{ id: "admin-id" }];
      if (sql.includes('FROM "User" u JOIN "Session"')) return [{ id: "session-id" }];
      if (sql.includes('FROM "AdministrativeCredential"')) return [{
        passwordHash: "fixture", keyVersion: 3, status: "ACTIVE", revokedAt: null
      }];
      if (sql.includes('FROM "SecurityElevation"') && sql.includes("FOR UPDATE")) return [
        { id: "direct-proof", credentialKeyVersion: 3 }
      ];
      if (sql.includes('FROM "SecurityElevation"')) return [{ id: "direct-proof" }];
      throw new Error(`Unexpected SQL: ${sql}`);
    }
  };

  assert.equal(await requireSecurityElevationInTransaction(transaction as never,
    "admin-id", "session-id", "ADMIN_CREDENTIAL_CHANGE", new Date(), false), "direct-proof");
  const elevationQueries = queries.filter(({ sql }) => sql.includes('FROM "SecurityElevation"'));
  assert.equal(elevationQueries.length, 2);
  for (const { sql, values } of elevationQueries) {
    assert.match(sql, /"scope" = .*::boolean AND "scope"/u);
    assert.ok(values.includes(false), "the direct-scope guard must disable super-elevation fallback");
  }
});

test("late ADMIN elevation fence accepts a live locked proof, but rejects an expired consumed credential-change proof", async () => {
  type LateGuard = (tx: never, userId: string, sessionId: string, scope: string, revokedId?: string,
    maxProofAgeMs?: number | null, requiredActiveElevationId?: string) => Promise<void>;
  const guard = elevationAuthorization.assertSecurityElevationCurrentAfterWrite as unknown as LateGuard;
  const queries: { sql: string; values: unknown[] }[] = [];
  let allow = true;
  const transaction = {
    $queryRaw: async (parts: TemplateStringsArray, ...values: unknown[]) => {
      const sql = parts.join("");
      queries.push({ sql, values });
      if (sql.includes('FROM "User" u JOIN "Session"')) return [{ id: "session-id" }];
      if (sql.includes('FROM "SecurityElevation"')) {
        if (values.includes("proof-id")) {
          assert.match(sql, /e\."id" =/u, "rotated proof must be pinned by its original ID");
          assert.match(sql, /e\."credentialKeyVersion" \+ 1 = c\."keyVersion"/u,
            "the administrative credential was legitimately rotated once");
          assert.match(sql, /e\."status" = 'REVOKED'/u);
        }
        if (values.includes(600_000)) assert.match(sql, /e\."activatedAt" > .*clock_timestamp\(\)/u,
          "late ADMIN passkey guard must recheck its ten-minute activation freshness");
        return allow ? [{ id: "proof-id" }] : [];
      }
      throw new Error(`Unexpected SQL: ${sql}`);
    }
  };
  await assert.doesNotReject(elevationAuthorization.assertSecurityElevationCurrentAfterWrite(
    transaction as never, "admin-id", "session-id", "ADMIN_CREDENTIAL_CHANGE"));
  await assert.doesNotReject(elevationAuthorization.assertSecurityElevationCurrentAfterWrite(
    transaction as never, "admin-id", "session-id", "ADMIN_CREDENTIAL_CHANGE", undefined, 600_000));
  await assert.doesNotReject(guard(transaction as never, "admin-id", "session-id",
    "ADMIN_CREDENTIAL_CHANGE", undefined, 600_000, "direct-proof"));
  const directProofQuery = queries.find(({ values }) => values.includes("direct-proof"));
  assert.ok(directProofQuery, "the late check must bind the proof returned by the pre-write guard");
  assert.match(directProofQuery.sql, /e\."scope" = [\s\S]*e\."id" =/u,
    "the late check must keep the exact requested scope and proof identity");
  assert.ok(directProofQuery.values.includes("ADMIN_CREDENTIAL_CHANGE"));
  assert.ok(directProofQuery.values.includes(600_000), "the same ten-minute freshness limit must remain active");
  await assert.doesNotReject(elevationAuthorization.assertSecurityElevationCurrentAfterWrite(
    transaction as never, "admin-id", "session-id", "ADMIN_CREDENTIAL_CHANGE", "proof-id"));
  allow = false;
  await assert.rejects(elevationAuthorization.assertSecurityElevationCurrentAfterWrite(
    transaction as never, "admin-id", "session-id", "ADMIN_CREDENTIAL_CHANGE", "proof-id"), AdministrationMutationError);
  assert.ok(queries.some(({ sql }) => sql.includes("clock_timestamp()")), "late check must use live database time");
});

test("ADMIN credential changes and recovery approvals recheck elevation after final audit", () => {
  const scenarios = [
    { file: "./administration.ts", start: "export async function changeAdministrativePassword(", end: "async function createEmailElevationCeremony(" },
    { file: "./security.ts", start: "export async function approveAccountRecovery(", end: "export async function consumeApprovedAccountRecovery(" },
    { file: "./administration.ts", start: "export async function grantProjectAccess(", end: "export async function revokeProjectAccess(" },
    { file: "./administration.ts", start: "export async function revokeProjectAccess(", end: "\n}" },
    { file: "./account-invitation.ts", start: "export async function provisionInvitedUserAccount(", end: "\n}" }
  ];
  for (const { file, start, end } of scenarios) {
    const source = readFileSync(new URL(file, import.meta.url), "utf8");
    const startOffset = source.indexOf(start);
    const endOffset = end === "\n}" ? source.indexOf(end, startOffset) : source.indexOf(end, startOffset);
    const body = source.slice(startOffset, endOffset);
    assert.ok(body.startsWith(start), `${start}: missing function`);
    const lastAudit = body.lastIndexOf("await writeAuditLogInTransaction(");
    const finalGuard = body.lastIndexOf("await assertSecurityElevationCurrentAfterWrite(");
    assert.ok(finalGuard > lastAudit, `${start} must recheck expiration AFTER its last potentially blocking audit INSERT`);
  }
});

test("project grant locks ProjectConnection before User to match OIDC token issuance", () => {
  // The OIDC adapter materializes its ProjectConnection FOR UPDATE lock
  // before locking the grant and User. Reversing this order in an ADMIN
  // regrant creates a physical PostgreSQL 40P01 deadlock with token issuance.
  const admin = readFileSync(new URL("./administration.ts", import.meta.url), "utf8");
  const start = admin.indexOf("export async function grantProjectAccess(");
  const end = admin.indexOf("export async function revokeProjectAccess(", start);
  assert.ok(start >= 0 && end > start);
  const grant = admin.slice(start, end);
  const connectionLock = grant.indexOf('FROM "ProjectConnection"');
  const userLock = grant.indexOf('FROM "User"');
  assert.ok(connectionLock >= 0 && userLock >= 0 && connectionLock < userLock,
    "grant must take the connection lock before the account lock, matching issuer adapter's lock order");
  const migration = readFileSync(new URL("../../../packages/database/prisma/migrations/20261215190000_service_runtime_role_privileges/migration.sql", import.meta.url), "utf8");
  const interactionStart = migration.indexOf("CREATE OR REPLACE FUNCTION virki_security.lock_oidc_interaction_connection(");
  const interactionEnd = migration.indexOf("\n$function$;", interactionStart);
  assert.ok(interactionStart >= 0 && interactionEnd > interactionStart, "the issuer interaction lock must be defined in the service-role migration");
  const interactionFunction = migration.slice(interactionStart, interactionEnd);
  assert.match(interactionFunction, /FROM public\."ProjectConnection" AS connection_record[\s\S]*WHERE connection_record\."clientId" = requested_client_id[\s\S]*connection_record\."enabled" IS TRUE[\s\S]*FOR UPDATE OF connection_record/u);
  const authorizationStart = migration.indexOf("CREATE OR REPLACE FUNCTION virki_security.lock_oidc_authorization(");
  const authorizationEnd = migration.indexOf("\n$function$;", authorizationStart);
  assert.ok(authorizationStart >= 0 && authorizationEnd > authorizationStart, "the issuer authorization lock must be defined in the service-role migration");
  const authorizationFunction = migration.slice(authorizationStart, authorizationEnd);
  const oidcConnectionLock = authorizationFunction.indexOf("FOR UPDATE OF connection");
  const oidcGrantAndUserLock = authorizationFunction.indexOf("FOR UPDATE OF grant_record, account_record");
  assert.ok(oidcConnectionLock >= 0 && oidcGrantAndUserLock > oidcConnectionLock,
    "OIDC authorization must lock the connection before the grant and account, matching ADMIN grant order");
  assert.match(authorizationFunction, /WITH connection_record AS MATERIALIZED/u);
  assert.match(authorizationFunction, /FROM public\."ProjectConnection" AS connection[\s\S]*connection\."clientId" = requested_client_id[\s\S]*connection\."enabled" IS TRUE/u);
  assert.match(authorizationFunction, /FROM public\."UserProjectGrant" AS grant_record[\s\S]*INNER JOIN public\."User" AS account_record/u);
  assert.match(authorizationFunction, /grant_record\."userId" = requested_account_id[\s\S]*grant_record\."revokedAt" IS NULL[\s\S]*account_record\."role" = 'USER'[\s\S]*account_record\."isActive" IS TRUE[\s\S]*account_record\."accountStatus" = 'ACTIVE'/u);
});

test("ADMIN server actions and passkey mutations keep a late authorization fence", () => {
  const source = readFileSync(new URL("../../../apps/hub/src/app/admin/actions.ts", import.meta.url), "utf8");
  const securityActions = readFileSync(new URL("../../../apps/hub/src/app/admin/security/actions.ts", import.meta.url), "utf8");
  assert.match(securityActions, /assertSecurityElevationCurrentAfterWrite\(transaction,\s*userId,\s*sessionId,\s*"ACCOUNT_STATE_CHANGE",\s*undefined,\s*null,\s*proofId\)/u,
    "session revocation must recheck the exact still-active proof, not treat it as revoked by this write");
  const actions = [
    "setAccountStateAction", "createProjectConnectionAction",
    "updateProjectConnectionAction", "rotateProjectClientSecretAction",
    "setProjectConnectionEnabledAction", "deleteProjectConnectionAction"
  ];
  for (let i = 0; i < actions.length; i += 1) {
    const start = source.indexOf(`export async function ${actions[i]}(`);
    const end = i + 1 < actions.length
      ? source.indexOf(`export async function ${actions[i + 1]}(`, start)
      : source.indexOf("\nfunction ", start);
    const segment = source.slice(start, end >= 0 ? end : undefined);
    assert.ok(start >= 0 && segment.includes("await assertSecurityElevationCurrentAfterWrite("),
      `${actions[i]} must recheck after its potentially blocking audit write`);
    assert.ok(segment.lastIndexOf("await assertSecurityElevationCurrentAfterWrite(") >
      segment.lastIndexOf("await writeAuditLogInTransaction("), actions[i]);
  }
  const passkeys = readFileSync(new URL("./passkeys.ts", import.meta.url), "utf8");
  const freshGuardStart = passkeys.indexOf("async function requireFreshAdminPasskeyElevation(");
  const freshGuardEnd = passkeys.indexOf("\nasync function ", freshGuardStart + 1);
  const freshGuard = passkeys.slice(freshGuardStart, freshGuardEnd);
  assert.match(freshGuard, /const proofId = await requireSecurityElevationInTransaction\([\s\S]*?false\)/u);
  assert.match(freshGuard, /count\(\{\s*where:\s*\{\s*id:\s*proofId,/u);
  assert.match(freshGuard, /scope:\s*"ADMIN_CREDENTIAL_CHANGE"[\s\S]*activatedAt:\s*\{\s*gt:\s*new Date\(checkedAt\.getTime\(\) - 10 \* 60_000\)/u);
  assert.match(freshGuard, /return proofId/u);
  const registrationStart = passkeys.indexOf("export async function finishPasskeyRegistration(");
  const registrationEnd = passkeys.indexOf("export async function startPasskeyAuthentication(", registrationStart);
  const registration = passkeys.slice(registrationStart, registrationEnd);
  assert.match(registration, /if \(role === "ADMIN"\) \{\s*if \(adminEnrollmentOnly\) await requireAdminMfaEnrollmentSession\(tx, userId, sessionId, rpID\);\s*else passkeyElevationId = await requireFreshAdminPasskeyElevation\(tx, userId, sessionId\);\s*\}/u,
    "ADMIN self-service enrollment must use its restricted enrollment session while all other registration requires fresh elevation");
  assert.ok(registration.lastIndexOf("await assertSecurityElevationCurrentAfterWrite(") > registration.lastIndexOf("await writeAuditLogInTransaction("),
    "ADMIN registration must recheck the proof after the potentially blocking audit write");
  assert.match(registration, /if \(passkeyElevationId\) await assertSecurityElevationCurrentAfterWrite\(tx, userId, sessionId,\s*"ADMIN_CREDENTIAL_CHANGE", undefined, 10 \* 60_000, passkeyElevationId\)/u);

  const mutationStart = passkeys.indexOf("export async function mutatePasskey(");
  const mutationEnd = passkeys.indexOf("\n}", mutationStart);
  const mutation = passkeys.slice(mutationStart, mutationEnd);
  assert.match(mutation, /const passkeyElevationId = role === "ADMIN" \? await requireFreshAdminPasskeyElevation\(tx, userId, sessionId\) : undefined;/u);
  assert.ok(mutation.lastIndexOf("await assertSecurityElevationCurrentAfterWrite(") > mutation.lastIndexOf("await writeAuditLogInTransaction("),
    "ADMIN passkey mutation must recheck the proof after the potentially blocking audit write");
  assert.match(mutation, /if \(passkeyElevationId\) await assertSecurityElevationCurrentAfterWrite\(tx, userId, sessionId,\s*"ADMIN_CREDENTIAL_CHANGE", undefined, 10 \* 60_000, passkeyElevationId\)/u);
});

test("ADMIN security factor selection accepts all six distinct pairs and rejects other counts", async () => {
  const module = await import("./administration");
  const select = (module as unknown as Record<string, unknown>).selectAdminSecurityFactorPair;
  assert.equal(typeof select, "function", "the server must expose the shared ADMIN factor-pair validator");
  if (typeof select !== "function") return;

  const validPairs = [
    ["ADMIN_PASSWORD", "TOTP"],
    ["ADMIN_PASSWORD", "PASSKEY"],
    ["ADMIN_PASSWORD", "EMAIL"],
    ["TOTP", "PASSKEY"],
    ["TOTP", "EMAIL"],
    ["PASSKEY", "EMAIL"]
  ];
  for (const pair of validPairs) {
    assert.deepEqual(select([...pair].reverse()), pair, `${pair.join(" + ")} must be accepted in the owner's order`);
  }
  assert.equal(select(["ADMIN_PASSWORD"]), null, "one method must be rejected");
  assert.equal(select(["ADMIN_PASSWORD", "TOTP", "EMAIL"]), null, "three methods must be rejected");
  assert.equal(select(["TOTP", "TOTP"]), null, "the same method cannot be counted twice");
  assert.equal(select(["TOTP", "RECOVERY_CODE"]), null, "unlisted methods must be rejected");
});

test("emailed elevations bind confirmation to the selected factor pair and scope", () => {
  const source = readFileSync(new URL("./administration.ts", import.meta.url), "utf8");
  assert.match(source, /challengeBinding: setupMode \? adminCredentialSetupBinding\(methods\) : adminElevationProofBinding\(methods, input\.scope\)/u);
  const start = source.indexOf("export async function verifySecurityElevation(");
  const end = source.indexOf("export async function listActiveSecurityElevations(", start);
  const verifier = source.slice(start, end);
  assert.match(verifier, /proofMethods\?: unknown/u);
  assert.match(verifier, /selectAdminSecurityFactorPair\(input\.proofMethods \?\? \["ADMIN_PASSWORD", "EMAIL"\]\)/u);
  assert.match(verifier, /adminElevationProofBinding\(methods, currentCeremony\.scope\)/u);
});

test("administrative recovery codes have no callable service exports", async () => {
  const administration = await import("./administration");
  assert.equal("recoverAdministrativeCredential" in administration, false);
  assert.equal("regenerateAdministrativeRecoveryCodes" in administration, false);
});

test("initial ADMIN credential setup and elevation activation recheck proofs after audit", () => {
  const source = readFileSync(new URL("./administration.ts", import.meta.url), "utf8");
  for (const [start, end, finalChecks] of [
    ["export async function completeAdministrativeCredentialSetup(", "export type AdminSecurityElevationStart", ["assertAdminSessionCurrentInTransaction(", "isElevationCeremonyOpen("]],
    ["export async function verifySecurityElevation(", "export async function listActiveSecurityElevations(", ["assertAdminSessionCurrentInTransaction(", "isElevationCeremonyOpen("]],
  ] as const) {
    const begin = source.indexOf(start);
    const finish = source.indexOf(end, begin);
    assert.ok(begin >= 0 && finish > begin, `${start}: missing source boundary`);
    const body = source.slice(begin, finish);
    const audit = body.lastIndexOf("await writeAuditLogInTransaction(");
    assert.ok(audit >= 0, `${start}: required success audit missing`);
    for (const check of finalChecks) {
      assert.ok(body.lastIndexOf(check) > audit, `${start} must run ${check} AFTER the audit INSERT`);
    }
  }
});
