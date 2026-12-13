import { createAuditRequestMetadata, getSessionByToken, hashAuditSessionReference, writeAuditLog, type AuditLogInput, type AuthenticatedSession } from "@virki/auth";
import { writeAdminAccountPreauthDenialAudit, writePreauthDenialAudit } from "./preauth-denial-audit";
import { isNativeHubPerimeterEnabled } from "./hub-perimeter";
import { getSurface } from "./surface";
import { createBoundedDenialSessionLookup } from "./denial-session-lookup";

const lookupDenialSession = createBoundedDenialSessionLookup(getSessionByToken);

/** Failed public MFA proofs are attacker-reachable even with a valid public CSRF
 * token. Bound native Hub writes and cookie attribution, but never sample a
 * failure associated with a live ADMIN session or a verified login success. */
export async function writeLoginVerificationFailureAudit(
  requestHeaders: Pick<Headers, "get">,
  sessionToken: string | undefined,
  input: AuditLogInput
): Promise<void> {
  const nativeHub = getSurface(requestHeaders) === "hub" && isNativeHubPerimeterEnabled();
  const session = nativeHub && sessionToken ? await lookupDenialSession(sessionToken) : null;
  const writer = nativeHub && session?.user.role !== "ADMIN" ? writePreauthDenialAudit : writeAuditLog;
  await writer({
    ...input,
    ...(session ? {
      actorUserId: session.user.id,
      actorRole: session.user.role === "ADMIN" || session.user.role === "USER" ? session.user.role : undefined,
      sessionRef: hashAuditSessionReference(session.id)
    } : {})
  });
}

// Fixed public login/recovery identifiers and native Hub admin/account guard
// sources use separate bounded budgets so login traffic cannot starve admin
// security denials. Only a verified ADMIN session uses the unsampled audit path;
// a portal USER session cannot turn Hub Origin probes into unlimited writes.
const PUBLIC_PREAUTH_DENIAL_SOURCES = new Set([
  "login-origin", "login-csrf", "login-factor-origin", "login-factor-csrf", "logout-origin", "logout-csrf", "admin-passkeys-origin", "admin-passkeys-csrf",
  "login-verification-origin", "login-verification-csrf",
  "account-recovery-request", "account-recovery-access", "account-recovery-switch",
  "account-recovery-verify", "account-recovery-new-mail-start", "account-recovery-new-mail-verify",
  "account-recovery-passkey-start", "account-recovery-passkey-verify", "account-recovery-complete"
]);

function isNativeHubAdminAccountDenialSource(source: string): boolean {
  return /^(?:admin|account)(?:-|$)/u.test(source);
}

function isNativeHubPreauthDenialSource(requestHeaders: Pick<Headers, "get">, source: string): boolean {
  const sourceIsPreauth = PUBLIC_PREAUTH_DENIAL_SOURCES.has(source) || isNativeHubAdminAccountDenialSource(source);
  return sourceIsPreauth && getSurface(requestHeaders) === "hub" && isNativeHubPerimeterEnabled();
}

export async function recordSecurityDenial(requestHeaders: Pick<Headers, "get">, source: string, reason: "csrf" | "role" | "rejected" | "unavailable" | "mfa", session?: AuthenticatedSession | null): Promise<void> {
  const eventType: AuditLogInput["eventType"] = reason === "csrf" ? "CSRF_DENIED" : reason === "role" ? "AUTHORIZATION_DENIED" : "SECURITY_PROOF_REJECTED";
  const bestEffortAudit =
    session?.user.role === "ADMIN" || !isNativeHubPreauthDenialSource(requestHeaders, source)
      ? writeAuditLog
      : isNativeHubAdminAccountDenialSource(source)
        ? writeAdminAccountPreauthDenialAudit
        : writePreauthDenialAudit;
  await bestEffortAudit({
    eventType, result: "DENIED", reason,
    actorUserId: session?.user.id,
    actorRole: session?.user.role === "ADMIN" || session?.user.role === "USER" ? session.user.role : undefined,
    sessionRef: session ? hashAuditSessionReference(session.id) : undefined,
    resource: "identity.security", metadata: createAuditRequestMetadata(requestHeaders, source)
  });
}

export async function recordSessionCsrfDenial(requestHeaders: Pick<Headers, "get">, source: string, sessionToken?: string): Promise<void> {
  // Native Hub admin/account guards reject Origin and CSRF before obtaining a
  // trusted session. Bound both cookie attribution and denial persistence so
  // forged session tokens cannot create unlimited reads or audit writes.
  const boundedAttribution = isNativeHubPreauthDenialSource(requestHeaders, source);
  let session: AuthenticatedSession | null = null;
  if (boundedAttribution) {
    session = await lookupDenialSession(sessionToken);
  } else if (sessionToken && /^[A-Za-z0-9_-]{43}$/u.test(sessionToken)) {
    try {
      session = await getSessionByToken(sessionToken);
    } catch {
      // This is best-effort actor attribution, not an authorization decision.
    }
  }
  await recordSecurityDenial(requestHeaders, source, "csrf", session);
}
