"use server";

import { withHubAuditRequest } from "../../../lib/audit-request";

import { revokeOtherAccountSessions, SESSION_COOKIE_NAME, verifyPassword, writeAuditLogInTransaction } from "@virki/auth";
import { CSRF_FORM_FIELD_NAME } from "@virki/auth/csrf";
import { validateSessionCsrfTokenFor } from "../../../lib/session-csrf";
import { changeAccountPassword, getAccountSecurityState, startTotpEnrollment, confirmTotpEnrollment, disableTotp, regenerateRecoveryCodes, listTrustedDevices, revokeTrustedDevice, consumeSecurityProofAttempt, isAcceptableRecoveryPassword, type SecurityMutationSession } from "@virki/auth/security";
import { prisma } from "@virki/database";
import { revalidatePath } from "next/cache";
import { forbidden, redirect } from "next/navigation";
import { cookies, headers } from "next/headers";
import { recordSecurityDenial, recordSessionCsrfDenial } from "../../../lib/audit-denial";
import { getCurrentSession } from "../../../lib/auth";
import { isCloudflareAccessAllowed, validateHubCloudflareAccess } from "../../../lib/cloudflare-access";
import { getSurface, hasSameOrigin } from "../../../lib/surface";
import { PASSWORD_INPUT_MAX_LENGTH, readActionFormString, readBoundedFormString } from "../../../lib/action-input-limits";
import { completeRecoveryEmailRebind, finalizeRecoveryEmailChange, getRecoveryEmailChangeSettings, isRecoveryEmailRebindSession, setRecoveryEmailChangeDelay, startRecoveryEmailRebind } from "@virki/auth/recovery-email-rebind";
import { adminMfaReady, getAdminMfaState } from "../../../lib/admin-mfa-state";
import { isAdminMfaBootstrapAllowed, isAdminMfaEnrollmentSession, isAdminMfaProofSatisfied } from "../../../lib/admin-policy";

export type AccountSecurityState = { status: "idle" | "error" | "started" | "complete"; secret?: string; recoveryCodes?: string[] };
export type AccountPasswordChangeState = { status: "idle" | "error" | "password-error" | "password-mismatch" | "complete" };

export type RecoveryEmailRebindState = { status: "idle" | "error" | "started" };

export async function changeAccountPasswordAction(_previousState: AccountPasswordChangeState, formData: FormData): Promise<AccountPasswordChangeState> {
  return withHubAuditRequest(async () => {
    const session = await requireAccountMutation(formData, "account-password-change");
    if (session.user.role !== "USER") {
      await recordSecurityDenial(await headers(), "account-password-change", "role", session);
      return { status: "error" };
    }
    const currentPassword = readBoundedFormString(formData, "currentPassword", PASSWORD_INPUT_MAX_LENGTH);
    const newPassword = readBoundedFormString(formData, "newPassword", PASSWORD_INPUT_MAX_LENGTH);
    const confirmPassword = readBoundedFormString(formData, "confirmPassword", PASSWORD_INPUT_MAX_LENGTH);
    if (currentPassword === null) {
      await recordSecurityDenial(await headers(), "account-password-change", "rejected", session);
      return { status: "error" };
    }
    if (newPassword === null || confirmPassword === null || !isAcceptableRecoveryPassword("USER", newPassword)) return { status: "password-error" };
    if (newPassword !== confirmPassword) return { status: "password-mismatch" };

    try {
      await changeAccountPassword(session.user.id, session.id, currentPassword, newPassword);
    } catch {
      await recordSecurityDenial(await headers(), "account-password-change", "rejected", session);
      return { status: "error" };
    }
    revalidatePath("/account/security");
    return { status: "complete" };
  });
}

export async function startRecoveryEmailRebindAction(_previous: RecoveryEmailRebindState, formData: FormData): Promise<RecoveryEmailRebindState> {
  return withHubAuditRequest(async () => {
    const session = await requireAccountMutation(formData, "account-recovery-email-rebind-start");
    const proposed = readBoundedFormString(formData, "newEmail", 254);
    if (!isRecoveryEmailRebindSession(session) || proposed === null) {
      await recordSecurityDenial(await headers(), "account-recovery-email-rebind-start", "rejected", session);
      return { status: "error" };
    }
    try {
      await startRecoveryEmailRebind(session, proposed);
      return { status: "started" };
    } catch {
      await recordSecurityDenial(await headers(), "account-recovery-email-rebind-start", "rejected", session);
      return { status: "error" };
    }
  });
}

export async function confirmRecoveryEmailRebindAction(_previous: RecoveryEmailRebindState, formData: FormData): Promise<RecoveryEmailRebindState> {
  return withHubAuditRequest(async () => {
    const session = await requireAccountMutation(formData, "account-recovery-email-rebind-confirm");
    if (!isRecoveryEmailRebindSession(session)) {
      await recordSecurityDenial(await headers(), "account-recovery-email-rebind-confirm", "rejected", session);
      return { status: "error" };
    }
    try {
      await completeRecoveryEmailRebind(session, read(formData, "code"));
    } catch {
      await recordSecurityDenial(await headers(), "account-recovery-email-rebind-confirm", "rejected", session);
      return { status: "error" };
    }
    (await cookies()).delete(SESSION_COOKIE_NAME);
    redirect("/login?emailRebound=1");
  });
}

export async function startTotpAction(_state: AccountSecurityState, formData: FormData): Promise<AccountSecurityState> {
  return withHubAuditRequest(async () => {
  const session = await requireAccountMutation(formData, "account-totp-start");
  const password = readBoundedFormString(formData, "password", PASSWORD_INPUT_MAX_LENGTH);
  if (password === null) {
    await recordSecurityDenial(await headers(), "account-security-proof", "rejected", session);
    return { status: "error" };
  }
  try {
    await consumeSecurityProofAttempt(session.user.id);
    const user = await prisma.user.findUnique({ where: { id: session.user.id }, select: { email: true, emailVerifiedAt: true, passwordHash: true, isActive: true } });
    if (!user?.isActive || (session.user.role === "ADMIN" && !user.emailVerifiedAt) || !user.passwordHash || !await verifyPassword(user.passwordHash, password)) throw new Error("Rejected.");
    const enrollment = await startTotpEnrollment(session.user.id, user.email, securityMutationSession(session));
    revalidatePath("/account/security");
    return { status: "started", secret: enrollment.secret };
  } catch { await recordSecurityDenial(await headers(), "account-security-proof", "rejected", session); return { status: "error" }; }
  });
}

export async function confirmTotpAction(_state: AccountSecurityState, formData: FormData): Promise<AccountSecurityState> {
  return withHubAuditRequest(async () => {
  const session = await requireAccountMutation(formData, "account-totp-confirm");
  try {
    const recoveryCodes = await confirmTotpEnrollment(session.user.id, read(formData, "code"), new Date(), securityMutationSession(session));
    revalidatePath("/account/security");
    return { status: "complete", recoveryCodes };
  } catch { await recordSecurityDenial(await headers(), "account-security-proof", "rejected", session); return { status: "error" }; }
  });
}

export async function disableTotpAction(formData: FormData): Promise<void> {
  return withHubAuditRequest(async () => {
  const session = await requireAccountMutation(formData, "account-totp-disable");
  try { await disableTotp(session.user.id, read(formData, "code"), new Date(), securityMutationSession(session)); }
  catch { await recordSecurityDenial(await headers(), "account-totp-disable", "rejected", session); redirect("/account/security?error=totp"); }
  redirect("/login?security=changed");
  });
}

export async function regenerateRecoveryCodesAction(_state: AccountSecurityState, formData: FormData): Promise<AccountSecurityState> {
  return withHubAuditRequest(async () => {
  const session = await requireAccountMutation(formData, "account-recovery-codes");
  try {
    const recoveryCodes = await regenerateRecoveryCodes(session.user.id, read(formData, "code"), new Date(), securityMutationSession(session));
    revalidatePath("/account/security");
    return { status: "complete", recoveryCodes };
  } catch { await recordSecurityDenial(await headers(), "account-security-proof", "rejected", session); return { status: "error" }; }
  });
}

export async function revokeTrustedDeviceAction(formData: FormData): Promise<void> {
  return withHubAuditRequest(async () => {
  const session = await requireAccountMutation(formData, "account-device-revoke");
  const deviceId = read(formData, "deviceId");
  const selector = deviceId ? { id: deviceId } : { legacyDeviceKey: read(formData, "deviceKey") };
  try { await revokeTrustedDevice(session.user.id, selector, securityMutationSession(session)); }
  catch { await recordSecurityDenial(await headers(), "account-device-revoke", "rejected", session); redirect("/account/security?error=device"); }
  revalidatePath("/account/security");
  redirect("/account/security?status=device");
  });
}

export async function revokeAccountSessionAction(formData: FormData): Promise<void> {
  return withHubAuditRequest(async () => {
  const session = await requireAccountMutation(formData, "account-session-revoke");
  const target = read(formData, "sessionId");
  if (!/^[A-Za-z0-9_-]{8,80}$/u.test(target) || target === session.id) redirect("/account/security?error=session");
  try {
    await prisma.$transaction(async (transaction) => {
      // The bulk revoke and password writers lock User before Session. Keep
      // this single-session writer in the same order to avoid a User/Session
      // deadlock with concurrent bulk revocation or account recovery.
      const users = await transaction.$queryRaw<Array<{ id: string }>>`
        SELECT "id" FROM "User"
        WHERE "id" = ${session.user.id} AND "role" = ${session.user.role}::"UserRole"
          AND "isActive" = TRUE AND "accountStatus" = 'ACTIVE'::"AccountStatus"
        FOR UPDATE
      `;
      if (users.length !== 1) throw new Error("Rejected.");
      const liveSession = await transaction.$queryRaw<Array<{ id: string }>>`
        SELECT "id" FROM "Session"
        WHERE "id" = ${session.id} AND "userId" = ${session.user.id}
          AND "revokedAt" IS NULL
        FOR UPDATE
      `;
      if (liveSession.length !== 1) throw new Error("Rejected.");
      // The Session lock can outlive the current session. Check expiry with a
      // fresh timestamp after the wait using Prisma's UTC DateTime semantics.
      const currentSession = await transaction.session.findFirst({
        where: { id: session.id, userId: session.user.id, revokedAt: null, expiresAt: { gt: new Date() } },
        select: { id: true }
      });
      if (!currentSession) throw new Error("Rejected.");
      const result = await transaction.session.updateMany({ where: { id: target, userId: session.user.id, revokedAt: null }, data: { revokedAt: new Date() } });
      if (result.count) await writeAuditLogInTransaction(transaction, { eventType: "AUTH_SESSION_REVOKED", result: "SUCCESS", actorUserId: session.user.id, resource: "session", message: "Other account session revoked." });
      // A target-row or audit-table lock can delay the commit past the
      // current session's expiry. Reject within this transaction, so both
      // the target revocation and success audit roll back atomically.
      const stillLive = await transaction.session.findFirst({
        where: { id: session.id, userId: session.user.id, revokedAt: null, expiresAt: { gt: new Date() } },
        select: { id: true }
      });
      if (!stillLive) throw new Error("Rejected.");
    });
  } catch {
    await recordSecurityDenial(await headers(), "account-session-revoke", "rejected", session);
    redirect("/account/security?error=session");
  }
  revalidatePath("/account/security");
  redirect("/account/security?status=session");
  });
}

export async function revokeOtherAccountSessionsAction(formData: FormData): Promise<void> {
  return withHubAuditRequest(async () => {
    const session = await requireAccountMutation(formData, "account-sessions-revoke");
    if (session.user.role !== "USER" || read(formData, "confirmed") !== "yes") {
      await recordSecurityDenial(await headers(), "account-sessions-revoke", "rejected", session);
      redirect("/account/security?error=sessions");
    }
    const password = readBoundedFormString(formData, "password", PASSWORD_INPUT_MAX_LENGTH);
    if (password === null) {
      await recordSecurityDenial(await headers(), "account-sessions-revoke", "rejected", session);
      redirect("/account/security?error=sessions");
    }
    let revokedCount: number;
    try {
      await consumeSecurityProofAttempt(session.user.id);
      const user = await prisma.user.findUnique({ where: { id: session.user.id }, select: { passwordHash: true, role: true, isActive: true, accountStatus: true } });
      if (!user?.isActive || user.accountStatus !== "ACTIVE" || user.role !== "USER" || !user.passwordHash || !await verifyPassword(user.passwordHash, password)) throw new Error("Rejected.");
      revokedCount = await revokeOtherAccountSessions(session.user.id, session.id);
    } catch {
      await recordSecurityDenial(await headers(), "account-sessions-revoke", "rejected", session);
      redirect("/account/security?error=sessions");
    }
    revalidatePath("/account/security");
    redirect(`/account/security?status=${revokedCount > 0 ? "sessions" : "no-sessions"}`);
  });
}

export async function getAccountSecurityData() {
  const requestHeaders = await headers();
  const surface = getSurface(requestHeaders);
  if (surface === "unknown" || (surface === "hub" && !isCloudflareAccessAllowed(await validateHubCloudflareAccess(requestHeaders, "account-security-data")))) return null;
  const session = await getCurrentSession();
  if (!session || (surface === "hub" && session.user.role !== "ADMIN") || (surface === "portal" && session.user.role !== "USER")) return null;
  const now = new Date();
  const [state, devices, otherSessions, otherSessionCount] = await Promise.all([
    getAccountSecurityState(session.user.id),
    listTrustedDevices(session.user.id),
    prisma.session.findMany({ where: { userId: session.user.id, id: { not: session.id }, revokedAt: null, expiresAt: { gt: now } }, select: { id: true, createdAt: true, expiresAt: true }, orderBy: [{ createdAt: "desc" }, { id: "desc" }], take: 49 }),
    prisma.session.count({ where: { userId: session.user.id, id: { not: session.id }, revokedAt: null, expiresAt: { gt: now } } })
  ]);
  const recoveryEmailChange = await getRecoveryEmailChangeSettings(session.user.id);
  const hasLoginPassword = session.user.role === "USER"
    ? Boolean((await prisma.user.findUnique({ where: { id: session.user.id }, select: { passwordHash: true } }))?.passwordHash)
    : false;
  const sessions = [{ id: session.id, createdAt: session.createdAt, expiresAt: session.expiresAt }, ...otherSessions];
  const adminReady = session.user.role === "ADMIN" ? await adminMfaReady(session.user.id) : false;
  const adminSessionReady = session.user.role === "ADMIN" ? await adminMfaReady(session.user.id, session.authenticationMethods) : false;
  const adminEnrollmentOnly = session.user.role === "ADMIN" && (!adminReady || !adminSessionReady || isAdminMfaEnrollmentSession(session.authenticationMethods));
  return { session, state, devices, sessions, otherSessionCount, recoveryEmailChange, hasLoginPassword, adminReady, adminSessionReady, adminEnrollmentOnly };
}

export async function updateRecoveryEmailChangeDelayAction(formData: FormData): Promise<void> {
  return withHubAuditRequest(async () => {
    const session = await requireAccountMutation(formData, "account-recovery-email-delay");
    const delayHours = Number(read(formData, "delayHours"));
    if (delayHours !== 24 && delayHours !== 48 && delayHours !== 72) {
      await recordSecurityDenial(await headers(), "account-recovery-email-delay", "rejected", session);
      redirect("/account/security?error=email-delay");
    }
    try {
      await setRecoveryEmailChangeDelay(session.user.id, delayHours);
    } catch {
      await recordSecurityDenial(await headers(), "account-recovery-email-delay", "rejected", session);
      redirect("/account/security?error=email-delay");
    }
    revalidatePath("/account/security");
    redirect("/account/security?status=email-delay");
  });
}

export async function finalizeRecoveryEmailChangeAction(formData: FormData): Promise<void> {
  return withHubAuditRequest(async () => {
    const session = await requireAccountMutation(formData, "account-recovery-email-change-finalize");
    try {
      await finalizeRecoveryEmailChange(session);
    } catch {
      await recordSecurityDenial(await headers(), "account-recovery-email-change-finalize", "rejected", session);
      redirect("/account/security?error=email-change");
    }
    (await cookies()).delete(SESSION_COOKIE_NAME);
    redirect("/login?emailChange=complete");
  });
}

async function requireAccountMutation(formData: FormData, source: string) {
  const requestHeaders = await headers();
  const surface = getSurface(requestHeaders);
  if (surface === "unknown" || (surface === "hub" && !isCloudflareAccessAllowed(await validateHubCloudflareAccess(requestHeaders, source)))) { await recordSecurityDenial(requestHeaders, source, "role"); forbidden(); }
  if (!hasSameOrigin(requestHeaders)) { await recordSecurityDenial(requestHeaders, source, "csrf"); forbidden(); }
  const sessionToken = (await cookies()).get(SESSION_COOKIE_NAME)?.value;
  if (!validateSessionCsrfTokenFor(sessionToken, read(formData, CSRF_FORM_FIELD_NAME), "account-security")) { await recordSessionCsrfDenial(requestHeaders, source, sessionToken); forbidden(); }
  const session = await getCurrentSession();
  if (!session) { await recordSecurityDenial(requestHeaders, source, "role"); forbidden(); }
  if ((surface === "hub" && session.user.role !== "ADMIN") || (surface === "portal" && session.user.role !== "USER")) { await recordSecurityDenial(requestHeaders, source, "role", session); forbidden(); }
  if (surface === "hub" && session.user.role === "ADMIN") {
    const factorState = await getAdminMfaState(session.user.id);
    const factorReady = factorState.ready;
    const ready = factorReady && isAdminMfaProofSatisfied(factorState, session.authenticationMethods);
    const enrollmentSession = isAdminMfaEnrollmentSession(session.authenticationMethods);
    const enrollmentAction = (source === "account-totp-start" || source === "account-totp-confirm") &&
      isAdminMfaBootstrapAllowed(factorState, session.authenticationMethods);
    const finishAction = source === "admin-mfa-enrollment-finish" && factorReady && enrollmentSession;
    const recoveryEmailFinalize = source === "account-recovery-email-change-finalize" && session.authenticationMethods.includes("recovery");
    if ((!ready || enrollmentSession) && !enrollmentAction && !finishAction && !recoveryEmailFinalize) {
      await recordSecurityDenial(requestHeaders, source, "mfa", session);
      forbidden();
    }
  }
  return session;
}

export async function finishAdminMfaEnrollmentAction(formData: FormData): Promise<void> {
  return withHubAuditRequest(async () => {
    const session = await requireAccountMutation(formData, "admin-mfa-enrollment-finish");
    if (session.user.role !== "ADMIN" || !session.authenticationMethods.includes("admin-enrollment") || !await adminMfaReady(session.user.id)) {
      await recordSecurityDenial(await headers(), "admin-mfa-enrollment-finish", "rejected", session);
      redirect("/account/security?adminEnrollment=1");
    }
    await prisma.$transaction(async tx => {
      const revoked = await tx.session.updateMany({ where: { id: session.id, userId: session.user.id, revokedAt: null, expiresAt: { gt: new Date() } }, data: { revokedAt: new Date() } });
      if (revoked.count !== 1) throw new Error("Rejected.");
      await writeAuditLogInTransaction(tx, { eventType: "ADMIN_MFA_BOOTSTRAP_COMPLETED", result: "SUCCESS", actorUserId: session.user.id, actorRole: "ADMIN", resource: "identity.2fa", message: "ADMIN email verification and factor enrollment completed; a fresh login is required." });
    });
    (await cookies()).delete(SESSION_COOKIE_NAME);
    redirect("/login?adminMfa=ready");
  });
}

function securityMutationSession(session: { id: string; user: { role: string } }): SecurityMutationSession {
  if (session.user.role !== "USER" && session.user.role !== "ADMIN") forbidden();
  return { id: session.id, role: session.user.role };
}

function read(formData: FormData, key: string): string { return readActionFormString(formData, key); }
