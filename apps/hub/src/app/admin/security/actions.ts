"use server";

import { withHubAuditRequest } from "../../../lib/audit-request";
import {
  ADMIN_CREDENTIAL_SETUP_SCOPE,
  AdministrationMutationError,
  AdministrativePasswordReuseError,
  assertAdminSessionCurrentInTransaction,
  assertSecurityElevationCurrentAfterWrite,
  changeAdministrativePassword,
  completeAdministrativeCredentialSetup,
  lockAdminSessionInTransaction,
  requireSecurityElevationInTransaction,
  selectAdminSecurityFactorPair,
  startSecurityElevationWithFactors,
  verifySecurityElevation
} from "@virki/auth/administration";
import { approveAccountRecovery } from "@virki/auth/security";
import { ELEVATION_SCOPES, type ElevationScope } from "@virki/auth/elevation-scopes";
import { hashAuditIdentifier, hashAuditSessionReference, writeAuditLogInTransaction } from "@virki/auth";
import { hashRecoveryRequestKey } from "@virki/auth/selector-storage";
import { prisma } from "@virki/database";
import { revalidatePath } from "next/cache";
import { redirect } from "next/navigation";
import { headers } from "next/headers";
import { recordSecurityDenial } from "../../../lib/audit-denial";
import { requireAdminMutation, readFormString } from "../../../lib/admin-mutation";
import { PASSWORD_INPUT_MAX_LENGTH, readBoundedFormString } from "../../../lib/action-input-limits";

export type AdminSecurityTaskState = {
  status: "idle" | "error" | "complete" | "email-sent" | "setup-ready" | "password-reuse" | "password-mismatch";
  requestKey?: string;
  alreadyElevated?: boolean;
  completedRecoveryRequestId?: string;
};

const shortElevation = { kind: "TIMED", minutes: 15 } as const;

type SecurityTask = "access" | "recovery" | "credential" | "passkeys" | "sessions";

function getTask(value: string): SecurityTask | null {
  return value === "access" || value === "recovery" || value === "credential" || value === "passkeys" || value === "sessions"
    ? value : null;
}

function getDuration(formData: FormData) {
  const raw = readFormString(formData, "duration");
  if (raw === "manual") return { kind: "MANUAL", confirmed: readFormString(formData, "manualConfirmed") === "true" } as const;
  const minutes = Number(raw || "15");
  if (minutes === 15 || minutes === 60 || minutes === 240 || minutes === 1440) return { kind: "TIMED", minutes } as const;
  throw new AdministrationMutationError();
}

function getTaskScope(task: SecurityTask, formData: FormData, credentialActive: boolean): ElevationScope | typeof ADMIN_CREDENTIAL_SETUP_SCOPE {
  if (task === "access") {
    const scope = readFormString(formData, "scope");
    if (!ELEVATION_SCOPES.includes(scope as ElevationScope)) throw new AdministrationMutationError();
    return scope as ElevationScope;
  }
  if (task === "credential" && !credentialActive) return ADMIN_CREDENTIAL_SETUP_SCOPE;
  if (task === "credential" || task === "passkeys") return "ADMIN_CREDENTIAL_CHANGE";
  return "ACCOUNT_STATE_CHANGE";
}

async function revokeOtherAdminSessions(userId: string, sessionId: string): Promise<void> {
  await prisma.$transaction(async (transaction) => {
    const proofId = await requireSecurityElevationInTransaction(transaction, userId, sessionId, "ACCOUNT_STATE_CHANGE", new Date());
    const result = await transaction.session.updateMany({
      where: { userId, id: { not: sessionId }, revokedAt: null },
      data: { revokedAt: new Date() }
    });
    if (result.count) {
      await writeAuditLogInTransaction(transaction, {
        eventType: "AUTH_SESSION_REVOKED", result: "SUCCESS", actorUserId: userId, actorRole: "ADMIN",
        sessionRef: hashAuditSessionReference(sessionId), resource: "session",
        message: "Other active admin sessions revoked.", metadata: { revokedCount: result.count }
      });
    }
    await assertAdminSessionCurrentInTransaction(transaction, userId, sessionId, new Date());
    await assertSecurityElevationCurrentAfterWrite(transaction, userId, sessionId, "ACCOUNT_STATE_CHANGE", undefined, null, proofId, true);
  });
}

async function runTask(task: SecurityTask, formData: FormData, session: Awaited<ReturnType<typeof requireAdminMutation>>) {
  if (task === "access" || task === "passkeys") return;
  if (task === "recovery") {
    const requestId = readBoundedFormString(formData, "requestId", 100);
    if (!requestId) throw new AdministrationMutationError();
    await approveAccountRecovery(session.user, session.id, requestId);
    return requestId;
  }
  if (task === "credential") {
    const credential = await import("@virki/auth/administration").then(module => module.getAdministrativeCredentialState(session.user.id));
    if (credential?.status !== "ACTIVE") return;
    const newPassword = readBoundedFormString(formData, "newPassword", PASSWORD_INPUT_MAX_LENGTH);
    const confirmPassword = readBoundedFormString(formData, "confirmPassword", PASSWORD_INPUT_MAX_LENGTH);
    if (!newPassword || !confirmPassword) throw new AdministrationMutationError();
    if (newPassword !== confirmPassword) throw new PasswordMismatchTaskError();
    await changeAdministrativePassword(session.user, session.id, newPassword);
    return;
  }
  if (task === "sessions") await revokeOtherAdminSessions(session.user.id, session.id);
}

class PasswordMismatchTaskError extends Error {}

export async function executeAdminSecurityTaskAction(_state: AdminSecurityTaskState, formData: FormData): Promise<AdminSecurityTaskState> {
  return withHubAuditRequest(async () => {
    const session = await requireAdminMutation(formData, "admin-security-task");
    const task = getTask(readFormString(formData, "task"));
    const methods = selectAdminSecurityFactorPair(formData.getAll("proofMethod"));
    const alreadyElevated = readFormString(formData, "alreadyElevated") === "true";
    const requestKey = readBoundedFormString(formData, "requestKey", 100) ?? "";
    const code = readBoundedFormString(formData, "emailCode", 6) ?? "";
    let proofJustVerified = alreadyElevated;

    if (!task || !methods) {
      await recordSecurityDenial(await headers(), "admin-security-proof", "rejected", session);
      return { status: "error" };
    }

    const password = readBoundedFormString(formData, "administrativePassword", PASSWORD_INPUT_MAX_LENGTH);
    const totpCode = readBoundedFormString(formData, "totpCode", 6);
    if (!requestKey && !alreadyElevated && ((methods.includes("ADMIN_PASSWORD") && password === null) || (methods.includes("TOTP") && totpCode === null))) {
      await recordSecurityDenial(await headers(), "admin-security-proof", "rejected", session);
      return { status: "error" };
    }

    try {
      const credential = await import("@virki/auth/administration").then(module => module.getAdministrativeCredentialState(session.user.id));
      const credentialActive = credential?.status === "ACTIVE";
      const scope = getTaskScope(task, formData, credentialActive);
      const setupMode = task === "credential" && !credentialActive;
      let newPassword: string | null = null;
      if (task === "credential") {
        newPassword = readBoundedFormString(formData, "newPassword", PASSWORD_INPUT_MAX_LENGTH);
        const confirmPassword = readBoundedFormString(formData, "confirmPassword", PASSWORD_INPUT_MAX_LENGTH);
        if (!newPassword || !confirmPassword) throw new AdministrationMutationError();
        if (newPassword !== confirmPassword) {
          return {
            status: "password-mismatch",
            ...(requestKey ? { requestKey } : {}),
            ...(alreadyElevated && !requestKey ? { alreadyElevated: true as const } : {})
          };
        }
      }

      if (setupMode && !requestKey) {
        const started = await startSecurityElevationWithFactors({
          actor: session.user, sessionId: session.id, proofMethods: methods,
          passwordFactorProof: password ?? undefined, totpCode: totpCode ?? undefined,
          scope: ADMIN_CREDENTIAL_SETUP_SCOPE, duration: shortElevation, locale: "pt-BR"
        });
        return started.status === "email-sent"
          ? { status: "email-sent", requestKey: started.requestKey }
          : { status: "setup-ready", requestKey: started.requestKey };
      }

      if (setupMode && requestKey) {
        if (!newPassword) throw new AdministrationMutationError();
        await completeAdministrativeCredentialSetup({
          actor: session.user, sessionId: session.id, requestKey, code,
          proofMethods: methods, newPassword
        });
        revalidatePath("/admin/security");
        return { status: "complete" };
      }

      if (alreadyElevated) {
        const completedRecoveryRequestId = await runTask(task, formData, session);
        revalidatePath("/admin/security");
        return { status: "complete", ...(completedRecoveryRequestId ? { completedRecoveryRequestId } : {}) };
      }

      if (requestKey) {
        if (!methods.includes("EMAIL")) throw new AdministrationMutationError();
        await verifySecurityElevation({ actor: session.user, sessionId: session.id, requestKey, code, proofMethods: methods });
        proofJustVerified = true;
        const completedRecoveryRequestId = await runTask(task, formData, session);
        revalidatePath("/admin/security");
        return { status: "complete", ...(completedRecoveryRequestId ? { completedRecoveryRequestId } : {}) };
      }

      const started = await startSecurityElevationWithFactors({
        actor: session.user, sessionId: session.id, proofMethods: methods,
        passwordFactorProof: password ?? undefined, totpCode: totpCode ?? undefined,
        scope, duration: task === "access" ? getDuration(formData) : shortElevation,
        locale: "pt-BR"
      });
      if (started.status === "email-sent") return { status: "email-sent", requestKey: started.requestKey };
      proofJustVerified = true;
      const completedRecoveryRequestId = await runTask(task, formData, session);
      revalidatePath("/admin/security");
      return { status: "complete", ...(completedRecoveryRequestId ? { completedRecoveryRequestId } : {}) };
    } catch (error) {
      await recordSecurityDenial(await headers(), "admin-security-proof", "rejected", session);
      const afterVerification = proofJustVerified ? { alreadyElevated: true as const } : {};
      if (error instanceof PasswordMismatchTaskError) return { status: "password-mismatch", ...afterVerification };
      return { status: error instanceof AdministrativePasswordReuseError ? "password-reuse" : "error", ...afterVerification };
    }
  });
}

/** Compatibility entrypoint for the existing ADMIN session audit integration tests and forms. */
export async function revokeOtherSessionsAction(formData: FormData): Promise<void> {
  const taskForm = new FormData();
  for (const [key, value] of formData.entries()) taskForm.append(key, value);
  taskForm.set("task", "sessions");
  const result = await executeAdminSecurityTaskAction({ status: "idle" }, taskForm);
  if (result.status !== "complete") throw new AdministrationMutationError();
  redirect("/admin/security?status=sessions#admin-content");
}

export async function revokeElevationAction(formData: FormData): Promise<void> {
  return withHubAuditRequest(async () => {
    const session = await requireAdminMutation(formData, "admin-elevation-revoke");
    const requestId = readBoundedFormString(formData, "revokeRequestId", 100) ?? readBoundedFormString(formData, "requestId", 100) ?? "";
    const legacyRequestKey = readBoundedFormString(formData, "requestKey", 100) ?? "";
    const selectorWhere = requestId
      ? { id: requestId }
      : legacyRequestKey ? { requestKeyHash: hashRecoveryRequestKey(legacyRequestKey) } : null;
    if (!selectorWhere) redirect("/admin/security?error=elevation#admin-content");
    const requestRef = requestId || legacyRequestKey;
    const revoked = await prisma.$transaction(async (transaction) => {
      await lockAdminSessionInTransaction(transaction, session.user.id, session.id, new Date());
      const elevation = await transaction.securityElevation.findFirst({ where: { ...selectorWhere, userId: session.user.id, sessionId: session.id, status: "ACTIVE" }, select: { id: true } });
      if (!elevation) return false;
      const result = await transaction.securityElevation.updateMany({ where: { id: elevation.id, status: "ACTIVE" }, data: { status: "REVOKED", revokedAt: new Date() } });
      if (result.count !== 1) return false;
      await writeAuditLogInTransaction(transaction, { eventType: "ADMIN_ELEVATION_REVOKED", result: "SUCCESS", actorUserId: session.user.id, actorRole: "ADMIN", sessionRef: hashAuditSessionReference(session.id), resource: "identity.elevation", message: "Administrative elevation revoked.", metadata: { requestRef: hashAuditIdentifier(requestRef) } });
      await assertAdminSessionCurrentInTransaction(transaction, session.user.id, session.id, new Date());
      return true;
    });
    if (!revoked) redirect("/admin/security?error=elevation#admin-content");
    revalidatePath("/admin/security");
    redirect("/admin/security?status=revoked#admin-content");
  });
}
