import React from "react";
import { AdministrationMutationError } from "@virki/auth/administration";
import { AccountInvitationInputError } from "@virki/auth/account-invitation";

export type AccountCreationFailure = "duplicate" | "elevation-required" | "invalid" | "error";

function isEmailUniqueConflict(error: unknown): boolean {
  if (!error || typeof error !== "object" || !("code" in error) || error.code !== "P2002" || !("meta" in error)) return false;
  const target = (error.meta as { target?: unknown } | undefined)?.target;
  if (Array.isArray(target)) return target.includes("email") || target.includes("emailNormalized");
  return typeof target === "string" && /^User_email(?:Normalized)?_key$/u.test(target);
}

export function classifyAccountCreationFailure(error: unknown): AccountCreationFailure {
  if (error instanceof AdministrationMutationError) return "elevation-required";
  if (error instanceof AccountInvitationInputError) return "invalid";
  if (isEmailUniqueConflict(error)) return "duplicate";
  return "error";
}

export function AccountCreateFeedback({ error, elevationActive }: { error?: string; elevationActive: boolean }) {
  if (error === "duplicate") return elevationActive
    ? <p className="form-error" role="alert">Já existe uma conta com esse e-mail.</p>
    : null;
  if (error === "elevation-required") return <p className="form-error" role="alert">Libere o acesso em <a href="/admin/security">Segurança</a> antes.</p>;
  if (error === "invalid") return <p className="form-error" role="alert">Revise os dados da conta e tente novamente.</p>;
  if (error === "create" || error === "error") return <p className="form-error" role="alert">A conta não foi criada. Tente novamente.</p>;
  return null;
}
