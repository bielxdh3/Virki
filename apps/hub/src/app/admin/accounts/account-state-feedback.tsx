import React from "react";
import { AdministrationMutationError } from "@virki/auth/administration";

export type AccountStateFailure = "elevation-required" | "update";

export function classifyAccountStateFailure(error: unknown): AccountStateFailure {
  return error instanceof AdministrationMutationError ? "elevation-required" : "update";
}

export function AccountStateFeedback({ error }: { error?: string }) {
  if (error === "update") return <p className="form-error" role="alert">Não foi possível alterar o estado da conta.</p>;
  return null;
}
