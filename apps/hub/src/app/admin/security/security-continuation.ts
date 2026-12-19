import type { AdminSecurityTaskState } from "./actions";

export function retainAdminSecurityContinuation(result: AdminSecurityTaskState, fallbackRequestKey?: string): AdminSecurityTaskState {
  if (result.status === "complete" || result.alreadyElevated) return result;
  const requestKey = result.requestKey ?? fallbackRequestKey;
  return requestKey ? { ...result, requestKey } : result;
}

export function hasPendingAdminEmailProof(result: AdminSecurityTaskState, selectedMethods: readonly string[]): boolean {
  return Boolean(result.requestKey && !result.alreadyElevated && selectedMethods.includes("EMAIL") && result.status !== "complete");
}

export function hasCompletedAdminProof(result: AdminSecurityTaskState, selectedMethods: readonly string[]): boolean {
  return Boolean(result.alreadyElevated || (result.requestKey && !selectedMethods.includes("EMAIL")));
}
