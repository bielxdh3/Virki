import type { AdminSecurityTaskState } from "./actions";

export function retainAdminSecurityContinuation(result: AdminSecurityTaskState, fallbackRequestKey?: string): AdminSecurityTaskState {
  if (result.status === "complete" || result.alreadyElevated) return result;
  const requestKey = result.requestKey ?? fallbackRequestKey;
  return requestKey ? { ...result, requestKey } : result;
}

export function recordCompletedAdminRecoveryRequest(ids: readonly string[], result: AdminSecurityTaskState, requestId: string): string[] {
  if (result.status !== "complete" || !requestId || ids.includes(requestId)) return [...ids];
  return [...ids, requestId];
}

export function visibleAdminRecoveryRequests<T extends { id: string }>(requests: readonly T[], completedIds: readonly string[]): T[] {
  const completed = new Set(completedIds);
  return requests.filter((request) => !completed.has(request.id));
}

export function hasPendingAdminEmailProof(result: AdminSecurityTaskState, selectedMethods: readonly string[]): boolean {
  return Boolean(result.requestKey && !result.alreadyElevated && selectedMethods.includes("EMAIL") && result.status !== "complete");
}

export function hasCompletedAdminProof(result: AdminSecurityTaskState, selectedMethods: readonly string[]): boolean {
  return Boolean(result.alreadyElevated || (result.requestKey && !selectedMethods.includes("EMAIL")));
}

export function shouldStartAdminSecurityPasskeyCeremony(selectedMethods: readonly string[], result: AdminSecurityTaskState): boolean {
  return selectedMethods.includes("PASSKEY") && !result.requestKey && !result.alreadyElevated;
}
