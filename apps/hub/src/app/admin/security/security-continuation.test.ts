import assert from "node:assert/strict";
import test from "node:test";
import type { AdminSecurityTaskState } from "./actions";
import { hasCompletedAdminProof, hasPendingAdminEmailProof, recordCompletedAdminRecoveryRequest, retainAdminSecurityContinuation, visibleAdminRecoveryRequests } from "./security-continuation";

test("invalid email proof keeps its request key for retry", () => {
  const result = retainAdminSecurityContinuation({ status: "error" }, "pending-request");
  assert.equal(result.requestKey, "pending-request");
  assert.equal(hasPendingAdminEmailProof(result, ["ADMIN_PASSWORD", "EMAIL"]), true);
  assert.equal(hasCompletedAdminProof(result, ["ADMIN_PASSWORD", "EMAIL"]), false);
});

test("mismatched task input keeps an unconsumed email proof available", () => {
  const result = retainAdminSecurityContinuation({ status: "password-mismatch", requestKey: "pending-request" }, "pending-request");
  assert.equal(result.requestKey, "pending-request");
  assert.equal(hasPendingAdminEmailProof(result, ["ADMIN_PASSWORD", "EMAIL"]), true);
  assert.equal(hasCompletedAdminProof(result, ["ADMIN_PASSWORD", "EMAIL"]), false);
});

test("task error after email verification does not ask for the consumed code again", () => {
  const result = retainAdminSecurityContinuation({ status: "password-mismatch", alreadyElevated: true }, "consumed-request");
  assert.equal(result.requestKey, undefined);
  assert.equal(hasPendingAdminEmailProof(result, ["ADMIN_PASSWORD", "EMAIL"]), false);
  assert.equal(hasCompletedAdminProof(result, ["ADMIN_PASSWORD", "EMAIL"]), true);
});

test("correcting task fields after confirmed passkey proof skips another ceremony", async () => {
  const continuation = await import("./security-continuation") as unknown as {
    shouldStartAdminSecurityPasskeyCeremony?: (selectedMethods: readonly string[], result: AdminSecurityTaskState) => boolean;
  };
  const shouldStartCeremony = continuation.shouldStartAdminSecurityPasskeyCeremony;
  assert.equal(typeof shouldStartCeremony, "function", "the form must expose its passkey ceremony decision for regression coverage");

  const retry = retainAdminSecurityContinuation({ status: "password-mismatch", alreadyElevated: true }, "consumed-request");
  assert.equal(shouldStartCeremony?.(["PASSKEY", "TOTP"], retry), false);
  assert.equal(shouldStartCeremony?.(["PASSKEY", "TOTP"], { status: "idle" }), true);
  assert.equal(shouldStartCeremony?.(["PASSKEY", "EMAIL"], { status: "email-sent", requestKey: "pending-request" }), false);
});

test("confirmed recovery approval disappears from the queue even while server props are stale", () => {
  const queue = [{ id: "approved-request" }, { id: "still-pending-request" }];
  const completedIds = recordCompletedAdminRecoveryRequest([], { status: "complete" }, "approved-request");
  assert.deepEqual(visibleAdminRecoveryRequests(queue, completedIds), [{ id: "still-pending-request" }]);

  const failedIds = recordCompletedAdminRecoveryRequest([], { status: "error" }, "approved-request");
  assert.deepEqual(visibleAdminRecoveryRequests(queue, failedIds), queue);
});
