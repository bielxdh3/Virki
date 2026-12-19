import assert from "node:assert/strict";
import test from "node:test";
import { hasCompletedAdminProof, hasPendingAdminEmailProof, retainAdminSecurityContinuation } from "./security-continuation";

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
