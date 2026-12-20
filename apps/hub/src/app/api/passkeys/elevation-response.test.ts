import assert from "node:assert/strict";
import test from "node:test";
import { passkeyElevationResponse } from "./elevation-response";

test("passkey elevation response keeps setup and email continuation keys", () => {
  assert.deepEqual(passkeyElevationResponse({
    status: "setup-ready", requestKey: "setup-request", manualUntilRevoked: false, expiresAt: new Date(0)
  }), { status: "setup-ready", requestKey: "setup-request" });
  assert.deepEqual(passkeyElevationResponse({
    status: "email-sent", requestKey: "email-request", manualUntilRevoked: false, expiresAt: new Date(0)
  }), { status: "email-sent", requestKey: "email-request" });
  assert.deepEqual(passkeyElevationResponse({
    status: "active", requestKey: "active-request", manualUntilRevoked: false, expiresAt: new Date(0)
  }), { status: "active" });
});
