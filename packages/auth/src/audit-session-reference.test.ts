import assert from "node:assert/strict";
import test from "node:test";
import { hashAuditSessionReference } from "./audit";

test("session audit reference stays pinned to the persisted-ID digest used by login, denial, OIDC, and logout", () => {
  const persistedSessionId = "session-db-id-123";
  assert.equal(hashAuditSessionReference(persistedSessionId), "4f63ba1090b8495c9a9a4b6aaf011f489307c56e5bc45d82445532c45304d933");
});
