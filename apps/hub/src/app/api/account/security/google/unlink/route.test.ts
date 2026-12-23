import assert from "node:assert/strict";
import test from "node:test";
import { SESSION_COOKIE_NAME } from "@virki/auth";
import { CSRF_FORM_FIELD_NAME } from "@virki/auth/csrf";
import { prisma } from "@virki/database";
import { createSessionCsrfTokenFor } from "../../../../../../lib/session-csrf";
import { POST } from "./route";

test("Google identity unlink rejects a same-origin request without a session-bound security token", async () => {
  const keys = ["NODE_ENV", "VIRKI_PORTAL_URL", "VIRKI_PORTAL_HOSTNAME", "VIRKI_HUB_HOSTNAME"] as const;
  const before = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
  const originalAuditCreate = prisma.auditLog.create;
  try {
    prisma.auditLog.create = (async () => ({ id: "audit-test" })) as unknown as typeof originalAuditCreate;
    Object.assign(process.env, {
      NODE_ENV: "development",
      VIRKI_PORTAL_URL: "https://portal.example.test",
      VIRKI_PORTAL_HOSTNAME: "portal.example.test",
      VIRKI_HUB_HOSTNAME: "hub.example.test"
    });
    const form = new FormData();
    form.set(CSRF_FORM_FIELD_NAME, "not-a-session-bound-token");
    form.set("confirmed", "yes");
    const response = await POST(new Request("https://portal.example.test/api/account/security/google/unlink", {
      method: "POST",
      headers: { host: "portal.example.test", origin: "https://portal.example.test" },
      body: form
    }));
    assert.equal(response.status, 403);
    assert.equal(response.headers.get("location"), null);
    assert.equal(response.headers.get("set-cookie"), null);
  } finally {
    prisma.auditLog.create = originalAuditCreate;
    for (const key of keys) {
      if (before[key] === undefined) delete process.env[key];
      else Reflect.set(process.env, key, before[key]);
    }
  }
});

test("Google identity unlink rejects a request that skipped the required confirmation", async () => {
  const keys = ["NODE_ENV", "VIRKI_PORTAL_URL", "VIRKI_PORTAL_HOSTNAME", "VIRKI_HUB_HOSTNAME"] as const;
  const before = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
  const originalAuditCreate = prisma.auditLog.create;
  const originalSessionFind = prisma.session.findUnique;
  const sessionToken = "google-unlink-test-session-token";
  try {
    prisma.auditLog.create = (async () => ({ id: "audit-test" })) as unknown as typeof originalAuditCreate;
    prisma.session.findUnique = (async () => ({
      id: "session-current",
      userId: "user-current",
      createdAt: new Date(),
      expiresAt: new Date(Date.now() + 60_000),
      revokedAt: null,
      authenticationMethods: ["pwd", "mfa"],
      user: { id: "user-current", email: "user@example.test", displayName: "User", role: "USER", isActive: true, accountStatus: "ACTIVE" }
    })) as unknown as typeof originalSessionFind;
    Object.assign(process.env, {
      NODE_ENV: "development",
      VIRKI_PORTAL_URL: "https://portal.example.test",
      VIRKI_PORTAL_HOSTNAME: "portal.example.test",
      VIRKI_HUB_HOSTNAME: "hub.example.test"
    });
    const form = new FormData();
    form.set(CSRF_FORM_FIELD_NAME, createSessionCsrfTokenFor(sessionToken, "account-security"));
    const response = await POST(new Request("https://portal.example.test/api/account/security/google/unlink", {
      method: "POST",
      headers: {
        host: "portal.example.test",
        origin: "https://portal.example.test",
        cookie: `${SESSION_COOKIE_NAME}=${sessionToken}`
      },
      body: form
    }));
    assert.equal(response.status, 303);
    assert.equal(response.headers.get("location"), "https://portal.example.test/account/security?error=google-unlink");
  } finally {
    prisma.auditLog.create = originalAuditCreate;
    prisma.session.findUnique = originalSessionFind;
    for (const key of keys) {
      if (before[key] === undefined) delete process.env[key];
      else Reflect.set(process.env, key, before[key]);
    }
  }
});
