import assert from "node:assert/strict";
import test from "node:test";
import { POST } from "./route";

test("Google account linking rejects a same-origin request without a session-bound security token", async () => {
  const keys = ["NODE_ENV", "VIRKI_PORTAL_URL", "VIRKI_PORTAL_HOSTNAME", "VIRKI_HUB_HOSTNAME"] as const;
  const before = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
  try {
    Object.assign(process.env, {
      NODE_ENV: "development",
      VIRKI_PORTAL_URL: "https://portal.example.test",
      VIRKI_PORTAL_HOSTNAME: "portal.example.test",
      VIRKI_HUB_HOSTNAME: "hub.example.test"
    });
    const form = new FormData();
    form.set("csrf", "not-a-session-bound-token");
    const response = await POST(new Request("https://portal.example.test/api/account/security/google/start", {
      method: "POST",
      headers: { host: "portal.example.test", origin: "https://portal.example.test" },
      body: form
    }));
    assert.equal(response.status, 403);
    assert.equal(response.headers.get("location"), null);
    assert.equal(response.headers.get("set-cookie"), null);
  } finally {
    for (const key of keys) {
      if (before[key] === undefined) delete process.env[key];
      else Reflect.set(process.env, key, before[key]);
    }
  }
});
