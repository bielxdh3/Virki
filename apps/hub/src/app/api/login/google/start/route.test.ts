import assert from "node:assert/strict";
import test from "node:test";
import { GET } from "./route";

test("Google login start stays disabled without both credentials", async () => {
  const keys = ["NODE_ENV", "VIRKI_PORTAL_URL", "VIRKI_PORTAL_HOSTNAME", "VIRKI_HUB_HOSTNAME", "VIRKI_GOOGLE_OIDC_CLIENT_ID", "VIRKI_GOOGLE_OIDC_CLIENT_SECRET"] as const;
  const before = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
  try {
    Object.assign(process.env, {
      NODE_ENV: "development",
      VIRKI_PORTAL_URL: "https://portal.example.test",
      VIRKI_PORTAL_HOSTNAME: "portal.example.test",
      VIRKI_HUB_HOSTNAME: "hub.example.test"
    });
    delete process.env.VIRKI_GOOGLE_OIDC_CLIENT_ID;
    delete process.env.VIRKI_GOOGLE_OIDC_CLIENT_SECRET;
    const response = await GET(new Request("https://portal.example.test/api/login/google/start?returnTo=%2Faccount%2Fsecurity", {
      headers: { host: "portal.example.test" }
    }));
    assert.equal(response.status, 303);
    assert.equal(response.headers.get("location"), "https://portal.example.test/login?error=google-unavailable");
    assert.equal(response.headers.get("cache-control"), "no-store");
    assert.equal(response.headers.get("set-cookie"), null);
  } finally {
    for (const key of keys) {
      if (before[key] === undefined) delete process.env[key];
      else Reflect.set(process.env, key, before[key]);
    }
  }
});
