import assert from "node:assert/strict";
import { after, test } from "node:test";
import { prisma } from "@virki/database";
import { GET } from "./route";

after(async () => {
  await prisma.$disconnect();
});

test("Google login start preserves returnTo and reauth while disabled without credentials", { timeout: 20_000 }, async () => {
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
    const response = await GET(new Request("https://portal.example.test/api/login/google/start?returnTo=%2Finteraction%2Fabcdefgh%3Ftab%3Dreview&reauth=1", {
      headers: { host: "portal.example.test" }
    }));
    assert.equal(response.status, 303);
    const loginUrl = new URL(response.headers.get("location")!);
    assert.equal(loginUrl.searchParams.get("error"), "google-unavailable");
    assert.equal(loginUrl.searchParams.get("returnTo"), "/interaction/abcdefgh?tab=review");
    assert.equal(loginUrl.searchParams.get("reauth"), "1");
    assert.equal(response.headers.get("cache-control"), "no-store");
    assert.equal(response.headers.get("set-cookie"), null);
  } finally {
    for (const key of keys) {
      if (before[key] === undefined) delete process.env[key];
      else Reflect.set(process.env, key, before[key]);
    }
  }
});
