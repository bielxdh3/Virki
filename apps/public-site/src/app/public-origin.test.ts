import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { readPublicOrigin } from "./public-origin";
import sitemap from "./sitemap";

test("public metadata uses an install origin and a development-only local fallback", () => {
  assert.equal(readPublicOrigin({ PUBLIC_SITE_URL: "https://www.example.test/" }), "https://www.example.test");
  for (const value of [undefined, "not-a-url", "http://example.test", "https://user:password@example.test", "https://example.test/path", "https://example.test/?x=1"]) {
    assert.equal(readPublicOrigin({ PUBLIC_SITE_URL: value }), "http://localhost:3000", String(value));
  }
  assert.throws(() => readPublicOrigin({ NODE_ENV: "production" }), /PUBLIC_SITE_URL is required in production/u);
  assert.throws(() => readPublicOrigin({ NODE_ENV: "production", PUBLIC_SITE_URL: "https://example.test/path" }), /PUBLIC_SITE_URL must be a canonical HTTPS origin in production/u);
});

test("sitemap uses the validated public origin instead of the raw environment value", () => {
  const previous = process.env.PUBLIC_SITE_URL;
  try {
    process.env.PUBLIC_SITE_URL = "https://www.example.test/";
    assert.deepEqual(sitemap(), [{ url: "https://www.example.test" }]);
    process.env.PUBLIC_SITE_URL = "https://www.example.test/path";
    assert.deepEqual(sitemap(), [{ url: "http://localhost:3000" }]);
  } finally {
    if (previous === undefined) delete process.env.PUBLIC_SITE_URL;
    else process.env.PUBLIC_SITE_URL = previous;
  }
});

test("public security.txt uses an installation-neutral contact and no owner canonical origin", () => {
  const securityTxt = readFileSync(new URL("../../public/.well-known/security.txt", import.meta.url), "utf8");
  assert.match(securityTxt, /^Contact: mailto:security@example\.com$/mu);
  assert.doesNotMatch(securityTxt, /gabriel@biel\.dev\.br|Canonical: https:\/\/biel\.dev\.br/u);
});
