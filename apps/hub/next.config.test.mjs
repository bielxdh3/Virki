import assert from "node:assert/strict";
import test from "node:test";

test("OIDC rewrites default to Compose DNS for builds and allow loopback for direct development", async () => {
  const previousIssuer = process.env.VIRKI_OIDC_PROXY_URL;
  const previousPortal = process.env.VIRKI_PORTAL_HOSTNAME;
  const previousNodeEnv = process.env.NODE_ENV;
  delete process.env.VIRKI_OIDC_PROXY_URL;
  process.env.NODE_ENV = "test";
  process.env.VIRKI_PORTAL_HOSTNAME = "portal.example.test";

  try {
    const { default: config } = await import("./next.config.mjs");
    const { default: publicConfig } = await import("../public-site/next.config.mjs");
    assert.equal(config.poweredByHeader, false);
    assert.equal(publicConfig.poweredByHeader, false);
    const getDiscoveryRewrite = async () => (await config.rewrites()).find((route) => route.source === "/.well-known/:path*");
    const getAuthorizationRewrites = async () => (await config.rewrites()).filter((route) => route.source === "/auth" || route.source === "/auth/:uid");
    const getLogoutRewrites = async () => (await config.rewrites()).filter((route) => route.source === "/session/end" || route.source === "/session/end/:path*");

    const buildDefaultRewrite = await getDiscoveryRewrite();
    assert.equal(buildDefaultRewrite.destination, "http://oidc-issuer:3003/.well-known/:path*");
    assert.deepEqual(buildDefaultRewrite.has, [{ type: "host", value: String.raw`portal\.example\.test` }]);

    const authorizationRewrites = await getAuthorizationRewrites();
    assert.deepEqual(authorizationRewrites.map((route) => route.source), ["/auth", "/auth/:uid"]);
    for (const route of authorizationRewrites) {
      assert.equal(route.destination, `http://oidc-issuer:3003${route.source}`);
      assert.deepEqual(route.has, [{ type: "host", value: String.raw`portal\.example\.test` }]);
    }

    const logoutRewrites = await getLogoutRewrites();
    assert.deepEqual(logoutRewrites.map((route) => route.source), ["/session/end", "/session/end/:path*"]);
    for (const route of logoutRewrites) {
      assert.equal(route.destination, `http://oidc-issuer:3003${route.source}`);
      assert.deepEqual(route.has, [{ type: "host", value: String.raw`portal\.example\.test` }]);
    }

    process.env.VIRKI_OIDC_PROXY_URL = "http://127.0.0.1:3003";
    const localRewrite = await getDiscoveryRewrite();
    assert.equal(localRewrite.destination, "http://127.0.0.1:3003/.well-known/:path*");

    process.env.VIRKI_OIDC_PROXY_URL = "http://oidc-issuer:3003";
    const composeRewrite = await getDiscoveryRewrite();
    assert.equal(composeRewrite.destination, "http://oidc-issuer:3003/.well-known/:path*");

    process.env.NODE_ENV = "production";
    for (const [surfaceConfig, expectedReferrerPolicy] of [[config, "strict-origin"], [publicConfig, "no-referrer"]]) {
      const routeHeaders = (await surfaceConfig.headers()).find((route) => route.source === "/:path*").headers;
      const headerMap = Object.fromEntries(routeHeaders.map(({ key, value }) => [key.toLowerCase(), value]));
      // Each surface sets its own per-request CSP in its proxy.
      assert.equal(headerMap["content-security-policy"], undefined);
      assert.equal(headerMap["permissions-policy"], "camera=(), geolocation=(), microphone=()");
      assert.equal(headerMap["referrer-policy"], expectedReferrerPolicy);
      assert.equal(headerMap["x-content-type-options"], "nosniff");
      assert.equal(headerMap["x-frame-options"], "DENY");
      assert.equal(headerMap["strict-transport-security"], "max-age=31536000");
    }
  } finally {
    if (previousIssuer === undefined) delete process.env.VIRKI_OIDC_PROXY_URL;
    else process.env.VIRKI_OIDC_PROXY_URL = previousIssuer;
    if (previousPortal === undefined) delete process.env.VIRKI_PORTAL_HOSTNAME;
    else process.env.VIRKI_PORTAL_HOSTNAME = previousPortal;
    if (previousNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = previousNodeEnv;
  }
});

test("OIDC rewrites reject invalid or unsafe proxy URLs", async () => {
  const previousIssuer = process.env.VIRKI_OIDC_PROXY_URL;
  const previousPortal = process.env.VIRKI_PORTAL_HOSTNAME;
  const previousHub = process.env.VIRKI_HUB_HOSTNAME;
  const previousNodeEnv = process.env.NODE_ENV;
  process.env.NODE_ENV = "test";
  process.env.VIRKI_PORTAL_HOSTNAME = "portal.example.test";

  try {
    const { default: config } = await import("./next.config.mjs");
    for (const issuer of [
      "not a URL",
      "ftp://oidc-issuer:3003",
      "file:///etc/passwd",
      "http://user:secret@oidc-issuer:3003",
      "http://oidc-issuer:3003?target=other",
      "http://oidc-issuer:3003#target"
    ]) {
      process.env.VIRKI_OIDC_PROXY_URL = issuer;
      await assert.rejects(config.rewrites(), { message: "Invalid OIDC proxy URL." });
    }

    process.env.VIRKI_OIDC_PROXY_URL = "https://oidc.example.test/base/";
    const httpsRewrite = (await config.rewrites()).find((route) => route.source === "/.well-known/:path*");
    assert.equal(httpsRewrite.destination, "https://oidc.example.test/base/.well-known/:path*");
  } finally {
    if (previousIssuer === undefined) delete process.env.VIRKI_OIDC_PROXY_URL;
    else process.env.VIRKI_OIDC_PROXY_URL = previousIssuer;
    if (previousPortal === undefined) delete process.env.VIRKI_PORTAL_HOSTNAME;
    else process.env.VIRKI_PORTAL_HOSTNAME = previousPortal;
    if (previousHub === undefined) delete process.env.VIRKI_HUB_HOSTNAME;
    else process.env.VIRKI_HUB_HOSTNAME = previousHub;
    if (previousNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = previousNodeEnv;
  }
});

test("production OIDC rewrites fail clearly when either configured surface host is missing", async () => {
  const previousPortal = process.env.VIRKI_PORTAL_HOSTNAME;
  const previousHub = process.env.VIRKI_HUB_HOSTNAME;
  const previousNodeEnv = process.env.NODE_ENV;
  try {
    process.env.NODE_ENV = "production";
    delete process.env.VIRKI_PORTAL_HOSTNAME;
    delete process.env.VIRKI_HUB_HOSTNAME;
    const { default: config } = await import("./next.config.mjs");
    await assert.rejects(config.rewrites(), { message: "VIRKI_PORTAL_HOSTNAME is required in production." });
    process.env.VIRKI_PORTAL_HOSTNAME = "portal.example.test";
    await assert.rejects(config.rewrites(), { message: "VIRKI_HUB_HOSTNAME is required in production." });
  } finally {
    if (previousPortal === undefined) delete process.env.VIRKI_PORTAL_HOSTNAME;
    else process.env.VIRKI_PORTAL_HOSTNAME = previousPortal;
    if (previousHub === undefined) delete process.env.VIRKI_HUB_HOSTNAME;
    else process.env.VIRKI_HUB_HOSTNAME = previousHub;
    if (previousNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = previousNodeEnv;
  }
});
