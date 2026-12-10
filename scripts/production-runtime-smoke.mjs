import { generateKeyPairSync, randomBytes, randomUUID } from "node:crypto";
import { request as httpRequest } from "node:http";
import { setTimeout as delay } from "node:timers/promises";
import { createDisposableDockerSession } from "./lib/disposable-docker-session.mjs";
import { isCanonicalNativeAdminRedirect } from "./lib/native-hub-login-redirect.mjs";
import { classifyIssue119Response, extractIssue119PublicStylesheetPaths,
  ISSUE119_HEADER_TARGETS } from "./security/issue119-headers-evidence.mjs";

const image = process.env.VIRKI_RUNTIME_IMAGE?.trim();
if (!image) throw new Error("Runtime smoke requires VIRKI_RUNTIME_IMAGE.");

const suffix = randomUUID();
const network = `virki-runtime-${suffix}`;
const ownerLabel = `org.virki.validation=${suffix}`;
const containers = {
  publicSite: `virki-runtime-public-${suffix}`,
  hub: `virki-runtime-hub-${suffix}`,
  hubNative: `virki-runtime-hub-native-${suffix}`,
  issuer: `virki-runtime-issuer-${suffix}`,
};
const publicHost = "portal.biel.dev.br";
const hubHost = "hub.biel.dev.br";
const signingJwks = JSON.stringify({ keys: [createSigningKey()] });
const cookieKey = randomBytes(32).toString("base64url");
const adapterKey = randomBytes(32).toString("hex");
const runtimeSafetyArgs = [
  "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
  "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=64m",
];
const session = createDisposableDockerSession({
  kind: "runtime", owner: suffix, containers: Object.values(containers), network,
});
let smokePassed = false;
let cleanupFailure;
let smokeFailure;

try {
  session.mutate("create-network", ["network", "create", "--label", ownerLabel, network]);

  session.mutate("create-public", [
    "run", ...runtimeSafetyArgs, "--tmpfs", "/app/apps/public-site/.next/cache:rw,noexec,nosuid,nodev,size=128m", "--detach", "--name", containers.publicSite, "--network", network, "--label", ownerLabel,
    "--publish", "127.0.0.1::3000", "--env", "NODE_ENV=production",
    "--env", `VIRKI_PORTAL_URL=https://${publicHost}`,
    image, "npm", "run", "start", "--workspace", "@virki/public-site",
  ]);
  const publicPort = readLoopbackPort(containers.publicSite, "3000/tcp");

  session.mutate("create-issuer", [
    "run", ...runtimeSafetyArgs, "--detach", "--name", containers.issuer, "--network", network, "--label", ownerLabel,
    "--network-alias", "oidc-issuer", "--env", "NODE_ENV=production",
    "--env", "OIDC_ISSUER_PORT=3003", "--env", `VIRKI_OIDC_ISSUER=https://${publicHost}`,
    "--env", `VIRKI_OIDC_SIGNING_JWKS=${signingJwks}`,
    "--env", `VIRKI_OIDC_COOKIE_KEY=${cookieKey}`,
    "--env", `VIRKI_OIDC_ADAPTER_KEY=${adapterKey}`,
    "--env", `VIRKI_TOTP_ENCRYPTION_KEY=${randomBytes(32).toString("hex")}`,
    "--env", "DATABASE_URL=postgresql://virki_app:local-validation-only@database:5432/virki",
    image, "npm", "run", "start", "--workspace", "@virki/issuer",
  ]);

  session.mutate("create-hub", [
    "run", ...runtimeSafetyArgs, "--tmpfs", "/app/apps/hub/.next/cache:rw,noexec,nosuid,nodev,size=128m", "--detach", "--name", containers.hub, "--network", network, "--label", ownerLabel,
    "--publish", "127.0.0.1::3001", "--env", "NODE_ENV=production",
    "--env", `VIRKI_HUB_URL=https://${hubHost}`,
    "--env", `VIRKI_PORTAL_URL=https://${publicHost}`,
    "--env", `VIRKI_HUB_HOSTNAME=${hubHost}`,
    "--env", `VIRKI_PORTAL_HOSTNAME=${publicHost}`,
    "--env", "VIRKI_OIDC_PROXY_URL=http://oidc-issuer:3003",
    "--env", "DATABASE_URL=postgresql://virki_app:local-validation-only@database:5432/virki",
    "--env", `VIRKI_RATE_LIMIT_HASH_SECRET=${randomBytes(32).toString("hex")}`,
    "--env", `VIRKI_AUDIT_HASH_SECRET=${randomBytes(32).toString("hex")}`,
    "--env", `VIRKI_CSRF_SIGNING_KEY=${randomBytes(32).toString("hex")}`,
    "--env", `VIRKI_TOTP_ENCRYPTION_KEY=${randomBytes(32).toString("hex")}`,
    "--env", `VIRKI_EMAIL_OUTBOX_KEY=${randomBytes(32).toString("hex")}`,
    "--env", `VIRKI_OIDC_ADAPTER_KEY=${adapterKey}`,
    "--env", "VIRKI_HUB_PERIMETER_MODE=access",
    "--env", "CLOUDFLARE_ACCESS_JWT_REQUIRED=true",
    "--env", "CLOUDFLARE_ACCESS_AUDIENCE=runtime-smoke-audience",
    "--env", "CLOUDFLARE_TEAM_DOMAIN=runtime.example.invalid",
    image,
  ]);
  const hubPort = readLoopbackPort(containers.hub, "3001/tcp");

  // The identical production image must also work in single-login native
  // mode, without a JWT switch, audience, team domain, edge proof or database
  // fixture. Only anonymous routes are exercised: privileged sessions require
  // a separately isolated PostgreSQL/browser integration test.
  session.mutate("create-native-hub", [
    "run", ...runtimeSafetyArgs, "--tmpfs", "/app/apps/hub/.next/cache:rw,noexec,nosuid,nodev,size=128m", "--detach", "--name", containers.hubNative,
    "--network", network, "--label", ownerLabel,
    "--publish", "127.0.0.1::3001", "--env", "NODE_ENV=production",
    "--env", "VIRKI_HUB_PERIMETER_MODE=native",
    "--env", `VIRKI_HUB_URL=https://${hubHost}`,
    "--env", `VIRKI_PORTAL_URL=https://${publicHost}`,
    "--env", `VIRKI_HUB_HOSTNAME=${hubHost}`,
    "--env", `VIRKI_PORTAL_HOSTNAME=${publicHost}`,
    "--env", "VIRKI_OIDC_PROXY_URL=http://oidc-issuer:3003",
    "--env", "DATABASE_URL=postgresql://virki_app:local-validation-only@database:5432/virki",
    "--env", `VIRKI_RATE_LIMIT_HASH_SECRET=${randomBytes(32).toString("hex")}`,
    "--env", `VIRKI_AUDIT_HASH_SECRET=${randomBytes(32).toString("hex")}`,
    "--env", `VIRKI_CSRF_SIGNING_KEY=${randomBytes(32).toString("hex")}`,
    "--env", `VIRKI_TOTP_ENCRYPTION_KEY=${randomBytes(32).toString("hex")}`,
    "--env", `VIRKI_EMAIL_OUTBOX_KEY=${randomBytes(32).toString("hex")}`,
    "--env", `VIRKI_OIDC_ADAPTER_KEY=${adapterKey}`,
    image,
  ]);
  const nativeHubPort = readLoopbackPort(containers.hubNative, "3001/tcp");

  const publicResponse = await assertStatus(`http://127.0.0.1:${publicPort}/`, 200);
  assertSecurityHeaders(publicResponse.headers);
  const publicNotFound = await assertStatus(
    `http://127.0.0.1:${publicPort}/__virki_issue119_not_found_20261121__`, 404);
  assertSecurityHeaders(publicNotFound.headers);
  // Test the actual built OCI release, not a mocked Next HTML/CSP fixture:
  // both public 200 and custom 404 must carry executable nonce evidence,
  // omit X-Powered-By and avoid inline CSS on the error surface.
  for (const [target, observed] of [
    [ISSUE119_HEADER_TARGETS[0], publicResponse],
    [ISSUE119_HEADER_TARGETS[1], publicNotFound],
  ]) {
    const headers = new Headers();
    for (const key of ["content-security-policy", "strict-transport-security",
      "content-type", "x-powered-by"]) {
      const value = observed.headers[key];
      if (typeof value === "string") headers.set(key, value);
    }
    const receipt = classifyIssue119Response(target, {
      status: observed.statusCode, headers, body: observed.body,
    });
    if (receipt.result !== "pass") {
      throw new Error(`Production image public ${observed.statusCode} CSP/HTML receipt failed.`);
    }
    if (!observed.headers["content-security-policy"].split(";")
      .some((directive) => directive.trim() === "style-src 'self'") ||
      /<style\b/iu.test(observed.body) ||
      /[\t\n\f\r ]style[\t\n\f\r ]*=/iu.test(observed.body)) {
      throw new Error(`Production image public ${observed.statusCode} requires external-only CSS.`);
    }
    // A syntactically valid same-origin href is not proof that this exact OCI
    // image actually serves it: fetch every validated stylesheet from the
    // disposable container's loopback port, refusing missing/HTML/error CSS.
    const stylesheetPaths = extractIssue119PublicStylesheetPaths(observed.body,
      observed.headers["content-type"] ?? "");
    if (stylesheetPaths.length === 0) throw new Error("Production image must declare a real public CSS asset.");
    for (const cssPath of stylesheetPaths) {
      const css = await requestOnce(`http://127.0.0.1:${publicPort}${cssPath}`, {});
      const contentType = css.headers["content-type"];
      if (css.statusCode !== 200 || typeof contentType !== "string" ||
        !/^text\/css(?:[ \t]*;[ \t]*charset[ \t]*=[ \t]*[A-Za-z0-9_-]+)?$/i.test(contentType) ||
        !css.body.trim()) {
        throw new Error(`Production image public ${observed.statusCode} stylesheet asset is unavailable or not CSS.`);
      }
    }
  }
  if (!publicNotFound.body.includes('id="not-found-title"') ||
    !publicNotFound.body.includes('class="public-page"')) {
    throw new Error("Production image public 404 is not the custom styled, accessible error page.");
  }
  const hubHealth = await assertStatus(`http://127.0.0.1:${hubPort}/api/health`, 200);
  assertSecurityHeaders(hubHealth.headers, "strict-origin");
  await assertStatus(`http://127.0.0.1:${hubPort}/admin/accounts`, 403, { host: hubHost });
  await assertStatus(`http://127.0.0.1:${hubPort}/login`, 403, { host: hubHost, "cf-access-jwt-assertion": "forged" });
  await assertStatus(`http://127.0.0.1:${hubPort}/admin/accounts`, 403, { host: hubHost, "cf-access-jwt-assertion": "forged" });
  const nativeLogin = await assertStatus(`http://127.0.0.1:${nativeHubPort}/login`, 200, { host: hubHost, "cf-access-jwt-assertion": "forged" });
  assertSecurityHeaders(nativeLogin.headers, "strict-origin");
  const csrfField = 'name="csrfToken"';
  if (!nativeLogin.body.includes("<form") || !nativeLogin.body.includes('name="password"') ||
      !nativeLogin.body.includes(csrfField)) {
    throw new Error("Native OCI login must render the real password form and its CSRF field.");
  }
  // The OCI fixture intentionally has no PostgreSQL: bare /recover queries
  // the live ADMIN count to determine supported recovery methods. Exercise the
  // same route's legacy-link entry (no cookie or DB read) here; bare /recover
  // is separately verified against the real database-backed HTTPS staging.
  const nativeRecovery = await assertStatus(`http://127.0.0.1:${nativeHubPort}/recover?request=oci-smoke`, 200, { host: hubHost });
  assertSecurityHeaders(nativeRecovery.headers, "strict-origin");
  if (!nativeRecovery.body.includes("Recuperar acesso administrativo") ||
      !nativeRecovery.body.includes("<form") || !nativeRecovery.body.includes('name="requestKey"') ||
      !nativeRecovery.body.includes(csrfField)) {
    throw new Error("Native OCI recovery must render the Virki ADMIN link-open form and its CSRF field.");
  }
  const nativeAdminPaths = ["/admin/accounts", "/admin/audit", "/admin/security", "/admin/access", "/admin/connections"];
  for (const adminPath of nativeAdminPaths) {
    const nativeAdmin = await assertStatus(`http://127.0.0.1:${nativeHubPort}${adminPath}`, 307, { host: hubHost, "cf-access-jwt-assertion": "forged" });
    assertSecurityHeaders(nativeAdmin.headers, "strict-origin");
    if (!isCanonicalNativeAdminRedirect(nativeAdmin.headers.location, `https://${hubHost}`, adminPath) ||
        !nativeAdmin.headers["x-virki-request-id"]) {
      throw new Error(`Native OCI Hub must deny anonymous ${adminPath} with Virki's canonical login redirect.`);
    }
  }
  if (!nativeLogin.headers["x-virki-request-id"] || !nativeRecovery.headers["x-virki-request-id"]) {
    throw new Error("The native OCI Hub must serve login and recovery and redirect anonymous ADMIN to its own canonical login.");
  }
  const response = await waitForResponse(`http://127.0.0.1:${hubPort}/.well-known/openid-configuration`, {
    host: publicHost, "cf-connecting-ip": "127.0.0.1"
  });
  assertSecurityHeaders(response.headers);
  const discovery = JSON.parse(response.body);
  if (
    discovery.issuer !== `https://${publicHost}` ||
    !Array.isArray(discovery.code_challenge_methods_supported) ||
    !discovery.code_challenge_methods_supported.includes("S256") ||
    !Array.isArray(discovery.response_types_supported) ||
    !discovery.response_types_supported.includes("code")
  ) {
    throw new Error("Portal OIDC discovery did not expose the required authorization-code and PKCE profile.");
  }
  smokePassed = true;
} catch (error) {
  smokeFailure = error;
} finally {
  try { session.cleanup(); } catch (error) { cleanupFailure = error; }
  try { session.finish(smokePassed && !cleanupFailure); } catch (error) { cleanupFailure = error; }
}
if (cleanupFailure) throw cleanupFailure;
if (smokeFailure) throw smokeFailure;

console.log(JSON.stringify({ status: "passed", runtimeImage: image, http: true,
  securityHeaders: true, public200And404Csp: true, oidcDiscovery: true, unauthorizedAccessRejected: true,
  nativeHubImageEntrypoints: true, nativeHubExternalAccessNotRequired: true,
  disposableResourcesRemoved: true, disposableRunId: suffix }));

function createSigningKey() {
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const jwk = privateKey.export({ format: "jwk" });
  return { ...jwk, alg: "ES256", use: "sig", kid: randomUUID() };
}

async function assertStatus(url, expectedStatus, headers = {}) {
  let observedStatus = "unreachable";
  for (let attempt = 0; attempt < 60; attempt += 1) {
    try {
      const response = await requestOnce(url, headers);
      observedStatus = String(response.statusCode);
      if (response.statusCode === expectedStatus) return response;
    } catch {
      // The container may still be starting.
    }
    await delay(1_000);
  }
  throw new Error(`Runtime smoke endpoint ${new URL(url).pathname} returned ${observedStatus}; expected ${expectedStatus}.`);
}

function assertSecurityHeaders(headers, referrerPolicy = "no-referrer") {
  const csp = (headers["content-security-policy"] ?? "").split(";").map((directive) => directive.trim());
  for (const directive of ["frame-ancestors 'none'", "base-uri 'none'"]) {
    if (!csp.includes(directive)) throw new Error(`Runtime smoke is missing CSP directive ${directive}.`);
  }
  if (!csp.includes("object-src 'none'") && !csp.includes("default-src 'none'")) throw new Error("Runtime smoke CSP does not block plugin content.");
  const expected = {
    "permissions-policy": "camera=(), geolocation=(), microphone=()",
    "referrer-policy": referrerPolicy,
    "strict-transport-security": "max-age=31536000",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
  };
  for (const [name, value] of Object.entries(expected)) {
    if (headers[name] !== value) throw new Error(`Runtime smoke is missing security header ${name}.`);
  }
}

async function waitForResponse(url, headers = {}) {
  let observedStatus = "unreachable";
  let redirectPath = "";
  for (let attempt = 0; attempt < 60; attempt += 1) {
    try {
      const response = await requestOnce(url, headers);
      observedStatus = String(response.statusCode);
      const location = response.headers.location;
      if (location) {
        try {
          redirectPath = new URL(location, url).pathname;
        } catch {
          redirectPath = "invalid-location";
        }
      }
      if (response.statusCode >= 200 && response.statusCode < 300) return response;
    } catch {
      // The container may still be starting.
    }
    await delay(1_000);
  }
  throw new Error(`Runtime smoke endpoint ${new URL(url).pathname} returned ${observedStatus}; expected a successful response${redirectPath ? ` (redirect ${redirectPath})` : ""}.`);
}

function requestOnce(url, headers) {
  const target = new URL(url);
  return new Promise((resolve, reject) => {
    const request = httpRequest(target, { headers }, (response) => {
      const chunks = [];
      response.on("data", (chunk) => chunks.push(chunk));
      response.on("error", reject);
      response.on("end", () => resolve({
        statusCode: response.statusCode ?? 0,
        headers: response.headers,
        body: Buffer.concat(chunks).toString("utf8"),
      }));
    });
    request.setTimeout(5_000, () => request.destroy(new Error("Runtime smoke request timed out.")));
    request.on("error", reject);
    request.end();
  });
}

function readLoopbackPort(container, target) {
  const result = session.invoke(["port", container, target], { timeout: 10_000 });
  if (result.status !== 0) throw new Error("Runtime smoke port could not be read.");
  const match = result.stdout.match(/^127\.0\.0\.1:(\d+)$/mu);
  if (!match) throw new Error("Runtime smoke detected a non-loopback published port.");
  return match[1];
}
