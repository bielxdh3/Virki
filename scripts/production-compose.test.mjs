import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { PRODUCTION_SERVICES } from "./lib/production-revision.mjs";

const repositoryRoot = path.resolve(fileURLToPath(new URL("..", import.meta.url)));
const productionCompose = readFileSync(path.join(repositoryRoot, "infra", "docker-compose.prod.yml"), "utf8");
const developmentCompose = readFileSync(path.join(repositoryRoot, "infra", "docker-compose.yml"), "utf8");
const cloudflareCompose = readFileSync(path.join(repositoryRoot, "infra", "docker-compose.cloudflare.yml"), "utf8");
const cloudflareTemplate = readFileSync(path.join(repositoryRoot, "infra", "cloudflare", "config.example.yml"), "utf8");
const environmentTemplate = readFileSync(path.join(repositoryRoot, ".env.example"), "utf8");
const databaseRoleSetup = readFileSync(path.join(repositoryRoot, "infra", "postgres-init", "10-virki-database-roles.sh"), "utf8");
const emailWorkerRoleSetup = readFileSync(path.join(repositoryRoot, "infra", "postgres-init", "11-virki-email-worker-role.sh"), "utf8");
const sessionRoleHealthcheck = readFileSync(path.join(repositoryRoot, "packages", "database", "src", "session-role-healthcheck.ts"), "utf8");
const productionServer = readFileSync(path.join(repositoryRoot, "scripts", "production-server.sh"), "utf8");
const preparedRecoveryRevision = "3ff3b82dae97d3f34724e4fecff36db873e9c4db";
const bashExecutable = process.platform === "win32" && existsSync("C:\\Program Files\\Git\\bin\\bash.exe")
  ? "C:\\Program Files\\Git\\bin\\bash.exe"
  : "bash";

function productionFunction(name) {
  const start = productionServer.indexOf(`${name}() {`);
  const end = start >= 0 ? productionServer.indexOf("\n}\n", start) : -1;
  return start >= 0 && end > start ? productionServer.slice(start, end + 2) : "";
}

function serviceBlock(compose, service) {
  compose = compose.replace(/\r\n/gu, "\n");
  const match = compose.match(new RegExp(`\\n  ${service}:\\n([\\s\\S]*?)(?=\\n  [a-z0-9-]+:\\n|\\nvolumes:|$)`, "u"));
  assert.ok(match, `Missing Compose service: ${service}`);
  return match[1];
}

function environmentKeys(block) {
  const match = block.match(/(?:^|\n) {4}environment:\n([\s\S]*?)(?=\n {4}[a-z][a-z0-9_-]*:\n|$)/u);
  assert.ok(match, "Missing Compose environment block");
  return [...match[1].matchAll(/^ {6}([A-Z][A-Z0-9_]*):/gmu)].map((entry) => entry[1]).sort();
}

function serviceNetworks(compose, service) {
  const match = serviceBlock(compose, service).match(/^ {4}networks:\s*\[([^\]]+)\]/mu);
  assert.ok(match, `Missing explicit network membership for ${service}`);
  return match[1].split(",").map((network) => network.trim()).sort();
}

function renderMigrationNetworks(withRestoreOverride) {
  const directory = mkdtempSync(path.join(os.tmpdir(), "virki-compose-network-"));
  const infrastructureDirectory = path.join(directory, "infra");
  const basePath = path.join(infrastructureDirectory, "base.yml");
  const environmentPath = path.join(directory, ".env");
  const oidcDataPath = path.join(directory, ".env.oidc-data");
  const overridePath = path.join(directory, "restore.yml");
  const base = [
    "services:",
    "  migrate:",
    serviceBlock(productionCompose, "migrate").trimEnd(),
    "  postgres:",
    "    image: postgres:17-alpine",
    "    networks: [default]",
    "networks:",
    "  default:",
    "    driver: bridge",
    "",
  ].join("\n");
  mkdirSync(infrastructureDirectory, { recursive: true });
  writeFileSync(basePath, base);
  writeFileSync(environmentPath, [
    "VIRKI_MIGRATOR_IMAGE=virki-migrator:test",
    "MIGRATION_DATABASE_URL=postgresql://postgres/virki",
    "",
  ].join("\n"));
  writeFileSync(oidcDataPath, "VIRKI_TEST_OIDC_DATA_SENTINEL=synthetic-test-only\n");

  const args = ["compose", "--profile", "migration", "--env-file", environmentPath, "-f", basePath];
  if (withRestoreOverride) {
    writeFileSync(overridePath, [
      "services:",
      "  migrate:",
      "    networks: [restore]",
      "networks:",
      "  restore:",
      "    external: true",
      "    name: virki-test-restore",
      "",
    ].join("\n"));
    args.push("-f", overridePath);
  }

  try {
    const rendered = execFileSync("docker", [...args, "config", "--format", "json"], { encoding: "utf8" });
    return JSON.parse(rendered);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

test("ingress reaches application services without joining the database network", () => {
  for (const [name, compose] of [["production", productionCompose], ["development", developmentCompose]]) {
    assert.deepEqual(serviceNetworks(compose, "public-site"), ["ingress"], `${name} public site is ingress-only`);
    assert.deepEqual(serviceNetworks(compose, "hub"), ["default", "ingress"], `${name} Hub serves ingress and reaches PostgreSQL`);
    assert.deepEqual(serviceNetworks(compose, "oidc-issuer"), ["default", "ingress"], `${name} issuer serves ingress and reaches PostgreSQL`);
    assert.deepEqual(serviceNetworks(compose, "postgres"), ["default"], `${name} PostgreSQL is app-only`);
  }

  for (const service of ["first-admin-bootstrap", "session-cleanup", "audit-maintenance", "email-worker"]) {
    assert.deepEqual(serviceNetworks(productionCompose, service), ["default"], `${service} needs PostgreSQL without ingress access`);
  }
  assert.deepEqual(serviceNetworks(cloudflareCompose, "cloudflared"), ["ingress"], "the tunnel reaches apps without database access");
  for (const compose of [productionCompose, developmentCompose]) {
    const normalized = compose.replace(/\r\n/gu, "\n");
    assert.match(normalized, /^networks:\n {2}default:\n/mu);
    assert.match(normalized, /^ {2}ingress:\n/mu);
  }
});

test("prepared recovery resolves the accepted Compose with a loopback Tunnel metrics address", () => {
  const composeOverrideFunction = productionFunction("prepared_tunnel_compose_override");
  assert.ok(composeOverrideFunction, "the pinned recovery Compose override is missing");
  const composeOverride = execFileSync(bashExecutable, [
    "-c",
    `${composeOverrideFunction}\nprepared_tunnel_compose_override`,
  ], { encoding: "utf8" });
  const directory = mkdtempSync(path.join(os.tmpdir(), "virki-prepared-compose-"));
  const infrastructureDirectory = path.join(directory, "infra");
  const acceptedComposePath = path.join(infrastructureDirectory, "docker-compose.cloudflare.yml");
  const dependenciesPath = path.join(infrastructureDirectory, "docker-compose.dependencies.yml");
  const overridePath = path.join(infrastructureDirectory, "docker-compose.prepared-override.yml");

  try {
    mkdirSync(infrastructureDirectory, { recursive: true });
    writeFileSync(acceptedComposePath, execFileSync("git", [
      "show",
      `${preparedRecoveryRevision}:infra/docker-compose.cloudflare.yml`,
    ], { cwd: repositoryRoot, encoding: "utf8" }));
    writeFileSync(dependenciesPath, [
      "services:",
      "  public-site:",
      "    image: synthetic.invalid/virki-test",
      "  hub:",
      "    image: synthetic.invalid/virki-test",
      "  oidc-issuer:",
      "    image: synthetic.invalid/virki-test",
      "networks:",
      "  ingress:",
      "    driver: bridge",
      "",
    ].join("\n"));
    writeFileSync(overridePath, composeOverride);

    const resolved = JSON.parse(execFileSync("docker", [
      "compose",
      "--project-name", "virki-prepared-recovery-test",
      "--project-directory", infrastructureDirectory,
      "-f", acceptedComposePath,
      "-f", dependenciesPath,
      "-f", overridePath,
      "config",
      "--format", "json",
    ], {
      cwd: repositoryRoot,
      encoding: "utf8",
      env: { ...process.env, CLOUDFLARE_TUNNEL_TOKEN: "synthetic-test-only" },
    }));

    assert.deepEqual(resolved.services.cloudflared.command, [
      "tunnel", "--metrics", "127.0.0.1:20241", "--no-autoupdate", "run",
    ]);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("restore migration override isolates migrate while normal migration uses the default network", () => {
  const normal = renderMigrationNetworks(false);
  const restored = renderMigrationNetworks(true);

  assert.equal(normal.services.migrate.environment.VIRKI_TEST_OIDC_DATA_SENTINEL, "synthetic-test-only",
    "migrate receives the OIDC data environment needed for authenticated selector backfill");
  assert.deepEqual(Object.keys(normal.services.migrate.networks).sort(), ["default"]);
  assert.deepEqual(Object.keys(restored.services.migrate.networks).sort(), ["restore"]);
  assert.deepEqual(Object.keys(normal.services.postgres.networks).sort(), ["default"]);
  assert.deepEqual(Object.keys(restored.services.postgres.networks).sort(), ["default"]);
});

test("development Compose authenticates OIDC as virki_issuer", () => {
  const rendered = JSON.parse(execFileSync("docker", [
    "compose", "--env-file", path.join(repositoryRoot, ".env.example"),
    "-f", path.join(repositoryRoot, "infra", "docker-compose.yml"),
    "config", "--format", "json"
  ], { cwd: repositoryRoot, encoding: "utf8" }));
  const issuerDatabaseUrl = new URL(rendered.services["oidc-issuer"].environment.DATABASE_URL);

  assert.equal(
    decodeURIComponent(issuerDatabaseUrl.username),
    "virki_issuer",
    "The local issuer must authenticate with the database role granted the OIDC lock capabilities."
  );
});

test("development Compose provisions dedicated database roles and reconciles existing volumes before app startup", () => {
  const rendered = JSON.parse(execFileSync("docker", [
    "compose", "--env-file", path.join(repositoryRoot, ".env.example"),
    "-f", path.join(repositoryRoot, "infra", "docker-compose.yml"),
    "config", "--format", "json"
  ], { cwd: repositoryRoot, encoding: "utf8" }));
  const postgres = rendered.services.postgres;
  const roleInitializer = rendered.services["postgres-role-init"];
  assert.ok(roleInitializer, "Local Compose must reconcile role credentials on every startup, including persistent volumes.");

  for (const secret of [
    "VIRKI_HUB_DB_PASSWORD", "VIRKI_ISSUER_DB_PASSWORD", "VIRKI_SESSION_CLEANUP_DB_PASSWORD"
  ]) {
    assert.equal(
      postgres.environment[secret],
      environmentTemplate.match(new RegExp(`^${secret}=(.+)$`, "mu"))?.[1],
      `Local PostgreSQL must receive ${secret} to enable its dedicated role on a fresh volume.`
    );
    assert.equal(
      roleInitializer?.environment[secret],
      postgres.environment[secret],
      `Existing-volume reconciliation must use the same ${secret} as PostgreSQL initialization.`
    );
  }

  assert.equal(roleInitializer.image, postgres.image, "Role reconciliation must use the same pinned PostgreSQL client image.");
  assert.equal(roleInitializer.environment.VIRKI_DATABASE_ROLE_INIT_TRANSPORT, "compose");
  assert.equal(roleInitializer.entrypoint[1], "/docker-entrypoint-initdb.d/10-virki-database-roles.sh");
  assert.equal(roleInitializer.ports, undefined, "The one-shot role reconciler must not publish a network port.");
  assert.deepEqual(Object.keys(roleInitializer.networks), ["default"], "The role reconciler must use only the private database network.");
  assert.match(databaseRoleSetup, /compose\)[\s\S]*?PGHOST=postgres[\s\S]*?PGPASSWORD="\$POSTGRES_PASSWORD"/u,
    "Compose reconciliation must use only its fixed internal PostgreSQL service and bootstrap credential.");

  for (const service of ["hub", "oidc-issuer"]) {
    assert.equal(
      rendered.services[service].depends_on["postgres-role-init"].condition,
      "service_completed_successfully",
      `${service} must wait for least-privilege roles to be enabled on fresh and existing volumes.`
    );
  }
});

test("production exposes only the public site and loopback application surfaces", () => {
  for (const service of ["public-site", "hub"]) {
    assert.match(serviceBlock(productionCompose, service), /127\.0\.0\.1:/u);
  }
  for (const service of ["oidc-issuer", "session-cleanup", "audit-maintenance", "email-worker", "postgres", "migrate"]) {
    assert.doesNotMatch(serviceBlock(productionCompose, service), /ports:/u);
  }
  assert.doesNotMatch(productionCompose, /^\x20{2}intake:/mu);
  assert.doesNotMatch(productionCompose, /VIRKI_INTAKE|apps\/intake/iu);
});

test("production service healthchecks verify their effective database roles", () => {
  for (const [service, healthcheckName] of [
    ["hub", "hub"], ["oidc-issuer", "issuer"], ["session-cleanup", "session-cleanup"],
  ]) {
    const block = serviceBlock(productionCompose, service);
    assert.match(block, /healthcheck:/u, `${service} needs a healthcheck`);
    const roleCheck = service === "session-cleanup"
      ? /session-role-healthcheck\.ts", "session-cleanup"/u
      : new RegExp(`packages/database/src/session-role-healthcheck\\.ts ${healthcheckName}`, "u");
    assert.match(block, roleCheck,
      `${service} healthcheck must verify the role used by its DATABASE_URL`);
  }

  assert.match(serviceBlock(productionCompose, "hub"), /api\/health/u,
    "Hub must keep its HTTP readiness check after verifying its PostgreSQL role");
  assert.match(serviceBlock(productionCompose, "oidc-issuer"), /\.well-known\/openid-configuration/u,
    "Issuer must keep its HTTP readiness check after verifying its PostgreSQL role");
  assert.match(sessionRoleHealthcheck, /current_user AS "current_user"/u);
  assert.match(sessionRoleHealthcheck, /session_user AS "session_user"/u);
});

test("the SMTP worker alone receives its configurable provider send interval with unchanged 250ms default", () => {
  const worker = serviceBlock(productionCompose, "email-worker");
  assert.match(worker, /VIRKI_EMAIL_MIN_SEND_INTERVAL_MS:\s*\$\{VIRKI_EMAIL_MIN_SEND_INTERVAL_MS:-250\}/u);
  assert.equal((worker.match(/^\s+VIRKI_EMAIL_MIN_SEND_INTERVAL_MS:/gmu) ?? []).length, 1);
  for (const service of ["public-site", "hub", "oidc-issuer", "session-cleanup", "migrate", "first-admin-bootstrap", "postgres"]) {
    assert.doesNotMatch(serviceBlock(productionCompose, service), /^\s+VIRKI_EMAIL_MIN_SEND_INTERVAL_MS:/mu,
      `send spacing belongs only to the worker, never to ${service}`);
  }
  assert.match(environmentTemplate, /^VIRKI_EMAIL_MIN_SEND_INTERVAL_MS=250$/mu);
  const workerLoop = readFileSync(path.join(repositoryRoot, "packages", "auth", "src", "email-worker-loop.ts"), "utf8");
  assert.match(workerLoop, /EMAIL_WORKER_DEFAULT_SEND_INTERVAL_MS = 250/u,
    "new Compose default must match the existing worker behavior");
  assert.match(workerLoop, /MAX_SEND_INTERVAL_MS = 60_000/u,
    "effective maximum is bounded for staging rate-budget review");
});

test("database privilege transition guide documents the dedicated email-worker role and bounded runtime deletes", () => {
  const guide = readFileSync(path.join(repositoryRoot, "docs", "database-privilege-transition.md"), "utf8");
  assert.match(guide, /EMAIL_WORKER_DATABASE_URL[\s\S]*virki_email_worker/u);
  assert.match(guide, /VIRKI_EMAIL_WORKER_DB_PASSWORD/u);
  assert.match(guide, /VIRKI_EMAIL_WORKER_DB_SCRAM_VERIFIER/u);
  assert.match(guide, /VIRKI_GENERATE_EMAIL_WORKER_SCRAM=operator-approved node scripts\/staging-email-worker-scram\.mjs/u);
  for (const table of [
    "AccountRecoveryRequest", "AdministrativeRecoveryCode", "DeviceChallenge", "GoogleOidcAttempt",
    "LoginRateLimit", "OidcArtifact", "PasskeyChallenge", "ProjectConnection", "RecoveryCode",
    "RecoveryEmailRebind", "SecurityElevation", "Session", "TrustedDevice"
  ]) assert.match(guide, new RegExp(`\\b${table}\\b`, "u"));
  assert.match(guide, /runtime[\s\S]{0,120}DELETE[\s\S]{0,160}explicit table allowlist/u);
  assert.doesNotMatch(guide.split("## Initialization and legacy volumes")[0], /email worker `DATABASE_URL` for `virki_runtime`/u);
});

test("database privilege guide does not describe the AuditLog ID grant as row-scoped", () => {
  const guide = readFileSync(path.join(repositoryRoot, "docs", "database-privilege-transition.md"), "utf8");
  const roleSection = guide.replace(/\r\n/gu, "\n").split("## Runtime boundary")[0];
  const auditRoleDescriptions = roleSection.split(/\n\n/u).filter((paragraph) =>
    /issuer/iu.test(paragraph) && /AuditLog/u.test(paragraph));

  assert.equal(auditRoleDescriptions.length, 2, "both service-role descriptions must document the audit ID grant");
  for (const description of auditRoleDescriptions) {
    assert.match(description, /column-level `SELECT` on `AuditLog\.id`/u);
    assert.match(description, /read IDs from existing audit rows/u);
    assert.match(description, /INSERT \.\.\. RETURNING id/u);
    assert.match(description, /does not scope the database grant to the inserted row/u);
  }
});

test("production Hub requires explicit perimeter selection and native never depends on Access-only variables", () => {
  const hub = serviceBlock(productionCompose, "hub");
  const issuer = serviceBlock(productionCompose, "oidc-issuer");
  assert.match(hub, /VIRKI_HUB_PERIMETER_MODE:\s*\$\{VIRKI_HUB_PERIMETER_MODE:\?/u,
    "Production requires a deliberate access or native selection; no implicit external login default");
  assert.doesNotMatch(environmentTemplate, /^VIRKI_HUB_PERIMETER_MODE=/mu,
    "Do not inherit an ADMIN perimeter cutover from the development environment template");
  assert.doesNotMatch(issuer, /VIRKI_HUB_PERIMETER_MODE/u,
    "Hub perimeter mode must not be forwarded to the OIDC issuer");
  assert.match(hub, /VIRKI_PASSKEYS_ENABLED:\s*\$\{VIRKI_PASSKEYS_ENABLED:-false\}/u,
    "Production Hub must receive the explicitly enabled passkey rollout flag, defaulting to disabled");
  assert.match(hub, /VIRKI_ADMIN_PASSKEYS_ENABLED:\s*\$\{VIRKI_ADMIN_PASSKEYS_ENABLED:-false\}/u,
    "Production Hub must receive the separate ADMIN passkey rollout flag, defaulting to disabled");
  assert.doesNotMatch(hub, /CLOUDFLARE_ACCESS_JWT_REQUIRED|VIRKI_PRODUCTION_ADMIN_ACCESS_REQUIRED/u,
    "Native mode must never depend on a second JWT opt-out");
  assert.match(hub, /CLOUDFLARE_ACCESS_AUDIENCE:\s*\$\{CLOUDFLARE_ACCESS_AUDIENCE:-\}/u,
    "Access-only audience is optional for native mode");
  assert.match(hub, /CLOUDFLARE_TEAM_DOMAIN:\s*\$\{CLOUDFLARE_TEAM_DOMAIN:-\}/u,
    "Access-only issuer is optional for native mode");
  assert.match(hub, /path: \.\.\/\.env\.oidc-data/u);
  assert.match(hub, /required: true/u);
  assert.match(issuer, /path: \.\.\/\.env\.oidc(?:\s|$)/u);
  assert.match(issuer, /path: \.\.\/\.env\.oidc-data/u);
  assert.match(issuer, /required: true/u);
  assert.match(issuer, /VIRKI_RATE_LIMIT_HASH_SECRET:\s*\$\{VIRKI_RATE_LIMIT_HASH_SECRET:\?/u);
  assert.match(hub, /VIRKI_AUDIT_HASH_SECRET:\s*\$\{VIRKI_AUDIT_HASH_SECRET:\?/u);
  assert.match(hub, /VIRKI_CSRF_SIGNING_KEY:\s*\$\{VIRKI_CSRF_SIGNING_KEY:\?/u);
  assert.match(hub, /VIRKI_EMAIL_TRANSPORT:\s*\$\{VIRKI_EMAIL_TRANSPORT:-\}/u,
    "Hub needs only the non-secret enqueue transport mode");
  assert.doesNotMatch(hub, /VIRKI_EMAIL_SMTP_HOST|VIRKI_EMAIL_SMTP_USER|VIRKI_EMAIL_SMTP_PASSWORD|VIRKI_EMAIL_FROM/u,
    "SMTP provider configuration belongs exclusively to email-worker");
  const emailWorker = serviceBlock(productionCompose, "email-worker");
  for (const secret of ["VIRKI_EMAIL_SMTP_HOST", "VIRKI_EMAIL_SMTP_USER", "VIRKI_EMAIL_SMTP_PASSWORD", "VIRKI_EMAIL_FROM"]) {
    assert.match(emailWorker, new RegExp(`^\\s+${secret}:`, "mu"));
  }
  assert.doesNotMatch(productionCompose, /VIRKI_OIDC_SIGNING_JWKS:\s*\$\{/u);
  assert.doesNotMatch(hub, /CLOUDFLARE_ACCESS_JWT_REQUIRED:\s*\$\{CLOUDFLARE_ACCESS_JWT_REQUIRED/u,
    "Do not inherit the development-only Access flag into production");
});

test("production containers receive only their scoped secret files", () => {
  const hub = serviceBlock(productionCompose, "hub");
  const issuer = serviceBlock(productionCompose, "oidc-issuer");
  const bootstrap = serviceBlock(productionCompose, "first-admin-bootstrap");
  const tunnel = serviceBlock(cloudflareCompose, "cloudflared");
  const appServices = ["hub", "oidc-issuer", "migrate", "session-cleanup", "email-worker"]
    .map((service) => serviceBlock(productionCompose, service));

  assert.ok(appServices.every((block) => !/path:\s*\.\.\/\.env\s*$/mu.test(block)));
  assert.match(hub, /path: \.\.\/\.env\.oidc-data/u);
  assert.doesNotMatch(hub, /path: \.\.\/\.env\.oidc(?:\s|$)/u);
  assert.match(issuer, /path: \.\.\/\.env\.oidc(?:\s|$)/u);
  assert.match(issuer, /path: \.\.\/\.env\.oidc-data/u);
  assert.doesNotMatch(hub, /VIRKI_OIDC_SIGNING_JWKS|VIRKI_OIDC_COOKIE_KEY|VIRKI_EMAIL_SMTP_PASSWORD|CLOUDFLARE_TUNNEL_TOKEN/u);
  assert.doesNotMatch(issuer, /VIRKI_TOTP_ENCRYPTION_KEY|VIRKI_EMAIL_SMTP_PASSWORD|CLOUDFLARE_TUNNEL_TOKEN/u);
  assert.match(bootstrap, /profiles: \["bootstrap"\]/u);
  assert.doesNotMatch(bootstrap, /env_file:|CLOUDFLARE|VIRKI_OIDC|VIRKI_CSRF|VIRKI_TOTP|VIRKI_EMAIL|POSTGRES_PASSWORD|MIGRATION_DATABASE_URL/u);
  assert.deepEqual(environmentKeys(bootstrap), ["DATABASE_URL", "NODE_ENV", "VIRKI_AUDIT_HASH_SECRET", "VIRKI_FIRST_INSTALL_BOOTSTRAP"].sort());
  assert.match(bootstrap, /user: node:node/u);
  assert.match(bootstrap, /read_only: true/u);
  assert.match(bootstrap, /cap_drop: \[ALL\]/u);
  assert.match(bootstrap, /DATABASE_URL:\s*\$\{DATABASE_URL:\?/u);
  assert.match(bootstrap, /npm run bootstrap:first-admin --workspace @virki\/auth/u);
  assert.doesNotMatch(bootstrap, /depends_on:|ports:/u);
  assert.match(issuer, /VIRKI_RATE_LIMIT_HASH_SECRET/u);
  assert.match(hub, /VIRKI_AUDIT_HASH_SECRET/u);
  assert.match(hub, /VIRKI_CSRF_SIGNING_KEY/u);
  assert.match(hub, /VIRKI_TOTP_ENCRYPTION_KEY_PREVIOUS:\s*\$\{VIRKI_TOTP_ENCRYPTION_KEY_PREVIOUS:-\}/u);
  assert.match(tunnel, /TUNNEL_TOKEN:\s*\$\{CLOUDFLARE_TUNNEL_TOKEN/u);
});

test("development Hub and issuer receive only explicitly scoped environment variables", () => {
  const hub = serviceBlock(developmentCompose, "hub");
  const publicSite = serviceBlock(developmentCompose, "public-site");
  const issuer = serviceBlock(developmentCompose, "oidc-issuer");
  const postgres = serviceBlock(developmentCompose, "postgres");

  assert.match(hub, /VIRKI_PORTAL_URL: \$\{VIRKI_PORTAL_URL:-\}/u);
  assert.match(publicSite, /VIRKI_PORTAL_URL: \$\{VIRKI_PORTAL_URL:-\}/u);
  assert.doesNotMatch(`${hub}\n${publicSite}`, /VIRKI_PORTAL_URL: \$\{VIRKI_PORTAL_URL:-https:\/\/portal\.biel\.dev\.br\}/u);
  assert.doesNotMatch(hub, /env_file:/u);
  assert.doesNotMatch(issuer, /env_file:/u);
  assert.match(hub, /VIRKI_EMAIL_SMTP_PASSWORD:/u);
  assert.match(hub, /VIRKI_EMAIL_OUTBOX_KEY:/u);
  assert.match(issuer, /VIRKI_OIDC_SIGNING_JWKS:/u);
  assert.match(issuer, /VIRKI_RATE_LIMIT_HASH_SECRET:/u);
  assert.doesNotMatch(hub, /VIRKI_OIDC_SIGNING_JWKS|VIRKI_OIDC_COOKIE_KEY|CLOUDFLARE_TUNNEL_TOKEN/u);
  assert.doesNotMatch(issuer, /VIRKI_TOTP_ENCRYPTION_KEY|VIRKI_EMAIL_SMTP_PASSWORD|VIRKI_EMAIL_OUTBOX_KEY|CLOUDFLARE_TUNNEL_TOKEN/u);
  assert.doesNotMatch(`${publicSite}\n${postgres}`, /VIRKI_OIDC_ADAPTER_KEY(?:_PREVIOUS)?/u);
  assert.deepEqual(environmentKeys(hub), [
    "VIRKI_AUDIT_HASH_SECRET", "VIRKI_CSRF_SIGNING_KEY", "VIRKI_CSRF_SIGNING_KEY_PREVIOUS",
    "VIRKI_EMAIL_FROM", "VIRKI_EMAIL_OUTBOX_KEY", "VIRKI_EMAIL_REPLY_TO", "VIRKI_EMAIL_SMTP_HOST",
    "VIRKI_EMAIL_SMTP_PASSWORD", "VIRKI_EMAIL_SMTP_PORT", "VIRKI_EMAIL_SMTP_SECURE", "VIRKI_EMAIL_SMTP_USER",
    "VIRKI_EMAIL_TRANSPORT", "VIRKI_GOOGLE_OIDC_CLIENT_ID", "VIRKI_GOOGLE_OIDC_CLIENT_SECRET",
    "VIRKI_HUB_HOSTNAME", "VIRKI_HUB_URL", "VIRKI_OIDC_ADAPTER_KEY",
    "VIRKI_OIDC_ADAPTER_KEY_PREVIOUS",
    "VIRKI_OIDC_PROXY_URL", "VIRKI_PORTAL_HOSTNAME", "VIRKI_PORTAL_URL", "VIRKI_RATE_LIMIT_HASH_SECRET",
    "VIRKI_TOTP_ENCRYPTION_KEY", "VIRKI_TOTP_ENCRYPTION_KEY_PREVIOUS", "CLOUDFLARE_ACCESS_JWT_REQUIRED", "DATABASE_URL", "NODE_ENV"
  ].sort());
  assert.deepEqual(environmentKeys(issuer), [
    "VIRKI_OIDC_ADAPTER_KEY", "VIRKI_OIDC_ADAPTER_KEY_PREVIOUS", "VIRKI_OIDC_COOKIE_KEY",
    "VIRKI_OIDC_ISSUER", "VIRKI_OIDC_SIGNING_JWKS",
    "VIRKI_RATE_LIMIT_HASH_SECRET", "DATABASE_URL", "NODE_ENV", "OIDC_ISSUER_PORT"
  ].sort());
});

test("production Google OAuth credentials are loaded only by the Hub", { timeout: 20_000 }, () => {
  const hub = serviceBlock(productionCompose, "hub");
  const issuer = serviceBlock(productionCompose, "oidc-issuer");
  const migrator = serviceBlock(productionCompose, "migrate");

  assert.match(hub, /path:\s*\.\.\/\.env\.google-oidc[\s\S]*?required:\s*false/u);
  assert.doesNotMatch(`${issuer}\n${migrator}`, /\.env\.google-oidc/u);
  assert.doesNotMatch(`${issuer}\n${migrator}`, /VIRKI_GOOGLE_OIDC_CLIENT_(?:ID|SECRET)/u);
});

test("production services use preloaded exact-revision images without remote builds or pulls", () => {
  for (const service of ["public-site", "hub", "oidc-issuer", "session-cleanup", "audit-maintenance", "email-worker", "first-admin-bootstrap"]) {
    const block = serviceBlock(productionCompose, service);
    assert.match(block, /image:\s*\$\{VIRKI_PRODUCTION_IMAGE:\?/u);
    assert.match(block, /pull_policy:\s*never/u);
    assert.doesNotMatch(block, /build:/u);
  }
  const migrator = serviceBlock(productionCompose, "migrate");
  assert.match(migrator, /image:\s*\$\{VIRKI_MIGRATOR_IMAGE:\?/u);
  assert.match(migrator, /pull_policy:\s*never/u);
  assert.doesNotMatch(migrator, /build:/u);
});

test("custom public and Portal hosts reach configured surfaces and missing hosts fail closed", () => {
  const hub = serviceBlock(productionCompose, "hub");
  const publicSite = serviceBlock(productionCompose, "public-site");
  assert.match(publicSite, /PUBLIC_SITE_URL:\s*https:\/\/\$\{VIRKI_PUBLIC_SITE_HOSTNAME:\?/u,
    "production canonical origin must require the configured public host");
  assert.match(hub, /VIRKI_PORTAL_HOSTNAME:\s*\$\{VIRKI_PORTAL_HOSTNAME:\?/u,
    "production Hub must require the configured Portal host");
  assert.match(hub, /VIRKI_HUB_HOSTNAME:\s*\$\{VIRKI_HUB_HOSTNAME:\?/u,
    "production Hub must require its own configured host");
  assert.match(environmentTemplate, /^VIRKI_PUBLIC_SITE_HOSTNAME=example\.com$/mu);
  assert.match(environmentTemplate, /^VIRKI_PORTAL_HOSTNAME=portal\.example\.com$/mu);
  assert.match(environmentTemplate, /^VIRKI_HUB_HOSTNAME=hub\.example\.com$/mu);
  assert.doesNotMatch(publicSite, /PUBLIC_SITE_URL:\s*\$\{PUBLIC_SITE_URL:-https:\/\//u,
    "production public origin cannot fall back to an install-specific default");
  assert.doesNotMatch(hub, /VIRKI_(?:PORTAL|HUB)_HOSTNAME:.*(?:portal|hub)\.biel\.dev\.br/u,
    "production surface hosts cannot fall back to the original install's domain");
  assert.match(publicSite, /VIRKI_PORTAL_URL: \$\{VIRKI_PORTAL_URL:-\}/u);
  assert.match(hub, /VIRKI_PORTAL_URL: \$\{VIRKI_PORTAL_URL:-\}/u);
  assert.doesNotMatch(productionCompose, /VIRKI_PORTAL_URL:\s*\$\{VIRKI_PORTAL_URL:-https:\/\/portal\.biel\.dev\.br\}/u);
  assert.match(cloudflareCompose, /- oidc-issuer/u);
  assert.match(cloudflareTemplate, /hostname: portal\.biel\.dev\.br\s+service: http:\/\/hub:3001/u);
  assert.doesNotMatch(cloudflareTemplate, /hostname: www\./u);
});

test("production Cloudflared tunnel uses the independently exercised least-privilege sandbox", () => {
  const tunnel = serviceBlock(cloudflareCompose, "cloudflared");
  assert.match(tunnel, /^ {4}user: "65532:65532"$/mu);
  assert.match(tunnel, /^ {4}read_only: true$/mu);
  assert.match(tunnel, /^ {4}cap_drop: \[ALL\]$/mu);
  assert.match(tunnel, /^ {4}security_opt: \[no-new-privileges:true\]$/mu);
  assert.doesNotMatch(tunnel, /^ {4}(?:privileged|network_mode|ports|volumes|devices|pid|ipc):/mu);
  assert.match(tunnel, /TUNNEL_TOKEN:\s*\$\{CLOUDFLARE_TUNNEL_TOKEN:\?/u);
  assert.match(tunnel, /command: tunnel --metrics 127\.0\.0\.1:20241 --no-autoupdate run/u);
});

test("production workers and database retain restart policy without published ports", () => {
  for (const service of ["oidc-issuer", "session-cleanup", "audit-maintenance", "email-worker", "postgres"]) {
    const block = serviceBlock(productionCompose, service);
    assert.match(block, /restart:\s*unless-stopped/u);
    assert.doesNotMatch(block, /ports:/u);
  }
  assert.match(serviceBlock(productionCompose, "postgres"), /virki_postgres_data:\/var\/lib\/postgresql\/data/u);
  assert.match(serviceBlock(productionCompose, "postgres"), /postgres:17-alpine@sha256:b0f9560a2de083e2cc7382e75f808c7381a32852a7ec49117deedb300e552b24/u);
  assert.match(serviceBlock(cloudflareCompose, "cloudflared"), /cloudflare\/cloudflared:2026\.9\.3@sha256:072c067d25ccbe61d46e18f0d0723255f2bb5304f7317caa95b27031520ff92c/u);
  assert.match(readFileSync(path.join(repositoryRoot, "infra", "Dockerfile.prod"), "utf8"), /node:22-alpine@sha256:0a7108bf6c7bf5de370ffb1a3ed6be93d405b43ff159f681a8d18c0e2bc2e402/u);
});

test("AuditLog retention runs daily in production with its dedicated database role", () => {
  const worker = serviceBlock(productionCompose, "audit-maintenance");
  assert.match(worker, /restart:\s*unless-stopped/u);
  assert.doesNotMatch(worker, /^\s+profiles:/mu);
  assert.match(worker, /DATABASE_URL:\s*\$\{AUDIT_MAINTENANCE_DATABASE_URL:\?/u);
  assert.doesNotMatch(worker, /DATABASE_URL:\s*\$\{DATABASE_URL:\?/u);
  assert.match(worker, /while true; do npm run audit:cleanup --workspace @virki\/auth \|\| exit 1; sleep 86400; done/u);
  assert.match(productionServer, /readonly application_services=\([^\n]*audit-maintenance[^\n]*\)/u);
  assert.ok(PRODUCTION_SERVICES.includes("audit-maintenance"), "production revision verification must include the cleanup worker");
});

test("staging application services cannot implicitly activate the email worker as a dependency", () => {
  // Compose starts depends_on services even when the worker is omitted from
  // the explicit `stage` list. Fence those accidental dependency edges too.
  for (const service of ["public-site", "hub", "oidc-issuer", "session-cleanup"]) {
    assert.doesNotMatch(serviceBlock(productionCompose, service), /^\s+(?:email-worker:|- email-worker(?:\s|$))/mu,
      `${service} must not make staging drain the unapproved mail outbox`);
  }
});

test("runtime DELETE grants are explicit and default to denied", () => {
  assert.doesNotMatch(databaseRoleSetup, /GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO virki_runtime/u);
  assert.match(databaseRoleSetup, /GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO virki_runtime/u);
  assert.match(databaseRoleSetup, /ARRAY\[\s*'AccountRecoveryRequest', 'AdministrativeRecoveryCode', 'DeviceChallenge', 'GoogleOidcAttempt',\s*'LoginRateLimit', 'OidcArtifact', 'PasskeyChallenge', 'ProjectConnection',\s*'RecoveryCode', 'RecoveryEmailRebind', 'SecurityElevation', 'Session', 'TrustedDevice'\s*\]/u);
  assert.match(databaseRoleSetup, /format\('GRANT DELETE ON TABLE public\.%I TO virki_runtime'/u);
  assert.doesNotMatch(databaseRoleSetup, /GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO virki_runtime/u);
  assert.match(productionServer, /NOT has_table_privilege\('virki_runtime', 'public\.\\"User\\"', 'DELETE'\)/u);
});

test("runtime, migrator, email worker, and PostgreSQL bootstrap credentials stay separated", () => {
  const postgres = serviceBlock(productionCompose, "postgres");
  const developmentPostgres = serviceBlock(developmentCompose, "postgres");
  const renderedDevelopmentPostgres = JSON.parse(execFileSync("docker", [
    "compose", "--env-file", path.join(repositoryRoot, ".env.example"),
    "-f", path.join(repositoryRoot, "infra", "docker-compose.yml"),
    "config", "--format", "json"
  ], { cwd: repositoryRoot, encoding: "utf8" })).services.postgres;
  const migrator = serviceBlock(productionCompose, "migrate");
  const emailWorker = serviceBlock(productionCompose, "email-worker");
  const applicationServices = ["hub", "oidc-issuer", "session-cleanup"]
    .map((service) => serviceBlock(productionCompose, service));

  assert.match(postgres, /POSTGRES_USER:\s*\$\{POSTGRES_USER:-virki_bootstrap\}/u);
  assert.match(postgres, /VIRKI_RUNTIME_DB_PASSWORD:\s*\$\{VIRKI_RUNTIME_DB_PASSWORD:\?/u);
  assert.match(postgres, /VIRKI_HUB_DB_PASSWORD:\s*\$\{VIRKI_HUB_DB_PASSWORD:\?/u);
  assert.match(postgres, /VIRKI_ISSUER_DB_PASSWORD:\s*\$\{VIRKI_ISSUER_DB_PASSWORD:\?/u);
  assert.match(postgres, /VIRKI_SESSION_CLEANUP_DB_PASSWORD:\s*\$\{VIRKI_SESSION_CLEANUP_DB_PASSWORD:\?/u);
  assert.match(postgres, /VIRKI_MIGRATOR_DB_PASSWORD:\s*\$\{VIRKI_MIGRATOR_DB_PASSWORD:\?/u);
  assert.match(postgres, /VIRKI_EMAIL_WORKER_DB_PASSWORD:\s*\$\{VIRKI_EMAIL_WORKER_DB_PASSWORD:\?/u);
  assert.match(postgres, /VIRKI_EMAIL_WORKER_DB_SCRAM_VERIFIER:\s*\$\{VIRKI_EMAIL_WORKER_DB_SCRAM_VERIFIER:\?/u);
  assert.doesNotMatch(postgres, /VIRKI_LOCAL_MIGRATOR_CREATEDB/u);
  assert.equal(renderedDevelopmentPostgres.environment.VIRKI_LOCAL_MIGRATOR_CREATEDB, "true");
  assert.match(databaseRoleSetup, /case "\$\{VIRKI_LOCAL_MIGRATOR_CREATEDB:-false\}" in\s+false\|true\) ;;[\s\S]*?VIRKI_LOCAL_MIGRATOR_CREATEDB=\$\{VIRKI_LOCAL_MIGRATOR_CREATEDB:-false\}/u);
  assert.match(databaseRoleSetup, /SELECT format\(\s*'ALTER ROLE virki_migrator LOGIN NOSUPERUSER %s NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT PASSWORD %L',\s*CASE WHEN :'migrator_createdb' = 'true' THEN 'CREATEDB' ELSE 'NOCREATEDB' END,/u);
  assert.match(postgres, /\.\/postgres-init\/10-virki-database-roles\.sh:[^\n]*:ro/u);
  assert.match(postgres, /pg_isready -h 127\.0\.0\.1/u);
  assert.match(developmentPostgres, /pg_isready -h 127\.0\.0\.1/u);
  assert.match(migrator, /MIGRATION_DATABASE_URL:\s*\$\{MIGRATION_DATABASE_URL:\?/u);
  assert.doesNotMatch(migrator, /^\s+DATABASE_URL:/mu);
  const serviceDatabaseUrls = [
    ["hub", "HUB_DATABASE_URL"],
    ["oidc-issuer", "ISSUER_DATABASE_URL"],
    ["session-cleanup", "SESSION_CLEANUP_DATABASE_URL"]
  ];
  assert.ok(serviceDatabaseUrls.every(([service, variable]) =>
    new RegExp(`DATABASE_URL:\\s*\\$\\{${variable}:\\?`, "u").test(serviceBlock(productionCompose, service))));
  assert.ok(applicationServices.every((block) => !/DATABASE_URL:\s*\$\{DATABASE_URL:\?/u.test(block)));
  assert.ok(applicationServices.every((block) => !/MIGRATION_DATABASE_URL|POSTGRES_PASSWORD|VIRKI_RUNTIME_DB_PASSWORD|VIRKI_MIGRATOR_DB_PASSWORD/u.test(block)));
  assert.match(emailWorker, /DATABASE_URL:\s*\$\{EMAIL_WORKER_DATABASE_URL:\?/u);
  assert.doesNotMatch(emailWorker, /DATABASE_URL:\s*\$\{DATABASE_URL:/u);
  assert.doesNotMatch(emailWorker, /POSTGRES_PASSWORD|VIRKI_RUNTIME_DB_PASSWORD|VIRKI_MIGRATOR_DB_PASSWORD|VIRKI_EMAIL_WORKER_DB_PASSWORD/u);
  assert.match(emailWorkerRoleSetup, /GRANT SELECT ON TABLE public\."EmailOutboxMessage" TO virki_email_worker/u);
  assert.match(productionServer, /apply_email_worker_database_role\(\)/u);
  assert.match(productionServer, /verify_email_worker_role_contract\(\)/u);
  assert.match(productionServer, /reconcile_application_database_roles\(\)/u);
  assert.match(environmentTemplate, /^POSTGRES_USER=virki_bootstrap$/mu);
  assert.match(environmentTemplate, /^DATABASE_URL=postgresql:\/\/virki_runtime:/mu);
  assert.match(environmentTemplate, /^HUB_DATABASE_URL=postgresql:\/\/virki_hub:/mu);
  assert.match(environmentTemplate, /^ISSUER_DATABASE_URL=postgresql:\/\/virki_issuer:/mu);
  assert.match(environmentTemplate, /^SESSION_CLEANUP_DATABASE_URL=postgresql:\/\/virki_session_cleanup:/mu);
  assert.match(environmentTemplate, /^VIRKI_HUB_DB_PASSWORD=replace-with/mu);
  assert.match(environmentTemplate, /^VIRKI_ISSUER_DB_PASSWORD=replace-with/mu);
  assert.match(environmentTemplate, /^VIRKI_SESSION_CLEANUP_DB_PASSWORD=replace-with/mu);
  assert.match(environmentTemplate, /^MIGRATION_DATABASE_URL=postgresql:\/\/virki_migrator:/mu);
  assert.match(environmentTemplate, /^VIRKI_RUNTIME_DB_PASSWORD=replace-with-64-hex-character-secret$/mu);
  assert.match(environmentTemplate, /^VIRKI_MIGRATOR_DB_PASSWORD=replace-with-a-different-64-hex-character-secret$/mu);
  assert.match(environmentTemplate, /^EMAIL_WORKER_DATABASE_URL=postgresql:\/\/virki_email_worker:/mu);
  assert.match(environmentTemplate, /^VIRKI_EMAIL_WORKER_DB_PASSWORD=replace-with/mu);
  assert.match(environmentTemplate, /^VIRKI_EMAIL_WORKER_DB_SCRAM_VERIFIER=replace-with/mu);
});

test("database role setup follows migrations before first install and application startup", () => {
  const firstInstall = productionServer.match(/ {2}first-install\)[\s\S]*?(?=\n {2}first-install-recovery\))/u)?.[0];
  const start = productionServer.match(/ {2}start\)[\s\S]*?(?=\n {2}restart\))/u)?.[0];
  const restart = productionServer.match(/ {2}restart\)[\s\S]*?(?=\n {2}start-tunnel\))/u)?.[0];
  const deploy = productionServer.match(/ {2}deploy\)[\s\S]*?(?=\n {2}start\))/u)?.[0];
  const resume = productionServer.match(/^resume_services\(\) \{[\s\S]*?^\}/mu)?.[0];

  for (const [name, body, migrationMarker, serviceMarker] of [
    ["first install", firstInstall, "migrate >/dev/null", "verify_first_install_role_contract"],
    ["start", start, "run_migration_status", 'compose up --detach "${application_services[@]}"'],
    ["restart", restart, "run_migration_status", 'compose up --detach --force-recreate "${application_services[@]}"'],
    ["maintenance resume", resume, "run_migration_status", 'compose up --detach --force-recreate "${application_services[@]}"']
  ]) {
    assert.ok(body, `${name} must remain an explicit production-server action`);
    const reconcileAt = body.indexOf("reconcile_application_database_roles");
    assert.ok(reconcileAt > body.indexOf(migrationMarker), `${name} must migrate before provisioning postmigration roles`);
    assert.ok(reconcileAt < body.indexOf(serviceMarker), `${name} must provision roles before verifying or starting application services`);
  }
  assert.ok(deploy, "deploy must remain an explicit production-server action");
  const migrationAppliedAt = deploy.indexOf("apply_production_migrations");
  const resumePhaseAt = deploy.indexOf("deploy_diagnostic_phase=service_resume");
  const resumeAt = deploy.indexOf("resume_services true");
  assert.ok(migrationAppliedAt >= 0 && resumePhaseAt > migrationAppliedAt && resumeAt > resumePhaseAt,
    "deploy must apply and verify migrations before entering the service-resume phase");
  assert.doesNotMatch(deploy, /reconcile_application_database_roles/u,
    "deploy must not repeat role reconciliation immediately after its migration phase already applied it");
});

test("database CLI routes schema mutations through the migrator identity", () => {
  const databasePackage = JSON.parse(readFileSync(path.join(repositoryRoot, "packages", "database", "package.json"), "utf8"));
  const migrationRunner = readFileSync(path.join(repositoryRoot, "packages", "database", "scripts", "prisma-migrate.mjs"), "utf8");

  assert.match(databasePackage.scripts["prisma:migrate"], /scripts\/prisma-migrate\.mjs dev/u);
  assert.match(databasePackage.scripts["prisma:migrate:deploy"], /scripts\/prisma-migrate\.mjs deploy/u);
  assert.match(databasePackage.scripts["prisma:migrate:status"], /scripts\/prisma-migrate\.mjs status/u);
  assert.match(databasePackage.scripts["prisma:push"], /scripts\/prisma-migrate\.mjs push/u);
  assert.match(migrationRunner, /MIGRATION_DATABASE_URL must use the virki_migrator database role/u);
  assert.match(migrationRunner, /decodeURIComponent\(url\.username\) === "virki_migrator"/u);
  assert.match(migrationRunner, /env: \{ \.\.\.process\.env, DATABASE_URL: migrationUrl \}/u);
});

test("production application, maintenance, and migration services run non-root with a read-only root filesystem", () => {
  for (const service of ["public-site", "hub", "oidc-issuer", "migrate", "first-admin-bootstrap", "session-cleanup", "audit-maintenance", "email-worker"]) {
    const block = serviceBlock(productionCompose, service);
    assert.match(block, /^\s+user:\s*node:node$/mu, service);
    assert.match(block, /^\s+read_only:\s*true$/mu, service);
    assert.match(block, /^\s+cap_drop:\s*\[ALL\]$/mu, service);
    assert.match(block, /^\s+security_opt:\s*\[no-new-privileges:true\]$/mu, service);
    assert.match(block, /\/tmp:rw,noexec,nosuid,nodev,size=64m/u, service);
  }
  assert.match(serviceBlock(productionCompose, "hub"), /\/app\/apps\/hub\/\.next\/cache:rw,noexec,nosuid,nodev,size=128m/u);
  assert.match(serviceBlock(productionCompose, "public-site"), /\/app\/apps\/public-site\/\.next\/cache:rw,noexec,nosuid,nodev,size=128m/u);
  const dockerfile = readFileSync(path.join(repositoryRoot, "infra", "Dockerfile.prod"), "utf8");
  assert.match(dockerfile, /FROM build AS migrator[\s\S]*?USER node:node[\s\S]*?CMD \["npm", "run", "prisma:migrate:deploy"\]/u);
  assert.match(dockerfile, /ENV HOME=\/tmp\/node-home[\s\S]*?USER node:node/u);
  const runtimeSmoke = readFileSync(path.join(repositoryRoot, "scripts", "production-runtime-smoke.mjs"), "utf8");
  const imageAssertion = readFileSync(path.join(repositoryRoot, "scripts", "production-image-assertion.mjs"), "utf8");
  const boundaryAssertion = readFileSync(path.join(repositoryRoot, "scripts", "lib", "production-boundary-assertion.mjs"), "utf8");
  assert.match(runtimeSmoke, /"--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true"/u);
  assert.match(runtimeSmoke, /assertSecurityHeaders\(publicResponse\.headers\)/u);
  assert.match(runtimeSmoke, /assertSecurityHeaders\(hubHealth\.headers, "strict-origin"\)/u);
  assert.match(runtimeSmoke, /assertSecurityHeaders\(response\.headers\)/u);
  assert.match(runtimeSmoke, /function assertSecurityHeaders\(headers, referrerPolicy = "no-referrer"\)/u);
  assert.match(imageAssertion, /import \{ assertion \} from "\.\/lib\/production-boundary-assertion\.mjs"/u);
  assert.match(boundaryAssertion, /runtimeUid !== 1000/u);
  assert.match(imageAssertion, /"--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true"/u);
});

test("oidc-issuer has private database access and no published port", () => {
  for (const [name, compose] of [["production", productionCompose], ["development", developmentCompose]]) {
    const issuer = serviceBlock(compose, "oidc-issuer");
    assert.doesNotMatch(issuer, /^\s{4}ports:/mu, `${name} issuer must not publish ports`);
    assert.deepEqual(serviceNetworks(compose, "oidc-issuer"), ["default", "ingress"]);
    assert.doesNotMatch(issuer, /VIRKI_OIDC_BIND_ADDRESS/u);
  }
  assert.match(productionCompose, /VIRKI_OIDC_PROXY_URL:\s*http:\/\/oidc-issuer:3003/u);
  assert.deepEqual(serviceNetworks(cloudflareCompose, "cloudflared"), ["ingress"]);
  assert.doesNotMatch(cloudflareCompose, /^\s{4}ports:/mu);
});

test("the actual OCI runtime smoke exercises native ADMIN login, recovery, denial, and legacy Access on distinct containers", () => {
  const source = readFileSync(path.join(repositoryRoot, "scripts", "production-runtime-smoke.mjs"), "utf8");
  assert.match(source, /hubNative: `virki-runtime-hub-native-\$\{suffix\}`/u);
  assert.match(source, /session\.mutate\("create-native-hub"/u);
  assert.match(source, /"--env", "VIRKI_HUB_PERIMETER_MODE=native"/u);
  assert.match(source, /"--env", "VIRKI_HUB_PERIMETER_MODE=access"/u);
  const nativeStart = source.indexOf('session.mutate("create-native-hub"');
  const nativeEnd = source.indexOf("const nativeHubPort =", nativeStart);
  assert.ok(nativeStart >= 0 && nativeEnd > nativeStart, "native OCI runtime smoke must create its own disposable Hub");
  const nativeRun = source.slice(nativeStart, nativeEnd);
  assert.doesNotMatch(nativeRun, /CLOUDFLARE_ACCESS_JWT_REQUIRED|CLOUDFLARE_ACCESS_AUDIENCE|CLOUDFLARE_TEAM_DOMAIN/u,
    "the real native image must start without any Access setting");
  assert.match(source, /assertStatus\(`http:\/\/127\.0\.0\.1:\$\{nativeHubPort\}\/login`, 200/u);
  assert.match(source, /nativeLogin\.body\.includes\('name="password"'\)/u,
    "the native OCI probe must render the actual password-login form");
  assert.match(source, /nativeLogin\.body\.includes\(csrfField\)/u,
    "the native OCI login form must carry a CSRF field");
  // The runtime fixture has no seeded ADMIN records. Exercise the no-cookie
  // legacy-link form without making the runtime check depend on account data.
  assert.match(source, /assertStatus\(`http:\/\/127\.0\.0\.1:\$\{nativeHubPort\}\/recover\?request=oci-smoke`, 200/u);
  assert.doesNotMatch(source, /assertStatus\(`http:\/\/127\.0\.0\.1:\$\{nativeHubPort\}\/recover`, 200/u);
  assert.match(source, /nativeRecovery\.body\.includes\("Recuperar acesso administrativo"\)/u,
    "the no-database OCI probe must still render the real Virki recovery screen");
  assert.match(source, /nativeRecovery\.body\.includes\('name="requestKey"'\)/u,
    "the no-database OCI recovery branch must expose the actual link-open form");
  assert.match(source, /nativeRecovery\.body\.includes\(csrfField\)/u,
    "the recovery form must carry a CSRF field even without the DB fixture");
  const routes = source.match(/const nativeAdminPaths = \[([\s\S]*?)\];/u)?.[1];
  assert.ok(routes, "the OCI smoke must enumerate its protected ADMIN routes");
  for (const path of ["/admin/accounts", "/admin/audit", "/admin/security", "/admin/access", "/admin/connections"]) {
    assert.ok(routes.includes(JSON.stringify(path)), `the real OCI smoke must probe ${path}`);
  }
  assert.match(source, /for \(const adminPath of nativeAdminPaths\)/u);
  assert.match(source, /assertStatus\(`http:\/\/127\.0\.0\.1:\$\{nativeHubPort\}\$\{adminPath\}`, 307/u);
  assert.match(source, /isCanonicalNativeAdminRedirect\(nativeAdmin\.headers\.location, `https:\/\/\$\{hubHost\}`, adminPath\)/u);
  assert.match(source, /"cf-access-jwt-assertion": "forged"/u,
    "the native OCI image must ignore an untrusted Access assertion rather than requiring it");
});

test("production runtime smoke migrates an owned disposable database before starting the source-limited OIDC image", () => {
  const source = readFileSync(path.join(repositoryRoot, "scripts", "production-runtime-smoke.mjs"), "utf8");
  assert.match(source, /database: `virki-runtime-db-\$\{suffix\}`/u);
  assert.match(source, /migrator: `virki-runtime-migrator-\$\{suffix\}`/u);
  const database = source.indexOf('session.mutate("create-runtime-database"');
  const migrations = source.indexOf('session.mutate("run-runtime-migrations"');
  const issuer = source.indexOf('session.mutate("create-issuer"');
  assert.ok(database >= 0 && migrations > database && issuer > migrations,
    "the owned PostgreSQL fixture must be initialized and migrated before production app containers start");
  assert.match(source, /await waitForDatabase\(\)/u);
  assert.match(source, /MIGRATION_DATABASE_URL/u);
  assert.match(source, /DATABASE_URL=\$\{runtimeDatabaseUrl\}/u,
    "the production OIDC source limiter must use the migrated disposable runtime role");
  const issuerStart = source.indexOf('session.mutate("create-issuer"');
  const hubStart = source.indexOf('session.mutate("create-hub"', issuerStart);
  assert.ok(issuerStart >= 0 && hubStart > issuerStart, "the production issuer smoke container must be identifiable");
  const issuerRun = source.slice(issuerStart, hubStart);
  assert.ok(issuerRun.includes('"--env", `VIRKI_RATE_LIMIT_HASH_SECRET=${randomBytes(32).toString("hex")}`'),
    "production issuer smoke must receive its own ephemeral rate-limit hashing key");
  assert.doesNotMatch(source, /DATABASE_URL=postgresql:\/\/virki_app:local-validation-only@database:5432\/virki/u);
});

test("production-image public 200/404 smoke actually fetches the CSS assets it attests", () => {
  const source = readFileSync(path.join(repositoryRoot, "scripts", "production-runtime-smoke.mjs"), "utf8");
  assert.match(source, /extractIssue119PublicStylesheetPaths/u,
    "OCI runtime smoke must use the same bounded stylesheet HTML parser as the header classifier");
  assert.match(source, /for \(const cssPath of stylesheetPaths\)/u,
    "OCI smoke must inspect each same-origin stylesheet referenced by the actual HTML");
  assert.match(source, /await requestOnce\(`http:\/\/127\.0\.0\.1:\$\{publicPort\}\$\{cssPath\}`/u,
    "OCI smoke must GET actual CSS from the disposable release, not merely check the URL text");
  assert.match(source, /css\.statusCode !== 200/u);
  assert.match(source, /css\.headers\["content-type"\]/u);
  assert.match(source, /css\.body\.trim\(\)/u);
});
