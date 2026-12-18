import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import {
  chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { fileURLToPath } from "node:url";

const repositoryRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const productionScript = readFileSync(path.join(repositoryRoot, "scripts", "production-server.sh"), "utf8").replaceAll("\r\n", "\n");
const postgresImage = "postgres:17-alpine@sha256:b0f9560a2de083e2cc7382e75f808c7381a32852a7ec49117deedb300e552b24";
const dockerEndpoint = "unix:///var/run/docker.sock";
const ownerLabel = "virki.prepared-recovery.owner";
const cloneLabel = "virki.restore.operation";
const authorizedRunner = process.platform === "linux" && process.env.GITHUB_ACTIONS === "true" &&
  process.env.GITHUB_REPOSITORY === "bielxdh3/Virki" && process.env.VIRKI_PREPARED_RECOVERY_PG_CI === "1";

function extract(from, to) {
  const start = productionScript.indexOf(from);
  const end = productionScript.indexOf(to, start + from.length);
  assert.ok(start >= 0 && end > start, "production recovery function range is missing: " + from);
  return productionScript.slice(start, end);
}

const backupEncryption = extract("assert_backup_encryption_ready() {", "\nassert_backup_verified() {");
const roleFunctions = extract("verify_first_install_role_contract() {", "\nverify_migrator_tcp_authentication() {");
const databaseQuery = extract("database_query() {", "\nverify_empty_first_install_recovery_database() {");
const cloneQuery = extract("clone_query() {", "\nclone_migration_query() {");
const cloneMigrationQuery = extract("clone_migration_query() {", "\ncurrent_migration_names() {");
const currentMigrationNames = extract("current_migration_names() {", "\nmigration_sql_name_list() {");
const migrationSqlNameList = extract("migration_sql_name_list() {", "\nmigration_history_name_set() {");
const composeWithOverride = extract("compose_with_override() {", "\nassert_revisions() {");
const migrationFunctions = extract("migration_history_name_set() {", "\n# One-time, owner-authorized recovery");
const guardFunctions = extract("assert_backup_verified() {", "\n# One-time, owner-authorized recovery");
const preparedFunctions = extract("# One-time, owner-authorized recovery", "\nrun_migration_status() {");
const migrationStatusFunction = extract("run_migration_status() {", "\ncapture_sanitized_migrator_log() {");
const legacyMigrationDeclaration = productionScript.match(/readonly -a legacy_transition_migrations=\([\s\S]*?\n\)/u)?.[0];
assert.ok(legacyMigrationDeclaration, "production legacy migration allowlist is missing");

function run(command, args, options = {}) {
  const environment = {
    PATH: process.env.PATH,
    HOME: process.env.HOME,
    LANG: "C.UTF-8",
    LC_ALL: "C",
    DOCKER_HOST: dockerEndpoint,
    ...(process.env.VIRKI_PREPARED_DOCKER_CONFIG
      ? { DOCKER_CONFIG: process.env.VIRKI_PREPARED_DOCKER_CONFIG }
      : {}),
    ...(options.env ?? {}),
  };
  return spawnSync(command, args, {
    cwd: options.cwd,
    input: options.input,
    encoding: options.binary ? null : "utf8",
    timeout: options.timeout ?? 120_000,
    maxBuffer: 12 * 1024 * 1024,
    windowsHide: true,
    env: environment,
  });
}

function docker(args, options = {}) {
  return run("docker", ["--host", dockerEndpoint, ...args], options);
}

function requireCommand(label, result) {
  if (result.error) throw new Error(label + " unavailable (" + (result.error.code ?? "unknown") + ").");
  if (result.status !== 0) throw new Error(label + " failed (exit " + (result.status ?? "unavailable") + ").");
  return result.stdout;
}

function availableMemoryMiB() {
  const info = readFileSync("/proc/meminfo", "utf8");
  const match = info.match(/^MemAvailable:\s+(\d+)\s+kB$/mu);
  assert.ok(match, "available memory could not be measured before the PostgreSQL rehearsal");
  return Math.floor(Number(match[1]) / 1024);
}

function listedResources(kind, label, value) {
  const args = kind === "containers"
    ? ["ps", "--all", "--quiet", "--filter", "label=" + label + "=" + value]
    : kind === "networks"
      ? ["network", "ls", "--quiet", "--filter", "label=" + label + "=" + value]
      : ["volume", "ls", "--quiet", "--filter", "label=" + label + "=" + value];
  const output = requireCommand("owned " + kind + " lookup", docker(args));
  return output.trim() ? output.trim().split(/\s+/u) : [];
}

function cleanupOwnedResources(kind, label, value) {
  for (const id of listedResources(kind, label, value)) {
    const args = kind === "containers"
      ? ["inspect", "--format", "{{.Id}}|{{index .Config.Labels \"" + label + "\"}}", id]
      : kind === "networks"
        ? ["network", "inspect", "--format", "{{.Id}}|{{index .Labels \"" + label + "\"}}", id]
        : ["volume", "inspect", "--format", "{{.Name}}|{{index .Labels \"" + label + "\"}}", id];
    const inspected = requireCommand("owned " + kind + " inspection", docker(args)).trim().split("|");
    assert.equal(inspected[1], value, "refusing cleanup without the exact owner label");
    if (kind === "containers") {
      assert.match(inspected[0], /^[a-f0-9]{64}$/u, "invalid immutable disposable container ID");
      requireCommand("owned disposable container cleanup", docker(["rm", "--force", "--volumes", inspected[0]]));
    } else if (kind === "networks") {
      assert.match(inspected[0], /^[a-f0-9]{64}$/u, "invalid immutable disposable network ID");
      requireCommand("owned disposable network cleanup", docker(["network", "rm", inspected[0]]));
    } else {
      assert.equal(inspected[0], "virki-restore-data-" + value, "unexpected disposable restore volume name");
      requireCommand("owned disposable volume cleanup", docker(["volume", "rm", inspected[0]]));
    }
  }
  assert.equal(listedResources(kind, label, value).length, 0, "task-owned " + kind + " remain after cleanup");
}

function writePrivateFile(target, contents) {
  writeFileSync(target, contents, { mode: 0o600, flag: "wx" });
  chmodSync(target, 0o600);
}

function redactFixtureOutput(value, credentials, environment) {
  const secrets = [
    ...Object.values(credentials),
    ...Object.entries(environment)
      .filter(([name]) => /(?:PASSWORD|SECRET|TOKEN|KEY|VERIFIER|DATABASE_URL)$/u.test(name))
      .map(([, secret]) => secret),
  ];
  const redacted = [...new Set(secrets)].filter((secret) => typeof secret === "string" && secret.length > 0)
    .reduce((text, secret) => text.replaceAll(secret, "[redacted]"), String(value ?? ""));
  return redacted
    .replace(/(postgres(?:ql)?:\/\/[^:/\s]+:)[^@\s]+@/giu, "$1[redacted]@")
    .replace(/-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----[\s\S]*?(?:-----END \1-----|$)/gu, "[redacted private key block]");
}

function createPreparedRecoveryScratch(owner, {
  base = process.env.RUNNER_TEMP ?? os.tmpdir(), createDirectory = mkdirSync, removeDirectory = rmSync,
} = {}) {
  const temporaryRoot = mkdtempSync(path.join(base, "virki-prepared-recovery-" + owner + "-"));
  try {
    chmodSync(temporaryRoot, 0o700);
    const dockerConfig = path.join(temporaryRoot, "docker-config");
    const backups = path.join(temporaryRoot, "backups");
    createDirectory(dockerConfig, { mode: 0o700 });
    createDirectory(backups, { mode: 0o700 });
    chmodSync(dockerConfig, 0o700);
    chmodSync(backups, 0o700);
    return { temporaryRoot, dockerConfig, backups };
  } catch (error) {
    let cleanupError;
    let cleanupFailed = false;
    try {
      removeDirectory(temporaryRoot, { recursive: true, force: false });
    } catch (caughtCleanupError) {
      cleanupFailed = true;
      cleanupError = caughtCleanupError;
    }
    if (cleanupFailed) {
      throw new AggregateError([error, cleanupError], "Prepared recovery fixture scratch setup and cleanup both failed.", {
        cause: error,
      });
    }
    throw error;
  }
}

function syntheticEnvironment(root, migratorImage, credentials) {
  const databaseUrl = (role, password) => "postgresql://" + role + ":" + password + "@postgres:5432/virki?schema=public";
  const values = {
    POSTGRES_DB: "virki",
    POSTGRES_USER: "virki_bootstrap",
    POSTGRES_PASSWORD: credentials.bootstrap,
    DATABASE_URL: databaseUrl("virki_runtime", credentials.runtime),
    MIGRATION_DATABASE_URL: databaseUrl("virki_migrator", credentials.migrator),
    AUDIT_MAINTENANCE_DATABASE_URL: databaseUrl("virki_audit_maintenance", credentials.auditMaintenance),
    EMAIL_WORKER_DATABASE_URL: databaseUrl("virki_email_worker", credentials.emailWorker),
    VIRKI_MIGRATOR_IMAGE: migratorImage,
    VIRKI_PRODUCTION_IMAGE: "virki-prepared-recovery-runtime:synthetic-only",
    VIRKI_PUBLIC_SITE_HOSTNAME: "www.example.test",
    VIRKI_PORTAL_HOSTNAME: "portal.example.test",
    VIRKI_HUB_HOSTNAME: "hub.example.test",
    VIRKI_HUB_PERIMETER_MODE: "native",
    VIRKI_RATE_LIMIT_HASH_SECRET: credentials.rateLimit,
    VIRKI_AUDIT_HASH_SECRET: credentials.auditHash,
    VIRKI_CSRF_SIGNING_KEY: credentials.csrf,
    VIRKI_TOTP_ENCRYPTION_KEY: credentials.totp,
    VIRKI_EMAIL_OUTBOX_KEY: credentials.outbox,
    VIRKI_RUNTIME_DB_PASSWORD: credentials.runtime,
    VIRKI_MIGRATOR_DB_PASSWORD: credentials.migrator,
    VIRKI_AUDIT_MAINTENANCE_DB_PASSWORD: credentials.auditMaintenance,
    VIRKI_EMAIL_WORKER_DB_PASSWORD: credentials.emailWorker,
    VIRKI_EMAIL_WORKER_DB_SCRAM_VERIFIER: credentials.emailWorkerVerifier,
    CLOUDFLARE_TUNNEL_TOKEN: "synthetic-not-used",
    AUDIT_LOG_RETENTION_DAYS: "180",
  };
  writePrivateFile(path.join(root, ".env"), Object.entries(values).map(([key, value]) => key + "=" + value).join("\n") + "\n");
  return values;
}

function shellHarness() {
  return [
    "set -Eeuo pipefail",
    "umask 077",
    'root="$VIRKI_FIXTURE_ROOT"',
    'temp_dir="$root"',
    'source_dir="$VIRKI_PREPARED_ACCEPTED_SOURCE"',
    'revision="$VIRKI_PREPARED_REVISION"',
    'backup_dir="$root/backups"',
    'backup_key_dir="$VIRKI_FIXTURE_BACKUP_KEY_DIR"',
    'backup_key_path="$backup_key_dir/synthetic-backup.key"',
    'verification_path="$root/.virki-migration-verification"',
    'migration_guard_path="$root/.virki-migration-integrity-guard"',
    'maintenance_path="$root/.virki-maintenance"',
    'prepared_resume_pending_path="$root/.virki-prepared-resume-pending"',
    'migration_directory="packages/database/prisma/migrations"',
    'migration_schema="packages/database/prisma/schema.prisma"',
    'transition_migration_name="20260922090000_total_identity_security_rebaseline"',
    "application_services=(public-site hub oidc-issuer session-cleanup audit-maintenance email-worker)",
    "migration_status_args=(--profile migration run --rm --no-deps migrate npm run prisma:migrate:status --workspace @virki/database)",
    legacyMigrationDeclaration,
    'readonly prepared_recovery_revision="$VIRKI_PREPARED_REVISION"',
    'readonly prepared_recovery_backup_name="$VIRKI_PREPARED_BACKUP_NAME"',
    'readonly source_container="$VIRKI_FIXTURE_SOURCE_CONTAINER"',
    'readonly compose_project="$VIRKI_FIXTURE_COMPOSE_PROJECT"',
    "readonly deploy_diagnostics_enabled=false",
    "POSTGRES_DB=virki; POSTGRES_USER=virki_bootstrap",
    'POSTGRES_PASSWORD="$VIRKI_FIXTURE_BOOTSTRAP_PASSWORD"',
    'VIRKI_RUNTIME_DB_PASSWORD="$VIRKI_FIXTURE_RUNTIME_PASSWORD"',
    'VIRKI_MIGRATOR_DB_PASSWORD="$VIRKI_FIXTURE_MIGRATOR_PASSWORD"',
    'VIRKI_AUDIT_MAINTENANCE_DB_PASSWORD="$VIRKI_FIXTURE_AUDIT_PASSWORD"',
    "export POSTGRES_DB POSTGRES_USER POSTGRES_PASSWORD VIRKI_RUNTIME_DB_PASSWORD VIRKI_MIGRATOR_DB_PASSWORD VIRKI_AUDIT_MAINTENANCE_DB_PASSWORD",
    "fail() { local status=77; if (($# > 1)); then status=$2; fi; printf \"%s\\n\" \"$1\" >&2; exit \"$status\"; }",
    "log() { :; }",
    "docker() { command docker --host unix:///var/run/docker.sock \"$@\"; }",
    "od() { local arg; for arg in \"$@\"; do if [[ \"$arg\" == -N12 ]]; then printf \"%s\\n\" \"$VIRKI_FIXTURE_ISOLATION_ID\"; return 0; fi; done; command od \"$@\"; }",
    databaseQuery,
    cloneQuery,
    cloneMigrationQuery,
    currentMigrationNames,
    migrationSqlNameList,
    composeWithOverride,
    "compose_args() { printf \"%s\\0\" --progress quiet --project-name \"$compose_project\" --project-directory \"$source_dir/infra\" --env-file \"$root/.env\" -f \"$source_dir/infra/docker-compose.prod.yml\" -f \"$source_dir/infra/docker-compose.cloudflare.yml\" -f \"$root/source-network.override.yml\"; }",
    "compose() { if [[ \"$1\" == ps ]]; then return 0; fi; if [[ \"$1\" == exec ]]; then shift; [[ \"$1\" == -T ]] && shift; [[ \"$1\" == postgres ]] || return 90; shift; docker exec --interactive \"$source_container\" \"$@\"; return; fi; local -a args=(); mapfile -d \"\" -t args < <(compose_args); docker compose \"${args[@]}\" \"$@\"; }",
    backupEncryption,
    roleFunctions,
    guardFunctions,
    migrationFunctions,
    preparedFunctions,
    migrationStatusFunction,
    'backup_name="$prepared_recovery_backup_name"',
    "backup_hash=$(sha256sum -- \"$backup_dir/$backup_name\" | awk '{print $1}')",
    '[[ -f "$maintenance_path" && ! -L "$maintenance_path" ]] || fail "Synthetic maintenance marker is missing."',
    "snapshot_identity=$(identity_snapshot)",
    'snapshot_recovery=$(recovery_snapshot "" before_migrations)',
    'write_migration_guard PREPARED "$snapshot_identity" "$snapshot_recovery"',
    "read_migration_guard",
    '[[ "$migration_guard_phase" == PREPARED ]] || fail "Synthetic checkpoint was not PREPARED before recovery."',
    "recover_prepared_migration",
    "assert_migration_guard_verified",
    "assert_prepared_recovery_verified",
    "read_migration_guard",
    '[[ "$migration_guard_phase" == VERIFIED && "$migration_guard_revision" == "$revision" ]] || fail "Synthetic checkpoint did not reach VERIFIED."',
    '[[ -f "$maintenance_path" && ! -L "$maintenance_path" ]] || fail "Recovery cleared the synthetic maintenance marker."',
    '[[ -f "$backup_dir/$backup_name" && ! -L "$backup_dir/$backup_name" ]] || fail "Recovery removed the synthetic original backup."',
    'printf "%s\\n" "PASS synthetic PostgreSQL restore; PREPARED -> VERIFIED; migration, schema, role, account, recovery, backup, and maintenance invariants."',
  ].join("\n");
}

test("disposable prepared-recovery shell harness parses", { skip: process.platform !== "linux" ? "requires Bash" : false }, () => {
  const harness = shellHarness();
  assert.match(harness, /^backup_key_dir="\$VIRKI_FIXTURE_BACKUP_KEY_DIR"$/mu,
    "the shell fixture must provide the isolated backup-key custody directory");
  assert.match(harness, /^backup_key_path="\$backup_key_dir\/synthetic-backup\.key"$/mu,
    "the shell fixture key path must be rooted in its isolated custody directory");
  assert.match(harness, /^prepared_resume_pending_path="\$root\/.virki-prepared-resume-pending"$/mu,
    "the shell fixture must define the pinned Tunnel retry marker within its disposable root");
  for (const helper of ["clone_query", "clone_migration_query", "current_migration_names", "migration_sql_name_list"]) {
    assert.match(harness, new RegExp("^" + helper + "\\(\\) \\{$", "mu"),
      "the shell fixture must include the direct migration dependency " + helper);
  }
  const result = spawnSync("bash", ["-n"], { input: harness, encoding: "utf8", timeout: 5_000 });
  assert.equal(result.error, undefined, "Bash syntax check could not start");
  assert.equal(result.status, 0, "disposable prepared-recovery shell harness has invalid syntax");
});

test("synthetic recovery failure excerpts redact generated passwords and database URLs", () => {
  const credentials = { bootstrap: "fixture-bootstrap-password", signer: "fixture-signing-secret" };
  const migrationPassword = ["fixture", "migrator", "password"].join("-");
  const environment = { MIGRATION_DATABASE_URL: "postgresql://virki_migrator:" + migrationPassword + "@postgres:5432/virki" };
  const value = [
    "POSTGRES_PASSWORD=" + credentials.bootstrap,
    "VIRKI_CSRF_SIGNING_KEY=" + credentials.signer,
    environment.MIGRATION_DATABASE_URL,
  ].join("\n");
  const result = redactFixtureOutput(value, credentials, environment);
  assert.doesNotMatch(result, /fixture-bootstrap-password|fixture-signing-secret/u);
  assert.doesNotMatch(result, new RegExp(migrationPassword));
  assert.match(result, /\[redacted\]/u);
});

test("prepared recovery fixture removes scratch when directory setup fails", () => {
  const parent = mkdtempSync(path.join(os.tmpdir(), "virki-prepared-recovery-setup-parent-"));
  let createdDirectories = 0;
  try {
    assert.throws(() => createPreparedRecoveryScratch("setup-failure", {
      base: parent,
      createDirectory(directory, options) {
        createdDirectories += 1;
        if (createdDirectories === 2) throw new Error("synthetic scratch setup failure");
        return mkdirSync(directory, options);
      },
    }), /synthetic scratch setup failure/u);
    assert.equal(createdDirectories, 2);
    assert.deepEqual(readdirSync(parent), [], "temporary root must be removed after setup failure");
  } finally {
    rmSync(parent, { recursive: true, force: true });
  }
});

test("prepared recovery fixture preserves the setup failure when scratch cleanup also fails", () => {
  const parent = mkdtempSync(path.join(os.tmpdir(), "virki-prepared-recovery-cleanup-parent-"));
  const setupFailure = new Error("synthetic scratch setup failure");
  const cleanupFailure = new Error("synthetic scratch cleanup failure");
  let createdDirectories = 0;
  try {
    assert.throws(() => createPreparedRecoveryScratch("setup-cleanup-failure", {
      base: parent,
      createDirectory(directory, options) {
        createdDirectories += 1;
        if (createdDirectories === 2) throw setupFailure;
        return mkdirSync(directory, options);
      },
      removeDirectory() {
        throw cleanupFailure;
      },
    }), (error) => {
      assert.ok(error instanceof AggregateError);
      assert.equal(error.cause, setupFailure);
      assert.deepEqual(error.errors, [setupFailure, cleanupFailure]);
      return true;
    });
    assert.equal(createdDirectories, 2);
    assert.deepEqual(readdirSync(parent).length, 1, "failed cleanup must leave only the task-owned fixture root");
  } finally {
    rmSync(parent, { recursive: true, force: true });
  }
});

test("synthetic existing installation restores backup and promotes PREPARED to VERIFIED on real PostgreSQL", {
  skip: authorizedRunner ? false : "requires explicit GitHub-hosted PR PostgreSQL rehearsal opt-in",
}, async () => {
  const acceptedSource = process.env.VIRKI_PREPARED_ACCEPTED_SOURCE;
  assert.ok(acceptedSource && path.isAbsolute(acceptedSource), "accepted release checkout path is missing");
  const acceptedRevision = productionScript.match(/readonly prepared_recovery_revision='([a-f0-9]{40})'/u)?.[1];
  const acceptedBackupName = "virki-20000101-000000-deadbe.dump.enc";
  assert.ok(acceptedRevision, "pinned prepared recovery revision is missing");
  const checkedOutRevision = requireCommand("accepted release revision check",
    run("git", ["-C", acceptedSource, "rev-parse", "HEAD"])).trim();
  assert.equal(checkedOutRevision, acceptedRevision, "migrator source must be the exact accepted release revision");
  for (const envFile of [".env.oidc", ".env.oidc-data"]) {
    assert.equal(existsSync(path.join(acceptedSource, envFile)), false, "accepted checkout contains an unexpected protected environment file");
  }
  const memoryMiB = availableMemoryMiB();
  console.log("RAM available before disposable recovery rehearsal: " + memoryMiB + " MiB");
  assert.ok(memoryMiB >= 2048, "runner has less than 2048 MiB free before the disposable recovery rehearsal");
  const dockerInfo = requireCommand("local Docker engine check",
    docker(["info", "--format", "{{.OSType}}|{{.OperatingSystem}}"])).trim();
  assert.match(dockerInfo, /^linux\|/u, "authorized local Linux Docker engine required");

  const owner = randomBytes(12).toString("hex");
  const isolationId = randomBytes(12).toString("hex");
  const projectName = "virki-prepared-" + owner;
  const sourceNetwork = projectName + "-default";
  const sourceContainer = projectName + "-postgres";
  const migratorImage = "virki-prepared-recovery-migrator:" + owner;
  const previousDockerConfig = process.env.VIRKI_PREPARED_DOCKER_CONFIG;
  let temporaryRoot;
  let dockerConfig;
  let backups;
  const createdEnvFiles = [];
  let backupKeyDirectory;
  let imageBuildAttempted = false;
  let fixtureFailure;
  const randomHex = () => randomBytes(32).toString("hex");
  const credentials = {
    bootstrap: randomHex(),
    runtime: randomHex(),
    migrator: randomHex(),
    auditMaintenance: randomHex(),
    emailWorker: randomHex(),
    rateLimit: randomHex(),
    auditHash: randomHex(),
    csrf: randomHex(),
    totp: randomHex(),
    outbox: randomHex(),
    emailWorkerVerifier: "SCRAM-SHA-256$4096:" + randomBytes(16).toString("base64") + "$" +
      randomBytes(32).toString("base64") + ":" + randomBytes(32).toString("base64"),
  };

  try {
    ({ temporaryRoot, dockerConfig, backups } = createPreparedRecoveryScratch(owner));
    process.env.VIRKI_PREPARED_DOCKER_CONFIG = dockerConfig;
    backupKeyDirectory = mkdtempSync(path.join(process.env.RUNNER_TEMP ?? os.tmpdir(), "virki-prepared-backup-key-" + owner + "-"));
    chmodSync(backupKeyDirectory, 0o700);
    assert.ok(!backupKeyDirectory.startsWith(temporaryRoot + path.sep), "synthetic backup key custody must be outside the fixture state root");
    for (const envFile of [".env.oidc", ".env.oidc-data"]) {
      const filePath = path.join(acceptedSource, envFile);
      writePrivateFile(filePath, "");
      createdEnvFiles.push(filePath);
    }
    const environment = syntheticEnvironment(temporaryRoot, migratorImage, credentials);
    writePrivateFile(path.join(temporaryRoot, "source-network.override.yml"),
      "networks:\n  default:\n    external: true\n    name: " + sourceNetwork + "\n");

    const existingImage = docker(["image", "inspect", "--format", "{{.Id}}", migratorImage]);
    if (existingImage.status === 0) throw new Error("unique task-owned migrator image tag already exists.");
    if (existingImage.error || existingImage.status !== 1 || !/No such image/u.test(existingImage.stderr)) {
      throw new Error("task-owned migrator image preflight could not be confirmed.");
    }
    imageBuildAttempted = true;
    const imageBuild = docker([
      "build", "--pull=false", "--build-arg", "VIRKI_BUILD_REVISION=" + acceptedRevision,
      "--build-arg", "VIRKI_PUBLIC_SITE_HOSTNAME=www.example.test",
      "--build-arg", "VIRKI_PORTAL_HOSTNAME=portal.example.test",
      "--build-arg", "VIRKI_HUB_HOSTNAME=hub.example.test",
      "--target", "migrator", "--tag", migratorImage,
      "--file", path.join(acceptedSource, "infra", "Dockerfile.prod"), acceptedSource,
    ], { timeout: 15 * 60 * 1000 });
    requireCommand("accepted release migrator image build", imageBuild);
    const imageRevision = requireCommand("accepted migrator image revision check", docker([
      "image", "inspect", "--format", '{{index .Config.Labels "org.opencontainers.image.revision"}}', migratorImage,
    ])).trim();
    assert.equal(imageRevision, acceptedRevision, "built migrator image does not match the pinned accepted release");

    requireCommand("synthetic source network create", docker([
      "network", "create", "--internal", "--label", ownerLabel + "=" + owner, sourceNetwork,
    ]));
    const roleScript = path.join(acceptedSource, "infra", "postgres-init", "10-virki-database-roles.sh");
    assert.ok(existsSync(roleScript), "accepted release database role initializer is missing");
    const postgresRun = docker([
      "run", "--pull=never", "--detach", "--name", sourceContainer,
      "--label", ownerLabel + "=" + owner,
      "--user", "70:70",
      "--network", sourceNetwork, "--network-alias", "postgres",
      "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=128", "--memory=1024m",
      "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=128m,uid=70,gid=70,mode=1777",
      "--tmpfs", "/var/run/postgresql:rw,nosuid,nodev,size=16m,uid=70,gid=70,mode=775",
      "--tmpfs", "/var/lib/postgresql/data:rw,noexec,nosuid,nodev,size=768m,uid=70,gid=70,mode=700",
      "--mount", "type=bind,src=" + roleScript + ",dst=/docker-entrypoint-initdb.d/10-virki-database-roles.sh,readonly",
      "--env", "PGDATA=/var/lib/postgresql/data/pgdata",
      "--env", "POSTGRES_DB=virki", "--env", "POSTGRES_USER=virki_bootstrap",
      "--env", "POSTGRES_PASSWORD=" + credentials.bootstrap,
      "--env", "VIRKI_RUNTIME_DB_PASSWORD=" + credentials.runtime,
      "--env", "VIRKI_MIGRATOR_DB_PASSWORD=" + credentials.migrator,
      "--env", "VIRKI_AUDIT_MAINTENANCE_DB_PASSWORD=" + credentials.auditMaintenance,
      "--env", "VIRKI_EMAIL_WORKER_DB_PASSWORD=" + credentials.emailWorker,
      "--env", "VIRKI_EMAIL_WORKER_DB_SCRAM_VERIFIER=" + credentials.emailWorkerVerifier,
      "--health-cmd", "pg_isready -h 127.0.0.1 -U virki_bootstrap -d virki",
      "--health-interval", "1s", "--health-timeout", "3s", "--health-retries", "60",
      postgresImage,
    ]);
    const sourceId = requireCommand("synthetic source PostgreSQL start", postgresRun).trim();
    assert.match(sourceId, /^[a-f0-9]{64}$/u, "invalid source PostgreSQL container ID");
    const inspectedSource = requireCommand("synthetic source PostgreSQL identity check", docker([
      "inspect", "--format", '{{.Id}}|{{index .Config.Labels "virki.prepared-recovery.owner"}}', sourceId,
    ])).trim().split("|");
    assert.equal(inspectedSource[0], sourceId, "source PostgreSQL container identity changed");
    assert.equal(inspectedSource[1], owner, "source PostgreSQL owner label changed");

    let healthy = false;
    let healthStatus = "unavailable";
    for (let attempt = 0; attempt < 60; attempt += 1) {
      const status = docker(["inspect", "--format", "{{.State.Health.Status}}", sourceId]);
      if (status.status === 0) {
        healthStatus = status.stdout.trim() || "empty";
        if (healthStatus === "healthy") {
          healthy = true;
          break;
        }
      } else {
        healthStatus = "inspect failed (" + (status.status ?? status.error?.code ?? "unknown") + ")";
      }
      await new Promise((resolve) => setTimeout(resolve, 1000));
    }
    if (!healthy) {
      const state = docker(["inspect", "--format", "{{json .State}}", sourceId]);
      const startupLogs = docker(["logs", "--tail", "60", sourceId]);
      const stateText = state.status === 0 ? state.stdout.trim() : state.stderr.trim();
      const logText = [startupLogs.stdout, startupLogs.stderr]
        .map((stream) => stream.trim()).filter(Boolean).join("\n");
      const diagnostic = redactFixtureOutput([
        "health=" + healthStatus,
        "state=" + stateText,
        "startup logs=" + logText,
      ].join("\n"), credentials, environment).slice(0, 5000);
      assert.equal(healthy, true, "synthetic source PostgreSQL did not become healthy:\n" + diagnostic);
    }

    const sourceMigration = docker([
      "run", "--rm", "--pull=never", "--network", sourceNetwork,
      "--label", ownerLabel + "=" + owner,
      "--env", "MIGRATION_DATABASE_URL=" + environment.MIGRATION_DATABASE_URL,
      "--env", "AUDIT_LOG_RETENTION_DAYS=180", migratorImage,
    ]);
    requireCommand("accepted release migration deploy on synthetic installation", sourceMigration);

    const seed = [
      'INSERT INTO "User" ("id","email","emailNormalized","displayName","passwordHash","role","accountStatus","createdAt","updatedAt") VALUES',
      "('prepared-fixture-admin','admin@fixture.invalid','admin@fixture.invalid','Synthetic admin','synthetic-admin-hash','ADMIN','ACTIVE',now(),now()),",
      "('prepared-fixture-user','user@fixture.invalid','user@fixture.invalid','Synthetic user','synthetic-user-hash','USER','ACTIVE',now(),now());",
    ].join("\n");
    requireCommand("synthetic account seed", docker([
      "exec", "--interactive", "--user", "postgres", "--env", "PGPASSWORD=" + credentials.bootstrap,
      sourceId, "psql", "--no-psqlrc", "--no-password", "--host", "127.0.0.1", "--username", "virki_bootstrap",
      "--dbname", "virki", "--set", "ON_ERROR_STOP=1",
    ], { input: seed }));

    const pgDump = requireCommand("synthetic existing-install pg_dump", docker([
      "exec", "--user", "postgres", "--env", "PGPASSWORD=" + credentials.bootstrap,
      sourceId, "pg_dump", "--host", "127.0.0.1", "--username", "virki_bootstrap", "--dbname", "virki",
      "--format=custom", "--no-owner", "--no-privileges",
    ], { binary: true }));
    const encryptionKey = randomBytes(32);
    const keyPath = path.join(backupKeyDirectory, "synthetic-backup.key");
    writePrivateFile(keyPath, encryptionKey);
    const encrypted = run(process.execPath, [path.join(acceptedSource, "scripts", "backup-encryption.mjs"), "encrypt", keyPath], {
      input: pgDump, binary: true, timeout: 120_000,
    });
    encryptionKey.fill(0);
    pgDump.fill(0);
    const encryptedBytes = requireCommand("synthetic backup encryption", encrypted);
    assert.ok(encryptedBytes.byteLength > 0, "synthetic encrypted backup is empty");
    const backupPath = path.join(backups, acceptedBackupName);
    writePrivateFile(backupPath, encryptedBytes);
    const backupHash = createHash("sha256").update(encryptedBytes).digest("hex");
    encryptedBytes.fill(0);
    writePrivateFile(path.join(temporaryRoot, ".virki-migration-verification"),
      "revision=" + acceptedRevision + "\nbackup_name=" + acceptedBackupName + "\nbackup_sha256=" + backupHash +
      "\nverified_at=" + new Date().toISOString() + "\n");
    writePrivateFile(path.join(temporaryRoot, ".virki-maintenance"), "revision=" + acceptedRevision + "\n");

    const recovery = run("bash", ["-s"], {
      cwd: repositoryRoot,
      input: shellHarness(),
      timeout: 15 * 60 * 1000,
      env: {
        VIRKI_FIXTURE_ROOT: temporaryRoot,
        VIRKI_FIXTURE_BACKUP_KEY_DIR: backupKeyDirectory,
        VIRKI_PREPARED_ACCEPTED_SOURCE: acceptedSource,
        VIRKI_PREPARED_REVISION: acceptedRevision,
        VIRKI_PREPARED_BACKUP_NAME: acceptedBackupName,
        VIRKI_FIXTURE_SOURCE_CONTAINER: sourceContainer,
        VIRKI_FIXTURE_COMPOSE_PROJECT: projectName,
        VIRKI_FIXTURE_ISOLATION_ID: isolationId,
        VIRKI_FIXTURE_BOOTSTRAP_PASSWORD: credentials.bootstrap,
        VIRKI_FIXTURE_RUNTIME_PASSWORD: credentials.runtime,
        VIRKI_FIXTURE_MIGRATOR_PASSWORD: credentials.migrator,
        VIRKI_FIXTURE_AUDIT_PASSWORD: credentials.auditMaintenance,
      },
    });
    if (recovery.error) throw new Error("actual prepared recovery execution failed (" + (recovery.error.code ?? "unknown") + ").");
    const recoveryOutput = redactFixtureOutput(
      [recovery.stdout, recovery.stderr].filter(Boolean).join("\n"), credentials, environment,
    ).slice(-5000);
    assert.equal(recovery.status, 0,
      "actual prepared recovery exited " + (recovery.status ?? "unavailable") + "; sanitized output:\n" + (recoveryOutput || "[empty]"));
    const sanitizedOutputDetail = "; sanitized output:\n" + (recoveryOutput || "[empty]");
    assert.match(recoveryOutput, /Isolated restore matches production\./u,
      "actual recovery did not report the synthetic PostgreSQL restore match" + sanitizedOutputDetail);
    assert.match(recoveryOutput, /Checkpoint VERIFIED\. Maintenance stays active and no service was started\./u,
      "actual recovery did not report VERIFIED while maintenance stayed active" + sanitizedOutputDetail);

    cleanupOwnedResources("containers", cloneLabel, isolationId);
    cleanupOwnedResources("networks", cloneLabel, isolationId);
    cleanupOwnedResources("volumes", cloneLabel, isolationId);
    console.log("PASS recovery clone, internal network, and PostgreSQL volume were removed by the operation label.");
    console.log("PASS accepted-release migrator restored the synthetic backup and production recovery functions promoted PREPARED to VERIFIED.");
  } catch (error) {
    fixtureFailure = error;
  }
  const cleanupFailures = [];
  for (const resource of ["containers", "networks"]) {
    try {
      cleanupOwnedResources(resource, ownerLabel, owner);
    } catch {
      cleanupFailures.push("task-owned source " + resource + " cleanup failed");
    }
  }
  for (const resource of ["containers", "networks", "volumes"]) {
    try {
      cleanupOwnedResources(resource, cloneLabel, isolationId);
    } catch {
      cleanupFailures.push("task-owned recovery " + resource + " cleanup failed");
    }
  }
  if (imageBuildAttempted) {
    try {
      const image = docker(["image", "inspect", "--format", "{{.Id}}", migratorImage]);
      if (image.status === 0) requireCommand("task-owned migrator image cleanup", docker(["image", "rm", migratorImage]));
      else if (image.error || image.status !== 1 || !/No such image/u.test(image.stderr)) {
        throw new Error("image cleanup status could not be confirmed");
      }
    } catch {
      cleanupFailures.push("task-owned migrator image cleanup failed");
    }
  }
  for (const envFile of createdEnvFiles) {
    try {
      rmSync(envFile, { force: false });
    } catch {
      cleanupFailures.push("task-owned synthetic Compose environment cleanup failed");
    }
  }
  if (backupKeyDirectory) {
    try {
      rmSync(backupKeyDirectory, { recursive: true, force: false });
      assert.equal(existsSync(backupKeyDirectory), false, "task-owned backup key custody directory remains after cleanup");
    } catch {
      cleanupFailures.push("task-owned backup key custody cleanup failed");
    }
  }
  if (temporaryRoot) {
    try {
      rmSync(temporaryRoot, { recursive: true, force: false });
    } catch {
      cleanupFailures.push("task-owned temporary fixture cleanup failed");
    }
  }
  if (previousDockerConfig === undefined) delete process.env.VIRKI_PREPARED_DOCKER_CONFIG;
  else process.env.VIRKI_PREPARED_DOCKER_CONFIG = previousDockerConfig;
  if (fixtureFailure || cleanupFailures.length) {
    const failureText = fixtureFailure instanceof Error ? fixtureFailure.message : "unknown rehearsal failure";
    throw new Error([failureText, ...cleanupFailures].join("; "));
  }
});
