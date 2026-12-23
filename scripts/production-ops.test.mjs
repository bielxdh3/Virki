import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, readdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import "./production-migration-guard.test.mjs";
import { fileURLToPath } from "node:url";
import { deployProduction } from "./deploy-production.mjs";
import { isValidProductionConfig } from "./lib/production-config.mjs";
import { addCleanupDiagnostic, createDeployDiagnostic, formatDeployFailure, MAX_PRODUCTION_DIAGNOSTIC_BYTES } from "./lib/production-diagnostics.mjs";
import { DOCKER_SCRIPT, runAcceptedProductionPreflight, runProductionPreflight } from "./production-preflight.mjs";

const revision = "0123456789abcdef0123456789abcdef01234567";
const linuxKernelRelease = process.platform === "linux"
  ? readFileSync("/proc/sys/kernel/osrelease", "utf8").toLowerCase()
  : "";
const makeEvidence = (data = provenanceFixture, type = "file") => {
  const directory = mkdtempSync(path.join(os.tmpdir(), "virki-test-image-evidence-"));
  const contents = path.join(directory, "contents");
  mkdirSync(contents);
  const file = path.join(contents, "virki-production-images.manifest");
  if (type === "directory") mkdirSync(file);
  else if (type === "symlink") symlinkSync(secretScannerPath, file);
  else writeFileSync(file, data);
  return { directory, contents, file };
};

const provenanceFixture = `revision=${revision}\nrun_id=54321\nplatform=linux/amd64\nruntime_digest=sha256:${"a".repeat(64)}\nmigrator_digest=sha256:${"b".repeat(64)}\n`;
const nativeLinuxHostSkip = process.platform !== "linux"
  ? "Requires a Linux shell."
  : /microsoft|wsl/u.test(linuxKernelRelease)
    ? "Production host checks reject WSL kernels; native Linux is required."
    : false;
const config = {
  sshAlias: "test-production",
  host: "production.example.invalid",
  port: "2222",
  root: "/srv/virki",
  protectedContainerNames: ["fixture-protected-a", "fixture-protected-b"],
};
const preflightScript = readFileSync(new URL("./production-preflight.mjs", import.meta.url), "utf8");
const serverScript = readFileSync(new URL("./production-server.sh", import.meta.url), "utf8");
const migrationRunnerSource = readFileSync(new URL("../packages/database/scripts/prisma-migrate.mjs", import.meta.url), "utf8");
const migrationRunnerPath = fileURLToPath(new URL("../packages/database/scripts/prisma-migrate.mjs", import.meta.url));
const deploymentScript = readFileSync(new URL("./deploy-production.mjs", import.meta.url), "utf8");
const backupRestoreScript = readFileSync(new URL("./backup-restore-validation.mjs", import.meta.url), "utf8");
const secretScannerPath = fileURLToPath(new URL("./secret-scan.mjs", import.meta.url));
const secretScannerSource = readFileSync(secretScannerPath, "utf8");
const isSecretScanCommand = (command, args) => command === process.execPath && path.basename(args[0] ?? "") === "secret-scan.mjs" && args[1] === "--revision";

test("native Linux preflight requires eight stable probes, the marker, and Docker", async () => {
  let remoteCalls = 0;
  const result = await runProductionPreflight({
    config,
    sleep: async () => {},
    execute: (command, args, options) => {
      assert.equal(command, "ssh");
      if (args[0] === "-G") {
        return { status: 0, stdout: `user deploy\nhostname ${config.host}\nport ${config.port}\n` };
      }
      remoteCalls += 1;
      assert.ok(args.at(-1).startsWith("bash -s -- "));
      if (remoteCalls <= 8) {
        assert.ok(options.input.includes("protocol=2"));
        assert.ok(options.input.includes("*microsoft*"));
        return { status: 0, stdout: "VIRKI_PROBE_ID=host\nVIRKI_PROBE_WD=/srv/virki\nVIRKI_PROBE_PLATFORM=linux-native\nVIRKI_PROBE_MARKER=valid\n" };
      }
      return { status: 0, stdout: "VIRKI_DOCKER_VERSION=29\nVIRKI_DOCKER_INFO=29\nVIRKI_COMPOSE_VERSION=2\nVIRKI_PLATFORM=linux/amd64\nVIRKI_FLOCK=available\nVIRKI_DISK_FREE_GB=100\nVIRKI_PROTECTED_CONTAINERS=verified\n" };
    },
  });

  assert.equal(result.status, 0);
  assert.equal(result.platform, "linux/amd64");
  assert.equal(remoteCalls, 9);
  assert.ok(result.lines.some((line) => line.includes("8/8")));
  assert.ok(result.lines.every((line) => !line.includes(config.host)));
  assert.equal(isValidProductionConfig({ ...config, root: "C:\\Virki" }), false);
});

test("Docker preflight verifies configured protected names and fails closed when one is absent", () => {
  const temporaryDirectory = mkdtempSync(path.join(os.tmpdir(), "virki-docker-preflight-"));
  const binDirectory = path.join(temporaryDirectory, "bin");
  const root = path.join(temporaryDirectory, "root");
  const protectedContainerNames = ["fixture-protected-a", "fixture-protected-b"];
  const bash = process.platform === "win32" ? "C:\\Program Files\\Git\\bin\\bash.exe" : "bash";
  try {
    mkdirSync(binDirectory);
    mkdirSync(root);
    for (const command of ["df", "flock"]) {
      const file = path.join(binDirectory, command);
      const body = command === "df"
        ? "#!/bin/sh\nprintf 'Filesystem 1024-blocks Used Available Capacity Mounted on\\nfixture 1024000 0 1024000 0%% /tmp\\n'\n"
        : "#!/bin/sh\nexit 0\n";
      writeFileSync(file, body);
      chmodSync(file, 0o700);
    }
    const docker = path.join(binDirectory, "docker");
    writeFileSync(docker, `#!/bin/sh
if [ "$1" = version ]; then printf '29.8.1\\n'; exit 0; fi
if [ "$1" = compose ]; then printf '5.5.1\\n'; exit 0; fi
if [ "$1" = info ]; then
  case "$3" in
    '{{.ServerVersion}}') printf '29.8.1\\n' ;;
    '{{.OSType}}') printf 'linux\\n' ;;
    '{{.Architecture}}') printf 'x86_64\\n' ;;
    *) exit 2 ;;
  esac
  exit 0
fi
if [ "$1" = ps ]; then printf '%s\\n' "$FIXTURE_CONTAINER_NAMES"; exit 0; fi
exit 2
`);
    chmodSync(docker, 0o700);

    const run = (names) => spawnSync(bash, ["-s", "--", "docker", root, ...protectedContainerNames], {
      encoding: "utf8",
      input: DOCKER_SCRIPT,
      env: { ...process.env, PATH: `${binDirectory}${path.delimiter}${process.env.PATH ?? ""}`,
        FIXTURE_CONTAINER_NAMES: names.join("\n") },
    });

    const positive = run(protectedContainerNames);
    assert.equal(positive.status, 0, positive.stderr);
    assert.match(positive.stdout, /VIRKI_PROTECTED_CONTAINERS=verified/u);
    assert.doesNotMatch(positive.stdout, /fixture-protected-/u, "preflight does not disclose protected resource names");

    const negative = run([protectedContainerNames[0]]);
    assert.notEqual(negative.status, 0);
    assert.doesNotMatch(negative.stdout, /VIRKI_PROTECTED_CONTAINERS=verified/u);
  } finally {
    rmSync(temporaryDirectory, { recursive: true, force: true });
  }
});

test("standalone preflight binds host contact to the exact accepted source gate", async () => {
  const calls = [];
  const result = await runAcceptedProductionPreflight({
    config,
    sourceExecute: () => ({ status: 0, stdout: "" }),
    inspectSource: ({ repositoryRoot }) => {
      calls.push("source");
      assert.equal(path.isAbsolute(repositoryRoot), true);
      assert.equal(existsSync(path.join(repositoryRoot, "package.json")), true);
      return { branch: "main", revision };
    },
    verifyCi: ({ revision: observed }) => {
      calls.push("gate:" + observed);
      return { ok: true, lines: ["exact static-analysis gate passed"] };
    },
    preflight: async ({ config: observed }) => {
      calls.push("preflight");
      assert.deepEqual(observed, config);
      return { status: 0, lines: ["native host checks passed"] };
    }
  });
  assert.deepEqual(calls, ["source", "gate:" + revision, "preflight"]);
  assert.equal(result.status, 0);
  assert.deepEqual(result.lines, ["exact static-analysis gate passed", "native host checks passed"]);
});

test("standalone preflight blocks before SSH when exact-SHA release evidence is unavailable", async () => {
  let preflightCalls = 0;
  const result = await runAcceptedProductionPreflight({
    config,
    inspectSource: () => ({ branch: "main", revision }),
    verifyCi: () => ({ ok: false, lines: ["exact-SHA SARIF evidence unavailable"] }),
    preflight: async () => {
      preflightCalls += 1;
      return { status: 0, lines: [] };
    }
  });
  assert.equal(result.status, 1);
  assert.deepEqual(result.lines, ["exact-SHA SARIF evidence unavailable"]);
  assert.equal(preflightCalls, 0);
});

test("preflight stops at a missing native host marker without trying Docker", async () => {
  let remoteCalls = 0;
  const result = await runProductionPreflight({
    config,
    sleep: async () => {},
    execute: (command, args) => {
      if (args[0] === "-G") return { status: 0, stdout: `user deploy\nhostname ${config.host}\nport ${config.port}\n` };
      remoteCalls += 1;
      return { status: 1, stdout: "VIRKI_PROBE_FAILURE=MARKER_METADATA_INVALID\n" };
    },
  });
  assert.equal(result.status, 1);
  assert.equal(remoteCalls, 1);
  assert.ok(result.lines[0].includes("production host marker is missing or has unsafe metadata"));
});

test("preflight reports a sanitized remote host-check category", async () => {
  const result = await runProductionPreflight({
    config,
    sleep: async () => {},
    execute: (command, args) => {
      if (args[0] === "-G") return { status: 0, stdout: `user deploy\nhostname ${config.host}\nport ${config.port}\n` };
      return {
        status: 1,
        stdout: "VIRKI_PROBE_FAILURE=PROTECTED_ENV_METADATA_INVALID:.env\n",
        stderr: "private-value=must-not-be-returned",
      };
    },
  });

  assert.equal(result.status, 1);
  assert.deepEqual(result.lines, ["SSH preflight failed on probe 1; protected production environment file .env has unsafe ownership or permissions."]);
  assert.doesNotMatch(result.lines.join(" "), /private-value|must-not-be-returned/u);
});

test("preflight reports unsafe optional Google OIDC metadata without exposing values", async () => {
  let remoteCalls = 0;
  const result = await runProductionPreflight({
    config,
    sleep: async () => {},
    execute: (command, args) => {
      if (args[0] === "-G") return { status: 0, stdout: `user deploy\nhostname ${config.host}\nport ${config.port}\n` };
      remoteCalls += 1;
      return { status: 1, stdout: "VIRKI_PROBE_FAILURE=GOOGLE_OIDC_FILE_METADATA_INVALID\n", stderr: "secret=must-not-be-returned" };
    },
  });

  assert.equal(result.status, 1);
  assert.equal(remoteCalls, 1);
  assert.deepEqual(result.lines, ["SSH preflight failed on probe 1; Remote production Google OIDC environment file has unsafe ownership or permissions."]);
  assert.doesNotMatch(result.lines.join(" "), /secret|must-not-be-returned/u);
});

test("preflight treats inherited remote category names as unknown", async () => {
  const result = await runProductionPreflight({
    config,
    sleep: async () => {},
    execute: (command, args) => {
      if (args[0] === "-G") return { status: 0, stdout: `user deploy\nhostname ${config.host}\nport ${config.port}\n` };
      return { status: 1, stdout: "VIRKI_PROBE_FAILURE=toString\n", stderr: "" };
    },
  });

  assert.equal(result.status, 1);
  assert.deepEqual(result.lines, ["SSH preflight failed on probe 1; SSH transport or remote probe did not return a verifiable result."]);
});

test("preflight identifies strict host-key rejection without returning SSH diagnostics", async () => {
  const result = await runProductionPreflight({
    config,
    sleep: async () => {},
    execute: (command, args) => {
      if (args[0] === "-G") return { status: 0, stdout: `user deploy\nhostname ${config.host}\nport ${config.port}\n` };
      return { status: 255, stdout: "", stderr: "Host key verification failed. private-value=must-not-be-returned" };
    },
  });

  assert.equal(result.status, 1);
  assert.deepEqual(result.lines, ["SSH preflight failed on probe 1; strict host-key verification rejected the SSH target."]);
  assert.doesNotMatch(result.lines.join(" "), /private-value|must-not-be-returned/u);
});

test("native shell probe emits the sanitized protected environment metadata category", { skip: nativeLinuxHostSkip }, async () => {
  const temporaryDirectory = mkdtempSync(path.join(os.tmpdir(), "virki-native-probe-"));
  const root = path.join(temporaryDirectory, "root");
  try {
    mkdirSync(root, { mode: 0o700 });
    for (const name of [".deploy-tmp", "releases", "backups"]) mkdirSync(path.join(root, name), { mode: 0o700 });
    const hostname = spawnSync("hostname", ["-s"], { encoding: "utf8" }).stdout.trim();
    const marker = path.join(root, ".virki-production-host");
    writeFileSync(marker, `role=production\nprotocol=2\nhostname=${hostname}\npath=${root}\n`, { mode: 0o600 });
    chmodSync(marker, 0o600);
    for (const name of [".env", ".env.oidc", ".env.oidc-data", ".ghcr-read-token"]) {
      const file = path.join(root, name);
      writeFileSync(file, "placeholder=must-not-be-returned\n", { mode: 0o600 });
      chmodSync(file, 0o600);
    }
    const googleEnv = path.join(root, ".env.google-oidc");
    writeFileSync(googleEnv, "placeholder=must-not-be-returned\n", { mode: 0o644 });
    chmodSync(googleEnv, 0o644);

    const runProbe = () => runProductionPreflight({
      config: { ...config, root },
      sleep: async () => {},
      execute: (command, args, options = {}) => {
        if (args[0] === "-G") return { status: 0, stdout: `user deploy\nhostname ${config.host}\nport ${config.port}\n` };
        const probe = spawnSync("bash", ["-s", "--", "probe", root], { encoding: "utf8", input: options.input });
        return { status: Number.isInteger(probe.status) ? probe.status : 1, stdout: probe.stdout ?? "", stderr: probe.stderr ?? "" };
      },
    });

    const unsafeGoogleMetadata = await runProbe();
    assert.equal(unsafeGoogleMetadata.status, 1);
    assert.deepEqual(unsafeGoogleMetadata.lines, ["SSH preflight failed on probe 1; Remote production Google OIDC environment file has unsafe ownership or permissions."]);
    assert.doesNotMatch(unsafeGoogleMetadata.lines.join(" "), /placeholder|must-not-be-returned/u);

    rmSync(googleEnv);
    chmodSync(path.join(root, ".env.oidc-data"), 0o644);
    const unsafeMetadata = await runProbe();
    assert.equal(unsafeMetadata.status, 1);
    assert.deepEqual(unsafeMetadata.lines, ["SSH preflight failed on probe 1; protected production environment file .env.oidc-data has unsafe ownership or permissions."]);
    assert.doesNotMatch(unsafeMetadata.lines.join(" "), /placeholder|must-not-be-returned/u);

    rmSync(path.join(root, ".env.oidc-data"));
    const missingFile = await runProbe();
    assert.equal(missingFile.status, 1);
    assert.deepEqual(missingFile.lines, ["SSH preflight failed on probe 1; protected production environment file .env.oidc-data is missing or is not a regular file."]);
    assert.doesNotMatch(missingFile.lines.join(" "), /placeholder|must-not-be-returned/u);
  } finally {
    rmSync(temporaryDirectory, { recursive: true, force: true });
  }
});

test("preflight fails closed when the host cannot serialize state-changing operations", async () => {
  let remoteCalls = 0;
  const result = await runProductionPreflight({
    config,
    sleep: async () => {},
    execute: (command, args) => {
      if (args[0] === "-G") return { status: 0, stdout: `user deploy\nhostname ${config.host}\nport ${config.port}\n` };
      remoteCalls += 1;
      if (remoteCalls <= 8) {
        return { status: 0, stdout: "VIRKI_PROBE_ID=host\nVIRKI_PROBE_WD=/srv/virki\nVIRKI_PROBE_PLATFORM=linux-native\nVIRKI_PROBE_MARKER=valid\n" };
      }
      return { status: 0, stdout: "VIRKI_DOCKER_VERSION=29\nVIRKI_DOCKER_INFO=29\nVIRKI_COMPOSE_VERSION=2\nVIRKI_PLATFORM=linux/amd64\nVIRKI_DISK_FREE_GB=100\nVIRKI_PROTECTED_CONTAINERS=verified\n" };
    },
  });
  assert.equal(result.status, 1);
  assert.equal(remoteCalls, 9);
  assert.ok(result.lines.at(-1).includes("locking"));
});

test("Linux source lifecycle keeps host identity pre-provisioned and secrets remote-only", () => {
  assert.match(serverScript, /grep -Fxq 'protocol=2' "\$marker_path"/u);
  assert.doesNotMatch(serverScript, /printf .{0,100}role=production.{0,100}protocol=2|Set-Content.*virki-production-host/u);
  assert.match(serverScript, /ln -s "\$root\/.env" "\$stage\/.env"/u);
  assert.match(serverScript, /ln -s "\$root\/.env\.oidc" "\$stage\/.env\.oidc"/u);
  assert.match(serverScript, /ln -s "\$root\/.env\.oidc-data" "\$stage\/.env\.oidc-data"/u);
  assert.match(preflightScript, /for name in .env .env\.oidc .env\.oidc-data/u);
  assert.match(serverScript, /Remote production secret files are missing or have unsafe permissions/u);
  assert.match(serverScript, /run_clone_migrations/u);
  assert.ok(serverScript.includes("validate_optional_google_oidc_env_file()"));
  assert.ok(serverScript.includes('assert_optional_google_oidc_env_link "$source_dir"'));
  assert.ok(serverScript.includes('reconcile_optional_google_oidc_env_link "$release"'));
  assert.ok(serverScript.includes('ln -s "$file" "$source_file"'));
  assert.ok(serverScript.includes(".env.google-oidc"));
  assert.match(preflightScript, /google_env="\$root\/\.env\.google-oidc"/u);
  assert.match(preflightScript, /GOOGLE_OIDC_FILE_METADATA_INVALID/u);
  assert.doesNotMatch(preflightScript, /for name in [^\n]*\.env\.google-oidc/u);
  assert.match(serverScript, /source_dir=\$release/u);
  assert.match(serverScript, /assert_active_source/u);
  assert.match(serverScript, /activate_source/u);
  assert.match(serverScript, /compose up --detach --force-recreate "\$\{application_services\[@\]\}"/u);
  assert.match(serverScript, /prisma:migrate:status --workspace @virki\/database/u);
  assert.match(serverScript, /encrypted recovery outbox payload or delivery-attempt metadata/u);
  assert.match(serverScript, /docker rm --force --volumes "\$container_id"/u);
  assert.doesNotMatch(serverScript.replace(/^cleanup_clone\(\) \{[\s\S]*?^\}/mu, ""), /\bcompose[^\n]*\bdown\b|docker volume (?:rm|prune)|docker system prune|prisma db push|powershell/i);
  assert.match(serverScript, /readonly lock_path="\$root\/\.virki-operations\.lock"/u);
  assert.match(serverScript, /flock -n "\$state_lock_fd"/u);
  assert.match(serverScript, /state_changing_actions='[^']*install-source cleanup-deploy-staging first-install first-install-recovery first-admin-rescue-prepare first-admin-rescue stage first-admin-bootstrap deploy start restart start-tunnel stop maintenance-on maintenance-off backup-verify backup-verify-prepared audit-cleanup sessions-cleanup/u);
  assert.match(serverScript, /tar --list --verbose --quoting-style=c --file "\$archive"/u);
  assert.match(serverScript, /local role_script="\$release\/infra\/postgres-init\/10-virki-database-roles\.sh"[\s\S]*?chmod 644 -- "\$role_script"[\s\S]*?stat -c '%a' -- "\$role_script"/u);
  assert.match(serverScript, /Source archive contains a link or unsupported filesystem entry/u);
  assert.match(serverScript, /find "\$stage" -type l -print -quit/u);
  assert.match(serverScript, /current .virki-release .virki-production-host/u);
  const cleanupDispatch = serverScript.indexOf('if [[ "$action" == cleanup-deploy-staging ]]; then');
  assert.ok(cleanupDispatch >= 0);
  assert.match(serverScript.slice(cleanupDispatch), /verify_cleanup_target \|\| fail[\s\S]*?acquire_state_lock[\s\S]*?cleanup_deploy_staging "\$revision" "\$archive_id"/u);
  const dispatch = serverScript.indexOf('if [[ "$action" == first-install ]]; then\n  trap \'cleanup_failed_first_install "$?"\' EXIT\nelif [[ "$action" == install-source || "$action" == deploy ]]; then\n  trap \'cleanup_failed_deploy "$?"\' EXIT\nfi');
  assert.ok(dispatch >= 0);
  assert.ok(serverScript.slice(dispatch).includes([
    'if [[ "$action" == first-install ]]; then',
    '  trap \'cleanup_failed_first_install "$?"\' EXIT',
    'elif [[ "$action" == install-source || "$action" == deploy ]]; then',
    '  trap \'cleanup_failed_deploy "$?"\' EXIT',
    "fi",
    "verify_host",
  ].join("\n")));
  const stateLock = serverScript.indexOf('if [[ "$state_changing_actions" == *" $action "* ]]; then acquire_state_lock; fi', dispatch);
  const stagingCleanup = serverScript.slice(serverScript.indexOf("cleanup_deploy_staging() {"), serverScript.indexOf("\ncleanup_failed_deploy() {"));
  assert.match(stagingCleanup, /source-\$expected_revision-\$staging_id\.tar[\s\S]*?images-\$expected_revision-\$staging_id\.manifest[\s\S]*?\[\[ -f "\$path" && ! -L "\$path" \]\][\s\S]*?\(\(cleanup_failed == 0\)\)/u);
  assert.match(serverScript, /cleanup_failed_deploy\(\)[\s\S]*?cleanup_deploy_staging "\$revision" "\$archive_id"[\s\S]*?Deployment staging cleanup could not be confirmed/u);
  assert.match(serverScript, /if \[\[ "\$action" == cleanup-deploy-staging \]\]; then[\s\S]*?cleanup_deploy_staging "\$revision" "\$archive_id"/u);
  assert.match(deploymentScript, /cleanupAfterFailure\(error, source\.revision, archiveId, sourceCode, config, execute\)/u);
  assert.equal((deploymentScript.match(/cleanupAfterFailure\(error, source\.revision, archiveId, sourceCode, config, execute\)/gu) ?? []).length, 2);
  const deployStage = serverScript.indexOf('if [[ "$action" == deploy || "$action" == first-install || "$action" == first-install-recovery ]]; then\n  if [[ "$action" == first-install ]]; then verify_fresh_install_target; fi\n  if [[ "$action" == first-install-recovery ]]; then verify_first_install_recovery_target; fi\n  load_production_images\n  install_source\nfi', stateLock);
  const imageValidation = serverScript.indexOf("load_production_images", deployStage);
  const sourceInstall = serverScript.indexOf("install_source", imageValidation);
  const acceptedRevision = serverScript.indexOf("verify_action_revision", deployStage);
  const backupValidation = serverScript.indexOf("create_verified_backup", acceptedRevision);
  const verifyHost = serverScript.indexOf("verify_host", dispatch);
  assert.ok(dispatch < verifyHost && verifyHost < stateLock && stateLock < deployStage && deployStage < imageValidation && imageValidation < sourceInstall && sourceInstall < acceptedRevision && acceptedRevision < backupValidation);
  assert.match(preflightScript, /command -v flock/u);
  assert.doesNotMatch(preflightScript, /New-Item|Set-Content|writeFileSync|mkdir -p/u);
  assert.match(preflightScript, /stat -c '%u' -- "\$file".*id -u/u);
  assert.match(preflightScript, /stat -c '%a' -- "\$root".*700/u);
  assert.match(preflightScript, /stat -c '%a' -- "\$marker".*600/u);
});

test("deploy reconciles a newly provisioned optional Google OIDC file and rejects unexpected release paths", { skip: nativeLinuxHostSkip, timeout: 20_000 }, () => {
  const sourceFunction = (name) => {
    const start = serverScript.indexOf(`${name}() {`);
    const end = start >= 0 ? serverScript.indexOf("\n}\n", start) : -1;
    assert.ok(start >= 0 && end > start, `production function is missing: ${name}`);
    return serverScript.slice(start, end + 2);
  };
  const functions = [
    sourceFunction("validate_optional_google_oidc_env_file"),
    sourceFunction("assert_optional_google_oidc_env_link"),
    sourceFunction("reconcile_optional_google_oidc_env_link"),
  ].join("\n");
  const bashExecutable = process.platform === "win32" && existsSync("C:\\Program Files\\Git\\bin\\bash.exe")
    ? "C:\\Program Files\\Git\\bin\\bash.exe"
    : "bash";
  const temporaryDirectory = mkdtempSync(path.join(os.tmpdir(), "virki-google-oidc-provisioning-transition-"));
  const root = path.join(temporaryDirectory, "root");
  const existingRelease = path.join(root, "releases", "accepted");
  const unexpectedRelease = path.join(root, "releases", "unexpected");
  const googleEnv = path.join(root, ".env.google-oidc");
  const reconcile = (sourceDirectory) => spawnSync(bashExecutable, ["-c", [
    "set -euo pipefail",
    "fail() { printf '%s\\n' \"$1\" >&2; exit 79; }",
    "root=\"$TEST_ROOT\"",
    functions,
    "reconcile_optional_google_oidc_env_link \"$TEST_SOURCE_DIRECTORY\"",
    "printf 'reconciled\\n'",
  ].join("\n")], {
    encoding: "utf8",
    timeout: 5_000,
    env: { ...process.env, TEST_ROOT: root, TEST_SOURCE_DIRECTORY: sourceDirectory },
  });

  try {
    mkdirSync(existingRelease, { recursive: true, mode: 0o700 });
    mkdirSync(unexpectedRelease, { recursive: true, mode: 0o700 });
    const disabledRelease = reconcile(existingRelease);
    assert.equal(disabledRelease.error, undefined, String(disabledRelease.error));
    assert.equal(disabledRelease.status, 0, disabledRelease.stderr);
    assert.equal(existsSync(path.join(existingRelease, ".env.google-oidc")), false);

    writeFileSync(googleEnv, "synthetic OAuth config\\n", { mode: 0o600 });
    chmodSync(googleEnv, 0o600);
    const enabledRelease = reconcile(existingRelease);
    assert.equal(enabledRelease.error, undefined, String(enabledRelease.error));
    assert.equal(enabledRelease.status, 0, enabledRelease.stderr);
    assert.equal(readlinkSync(path.join(existingRelease, ".env.google-oidc")), googleEnv);

    const unexpectedFile = path.join(unexpectedRelease, ".env.google-oidc");
    writeFileSync(unexpectedFile, "unexpected release path\\n");
    const rejectedRelease = reconcile(unexpectedRelease);
    assert.equal(rejectedRelease.error, undefined, String(rejectedRelease.error));
    assert.equal(rejectedRelease.status, 79);
    assert.match(rejectedRelease.stderr, /Production source does not use the protected Hub Google OIDC environment file/u);
    assert.equal(readFileSync(unexpectedFile, "utf8"), "unexpected release path\\n", "the reconciler must not replace unexpected content");
  } finally {
    rmSync(temporaryDirectory, { recursive: true, force: true });
  }
});

test("first-install resume reconciles Google OIDC config provisioned after source staging", { timeout: 20_000 }, () => {
  const sourceFunction = (name) => {
    const start = serverScript.indexOf(`${name}() {`);
    const end = start >= 0 ? serverScript.indexOf("\n}\n", start) : -1;
    assert.ok(start >= 0 && end > start, `production function is missing: ${name}`);
    return serverScript.slice(start, end + 2);
  };
  const functions = [
    sourceFunction("validate_optional_google_oidc_env_file"),
    sourceFunction("assert_optional_google_oidc_env_link"),
    sourceFunction("reconcile_optional_google_oidc_env_link"),
    sourceFunction("verify_revision"),
    sourceFunction("verify_fresh_install_target"),
  ].join("\n");
  const bashExecutable = process.platform === "win32" && existsSync("C:\\Program Files\\Git\\bin\\bash.exe")
    ? "C:\\Program Files\\Git\\bin\\bash.exe"
    : "bash";
  const temporaryDirectory = mkdtempSync(path.join(os.tmpdir(), "virki-first-install-google-oidc-resume-"));
  const root = path.join(temporaryDirectory, "root");
  const stagedRevision = "f".repeat(40);
  const archiveHash = "a".repeat(64);
  const release = path.join(root, "releases", stagedRevision);
  const googleEnv = path.join(root, ".env.google-oidc");

  try {
    mkdirSync(path.join(release, "infra"), { recursive: true, mode: 0o700 });
    mkdirSync(path.join(root, "backups"), { recursive: true, mode: 0o700 });
    for (const name of [".env", ".env.oidc", ".env.oidc-data"]) {
      const protectedFile = path.join(root, name);
      writeFileSync(protectedFile, "synthetic protected configuration\n", { mode: 0o600 });
    }
    writeFileSync(path.join(release, "infra/docker-compose.prod.yml"), "services: {}\n");
    writeFileSync(path.join(release, "infra/docker-compose.cloudflare.yml"), "services: {}\n");
    writeFileSync(path.join(release, ".virki-release"), `revision=${stagedRevision}\narchive_sha256=${archiveHash}\n`, { mode: 0o600 });
    writeFileSync(path.join(root, ".virki-deploy-revision"), `${stagedRevision}\n`, { mode: 0o600 });
    writeFileSync(path.join(root, ".virki-source-state"), [
      "source=verified-archive", "branch=main", "clean=true", "ci=success", `revision=${stagedRevision}`,
      `archive_sha256=${archiveHash}`, "",
    ].join("\n"), { mode: 0o600 });

    // The optional file is provisioned only after the release was staged.
    writeFileSync(googleEnv, "synthetic OAuth configuration\n", { mode: 0o600 });
    chmodSync(googleEnv, 0o600);

    const result = spawnSync(bashExecutable, ["-s"], {
      input: [
      "set -euo pipefail",
      "fail() { printf '%s\\n' \"$1\" >&2; exit 79; }",
      "stat() { if [[ \"$1\" == -c && \"$2\" == '%a' ]]; then printf '600\\n'; elif [[ \"$1\" == -c && \"$2\" == '%u' ]]; then id -u; else command stat \"$@\"; fi; }",
      "docker() { return 0; }",
      "find() { [[ \"$1\" == \"$backup_dir\" ]] || fail 'First-install resume inspected an unexpected backup directory.'; }",
      "if command -v cygpath >/dev/null 2>&1; then root=$(cygpath -u \"$TEST_ROOT\"); else root=\"$TEST_ROOT\"; fi",
      `revision=${stagedRevision}`,
      "release_dir=\"$root/releases\"",
      "for name in .env .env.oidc .env.oidc-data; do ln -s \"$root/$name\" \"$release_dir/$revision/$name\"; done",
      "revision_path=\"$root/.virki-deploy-revision\"",
      "source_state_path=\"$root/.virki-source-state\"",
      "current_link=\"$root/current\"",
      "first_install_path=\"$root/.virki-first-install\"",
      "maintenance_path=\"$root/.virki-maintenance\"",
      "verification_path=\"$root/.virki-migration-verification\"",
      "backup_dir=\"$root/backups\"",
      functions,
      "verify_fresh_install_target",
      "verify_revision",
      "[[ -L \"$release_dir/$revision/.env.google-oidc\" ]] || fail 'Staged release was not reconciled.'",
      "[[ \"$(readlink -- \"$release_dir/$revision/.env.google-oidc\")\" == \"$root/.env.google-oidc\" ]] || fail 'Staged release links to the wrong Google OIDC file.'",
      "printf 'fresh-install-target-verified\\n'",
      ].join("\n"),
      encoding: "utf8",
      timeout: 5_000,
      env: { ...process.env, MSYS: "winsymlinks:native", TEST_ROOT: root },
    });

    assert.equal(result.error, undefined, `${String(result.error)} ${result.stderr}`);
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout, "fresh-install-target-verified\n");
  } finally {
    rmSync(temporaryDirectory, { recursive: true, force: true });
  }
});

test("optional Google OIDC environment link validation uses the supplied recovery release tree", { skip: nativeLinuxHostSkip, timeout: 20_000 }, () => {
  const start = serverScript.indexOf("assert_optional_google_oidc_env_link() {");
  const end = start >= 0 ? serverScript.indexOf("\n}\n", start) : -1;
  assert.ok(start >= 0 && end > start, "the optional Google OIDC environment link validator is present");
  const sourceFunction = serverScript.slice(start, end + 2);
  const bashExecutable = process.platform === "win32" && existsSync("C:\\Program Files\\Git\\bin\\bash.exe")
    ? "C:\\Program Files\\Git\\bin\\bash.exe"
    : "bash";
  const temporaryDirectory = mkdtempSync(path.join(os.tmpdir(), "virki-google-oidc-release-link-"));
  const root = path.join(temporaryDirectory, "root");
  const activeSource = path.join(root, "releases", "active");
  const predecessorSource = path.join(root, "releases", "predecessor");
  const googleEnv = path.join(root, ".env.google-oidc");
  try {
    mkdirSync(activeSource, { recursive: true, mode: 0o700 });
    mkdirSync(predecessorSource, { recursive: true, mode: 0o700 });
    writeFileSync(googleEnv, "synthetic OAuth config\n", { mode: 0o600 });
    chmodSync(googleEnv, 0o600);
    symlinkSync(googleEnv, path.join(predecessorSource, ".env.google-oidc"));

    const result = spawnSync(bashExecutable, ["-c", [
      "set -euo pipefail",
      "fail() { printf '%s\\n' \"$1\" >&2; exit 79; }",
      "root=\"$TEST_ROOT\"",
      "source_dir=\"$TEST_ACTIVE_SOURCE\"",
      sourceFunction,
      "assert_optional_google_oidc_env_link \"$TEST_PREDECESSOR_SOURCE\"",
      "printf 'validated requested release tree\\n'",
    ].join("\n")], {
      encoding: "utf8",
      timeout: 5_000,
      env: {
        ...process.env,
        TEST_ROOT: root,
        TEST_ACTIVE_SOURCE: activeSource,
        TEST_PREDECESSOR_SOURCE: predecessorSource,
      },
    });

    assert.equal(result.error, undefined, String(result.error));
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /validated requested release tree/u);
  } finally {
    rmSync(temporaryDirectory, { recursive: true, force: true });
  }
});

test("first-install recovery release verification tolerates absent optional Google links", { timeout: 20_000 }, () => {
  const sourceFunction = (name) => {
    const start = serverScript.indexOf(`${name}() {`);
    const end = start >= 0 ? serverScript.indexOf("\n}\n", start) : -1;
    assert.ok(start >= 0 && end > start, `production function is missing: ${name}`);
    return serverScript.slice(start, end + 2);
  };
  const functions = [
    sourceFunction("assert_optional_google_oidc_env_link"),
    sourceFunction("verify_first_install_recovery_release"),
  ].join("\n");
  const bashExecutable = process.platform === "win32" && existsSync("C:\\Program Files\\Git\\bin\\bash.exe")
    ? "C:\\Program Files\\Git\\bin\\bash.exe"
    : "bash";
  const temporaryDirectory = mkdtempSync(path.join(os.tmpdir(), "virki-first-install-recovery-google-oidc-"));
  const predecessorRevision = "a".repeat(40);
  const acceptedRevision = "b".repeat(40);
  const archiveHash = "c".repeat(64);
  try {
    const result = spawnSync(bashExecutable, ["-c", [
      "set -euo pipefail",
      "fail() { printf '%s\\n' \"$1\" >&2; exit 79; }",
      "stat() { if [[ \"$1\" == -c && \"$2\" == '%a' ]]; then printf '600\\n'; elif [[ \"$1\" == -c && \"$2\" == '%u' ]]; then id -u; else command stat \"$@\"; fi; }",
      "if command -v cygpath >/dev/null 2>&1; then root=$(cygpath -u \"$TEST_ROOT\"); else root=\"$TEST_ROOT\"; fi",
      "release_dir=\"$root/releases\"",
      `predecessor=${predecessorRevision}`,
      `accepted=${acceptedRevision}`,
      `archive_hash=${archiveHash}`,
      "mkdir -p \"$release_dir/$predecessor\" \"$release_dir/$accepted\"",
      "for name in .env .env.oidc .env.oidc-data .env.google-oidc; do printf 'synthetic protected configuration\\n' > \"$root/$name\"; chmod 600 \"$root/$name\"; done",
      "for release_revision in \"$predecessor\" \"$accepted\"; do for name in .env .env.oidc .env.oidc-data; do ln -s \"$root/$name\" \"$release_dir/$release_revision/$name\"; done; printf 'revision=%s\\narchive_sha256=%s\\n' \"$release_revision\" \"$archive_hash\" > \"$release_dir/$release_revision/.virki-release\"; chmod 600 \"$release_dir/$release_revision/.virki-release\"; done",
      functions,
      `verify_first_install_recovery_release "$predecessor" "$archive_hash" true`,
      `verify_first_install_recovery_release "$accepted" "$archive_hash" true`,
      "[[ ! -e \"$release_dir/$predecessor/.env.google-oidc\" && ! -L \"$release_dir/$predecessor/.env.google-oidc\" && ! -e \"$release_dir/$accepted/.env.google-oidc\" && ! -L \"$release_dir/$accepted/.env.google-oidc\" ]] || fail 'Historical release verification must not create optional Google OIDC links.'",
      "printf 'recovery releases verified\\n'",
    ].join("\n")], {
      encoding: "utf8",
      timeout: 15_000,
      env: { ...process.env, MSYS: "winsymlinks:native", TEST_ROOT: temporaryDirectory },
    });

    assert.equal(result.error, undefined, String(result.error));
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout, "recovery releases verified\n");
  } finally {
    rmSync(temporaryDirectory, { recursive: true, force: true });
  }
});

test("first-install recovery rejects an unexpected Google link on a historical predecessor", { timeout: 20_000 }, () => {
  const sourceFunction = (name) => {
    const start = serverScript.indexOf(`${name}() {`);
    const end = start >= 0 ? serverScript.indexOf("\n}\n", start) : -1;
    assert.ok(start >= 0 && end > start, `production function is missing: ${name}`);
    return serverScript.slice(start, end + 2);
  };
  const functions = [
    sourceFunction("assert_optional_google_oidc_env_link"),
    sourceFunction("verify_first_install_recovery_release"),
  ].join("\n");
  const bashExecutable = process.platform === "win32" && existsSync("C:\\Program Files\\Git\\bin\\bash.exe")
    ? "C:\\Program Files\\Git\\bin\\bash.exe"
    : "bash";
  const temporaryDirectory = mkdtempSync(path.join(os.tmpdir(), "virki-first-install-recovery-google-oidc-invalid-"));
  const revision = "a".repeat(40);
  const archiveHash = "c".repeat(64);

  try {
    const result = spawnSync(bashExecutable, ["-c", [
      "set -euo pipefail",
      "fail() { printf '%s\\n' \"$1\" >&2; exit 79; }",
      "stat() { if [[ \"$1\" == -c && \"$2\" == '%a' ]]; then printf '600\\n'; elif [[ \"$1\" == -c && \"$2\" == '%u' ]]; then id -u; else command stat \"$@\"; fi; }",
      "if command -v cygpath >/dev/null 2>&1; then root=$(cygpath -u \"$TEST_ROOT\"); else root=\"$TEST_ROOT\"; fi",
      "release_dir=\"$root/releases\"",
      `release_revision=${revision}`,
      `archive_hash=${archiveHash}`,
      "mkdir -p \"$release_dir/$release_revision\"",
      "for name in .env .env.oidc .env.oidc-data .env.google-oidc; do printf 'synthetic protected configuration\\n' > \"$root/$name\"; chmod 600 \"$root/$name\"; done",
      "for name in .env .env.oidc .env.oidc-data; do ln -s \"$root/$name\" \"$release_dir/$release_revision/$name\"; done",
      "ln -s \"$root/.env.oidc\" \"$release_dir/$release_revision/.env.google-oidc\"",
      "printf 'revision=%s\\narchive_sha256=%s\\n' \"$release_revision\" \"$archive_hash\" > \"$release_dir/$release_revision/.virki-release\"",
      "chmod 600 \"$release_dir/$release_revision/.virki-release\"",
      functions,
      "verify_first_install_recovery_release \"$release_revision\" \"$archive_hash\" true",
      "printf 'install_source\\n'",
    ].join("\n")], {
      encoding: "utf8",
      timeout: 15_000,
      env: { ...process.env, MSYS: "winsymlinks:native", TEST_ROOT: temporaryDirectory },
    });

    assert.equal(result.error, undefined, String(result.error));
    assert.equal(result.status, 79);
    assert.match(result.stderr, /Production source does not use the protected Hub Google OIDC environment file/u);
    assert.equal(result.stdout, "");
  } finally {
    rmSync(temporaryDirectory, { recursive: true, force: true });
  }
});

test("start, restart, and stop handle a protected Google OIDC file provisioned after staging", { timeout: 20_000 }, () => {
  const sourceFunction = (name) => {
    const start = serverScript.indexOf(`${name}() {`);
    const end = start >= 0 ? serverScript.indexOf("\n}\n", start) : -1;
    assert.ok(start >= 0 && end > start, `production function is missing: ${name}`);
    return serverScript.slice(start, end + 2);
  };
  const hasActionRevisionGate = serverScript.includes("verify_action_revision() {");
  const functions = [
    sourceFunction("validate_optional_google_oidc_env_file"),
    sourceFunction("assert_optional_google_oidc_env_link"),
    sourceFunction("reconcile_optional_google_oidc_env_link"),
    sourceFunction("verify_revision"),
    ...(hasActionRevisionGate ? [sourceFunction("verify_action_revision")] : []),
    sourceFunction("assert_active_source"),
  ].join("\n");
  const revisionGateName = hasActionRevisionGate ? "verify_action_revision" : "verify_revision";
  const revisionGateCall = serverScript.indexOf(`\n${revisionGateName}\n`);
  const actionDispatch = serverScript.indexOf('case "$action" in', revisionGateCall);
  assert.ok(revisionGateCall >= 0 && actionDispatch > revisionGateCall,
    "the production revision gate runs before the start/restart action dispatch");
  const startAction = serverScript.indexOf("  start)\n", actionDispatch);
  const restartAction = serverScript.indexOf("  restart)\n", startAction);
  const startTunnelAction = serverScript.indexOf("  start-tunnel)\n", restartAction);
  const stopAction = serverScript.indexOf("  stop)\n", startTunnelAction);
  const maintenanceOnAction = serverScript.indexOf("  maintenance-on)\n", stopAction);
  assert.ok(startAction >= 0 && restartAction > startAction && startTunnelAction > restartAction,
    "the production start and restart action bodies are available after the revision gate");
  assert.ok(stopAction > startTunnelAction && maintenanceOnAction > stopAction,
    "the production stop action body is available after the revision gate");
  const bashExecutable = process.platform === "win32" && existsSync("C:\\Program Files\\Git\\bin\\bash.exe")
    ? "C:\\Program Files\\Git\\bin\\bash.exe"
    : "bash";
  const temporaryDirectory = mkdtempSync(path.join(os.tmpdir(), "virki-start-google-oidc-provisioning-"));
  const revision = "d".repeat(40);
  const archiveHash = "e".repeat(64);
  const actionBody = (action) => {
    if (action === "start") return serverScript.slice(startAction, restartAction);
    if (action === "restart") return serverScript.slice(restartAction, startTunnelAction);
    return serverScript.slice(stopAction, maintenanceOnAction);
  };
  const runAction = (action, unexpectedGooglePath = false) => {
    const actionRoot = path.join(temporaryDirectory, `${action}${unexpectedGooglePath ? "-unexpected" : ""}`);
    mkdirSync(actionRoot);
    return spawnSync(bashExecutable, ["-s"], {
      input: [
      "set -euo pipefail",
      "fail() { printf '%s\\n' \"$1\" >&2; exit 78; }",
      "stat() { if [[ \"$1\" == -c && \"$2\" == '%a' ]]; then printf '600\\n'; elif [[ \"$1\" == -c && \"$2\" == '%u' ]]; then id -u; else command stat \"$@\"; fi; }",
      "if command -v cygpath >/dev/null 2>&1; then root=$(cygpath -u \"$TEST_ROOT\"); else root=\"$TEST_ROOT\"; fi",
      `revision=${revision}`,
      `archive_hash=${archiveHash}`,
      "release_dir=\"$root/releases\"",
      "release=\"$release_dir/$revision\"",
      "mkdir -p \"$release/infra\"",
      "for name in .env .env.oidc .env.oidc-data; do printf 'synthetic protected configuration\\n' > \"$root/$name\"; chmod 600 \"$root/$name\"; ln -s \"$root/$name\" \"$release/$name\"; done",
      "printf 'synthetic protected Google OIDC configuration\\n' > \"$root/.env.google-oidc\"",
      "chmod 600 \"$root/.env.google-oidc\"",
      "if [[ \"$TEST_UNEXPECTED_GOOGLE_PATH\" == true ]]; then printf 'unexpected release content\\n' > \"$release/.env.google-oidc\"; fi",
      "printf 'services: {}\\n' > \"$release/infra/docker-compose.prod.yml\"",
      "printf 'services: {}\\n' > \"$release/infra/docker-compose.cloudflare.yml\"",
      "printf 'revision=%s\\narchive_sha256=%s\\n' \"$revision\" \"$archive_hash\" > \"$release/.virki-release\"",
      "printf 'source=verified-archive\\nbranch=main\\nclean=true\\nci=success\\nrevision=%s\\narchive_sha256=%s\\n' \"$revision\" \"$archive_hash\" > \"$root/.virki-source-state\"",
      "printf '%s\\n' \"$revision\" > \"$root/.virki-deploy-revision\"",
      "root=\"$root\"",
      "revision=\"$revision\"",
      "source_state_path=\"$root/.virki-source-state\"",
      "revision_path=\"$root/.virki-deploy-revision\"",
      "source_dir=",
      "action=\"$TEST_ACTION\"",
      "current_link=\"$root/current\"",
      "action_log=\"$root/.test-action.log\"",
      "ln -s \"releases/$revision\" \"$current_link\"",
      functions,
      "assert_no_maintenance() { [[ ! -e \"$root/.virki-maintenance\" && ! -L \"$root/.virki-maintenance\" ]] || fail 'Unexpected maintenance marker.'; }",
      "stop_routed_services() { printf 'cleanup\\n' >> \"$action_log\"; }",
      "compose() {",
      "  if [[ \"$*\" == 'stop cloudflared' ]]; then",
      "    [[ -L \"$source_dir/.env.google-oidc\" && \"$(readlink -- \"$source_dir/.env.google-oidc\")\" == \"$root/.env.google-oidc\" ]] || fail 'Start/restart reached Compose before Google OIDC reconciliation.'",
      "    printf 'google-link-ready\\n' >> \"$action_log\"",
      "  fi",
      "  printf 'compose:%s\\n' \"$*\" >> \"$action_log\"",
      "  [[ \"$*\" != 'up --detach postgres' ]] || return 79",
      "  return 0",
      "}",
      "if [[ \"$TEST_UNEXPECTED_GOOGLE_PATH\" == true ]]; then",
      "  set +e",
      `  (${revisionGateName})`,
      "  verification_status=$?",
      "  set -e",
      "  [[ \"$verification_status\" == 78 ]] || fail 'An unexpected Google OIDC release path was not rejected.'",
      "  [[ \"$(cat -- \"$release/.env.google-oidc\")\" == 'unexpected release content' ]] || fail 'Unexpected Google OIDC release content was changed.'",
      "  printf 'unexpected source content preserved\\n'",
      "else",
      `  ${revisionGateName}`,
      '  case "$action" in',
      actionBody(action),
      "    *) fail 'The production action was not selected.' ;;",
      "  esac",
      "fi",
      ].join("\n"),
      encoding: "utf8",
      timeout: 5_000,
      env: {
        ...process.env,
        MSYS: "winsymlinks:native",
        TEST_ROOT: actionRoot,
        TEST_ACTION: action,
        TEST_UNEXPECTED_GOOGLE_PATH: String(unexpectedGooglePath),
      },
    });
  };

  try {
    for (const action of ["start", "restart"]) {
      const result = runAction(action);
      assert.equal(result.error, undefined, String(result.error));
      assert.equal(result.status, 79, `${action} must reach the isolated Compose stub: ${result.stderr}`);
      const actionLog = readFileSync(path.join(temporaryDirectory, action, ".test-action.log"), "utf8");
      const linkProof = actionLog.indexOf("google-link-ready\n");
      const firstComposeCall = actionLog.indexOf("compose:stop cloudflared\n");
      assert.ok(linkProof >= 0 && firstComposeCall > linkProof,
        `${action} must reconcile the optional link before its first service operation`);
      assert.match(actionLog, /compose:up --detach postgres\n/u, `${action} reaches its real Compose call path`);
    }
    const stopped = runAction("stop");
    assert.equal(stopped.error, undefined, String(stopped.error));
    assert.equal(stopped.status, 0, `stop must reach its isolated Compose stub: ${stopped.stderr}`);
    assert.match(readFileSync(path.join(temporaryDirectory, "stop", ".test-action.log"), "utf8"), /compose:stop\n/u,
      "stop reaches the service shutdown command");
    assert.equal(existsSync(path.join(temporaryDirectory, "stop", "releases", revision, ".env.google-oidc")), false,
      "stop must not reconcile or create the optional Google OIDC release link");
    const unexpected = runAction("start", true);
    assert.equal(unexpected.error, undefined, String(unexpected.error));
    assert.equal(unexpected.status, 0, unexpected.stderr);
    assert.match(unexpected.stderr, /Production source does not use the protected Hub Google OIDC environment file/u);
    assert.equal(unexpected.stdout, "unexpected source content preserved\n");
    const unexpectedStop = runAction("stop", true);
    assert.equal(unexpectedStop.error, undefined, String(unexpectedStop.error));
    assert.equal(unexpectedStop.status, 0, unexpectedStop.stderr);
    assert.match(unexpectedStop.stderr, /Production source does not use the protected Hub Google OIDC environment file/u,
      "stop must still reject an unexpected existing release path");
    assert.equal(unexpectedStop.stdout, "unexpected source content preserved\n");
  } finally {
    rmSync(temporaryDirectory, { recursive: true, force: true });
  }
});

test("native Linux role initialization scripts remain LF-only after Windows checkout", () => {
  const attributes = readFileSync(new URL("../.gitattributes", import.meta.url), "utf8");
  assert.match(attributes, /^\*\.sh text eol=lf$/mu);
  for (const relative of [
    "../infra/postgres-init/10-virki-database-roles.sh",
    "./e2e/20-virki-e2e-runtime-test-role.sh",
    "./production-server.sh",
  ]) {
    const source = readFileSync(new URL(relative, import.meta.url), "utf8");
    assert.ok(source.startsWith("#!"), `${relative} needs an executable shebang`);
    assert.ok(!source.includes("\r"), `${relative} cannot contain CRLF for Docker/Linux execution`);
  }
});

test("private GHCR transport requires CI-run-bound exact digests and isolates the pull credential", () => {
  const transport = serverScript.slice(serverScript.indexOf("verify_image_manifest() {"), serverScript.indexOf("\ncompose_args() {"));
  assert.match(transport, /sha256sum[\s\S]*?\$image_hash/u);
  assert.match(transport, /run_id=\[1-9\]/u);
  assert.ok(transport.includes("^runtime_digest=sha256:[0-9a-f]{64}$"));
  assert.ok(transport.includes("^migrator_digest=sha256:[0-9a-f]{64}$"));
  assert.match(transport, /\.ghcr-read-token[\s\S]*?stat -c '%a'[\s\S]*?== 600/u);
  assert.match(transport, /mktemp -d[\s\S]*?DOCKER_CONFIG[\s\S]*?--password-stdin < "\$token"/u);
  assert.match(transport, /load_repository_identity\(\)[\s\S]*?repository-identity-cli\.mjs" --shell-lines/u);
  assert.match(transport, /docker pull "\$image@\$digest"/u);
  assert.match(transport, /org\.opencontainers\.image\.revision[\s\S]*?org\.opencontainers\.image\.source/u);
  assert.match(transport, /docker image tag "\$canonical_runtime_image@\$\{fields\[3\]#runtime_digest=\}" "virki-production-ci:/u);
  assert.match(transport, /docker image tag "\$canonical_migrator_image@\$\{fields\[4\]#migrator_digest=\}" "virki-migrator-ci:/u);
  assert.equal(transport.includes("ghcr.io/bielxdh3/virki"), false);
  assert.doesNotMatch(transport, /docker build|docker load|--password=|docker system prune/u);
  assert.match(preflightScript, /for name in \.env \.env\.oidc \.env\.oidc-data \.ghcr-read-token/u);
});

test("backup verification isolates its EXIT cleanup trap from the production maintenance trap", () => {
  const backup = serverScript.slice(serverScript.indexOf("create_verified_backup() {"), serverScript.indexOf("\nrun_first_install_recovery_clone_migrations() {"));
  assert.match(backup, /create_verified_backup\(\) \{\n(?:[ ]{2}#[^\n]*\n)*[ ]{2}\(\n/u);
  assert.match(backup, /trap - EXIT[\s\S]*?\n[ ]{2}\)\n\}/u);
  assert.match(serverScript, /[ ]{2}deploy\)\n[\s\S]*?deploy_diagnostic_phase=maintenance\n[ ]{4}maintenance_on\n[ ]{4}deploy_diagnostic_phase=backup\n[ ]{4}create_verified_backup\n[ ]{4}apply_production_migrations/u);
});

test("normal deploy preserves bounded sanitized migrator output before auto-removal", () => {
  const logStart = serverScript.indexOf("capture_sanitized_migrator_log() {");
  assert.ok(logStart >= 0, "deploy needs a dedicated migrator log capture helper");
  const logEnd = serverScript.indexOf("\napply_production_migrations() {", logStart);
  const logging = serverScript.slice(logStart, logEnd);
  const deployStart = serverScript.indexOf("\n  deploy)\n");
  const deployEnd = serverScript.indexOf("\n  start)", deployStart);
  const deploy = serverScript.slice(deployStart, deployEnd);

  assert.match(logging, /max_bytes=4096/u);
  assert.match(logging, /contains_sensitive_value/u);
  assert.match(logging, /chmod 600[\s\S]*?deploy_migrator_log_path=/u);
  assert.doesNotMatch(logging, /trap\s+['"][^\n]*EXIT/u, "migrator logging must leave action-level EXIT cleanup installed");
  assert.match(logging, /compose --profile migration run --rm --no-deps migrate 2>&1 \| capture_sanitized_migrator_log/u);
  assert.match(logging, /PIPESTATUS[\s\S]*?if \(\(migration_status != 0\)\)[\s\S]*?VIRKI_MIGRATOR_LOG\|/u);
  assert.match(deploy, /maintenance_on[\s\S]*?create_verified_backup[\s\S]*?apply_production_migrations[\s\S]*?resume_services true/u);
  assert.match(deploy, /deploy_diagnostic_phase=service_resume/u);
  assert.match(serverScript, /VIRKI_DEPLOY_DIAGNOSTIC phase=%s primary_status=%s/u);
});

test("migrator diagnostics are sanitized and saved before the runner is disposed", { skip: process.platform !== "linux" ? "Requires a Linux shell." : false }, () => {
  const captureStart = serverScript.indexOf("capture_sanitized_migrator_log() {");
  const captureEnd = serverScript.indexOf("\nrun_logged_production_migrator() {", captureStart);
  const migratorStart = captureEnd + 1;
  const migratorEnd = serverScript.indexOf("\napply_production_migrations() {", migratorStart);
  const temporary = mkdtempSync(path.join(os.tmpdir(), "virki-migrator-log-"));
  const captureSavedFifo = path.join(temporary, "capture-saved.fifo");
  const runnerEventsPath = path.join(temporary, "runner-events.log");
  const sentinel = ["pass", "word", "=", "sentinel-migrator-secret"].join("");
  const captureSource = serverScript.slice(captureStart, captureEnd).replace(
    "capture_sanitized_migrator_log() {",
    "capture_sanitized_migrator_log_original() {",
  );
  const runner = [
    "set -Eeuo pipefail",
    "fail() { local status=${2:-1}; printf '%s\\n' \"$1\" >&2; exit \"$status\"; }",
    "report_deploy_diagnostic() { :; }",
    `temp_dir='${temporary}'`,
    `capture_saved_fifo='${captureSavedFifo}'`,
    `runner_events='${runnerEventsPath}'`,
    "mkfifo \"$capture_saved_fifo\"",
    "compose() {",
    `  printf '%s\\n' '${sentinel}'`,
    "  printf '%s\\n' 'safe migrator diagnostic'",
    "  exec 1>&- 2>&-",
    "  local capture_saved",
    "  IFS= read -r capture_saved < \"$capture_saved_fifo\" || return 24",
    "  [[ \"$capture_saved\" == complete ]] || return 24",
    "  grep -Fqx '[REDACTED sensitive migrator output]' \"$deploy_migrator_log_path\" || return 25",
    "  grep -Fqx 'safe migrator diagnostic' \"$deploy_migrator_log_path\" || return 25",
    "  printf '%s\\n' 'saved_before_disposal=1' 'simulated_runner_disposal' > \"$runner_events\"",
    "  return 23",
    "}",
    captureSource,
    "capture_sanitized_migrator_log() {",
    "  capture_sanitized_migrator_log_original \"$@\" || return $?",
    "  printf '%s\\n' 'complete' > \"$capture_saved_fifo\"",
    "}",
    serverScript.slice(migratorStart, migratorEnd),
    "run_logged_production_migrator",
  ].join("\n");

  try {
    assert.ok(captureStart >= 0 && captureEnd > captureStart && migratorEnd > migratorStart);
    const result = spawnSync("bash", ["-c", runner], { encoding: "utf8", timeout: 5_000 });
    assert.equal(result.error, undefined, String(result.error));
    assert.equal(result.status, 23, result.stderr);
    assert.match(result.stdout, /VIRKI_MIGRATOR_LOG\|\[REDACTED sensitive migrator output\]/u);
    assert.match(result.stdout, /VIRKI_MIGRATOR_LOG\|safe migrator diagnostic/u);
    const runnerEvents = readFileSync(runnerEventsPath, "utf8");
    assert.match(runnerEvents, /saved_before_disposal=1\nsimulated_runner_disposal\n/u);
    assert.doesNotMatch(`${result.stdout}${result.stderr}`, /sentinel-migrator-secret/u);
  } finally {
    rmSync(temporary, { recursive: true, force: true });
  }
});

test("drains the migrator pipe after log capture errors", (t) => {
  const bashProbe = spawnSync("bash", ["--version"], { encoding: "utf8", timeout: 5_000 });
  if (bashProbe.error || bashProbe.status !== 0) {
    t.skip("Requires Bash.");
    return;
  }

  const temporary = mkdtempSync(path.join(os.tmpdir(), "virki-migrator-log-write-failure-"));
  const helpersStart = serverScript.indexOf("report_deploy_diagnostic() {");
  const helpersEnd = serverScript.indexOf('\n[[ "$root"', helpersStart);
  const captureStart = serverScript.indexOf("capture_sanitized_migrator_log() {");
  const captureEnd = serverScript.indexOf("\nrun_logged_production_migrator() {", captureStart);
  const migratorStart = serverScript.indexOf("run_logged_production_migrator() {");
  const migratorEnd = serverScript.indexOf("\napply_production_migrations() {", migratorStart);
  const scenarios = [
    { name: "full disk", mode: "disk-full", path: "/dev/full" },
    { name: "unwritable diagnostics file", mode: "permission-denied", path: "/proc/self/status", linuxOnly: true },
    { name: "missing awk", mode: "missing-awk", captureStatus: 127 },
    { name: "capture failure after successful migration", mode: "missing-awk", captureStatus: 127, migrationStatus: 0 },
    { name: "awk terminated by signal", mode: "signaled-awk", captureStatus: 143 },
  ].filter((scenario) => !scenario.linuxOnly || process.platform === "linux");

  try {
    assert.ok(helpersStart >= 0 && helpersEnd > helpersStart && captureStart >= 0 && captureEnd > captureStart && migratorStart >= 0 && migratorEnd > migratorStart);
    for (const scenario of scenarios) {
      const runner = [
        "set -Eeuo pipefail",
        "coproc capture_sync { IFS= read -r event; printf '%s\\n' \"$event\"; }",
        "exec {capture_sync_read}<&\"${capture_sync[0]}\"",
        "exec {capture_sync_write}>&\"${capture_sync[1]}\"",
        "deploy_diagnostics_enabled=true",
        "deploy_diagnostic_phase=migrator",
        "deploy_migrator_log_path=",
        `failure_mode='${scenario.mode}'`,
        "temp_dir=/tmp",
        "mktemp() { case \"$failure_mode\" in disk-full) printf '%s\\n' '/dev/full' ;; permission-denied) printf '%s\\n' '/proc/self/status' ;; *) command mktemp \"$@\" ;; esac; }",
        "chmod() { case \"$failure_mode\" in disk-full|permission-denied) : ;; *) command chmod \"$@\" ;; esac; }",
        "awk() {",
        "  local status",
        "  case \"$failure_mode\" in",
        "    disk-full|permission-denied) command awk \"$@\"; status=$? ;;",
        "    missing-awk) status=127 ;;",
        "    signaled-awk) command awk \"$@\" & local awk_pid=$!; kill -TERM \"$awk_pid\" 2>/dev/null || :; wait \"$awk_pid\"; status=$? ;;",
        "  esac",
        "  if ((status != 0)); then printf '%s\\n' 'failed' >&\"$capture_sync_write\"; fi",
        "  return \"$status\"",
        "}",
        "compose() {",
        "  printf '%s\\n' 'simulated migration output before capture failure'",
        "  if [[ \"$failure_mode\" == disk-full || \"$failure_mode\" == permission-denied ]]; then",
        "    printf '%2097152s\\n' x || return 141",
        "    return 23",
        "  fi",
        "  local capture_failure",
        "  IFS= read -r capture_failure <&\"$capture_sync_read\" || return 24",
        "  [[ \"$capture_failure\" == failed ]] || return 24",
        "  printf '%2097152s\\n' x || return 141",
        `  return ${scenario.migrationStatus ?? 23}`,
        "}",
        "trap 'printf \"VIRKI_TEST_EXIT_TRAP=1\\n\"; if [[ -n \"$deploy_migrator_log_path\" && \"$deploy_migrator_log_path\" != /dev/full && \"$deploy_migrator_log_path\" != /proc/self/status ]]; then rm -f -- \"$deploy_migrator_log_path\"; fi' EXIT",
        serverScript.slice(helpersStart, helpersEnd),
        serverScript.slice(captureStart, captureEnd),
        serverScript.slice(migratorStart, migratorEnd),
        "run_logged_production_migrator",
      ].join("\n");

      const result = spawnSync("bash", ["-s"], { input: runner, encoding: "utf8", timeout: 10_000 });
      const expectedPrimaryStatus = scenario.migrationStatus === 0 ? scenario.captureStatus : 23;
      assert.equal(result.error, undefined, `${scenario.name}: ${String(result.error)}`);
      assert.equal(result.status, expectedPrimaryStatus, `${scenario.name}: ${result.stderr}`);
      assert.match(result.stderr, /VIRKI_MIGRATOR_CAPTURE_FAILURE status=[1-9][0-9]*/u, scenario.name);
      assert.match(result.stdout, /VIRKI_TEST_EXIT_TRAP=1/u, `${scenario.name}: action EXIT trap must run`);

      const diagnostic = createDeployDiagnostic(result, { remote: true, phase: "migrator" });
      const formatted = formatDeployFailure("Committed production migrations could not be applied.", diagnostic);
      assert.equal(diagnostic.primaryStatus, expectedPrimaryStatus, scenario.name);
      assert.ok(diagnostic.migratorCaptureFailureStatus > 0, scenario.name);
      if (scenario.captureStatus !== undefined) assert.equal(diagnostic.migratorCaptureFailureStatus, scenario.captureStatus, scenario.name);
      assert.match(formatted, new RegExp(`primary status=${expectedPrimaryStatus}`, "u"), scenario.name);
      assert.match(formatted, /migrator log capture failed with status=[1-9][0-9]*/u, scenario.name);
      if (scenario.migrationStatus === 0) {
        const interruptedDiagnostic = createDeployDiagnostic({
          ...result,
          stdout: `${result.stdout}\nVIRKI_REMOTE_DEPLOY_STARTED=1`,
          stderr: `${result.stderr}\nVIRKI_DEPLOY_RESULT=interrupted maintenance=active tunnel_stop=not_confirmed staging=ok migrator_log=ok primary_status=${expectedPrimaryStatus}`,
        }, { remote: true, phase: "migrator" });
        const interrupted = formatDeployFailure("Remote deployment failed.",
          addCleanupDiagnostic(interruptedDiagnostic, { status: 0 }, { remote: true }));
        assert.match(interrupted, new RegExp(`Primary status: ${expectedPrimaryStatus}\\.`, "u"), scenario.name);
        assert.match(interrupted, /Migrator log capture failed with status=127\./u, scenario.name);
        assert.doesNotMatch(interrupted, /Migrator status:/u, scenario.name);
      }
    }
  } finally {
    rmSync(temporary, { recursive: true, force: true });
  }
});

test("formatted migrator diagnostics redact complete and truncated private-key blocks", { skip: process.platform !== "linux" ? "Requires a Linux shell." : false }, () => {
  const captureStart = serverScript.indexOf("capture_sanitized_migrator_log() {");
  const captureEnd = serverScript.indexOf("\nrun_logged_production_migrator() {", captureStart);
  const temporary = mkdtempSync(path.join(os.tmpdir(), "virki-migrator-pem-log-"));
  const begin = ["-----", "BEGIN ", "PRIVATE KEY", "-----"].join("");
  const end = ["-----", "END ", "PRIVATE KEY", "-----"].join("");
  const bodySecret = "synthetic-private-key-body-sentinel";
  const completeSafeLine = "safe-after-complete-key-sentinel";
  const truncatedTail = "synthetic-truncated-private-key-tail-sentinel";

  try {
    assert.ok(captureStart >= 0 && captureEnd > captureStart);
    for (const truncated of [false, true]) {
      const inputLines = truncated
        ? ["safe-before-key-sentinel", begin, bodySecret, truncatedTail]
        : ["safe-before-key-sentinel", begin, bodySecret, end, completeSafeLine];
      const emitInput = inputLines.map((line) => `printf '%s\\n' '${line}'`).join("\n");
      const runner = [
        "set -Eeuo pipefail",
        `output_file='${path.join(temporary, truncated ? "truncated.log" : "complete.log")}'`,
        serverScript.slice(captureStart, captureEnd),
        `{ ${emitInput}; } | capture_sanitized_migrator_log "$output_file"`,
        "printf '%s\\n' 'VIRKI_REMOTE_DEPLOY_STARTED=1'",
        "printf '%s\\n' 'VIRKI_DEPLOY_DIAGNOSTIC phase=migrator primary_status=71'",
        "while IFS= read -r line || [[ -n \"$line\" ]]; do printf 'VIRKI_MIGRATOR_LOG|%s\\n' \"$line\"; done < \"$output_file\"",
        "exit 71",
      ].join("\n");
      const result = spawnSync("bash", ["-c", runner], { encoding: "utf8", timeout: 5_000 });
      assert.equal(result.status, 71, result.stderr);
      const diagnostic = createDeployDiagnostic(result, { remote: true, phase: "migrator" });
      const formatted = formatDeployFailure("Committed production migrations could not be applied.", diagnostic);

      assert.match(formatted, /REDACTED sensitive migrator output/u);
      assert.doesNotMatch(formatted, /synthetic-private-key-body-sentinel/u);
      assert.doesNotMatch(formatted, /synthetic-truncated-private-key-tail-sentinel/u);
      assert.ok(!formatted.includes(begin), "the PEM opening line must be removed from formatted output");
      assert.ok(!formatted.includes(end), "the PEM ending line must also be removed from formatted output");
      assert.match(formatted, /safe-before-key-sentinel/u);
      if (truncated) {
        assert.match(formatted, /primary status=71/u);
      } else {
        assert.match(formatted, /safe-after-complete-key-sentinel/u, "safe output after END must remain available");
      }
    }
  } finally {
    rmSync(temporary, { recursive: true, force: true });
  }
});

test("deploy staging cleanup remains reachable through migration logging and service resume", () => {
  const migratorStart = serverScript.indexOf("run_logged_production_migrator() {");
  const migratorEnd = serverScript.indexOf("\napply_production_migrations() {", migratorStart);
  const migrator = serverScript.slice(migratorStart, migratorEnd);
  const maintenanceStart = serverScript.indexOf("maintenance_on() {");
  const maintenanceEnd = serverScript.indexOf("\nstop_routed_services() {", maintenanceStart);
  const maintenance = serverScript.slice(maintenanceStart, maintenanceEnd);
  const resumeStart = serverScript.indexOf("resume_services() {");
  const resumeEnd = serverScript.indexOf("\ninstall_source() {", resumeStart);
  const resume = serverScript.slice(resumeStart, resumeEnd);
  const trapInstallerStart = serverScript.indexOf("install_action_exit_trap() {");
  const trapInstallerEnd = serverScript.indexOf("\ncleanup_failed_first_install() {", trapInstallerStart);
  const trapInstaller = serverScript.slice(trapInstallerStart, trapInstallerEnd);
  const deployCleanup = serverScript.slice(serverScript.indexOf("cleanup_failed_deploy() {"), serverScript.indexOf("\ncleanup_failed_first_install() {"));

  assert.doesNotMatch(migrator, /trap\s+['"][^\n]*EXIT/u, "migrator logging must not replace the action cleanup trap");
  const transitionGuard = maintenance.indexOf("assert_migration_guard_absent");
  const transitionStart = maintenance.indexOf("maintenance_transition_started=true");
  const transitionTunnelStop = maintenance.indexOf("compose stop cloudflared");
  assert.ok(transitionGuard >= 0 && transitionStart > transitionGuard
    && transitionStart < transitionTunnelStop,
  "deploy cleanup may stop routed services only after maintenance preconditions pass and the transition starts");
  assert.match(maintenance, /install_action_exit_trap/u);
  assert.match(resume, /install_action_exit_trap/u);
  assert.match(resume, /if \[\[ "\$action" != deploy \]\]; then\n\s*trap - EXIT/u);
  assert.match(trapInstaller, /if \[\[ "\$action" == deploy \]\]; then\n\s*trap 'cleanup_failed_deploy "\$\?"' EXIT/u);
  assert.match(deployCleanup, /cleanup_deploy_migrator_log[\s\S]*?cleanup_deploy_staging "\$revision" "\$archive_id"/u);
});

test("failed deploy preflight cleanup preserves routed services before maintenance transition", () => {
  const stopStart = serverScript.indexOf("stop_routed_services() {");
  const stopEnd = serverScript.indexOf("\nstop_tunnel_on_failure() {", stopStart);
  const cleanupStart = serverScript.indexOf("cleanup_failed_deploy() {");
  const cleanupEnd = serverScript.indexOf("\ninstall_action_exit_trap() {", cleanupStart);
  const result = spawnSync("bash", ["-c", [
    serverScript.slice(stopStart, stopEnd),
    serverScript.slice(cleanupStart, cleanupEnd),
    "application_services=(public-site hub email-worker)",
    "deploy_diagnostics_enabled=false",
    "maintenance_transition_started=false",
    "deploy_migrator_log_path=",
    "compose() { [[ \"$1\" == stop ]] || return 91; return 0; }",
    "cleanup_deploy_migrator_log() { return 0; }",
    "verify_cleanup_target() { return 0; }",
    "cleanup_deploy_staging() { printf 'staging-cleaned\\n'; return 0; }",
    "revision=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "archive_id=bbbbbbbbbbbbbbbbbbbbbbbb",
    "trap 'cleanup_failed_deploy \"$?\"' EXIT",
    "assert_backup_encryption_ready() { return 1; }",
    "assert_backup_encryption_ready || exit 23",
  ].join("\n")], { encoding: "utf8" });

  assert.ok(stopStart >= 0 && stopEnd > stopStart && cleanupStart >= 0 && cleanupEnd > cleanupStart);
  assert.equal(result.status, 23, result.stderr);
  assert.match(result.stdout, /staging-cleaned/u);
  assert.doesNotMatch(result.stderr, /Routed service stop (?:confirmed|could not be confirmed)/u,
    "a backup-encryption refusal before maintenance must not stop active routed services");
});

test("failed deploy cleanup reports maintenance and Tunnel state after stopping routed services", { skip: process.platform !== "linux" ? "Requires Linux Bash." : false }, () => {
  const cleanupStart = serverScript.indexOf("cleanup_failed_deploy() {");
  const cleanupEnd = serverScript.indexOf("\ninstall_action_exit_trap() {", cleanupStart);
  const cleanup = serverScript.slice(cleanupStart, cleanupEnd);
  const result = spawnSync("bash", ["-c", [
    cleanup,
    "revision=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "archive_id=bbbbbbbbbbbbbbbbbbbbbbbb",
    "maintenance_transition_started=true",
    "deploy_diagnostics_enabled=true",
    "deploy_resume_confirmed=false",
    "maintenance_path=/dev/null",
    "migration_guard_path=/__virki_test_migration_guard",
    "deploy_tunnel_stop_result=not_attempted",
    "cleanup_deploy_migrator_log() { return 0; }",
    "stop_routed_services() { deploy_tunnel_stop_result=confirmed; printf 'routed-services-stopped\\n'; return 0; }",
    "verify_cleanup_target() { return 0; }",
    "cleanup_deploy_staging() { return 0; }",
    "cleanup_failed_deploy 23",
  ].join("\n")], { encoding: "utf8" });

  assert.equal(result.status, 23);
  assert.match(result.stdout, /routed-services-stopped/u);
  assert.match(result.stderr, /VIRKI_DEPLOY_RESULT=interrupted maintenance=active tunnel_stop=confirmed staging=ok migrator_log=ok primary_status=23/u);
});

test("successful service resume followed by staging cleanup failure reports the completed production state", { skip: process.platform !== "linux" ? "Requires Linux Bash." : false }, () => {
  const resumeStart = serverScript.indexOf("resume_services() {");
  const resumeEnd = serverScript.indexOf("\ninstall_source() {", resumeStart);
  const cleanupStart = serverScript.indexOf("cleanup_failed_deploy() {");
  const cleanupEnd = serverScript.indexOf("\ninstall_action_exit_trap() {", cleanupStart);
  const trapStart = cleanupEnd + 1;
  const trapEnd = serverScript.indexOf("\ncleanup_failed_first_install() {", trapStart);
  const temporary = mkdtempSync(path.join(os.tmpdir(), "virki-deploy-resumed-cleanup-"));
  const maintenancePath = path.join(temporary, "maintenance");
  writeFileSync(maintenancePath, "maintenance\n");
  const runner = [
    serverScript.slice(resumeStart, resumeEnd),
    serverScript.slice(cleanupStart, cleanupEnd),
    serverScript.slice(trapStart, trapEnd),
    `root='${temporary}'`,
    `maintenance_path='${maintenancePath}'`,
    `migration_guard_path='${path.join(temporary, "migration-guard")}'`,
    `verification_path='${path.join(temporary, "verification")}'`,
    "action=deploy",
    "deploy_resume_confirmed=false",
    "maintenance_transition_started=true",
    "deploy_migrator_log_path=",
    "revision=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "archive_id=bbbbbbbbbbbbbbbbbbbbbbbb",
    "application_services=(hub oidc-issuer)",
    "deploy_diagnostics_enabled=true",
    "tunnel_state=stopped",
    "compose() { if [[ \"$1 $2 $3\" == 'up --detach cloudflared' ]]; then tunnel_state=running; elif [[ \"$1 $2\" == 'stop cloudflared' ]]; then tunnel_state=stopped; fi; return 0; }",
    "assert_tunnel_stopped() { [[ \"$tunnel_state\" == stopped ]]; }",
    "assert_tunnel_running() { [[ \"$tunnel_state\" == running && ! -e \"$maintenance_path\" && ! -L \"$maintenance_path\" ]]; }",
    "assert_no_maintenance() { [[ ! -e \"$maintenance_path\" && ! -L \"$maintenance_path\" && ! -e \"$migration_guard_path\" && ! -L \"$migration_guard_path\" ]]; }",
    "recover_interrupted_verified_resume() { :; }",
    "assert_backup_verified() { :; }",
    "run_migration_status() { :; }",
    "verify_migration_schema() { :; }",
    "reconcile_application_database_roles() { :; }",
    "activate_source() { :; }",
    "assert_revisions() { :; }",
    "assert_loopback_ports() { :; }",
    "assert_production_mail_worker_ready() { :; }",
    "assert_health() { :; }",
    "sync() { :; }",
    "stop_routed_services() { printf 'unexpected routed-service stop\\n' >&2; return 0; }",
    "cleanup_deploy_migrator_log() { return 0; }",
    "verify_cleanup_target() { return 0; }",
    "cleanup_deploy_staging() { printf 'staging cleanup failed\\n' >&2; return 1; }",
    "install_action_exit_trap",
    "resume_services true",
    "exit 0",
  ].join("\n");

  try {
    assert.ok(resumeStart >= 0 && resumeEnd > resumeStart && cleanupStart >= 0 && cleanupEnd > cleanupStart);
    assert.ok(trapEnd > trapStart);
    const result = spawnSync("bash", ["-c", runner], { encoding: "utf8", timeout: 5_000 });
    assert.equal(result.error, undefined, String(result.error));
    assert.equal(result.status, 1, result.stderr);
    assert.match(result.stderr, /VIRKI_DEPLOY_RESULT=completed_cleanup_failed maintenance=inactive tunnel=running staging=failed migrator_log=ok post_resume_status=0/u);
    assert.match(result.stderr, /deployment completed/i);
    assert.doesNotMatch(result.stderr, /unexpected routed-service stop/u,
      "a staging cleanup failure after verified resume must not stop the healthy production services");
  } finally {
    rmSync(temporary, { recursive: true, force: true });
  }
});

test("failed deploy cleanup reports routed-service stop failure separately and preserves the primary status", { skip: process.platform !== "linux" ? "Requires a Linux shell." : false }, () => {
  const stopStart = serverScript.indexOf("stop_routed_services() {");
  const stopEnd = serverScript.indexOf("\nstop_tunnel_on_failure() {", stopStart);
  const cleanupStart = serverScript.indexOf("cleanup_failed_deploy() {");
  const cleanupEnd = serverScript.indexOf("\ninstall_action_exit_trap() {", cleanupStart);
  const temporary = mkdtempSync(path.join(os.tmpdir(), "virki-deploy-stop-cleanup-"));
  const attemptsPath = path.join(temporary, "stop-attempts.txt");
  const stagingPath = path.join(temporary, "staging-cleaned.txt");
  const runner = [
    serverScript.slice(stopStart, stopEnd),
    serverScript.slice(cleanupStart, cleanupEnd),
    "application_services=(public-site hub email-worker)",
    "deploy_diagnostics_enabled=true",
    `attempts_path='${attemptsPath}'`,
    `staging_path='${stagingPath}'`,
    "revision=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "archive_id=bbbbbbbbbbbbbbbbbbbb",
    "maintenance_transition_started=true",
    "compose() { [[ \"$1\" == stop ]] || return 91; printf '%s\\n' \"$2\" >> \"$attempts_path\"; [[ \"$2\" != hub ]]; }",
    "cleanup_deploy_migrator_log() { return 0; }",
    "verify_cleanup_target() { return 0; }",
    "cleanup_deploy_staging() { printf '%s\\n' attempted > \"$staging_path\"; return 0; }",
    "cleanup_failed_deploy 23",
  ].join("\n");

  try {
    assert.ok(stopStart >= 0 && stopEnd > stopStart && cleanupStart >= 0 && cleanupEnd > cleanupStart);
    const result = spawnSync("bash", ["-c", runner], { encoding: "utf8", timeout: 5_000 });
    assert.equal(result.status, 23, result.stderr);
    assert.match(result.stderr, /Routed service stop could not be confirmed/u);
    assert.doesNotMatch(result.stderr, /Deployment staging cleanup could not be confirmed/u,
      "successful staging removal must not be reported as failed due to a service-stop error");
    for (const service of ["cloudflared", "public-site", "hub", "email-worker"]) {
      assert.match(result.stderr, new RegExp(`Routed service stop (?:confirmed|could not be confirmed) for ${service}\\.`, "u"),
        `stop result must be reported separately for ${service}`);
    }
    const diagnostic = createDeployDiagnostic(result, { remote: true, phase: "remote_deploy" });
    const cleanupDiagnostic = addCleanupDiagnostic(diagnostic, { status: 0 }, { remote: true });
    const formatted = formatDeployFailure("Remote deployment stopped.", cleanupDiagnostic);
    assert.equal(cleanupDiagnostic.remotePrimaryStatus, 23, "the remote diagnostic must preserve the primary exit status");
    assert.equal(cleanupDiagnostic.cleanupStatus, 0, "staging cleanup status must remain separate");
    assert.match(formatted, /Deployment result: interrupted\./u);
    assert.match(formatted, /Primary status: 23\./u, "the operator diagnostic must render the primary exit status");
    assert.match(formatted, /Remote cleanup: initial staging cleanup confirmed;/u,
      "the operator diagnostic must report the initial staging cleanup independently");
    assert.match(formatted, /The client staging-cleanup retry confirmed removal \(cleanup status=0\)\./u,
      "the operator diagnostic must report the staging cleanup retry status");
    assert.match(formatted,
      /routed service stops=cloudflared:confirmed,public-site:confirmed,hub:failed,email-worker:confirmed/u,
      "the formatted operator diagnostic must include safe per-service stop results");
    assert.equal(readFileSync(attemptsPath, "utf8").trim().split("\n").join(","),
      "cloudflared,public-site,hub,email-worker", "every routed service must be attempted after one stop fails");
    assert.equal(readFileSync(stagingPath, "utf8"), "attempted\n", "staging cleanup still runs after stop failure");
  } finally {
    rmSync(temporary, { recursive: true, force: true });
  }
});

test("first-install failure keeps PostgreSQL and staging cleanup reachable", () => {
  const firstInstallCleanup = serverScript.slice(serverScript.indexOf("cleanup_failed_first_install() {"), serverScript.indexOf("\nactivate_source() {"));
  const dispatchStart = serverScript.indexOf('if [[ "$action" == first-install ]]; then\n  trap \'cleanup_failed_first_install "$?"\' EXIT');
  const firstInstallStart = serverScript.indexOf("\n  first-install)\n", serverScript.indexOf('case "$action" in'));
  const firstInstallEnd = serverScript.indexOf("\n  first-install-recovery)", firstInstallStart);
  const firstInstall = serverScript.slice(firstInstallStart, firstInstallEnd);
  const migrationAt = firstInstall.indexOf("compose --profile migration run --rm --no-deps migrate");
  const trapClearAt = firstInstall.indexOf("trap - EXIT");

  assert.ok(dispatchStart >= 0, "first-install must register its cleanup handler before action dispatch");
  assert.match(firstInstallCleanup, /compose stop postgres[\s\S]*?cleanup_deploy_staging "\$revision" "\$archive_id"/u);
  assert.ok(migrationAt >= 0 && trapClearAt > migrationAt, "first-install must retain its failure handler through migrations");
  assert.doesNotMatch(firstInstall, /trap\s+['"][^\n]*EXIT/u, "first-install must keep its initial failure cleanup handler until success");
});

test("first install tolerates its own staged revision without allowing unrelated releases", () => {
  const check = serverScript.slice(serverScript.indexOf("verify_fresh_install_target() {"), serverScript.indexOf("\nverify_empty_first_install_recovery_database() {"));
  assert.match(check, /"\$source_marker_present" == true && "\$entry" == "\$release_dir\/\$revision" && -d "\$entry" && ! -L "\$entry"/u);
  assert.match(check, /if \[\[ "\$source_marker_present" == true \]\]; then\s+reconcile_optional_google_oidc_env_link "\$release_dir\/\$revision"\s+verify_revision\s+fi/u);
});

test("first-install recovery recognizes the extension provisioned before Prisma migration", () => {
  const recoveryStart = serverScript.indexOf("verify_empty_first_install_recovery_database() {");
  assert.ok(recoveryStart >= 0);
  const recoveryEnd = serverScript.indexOf("\nverify_first_install_recovery_has_no_application_rows() {", recoveryStart);
  const recovery = serverScript.slice(recoveryStart, recoveryEnd);
  assert.match(recovery, /extname NOT IN \('plpgsql', 'pgcrypto'\)/u);
  assert.match(recovery, /WHEN NOT EXISTS \([\s\S]*?namespace\.nspname = 'public'[\s\S]*?THEN 'empty-partial'/u);
});

test("first-install recovery allowlists every role created by the initial bootstrap", () => {
  const roleInitializer = readFileSync(new URL("../infra/postgres-init/10-virki-database-roles.sh", import.meta.url), "utf8");
  const rolesStart = roleInitializer.indexOf("-- Disable every application login before schema preflight");
  const rolesEnd = roleInitializer.indexOf("\\gexec", rolesStart);
  const bootstrapRolesBlock = roleInitializer.slice(rolesStart, rolesEnd);
  const bootstrapRoleNames = [...bootstrapRolesBlock.matchAll(/^\s+\('([^']+)'\)/gmu)].map((match) => match[1]);
  const recoveryStart = serverScript.indexOf("verify_empty_first_install_recovery_database() {");
  const recoveryEnd = serverScript.indexOf("\nverify_first_install_recovery_has_no_application_rows() {", recoveryStart);
  const recovery = serverScript.slice(recoveryStart, recoveryEnd);
  const allowlist = recovery.match(/rolname NOT IN \(([^)]*)\)/u)?.[1];

  assert.ok(bootstrapRolesBlock.length > 0, "the initial application-role block must exist");
  assert.ok(bootstrapRoleNames.length > 0, "the initial application-role block must create roles");
  assert.ok(allowlist, "first-install recovery must keep an explicit role allowlist");
  for (const roleName of bootstrapRoleNames) {
    assert.ok(allowlist.includes(`'${roleName}'`), `first-install recovery must allow the bootstrap role ${roleName}`);
  }
});

test("audit maintenance is restricted to the protected cleanup function and configured policy", () => {
  const roleInitializer = readFileSync(new URL("../infra/postgres-init/10-virki-database-roles.sh", import.meta.url), "utf8");
  const migration = readFileSync(new URL("../packages/database/prisma/migrations/20261019120000_runtime_audit_write_boundary/migration.sql", import.meta.url), "utf8");
  const compose = readFileSync(new URL("../infra/docker-compose.prod.yml", import.meta.url), "utf8");
  const contractStart = serverScript.indexOf("verify_first_install_role_contract() {");
  const contractEnd = serverScript.indexOf("\napply_first_install_database_roles() {", contractStart);
  const contract = serverScript.slice(contractStart, contractEnd);
  const recoveryStart = serverScript.indexOf("verify_empty_first_install_recovery_database() {");
  const recoveryEnd = serverScript.indexOf("\nverify_first_install_recovery_has_no_application_rows() {", recoveryStart);
  const recovery = serverScript.slice(recoveryStart, recoveryEnd);

  assert.match(roleInitializer, /AUDIT_LOG_RETENTION_DAYS=\$\{AUDIT_LOG_RETENTION_DAYS:-180\}/u);
  assert.match(roleInitializer, /CREATE TABLE IF NOT EXISTS virki_security\.audit_retention_policy/u);
  assert.match(roleInitializer, /ON CONFLICT \(singleton\) DO UPDATE SET retention_days = EXCLUDED\.retention_days/u);
  assert.doesNotMatch(roleInitializer, /GRANT INSERT \([^\n]*\) ON TABLE public\."AuditLog" TO virki_audit_maintenance/u);
  assert.match(migration, /CREATE OR REPLACE FUNCTION virki_security\.delete_expired_audit_logs\(\)/u);
  assert.match(migration, /FROM virki_security\.audit_retention_policy/u);
  assert.match(migration, /AUTH_AUDIT_LOG_CLEANUP/u);
  assert.match(compose, /AUDIT_LOG_RETENTION_DAYS: \$\{AUDIT_LOG_RETENTION_DAYS:-180\}/u);
  assert.match(compose, /MIGRATION_DATABASE_URL:[\s\S]*?AUDIT_LOG_RETENTION_DAYS: \$\{AUDIT_LOG_RETENTION_DAYS:-180\}/u);
  assert.match(migrationRunnerSource, /readAuditRetentionDays\(process\.env\.AUDIT_LOG_RETENTION_DAYS\)/u);
  assert.match(migrationRunnerSource, /command === "deploy" && exitCode === 0[\s\S]*?SET retention_days = \$\{auditRetentionDays\}[\s\S]*?Virki audit retention policy could not be reconciled/u);
  assert.match(contract, /NOT has_any_column_privilege\('virki_audit_maintenance', 'public\.\\"AuditLog\\"', 'INSERT'\)/u);
  assert.match(contract, /retention_days = \$audit_retention_days/u);
  assert.match(serverScript, /configured_audit_retention_days\(\)[\s\S]*?AUDIT_LOG_RETENTION_DAYS[\s\S]*?retention_days >= 1 && retention_days <= 3650/u);
  assert.match(contract, /delete_expired_audit_logs\(\)'/u);
  assert.match(recovery, /policy\.relname = 'audit_retention_policy'/u);
  assert.match(recovery, /routine\.proconfig IS DISTINCT FROM ARRAY\['search_path=pg_catalog'\]/u);
});

test("GHCR temporary Docker configuration cleanup removes generated subdirectories", () => {
  const pull = serverScript.slice(serverScript.indexOf("load_production_images() {"), serverScript.indexOf("\ncompose_args() {"));
  assert.match(pull, /trap 'rm -rf -- "\$auth_dir"' EXIT/u);
});

test("disposable backup-restore validation uses its own source directory and aborts on restore errors", () => {
  assert.match(backupRestoreScript, /fileURLToPath\(import\.meta\.url\)/u);
  assert.doesNotMatch(backupRestoreScript, /repositoryRoot = process\.cwd\(\)/u);
  assert.match(backupRestoreScript, /"pg_restore", "--exit-on-error", "--clean"/u);
});

test("archive path screening normalizes Windows separators before every sensitive check", () => {
  const check = deploymentScript.slice(deploymentScript.indexOf("function isSensitiveArchivePath(entry) {"), deploymentScript.indexOf("\nfunction requireSuccess("));
  assert.match(check, /const segments = normalizedEntry\.split\("\/"\)/u);
  assert.doesNotMatch(check, /\.test\(entry\)/u);
});

test("issuer discovery health checks do not mistake JSON response bodies for HTTP headers", () => {
  const check = serverScript.slice(serverScript.indexOf("assert_production_response_headers() {"), serverScript.indexOf("\ndatabase_query() {"));
  assert.match(check, /headers=\$\{headers%%\$'\\r\\n\\r\\n'\*\}/u);
  assert.match(check, /headers=\$\{headers%%\$'\\n\\n'\*\}/u);
});

test("first install requires an empty isolated Virki target and leaves legacy and Tunnel state untouched", () => {
  const firstInstall = serverScript.slice(serverScript.indexOf("  first-install)\n"), serverScript.indexOf("  stage)\n"));
  assert.match(serverScript, /verify_fresh_install_target\(\)[\s\S]*?current_link[\s\S]*?first_install_path[\s\S]*?project_containers[\s\S]*?project_volumes[\s\S]*?project_networks/u);
  assert.match(serverScript, /first_install_volume='virki-prod_virki_postgres_data'/u);
  assert.match(firstInstall, /compose up --detach postgres/u);
  assert.match(firstInstall, /compose --profile migration run --rm --no-deps migrate/u);
  assert.match(firstInstall, /run_migration_status[\s\S]*?verify_migration_schema[\s\S]*?verify_first_install_role_contract/u);
  assert.match(firstInstall, /activate_source[\s\S]*?write_first_install_marker/u);
  assert.doesNotMatch(firstInstall, /maintenance_on|create_verified_backup|cloudflared/u);
  assert.match(serverScript, /cleanup_failed_first_install\(\)[\s\S]*?compose stop postgres[\s\S]*?new Virki database volume was preserved/u);
  assert.match(serverScript, /Virki staging requires its Cloudflare Tunnel connector to remain stopped/u);
});

test("first install reconciles roles and proves migrator TCP login before Prisma migrations", () => {
  const firstInstall = serverScript.slice(serverScript.indexOf("  first-install)\n"), serverScript.indexOf("  first-install-recovery)\n"));
  const probe = serverScript.slice(serverScript.indexOf("migrator_network_authentication_result() {"), serverScript.indexOf("\nreport_first_install_migrator_pre_reconcile_state() {"));
  assert.match(firstInstall, /apply_first_install_database_roles[\s\S]*?verify_migrator_tcp_authentication[\s\S]*?compose --profile migration run --rm --no-deps migrate/u);
  assert.match(probe, /compose --profile migration run --rm --no-deps --entrypoint node migrate --input-type=module/u);
  assert.match(probe, /MIGRATION_DATABASE_URL[\s\S]*?SELECT current_user AS role/u);
  assert.match(probe, /url\.hostname !== "postgres"[\s\S]*?url\.port !== "5432"[\s\S]*?url\.pathname !== "\/virki"/u);
  assert.match(probe, /current_database\(\) AS database[\s\S]*?rows\[0\]\.database === "virki"/u);
  assert.match(probe, /AUTH=FAIL:TARGET_MISMATCH/u);
  assert.match(serverScript, /\[\[ "\$result" == AUTH=PASS \]\]/u);
  assert.doesNotMatch(probe, /127\.0\.0\.1|PGPASSWORD/u);
});

test("runtime DELETE grants stay aligned with the production least-privilege verifier", () => {
  const roleScript = readFileSync(new URL("../infra/postgres-init/10-virki-database-roles.sh", import.meta.url), "utf8");
  const privilegeDoc = readFileSync(new URL("../docs/database-privilege-transition.md", import.meta.url), "utf8");
  const granted = roleScript.match(/FOREACH table_name IN ARRAY ARRAY\[([\s\S]*?)\]\s+LOOP/u);
  const verified = serverScript.match(/relation\.relname NOT IN \(([^)]*)\) AND has_table_privilege\('virki_runtime', relation\.oid, 'DELETE'\)/u);
  const documented = privilegeDoc.match(/Its explicit `DELETE` allowlist contains ([^.]+)\./u);
  assert.ok(granted, "the runtime DELETE grant list must remain explicit");
  assert.ok(verified, "the production verifier must keep an explicit runtime DELETE allowlist");
  assert.ok(documented, "the privilege transition guide must document the runtime DELETE allowlist");
  const names = (value) => [...value.matchAll(/'([^']+)'/gu)].map((match) => match[1]).sort();
  assert.deepEqual(names(verified[1]), names(granted[1]));
  assert.deepEqual([...documented[1].matchAll(/`([^`]+)`/gu)].map((match) => match[1]).sort(), names(granted[1]));
});

test("partial first-install recovery is typed, exact-resource-only, and checkpointed", () => {
  const recovery = serverScript.slice(serverScript.indexOf("  first-install-recovery)\n"), serverScript.indexOf("  stage)\n"));
  const guard = serverScript.slice(serverScript.indexOf("verify_first_install_recovery_target() {"), serverScript.indexOf("\nverify_first_install_marker() {"));
  const projectGuard = serverScript.slice(serverScript.indexOf("verify_first_install_recovery_project() {"), serverScript.indexOf("\nverify_first_install_recovery_release() {"));
  const databaseGuard = serverScript.slice(serverScript.indexOf("verify_empty_first_install_recovery_database() {"), serverScript.indexOf("\nverify_first_install_recovery_has_no_application_rows() {"));
  const backup = serverScript.slice(serverScript.indexOf("create_first_install_recovery_backup() {"), serverScript.indexOf("\nassert_backup_verified() {"));
  assert.match(serverScript, /allowed_actions='[^']*first-install-recovery/u);
  assert.match(serverScript, /state_changing_actions='[^']*first-install-recovery/u);
  assert.match(guard, /exact retained partial-install source markers/u);
  assert.match(guard, /completion marker already exists/u);
  assert.match(guard, /unexpected hidden entry/u);
  assert.match(guard, /phase=\(prepared\|database-verified\)/u);
  assert.match(guard, /verify_first_install_recovery_project "\$recovery_prior_revision" "\$revision"[\s\S]*?verify_source_archive[\s\S]*?verify_image_manifest[\s\S]*?write_first_install_recovery_marker prepared/u);
  assert.match(guard, /verify_first_install_recovery_release "\$recovery_prior_revision" "\$prior_hash" true/u);
  assert.match(guard, /verify_first_install_recovery_release "\$revision" "\$recovery_archive_hash" true[\s\S]*?reconcile_optional_google_oidc_env_link "\$release_dir\/\$revision"/u);
  assert.match(guard, /\[\[ "\$current_target" == "\$release_dir\/\$revision" \]\]/u);
  assert.match(guard, /current\)[\s\S]*?\[\[ "\$progress_present" == true && "\$accepted_release_present" == true \]\]/u);
  assert.match(serverScript, /first_install_volume='virki-prod_virki_postgres_data'/u);
  assert.match(projectGuard, /com\.docker\.compose\.project[\s\S]*?\$first_install_volume[\s\S]*?another container uses the Virki network/u);
  assert.match(databaseGuard, /current_database\(\) <> 'virki'[\s\S]*?datname NOT IN[\s\S]*?migrated-candidate/u);
  assert.match(serverScript, /has_column_privilege[\s\S]*?createdAt[\s\S]*?virki_audit_log_created_at_guard[\s\S]*?timestamp_policy/u);
  assert.match(serverScript, /runtime_test\.rolname = 'virki_runtime_test'[\s\S]*?has_function_privilege\(runtime_test\.oid/u);
  assert.match(databaseGuard, /routine\.proname NOT IN \('delete_expired_audit_logs', 'enforce_audit_log_timestamp', 'lock_oidc_interaction_connection', 'lock_oidc_authorization'\)[\s\S]*?routine\.prosecdef OR pg_get_function_result\(routine\.oid\) IS DISTINCT FROM 'trigger'[\s\S]*?CASE WHEN to_regclass\('public\."AuditLog"'\) IS NULL THEN 0 ELSE 4 END/u);
  assert.match(serverScript, /oidc_lock_policy[\s\S]*?lock_oidc_interaction_connection[\s\S]*?lock_oidc_authorization[\s\S]*?has_any_column_privilege\('virki_issuer'/u);
  assert.match(databaseGuard, /virki_audit_log_created_at_guard[\s\S]*?tgfoid = to_regprocedure\('virki_security\.enforce_audit_log_timestamp\(\)'\)/u);
  assert.match(recovery, /elif \[\[ "\$recovery_database_state" == migrated-candidate \]\]; then[\s\S]*?assert_backup_verified[\s\S]*?Recovery found migrations applied before the prior checkpoint/u);
  assert.match(recovery, /apply_first_install_database_roles[\s\S]*?verify_migrator_tcp_authentication[\s\S]*?if \[\[ "\$recovery_database_state" == empty-partial \]\]; then[\s\S]*?compose --profile migration run/u);
  assert.match(recovery, /verify_empty_first_install_recovery_database[\s\S]*?report_first_install_migrator_pre_reconcile_state[\s\S]*?apply_first_install_database_roles/u);
  assert.match(recovery, /verify_first_install_recovery_has_no_application_rows[\s\S]*?write_first_install_recovery_marker database-verified/u);
  assert.match(backup, /pg_dump[^\n]*--format=custom[\s\S]*?docker network create --internal[\s\S]*?pg_restore --exit-on-error/u);
  assert.doesNotMatch(recovery + backup, /docker volume rm|docker volume prune|compose (?:down|rm)|--volumes/u);
});

test("first-install recovery is a main-SHA CI-gated production mutation", async () => {
  const calls = [];
  const result = await deployProduction({
    action: "first-install-recovery",
    config,
    inspectSource: () => {
      calls.push("source");
      return { branch: "main", revision };
    },
    verifyCi: ({ revision: observed }) => {
      calls.push(`ci:${observed}`);
      return { ok: false, lines: ["exact SHA gate blocked"] };
    },
    preflight: async () => assert.fail("Recovery preflight must not run before exact-SHA CI is green."),
    execute: () => assert.fail("Recovery must not contact production before exact-SHA CI is green."),
  });
  assert.deepEqual(calls, ["source", `ci:${revision}`]);
  assert.deepEqual(result, { status: 1, lines: ["exact SHA gate blocked"] });
  assert.match(deploymentScript, /first-install-recovery/u);
  assert.match(deploymentScript, /downloadProductionImages/u);
  assert.match(deploymentScript, /runRemoteScript\(action, source\.revision/u);
});

test("Linux first-install shell guard accepts only a pristine Virki target before image or database work", { skip: nativeLinuxHostSkip }, async (suite) => {
  const rootDirectory = mkdtempSync(path.join(os.tmpdir(), "virki-first-install-guard-"));
  const scriptPath = fileURLToPath(new URL("./production-server.sh", import.meta.url));
  const host = spawnSync("hostname", ["-s"], { encoding: "utf8" });
  assert.equal(host.status, 0);

  function fixture(mode = "empty", configure = () => {}) {
    const root = path.join(rootDirectory, `${mode}-${Math.random().toString(16).slice(2)}`);
    const temp = path.join(root, ".deploy-tmp");
    const releases = path.join(root, "releases");
    const backups = path.join(root, "backups");
    mkdirSync(temp, { recursive: true, mode: 0o700 });
    mkdirSync(releases, { mode: 0o700 });
    mkdirSync(backups, { mode: 0o700 });
    chmodSync(root, 0o700);
    const marker = ["role=production", "protocol=2", `hostname=${host.stdout.trim()}`, `path=${root}`, ""].join("\n");
    writeFileSync(path.join(root, ".virki-production-host"), marker, { mode: 0o600 });
    for (const name of [".env", ".env.oidc", ".env.oidc-data"]) writeFileSync(path.join(root, name), "", { mode: 0o600 });
    configure({ root, temp, releases, backups });

    const bin = path.join(rootDirectory, `bin-${mode}-${Math.random().toString(16).slice(2)}`);
    mkdirSync(bin, { mode: 0o700 });
    const callsPath = path.join(rootDirectory, `docker-${mode}-${Math.random().toString(16).slice(2)}.txt`);
    const dockerScript = [
      "#!/bin/sh",
      "set -eu",
      'printf \'%s\\n\' "$*" >> "$DOCKER_CALLS_FILE"',
      'if [ "$VIRKI_TEST_DOCKER_MODE" = recovery ]; then',
      '  case "$1" in',
      '    ps) case "$*" in *"label=com.docker.compose.project=virki-prod"*) printf "%s\\n" "$VIRKI_TEST_CONTAINER_ID" ;; *"volume=virki-prod_virki_postgres_data"*) if [ "$VIRKI_TEST_DOCKER_VARIANT" = consumer ]; then printf "%s\\n" "$VIRKI_TEST_OTHER_CONTAINER_ID"; fi; printf "%s\\n" "$VIRKI_TEST_CONTAINER_ID" ;; *) exit 2 ;; esac ;;',
      '    inspect) case "$3" in *".Config.Image"*) if [ "$VIRKI_TEST_DOCKER_VARIANT" = project ]; then printf "virki-other|postgres|postgres:17-alpine@sha256:b0f9560a2de083e2cc7382e75f808c7381a32852a7ec49117deedb300e552b24|exited|0|false\\n"; else printf "virki-prod|postgres|postgres:17-alpine@sha256:b0f9560a2de083e2cc7382e75f808c7381a32852a7ec49117deedb300e552b24|exited|0|false\\n"; fi ;; "{{len .Mounts}}") printf "2\\n" ;; *".Mounts"*) printf "bind||%s/releases/%s/infra/postgres-init/10-virki-database-roles.sh|/docker-entrypoint-initdb.d/10-virki-database-roles.sh|false;volume|virki-prod_virki_postgres_data|/var/lib/docker/volumes/virki-prod_virki_postgres_data/_data|/var/lib/postgresql/data|true;\\n" "$VIRKI_TEST_ROOT" "$VIRKI_TEST_PRIOR_REVISION" ;; *) exit 2 ;; esac ;;',
      '    volume) if [ "$VIRKI_TEST_DOCKER_VARIANT" = volume-label ]; then printf "virki-prod_virki_postgres_data|virki-other|virki_postgres_data\\n"; else printf "virki-prod_virki_postgres_data|virki-prod|virki_postgres_data\\n"; fi ;;',
      '    network) case "$4" in *".Containers"*) if [ "$VIRKI_TEST_DOCKER_VARIANT" = network-member ]; then printf "virki-prod-postgres-1|unexpected-service|\\n"; fi ;; *) if [ "$VIRKI_TEST_DOCKER_VARIANT" = network-label ]; then printf "virki-prod_default|virki-other\\n"; else printf "virki-prod_default|virki-prod\\n"; fi ;; esac ;;',
      '    *) exit 2 ;;',
      '  esac',
      '  exit 0',
      'fi',
      'if [ "$VIRKI_TEST_DOCKER_MODE" = container ] && [ "$1" = ps ]; then printf \'existing-container\\n\'; fi',
      'if [ "$VIRKI_TEST_DOCKER_MODE" = volume ] && [ "$1" = volume ]; then printf \'virki-prod_virki_postgres_data\\n\'; fi',
      'if [ "$VIRKI_TEST_DOCKER_MODE" = network ] && [ "$1" = network ]; then printf \'virki-prod_default\\n\'; fi',
    ].join("\n") + "\n";
    const dockerPath = path.join(bin, "docker");
    writeFileSync(dockerPath, dockerScript, { mode: 0o700 });
    chmodSync(dockerPath, 0o700);
    return { root, temp, releases, backups, bin, callsPath };
  }

  function runFirstInstall(target, dockerMode = "empty") {
    const result = spawnSync("bash", [
      scriptPath,
      "first-install",
      target.root,
      revision,
      "a".repeat(64),
      "b".repeat(24),
      "c".repeat(64),
      "d".repeat(24),
    ], {
      cwd: rootDirectory,
      encoding: "utf8",
      env: {
        ...process.env,
        PATH: `${target.bin}${path.delimiter}${process.env.PATH ?? ""}`,
        DOCKER_CALLS_FILE: target.callsPath,
        VIRKI_TEST_DOCKER_MODE: dockerMode,
      },
      timeout: 10_000,
    });
    return {
      status: result.status,
      output: `${result.stdout ?? ""}${result.stderr ?? ""}`,
      dockerCalls: existsSync(target.callsPath) ? readFileSync(target.callsPath, "utf8").trim().split(/\r?\n/u).filter(Boolean) : [],
    };
  }

  function runRecovery(target, dockerVariant = "valid") {
    const result = spawnSync("bash", [
      scriptPath,
      "first-install-recovery",
      target.root,
      revision,
      "a".repeat(64),
      "b".repeat(24),
      "c".repeat(64),
      "d".repeat(24),
    ], {
      cwd: rootDirectory,
      encoding: "utf8",
      env: {
        ...process.env,
        PATH: `${target.bin}${path.delimiter}${process.env.PATH ?? ""}`,
        DOCKER_CALLS_FILE: target.callsPath,
        VIRKI_TEST_DOCKER_MODE: "recovery",
        VIRKI_TEST_DOCKER_VARIANT: dockerVariant,
        VIRKI_TEST_CONTAINER_ID: "a".repeat(64),
        VIRKI_TEST_OTHER_CONTAINER_ID: "b".repeat(64),
        VIRKI_TEST_ROOT: target.root,
        VIRKI_TEST_PRIOR_REVISION: target.priorRevision ?? "e".repeat(40),
      },
      timeout: 10_000,
    });
    return {
      status: result.status,
      output: `${result.stdout ?? ""}${result.stderr ?? ""}`,
      dockerCalls: existsSync(target.callsPath) ? readFileSync(target.callsPath, "utf8").trim().split(/\r?\n/u).filter(Boolean) : [],
    };
  }

  function partialRecoveryFixture(mode, configure = () => {}) {
    const priorRevision = "e".repeat(40);
    const priorArchiveHash = "1".repeat(64);
    const acceptedArchiveHash = "a".repeat(64);
    const target = fixture(mode, ({ root, releases, backups }) => {
      const priorRelease = path.join(releases, priorRevision);
      mkdirSync(priorRelease, { mode: 0o700 });
      writeFileSync(path.join(priorRelease, ".virki-release"), `revision=${priorRevision}\narchive_sha256=${priorArchiveHash}\n`, { mode: 0o600 });
      for (const name of [".env", ".env.oidc", ".env.oidc-data"]) symlinkSync(path.join(root, name), path.join(priorRelease, name));
      writeFileSync(path.join(root, ".virki-source-state"), [
        `revision=${priorRevision}`,
        "source=verified-archive",
        "branch=main",
        "clean=true",
        "ci=success",
        `archive_sha256=${priorArchiveHash}`,
        "",
      ].join("\n"), { mode: 0o600 });
      writeFileSync(path.join(root, ".virki-deploy-revision"), `${priorRevision}\n`, { mode: 0o600 });
      writeFileSync(path.join(root, ".virki-first-install-recovery"), [
        `prior_revision=${priorRevision}`,
        `revision=${revision}`,
        `archive_sha256=${acceptedArchiveHash}`,
        "phase=prepared",
        "",
      ].join("\n"), { mode: 0o600 });
      configure({ root, releases, backups, priorRevision, priorArchiveHash, acceptedArchiveHash });
    });
    return { ...target, priorRevision, priorArchiveHash, acceptedArchiveHash };
  }

  try {
    await suite.test("recovery refuses a root without retained install source markers before Docker access", () => {
      const target = fixture("recovery-missing-source");
      const result = runRecovery(target);
      assert.equal(result.status, 1);
      assert.match(result.output, /exact retained partial-install source markers/u);
      assert.deepEqual(result.dockerCalls, []);
      assert.equal(existsSync(path.join(target.root, ".virki-first-install-recovery")), false);
    });

    await suite.test("recovery refuses unverified backup files before inspecting or starting PostgreSQL", () => {
      const target = partialRecoveryFixture("recovery-backup", ({ backups }) => writeFileSync(path.join(backups, "unclassified.dump"), "fixture", { mode: 0o600 }));
      const checkpoint = readFileSync(path.join(target.root, ".virki-first-install-recovery"), "utf8");
      const result = runRecovery(target);
      assert.equal(result.status, 1);
      assert.match(result.output, /backup directory contains unverified artifacts/u);
      assert.deepEqual(result.dockerCalls, []);
      assert.equal(readFileSync(path.join(target.root, ".virki-first-install-recovery"), "utf8"), checkpoint);
    });

    await suite.test("recovery accepts one current verified backup and rejects every other backup entry", () => {
      const backupName = "virki-20261010-120000-abcdef.dump.enc";
      const target = partialRecoveryFixture("recovery-verified-backup", ({ root, backups }) => {
        writeFileSync(path.join(backups, backupName), "", { mode: 0o600 });
        writeFileSync(path.join(root, ".virki-migration-verification"), [
          `revision=${revision}`,
          `backup_name=${backupName}`,
          "backup_sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          `verified_at=${new Date().toISOString()}`,
          "",
        ].join("\n"), { mode: 0o600 });
      });
      const result = runRecovery(target);
      assert.equal(result.status, 1);
      assert.doesNotMatch(result.output, /local: marker_path: readonly variable/u);
      assert.match(result.output, /Verified the exact retained partial first-install target/u);
      assert.match(result.output, /Verified GHCR provenance manifest is missing or unsafe/u);
      assert.ok(result.dockerCalls.some((call) => call.includes(".Config.Image")));

      writeFileSync(path.join(target.backups, "extra.dump"), "unexpected", { mode: 0o600 });
      writeFileSync(target.callsPath, "", { mode: 0o600 });
      const contaminated = runRecovery(target);
      assert.equal(contaminated.status, 1);
      assert.match(contaminated.output, /backup directory contains unverified artifacts/u);
      assert.deepEqual(contaminated.dockerCalls, []);
    });

    await suite.test("recovery refuses a stale but intact verified backup before image or database work", () => {
      const backupName = "virki-20261010-120000-abcdef.dump.enc";
      const target = partialRecoveryFixture("recovery-stale-backup", ({ root, backups }) => {
        writeFileSync(path.join(backups, backupName), "", { mode: 0o600 });
        writeFileSync(path.join(root, ".virki-migration-verification"), [
          `revision=${revision}`,
          `backup_name=${backupName}`,
          "backup_sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          `verified_at=${new Date(Date.now() - 86_401_000).toISOString()}`,
          "",
        ].join("\n"), { mode: 0o600 });
      });
      const checkpoint = readFileSync(path.join(target.root, ".virki-first-install-recovery"), "utf8");
      const result = runRecovery(target);
      assert.equal(result.status, 1);
      assert.match(result.output, /Verified backup is stale/u);
      assert.deepEqual(result.dockerCalls, []);
      assert.equal(readFileSync(path.join(target.root, ".virki-first-install-recovery"), "utf8"), checkpoint);
    });

    await suite.test("recovery accepts the pinned PostgreSQL image reference and safely repeats a prepared checkpoint", () => {
      const target = partialRecoveryFixture("recovery-valid");
      const checkpointPath = path.join(target.root, ".virki-first-install-recovery");
      const checkpoint = readFileSync(checkpointPath, "utf8");
      for (let attempt = 0; attempt < 2; attempt += 1) {
        const result = runRecovery(target);
        assert.equal(result.status, 1);
        assert.match(result.output, /Verified the exact retained partial first-install target/u);
        assert.match(result.output, /Verified GHCR provenance manifest is missing or unsafe/u);
        assert.ok(result.dockerCalls.some((call) => call.includes(".Config.Image")));
        assert.equal(readFileSync(checkpointPath, "utf8"), checkpoint);
      }
    });

    for (const [variant, reason] of [
      ["project", /identity or stopped state does not match/u],
      ["consumer", /another container uses the PostgreSQL volume/u],
      ["volume-label", /volume labels do not match/u],
      ["network-label", /network labels do not match/u],
      ["network-member", /another container uses the Virki network/u],
    ]) {
      await suite.test(`recovery refuses ${variant} identity collisions before image or database work`, () => {
        const target = partialRecoveryFixture(`recovery-${variant}`);
        const result = runRecovery(target, variant);
        assert.equal(result.status, 1);
        assert.match(result.output, reason);
        assert.ok(!result.output.includes("Verified GHCR provenance manifest is missing or unsafe"));
        assert.ok(!result.dockerCalls.some((call) => call.includes("compose up")));
      });
    }

    await suite.test("recovery refuses a checkpoint bound to a different accepted SHA before Docker access", () => {
      const target = partialRecoveryFixture("recovery-sha");
      const checkpointPath = path.join(target.root, ".virki-first-install-recovery");
      writeFileSync(checkpointPath, readFileSync(checkpointPath, "utf8").replace(`revision=${revision}`, `revision=${"f".repeat(40)}`), { mode: 0o600 });
      const result = runRecovery(target);
      assert.equal(result.status, 1);
      assert.match(result.output, /does not match the accepted recovery source/u);
      assert.deepEqual(result.dockerCalls, []);
    });

    await suite.test("recovery refuses a symlinked production root before Docker access", () => {
      const target = partialRecoveryFixture("recovery-root-symlink");
      const alias = path.join(rootDirectory, "recovery-root-alias");
      symlinkSync(target.root, alias, "dir");
      const result = runRecovery({ ...target, root: alias });
      assert.equal(result.status, 1);
      assert.match(result.output, /Pre-provisioned production root does not match/u);
      assert.deepEqual(result.dockerCalls, []);
    });

    await suite.test("recovery refuses an unexpected release symlink before Docker access", () => {
      const target = partialRecoveryFixture("recovery-release-symlink");
      symlinkSync(path.join(target.root, ".env"), path.join(target.releases, "unexpected-release-link"));
      const result = runRecovery(target);
      assert.equal(result.status, 1);
      assert.match(result.output, /release directory contains a non-directory entry/u);
      assert.deepEqual(result.dockerCalls, []);
    });

    await suite.test("pristine root passes all collision checks before missing-image failure", () => {
      const target = fixture();
      const result = runFirstInstall(target);
      assert.equal(result.status, 1);
      assert.match(result.output, /Verified GHCR provenance manifest is missing or unsafe/u);
      assert.deepEqual(result.dockerCalls.map((call) => call.split(" ")[0]), ["ps", "volume", "network"]);
      assert.ok(!result.dockerCalls.some((call) => call.includes("compose up")));
    });

    await suite.test("active source link blocks without Docker calls", () => {
      const target = fixture("current", ({ root, releases }) => {
        mkdirSync(path.join(releases, revision));
        symlinkSync(`releases/${revision}`, path.join(root, "current"));
      });
      const result = runFirstInstall(target);
      assert.equal(result.status, 1);
      assert.match(result.output, /current release is already active/u);
      assert.deepEqual(result.dockerCalls, []);
    });

    await suite.test("an unrelated pre-existing release directory blocks before Docker work", () => {
      const target = fixture("release", ({ releases }) => mkdirSync(path.join(releases, revision)));
      const result = runFirstInstall(target);
      assert.equal(result.status, 1);
      assert.match(result.output, /First install refused because an unrelated release already exists\./u);
      assert.deepEqual(result.dockerCalls, []);
    });

    await suite.test("partial source metadata blocks without Docker calls", () => {
      const target = fixture("partial", ({ root }) => writeFileSync(path.join(root, ".virki-source-state"), "partial\n", { mode: 0o600 }));
      const result = runFirstInstall(target);
      assert.equal(result.status, 1);
      assert.match(result.output, /source state is incomplete/u);
      assert.deepEqual(result.dockerCalls, []);
    });

    await suite.test("retained backup blocks before loading images", () => {
      const target = fixture("backup", ({ backups }) => writeFileSync(path.join(backups, "retained.dump"), "fixture", { mode: 0o600 }));
      const result = runFirstInstall(target);
      assert.equal(result.status, 1);
      assert.match(result.output, /backup directory is not empty/u);
      assert.deepEqual(result.dockerCalls, []);
    });

    for (const collision of ["container", "volume", "network"]) {
      await suite.test(`${collision} collision blocks before loading images`, () => {
        const target = fixture(collision);
        const result = runFirstInstall(target, collision);
        assert.equal(result.status, 1);
        assert.match(result.output, new RegExp(`${collision === "container" ? "project containers" : collision === "volume" ? "PostgreSQL volume" : "project network"} already exist`, "u"));
        assert.ok(!result.output.includes("Verified GHCR provenance manifest is missing or unsafe"));
        assert.ok(!result.dockerCalls.some((call) => call.includes("compose up")));
      });
    }
  } finally {
    rmSync(rootDirectory, { recursive: true, force: true });
  }
});

test("Virki staging is private, bounded, loopback-only, and does not start Tunnel", () => {
  const stage = serverScript.slice(serverScript.indexOf("  stage)\n"), serverScript.indexOf("  first-admin-bootstrap)\n"));
  assert.match(stage, /verify_first_install_marker[\s\S]*?verify_first_install_volume[\s\S]*?assert_tunnel_stopped[\s\S]*?assert_staging_ports_available/u);
  assert.match(stage, /export PUBLIC_SITE_PORT=13000[\s\S]*?export HUB_PORT=13001/u);
  assert.match(serverScript, /readonly staging_application_services=\(public-site hub oidc-issuer session-cleanup\)/u);
  assert.match(stage, /assert_staging_mail_worker_stopped[\s\S]*?compose up --detach "\$\{staging_application_services\[@\]\}"[\s\S]*?assert_revisions "\$\{staging_application_services\[@\]\}"[\s\S]*?assert_loopback_ports[\s\S]*?assert_health[\s\S]*?assert_staging_mail_worker_stopped/u);
  assert.doesNotMatch(stage, /compose up --detach "\$\{application_services\[@\]\}"/u);
  assert.doesNotMatch(stage, /compose up[^\n]*cloudflared/u);
  const workerGate = serverScript.slice(serverScript.indexOf("assert_staging_mail_worker_stopped() {"), serverScript.indexOf("stop_stage_after_failure() {"));
  assert.match(workerGate, /compose ps --all --quiet email-worker/u);
  assert.match(workerGate, /docker inspect --format [^\n]*\.State\.Status[^\n]*\.State\.Running[^\n]*\.State\.Restarting/u);
  assert.match(workerGate, /docker inspect --format [^\n]*\.HostConfig\.RestartPolicy\.Name/u,
    "staging cannot accept a stopped worker with an inherited auto-restart policy");
  assert.match(workerGate, /virki-prod\|email-worker\|created\|false\|false/u);
  assert.match(workerGate, /virki-prod\|email-worker\|exited\|false\|false/u);
  assert.doesNotMatch(workerGate, /--status running/u,
    "checking running containers alone would miss a restart-policy worker in a restarting state");
  assert.doesNotMatch(workerGate, /compose (?:up|start|run|stop) /u,
    "worker readiness inspection must not mutate the worker");
  assert.ok(serverScript.includes('"127.0.0.1:$expected_port"'));
  const stageCleanup = serverScript.slice(serverScript.indexOf("stop_stage_after_failure() {"), serverScript.indexOf("is_valid_dns_hostname() {"));
  assert.match(stageCleanup, /compose stop "\$\{staging_application_services\[@\]\}"/u);
  assert.doesNotMatch(stageCleanup, /compose stop "\$\{application_services\[@\]\}"/u,
    "failed staging cannot stop a worker it never started or owned");
  assert.doesNotMatch(stageCleanup, /compose stop (?:postgres|cloudflared)/u);
  assert.doesNotMatch(stageCleanup, /cloudflared/u);
});

test("staging worker guard rejects actual running/restarting/unknown container states without touching Docker", {
  skip: !existsSync(process.platform === "win32" ? "C:\\Program Files\\Git\\bin\\bash.exe" : "/bin/bash")
    ? "An isolated Bash parser is required to exercise the worker guard with stubbed commands."
    : false
}, () => {
  const bashExecutable = process.platform === "win32" ? "C:\\Program Files\\Git\\bin\\bash.exe" : "/bin/bash";
  const start = serverScript.indexOf("assert_staging_mail_worker_stopped() {");
  const end = serverScript.indexOf("\n}\n", start);
  assert.ok(start >= 0 && end > start, "the exact source function must be extracted");
  const sourceFunction = serverScript.slice(start, end + 3);
  const fixture = `set -euo pipefail
compose() {
  [[ "$*" == 'ps --all --quiet email-worker' ]] || exit 98
  [[ "\${STUB_COMPOSE_FAIL:-0}" == 0 ]] || return 1
  printf '%s\\n' "\${STUB_WORKER_IDS:-}"
}
docker() {
  [[ "$1" == inspect && "$2" == --format && "$#" == 4 ]] || exit 98
  [[ "\${STUB_DOCKER_FAIL:-0}" == 0 ]] || return 1
  if [[ "$4" == worker-safe ]]; then
    printf '%s\\n' 'virki-prod|email-worker|exited|false|false|no'
  else
    printf '%s\\n' "\${STUB_DOCKER_IDENTITY:-}"
  fi
}
fail() { printf '%s\\n' 'worker-gate-rejected' >&2; exit 79; }
${sourceFunction}
assert_staging_mail_worker_stopped
`;
  const check = (env, expectedStatus) => {
    const child = spawnSync(bashExecutable, ["--noprofile", "--norc", "-s"], {
      input: fixture,
      encoding: "utf8",
      timeout: 5_000,
      windowsHide: true,
      env: { ...process.env, PATH: "/__virki_no_external_commands__", ...env }
    });
    assert.equal(child.error, undefined, String(child.error));
    assert.equal(child.status, expectedStatus, `unexpected worker-guard result: ${child.stderr}`);
  };
  check({}, 0);
  check({ STUB_WORKER_IDS: "worker-safe" }, 0);
  check({ STUB_WORKER_IDS: "worker-unknown", STUB_DOCKER_IDENTITY: "virki-prod|email-worker|created|false|false|no" }, 0);
  for (const state of [
    "virki-prod|email-worker|running|true|false|no",
    "virki-prod|email-worker|restarting|true|true|no",
    "virki-prod|email-worker|paused|true|false|no",
    "virki-prod|email-worker|dead|false|false|no",
    "virki-prod|email-worker|exited|false|false|unless-stopped",
    "virki-prod|email-worker|created|false|false|always",
    "virki-prod|email-worker|exited|false|false|on-failure",
    "virki-prod|email-worker|exited|false|false|",
    "another-project|email-worker|exited|false|false|no",
    "virki-prod|hub|exited|false|false|no",
    "garbage"
  ]) check({ STUB_WORKER_IDS: "worker-unknown", STUB_DOCKER_IDENTITY: state }, 79);
  check({ STUB_WORKER_IDS: "worker-safe\nworker-unknown", STUB_DOCKER_IDENTITY: "virki-prod|email-worker|restarting|false|true|no" }, 79);
  check({ STUB_WORKER_IDS: "worker-unknown", STUB_DOCKER_FAIL: "1" }, 79);
  check({ STUB_COMPOSE_FAIL: "1" }, 79);
});

test("production Tunnel requires running, configured SMTP email-worker readiness, never a restarting or missing worker", () => {
  const start = serverScript.indexOf("assert_production_mail_worker_ready() {");
  const end = serverScript.indexOf("\n}\n", start);
  assert.ok(start >= 0 && end > start, "production needs a dedicated fail-closed mail-worker gate");
  const guard = serverScript.slice(start, end + 3);
  assert.match(guard, /compose ps --all --quiet email-worker/u);
  assert.match(guard, /docker inspect --format [^\n]*\.State\.Status[^\n]*\.State\.Running[^\n]*\.State\.Restarting/u);
  assert.match(guard, /getEmailTransportStatus/u, "the actual worker transport validator must reject incomplete SMTP config");
  assert.match(guard, /current_user.{0,160}virki_email_worker/su,
    "production readiness must authenticate the configured worker database identity");
  assert.match(guard, /session_user.{0,160}virki_email_worker/su,
    "a role switch must not disguise a different login identity");
  assert.match(guard, /prisma\.\$queryRawUnsafe\("SELECT current_user AS role, session_user AS session_role"\)/u,
    "the database identity check must query through the worker's configured Prisma URL");
  const bashExecutable = process.platform === "win32" ? "C:\\Program Files\\Git\\bin\\bash.exe" : "/bin/bash";
  if (existsSync(bashExecutable)) {
    const fixture = `set -euo pipefail
compose() {
  if [[ "$*" == 'ps --all --quiet email-worker' ]]; then
    [[ "\${STUB_COMPOSE_FAIL:-0}" == 0 ]] || return 1
    printf '%s\\n' "\${STUB_WORKER_IDS:-}"
  elif [[ "$1" == exec && "$2" == -T && "$3" == email-worker && "$*" == *'current_user'* ]]; then
    [[ "\${STUB_DATABASE_ROLE:-}" == virki_email_worker ]]
  elif [[ "$1" == exec && "$2" == -T && "$3" == email-worker ]]; then
    [[ "\${STUB_SMTP_CONFIGURED:-0}" == 1 ]]
  else
    exit 98
  fi
}
docker() {
  [[ "$1" == inspect && "$2" == --format && "$#" == 4 ]] || exit 98
  [[ "\${STUB_DOCKER_FAIL:-0}" == 0 ]] || return 1
  printf '%s\\n' "\${STUB_DOCKER_IDENTITY:-}"
}
fail() { exit 79; }
${guard}
assert_production_mail_worker_ready
`;
    const check = (env, expectedStatus) => {
      const child = spawnSync(bashExecutable, ["--noprofile", "--norc", "-s"], {
        input: fixture, encoding: "utf8", timeout: 5_000, windowsHide: true,
        env: { ...process.env, PATH: "/__virki_no_external_commands__", ...env }
      });
      assert.equal(child.error, undefined, String(child.error));
      assert.equal(child.status, expectedStatus, `mail readiness result: ${child.stderr}`);
    };
    const valid = { STUB_WORKER_IDS: "worker-a", STUB_DOCKER_IDENTITY: "virki-prod|email-worker|running|true|false|0", STUB_DATABASE_ROLE: "virki_email_worker", STUB_SMTP_CONFIGURED: "1" };
    check(valid, 0);
    check({ ...valid, STUB_DATABASE_ROLE: "virki_runtime" }, 79);
    check({ ...valid, STUB_DATABASE_ROLE: "unavailable" }, 79);
    check({ ...valid, STUB_SMTP_CONFIGURED: "0" }, 79);
    for (const state of [
      "virki-prod|email-worker|restarting|false|true|2", "virki-prod|email-worker|exited|false|false|3",
      "virki-prod|email-worker|running|true|false|2", "another-project|email-worker|running|true|false|0",
      "virki-prod|hub|running|true|false|0", "garbage"
    ]) check({ ...valid, STUB_DOCKER_IDENTITY: state }, 79);
    check({ ...valid, STUB_WORKER_IDS: "" }, 79);
    check({ ...valid, STUB_WORKER_IDS: "worker-a\nworker-b" }, 79);
    check({ ...valid, STUB_COMPOSE_FAIL: "1" }, 79);
    check({ ...valid, STUB_DOCKER_FAIL: "1" }, 79);
  }
  for (const segment of [
    serverScript.slice(serverScript.indexOf("resume_services() {"), serverScript.indexOf("\ninstall_source() {")),
    serverScript.slice(serverScript.indexOf("  start)\n"), serverScript.indexOf("  restart)\n")),
    serverScript.slice(serverScript.indexOf("  restart)\n"), serverScript.indexOf("  start-tunnel)\n")),
    serverScript.slice(
      serverScript.indexOf("  start-tunnel)\n"),
      serverScript.indexOf("  stop)\n", serverScript.indexOf("  start-tunnel)\n")),
    ),
    serverScript.slice(serverScript.indexOf("  health)\n"), serverScript.indexOf("  logs)\n"))
  ]) {
    assert.match(segment, /assert_production_mail_worker_ready\s*\n\s*assert_health/u,
      "production health and Tunnel must refuse a non-ready email worker");
  }
  const stage = serverScript.slice(serverScript.indexOf("  stage)\n"), serverScript.indexOf("  first-admin-bootstrap)\n"));
  assert.doesNotMatch(stage, /assert_production_mail_worker_ready/u, "private staging must keep the email worker stopped");
});

test("production health uses GNU timeout across the Docker process boundary and blocks legacy database roles", {
  skip: process.platform !== "linux" ? "Requires Linux and GNU coreutils timeout." : false,
}, async (t) => {
  const gnuTimeoutExecutable = ["gnutimeout", "timeout"].find((command) => {
    const version = spawnSync(command, ["--version"], { encoding: "utf8" });
    return version.status === 0 && /GNU coreutils/u.test(version.stdout);
  });
  assert.ok(gnuTimeoutExecutable, "the regression must exercise the real GNU timeout executable");
  const gnuTimeoutPath = (process.env.PATH ?? "/usr/bin:/bin")
    .split(path.delimiter)
    .map((directory) => path.join(directory, gnuTimeoutExecutable))
    .find(existsSync);
  assert.ok(gnuTimeoutPath, `GNU timeout ${gnuTimeoutExecutable} must resolve from PATH`);

  const shellFunction = (name) => {
    const start = serverScript.indexOf(`${name}() {`);
    assert.ok(start >= 0, `production-server.sh must define ${name}()`);
    const end = serverScript.indexOf("\n}\n", start);
    assert.ok(end > start, `production-server.sh must close ${name}()`);
    return serverScript.slice(start, end + 2);
  };
  const fixture = String.raw`set -euo pipefail
root="$STUB_ROOT"
source_dir="$STUB_ROOT"
fail() { printf 'DENIED:%s\n' "$1" >&2; exit 80; }
${shellFunction("compose_args")}
${shellFunction("compose")}
${shellFunction("is_valid_dns_hostname")}
${shellFunction("assert_service_database_roles")}
${shellFunction("assert_production_response_headers")}
${shellFunction("assert_health")}
assert_health
compose up --detach cloudflared
`;
  const directory = mkdtempSync(path.join(os.tmpdir(), "virki-health-timeout-"));
  const binDirectory = path.join(directory, "bin");
  const dockerLog = path.join(directory, "docker.log");
  const tunnelLog = path.join(directory, "tunnel.log");
  const httpLog = path.join(directory, "http.log");
  mkdirSync(binDirectory);
  symlinkSync(gnuTimeoutPath, path.join(binDirectory, "timeout"));

  const dockerExecutable = path.join(binDirectory, "docker");
  writeFileSync(dockerExecutable, String.raw`#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$STUB_DOCKER_LOG"
[[ "$1" == compose ]] || exit 90
shift
while (($#)); do
  case "$1" in
    port)
      shift
      [[ "$#" == 2 && ( "$1" == public-site || "$1" == hub ) ]] || exit 91
      printf '127.0.0.1:%s\n' "$STUB_HTTP_PORT"
      exit 0
      ;;
    exec)
      shift
      [[ "$1" == -T ]] || exit 92
      shift
      service=$1
      shift
      if [[ "$*" == *session-role-healthcheck.ts* ]]; then
        [[ "$#" == 5 && "$1" == node && "$2" == --import && "$3" == tsx && "$4" == packages/database/src/session-role-healthcheck.ts ]] || exit 93
        role=$5
        case "$service:$role" in
          hub:hub|oidc-issuer:issuer|session-cleanup:session-cleanup) ;;
          *) exit 94 ;;
        esac
        [[ "$STUB_LEGACY_SERVICE" != "$service" ]] || exit 1
        [[ "$STUB_TIMEOUT_SERVICE" != "$service" ]] || exit 124
        exit 0
      fi
      [[ "$#" == 3 && "$1" == node && "$2" == -e ]] || exit 95
      case "$3" in
        *VIRKI_PORTAL_HOSTNAME*) printf 'portal.example.test' ;;
        *VIRKI_HUB_HOSTNAME*) printf 'hub.example.test' ;;
        *VIRKI_HUB_PERIMETER_MODE*) printf 'native' ;;
        *VIRKI_OIDC_ISSUER*) printf 'https://portal.example.test' ;;
        *) exit 96 ;;
      esac
      exit 0
      ;;
    up)
      shift
      [[ "$#" == 2 && "$1" == --detach && "$2" == cloudflared ]] || exit 97
      printf 'started\n' >> "$STUB_TUNNEL_LOG"
      exit 0
      ;;
    *) shift ;;
  esac
done
exit 98
`, { mode: 0o755 });
  chmodSync(dockerExecutable, 0o755);

  const httpServerSource = String.raw`import { appendFileSync } from "node:fs";
import { createServer } from "node:http";
const server = createServer((request, response) => {
    const requestPath = new URL(request.url ?? "/", "http://localhost").pathname;
    appendFileSync(process.env.STUB_HTTP_LOG, request.method + " " + request.headers.host + " " + requestPath + "\\n");
    const isPortal = requestPath === "/.well-known/openid-configuration";
    const isPublic = requestPath === "/";
    const referrerPolicy = isPortal || isPublic ? "no-referrer" : "strict-origin";
    response.setHeader("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'");
    response.setHeader("Permissions-Policy", "camera=(), geolocation=(), microphone=()");
    response.setHeader("Referrer-Policy", referrerPolicy);
    response.setHeader("Strict-Transport-Security", "max-age=31536000");
    response.setHeader("X-Content-Type-Options", "nosniff");
    response.setHeader("X-Frame-Options", "DENY");
    if (requestPath === "/admin/accounts") {
      response.writeHead(307, { Location: "https://hub.example.test/login?returnTo=%2Fadmin%2Faccounts" });
    } else if (isPortal) {
      response.writeHead(200, { "Content-Type": "application/json" });
      response.end('{"issuer":"https://portal.example.test","code_challenge_methods_supported":["S256"],"response_types_supported":["code"]}');
      return;
    } else {
      response.writeHead(200);
    }
    response.end();
  });
server.listen(0, "127.0.0.1", () => process.stdout.write(String(server.address().port) + "\\n"));
`;
  const httpServer = spawn(process.execPath, ["--input-type=module", "-e", httpServerSource], {
    detached: true,
    env: { ...process.env, STUB_HTTP_LOG: httpLog },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let httpServerStderr = "";
  httpServer.stderr.setEncoding("utf8").on("data", (chunk) => { httpServerStderr += chunk; });
  t.after(async () => {
    if (httpServer.exitCode === null && httpServer.signalCode === null) {
      const closed = new Promise((resolve) => httpServer.once("close", resolve));
      try { process.kill(-httpServer.pid, "SIGTERM"); } catch { httpServer.kill("SIGTERM"); }
      await closed;
    }
    rmSync(directory, { recursive: true, force: true });
  });
  const httpPort = await new Promise((resolve, reject) => {
    let output = "";
    httpServer.stdout.setEncoding("utf8").on("data", (chunk) => {
      output += chunk;
      const newline = output.indexOf("\\n");
      if (newline >= 0) {
        const port = Number(output.slice(0, newline));
        if (Number.isInteger(port) && port > 0) resolve(port);
        else reject(new Error(`Local health server returned an invalid port: ${output}`));
      }
    });
    httpServer.once("error", reject);
    httpServer.once("exit", (code, signal) => reject(new Error(`Local health server exited (${code ?? signal}): ${httpServerStderr}`)));
  });

  const run = (env = {}) => spawnSync("/bin/bash", ["--noprofile", "--norc", "-s"], {
    input: fixture,
    encoding: "utf8",
    timeout: 30_000,
    env: {
      ...process.env,
      PATH: `${binDirectory}${path.delimiter}${process.env.PATH ?? ""}`,
      STUB_ROOT: directory,
      STUB_DOCKER_LOG: dockerLog,
      STUB_TUNNEL_LOG: tunnelLog,
      STUB_HTTP_PORT: String(httpPort),
      STUB_LEGACY_SERVICE: "",
      STUB_TIMEOUT_SERVICE: "",
      ...env,
    },
  });
  const resetLogs = () => {
    writeFileSync(dockerLog, "");
    writeFileSync(tunnelLog, "");
    writeFileSync(httpLog, "");
  };

  resetLogs();
  const healthy = await run();
  const healthyDiagnostics = `docker=${readFileSync(dockerLog, "utf8")} requests=${readFileSync(httpLog, "utf8")} stdout=${healthy.stdout} stderr=${healthy.stderr}`;
  assert.equal(healthy.error, undefined, `${String(healthy.error)}\n${healthyDiagnostics}`);
  assert.equal(healthy.status, 0, `${healthy.stderr}\n${healthyDiagnostics}`);
  const healthyDockerCalls = readFileSync(dockerLog, "utf8");
  assert.match(healthyDockerCalls, /exec -T hub node --import tsx packages\/database\/src\/session-role-healthcheck\.ts hub/u);
  assert.match(healthyDockerCalls, /exec -T oidc-issuer node --import tsx packages\/database\/src\/session-role-healthcheck\.ts issuer/u);
  assert.match(healthyDockerCalls, /exec -T session-cleanup node --import tsx packages\/database\/src\/session-role-healthcheck\.ts session-cleanup/u);
  assert.match(readFileSync(tunnelLog, "utf8"), /started/u, "Tunnel may start only after assert_health passes");

  for (const service of ["hub", "oidc-issuer", "session-cleanup"]) {
    resetLogs();
    const legacy = await run({ STUB_LEGACY_SERVICE: service });
    assert.equal(legacy.error, undefined, String(legacy.error));
    assert.equal(legacy.status, 80, `legacy role in ${service}: ${legacy.stderr}`);
    assert.equal(readFileSync(tunnelLog, "utf8"), "", `legacy role in ${service} must keep Tunnel closed`);
  }

  resetLogs();
  const timedOut = await run({ STUB_TIMEOUT_SERVICE: "oidc-issuer" });
  assert.equal(timedOut.error, undefined, String(timedOut.error));
  assert.equal(timedOut.status, 80, timedOut.stderr);
  assert.equal(readFileSync(tunnelLog, "utf8"), "", "a failed identity probe must keep Tunnel closed");
});

test("production Compose uses the exact loaded runtime and migration image tags", () => {
  assert.match(serverScript, /--project-directory "\$source_dir\/infra"/u);
  const compose = readFileSync(new URL("../infra/docker-compose.prod.yml", import.meta.url), "utf8");
  assert.match(compose, /image: \$\{VIRKI_PRODUCTION_IMAGE:\?/u);
  assert.match(compose, /image: \$\{VIRKI_MIGRATOR_IMAGE:\?/u);
  assert.match(compose, /pull_policy: never/u);
  assert.doesNotMatch(compose, /^\s+build:/mu);
  assert.match(serverScript, /export VIRKI_PRODUCTION_IMAGE="virki-production-ci:\$revision"/u);
  assert.match(serverScript, /export VIRKI_MIGRATOR_IMAGE="virki-migrator-ci:\$revision"/u);
});

test("maintenance-off rejects the pinned PREPARED checkpoint before stopping or reconciling services", () => {
  const resumeStart = serverScript.indexOf("resume_services() {");
  const resumeEnd = serverScript.indexOf("\ninstall_source() {", resumeStart);
  const bashExecutable = process.platform === "win32" && existsSync("C:\\Program Files\\Git\\bin\\bash.exe")
    ? "C:\\Program Files\\Git\\bin\\bash.exe"
    : "bash";
  assert.ok(resumeStart >= 0 && resumeEnd > resumeStart);

  const runner = [
    "fail() { printf '%s\\n' \"$1\" >&2; exit 79; }",
    serverScript.slice(resumeStart, resumeEnd),
    "revision=3ff3b82dae97d3f34724e4fecff36db873e9c4db",
    "migration_guard_phase=PREPARED",
    "migration_guard_revision=\"$revision\"",
    "maintenance_path=/etc/hosts",
    "migration_guard_path=/dev/null",
    "application_services=(public-site hub)",
    "read_migration_guard() { :; }",
    "assert_migration_guard_verified() { [[ \"$migration_guard_phase\" == VERIFIED && \"$migration_guard_revision\" == \"$revision\" ]] || fail 'Migration checkpoint unverified: service resume forbidden.'; }",
    "recover_interrupted_verified_resume() { :; }",
    "assert_backup_verified() { printf 'backup-proof-ok\\n'; }",
    "install_action_exit_trap() { :; }",
    "compose() { printf 'compose %s\\n' \"$*\" >&2; return 0; }",
    "assert_tunnel_stopped() { :; }",
    "run_migration_status() { printf 'migration-status-ok\\n'; }",
    "verify_migration_schema() { printf 'schema-ok\\n'; }",
    "reconcile_application_database_roles() { printf 'roles-reconciled\\n'; }",
    "resume_services",
  ].join("\n");
  const result = spawnSync(bashExecutable, ["-c", runner], { encoding: "utf8", timeout: 5_000 });

  assert.equal(result.error, undefined, String(result.error));
  assert.equal(result.status, 79, result.stderr);
  assert.match(result.stdout, /backup-proof-ok/u, result.stderr);
  assert.doesNotMatch(result.stdout, /roles-reconciled/u,
    "a PREPARED checkpoint must never reconcile database roles through maintenance-off");
  assert.doesNotMatch(result.stderr, /compose stop cloudflared/u,
    "a PREPARED checkpoint must be rejected before changing routed-service state");
  assert.match(result.stderr, /Migration checkpoint unverified: service resume forbidden\./u);
});

test("prepared resume verifies the exact checkpoint before any resume side effects", () => {
  const resumeStart = serverScript.indexOf("resume_prepared_services() {");
  const resumeEnd = serverScript.indexOf("\ninstall_source() {", resumeStart);
  const bashExecutable = process.platform === "win32" && existsSync("C:\\Program Files\\Git\\bin\\bash.exe")
    ? "C:\\Program Files\\Git\\bin\\bash.exe"
    : "bash";
  assert.ok(resumeStart >= 0 && resumeEnd > resumeStart, "the pinned prepared resume entry point is missing");

  const run = (revision) => spawnSync(bashExecutable, ["-c", [
    "set -euo pipefail",
    "fail() { printf '%s\\n' \"$1\" >&2; exit 79; }",
    "tmp=$(mktemp -d)",
    "trap 'rm -rf -- \"$tmp\"' EXIT",
    "maintenance_path=\"$tmp/.virki-maintenance\"",
    "migration_guard_path=\"$tmp/.virki-migration-integrity-guard\"",
    "prepared_resume_pending_path=\"$tmp/.virki-prepared-resume-pending\"",
    ": > \"$maintenance_path\"",
    serverScript.slice(resumeStart, resumeEnd),
    "prepared_recovery_revision=3ff3b82dae97d3f34724e4fecff36db873e9c4db",
    `revision=${revision}`,
    "assert_prepared_recovery_verified() { printf 'checkpoint-verified\\n'; }",
    "resume_services() { printf 'services-resumed\\n'; }",
    "resume_prepared_services",
  ].join("\n")], { encoding: "utf8", timeout: 5_000 });

  const accepted = run("3ff3b82dae97d3f34724e4fecff36db873e9c4db");
  assert.equal(accepted.error, undefined, String(accepted.error));
  assert.equal(accepted.status, 0, accepted.stderr);
  assert.match(accepted.stdout, /checkpoint-verified[\s\S]*services-resumed/u);

  const rejected = run("f".repeat(40));
  assert.equal(rejected.error, undefined, String(rejected.error));
  assert.equal(rejected.status, 79, rejected.stderr);
  assert.equal(rejected.stdout, "", "a different staged SHA must fail before checkpoint or service handling");
  assert.match(rejected.stderr, /Prepared resume revision does not match the pinned accepted release\./u);

  assert.match(serverScript, /allowed_actions='[^']*maintenance-off-prepared/u);
  assert.match(serverScript, /state_changing_actions='[^']*maintenance-off-prepared/u,
    "prepared maintenance resume must acquire the production state lock");
  const actionStart = serverScript.indexOf("  maintenance-off-prepared)\n");
  const actionEnd = serverScript.indexOf("\n  status)\n", actionStart);
  assert.ok(actionStart >= 0 && actionEnd > actionStart, "the prepared maintenance action is not dispatched");
  const dispatched = spawnSync(bashExecutable, ["-c", [
    "set -euo pipefail",
    "action=maintenance-off-prepared",
    "resume_prepared_services() { printf 'prepared-resume-dispatched\\n'; }",
    'case "$action" in',
    serverScript.slice(actionStart, actionEnd),
    "esac",
  ].join("\n")], { encoding: "utf8", timeout: 5_000 });
  assert.equal(dispatched.error, undefined, String(dispatched.error));
  assert.equal(dispatched.status, 0, dispatched.stderr);
  assert.equal(dispatched.stdout, "prepared-resume-dispatched\n");
});

test("prepared resume restores the pinned VERIFIED orphan before checkpoint confirmation", () => {
  const resumeStart = serverScript.indexOf("resume_prepared_services() {");
  const resumeEnd = serverScript.indexOf("\ninstall_source() {", resumeStart);
  const bashExecutable = process.platform === "win32" && existsSync("C:\\Program Files\\Git\\bin\\bash.exe")
    ? "C:\\Program Files\\Git\\bin\\bash.exe"
    : "bash";
  assert.ok(resumeStart >= 0 && resumeEnd > resumeStart, "the pinned prepared resume entry point is missing");

  const result = spawnSync(bashExecutable, ["-c", [
    "set -euo pipefail",
    "fail() { printf '%s\\n' \"$1\" >&2; exit 79; }",
    "tmp=$(mktemp -d)",
    "trap 'rm -rf -- \"$tmp\"' EXIT",
    "maintenance_path=\"$tmp/.virki-maintenance\"",
    "migration_guard_path=\"$tmp/.virki-migration-integrity-guard\"",
    "prepared_resume_pending_path=\"$tmp/.virki-prepared-resume-pending\"",
    ": > \"$migration_guard_path\"",
    "prepared_recovery_revision=3ff3b82dae97d3f34724e4fecff36db873e9c4db",
    "revision=3ff3b82dae97d3f34724e4fecff36db873e9c4db",
    "migration_guard_phase=VERIFIED",
    "migration_guard_revision=\"$revision\"",
    serverScript.slice(resumeStart, resumeEnd),
    "recover_interrupted_verified_resume() { [[ \"$migration_guard_phase\" == VERIFIED && \"$migration_guard_revision\" == \"$prepared_recovery_revision\" ]] || fail 'Orphaned unverified migration guard requires independent recovery.'; printf 'revision=%s\\n' \"$revision\" > \"$maintenance_path\"; printf 'maintenance-restored\\n'; }",
    "assert_prepared_recovery_verified() { [[ \"$migration_guard_phase\" == VERIFIED && \"$migration_guard_revision\" == \"$prepared_recovery_revision\" && -f \"$maintenance_path\" && ! -L \"$maintenance_path\" ]] || fail 'Prepared recovery confirmation requires maintenance mode.'; printf 'checkpoint-verified\\n'; }",
    "resume_services() { printf 'services-resumed\\n'; }",
    "resume_prepared_services",
  ].join("\n")], { encoding: "utf8", timeout: 5_000 });

  assert.equal(result.error, undefined, String(result.error));
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /maintenance-restored[\s\S]*checkpoint-verified[\s\S]*services-resumed/u,
    "a pinned VERIFIED orphan must restore maintenance before ordinary resume checks");
});

test("pinned prepared recovery accepts a renewed backup proof while preserving the original backup identity", () => {
  const verifiedStart = serverScript.indexOf("assert_prepared_recovery_verified() {");
  const verifiedEnd = serverScript.indexOf("\n# Row counts of every table", verifiedStart);
  const bashExecutable = process.platform === "win32" && existsSync("C:\\Program Files\\Git\\bin\\bash.exe")
    ? "C:\\Program Files\\Git\\bin\\bash.exe"
    : "bash";
  assert.ok(verifiedStart >= 0 && verifiedEnd > verifiedStart, "the prepared checkpoint verification entry point is missing");

  const result = spawnSync(bashExecutable, ["-c", [
    "set -euo pipefail",
    "fail() { printf '%s\\n' \"$1\" >&2; exit 79; }",
    "tmp=$(mktemp -d)",
    "trap 'rm -rf -- \"$tmp\"' EXIT",
    "revision=3ff3b82dae97d3f34724e4fecff36db873e9c4db",
    "prepared_recovery_revision=3ff3b82dae97d3f34724e4fecff36db873e9c4db",
    "migration_guard_phase=VERIFIED",
    "migration_guard_revision=\"$revision\"",
    "migration_guard_backup_name=virki-20261217-120000-cafeba.dump.enc",
    `migration_guard_backup_hash=${"a".repeat(64)}`,
    "migration_guard_origin_name=virki-20261216-120000-deadbe.dump.enc",
    `migration_guard_origin_hash=${"b".repeat(64)}`,
    "maintenance_path=\"$tmp/.virki-maintenance\"",
    ": > \"$maintenance_path\"",
    "read_migration_guard() { :; }",
    "assert_prepared_recovery_services_stopped() { printf 'services-stopped\\n'; }",
    "assert_migration_guard_verified() {",
    "  [[ \"$migration_guard_phase\" == VERIFIED && \"$migration_guard_revision\" == \"$prepared_recovery_revision\" && \"$migration_guard_origin_name\" == virki-20261216-120000-deadbe.dump.enc && \"$migration_guard_origin_hash\" == \"$EXPECTED_ORIGIN_HASH\" ]] || fail 'The immutable original backup identity was not preserved.'",
    "  printf 'fresh-backup-proof-verified\\n'",
    "}",
    "run_migration_status() { printf 'migration-status-ok\\n'; }",
    "verify_migration_schema() { printf 'schema-ok\\n'; }",
    "verify_first_install_role_contract() { printf 'first-role-contract-ok\\n'; }",
    "verify_email_worker_role_contract() { printf 'worker-role-contract-ok\\n'; }",
    serverScript.slice(verifiedStart, verifiedEnd),
    "assert_prepared_recovery_verified",
  ].join("\n")], {
    encoding: "utf8",
    timeout: 5_000,
    env: { ...process.env, EXPECTED_ORIGIN_HASH: "b".repeat(64) },
  });

  assert.equal(result.error, undefined, String(result.error));
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /fresh-backup-proof-verified/u);
});

test("prepared Tunnel failure cleanup leaves services stopped and its retry restores them before checks", () => {
  const sourceFunction = (name) => {
    const start = serverScript.indexOf(`${name}() {`);
    const end = start >= 0 ? serverScript.indexOf("\n}\n", start) : -1;
    assert.ok(start >= 0 && end > start, `production function is missing: ${name}`);
    return serverScript.slice(start, end + 2);
  };
  const functions = [
    sourceFunction("assert_prepared_resume_pending_absent"),
    sourceFunction("assert_migration_guard_absent"),
    sourceFunction("assert_no_maintenance"),
    sourceFunction("read_migration_guard"),
    sourceFunction("assert_original_migration_backup"),
    sourceFunction("assert_prepared_resume_pending"),
    sourceFunction("clear_prepared_resume_pending"),
    sourceFunction("stop_routed_services"),
    sourceFunction("install_action_exit_trap"),
    sourceFunction("assert_tunnel_running"),
    ...(serverScript.includes("assert_tunnel_connected() {") ? [sourceFunction("assert_tunnel_connected")] : []),
    sourceFunction("prepared_tunnel_compose_override"),
    (() => {
      const start = serverScript.indexOf("start_prepared_tunnel() (");
      const end = start >= 0 ? serverScript.indexOf("\n)\n", start) : -1;
      return start >= 0 && end > start ? serverScript.slice(start, end + 2) : "";
    })(),
    sourceFunction("resume_prepared_tunnel_after_interruption"),
    sourceFunction("resume_prepared_services"),
  ].join("\n");
  const bashExecutable = process.platform === "win32" && existsSync("C:\\Program Files\\Git\\bin\\bash.exe")
    ? "C:\\Program Files\\Git\\bin\\bash.exe"
    : "bash";
  const temporaryDirectory = mkdtempSync(path.join(os.tmpdir(), "virki-prepared-handoff-recovery-"));
  const targetRevision = "3ff3b82dae97d3f34724e4fecff36db873e9c4db";
  const backupName = "virki-20000101-000000-deadbe.dump.enc";
  const backupPath = path.join(temporaryDirectory, "backups", backupName);
  const backupContents = "synthetic original backup retained across public handoff";
  const backupHash = createHash("sha256").update(backupContents).digest("hex");
  const guardPath = path.join(temporaryDirectory, ".virki-migration-integrity-guard");
  const pendingPath = path.join(temporaryDirectory, ".virki-prepared-resume-pending");
  const tempDirectory = path.join(temporaryDirectory, ".deploy-tmp");
  const composePath = path.join(temporaryDirectory, "compose-events");
  const failureTracePath = path.join(temporaryDirectory, "failure-trace");
  const disconnectedTracePath = path.join(temporaryDirectory, "disconnected-trace");
  const hungTracePath = path.join(temporaryDirectory, "hung-trace");
  const timeoutTracePath = path.join(temporaryDirectory, "timeout-trace");
  const probeStartedPath = path.join(temporaryDirectory, "readiness-probe-started");
  const firstProbeFailedPath = path.join(temporaryDirectory, "readiness-first-probe-failed");
  const retryTracePath = path.join(temporaryDirectory, "retry-trace");
  const applicationServices = ["public-site", "hub", "oidc-issuer", "session-cleanup", "audit-maintenance", "email-worker"];
  mkdirSync(path.join(temporaryDirectory, "backups"), { mode: 0o700 });
  mkdirSync(tempDirectory, { mode: 0o700 });
  writeFileSync(backupPath, backupContents, { mode: 0o600 });
  writeFileSync(guardPath, [
    "phase=VERIFIED", `revision=${targetRevision}`, `backup_name=${backupName}`, `backup_sha256=${backupHash}`,
    "snapshot_identity=1|2|3", `snapshot_recovery=${"b".repeat(64)}`,
    `origin_backup_name=${backupName}`, `origin_backup_sha256=${backupHash}`, "",
  ].join("\n"), { mode: 0o600 });
  writeFileSync(pendingPath, `phase=VALIDATED\nrevision=${targetRevision}\n`, { mode: 0o600 });
  writeFileSync(path.join(temporaryDirectory, "cloudflared.state"), "stopped\n", { mode: 0o600 });
  for (const service of applicationServices) {
    writeFileSync(path.join(temporaryDirectory, `${service}.state`), "running\n", { mode: 0o600 });
  }

  const shellCommand = [
    "set -euo pipefail",
    "fail() { printf '%s\\n' \"$1\" >&2; exit 79; }",
    "root=$(cd \"$TEST_ROOT\" && pwd -P)",
    "revision=3ff3b82dae97d3f34724e4fecff36db873e9c4db",
    "prepared_recovery_revision=3ff3b82dae97d3f34724e4fecff36db873e9c4db",
    "action=maintenance-off-prepared",
    "release_dir=\"$root/releases\"",
    "source_dir=\"$release_dir/$prepared_recovery_revision\"",
    "temp_dir=\"$root/.deploy-tmp\"",
    "migration_guard_path=\"$root/.virki-migration-integrity-guard\"",
    "prepared_resume_pending_path=\"$root/.virki-prepared-resume-pending\"",
    "maintenance_path=\"$root/.virki-maintenance\"",
    "backup_dir=\"$root/backups\"",
    "application_services=(public-site hub oidc-issuer session-cleanup audit-maintenance email-worker)",
    "stat() { case \"$*\" in *'%a'*) printf '600\\n';; *'%u'*) printf '1000\\n';; *) return 1;; esac; }",
    "id() { printf '1000\\n'; }",
    "sync() { :; }",
    "compose() {",
    "  printf '%s\\n' \"$*\" >> \"$TEST_COMPOSE_EVENTS\"",
    "  printf 'compose %s\\n' \"$*\" >> \"$TEST_TRACE\"",
    "  case \"$*\" in",
    "    'ps -q cloudflared') printf 'test-cloudflared\\n' ;;",
    "    'stop '*) printf 'stopped\\n' > \"$TEST_ROOT/$2.state\" ;;",
    "    'up --detach --force-recreate public-site hub oidc-issuer session-cleanup audit-maintenance email-worker') for service in public-site hub oidc-issuer session-cleanup audit-maintenance email-worker; do printf 'running\\n' > \"$TEST_ROOT/$service.state\"; done ;;",
    "    'up --detach cloudflared') [[ \"$FAIL_TUNNEL_START\" != 1 ]] || return 1; printf 'running\\n' > \"$TEST_ROOT/cloudflared.state\" ;;",
    "  esac",
    "}",
    "compose_with_override() {",
    "  local override=$1",
    "  shift",
    "  [[ \"$*\" == 'up --detach cloudflared' ]] || fail 'Prepared Compose override was used for the wrong action.'",
    "  [[ \"$(cat -- \"$override\")\" == $'services:\\n  cloudflared:\\n    command: [\"tunnel\", \"--metrics\", \"127.0.0.1:20241\", \"--no-autoupdate\", \"run\"]' ]] || fail 'Prepared Tunnel Compose override did not pin loopback readiness.'",
    "  printf 'compose-override-verified\\n' >> \"$TEST_TRACE\"",
    "  compose \"$@\"",
    "}",
    "docker() {",
    "  case \"$1\" in",
    "    inspect) [[ \"$(cat -- \"$TEST_ROOT/cloudflared.state\")\" == running ]] && printf 'true\\n' || printf 'false\\n' ;;",
    "    exec)",
    "      printf 'docker %s\\n' \"$*\" >> \"$TEST_TRACE\"",
    "      if [[ \"$TEST_TUNNEL_CONNECTED\" == hang-after-first && ! -e \"$TEST_PROBE_FIRST_FAILED\" ]]; then",
    "        printf 'failed\\n' > \"$TEST_PROBE_FIRST_FAILED\"",
    "        return 1",
    "      fi",
    "      if [[ \"$TEST_TUNNEL_CONNECTED\" == hang-after-first && -e \"$TEST_PROBE_FIRST_FAILED\" && \"$*\" == *' ready' ]]; then",
    "        printf 'started\\n' > \"$TEST_PROBE_STARTED\"",
    "        while :; do :; done",
    "      fi",
    "      [[ \"$(cat -- \"$TEST_ROOT/cloudflared.state\")\" == running && \"$TEST_TUNNEL_CONNECTED\" == 1 ]]",
    "      ;;",
    "    *) return 1 ;;",
    "  esac",
    "}",
    "timeout() {",
    "  local timeout_signal=$1 requested_timeout=$2 status",
    "  [[ \"$timeout_signal\" == --signal=KILL && \"$requested_timeout\" =~ ^[1-9][0-9]*s$ ]] || fail 'Readiness probe did not receive the remaining-deadline timeout.'",
    "  printf '%s\\n' \"$requested_timeout\" >> \"$TEST_TIMEOUT_TRACE\"",
    "  local remaining_seconds=${requested_timeout%s}",
    "  shift 2",
    "  if [[ \"$TEST_TUNNEL_CONNECTED\" == hang-after-first && -e \"$TEST_PROBE_FIRST_FAILED\" && \"$*\" == *' ready' ]]; then",
    "    \"$@\" &",
    "    local probe_pid=$! startup_spins",
    "    for ((startup_spins = 0; startup_spins < 100000; startup_spins++)); do [[ -f \"$TEST_PROBE_STARTED\" ]] && break; done",
    "    [[ -f \"$TEST_PROBE_STARTED\" ]] || { kill -KILL \"$probe_pid\" 2>/dev/null || :; wait \"$probe_pid\" 2>/dev/null || :; fail 'Readiness probe did not reach its hung state.'; }",
    "    kill -KILL \"$probe_pid\" 2>/dev/null || :",
    "    wait \"$probe_pid\" 2>/dev/null || :",
    "    SECONDS=$((SECONDS + remaining_seconds))",
    "    return 124",
    "  fi",
    "  if \"$@\"; then",
    "    return 0",
    "  else",
    "    status=$?",
    "    if [[ \"$TEST_TUNNEL_CONNECTED\" == hang-after-first ]]; then",
    "      SECONDS=$((SECONDS + remaining_seconds - 1))",
    "    else",
    "      SECONDS=$((SECONDS + remaining_seconds))",
    "    fi",
    "    return \"$status\"",
    "  fi",
    "}",
    "sleep() { :; }",
    "assert_tunnel_stopped() { [[ \"$(cat -- \"$TEST_ROOT/cloudflared.state\")\" == stopped ]] || fail 'Tunnel is not stopped.'; }",
    "assert_active_source() { [[ \"$TEST_ACTIVE_REVISION\" == \"$revision\" ]] || fail 'Active release is not the pinned revision.'; }",
    "run_migration_status() { printf 'migration-status-ok\\n'; }",
    "verify_migration_schema() { printf 'schema-ok\\n'; }",
    "verify_first_install_role_contract() { printf 'first-role-contract-ok\\n'; }",
    "verify_email_worker_role_contract() { printf 'worker-role-contract-ok\\n'; }",
    "assert_revisions() { for service in \"${application_services[@]}\"; do [[ \"$(cat -- \"$TEST_ROOT/$service.state\")\" == running ]] || fail \"Application service $service was not restored before retry checks.\"; done; [[ \"$(cat -- \"$TEST_ROOT/cloudflared.state\")\" == stopped ]] || fail 'Tunnel opened before application checks completed.'; printf 'revisions-ok\\n' >> \"$TEST_TRACE\"; printf 'revisions-ok\\n'; }",
    "assert_loopback_ports() { [[ \"$(cat -- \"$TEST_ROOT/cloudflared.state\")\" == stopped ]] || fail 'Tunnel opened before port checks completed.'; printf 'ports-ok\\n' >> \"$TEST_TRACE\"; printf 'ports-ok\\n'; }",
    "assert_production_mail_worker_ready() { [[ \"$(cat -- \"$TEST_ROOT/cloudflared.state\")\" == stopped ]] || fail 'Tunnel opened before worker checks completed.'; printf 'worker-ready\\n' >> \"$TEST_TRACE\"; printf 'worker-ready\\n'; }",
    "assert_health() { [[ \"$(cat -- \"$TEST_ROOT/cloudflared.state\")\" == stopped ]] || fail 'Tunnel opened before health checks completed.'; printf 'health-ok\\n' >> \"$TEST_TRACE\"; printf 'health-ok\\n'; }",
    functions,
    "resume_prepared_services",
  ].join("\n");

  const attempt = (failTunnelStart, tunnelConnected, tracePath, timeoutMs = 5_000) => spawnSync(bashExecutable, ["-s"], {
    encoding: "utf8",
    input: shellCommand,
    timeout: timeoutMs,
    env: {
      ...process.env,
      TEST_ROOT: temporaryDirectory,
      TEST_COMPOSE_EVENTS: composePath,
      TEST_TRACE: tracePath,
      TEST_TIMEOUT_TRACE: timeoutTracePath,
      TEST_PROBE_STARTED: probeStartedPath,
      TEST_PROBE_FIRST_FAILED: firstProbeFailedPath,
      TEST_ACTIVE_REVISION: targetRevision,
      FAIL_TUNNEL_START: failTunnelStart ? "1" : "0",
      TEST_TUNNEL_CONNECTED: typeof tunnelConnected === "string" ? tunnelConnected : tunnelConnected ? "1" : "0",
    },
  });

  try {
    const failed = attempt(true, false, failureTracePath);
    assert.equal(failed.error, undefined, String(failed.error));
    assert.equal(failed.status, 79, failed.stdout);
    assert.match(failed.stderr, /Pinned Cloudflare Tunnel retry failed/u);
    assert.deepEqual(readFileSync(composePath, "utf8").trim().split(/\r?\n/u).slice(-(applicationServices.length + 1)), [
      "stop cloudflared", ...applicationServices.map((service) => `stop ${service}`),
    ], "failure cleanup stops the Tunnel and every application service");
    assert.equal(readFileSync(path.join(temporaryDirectory, "cloudflared.state"), "utf8"), "stopped\n");
    for (const service of applicationServices) {
      assert.equal(readFileSync(path.join(temporaryDirectory, `${service}.state`), "utf8"), "stopped\n");
    }
    assert.equal(existsSync(path.join(temporaryDirectory, ".virki-maintenance")), false);
    assert.equal(existsSync(guardPath), true, "the VERIFIED guard remains after Tunnel start failure");
    assert.equal(existsSync(pendingPath), true, "the pinned retry marker remains after Tunnel start failure");
    assert.equal(readFileSync(pendingPath, "utf8"), `phase=VALIDATED\nrevision=${targetRevision}\n`);
    assert.deepEqual(readdirSync(tempDirectory), [], "the temporary Compose override is removed after Tunnel start failure");

    writeFileSync(timeoutTracePath, "");
    const disconnected = attempt(false, false, disconnectedTracePath);
    assert.equal(disconnected.error, undefined, String(disconnected.error));
    assert.equal(disconnected.status, 79, disconnected.stdout);
    assert.match(disconnected.stderr, /Cloudflare Tunnel connection was not confirmed/u);
    const disconnectedTrace = readFileSync(disconnectedTracePath, "utf8");
    assert.match(disconnectedTrace, /compose up --detach cloudflared[\s\S]*docker exec test-cloudflared cloudflared tunnel --metrics 127\.0\.0\.1:20241 ready/u);
    assert.equal(readFileSync(path.join(temporaryDirectory, "cloudflared.state"), "utf8"), "stopped\n",
      "failure cleanup stops a running but disconnected Tunnel");
    for (const service of applicationServices) {
      assert.equal(readFileSync(path.join(temporaryDirectory, `${service}.state`), "utf8"), "stopped\n");
    }
    assert.equal(existsSync(path.join(temporaryDirectory, ".virki-maintenance")), false);
    assert.equal(existsSync(guardPath), true, "the VERIFIED guard remains when Tunnel connection cannot be confirmed");
    assert.equal(existsSync(pendingPath), true, "the retry marker remains when Tunnel connection cannot be confirmed");
    assert.equal(readFileSync(pendingPath, "utf8"), `phase=VALIDATED\nrevision=${targetRevision}\n`);
    assert.deepEqual(readdirSync(tempDirectory), [], "the temporary Compose override is removed after readiness failure");
    assert.equal(readFileSync(backupPath, "utf8"), backupContents, "the original backup remains available for another retry");
    assert.deepEqual(readFileSync(timeoutTracePath, "utf8").trim().split(/\r?\n/u), ["60s"],
      "a disconnected Tunnel is probed only within the total readiness deadline");

    writeFileSync(timeoutTracePath, "");
    const timedOut = attempt(false, "hang-after-first", hungTracePath);
    assert.equal(timedOut.error, undefined, String(timedOut.error));
    assert.equal(timedOut.status, 79, timedOut.stdout);
    assert.match(timedOut.stderr, /Cloudflare Tunnel connection was not confirmed/u);
    const hungTimeouts = readFileSync(timeoutTracePath, "utf8").trim().split(/\r?\n/u);
    assert.deepEqual(hungTimeouts, ["60s", "1s"], "each readiness probe is capped at the time remaining in the overall deadline");
    assert.match(readFileSync(hungTracePath, "utf8"), /docker exec test-cloudflared cloudflared tunnel --metrics 127\.0\.0\.1:20241 ready/u);
    assert.equal(readFileSync(path.join(temporaryDirectory, "cloudflared.state"), "utf8"), "stopped\n",
      "timeout cleanup stops the Tunnel whose readiness probe hung");
    for (const service of applicationServices) {
      assert.equal(readFileSync(path.join(temporaryDirectory, `${service}.state`), "utf8"), "stopped\n");
    }
    assert.equal(existsSync(path.join(temporaryDirectory, ".virki-maintenance")), false);
    assert.equal(existsSync(guardPath), true, "the VERIFIED guard remains after readiness timeout");
    assert.equal(existsSync(pendingPath), true, "the pinned retry marker remains after readiness timeout");
    assert.equal(readFileSync(pendingPath, "utf8"), `phase=VALIDATED\nrevision=${targetRevision}\n`);
    assert.equal(readFileSync(backupPath, "utf8"), backupContents, "the original backup remains available after readiness timeout");
    assert.deepEqual(readdirSync(tempDirectory), [], "the temporary Compose override is removed after readiness timeout");

    const retried = attempt(false, true, retryTracePath);
    assert.equal(retried.error, undefined, String(retried.error));
    assert.equal(retried.status, 0, retried.stderr);
    const retryTrace = readFileSync(retryTracePath, "utf8").trim().split(/\r?\n/u);
    const appStart = retryTrace.indexOf("compose up --detach --force-recreate public-site hub oidc-issuer session-cleanup audit-maintenance email-worker");
    const revisionsCheck = retryTrace.indexOf("revisions-ok");
    const healthCheck = retryTrace.indexOf("health-ok");
    const tunnelStart = retryTrace.indexOf("compose up --detach cloudflared");
    const tunnelReadyCheck = retryTrace.indexOf("docker exec test-cloudflared cloudflared tunnel --metrics 127.0.0.1:20241 ready");
    assert.ok(appStart >= 0 && appStart < revisionsCheck && revisionsCheck < healthCheck && healthCheck < tunnelStart && tunnelStart < tunnelReadyCheck,
      retryTrace.join("\n"));
    assert.ok(retryTrace.indexOf("compose-override-verified") < tunnelStart, retryTrace.join("\n"));
    assert.equal(readFileSync(path.join(temporaryDirectory, "cloudflared.state"), "utf8"), "running\n");
    for (const service of applicationServices) {
      assert.equal(readFileSync(path.join(temporaryDirectory, `${service}.state`), "utf8"), "running\n");
    }
    assert.equal(existsSync(path.join(temporaryDirectory, ".virki-maintenance")), false);
    assert.equal(existsSync(guardPath), false, "the VERIFIED guard is removed only after Tunnel confirmation");
    assert.equal(existsSync(pendingPath), false, "the validated handoff marker remains until recovery completes");
    assert.deepEqual(readdirSync(tempDirectory), [], "the temporary prepared Compose override is removed after the Tunnel starts");
    assert.equal(readFileSync(backupPath, "utf8"), backupContents, "legitimate writes do not consume the original backup");
    assert.match(retried.stdout, /health-ok/u);
  } finally {
    rmSync(temporaryDirectory, { recursive: true, force: true });
  }
});

test("prepared resume retries the pinned Tunnel after its maintenance and checkpoint markers were cleared", () => {
  const sourceFunction = (name) => {
    const start = serverScript.indexOf(`${name}() {`);
    const end = start >= 0 ? serverScript.indexOf("\n}\n", start) : -1;
    return start >= 0 && end > start ? serverScript.slice(start, end + 2) : "";
  };
  const startPreparedTunnelStart = serverScript.indexOf("start_prepared_tunnel() (");
  const startPreparedTunnelEnd = startPreparedTunnelStart >= 0
    ? serverScript.indexOf("\n)\n", startPreparedTunnelStart)
    : -1;
  const resume = sourceFunction("resume_prepared_services");
  const support = [
    sourceFunction("assert_prepared_resume_pending"),
    sourceFunction("write_prepared_resume_pending"),
    sourceFunction("clear_prepared_resume_pending"),
    sourceFunction("prepared_tunnel_compose_override"),
    startPreparedTunnelStart >= 0 && startPreparedTunnelEnd > startPreparedTunnelStart
      ? serverScript.slice(startPreparedTunnelStart, startPreparedTunnelEnd + 2)
      : "",
    sourceFunction("resume_prepared_tunnel_after_interruption"),
  ].filter(Boolean).join("\n");
  const bashExecutable = process.platform === "win32" && existsSync("C:\\Program Files\\Git\\bin\\bash.exe")
    ? "C:\\Program Files\\Git\\bin\\bash.exe"
    : "bash";
  assert.ok(resume, "the pinned prepared resume entry point is missing");

  const temporaryDirectory = mkdtempSync(path.join(os.tmpdir(), "virki-prepared-tunnel-retry-"));
  const pendingMarker = path.join(temporaryDirectory, ".virki-prepared-resume-pending");
  const composeEvents = path.join(temporaryDirectory, "compose-events");
  mkdirSync(path.join(temporaryDirectory, ".deploy-tmp"), { mode: 0o700 });
  try {
    const result = spawnSync(bashExecutable, ["-s"], {
      encoding: "utf8",
      timeout: 5_000,
      input: [
      "set -euo pipefail",
      "fail() { printf '%s\\n' \"$1\" >&2; exit 79; }",
      "root=$(cd \"$TEST_ROOT\" && pwd -P)",
      "revision=3ff3b82dae97d3f34724e4fecff36db873e9c4db",
      "prepared_recovery_revision=3ff3b82dae97d3f34724e4fecff36db873e9c4db",
      "action=maintenance-off-prepared",
      "release_dir=\"$root/releases\"",
      "source_dir=\"$release_dir/$prepared_recovery_revision\"",
      "temp_dir=\"$root/.deploy-tmp\"",
      "prepared_resume_pending_path=\"$TEST_PENDING_MARKER\"",
      "maintenance_path=\"$root/.virki-maintenance\"",
      "migration_guard_path=\"$root/.virki-migration-integrity-guard\"",
      "application_services=(public-site hub)",
      "stat() { case \"$*\" in *'%a'*) printf '600\\n';; *'%u'*) printf '1000\\n';; *) return 1;; esac; }",
      "id() { printf '1000\\n'; }",
      "assert_active_source() { printf 'active-source-ok\\n'; }",
      "sync() { :; }",
      "install_action_exit_trap() { printf 'cleanup-trap-installed\\n'; }",
      "compose() { printf '%s\\n' \"$*\" >> \"$TEST_COMPOSE_EVENTS\"; }",
      "compose_with_override() { local override=$1; shift; [[ \"$*\" == 'up --detach cloudflared' ]] || fail 'Prepared Compose override was used for the wrong action.'; [[ \"$(cat -- \"$override\")\" == $'services:\\n  cloudflared:\\n    command: [\"tunnel\", \"--metrics\", \"127.0.0.1:20241\", \"--no-autoupdate\", \"run\"]' ]] || fail 'Prepared Tunnel Compose override did not pin loopback readiness.'; compose \"$@\"; }",
      "assert_tunnel_stopped() { printf 'tunnel-stopped\\n'; }",
      "run_migration_status() { printf 'migration-status-ok\\n'; }",
      "verify_migration_schema() { printf 'schema-ok\\n'; }",
      "verify_first_install_role_contract() { [[ \"$#\" -eq 2 && -z \"$1\" && \"$2\" == true ]] || fail 'legacy OIDC compatibility is limited to the pinned prepared release.'; printf 'first-role-contract-ok\\n'; }",
      "verify_email_worker_role_contract() { printf 'worker-role-contract-ok\\n'; }",
      "assert_revisions() { printf 'revisions-ok\\n'; }",
      "assert_loopback_ports() { printf 'ports-ok\\n'; }",
      "assert_production_mail_worker_ready() { printf 'worker-ready\\n'; }",
      "assert_health() { printf 'health-ok\\n'; }",
      "assert_tunnel_connected() { printf 'tunnel-connected\\n'; }",
      "assert_no_maintenance() { [[ ! -e \"$maintenance_path\" && ! -L \"$maintenance_path\" && ! -e \"$migration_guard_path\" && ! -L \"$migration_guard_path\" && ! -e \"$prepared_resume_pending_path\" && ! -L \"$prepared_resume_pending_path\" ]] || fail 'Prepared resume markers remain.'; printf 'resume-markers-cleared\\n'; }",
      "recover_interrupted_verified_resume() { printf 'orphan-recovery-called\\n'; }",
      "assert_prepared_recovery_verified() { fail 'Prepared recovery checkpoint is missing after marker removal.'; }",
      "resume_services() { fail 'The ordinary resume path must not run after both recovery markers were cleared.'; }",
      "assert_prepared_resume_pending() { [[ \"$action\" == maintenance-off-prepared && \"$revision\" == \"$prepared_recovery_revision\" && \"$(cat -- \"$prepared_resume_pending_path\")\" == \"revision=$prepared_recovery_revision\" ]] || fail 'Prepared Tunnel retry marker is invalid.'; printf 'pending-marker-validated\\n'; }",
      "resume_prepared_tunnel_after_interruption() { fail 'The prepared Tunnel retry helper was not loaded.'; }",
      support,
      "write_prepared_resume_pending",
      "[[ \"$(cat -- \"$prepared_resume_pending_path\")\" == $'phase=VALIDATED\\nrevision=3ff3b82dae97d3f34724e4fecff36db873e9c4db' ]] || fail 'Prepared handoff phase is missing.'",
      resume,
      "resume_prepared_services",
      ].join("\n"),
      env: { ...process.env, TEST_ROOT: temporaryDirectory, TEST_PENDING_MARKER: pendingMarker, TEST_COMPOSE_EVENTS: composeEvents },
    });

    assert.equal(result.error, undefined, String(result.error));
    assert.equal(result.status, 0, result.stderr);
    const composeCalls = readFileSync(composeEvents, "utf8").trim().split(/\r?\n/u);
    assert.deepEqual(composeCalls, [
      "stop cloudflared",
      "up --detach --force-recreate public-site hub",
      "up --detach cloudflared",
    ]);
    assert.ok(result.stdout.indexOf("health-ok") < result.stdout.indexOf("tunnel-connected"), result.stdout);
    assert.ok(result.stdout.indexOf("tunnel-connected") < result.stdout.indexOf("resume-markers-cleared"), result.stdout);
    assert.match(result.stdout, /resume-markers-cleared/u);
    assert.equal(existsSync(pendingMarker), false, "the pending marker is removed only after Tunnel confirmation");
    assert.deepEqual(readdirSync(path.join(temporaryDirectory, ".deploy-tmp")), [], "the temporary Compose override is removed after retry");
    assert.doesNotMatch(result.stdout, /orphan-recovery-called|ordinary resume path/u);
  } finally {
    rmSync(temporaryDirectory, { recursive: true, force: true });
  }
});

test("generic service starts remain blocked while a pinned prepared Tunnel retry marker exists", () => {
  const sourceFunction = (name) => {
    const start = serverScript.indexOf(`${name}() {`);
    const end = start >= 0 ? serverScript.indexOf("\n}\n", start) : -1;
    return start >= 0 && end > start ? serverScript.slice(start, end + 2) : "";
  };
  const functions = [
    sourceFunction("assert_prepared_resume_pending_absent"),
    sourceFunction("assert_migration_guard_absent"),
    sourceFunction("assert_no_maintenance"),
  ].join("\n");
  const bashExecutable = process.platform === "win32" && existsSync("C:\\Program Files\\Git\\bin\\bash.exe")
    ? "C:\\Program Files\\Git\\bin\\bash.exe"
    : "bash";
  const temporaryDirectory = mkdtempSync(path.join(os.tmpdir(), "virki-prepared-tunnel-block-"));
  const pendingMarker = path.join(temporaryDirectory, ".virki-prepared-resume-pending");
  try {
    writeFileSync(pendingMarker, "revision=3ff3b82dae97d3f34724e4fecff36db873e9c4db\n");
    const result = spawnSync(bashExecutable, ["-c", [
      "set -euo pipefail",
      "fail() { printf '%s\\n' \"$1\" >&2; exit 79; }",
      "root=\"$TEST_ROOT\"",
      "maintenance_path=\"$root/.virki-maintenance\"",
      "migration_guard_path=\"$root/.virki-migration-integrity-guard\"",
      "prepared_resume_pending_path=\"$TEST_PENDING_MARKER\"",
      functions,
      "assert_no_maintenance",
    ].join("\n")], {
      encoding: "utf8",
      timeout: 5_000,
      env: { ...process.env, TEST_ROOT: temporaryDirectory, TEST_PENDING_MARKER: pendingMarker },
    });

    assert.equal(result.error, undefined, String(result.error));
    assert.equal(result.status, 79, result.stdout);
    assert.match(result.stderr, /pinned prepared Tunnel resume is pending/u);
  } finally {
    rmSync(temporaryDirectory, { recursive: true, force: true });
  }
});

test("pinned prepared proof renewal accepts the staged release while current stays on its predecessor", () => {
  const sourceFunction = (name) => {
    const start = serverScript.indexOf(`${name}() {`);
    const end = start >= 0 ? serverScript.indexOf("\n}\n", start) : -1;
    assert.ok(start >= 0 && end > start, `production function is missing: ${name}`);
    return serverScript.slice(start, end + 2);
  };
  const functions = [
    sourceFunction("assert_optional_google_oidc_env_link"),
    sourceFunction("verify_revision"),
    sourceFunction("assert_active_source"),
    sourceFunction("assert_backup_marker_integrity"),
    sourceFunction("assert_backup_verified"),
    sourceFunction("read_migration_guard"),
    sourceFunction("assert_original_migration_backup"),
    sourceFunction("assert_migration_guard_verified"),
    sourceFunction("assert_migration_guard_renewable"),
    sourceFunction("rebind_verified_migration_guard"),
    sourceFunction("renew_prepared_backup_proof"),
  ].join("\n");
  const bashExecutable = process.platform === "win32" && existsSync("C:\\Program Files\\Git\\bin\\bash.exe")
    ? "C:\\Program Files\\Git\\bin\\bash.exe"
    : "bash";
  const temporaryDirectory = mkdtempSync(path.join(os.tmpdir(), "virki-prepared-backup-renewal-"));
  const targetRevision = "3ff3b82dae97d3f34724e4fecff36db873e9c4db";
  const priorRevision = "f".repeat(40);
  const sourceArchiveHash = "a".repeat(64);
  const snapshotIdentity = "1|2|3";
  const snapshotRecovery = "b".repeat(64);
  const backupName = "virki-20000101-000000-deadbe.dump.enc";
  const backupPath = path.join(temporaryDirectory, "backups", backupName);
  const verificationPath = path.join(temporaryDirectory, ".virki-migration-verification");
  const guardPath = path.join(temporaryDirectory, ".virki-migration-integrity-guard");
  const currentLink = path.join(temporaryDirectory, "current");
  const targetRelease = path.join(temporaryDirectory, "releases", targetRevision);
  const priorRelease = path.join(temporaryDirectory, "releases", priorRevision);
  const originalBackup = "synthetic original migration backup";
  const originalHash = createHash("sha256").update(originalBackup).digest("hex");
  const maintenancePath = path.join(temporaryDirectory, ".virki-maintenance");
  const eventFile = path.join(temporaryDirectory, "events");
  const composeFile = path.join(temporaryDirectory, "compose-events");
  mkdirSync(path.join(temporaryDirectory, "backups"), { mode: 0o700 });
  mkdirSync(path.join(targetRelease, "infra"), { recursive: true, mode: 0o700 });
  mkdirSync(priorRelease, { recursive: true, mode: 0o700 });
  for (const name of [".env", ".env.oidc", ".env.oidc-data", ".env.google-oidc"]) {
    writeFileSync(path.join(temporaryDirectory, name), "synthetic protected configuration\n", { mode: 0o600 });
    symlinkSync(path.join(temporaryDirectory, name), path.join(targetRelease, name));
  }
  writeFileSync(path.join(targetRelease, "infra/docker-compose.prod.yml"), "services: {}\n");
  writeFileSync(path.join(targetRelease, "infra/docker-compose.cloudflare.yml"), "services: {}\n");
  writeFileSync(path.join(targetRelease, ".virki-release"), `revision=${targetRevision}\narchive_sha256=${sourceArchiveHash}\n`, { mode: 0o600 });
  writeFileSync(path.join(temporaryDirectory, ".virki-deploy-revision"), `${targetRevision}\n`, { mode: 0o600 });
  writeFileSync(path.join(temporaryDirectory, ".virki-source-state"), [
    "source=verified-archive", "branch=main", "clean=true", "ci=success", `revision=${targetRevision}`,
    `archive_sha256=${sourceArchiveHash}`, "",
  ].join("\n"), { mode: 0o600 });
  symlinkSync(`releases/${priorRevision}`, currentLink);
  writeFileSync(backupPath, originalBackup, { mode: 0o600 });
  writeFileSync(maintenancePath, "protected\n", { mode: 0o600 });
  writeFileSync(verificationPath, `revision=${targetRevision}\nbackup_name=${backupName}\nbackup_sha256=${originalHash}\nverified_at=2000-01-01T00:00:00Z\n`, { mode: 0o600 });
  const guard = (phase) => [
    `phase=${phase}`, `revision=${targetRevision}`, `backup_name=${backupName}`, `backup_sha256=${originalHash}`,
    `snapshot_identity=${snapshotIdentity}`, `snapshot_recovery=${snapshotRecovery}`,
    `origin_backup_name=${backupName}`, `origin_backup_sha256=${originalHash}`, "",
  ].join("\n");
  writeFileSync(guardPath, guard("VERIFIED"), { mode: 0o600 });

  const shellCommand = [
    "set -euo pipefail",
    "fail() { printf '%s\\n' \"$1\" >&2; exit 79; }",
    "action=backup-verify-prepared",
    `revision=${targetRevision}`,
    `prepared_recovery_revision=${targetRevision}`,
    "root=$(cd \"$TEST_ROOT\" && pwd -P)",
    "release_dir=\"$root/releases\"",
    "source_dir=\"$root/releases/$revision\"",
    "revision_path=\"$root/.virki-deploy-revision\"",
    "source_state_path=\"$root/.virki-source-state\"",
    "current_link=\"$root/current\"",
    "migration_guard_path=\"$root/.virki-migration-integrity-guard\"",
    "prepared_resume_pending_path=\"$root/.virki-prepared-resume-pending\"",
    "backup_dir=\"$root/backups\"",
    "verification_path=\"$root/.virki-migration-verification\"",
    "migration_guard_identity=",
    "migration_guard_recovery=",
    "maintenance_path=\"$root/.virki-maintenance\"",
    "application_services=(public-site hub)",
    "stat() { case \"$*\" in *'%a'*) printf '600\\n';; *'%u'*) printf '1000\\n';; *) return 1;; esac; }",
    "id() { printf '1000\\n'; }",
    "stop_routed_services() { printf 'routes-cleaned\\n'; }",
    "compose() { printf '%s\\n' \"$*\" >> \"$TEST_COMPOSE_EVENTS\"; }",
    "assert_prepared_recovery_services_stopped() { printf 'all-routed-services-stopped\\n' >> \"$TEST_EVENTS\"; printf 'all-routed-services-stopped\\n'; }",
    `identity_snapshot() { printf '%s\\n' '${snapshotIdentity}'; }`,
    `recovery_snapshot() { printf '%s\\n' '${snapshotRecovery}'; }`,
    "create_verified_backup() {",
    "  local name=virki-20000101-000001-cafeba.dump.enc backup=\"$backup_dir/virki-20000101-000001-cafeba.dump.enc\" hash",
    "  printf 'synthetic renewed backup\\n' > \"$backup\"",
    "  chmod 600 -- \"$backup\"",
    "  hash=$(sha256sum -- \"$backup\" | awk '{print $1}')",
    "  printf 'revision=%s\\nbackup_name=%s\\nbackup_sha256=%s\\nverified_at=%s\\n' \"$revision\" \"$name\" \"$hash\" \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\" > \"$verification_path\"",
    "  chmod 600 -- \"$verification_path\"",
    "  printf 'fresh-backup-created\\n'",
    "}",
    "sync() { :; }",
    functions,
    "renew_prepared_backup_proof",
    "printf 'staged-source=%s\\n' \"$source_dir\"",
  ].join("\n");
  const run = () => spawnSync(bashExecutable, ["-s"], {
    encoding: "utf8",
    timeout: 5_000,
    input: shellCommand,
    env: {
      ...process.env,
      TEST_ROOT: temporaryDirectory,
      TEST_EVENTS: eventFile,
      TEST_COMPOSE_EVENTS: composeFile,
    },
  });

  try {
    assert.match(serverScript, /state_changing_actions='[^']*backup-verify-prepared/u,
      "prepared proof renewal must run under the existing production state lock");
    const renewed = run();
    assert.equal(renewed.error, undefined, String(renewed.error));
    assert.equal(renewed.status, 0, renewed.stderr);
    const events = readFileSync(eventFile, "utf8").trim().split(/\r?\n/u);
    const composeCalls = readFileSync(composeFile, "utf8").trim().split(/\r?\n/u);
    assert.deepEqual(events, ["all-routed-services-stopped"]);
    assert.deepEqual(composeCalls, ["stop cloudflared", "stop public-site hub"]);
    assert.match(renewed.stdout, /fresh-backup-created/u);
    assert.match(renewed.stdout, /Pinned prepared backup proof renewed/u);
    assert.doesNotMatch(renewed.stdout, /compose:up/u, "proof renewal must not resume services");
    assert.match(renewed.stdout, new RegExp(`staged-source=.*/releases/${targetRevision}`, "u"));
    assert.equal(readlinkSync(currentLink).replaceAll("\\", "/"), `releases/${priorRevision}`, "renewal authenticates the staged source without switching current");
    assert.equal(readFileSync(backupPath, "utf8"), originalBackup, "renewal preserves the original pre-migration backup");
    assert.match(readFileSync(guardPath, "utf8"), new RegExp(`origin_backup_name=${backupName}`, "u"));
    assert.match(readFileSync(guardPath, "utf8"), /^phase=VERIFIED$/mu);

    writeFileSync(guardPath, guard("PREPARED"), { mode: 0o600 });
    writeFileSync(eventFile, "", { mode: 0o600 });
    writeFileSync(composeFile, "", { mode: 0o600 });
    const prepared = run();
    assert.equal(prepared.error, undefined, String(prepared.error));
    assert.equal(prepared.status, 79, prepared.stderr);
    assert.match(prepared.stderr, /VERIFIED/u);
    assert.doesNotMatch(prepared.stdout, /compose:|fresh-backup-created/u,
      "a PREPARED checkpoint must fail before any backup renewal side effect");
  } finally {
    rmSync(temporaryDirectory, { recursive: true, force: true });
  }
});

test("the prepared backup renewal action dispatches only to the pinned proof renewal flow", () => {
  const actionStart = serverScript.indexOf("  backup-verify)\n");
  const actionEnd = serverScript.indexOf("\n  rehearse-prepared)\n", actionStart);
  const bashExecutable = process.platform === "win32" && existsSync("C:\\Program Files\\Git\\bin\\bash.exe")
    ? "C:\\Program Files\\Git\\bin\\bash.exe"
    : "bash";
  assert.ok(actionStart >= 0 && actionEnd > actionStart, "the backup verification action dispatch is missing");
  const actions = serverScript.slice(actionStart, actionEnd);
  const result = spawnSync(bashExecutable, ["-c", [
    "set -euo pipefail",
    "action=backup-verify-prepared",
    "renew_prepared_backup_proof() { printf 'pinned-proof-renewal-dispatched\\n'; }",
    'case "$action" in',
    actions,
    "esac",
  ].join("\n")], { encoding: "utf8", timeout: 5_000 });

  assert.equal(result.error, undefined, String(result.error));
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, "pinned-proof-renewal-dispatched\n");
});

test("routed services start only after app checks, and failure cleanup preserves PostgreSQL", () => {
  const resumeStart = serverScript.indexOf("resume_services() {");
  const resumeEnd = serverScript.indexOf("\ninstall_source() {", resumeStart);
  const resume = serverScript.slice(resumeStart, resumeEnd);
  const resumeBackupVerification = resume.indexOf("assert_backup_verified");
  const resumeMigrationStatus = resume.indexOf("run_migration_status");
  const resumeSchemaValidation = resume.indexOf("verify_migration_schema", resumeMigrationStatus);
  const resumeSourceActivation = resume.indexOf("activate_source", resumeSchemaValidation);
  assert.ok(resumeBackupVerification >= 0 && resumeBackupVerification < resumeMigrationStatus, "maintenance-off must prove a fresh exact-revision backup before source activation");
  assert.ok(resumeMigrationStatus >= 0 && resumeSchemaValidation > resumeMigrationStatus && resumeSourceActivation > resumeSchemaValidation);
  const resumeAppStart = resume.indexOf('compose up --detach --force-recreate "${application_services[@]}"');
  const resumeRevision = resume.indexOf("assert_revisions", resumeAppStart);
  const resumePorts = resume.indexOf("assert_loopback_ports", resumeRevision);
  const resumeHealth = resume.indexOf("assert_health", resumePorts);
  const resumePreparedTunnel = resume.indexOf("start_prepared_tunnel >/dev/null", resumeHealth);
  const resumeNormalTunnel = resume.indexOf("compose up --detach cloudflared", resumeHealth);
  const resumeTrapClear = resume.indexOf("trap - EXIT", resumePreparedTunnel);
  assert.ok(resumeAppStart >= 0 && resumeRevision > resumeAppStart && resumePorts > resumeRevision && resumeHealth > resumePorts &&
    resumePreparedTunnel > resumeHealth && resumeTrapClear > resumePreparedTunnel && resumeNormalTunnel > resumeHealth,
  "prepared and ordinary resumes must open the Tunnel only after their health checks");
  assert.equal([...serverScript.matchAll(/compose up --detach cloudflared/g)].length, 4,
    "ordinary Tunnel opening sites must remain in this reviewed gate inventory");
  assert.equal([...serverScript.matchAll(/start_prepared_tunnel >\/dev\/null/g)].length, 2,
    "both initial prepared resume and prepared retry must use the pinned Compose override");
  assert.match(resume, /install_action_exit_trap/u);
  const actionExitTrapStart = serverScript.indexOf("install_action_exit_trap() {");
  const actionExitTrapEnd = serverScript.indexOf("\ncleanup_failed_first_install() {", actionExitTrapStart);
  assert.ok(actionExitTrapStart >= 0 && actionExitTrapEnd > actionExitTrapStart, "shared action cleanup trap is missing");
  assert.match(serverScript.slice(actionExitTrapStart, actionExitTrapEnd), /trap 'stop_routed_services' EXIT/u);

  const startAt = serverScript.indexOf("  start)\n");
  const restartAt = serverScript.indexOf("  restart)\n", startAt);
  const start = serverScript.slice(startAt, restartAt);
  assert.match(serverScript, /assert_no_maintenance\(\) \{\n {2}\[\[ ! -e "\$maintenance_path" && ! -L "\$maintenance_path" \]\]/u);
  assert.ok(start.indexOf("assert_no_maintenance") >= 0 && start.indexOf("assert_no_maintenance") < start.indexOf("compose up --detach postgres"));
  assert.ok(start.indexOf("assert_active_source") < start.indexOf("trap 'stop_routed_services' EXIT"));
  const startApp = start.indexOf('compose up --detach "${application_services[@]}"');
  const startRevision = start.indexOf("assert_revisions", startApp);
  const startPorts = start.indexOf("assert_loopback_ports", startRevision);
  const startHealth = start.indexOf("assert_health", startPorts);
  const startTunnel = start.indexOf("compose up --detach cloudflared", startHealth);
  assert.ok(startApp >= 0 && startRevision > startApp && startPorts > startRevision && startHealth > startPorts && startTunnel > startHealth);

  const restartEnd = serverScript.indexOf("  start-tunnel)\n", restartAt);
  const restart = serverScript.slice(restartAt, restartEnd);
  assert.ok(restart.indexOf("assert_no_maintenance") >= 0 && restart.indexOf("assert_no_maintenance") < restart.indexOf("compose up --detach postgres"));
  const restartApp = restart.indexOf('compose up --detach --force-recreate "${application_services[@]}"');
  const restartHealth = restart.indexOf("assert_health", restartApp);
  const restartTunnel = restart.indexOf("compose up --detach cloudflared", restartHealth);
  assert.ok(restartApp >= 0 && restartHealth > restartApp && restartTunnel > restartHealth);

  const tunnelAt = restartEnd;
  const stopAt = serverScript.indexOf("  stop)\n", tunnelAt);
  const tunnelActions = serverScript.slice(tunnelAt, stopAt);
  assert.ok(tunnelActions.indexOf("assert_no_maintenance") >= 0 && tunnelActions.indexOf("assert_no_maintenance") < tunnelActions.indexOf("compose stop cloudflared"));
  assert.ok(tunnelActions.indexOf("assert_health") >= 0 && tunnelActions.indexOf("compose up --detach cloudflared") > tunnelActions.indexOf("assert_health"),
    "start-tunnel must pass the shared health gate before opening the route");

  const deployStart = serverScript.indexOf("  deploy)\n");
  const deployEnd = serverScript.indexOf("  start)\n", deployStart);
  const deploy = serverScript.slice(deployStart, deployEnd);
  assert.match(deploy, /apply_production_migrations[\s\S]*?resume_services true/u,
    "deploy must open the Tunnel only through the health-gated resume path");
  assert.doesNotMatch(deploy, /compose up --detach cloudflared/u);

  const stopServicesAt = serverScript.indexOf("stop_routed_services() {");
  const stopServicesEnd = serverScript.indexOf("\nstop_tunnel_on_failure()", stopServicesAt);
  const stopServices = serverScript.slice(stopServicesAt, stopServicesEnd);
  assert.match(stopServices, /for service in cloudflared "\$\{application_services\[@\]\}"/u);
  assert.doesNotMatch(stopServices, /postgres/u);
  assert.match(serverScript, /maintenance_on\(\)[\s\S]*?trap 'stop_routed_services' EXIT[\s\S]*?compose stop cloudflared[\s\S]*?compose stop "\$\{application_services\[@\]\}"/u);
});

test("sessions cleanup runs as a configured one-shot service during maintenance", () => {
  const start = serverScript.indexOf("  sessions-cleanup)\n");
  const end = serverScript.indexOf("  config)\n", start);
  const action = serverScript.slice(start, end);
  const compose = readFileSync(new URL("../infra/docker-compose.prod.yml", import.meta.url), "utf8");
  const worker = compose.slice(compose.indexOf("  session-cleanup:"), compose.indexOf("\n  audit-maintenance:", compose.indexOf("  session-cleanup:")));
  assert.match(action, /compose run --rm --no-deps session-cleanup npm run sessions:cleanup --workspace @virki\/auth/u);
  assert.doesNotMatch(action, /compose exec[^\n]*\bhub\b/u);
  assert.match(worker, /DATABASE_URL: \$\{SESSION_CLEANUP_DATABASE_URL/u);
  assert.match(worker, /SESSION_CLEANUP_INTERVAL_SECONDS: \$\{SESSION_CLEANUP_INTERVAL_SECONDS/u);
  assert.match(worker, /AUDIT_LOG_RETENTION_DAYS: \$\{AUDIT_LOG_RETENTION_DAYS/u);
});

test("audit cleanup remains available as a one-shot operator action", () => {
  const start = serverScript.indexOf("  audit-cleanup)\n");
  const end = serverScript.indexOf("  sessions-cleanup)\n", start);
  const action = serverScript.slice(start, end);
  assert.match(action, /compose run --rm --no-deps audit-maintenance npm run audit:cleanup --workspace @virki\/auth/u);
  assert.doesNotMatch(action, /--profile maintenance/u);
});

test("restore clone and migration runner use an isolated password-protected internal network", () => {
  assert.match(serverScript, /docker network create --internal --label "virki\.restore\.operation=\$isolation_id" "\$db_network"/u);
  assert.match(serverScript, /local -x POSTGRES_USER=virki_bootstrap POSTGRES_PASSWORD="\$bootstrap_password" VIRKI_RUNTIME_DB_PASSWORD="\$runtime_password" VIRKI_MIGRATOR_DB_PASSWORD="\$migrator_password" VIRKI_AUDIT_MAINTENANCE_DB_PASSWORD="\$audit_maintenance_password"[\s\S]*?--env POSTGRES_PASSWORD/u);
  assert.match(serverScript, /bootstrap_password=\$\(od -An -N32 -tx1 \/dev\/urandom/u);
  assert.match(serverScript, /runtime_password=\$\(od -An -N32 -tx1 \/dev\/urandom/u);
  assert.match(serverScript, /migrator_password=\$\(od -An -N32 -tx1 \/dev\/urandom/u);
  assert.match(serverScript, /audit_maintenance_password=\$\(od -An -N32 -tx1 \/dev\/urandom/u);
  assert.match(serverScript, /\$bootstrap_password" != "\$runtime_password" && "\$bootstrap_password" != "\$migrator_password" && "\$runtime_password" != "\$migrator_password" && "\$audit_maintenance_password" != "\$bootstrap_password" && "\$audit_maintenance_password" != "\$runtime_password" && "\$audit_maintenance_password" != "\$migrator_password/u);
  assert.match(serverScript, /--env VIRKI_RUNTIME_DB_PASSWORD --env VIRKI_MIGRATOR_DB_PASSWORD --env VIRKI_AUDIT_MAINTENANCE_DB_PASSWORD/u);
  assert.match(serverScript, /services:[\s\S]*?migrate:[\s\S]*?networks:[\s\S]*?- restore/u);
  assert.match(serverScript, /external: true[\s\S]*?name: %s/u);
  assert.match(serverScript, /compose_with_override "\$override" --profile migration run --rm --no-deps --name "\$migration_container" --label "virki\.restore\.operation=\$isolation_id"/u);
  assert.doesNotMatch(serverScript, /POSTGRES_HOST_AUTH_METHOD=trust/u);

  assert.match(serverScript, /verify_clone_cleanup\(\)[\s\S]*?docker ps --all --filter "label=virki\.restore\.operation=\$isolation_id"[\s\S]*?docker network ls --filter "label=virki\.restore\.operation=\$isolation_id"/u);
  const backup = serverScript.slice(serverScript.indexOf("create_verified_backup() {"), serverScript.indexOf("\nassert_backup_verified() {"));
  assert.doesNotMatch(backup, /virki-prod_default/u);
  const cloneCleanup = serverScript.slice(serverScript.indexOf("cleanup_clone() {"), serverScript.indexOf("\nverify_clone_cleanup() {"));
  assert.match(cloneCleanup, /docker ps --all --quiet --filter "label=virki\.restore\.operation=\$isolation_id"[\s\S]*?docker rm --force --volumes "\$container_id"[\s\S]*?docker network rm "\$network_id"[\s\S]*?return "\$cleanup_failed"/u);
  assert.match(cloneCleanup, /docker volume ls --filter "label=virki\.restore\.operation=\$isolation_id"[\s\S]*?docker volume inspect --format '\{\{index \.Labels "virki\.restore\.operation"\}\}' "\$volume_name"[\s\S]*?if \[\[ "\$volume_name" != "virki-restore-data-\$isolation_id" \|\| "\$owned" != "\$isolation_id" \]\]; then\s+printf[^\n]+\s+cleanup_failed=1\s+continue\s+fi\s+docker volume rm "\$volume_name"/u);
  assert.equal((cloneCleanup.match(/docker volume rm\b/gu) ?? []).length, 1);
  assert.doesNotMatch(cloneCleanup, /\bcompose[^\n]*\bdown\b|docker volume prune|docker system prune|prisma db push|powershell/iu);
  assert.doesNotMatch(cloneCleanup, /\|\| true/u);
  assert.match(backup, /node "\$source_dir\/scripts\/backup-encryption\.mjs" decrypt "\$backup_key_path" "\$partial_backup_path" \|[\s\S]*?docker exec --interactive --user postgres "\$container" pg_restore[^\n]*>\/dev\/null/u);
  assert.doesNotMatch(backup, /pg_restore[^\n]*< "\$partial_backup_path"/u);
  assert.doesNotMatch(backup, /docker cp/u);
  const cleanupHandler = serverScript.slice(serverScript.indexOf("cleanup_failed_backup_verification() {"), serverScript.indexOf("\ncreate_verified_backup() {"));
  assert.match(cleanupHandler, /cleanup_clone "\$isolation_id" "\$override"[\s\S]*?verify_clone_cleanup "\$isolation_id" "\$override"[\s\S]*?rm -f -- "\$partial_backup_path" "\$verification_tmp"[\s\S]*?if \[\[ "\$backup_verified" != true \]\]; then[\s\S]*?rm -f -- "\$backup_path" "\$verification_path"/u);
  assert.doesNotMatch(cleanupHandler, /\|\| true/u);
  const trap = backup.indexOf("trap 'cleanup_failed_backup_verification");
  const dump = backup.indexOf('node "$source_dir/scripts/backup-encryption.mjs" encrypt "$backup_key_path" > "$partial_backup_path"');
  assert.ok(trap >= 0 && dump > trap);
  assert.match(backup, /trap 'cleanup_failed_backup_verification "\$\?" "\$isolation_id" "\$override" "\$backup_path" "\$partial_backup_path" "\$verification_tmp" "\$backup_verified" "\$verification_path"' EXIT/u);
  const cleanup = backup.indexOf('cleanup_clone "$isolation_id" "$override"', backup.indexOf("before_recovery"));
  const verifyCleanup = backup.indexOf('verify_clone_cleanup "$isolation_id" "$override"', cleanup);
  const promoteBackup = backup.indexOf('mv -- "$partial_backup_path" "$backup_path"', verifyCleanup);
  const markerWrite = backup.indexOf('> "$verification_tmp"', promoteBackup);
  const confirmBackup = backup.indexOf("backup_verified=true", markerWrite);
  const clearTrap = backup.indexOf("trap - EXIT", confirmBackup);
  assert.ok(cleanup >= 0 && verifyCleanup > cleanup && promoteBackup > verifyCleanup && markerWrite > promoteBackup && confirmBackup > markerWrite && clearTrap > confirmBackup);
  const deployAt = serverScript.indexOf("  deploy)\n");
  const startAt = serverScript.indexOf("  start)\n", deployAt);
  const deploy = serverScript.slice(deployAt, startAt);
  assert.ok(deploy.indexOf("maintenance_on") < deploy.indexOf("create_verified_backup"));
  assert.ok(deploy.indexOf("create_verified_backup") < deploy.indexOf("apply_production_migrations"));
});

test("production migration reconciles only exact baseline histories and verifies the resulting schema", () => {
  const historyStart = serverScript.indexOf("current_migration_names() {");
  const historyEnd = serverScript.indexOf("\nidentity_snapshot_sql=", historyStart);
  const history = serverScript.slice(historyStart, historyEnd);
  const normalizerStart = history.indexOf("normalize_migration_history() {");
  const pruneStart = history.indexOf("prune_legacy_migration_history() {");
  const normalizer = history.slice(normalizerStart, history.indexOf("\nverify_migration_schema()", normalizerStart));
  const prune = history.slice(pruneStart, history.indexOf("\nnormalize_migration_history()", pruneStart));

  for (const migration of [
    "20260624190000_initial_schema",
    "20260624203000_add_login_rate_limit",
    "20260625160000_add_gymforge_foundation",
    "20260625173000_add_gymforge_competition_assignments",
    "20260714100000_add_gymforge_score_corrections",
    "20260801090000_identity_access_foundation",
    "20260801100000_add_intake_dedupe_controls",
    "20260801110000_add_partial_application_state",
    "20260801120000_account_security_verification",
    "20260801130000_administrative_elevation",
    "20260801140000_security_ui_keys",
    "20260802090000_restrict_intake_database_access",
    "20260802100000_fix_intake_security_functions",
    "20260805120000_add_remembered_browser_grant",
    "20260922090000_total_identity_security_rebaseline",
  ]) assert.ok(serverScript.includes(migration), `Expected the exact legacy allowlist to include ${migration}.`);

  assert.match(history, /count\(DISTINCT "migration_name"\)/u);
  assert.match(history, /"migration_name" IS NULL OR "migration_name" NOT IN/u);
  assert.match(history, /"finished_at" IS NULL AND "rolled_back_at" IS NULL/u);
  assert.match(normalizer, /15\|15\|0\|0\|15\|0\|1\|14\|0/u);
  assert.match(normalizer, /16\|16\|0\|0\|16\|1\|1\|14\|0/u);
  assert.match(normalizer, /migration_history_is_clean_baseline/u);
  const prefixStart = history.indexOf("migration_history_is_current_prefix() {");
  const prefixEnd = history.indexOf("\nrun_migration_prisma()", prefixStart);
  const prefix = history.slice(prefixStart, prefixEnd);
  assert.match(prefix, /prefix\+=\("\$current_name"\)/u);
  assert.match(prefix, /expected=\$\(migration_history_name_set "\$\{prefix\[@\]\}"\)/u);
  assert.match(prefix, /"\$history_names" == "\$expected"/u);
  assert.match(normalizer, /migration_history_is_current_prefix "\$names" "\$\{current_names\[@\]\}" \|\| fail 'Production migration history skips a committed migration\.'/u);
  const resolve = normalizer.indexOf('resolve-baseline');
  const exactResolvedState = normalizer.indexOf("state" , resolve);
  const guardedPrune = prune.indexOf("actual_names <> '$expected_names'");
  const deleteRows = prune.indexOf('DELETE FROM "_prisma_migrations" WHERE "migration_name" <> \'0_init\'');
  assert.ok(resolve >= 0 && exactResolvedState > resolve && guardedPrune >= 0 && deleteRows > guardedPrune);
  assert.match(normalizer, /run_migration_prisma .* resolve-baseline/u);
  assert.match(prune, /clone_migration_query "\$container" "\$sql"/u);
  assert.match(prune, /PGPASSWORD="\$VIRKI_MIGRATOR_DB_PASSWORD" psql --host 127\.0\.0\.1 -U virki_migrator/u);
  assert.doesNotMatch(prune, /database_query "\$sql"|\$POSTGRES_USER/u);
  assert.ok(prune.includes("DO \\$virki\\$"));
  assert.match(prune, /"finished_at" IS NULL OR "rolled_back_at" IS NOT NULL/u);

  const cloneStart = serverScript.indexOf("run_clone_migrations() {");
  const cloneEnd = serverScript.indexOf("\ncleanup_clone()", cloneStart);
  const clone = serverScript.slice(cloneStart, cloneEnd);
  assert.ok(clone.indexOf("normalize_migration_history") < clone.indexOf('migrate\n'));
  assert.ok(clone.indexOf('migrate\n') < clone.indexOf('migrate npm run prisma:migrate:status'));
  assert.ok(clone.indexOf('migrate npm run prisma:migrate:status') < clone.indexOf("verify_migration_schema"));

  const applyStart = serverScript.indexOf("apply_production_migrations() {");
  const applyEnd = serverScript.indexOf("\nassert_no_maintenance()", applyStart);
  const apply = serverScript.slice(applyStart, applyEnd);
  const loggedMigrator = serverScript.slice(
    serverScript.indexOf("run_logged_production_migrator() {"),
    serverScript.indexOf("\napply_production_migrations() {", serverScript.indexOf("run_logged_production_migrator() {")),
  );
  assert.ok(apply.indexOf("assert_backup_verified") < apply.indexOf("normalize_migration_history"));
  assert.ok(apply.indexOf("assert_backup_verified") < apply.indexOf("compose up --detach --force-recreate postgres"));
  assert.ok(apply.indexOf("compose up --detach --force-recreate postgres") < apply.indexOf("pg_isready"));
  assert.ok(apply.indexOf("pg_isready") < apply.indexOf("10-virki-database-roles.sh"));
  assert.ok(apply.indexOf("10-virki-database-roles.sh") < apply.indexOf("run_logged_production_migrator"));
  assert.doesNotMatch(apply, /compose (?:down|rm)[\s\S]*?postgres|--volumes/u);
  assert.ok(apply.indexOf("normalize_migration_history") < apply.indexOf("run_logged_production_migrator"));
  assert.ok(loggedMigrator.includes("compose --profile migration run --rm --no-deps migrate"));
  assert.ok(apply.indexOf("run_logged_production_migrator") < apply.indexOf("run_migration_status"));
  assert.ok(apply.indexOf("run_migration_status") < apply.indexOf("verify_migration_schema"));
  assert.ok(apply.indexOf("verify_migration_schema") < apply.indexOf("verify_first_install_role_contract"));
  assert.match(history, /run_migration_prisma .* verify-schema/u);
  assert.match(migrationRunnerSource, /\["verify-schema", \["migrate", "diff", "--from-schema-datasource", schemaPath, "--to-schema-datamodel", schemaPath, "--exit-code"\]\]/u);
});

test("recovery snapshots account for the intended legacy-key migration and retain full outbox state", () => {
  const snapshotStart = serverScript.indexOf("recovery_snapshot_sql() {");
  const snapshotEnd = serverScript.indexOf("\nrecovery_snapshot() {", snapshotStart);
  assert.ok(snapshotStart >= 0 && snapshotEnd > snapshotStart);
  const snapshotSql = serverScript.slice(snapshotStart, snapshotEnd);
  assert.match(snapshotSql, /local recovery_key_expression='"idempotencyKey"'/u);
  assert.match(snapshotSql, /snapshot_phase" == before_migrations/u);
  assert.match(snapshotSql, /~ \('\^account-recovery:/u);
  assert.match(snapshotSql, /CASE WHEN .*account-recovery:\[A-Za-z0-9_-\]\{32\}.*chr\(36\).*account-recovery-migrated:.*id.*ELSE .*idempotencyKey.*END/u);
  assert.match(snapshotSql, /snapshot_phase" != after_migrations/u);

  const messageProjection = snapshotSql.slice(snapshotSql.indexOf("'messages'"), snapshotSql.indexOf("'attempts'"));
  assert.match(messageProjection, /to_jsonb\(message\)->>'pendingSmtpHeaderMessageId'/u,
    "Snapshot must preserve the in-flight ID across sender rotation and tolerate the pre-migration schema");
  for (const field of [
    '"id"', '"kind"', '"recipientEmail"', '"locale"', '"payload"', '"status"', '"attemptCount"',
    '"availableAt"', '"sentAt"', '"terminalFailedAt"', '"createdAt"', '"updatedAt"',
  ]) {
    assert.ok(messageProjection.includes(field), `Recovery snapshots must preserve the ${field} field.`);
  }
  const attemptProjection = snapshotSql.slice(snapshotSql.indexOf("'attempts'"));
  assert.match(attemptProjection, /to_jsonb\(attempt\)->>'smtpHeaderMessageId'/u,
    "Snapshot must preserve SMTP Message-ID when present without referencing a column absent before migration");

  assert.match(serverScript, /before_recovery=\$\(recovery_snapshot "\$container" before_migrations\)/u);
  assert.match(serverScript, /after_recovery=\$\(recovery_snapshot "\$container" after_migrations\)/u);
  assert.match(serverScript, /before_recovery=\$\(recovery_snapshot "" before_migrations\)/u);
  assert.match(serverScript, /after_recovery=\$\(recovery_snapshot "" after_migrations\)/u);
});

test("rollback snapshot includes every outbox kind and corresponding delivery attempt", { skip: process.platform === "win32" ? "Requires Bash for the production SQL renderer." : false }, () => {
  const start = serverScript.indexOf("recovery_snapshot_sql() {");
  const end = serverScript.indexOf("\nrecovery_snapshot() {", start);
  assert.ok(start >= 0 && end > start);
  const renderer = serverScript.slice(start, end);
  for (const phase of ["before_migrations", "after_migrations"]) {
    const result = spawnSync("bash", ["-c", `set -euo pipefail\nfail() { exit 81; }\n${renderer}\nrecovery_snapshot_sql "$1"`, "virki-rollback-sql-test", phase], { encoding: "utf8" });
    assert.equal(result.status, 0, result.stderr);
    const sql = result.stdout;
    assert.match(sql, /FROM "EmailOutboxMessage" AS message/u);
    assert.match(sql, /FROM "EmailDeliveryAttempt" AS attempt\s+JOIN "EmailOutboxMessage" AS message ON message\."id" = attempt\."messageId"/u);
    assert.doesNotMatch(sql, /WHERE\s+(?:message\.)?"kind"/u,
      "Rollback must retain ADMIN verification, mailbox rebind, notifications and all other email kinds, not just recovery email");
    assert.match(sql, /to_jsonb\(message\)->>'pendingSmtpHeaderMessageId'/u);
    assert.match(sql, /processingLeaseExpiresAt/u,
      "Rollback must attest worker ownership leases, not just SMTP header IDs and message status.");
    assert.match(sql, /to_jsonb\(attempt\)->>'smtpHeaderMessageId'/u);
    if (phase === "before_migrations") {
      assert.match(sql, /CASE WHEN "kind"::text = 'ACCOUNT_RECOVERY' AND "idempotencyKey" ~/u,
        "Legacy idempotency normalization must never rewrite another email kind merely because its key shares the recovery prefix.");
      assert.match(sql, /to_jsonb\(message\) \? 'processingLeaseExpiresAt'/u,
        "Only a source schema without lease column may normalize the historical PROCESSING backfill.");
    }
  }
});

test("disposable rollback restore rehearsal includes ADMIN verification and both mailbox rebind message kinds", () => {
  for (const kind of ["ACCOUNT_RECOVERY", "ADMIN_EMAIL_VERIFICATION", "RECOVERY_EMAIL_REBIND", "RECOVERY_EMAIL_REBIND_NOTICE"]) {
    assert.ok(backupRestoreScript.includes(`kind: "${kind}"`), `Backup fixture must seed ${kind}.`);
  }
  assert.match(backupRestoreScript, /assert\.deepEqual\(restoredOutbox, sourceOutbox/u,
    "The physical restore rehearsal must compare entire message and attempt inventories.");
  assert.match(backupRestoreScript, /processingLeaseExpiresAt: new Date\(/u,
    "Physical backup/restore must include a PROCESSING message with a retained lease expiry.");
});

test("non-whitespace backup sentinel content blocks preflight and transfer", async () => {
  let archivePath;
  let preflightCalled = false;
  await assert.rejects(deployProduction({
    action: "install",
    config,
    inspectSource: () => ({ branch: "main", revision }),
    verifyCi: () => ({ ok: true, lines: [] }),
    preflight: async () => {
      preflightCalled = true;
      return { status: 0, lines: [] };
    },
    execute: (command, args, options = {}) => {
      if (command === "git") assert.equal(options.env?.GIT_NO_REPLACE_OBJECTS, "1");
      if (command === "git" && args[0] === "archive") {
        archivePath = args.find((value) => value.startsWith("--output=")).slice("--output=".length);
        writeFileSync(archivePath, "tracked source archive");
        return { status: 0, stdout: "" };
      }
      if (command === "git" && args[0] === "ls-tree") {
        return { status: 0, stdout: `100644 blob ${revision}\tinfra/backups/.gitkeep\0` };
      }
      if (command === "git" && args[0] === "cat-file" && args[1] === "-s") return { status: 0, stdout: "15\n" };
      if (command === "git" && args[0] === "cat-file" && args[1] === "blob") return { status: 0, stdout: "not a sentinel\n" };
      assert.fail(`Unexpected command: ${command} ${args.join(" ")}`);
    },
  }), /Production command failed/u);
  assert.equal(preflightCalled, false);
  assert.equal(existsSync(path.dirname(archivePath)), false);
});

test("deployment admits only the exact reviewed read-only HBA query blobs", async (suite) => {
  for (const name of ["staging-local-hba-peer.sql", "staging-remote-hba-active.sql", "staging-remote-hba-rules.sql"]) {
    const query = readFileSync(new URL(`./${name}`, import.meta.url), "utf8").replace(/\r\n/gu, "\n");
    for (const changed of [false, true]) {
      await suite.test(`${name}: ${changed ? "modified content refused" : "reviewed content admitted"}`, async () => {
        const sourcePath = `scripts/${name}`;
        const contents = changed ? `${query}\n-- unreviewed change\n` : query;
        let preflightCalled = false;
        let scannerCalled = false;
        const attempt = deployProduction({
          action: "install",
          config,
          inspectSource: () => ({ branch: "main", revision }),
          verifyCi: () => ({ ok: true, lines: [] }),
          preflight: async () => {
            preflightCalled = true;
            return { status: 1, lines: ["Offline test stops before remote operations."] };
          },
          execute: (command, args, options = {}) => {
            if (command === "git") assert.equal(options.env?.GIT_NO_REPLACE_OBJECTS, "1");
            if (command === "git" && args[0] === "archive") {
              writeFileSync(args.find((value) => value.startsWith("--output=")).slice(9), "archive");
              return { status: 0, stdout: "" };
            }
            if (command === "git" && args[0] === "ls-tree") return { status: 0, stdout: `100644 blob ${revision}\t${sourcePath}\0` };
            if (command === "git" && args[0] === "cat-file" && args[1] === "-s") return { status: 0, stdout: `${Buffer.byteLength(contents)}\n` };
            if (command === "git" && args[0] === "cat-file" && args[1] === "blob") return { status: 0, stdout: contents };
            if (command === "git" && args[0] === "check-attr") return { status: 0, stdout: [sourcePath, "export-ignore", "unspecified", sourcePath, "export-subst", "unspecified"].join("\0") + "\0" };
            if (command === "tar") return { status: 0, stdout: `${sourcePath}\n` };
            if (command === "git" && args[0] === "show") return { status: 0, stdout: args[1] === `${revision}:scripts/secret-scan.mjs` ? secretScannerSource : serverScript };
            if (isSecretScanCommand(command, args)) {
              scannerCalled = true;
              return { status: 0, stdout: "Secret scan passed.\n" };
            }
            assert.fail(`Unexpected command: ${command}`);
          },
        });
        if (changed) {
          await assert.rejects(attempt, /Production command failed|Reviewed verification SQL/u);
        } else {
          const result = await attempt;
          assert.deepEqual(result.lines, ["Offline test stops before remote operations."]);
        }
        assert.equal(scannerCalled, !changed);
        assert.equal(preflightCalled, !changed);
      });
    }
  }
});

test("deployment accepts a one-byte LF backup sentinel and transfers exact-SHA GHCR provenance", async () => {
  const sequence = [];
  let archivePath;
  let imageArchivePath;
  let archiveId;
  const result = await deployProduction({
    action: "deploy",
    config,
    inspectSource: () => {
      sequence.push("source");
      return { branch: "main", revision };
    },
    verifyCi: () => {
      sequence.push("ci");
      return { ok: true, runId: 54321, lines: [] };
    },
    preflight: async () => {
      sequence.push("preflight");
      return { status: 0, platform: "linux/amd64", lines: ["preflight ok"] };
    },
    retrieveEvidence: () => {
      sequence.push("ghcr:evidence");
      const evidence = makeEvidence();
      imageArchivePath = evidence.file;
      return evidence;
    },
    execute: (command, args, options = {}) => {
      sequence.push(command === "ssh" ? "ssh" : isSecretScanCommand(command, args) ? "secret-scan" : command === "git" && args[0] === "show" && args[1] === revision + ":scripts/secret-scan.mjs" ? "scanner-source" : `${command}:${args[0]}`);
      if (command === "git") assert.equal(options.env?.GIT_NO_REPLACE_OBJECTS, "1");
      if (command === "git" && args[0] === "archive") {
        archivePath = args.find((value) => value.startsWith("--output=")).slice("--output=".length);
        writeFileSync(archivePath, "tracked source archive");
        return { status: 0, stdout: "" };
      }
      if (command === "git" && args[0] === "ls-tree") {
        return {
          status: 0,
          stdout: [
            `100644 blob ${revision}\tREADME.md`,
            `100644 blob ${revision}\t.env.example`,
            `100644 blob ${revision}\tscripts/production-server.sh`,
            `040000 tree ${revision}\tinfra/backups`,
            `100644 blob ${revision}\tinfra/backups/.gitkeep`,
            `100644 blob ${revision}\tpackages/database/prisma/migrations/20261001000000_security_polish/migration.sql`,
          ].join("\0") + "\0",
        };
      }
      if (command === "git" && args[0] === "check-attr") {
        const attributes = [];
        for (const sourcePath of options.input.split("\0").filter(Boolean)) {
          attributes.push(sourcePath, "export-ignore", "unspecified", sourcePath, "export-subst", "unspecified");
        }
        return { status: 0, stdout: attributes.join("\0") + "\0" };
      }
      if (command === "git" && args[0] === "cat-file" && args[1] === "-s") return { status: 0, stdout: "1\n" };
      if (command === "git" && args[0] === "cat-file" && args[1] === "blob") return { status: 0, stdout: "\n" };
      if (command === "git" && args[0] === "show") return { status: 0, stdout: args[1] === `${revision}:scripts/secret-scan.mjs` ? secretScannerSource : serverScript };
      if (command === "tar") return { status: 0, stdout: "README.md\n.env.example\nscripts/production-server.sh\ninfra/backups/\ninfra/backups/.gitkeep\npackages/database/prisma/migrations/20261001000000_security_polish/migration.sql\n" };
      if (isSecretScanCommand(command, args)) {
        assert.equal(args[1], "--revision");
        assert.equal(args[2], revision);
        return { status: 0, stdout: "Secret scan passed.\n" };
      }

      if (command === "scp") {
        if (args.at(-2) === archivePath) {
          const remotePath = args.at(-1).split(":").at(-1);
          const match = remotePath.match(new RegExp(`source-${revision}-([a-f0-9]{24})\\.tar$`, "u"));
          assert.ok(match);
          archiveId = match[1];
        } else {
          assert.equal(args.at(-2), imageArchivePath);
          const remotePath = args.at(-1).split(":").at(-1);
          assert.match(remotePath, new RegExp(`images-${revision}-${archiveId}\\.manifest$`, "u"));
        }
        assert.equal(args.some((value) => value.endsWith("/.env")), false);
        return { status: 0, stdout: "" };
      }
      if (command === "ssh") {
        assert.ok(options.input.includes("verify_host"));
        const remoteCommand = args.at(-1);
        assert.match(remoteCommand, new RegExp(`^bash -s -- deploy ${config.root} ${revision} `, "u"));
        const remoteArguments = remoteCommand.split(" ");
        assert.match(remoteArguments.at(-4), /^[a-f0-9]{64}$/u);
        assert.equal(remoteArguments.at(-3), archiveId);
        assert.match(remoteArguments.at(-2), /^[a-f0-9]{64}$/u);
        assert.equal(remoteArguments.at(-1), archiveId);
        return { status: 0, stdout: "stage or deployment complete\n" };
      }
      assert.fail(`Unexpected command: ${command}`);
    },
  });

  assert.equal(result.status, 0);
  assert.deepEqual(sequence.slice(0, 10), ["source", "ci", "git:archive", "git:ls-tree", "git:cat-file", "git:cat-file", "git:check-attr", "tar:-tf", "scanner-source", "secret-scan"]);
  assert.ok(sequence.indexOf("preflight") < sequence.indexOf("ghcr:evidence"));
  assert.ok(sequence.indexOf("ghcr:evidence") < sequence.findIndex((item) => item.startsWith("scp:")));
  assert.equal(sequence.filter((item) => item.startsWith("scp:")).length, 2);
  assert.equal(sequence.filter((item) => item === "ssh").length, 1);
  assert.equal(existsSync(path.dirname(archivePath)), false);
  assert.equal(existsSync(path.dirname(imageArchivePath)), false);
});

test("deployment rejects nonregular, symlinked, and oversized GHCR artifact entries before remote copy", async (suite) => {
  for (const entryKind of ["directory", "oversized", ...(process.platform === "linux" ? ["symlink"] : [])]) {
    await suite.test(entryKind, async () => {
      let stagingTouched = false;
      let artifactDirectory;
      await assert.rejects(deployProduction({
        action: "deploy",
        config,
        inspectSource: () => ({ branch: "main", revision }),
        verifyCi: () => ({ ok: true, runId: 54321, lines: [] }),
        preflight: async () => ({ status: 0, platform: "linux/amd64", lines: [] }),
        retrieveEvidence: () => {
          const evidence = makeEvidence(entryKind === "oversized" ? provenanceFixture.padEnd(513, "x") : provenanceFixture, entryKind);
          artifactDirectory = evidence.directory;
          return evidence;
        },
        execute: (command, args) => {
          if (command === "git" && args[0] === "archive") {
            writeFileSync(args.find((arg) => arg.startsWith("--output=")).slice(9), "archive");
            return { status: 0, stdout: "" };
          }
          if (command === "git" && args[0] === "ls-tree") {
            return { status: 0, stdout: `100644 blob ${revision}\tREADME.md\0` };
          }
          if (command === "git" && args[0] === "check-attr") {
            return { status: 0, stdout: "README.md\0export-ignore\0unspecified\0README.md\0export-subst\0unspecified\0" };
          }
          if (command === "git" && args[0] === "show") return { status: 0, stdout: args[1] === `${revision}:scripts/secret-scan.mjs` ? secretScannerSource : serverScript };
          if (command === "tar") return { status: 0, stdout: "README.md\n" };
          if (isSecretScanCommand(command, args)) return { status: 0, stdout: "Secret scan passed.\n" };

          if (command === "ssh" || command === "scp") {
            stagingTouched = true;
            return { status: 1, stdout: "" };
          }
          assert.fail(`Unexpected command: ${command}`);
        }
      }));
      assert.equal(stagingTouched, false, "Untrusted artifact must never be transferred to production.");
      assert.equal(existsSync(artifactDirectory), false, "Local artifact staging must be removed on failure.");
    });
  }
});

test("first-install uses the exact-SHA CI GHCR provenance and invokes only the guarded fresh-install action", async () => {
  const calls = [];
  let sourceArchivePath;
  let imageArchivePath;
  let stagingId;
  const sourcePaths = [
    "README.md",
    "scripts/production-server.sh",
    "scripts/secret-scan.mjs",
    "infra/docker-compose.prod.yml",
    "infra/docker-compose.cloudflare.yml",
    "infra/postgres-init/10-virki-database-roles.sh",
  ];
  const result = await deployProduction({
    action: "first-install",
    config,
    inspectSource: () => ({ branch: "main", revision }),
    verifyCi: () => ({ ok: true, runId: 54321, lines: ["exact SHA image gate passed"] }),
    preflight: async () => {
      calls.push("preflight");
      return { status: 0, platform: "linux/amd64", lines: ["preflight passed"] };
    },
    retrieveEvidence: () => {
      calls.push("ghcr:evidence");
      const evidence = makeEvidence();
      imageArchivePath = evidence.file;
      return evidence;
    },
    execute: (command, args, options = {}) => {
      calls.push(command === "ssh" ? "ssh" : `${command}:${args[0]}`);
      if (command === "git" && args[0] === "archive") {
        sourceArchivePath = args.find((value) => value.startsWith("--output=")).slice("--output=".length);
        writeFileSync(sourceArchivePath, "verified source archive");
        return { status: 0, stdout: "" };
      }
      if (command === "git" && args[0] === "ls-tree") {
        return { status: 0, stdout: sourcePaths.map((entry) => `100644 blob ${revision}\t${entry}`).join("\0") + "\0" };
      }
      if (command === "git" && args[0] === "check-attr") {
        const fields = options.input.split("\0").filter(Boolean).flatMap((entry) => [entry, "export-ignore", "unspecified", entry, "export-subst", "unspecified"]);
        return { status: 0, stdout: fields.join("\0") + "\0" };
      }
      if (command === "git" && args[0] === "show") return { status: 0, stdout: args[1] === `${revision}:scripts/secret-scan.mjs` ? secretScannerSource : serverScript };
      if (command === "tar") return { status: 0, stdout: `${sourcePaths.join("\n")}\n` };
      if (isSecretScanCommand(command, args)) return { status: 0, stdout: "Secret scan passed.\n" };

      if (command === "scp") {
        if (args.at(-2) === sourceArchivePath) {
          stagingId = args.at(-1).match(new RegExp(`source-${revision}-([a-f0-9]{24})\\.tar$`, "u"))?.[1];
          assert.ok(stagingId);
        } else {
          assert.equal(args.at(-2), imageArchivePath);
          assert.match(args.at(-1), new RegExp(`images-${revision}-${stagingId}\\.manifest$`, "u"));
        }
        return { status: 0, stdout: "" };
      }
      if (command === "ssh") {
        assert.ok(options.input.includes("verify_fresh_install_target"));
        assert.match(args.at(-1), new RegExp(`^bash -s -- first-install ${config.root} ${revision} `, "u"));
        assert.equal(args.at(-1).split(" ").at(-3), stagingId);
        return { status: 0, stdout: "fresh database initialized\n" };
      }
      assert.fail(`Unexpected first-install command: ${command}`);
    },
  });

  assert.equal(result.status, 0);
  assert.ok(calls.indexOf("preflight") < calls.indexOf("ghcr:evidence"));
  assert.ok(calls.indexOf("ghcr:evidence") < calls.findIndex((call) => call === "ssh"));
  assert.equal(calls.filter((call) => call === "ssh").length, 1);
  assert.equal(existsSync(path.dirname(sourceArchivePath)), false);
  assert.equal(existsSync(path.dirname(imageArchivePath)), false);
});

test("interrupted deploy summaries preserve every emitted marker combination", () => {
  const cleanupStates = ["ok", "failed"];
  const interruptedCombinations = [];
  for (const maintenance of ["active", "inactive"]) {
    for (const tunnelStop of ["confirmed", "not_confirmed"]) {
      for (const staging of cleanupStates) {
        for (const migratorLog of cleanupStates) {
          for (const payload of ["empty", "sanitized_log", "capture_failure"]) {
            interruptedCombinations.push({ maintenance, tunnelStop, staging, migratorLog, payload });
          }
        }
      }
    }
  }

  for (const combination of interruptedCombinations) {
    const stdout = [
      "VIRKI_REMOTE_DEPLOY_STARTED=1",
      ...(combination.payload === "sanitized_log" ? ["VIRKI_MIGRATOR_LOG|safe migration diagnostic"] : []),
    ].join("\n");
    const stderr = [
      "VIRKI_DEPLOY_DIAGNOSTIC phase=migrator primary_status=23",
      `VIRKI_DEPLOY_RESULT=interrupted maintenance=${combination.maintenance} tunnel_stop=${combination.tunnelStop} staging=${combination.staging} migrator_log=${combination.migratorLog} primary_status=23`,
      ...(combination.payload === "capture_failure" ? ["VIRKI_MIGRATOR_CAPTURE_FAILURE status=9"] : []),
      "VIRKI_ROUTED_SERVICE_STOP service=cloudflared result=confirmed",
    ].join("\n");
    const diagnostic = createDeployDiagnostic({ status: 23, stdout, stderr }, { remote: true });
    const formatted = formatDeployFailure("Remote deployment failed.",
      addCleanupDiagnostic(diagnostic, { status: 0 }, { remote: true }));
    const expected = [
      "Remote deployment did not complete.",
      "Deployment result: interrupted.",
      "Remote phase: migrator.",
      "Primary status: 23.",
      ...(combination.payload === "capture_failure" ? ["Migrator log capture failed with status=9."] : []),
      `Remote cleanup: initial staging cleanup ${combination.staging === "failed" ? "failed" : "confirmed"}; initial migrator log cleanup ${combination.migratorLog === "failed" ? "failed" : "confirmed"}.`,
      `Maintenance marker/guard is ${combination.maintenance}.`,
      `Cloudflare tunnel stop was ${combination.tunnelStop === "confirmed" ? "confirmed" : "not confirmed"}.`,
      "routed service stops=cloudflared:confirmed.",
      "The client staging-cleanup retry confirmed removal (cleanup status=0).",
      ...(combination.payload === "sanitized_log"
        ? [`Sanitized migrator output (up to ${MAX_PRODUCTION_DIAGNOSTIC_BYTES} bytes):`, "safe migration diagnostic"]
        : []),
    ].join("\n");

    assert.equal(formatted, expected,
      `interrupted marker combination: ${JSON.stringify(combination)}`);
  }
});

test("completed deploy summaries preserve every valid result, cleanup, and post-resume combination", () => {
  const completedCombinations = [];
  for (const [staging, migratorLog] of [["failed", "ok"], ["ok", "failed"], ["failed", "failed"]]) {
    for (const postResumeStatus of [0, 23]) {
      for (const retryStatus of [0, 9]) {
        completedCombinations.push({
          result: "completed_cleanup_failed",
          staging,
          migratorLog,
          postResumeStatus,
          retryStatus,
        });
      }
    }
  }
  for (const retryStatus of [0, 9]) {
    completedCombinations.push({
      result: "completed_after_resume_error",
      staging: "ok",
      migratorLog: "ok",
      postResumeStatus: 23,
      retryStatus,
    });
  }

  for (const combination of completedCombinations) {
    const stdout = "VIRKI_REMOTE_DEPLOY_STARTED=1\n";
    const stderr = [
      ...(combination.postResumeStatus > 0
        ? [`VIRKI_DEPLOY_DIAGNOSTIC phase=service_resume primary_status=${combination.postResumeStatus}`]
        : []),
      `VIRKI_DEPLOY_RESULT=${combination.result} maintenance=inactive tunnel=running staging=${combination.staging} migrator_log=${combination.migratorLog} post_resume_status=${combination.postResumeStatus}`,
    ].join("\n");
    const diagnostic = createDeployDiagnostic({
      status: combination.postResumeStatus || 1,
      stdout,
      stderr,
    }, { remote: true });
    const formatted = formatDeployFailure("Remote deployment failed.",
      addCleanupDiagnostic(diagnostic, { status: combination.retryStatus }, { remote: true }));
    const retry = combination.retryStatus === 0
      ? "The client staging-cleanup retry confirmed removal (cleanup status=0)."
      : "The client staging-cleanup retry could not confirm removal (cleanup status=9; remote).";
    const expected = [
      "Production deployment completed.",
      `Deployment result: ${combination.result}.`,
      ...(combination.postResumeStatus > 0 ? [
        "Remote phase: service_resume.",
        `Primary status: ${combination.postResumeStatus}.`,
      ] : []),
      `Post-resume command status: ${combination.postResumeStatus}.`,
      `Remote cleanup: initial staging cleanup ${combination.staging === "failed" ? "failed" : "confirmed"}; initial migrator log cleanup ${combination.migratorLog === "failed" ? "failed" : "confirmed"}.`,
      "Maintenance marker is inactive.",
      "Cloudflare Tunnel was verified running.",
      retry,
    ].join("\n");

    assert.equal(formatted, expected,
      `completed marker combination: ${JSON.stringify(combination)}`);
  }
});

test("failed deploy commands preserve bounded diagnostics and separate cleanup status", async (suite) => {
  const failures = [
    {
      name: "image transfer",
      stage: "image-transfer",
      primaryStatus: 1,
      cleanupStatus: 0,
      phase: "image_transfer",
      failureKind: "command",
      cleanupFailureKind: "none",
    },
    {
      name: "remote migrator",
      stage: "remote-deploy",
      primaryStatus: 23,
      cleanupStatus: 0,
      phase: "migrator",
      failureKind: "remote",
      cleanupFailureKind: "none",
    },
    {
      name: "interrupted service resume with maintenance and Tunnel state",
      stage: "interrupted-deploy",
      primaryStatus: 23,
      cleanupStatus: 0,
      phase: "service_resume",
      failureKind: "remote",
      cleanupFailureKind: "none",
      interrupted: true,
    },
    {
      name: "staging cleanup failure",
      stage: "cleanup-failure",
      primaryStatus: 23,
      cleanupStatus: 7,
      phase: "migrator",
      failureKind: "remote",
      cleanupFailureKind: "remote",
    },
    {
      name: "completed deployment with failed staging cleanup and successful client retry",
      stage: "completed-cleanup-after-resume",
      primaryStatus: 1,
      cleanupStatus: 0,
      phase: "remote_deploy",
      failureKind: "remote",
      cleanupFailureKind: "none",
      deploymentCompleted: true,
    },
    {
      name: "SSH spawn failure without an exit code",
      stage: "ssh-spawn",
      primaryStatus: null,
      cleanupStatus: 0,
      phase: "remote_deploy",
      failureKind: "spawn",
      cleanupFailureKind: "none",
    },
    {
      name: "SSH ended without an exit code",
      stage: "ssh-no-exit",
      primaryStatus: null,
      cleanupStatus: 0,
      phase: "remote_deploy",
      failureKind: "no_exit",
      cleanupFailureKind: "none",
    },
    {
      name: "SSH transport failure before the remote script starts",
      stage: "ssh-transport",
      primaryStatus: 255,
      cleanupStatus: 0,
      phase: "remote_deploy",
      failureKind: "transport",
      cleanupFailureKind: "none",
    },
    {
      name: "remote command exit 255 after the start marker is a remote failure",
      stage: "remote-255",
      primaryStatus: 255,
      cleanupStatus: 0,
      phase: "migrator",
      failureKind: "remote",
      cleanupFailureKind: "none",
    },
  ];
  for (const failure of failures) {
    await suite.test(failure.name, async () => {
      let archivePath;
      let imageArchivePath;
      let archiveId;
      const calls = [];
      await assert.rejects(deployProduction({
        action: "deploy",
        config,
        inspectSource: () => ({ branch: "main", revision }),
        verifyCi: () => ({ ok: true, runId: 54321, lines: [] }),
        preflight: async () => ({ status: 0, platform: "linux/amd64", lines: [] }),
        retrieveEvidence: () => {
          const evidence = makeEvidence();
          imageArchivePath = evidence.file;
          return evidence;
        },
        execute: (command, args, options = {}) => {
          calls.push({ command, args });
          if (command === "git" && args[0] === "archive") {
            archivePath = args.find((value) => value.startsWith("--output=")).slice("--output=".length);
            writeFileSync(archivePath, "tracked source archive");
            return { status: 0, stdout: "" };
          }
          if (command === "git" && args[0] === "ls-tree") {
            return { status: 0, stdout: `100644 blob ${revision}\tREADME.md\0` };
          }
          if (command === "git" && args[0] === "check-attr") {
            return { status: 0, stdout: "README.md\0export-ignore\0unspecified\0README.md\0export-subst\0unspecified\0" };
          }
          if (command === "git" && args[0] === "show") return { status: 0, stdout: args[1] === `${revision}:scripts/secret-scan.mjs` ? secretScannerSource : serverScript };
          if (command === "tar") return { status: 0, stdout: "README.md\n" };
          if (isSecretScanCommand(command, args)) return { status: 0, stdout: "Secret scan passed.\n" };

          if (command === "scp") {
            if (args.at(-2) === archivePath) {
              const remotePath = args.at(-1).split(":").at(-1);
              archiveId = remotePath.match(new RegExp(`source-${revision}-([a-f0-9]{24})\\.tar$`, "u"))?.[1];
              assert.ok(archiveId);
              return { status: 0, stdout: "" };
            }
            assert.equal(args.at(-2), imageArchivePath);
            assert.match(args.at(-1), new RegExp(`images-${revision}-${archiveId}\\.manifest$`, "u"));
            return failure.stage === "image-transfer"
              ? { status: 1, stdout: "", stderr: "RAW_IMAGE_STDERR_SECRET=do-not-print" }
              : { status: 0, stdout: "", stderr: "" };
          }
          if (command === "ssh") {
            const remoteCommand = args.at(-1);
            if (remoteCommand.startsWith("bash -s -- cleanup-deploy-staging ")) {
              assert.equal(remoteCommand, `bash -s -- cleanup-deploy-staging ${config.root} ${revision} ${archiveId}`);
              assert.ok(options.input.includes("cleanup_deploy_staging"));
              return { status: failure.cleanupStatus, stdout: "staging removed\n", stderr: "RAW_CLEANUP_STDERR_SECRET=do-not-print" };
            }
            assert.notEqual(failure.stage, "image-transfer");
            assert.ok(remoteCommand.startsWith(`bash -s -- deploy ${config.root} ${revision} `));
            if (failure.stage === "ssh-spawn") {
              return { status: null, spawnErrorCode: "ENOENT", stdout: "", stderr: "RAW_SPAWN_STDERR_SECRET=do-not-print" };
            }
            if (failure.stage === "ssh-no-exit") {
              return { status: null, signal: "SIGTERM", stdout: "", stderr: "RAW_NO_EXIT_STDERR_SECRET=do-not-print" };
            }
            if (failure.stage === "ssh-transport") {
              return { status: 255, stdout: "", stderr: "ssh: connect timeout RAW_TRANSPORT_STDERR_SECRET=do-not-print" };
            }
            if (failure.stage === "remote-255") {
              return {
                status: 255,
                stdout: "VIRKI_REMOTE_DEPLOY_STARTED=1\nVIRKI_DEPLOY_DIAGNOSTIC phase=migrator primary_status=255\n",
                stderr: "RAW_REMOTE_255_STDERR_SECRET=do-not-print",
              };
            }
            if (failure.stage === "interrupted-deploy") {
              return {
                status: 23,
                stdout: "VIRKI_REMOTE_DEPLOY_STARTED=1\nVIRKI_DEPLOY_DIAGNOSTIC phase=service_resume primary_status=23\nVIRKI_DEPLOY_RESULT=interrupted maintenance=active tunnel_stop=confirmed staging=failed migrator_log=ok primary_status=23\nVIRKI_ROUTED_SERVICE_STOP service=cloudflared result=confirmed\n",
                stderr: "",
              };
            }
            if (failure.stage === "completed-cleanup-after-resume") {
              return {
                status: 1,
                stdout: "VIRKI_REMOTE_DEPLOY_STARTED=1\nVIRKI_DEPLOY_RESULT=completed_cleanup_failed maintenance=inactive tunnel=running staging=failed migrator_log=ok post_resume_status=0\n",
                stderr: "",
              };
            }
            const databaseUrl = ["postgresql://migrator", "sentinel-url-secret@postgres/virki"].join(":");
            const migratorLog = `VIRKI_REMOTE_DEPLOY_STARTED=1\nVIRKI_DEPLOY_DIAGNOSTIC phase=private_path primary_status=9\nVIRKI_DEPLOY_DIAGNOSTIC phase=migrator primary_status=23\nVIRKI_MIGRATOR_LOG|{"password":"sentinel-stdout-secret"}\nVIRKI_MIGRATOR_LOG|${databaseUrl}\nVIRKI_MIGRATOR_LOG|safe stdout diagnostic\nVIRKI_MIGRATOR_LOG|${"x".repeat(12000)}\n`;
            return {
              status: 23,
              stdout: migratorLog,
              stderr: "VIRKI_MIGRATOR_LOG|{\"token\":\"sentinel-stderr-secret\"}\nRAW_REMOTE_STDERR_SECRET=do-not-print\n",
            };
          }
          assert.fail(`Unexpected command: ${command}`);
        },
      }), (error) => {
        assert.equal(error.diagnostic?.phase, failure.phase);
        assert.equal(error.diagnostic?.primaryStatus, failure.primaryStatus);
        assert.equal(error.diagnostic?.cleanupStatus, failure.cleanupStatus);
        assert.equal(error.diagnostic?.failureKind, failure.failureKind);
        assert.equal(error.diagnostic?.cleanupFailureKind, failure.cleanupFailureKind);
        assert.ok(Buffer.byteLength(error.diagnostic?.log ?? "") <= 4096);
        if (failure.deploymentCompleted) {
          assert.equal(error.diagnostic?.deploymentCompleted, true);
          assert.equal(error.diagnostic?.remoteStagingCleanupFailed, true);
          assert.match(error.message, /deployment completed/i);
          assert.match(error.message, /maintenance marker is inactive/i);
          assert.match(error.message, /tunnel.*verified running/i);
          assert.match(error.message, /initial staging cleanup failed/i);
          assert.match(error.message, /retry.*status=0/i);
          assert.doesNotMatch(error.message, /deployment stopped|maintenance remains active|primary status=1/iu);
        } else if (failure.interrupted) {
          assert.equal(error.diagnostic?.deploymentInterrupted, true);
          assert.equal(error.diagnostic?.remoteMaintenanceState, "active");
          assert.equal(error.diagnostic?.remoteTunnelStopResult, "confirmed");
          assert.equal(error.diagnostic?.remoteStagingCleanupFailed, true);
          assert.match(error.message, /deployment did not complete/i);
          assert.match(error.message, /maintenance marker\/guard is active/i);
          assert.match(error.message, /tunnel stop was confirmed/i);
          assert.match(error.message, /routed service stops=cloudflared:confirmed/u);
          assert.match(error.message, /initial staging cleanup failed/i);
          assert.match(error.message, /retry confirmed removal/i);
        } else {
          assert.match(error.message, /primary status/u);
          assert.match(error.message, /cleanup status/u);
        }
        assert.doesNotMatch(error.message, /sentinel|RAW_.*SECRET|do-not-print/iu);
        assert.doesNotMatch(error.diagnostic?.log ?? "", /sentinel|RAW_.*SECRET|do-not-print/iu);
        if (failure.stage === "ssh-spawn") assert.match(error.message, /ENOENT/u);
        if (failure.stage === "ssh-no-exit") assert.match(error.message, /SIGTERM/u);
        if (failure.stage === "image-transfer") {
          assert.match(error.message, /Exact-revision production image transfer failed\./u);
        }
        if (failure.stage === "remote-deploy" || failure.stage === "cleanup-failure") {
          assert.match(error.diagnostic?.log ?? "", /safe stdout diagnostic/u);
        }
        if (failure.stage === "cleanup-failure") assert.match(error.message, /cleanup failed/u);
        return true;
      });
      const sshCalls = calls.filter((call) => call.command === "ssh");
      assert.equal(sshCalls.at(-1).args.at(-1), `bash -s -- cleanup-deploy-staging ${config.root} ${revision} ${archiveId}`);
      assert.equal(sshCalls.length, failure.stage === "image-transfer" ? 1 : 2);
      assert.equal(existsSync(path.dirname(archivePath)), false);
      assert.equal(existsSync(path.dirname(imageArchivePath)), false);
    });
  }
});

test("sensitive files in the Git tree block transfer and production contact", async () => {
  for (const filePath of [
    "apps/.env",
    "apps/.env.staging",
    ".npmrc",
    "infra/cloudflare/account.json",
    "Infra/Cloudflare/account.JSON",
    "keys/client.key",
    "database/virki-dump.zip",
    "infra/backups/production.dump",
    "exports/production.dump.gz",
    "database/cache.sqlite-wal",
    "database/cache.sqlite-shm",
    "database/production.sqlite3.gz",
    "exports/snapshot.sql.zst",
    "exports/account-backup.tar.gz",
    "mail-attachments/account.mbox",
    ".aws/credentials",
    "secrets/id_ed25519",
    "logs/app.log.1",
    "logs/app.log.gz",
    "database/prod.sqlite-journal",
    "backup/prod-20261003",
    "certs/private.der",
    "keys/signing.pem.gz",
    "keys/signing.pem.gz.gz",
    "keys/id_ed25519.gz",
    "keys/id_ed25519.gz.gz",
  ]) {
    let productionContact = false;
    await assert.rejects(deployProduction({
      action: "install",
      config,
      inspectSource: () => ({ branch: "main", revision }),
      verifyCi: () => ({ ok: true, lines: [] }),
      preflight: async () => {
        productionContact = true;
        return { status: 0, lines: [] };
      },
      execute: (command, args, options = {}) => {
        if (command === "git") assert.equal(options.env?.GIT_NO_REPLACE_OBJECTS, "1");
        if (command === "git" && args[0] === "archive") {
          writeFileSync(args.find((value) => value.startsWith("--output=")).slice("--output=".length), "archive");
          return { status: 0, stdout: "" };
        }
        if (command === "git" && args[0] === "ls-tree") {
          return { status: 0, stdout: `100644 blob ${revision}\t${filePath}\0` };
        }
        if (command === "git" && args[0] === "show") return { status: 0, stdout: serverScript };
        if (command === "tar") return { status: 0, stdout: `${filePath}\n` };
        productionContact = true;
        return { status: 1, stdout: "" };
      },
    }), /Production command failed/u, filePath);
    assert.equal(productionContact, false, `${filePath} must not reach production preflight or transfer`);
  }
});

test("a failed exact-revision secret scan blocks preflight and transfer", async () => {
  let productionContact = false;
  await assert.rejects(deployProduction({
    action: "install",
    config,
    inspectSource: () => ({ branch: "main", revision }),
    verifyCi: () => ({ ok: true, lines: [] }),
    preflight: async () => {
      productionContact = true;
      return { status: 0, lines: [] };
    },
    execute: (command, args, options = {}) => {
      if (command === "git") assert.equal(options.env?.GIT_NO_REPLACE_OBJECTS, "1");
      if (command === "git" && args[0] === "archive") {
        writeFileSync(args.find((value) => value.startsWith("--output=")).slice("--output=".length), "archive");
        return { status: 0, stdout: "" };
      }
      if (command === "git" && args[0] === "ls-tree") return { status: 0, stdout: `100644 blob ${revision}\tREADME.md\0` };
      if (command === "git" && args[0] === "check-attr") return { status: 0, stdout: "README.md\0export-ignore\0unspecified\0README.md\0export-subst\0unspecified\0" };
      if (command === "git" && args[0] === "show") return { status: 0, stdout: args[1] === `${revision}:scripts/secret-scan.mjs` ? secretScannerSource : serverScript };
      if (command === "tar") return { status: 0, stdout: "README.md\n" };
      if (isSecretScanCommand(command, args)) {
        assert.equal(args[1], "--revision");
        assert.equal(args[2], revision);
        return { status: 1, stdout: "", stderr: "Secret scan failed.\n" };
      }
      productionContact = true;
      return { status: 1, stdout: "" };
    },
  }), /Accepted production source failed the secret scan\./u);
  assert.equal(productionContact, false);
});

test("a release-marker symlink in the Git tree blocks transfer and production contact", async () => {
  let productionContact = false;
  await assert.rejects(deployProduction({
    action: "install",
    config,
    inspectSource: () => ({ branch: "main", revision }),
    verifyCi: () => ({ ok: true, lines: [] }),
    preflight: async () => {
      productionContact = true;
      return { status: 0, lines: [] };
    },
    execute: (command, args, options = {}) => {
      if (command === "git") assert.equal(options.env?.GIT_NO_REPLACE_OBJECTS, "1");
      if (command === "git" && args[0] === "archive") {
        writeFileSync(args.find((value) => value.startsWith("--output=")).slice("--output=".length), "archive");
        return { status: 0, stdout: "" };
      }
      if (command === "git" && args[0] === "ls-tree") {
        return { status: 0, stdout: "120000 blob " + revision + "\t.virki-release\0" };
      }
      if (command === "git" && args[0] === "show") return { status: 0, stdout: serverScript };
      productionContact = true;
      return { status: 1, stdout: "" };
    },
  }), /Production command failed/u);
  assert.equal(productionContact, false);
});

test("a directory-only Git export-ignore attribute blocks transfer and production contact", async () => {
  let productionContact = false;
  await assert.rejects(deployProduction({
    action: "install",
    config,
    inspectSource: () => ({ branch: "main", revision }),
    verifyCi: () => ({ ok: true, lines: [] }),
    preflight: async () => {
      productionContact = true;
      return { status: 0, lines: [] };
    },
    execute: (command, args, options = {}) => {
      if (command === "git") assert.equal(options.env?.GIT_NO_REPLACE_OBJECTS, "1");
      if (command === "git" && args[0] === "archive") {
        writeFileSync(args.find((value) => value.startsWith("--output=")).slice("--output=".length), "archive");
        return { status: 0, stdout: "" };
      }
      if (command === "git" && args[0] === "ls-tree") {
        assert.ok(args.includes("-t"));
        return {
          status: 0,
          stdout: "040000 tree " + revision + "\tapps\0"
            + "040000 tree " + revision + "\tapps/feature\0"
            + "100644 blob " + revision + "\tapps/feature/file.js\0",
        };
      }
      if (command === "git" && args[0] === "check-attr") {
        const attributes = [];
        for (const sourcePath of options.input.split("\0").filter(Boolean)) {
          attributes.push(
            sourcePath,
            "export-ignore",
            sourcePath === "apps/feature" ? "set" : "unspecified",
            sourcePath,
            "export-subst",
            "unspecified",
          );
        }
        return { status: 0, stdout: attributes.join("\0") + "\0" };
      }
      productionContact = true;
      return { status: 1, stdout: "" };
    },
  }), /Production command failed/u);
  assert.equal(productionContact, false);
});

test("production migration uses the protected Compose URL when no disposable override is supplied", () => {
  const migrationStart = serverScript.indexOf("run_migration_prisma() {");
  const migrationEnd = serverScript.indexOf("\nprune_legacy_migration_history() {", migrationStart);
  const migrationRunner = serverScript.slice(migrationStart, migrationEnd);
  assert.match(migrationRunner, /if \[\[ -n "\$database_url" \]\]; then[\s\S]*?local -x MIGRATION_DATABASE_URL="\$database_url"[\s\S]*?else\s+unset MIGRATION_DATABASE_URL/u);
  assert.doesNotMatch(migrationRunner, /local -x MIGRATION_DATABASE_URL="\$database_url"[\s\S]{0,80}compose /u);
  const pruneStart = serverScript.indexOf("prune_legacy_migration_history() {");
  const pruneEnd = serverScript.indexOf("\nnormalize_migration_history() {", pruneStart);
  const prune = serverScript.slice(pruneStart, pruneEnd);
  assert.match(prune, /clone_migration_query "\$container" "\$sql"[\s\S]*?else\s+compose exec -T postgres sh -lc 'PGPASSWORD="\$VIRKI_MIGRATOR_DB_PASSWORD" psql --host 127\.0\.0\.1 -U virki_migrator -d "\$POSTGRES_DB"/u);
  assert.doesNotMatch(prune, /compose exec -T -e MIGRATION_DATABASE_URL/u);
  assert.match(serverScript, /--health-cmd 'pg_isready -h 127\.0\.0\.1 -U virki_bootstrap -d virki_restore'/u);
});

test("production migration wrapper refuses schema development and db push commands before Prisma runs", () => {
  for (const command of ["dev", "push"]) {
    const result = spawnSync(process.execPath, [migrationRunnerPath, command], {
      env: {
        NODE_ENV: "production",
      },
      encoding: "utf8",
      windowsHide: true
    });
    assert.equal(result.status, 1, `${command} must be rejected in production.`);
    assert.match(result.stderr ?? "", /development schema commands are disabled in production/u);
  }
});

test("production health checks use validated configured hosts and the configured OIDC issuer", { skip: process.platform === "win32" ? "The local Windows bash launcher has no available WSL distribution; CI runs native Bash." : false }, () => {
  const validatorStart = serverScript.indexOf("is_valid_dns_hostname() {");
  const validatorEnd = serverScript.indexOf("\n}\n", validatorStart);
  const start = serverScript.indexOf("assert_health() {");
  const end = serverScript.indexOf("\n}\n", start);
  assert.ok(validatorStart >= 0 && validatorEnd > validatorStart);
  assert.ok(start >= 0 && end > start);
  const validator = serverScript.slice(validatorStart, validatorEnd + 2);
  const health = serverScript.slice(start, end);

  assert.match(health, /is_valid_dns_hostname "\$portal_hostname" && is_valid_dns_hostname "\$hub_hostname"/u);
  const hostnames = [
    "portal.biel.dev.br",
    "preview-1.example.test",
    "bad..example.com",
    "-bad.example.com",
    "bad-.example.com",
    `${"a".repeat(64)}.example.com`,
    `${"a.".repeat(126)}aa`,
    "valid.example.com\r\nInjected: yes",
  ];
  const bash = spawnSync("bash", ["-c", `${validator}\nfor hostname in "$@"; do if is_valid_dns_hostname "$hostname"; then printf 'Y\\n'; else printf 'N\\n'; fi; done`, "virki-hostname-test", ...hostnames], { encoding: "utf8" });
  assert.equal(bash.status, 0, bash.stderr);
  assert.deepEqual(bash.stdout.trim().split(/\r?\n/u), ["Y", "Y", "N", "N", "N", "N", "N", "N"]);
  assert.match(health, /VIRKI_PORTAL_HOSTNAME/u);
  assert.match(health, /VIRKI_HUB_HOSTNAME/u);
  assert.match(health, /VIRKI_OIDC_ISSUER/u);
  assert.match(health, /"https:\/\/\$portal_hostname"/u);
  assert.match(health, /Host: \$portal_hostname/u);
  assert.match(health, /Host: \$hub_hostname/u);
  assert.doesNotMatch(health, /portal\.biel\.dev\.br|hub\.biel\.dev\.br/u);
});

test("ADMIN health probes fail closed for the effective native or Access perimeter", { skip: process.platform === "win32" && !existsSync("C:\\Program Files\\Git\\bin\\bash.exe") ? "Requires Bash; native Linux CI runs it." : false }, () => {
  const validatorStart = serverScript.indexOf("is_valid_dns_hostname() {");
  const healthStart = serverScript.indexOf("assert_health() {");
  assert.ok(validatorStart >= 0 && healthStart >= 0);
  const validator = serverScript.slice(validatorStart, serverScript.indexOf("\n}\n", validatorStart) + 2);
  const health = serverScript.slice(healthStart, serverScript.indexOf("\n}\n", healthStart) + 2);
  const bashExecutable = process.platform === "win32" ? "C:\\Program Files\\Git\\bin\\bash.exe" : "bash";
  const bashFixture = String.raw`
set -euo pipefail
fail() { printf 'DENIED:%s\n' "$1" >&2; exit 80; }
compose() {
  if [[ "$1" == port ]]; then
    if [[ "$2" == public-site ]]; then printf '127.0.0.1:13000'; return; fi
    if [[ "$2" == hub ]]; then printf '127.0.0.1:13001'; return; fi
  fi
  if [[ "$1" == exec ]]; then
    case "$*" in
      *VIRKI_PORTAL_HOSTNAME*) printf 'portal.example.test'; return ;;
      *VIRKI_HUB_HOSTNAME*) printf 'hub.example.test'; return ;;
      *VIRKI_OIDC_ISSUER*) printf 'https://portal.example.test'; return ;;
      *VIRKI_HUB_PERIMETER_MODE*) printf '%s' "$VIRKI_TEST_MODE"; return ;;
      *CLOUDFLARE_ACCESS_AUDIENCE*) printf '%s' "$VIRKI_TEST_ACCESS_AUDIENCE"; return ;;
      *CLOUDFLARE_TEAM_DOMAIN*) printf '%s' "$VIRKI_TEST_ACCESS_TEAM_DOMAIN"; return ;;
    esac
  fi
  fail 'Unexpected Compose invocation'
}
curl() {
  local args="$*"
  if [[ "$args" == *'/admin/accounts'* ]]; then
    [[ "$args" == *'cf-access-jwt-assertion: forged-staging-probe'* ]] || fail 'Missing forged assertion probe'
    printf 'HTTP/1.1 %s Test\r\nLocation: %s\r\n\r\n\nVIRKI_STATUS:%s' "$VIRKI_TEST_ADMIN_STATUS" "$VIRKI_TEST_REDIRECT" "$VIRKI_TEST_ADMIN_STATUS"
  elif [[ "$args" == *'/login'* ]]; then
    printf 'HTTP/1.1 %s Test\r\n\r\n\nVIRKI_STATUS:%s' "$VIRKI_TEST_LOGIN_STATUS" "$VIRKI_TEST_LOGIN_STATUS"
  elif [[ "$args" == *'/api/health'* ]]; then
    printf 'HTTP/1.1 200 OK\r\n\r\n\nVIRKI_STATUS:200'
  elif [[ "$args" == *'/.well-known/openid-configuration'* ]]; then
    printf 'HTTP/1.1 200 OK\r\n\r\n{"issuer":"https://portal.example.test","code_challenge_methods_supported":["S256"],"response_types_supported":["code"]}\nVIRKI_STATUS:200'
  else
    printf 'HTTP/1.1 200 OK\r\n\r\n\nVIRKI_STATUS:200'
  fi
}
assert_production_response_headers() { :; }
assert_service_database_roles() { :; }
${validator}
${health}
assert_health
`;
  const expected = "https://hub.example.test/login?returnTo=%2Fadmin%2Faccounts";
  for (const { mode, status, location, loginStatus, allowed, accessAudience, accessTeamDomain } of [
    { mode: "access", status: "403", location: "", allowed: true },
    { mode: "access", status: "403", location: "", accessAudience: "", allowed: false },
    { mode: "access", status: "403", location: "", accessTeamDomain: "", allowed: false },
    { mode: "access", status: "403", location: "", accessTeamDomain: "http://team.example.test", allowed: false },
    { mode: "access", status: "403", location: "", accessTeamDomain: "https://127.0.0.1", allowed: false },
    { mode: "", status: "403", location: "", allowed: false },
    { mode: "not-native", status: "403", location: "", allowed: false },
    { mode: "native", status: "307", location: expected, loginStatus: "200", allowed: true },
    { mode: "native", status: "307", location: expected, loginStatus: "403", allowed: false },
    { mode: "native", status: "403", location: "", allowed: false },
    { mode: "native", status: "302", location: expected, allowed: false },
    { mode: "native", status: "307", location: "", allowed: false },
    { mode: "access", status: "307", location: expected, allowed: false },
    { mode: "native", status: "307", location: "https://attacker.invalid/login?returnTo=%2Fadmin%2Faccounts", allowed: false },
    { mode: "native", status: "307", location: "https://hub.example.test/login?returnTo=%2Fadmin%2Fsecurity", allowed: false },
    { mode: "native", status: "307", location: `${expected}\r\nLocation: ${expected}`, allowed: false },
    { mode: "native", status: "307", location: `${expected}\r\n\r\nHTTP/1.1 403 Forbidden\r\nLocation: https://attacker.invalid`, allowed: false },
  ]) {
    const result = spawnSync(bashExecutable, ["--noprofile", "--norc", "-s"], {
      input: bashFixture,
      encoding: "utf8",
      env: {
        PATH: process.env.PATH ?? "/usr/bin:/bin",
        VIRKI_TEST_MODE: mode,
        VIRKI_TEST_ACCESS_AUDIENCE: accessAudience ?? "test-access-audience",
        VIRKI_TEST_ACCESS_TEAM_DOMAIN: accessTeamDomain ?? "https://team.example.test",
        VIRKI_TEST_ADMIN_STATUS: status,
        VIRKI_TEST_REDIRECT: location,
        VIRKI_TEST_LOGIN_STATUS: loginStatus ?? "200",
      },
    });
    assert.equal(result.status === 0, allowed, `mode=${mode} status=${status} location=${location}: ${result.stderr}`);
  }
});

test("temporary dual-Codex task notes stay out of source and Docker archives", () => {
  const gitignore = readFileSync(new URL("../.gitignore", import.meta.url), "utf8");
  const dockerignore = readFileSync(new URL("../.dockerignore", import.meta.url), "utf8");
  assert.match(gitignore, /^\/\.dual-codex-task-\*\.md$/mu);
  assert.match(dockerignore, /^\/\.dual-codex-task-\*\.md$/mu);
});


test("restore-clone migration ledger reads use the migrator role, never runtime", () => {
  const namesStart = serverScript.indexOf("migration_history_names() {");
  const namesEnd = serverScript.indexOf("\nmigration_history_summary() {", namesStart);
  const summaryStart = namesEnd + 1;
  const summaryEnd = serverScript.indexOf("\nmigration_history_is_clean_baseline() {", summaryStart);
  assert.ok(namesStart >= 0 && namesEnd > namesStart && summaryEnd > summaryStart);
  const namesFunction = serverScript.slice(namesStart, namesEnd);
  const summaryFunction = serverScript.slice(summaryStart, summaryEnd);
  assert.match(namesFunction, /clone_migration_query "\$container" "\$sql"/u);
  assert.match(summaryFunction, /clone_migration_query "\$container" "\$sql"/u);
  assert.doesNotMatch(namesFunction, /clone_query "\$container" "\$sql"/u);
  assert.doesNotMatch(summaryFunction, /clone_query "\$container" "\$sql"/u);
});

test("database role initialization allows every Prisma model and enum after migration", () => {
  const roleInitializer = readFileSync(new URL("../infra/postgres-init/10-virki-database-roles.sh", import.meta.url), "utf8");
  const prismaSchema = readFileSync(new URL("../packages/database/prisma/schema.prisma", import.meta.url), "utf8");
  const allowedRelations = roleInitializer.match(/relation\.relname NOT IN \(([\s\S]*?)\)/u)?.[1] ?? "";
  const allowedTypes = roleInitializer.match(/type\.typname NOT IN \(([\s\S]*?)\)/u)?.[1] ?? "";
  const models = [...prismaSchema.matchAll(/^model\s+(\w+)\s+\{/gmu)].map((match) => match[1]);
  const enums = [...prismaSchema.matchAll(/^enum\s+(\w+)\s+\{/gmu)].map((match) => match[1]);

  for (const model of models) assert.ok(allowedRelations.includes(`'${model}'`), `Database role guard must allow Prisma model ${model}.`);
  for (const enumName of enums) assert.ok(allowedTypes.includes(`'${enumName}'`), `Database role guard must allow Prisma enum ${enumName}.`);
});
