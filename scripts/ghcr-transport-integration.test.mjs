import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import test from "node:test";

const source = readFileSync(new URL("./production-server.sh", import.meta.url), "utf8");
const identityCli = readFileSync(new URL("./repository-identity-cli.mjs", import.meta.url)).toString("base64");
const identityModule = readFileSync(new URL("./lib/repository-identity.mjs", import.meta.url)).toString("base64");
const archiveVerifierStart = source.indexOf("verify_source_archive() {");
const archiveVerifierEnd = source.indexOf("\nverify_image_manifest() {", archiveVerifierStart);
assert.ok(archiveVerifierStart >= 0 && archiveVerifierEnd > archiveVerifierStart,
  "The test must exercise actual source archive verification.");
const archiveVerifier = source.slice(archiveVerifierStart, archiveVerifierEnd);
const start = source.indexOf("verify_image_manifest() {");
const end = source.indexOf("\ncompose_args() {", start);
assert.ok(start >= 0 && end > start, "The test must exercise actual production image transport functions.");
const functions = source.slice(start, end);
const preactivationStart = source.indexOf('if [[ "$action" == deploy || "$action" == first-install || "$action" == first-install-recovery ]]; then');
const preactivationEnd = source.indexOf("\nverify_action_revision", preactivationStart);
assert.ok(preactivationStart >= 0 && preactivationEnd > preactivationStart,
  "The test must exercise the actual first-install preactivation dispatch.");
const preactivationDispatch = source.slice(preactivationStart, preactivationEnd);
// Windows Git Bash cannot enforce POSIX mode 0600 reliably; use the native Linux
// SSH test host. Docker is a shell mock: this never touches running services.
const command = process.platform === "win32" ? "ssh" : "bash";
const args = process.platform === "win32"
  ? ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=8", "servidor", "bash -s"]
  : ["-s"];
const sha = "0123456789abcdef0123456789abcdef01234567";
const digestA = "a".repeat(64);
const digestB = "b".repeat(64);

function exerciseTransport(mode) {
  const script = String.raw`#!/usr/bin/env bash
set -Eeuo pipefail
revision=${sha}
image_id=0123456789abcdef01234567
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
source_dir="$root/source"
mkdir -p "$source_dir/scripts/lib"
printf '%s' '${identityCli}' | base64 -d > "$source_dir/scripts/repository-identity-cli.mjs"
printf '%s' '${identityModule}' | base64 -d > "$source_dir/scripts/lib/repository-identity.mjs"
temp_dir="$root/.deploy-tmp"
mkdir -m 700 -- "$temp_dir"
printf 'fake-disposable-test-token' > "$root/.ghcr-read-token"
chmod 600 -- "$root/.ghcr-read-token"
cat > "$temp_dir/images-$revision-$image_id.manifest" <<'MANIFEST'
revision=${sha}
run_id=42
platform=linux/amd64
runtime_digest=sha256:${digestA}
migrator_digest=sha256:${digestB}
MANIFEST
if [[ '${mode}' == invalid-manifest ]]; then
  printf 'extra=untrusted\n' >> "$temp_dir/images-$revision-$image_id.manifest"
fi
image_hash=$(sha256sum "$temp_dir/images-$revision-$image_id.manifest" | cut -d' ' -f1)
trace="$root/calls"
touch "$trace"
docker() {
  local command="$1 $2"
  printf '%s\n' "$*" >> "$trace"
  case "$command" in
    'login ghcr.io')
      [[ "$*" == *'--password-stdin'* && "$DOCKER_CONFIG" == "$temp_dir"/.ghcr-auth.* ]] || return 1
      cat >/dev/null
      printf 'test-only' > "$DOCKER_CONFIG/config.json"
      [[ '${mode}' != deny-login ]] ;;
    'pull ghcr.io/'*)
      [[ '${mode}' != deny-migrator || "$*" != *virki-migrator* ]] ;;
    'image inspect')
      if [[ '${mode}' == mismatched-label && "$*" == *virki-migrator* ]]; then
        printf 'wrong-revision|https://github.com/bielxdh3/Virki|linux/amd64\n'
      elif [[ '${mode}' == mismatched-platform && "$*" == *virki-migrator* ]]; then
        printf '%s|https://github.com/bielxdh3/Virki|linux/arm64\n' "$revision"
      else
        printf '%s|https://github.com/bielxdh3/Virki|linux/amd64\n' "$revision"
      fi ;;
    'image tag') return 0 ;;
    *) return 1 ;;
  esac
}
fail() { printf '%s\n' "$1" >&2; exit 1; }
` + "\n" + functions + String.raw`
set +e
(load_production_images) >/dev/null 2>"$root/failure"
result=$?
set -e
printf 'RESULT=%s\n' "$result"
printf 'PULLS=%s\n' "$(grep -c '^pull ' "$trace" || :)"
printf 'TAGS=%s\n' "$(grep -c '^image tag ' "$trace" || :)"
printf 'LOGIN=%s\n' "$(grep -c '^login ghcr.io ' "$trace" || :)"
printf 'MANIFEST=%s\n' "$([[ -f "$temp_dir/images-$revision-$image_id.manifest" ]] && echo retained || echo consumed)"
printf 'AUTH_TEMP=%s\n' "$(find "$temp_dir" -maxdepth 1 -name '.ghcr-auth.*' | wc -l | tr -d ' ')"
if grep -Fq 'fake-disposable-test-token' "$root/failure"; then exit 55; fi
`;
  const result = spawnSync(command, args, { input: script, encoding: "utf8", timeout: 15_000 });
  assert.equal(result.status, 0, `GHCR isolated test harness failed: ${result.error?.code ?? result.stderr}`);
  return Object.fromEntries(result.stdout.trim().split("\n").map((line) => line.split("=")));
}

function exerciseProvisionedHostPreactivation() {
  const tokenStatStub = process.platform === "win32" ? [
    "stat() {",
    '  if [[ "$1" == "-c" && "$3" == "--" && "$4" == "$root/.ghcr-read-token" ]]; then',
    '    case "$2" in',
    "      %a) printf '600\\n' ;;",
    "      %u) command id -u ;;",
    '      *) command stat "$@" ;;',
    "    esac",
    '  else command stat "$@"; fi',
    "}"
  ].join("\n") : "";
  const script = [
    "set -Eeuo pipefail",
    "revision=" + sha,
    "archive_id=0123456789abcdef01234567",
    "image_id=89abcdef0123456789abcdef",
    "digest_a=" + digestA,
    "digest_b=" + digestB,
    "root=$(mktemp -d)",
    "trap 'rm -rf -- \"$root\"' EXIT",
    "source_dir=",
    "temp_dir=\"$root/.deploy-tmp\"",
    "package_dir=\"$root/package\"",
    "manifest=\"$temp_dir/images-$revision-$image_id.manifest\"",
    "archive=\"$temp_dir/source-$revision-$archive_id.tar\"",
    "mkdir -- \"$temp_dir\"",
    "mkdir -p -- \"$package_dir/scripts/lib\"",
    "printf '%s' '" + identityCli + "' | base64 -d > \"$package_dir/scripts/repository-identity-cli.mjs\"",
    "printf '%s' '" + identityModule + "' | base64 -d > \"$package_dir/scripts/lib/repository-identity.mjs\"",
    "tar --create --file \"$archive\" --directory \"$package_dir\" scripts/repository-identity-cli.mjs scripts/lib/repository-identity.mjs",
    "archive_hash=$(sha256sum -- \"$archive\" | awk '{print $1}')",
    "printf 'revision=%s\\n' \"$revision\" > \"$manifest\"",
    "printf 'run_id=42\\n' >> \"$manifest\"",
    "printf 'platform=linux/amd64\\n' >> \"$manifest\"",
    "printf 'runtime_digest=sha256:%s\\n' \"$digest_a\" >> \"$manifest\"",
    "printf 'migrator_digest=sha256:%s\\n' \"$digest_b\" >> \"$manifest\"",
    "image_hash=$(sha256sum -- \"$manifest\" | awk '{print $1}')",
    "printf 'synthetic-test-token' > \"$root/.ghcr-read-token\"",
    process.platform === "win32" ? ":" : "chmod 600 -- \"$root/.ghcr-read-token\"",
    "trace=\"$root/calls\"",
    "touch \"$trace\"",
    tokenStatStub,
    "fail() { printf '%s\\n' \"$1\" >&2; exit 1; }",
    "docker() {",
    "  printf '%s\\n' \"$*\" >> \"$trace\"",
    '  case "$1 $2" in',
    "    'login ghcr.io')",
    '      [[ "$*" == *"--password-stdin"* && "$DOCKER_CONFIG" == "$temp_dir"/.ghcr-auth.* ]] || return 1',
    "      cat >/dev/null",
    "      printf 'test-only' > \"$DOCKER_CONFIG/config.json\"",
    "      ;;",
    "    'pull ghcr.io/'*) ;;",
    "    'image inspect') printf '%s|%s|linux/amd64\\n' \"$revision\" 'https://github.com/bielxdh3/Virki' ;;",
    "    'image tag') return 0 ;;",
    "    *) return 1 ;;",
    "  esac",
    "}",
    "verify_fresh_install_target() { [[ -z \"$source_dir\" ]] || fail 'Source activated before the image pull.'; }",
    "verify_first_install_recovery_target() { :; }",
    "install_source() {",
    '  [[ -z "$source_dir" ]] || fail "Source activated before the image pull."',
    "  printf 'install_source\\n' >> \"$trace\"",
    '  source_dir="$root/activated-release"',
    "}",
    "action=first-install",
  ].join("\n") + "\n" + archiveVerifier + "\n" + functions + "\n" + preactivationDispatch + "\n" + [
    "printf 'PULLS=%s\\n' \"$(grep -c '^pull ' \"$trace\" || :)\"",
    "printf 'CANONICAL_PULLS=%s\\n' \"$(grep -Ec '^pull ghcr.io/bielxdh3/virki-(runtime|migrator)@sha256:[0-9a-f]{64}$' \"$trace\" || :)\"",
    "printf 'LOGIN=%s\\n' \"$(grep -c '^login ghcr.io --username bielxdh3 --password-stdin$' \"$trace\" || :)\"",
    "printf 'INSTALL=%s\\n' \"$(grep -c '^install_source$' \"$trace\" || :)\"",
    "printf 'ACTIVE=%s\\n' \"$( [[ \"$source_dir\" == \"$root/activated-release\" ]] && echo yes || echo no )\"",
    "printf 'ARCHIVE=%s\\n' \"$( [[ -f \"$archive\" ]] && echo retained || echo missing )\"",
    "printf 'MANIFEST=%s\\n' \"$( [[ -f \"$manifest\" ]] && echo retained || echo consumed )\"",
    "printf 'IDENTITY_TEMP=%s\\n' \"$(find \"$temp_dir\" -maxdepth 1 -name '.repository-identity.*' | wc -l | tr -d ' ')\"",
    "printf 'AUTH_TEMP=%s\\n' \"$(find \"$temp_dir\" -maxdepth 1 -name '.ghcr-auth.*' | wc -l | tr -d ' ')\"",
  ].join("\n") + "\n";
  const command = process.platform === "win32" ? "C:\\Program Files\\Git\\bin\\bash.exe" : "bash";
  const result = spawnSync(command, ["-s"], { input: script, encoding: "utf8", timeout: 15_000 });
  assert.equal(result.status, 0, "Provisioned-host preactivation fixture failed: " + (result.error?.code ?? result.stderr));
  return Object.fromEntries(result.stdout.trim().split("\n").map((line) => line.split("=")));
}

test("provisioned first install loads verified canonical identity before pulling images", () => {
  assert.deepEqual(exerciseProvisionedHostPreactivation(), {
    PULLS: "2",
    CANONICAL_PULLS: "2",
    LOGIN: "1",
    INSTALL: "1",
    ACTIVE: "yes",
    ARCHIVE: "retained",
    MANIFEST: "consumed",
    IDENTITY_TEMP: "0",
    AUTH_TEMP: "0"
  });
});

for (const [mode, outcome] of Object.entries({
  success: { RESULT: "0", PULLS: "2", TAGS: "2", LOGIN: "1", MANIFEST: "consumed", AUTH_TEMP: "0" },
  "invalid-manifest": { RESULT: "1", PULLS: "0", TAGS: "0", LOGIN: "0", MANIFEST: "retained", AUTH_TEMP: "0" },
  "deny-login": { RESULT: "1", PULLS: "0", TAGS: "0", LOGIN: "1", MANIFEST: "retained", AUTH_TEMP: "0" },
  "deny-migrator": { RESULT: "1", PULLS: "2", TAGS: "0", LOGIN: "1", MANIFEST: "retained", AUTH_TEMP: "0" },
  "mismatched-label": { RESULT: "1", PULLS: "2", TAGS: "0", LOGIN: "1", MANIFEST: "retained", AUTH_TEMP: "0" },
  "mismatched-platform": { RESULT: "1", PULLS: "2", TAGS: "0", LOGIN: "1", MANIFEST: "retained", AUTH_TEMP: "0" }
})) {
  test(`private GHCR transport ${mode}, rejects partial tags and erases temporary authentication`, () => {
    assert.deepEqual(exerciseTransport(mode), outcome);
  });
}
