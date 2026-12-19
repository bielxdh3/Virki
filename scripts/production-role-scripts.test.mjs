import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import test from "node:test";

// Every role script that a deploy later requires to be 0644 must leave
// install_source that way. Runs the production functions themselves; only
// Docker orchestration is stubbed.
const script = readFileSync(new URL("./production-server.sh", import.meta.url), "utf8").replaceAll("\r\n", "\n");

function shellFunction(name) {
  const start = script.indexOf(`\n${name}() {\n`);
  const end = script.indexOf("\n}\n", start);
  assert.ok(start >= 0 && end > start, `production function ${name} not found`);
  return script.slice(start, end + 3);
}

test("a staged release satisfies the role-script checks that run after migrations", {
  skip: process.platform === "linux" ? false : "POSIX file modes require Linux",
}, () => {
  const lab = `
set -Eeuo pipefail
umask 077
root=$(mktemp -d); trap 'rm -rf -- "$root"' EXIT
temp_dir="$root/.deploy-tmp"; release_dir="$root/releases"; mkdir -p "$temp_dir" "$release_dir" "$root/src/scripts" "$root/src/infra/postgres-init"
revision=$(printf 'a%.0s' {1..40}); archive_hash=$(printf 'b%.0s' {1..64}); archive_id=$(printf 'c%.0s' {1..24})
touch "$root/src/scripts/production-server.sh" "$root/src/infra/docker-compose.prod.yml" "$root/src/infra/docker-compose.cloudflare.yml" \\
  "$root/src/infra/postgres-init/10-virki-database-roles.sh" "$root/src/infra/postgres-init/11-virki-email-worker-role.sh"
tar --create --file "$temp_dir/source-$revision-$archive_id.tar" --directory "$root/src" .
fail() { printf '%s\\n' "$1" >&2; exit 77; }
assert_migration_guard_absent() { :; }
verify_source_archive() { :; }
compose() { cat >/dev/null; }
verify_email_worker_role_contract() { :; }
${shellFunction("validate_optional_google_oidc_env_file")}
${shellFunction("assert_optional_google_oidc_env_link")}
${shellFunction("reconcile_optional_google_oidc_env_link")}
${shellFunction("install_source")}
${shellFunction("apply_first_install_database_roles")}
${shellFunction("apply_email_worker_database_role")}
install_source true >/dev/null
source_dir="$release_dir/$revision"
apply_first_install_database_roles
apply_email_worker_database_role
`;
  const result = spawnSync("bash", ["-s"], { input: lab, encoding: "utf8", timeout: 60_000 });
  assert.equal(result.status, 0, result.stderr);
});
