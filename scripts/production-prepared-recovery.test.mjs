import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { PREPARED_RECOVERY_REVISION, runRemoteProductionCommand } from "./production-remote.mjs";

const source = readFileSync(new URL("./production-server.sh", import.meta.url), "utf8").replaceAll("\r\n", "\n");
function slice(from, to) {
  const start = source.indexOf(from);
  const end = source.indexOf(to, start + from.length);
  assert.ok(start >= 0 && end > start, `production code not found: ${from}`);
  return source.slice(start, end);
}
const linuxOnly = { skip: process.platform === "linux" ? false : "POSIX file modes require Linux" };
const revision = "a".repeat(40);
const recoveryDigest = "b".repeat(64);
const identity = "1|2|3";
const backupName = "virki-20261024-123456-abcdef.dump.enc";

function fixture({ phase = "PREPARED", verifiedAt = "2026-01-01T00:00:00Z" } = {}) {
  const root = mkdtempSync(path.join(os.tmpdir(), "virki-prepared-recovery-"));
  chmodSync(root, 0o700);
  const file = (name, content, mode = 0o600) => {
    const target = path.join(root, name);
    mkdirSync(path.dirname(target), { recursive: true, mode: 0o700 });
    writeFileSync(target, content, { mode });
    chmodSync(target, mode);
    return target;
  };
  const backup = "fake encrypted pre-migration dump";
  const digest = createHash("sha256").update(backup).digest("hex");
  const backupPath = file(`backups/${backupName}`, backup);
  const workerScript = file("release/infra/postgres-init/11-virki-email-worker-role.sh", "exit 0\n");
  file(".virki-maintenance", `revision=${revision}\n`);
  file(".virki-migration-verification", `revision=${revision}\nbackup_name=${backupName}\nbackup_sha256=${digest}\nverified_at=${verifiedAt}\n`);
  file(".virki-migration-integrity-guard", [
    `phase=${phase}`, `revision=${revision}`, `backup_name=${backupName}`, `backup_sha256=${digest}`,
    `snapshot_identity=${identity}`, `snapshot_recovery=${recoveryDigest}`,
    `origin_backup_name=${backupName}`, `origin_backup_sha256=${digest}`, ""
  ].join("\n"));
  return {
    root, digest, backupPath, workerScript,
    guard: () => readFileSync(path.join(root, ".virki-migration-integrity-guard"), "utf8"),
    log: () => existsSync(path.join(root, "log")) ? readFileSync(path.join(root, "log"), "utf8") : "",
    dispose: () => rmSync(root, { recursive: true, force: true })
  };
}

// The real guard and recovery functions, with only Docker and PostgreSQL stubbed.
function run(lab, command, overrides = {}) {
  return spawnSync("bash", ["-s"], {
    encoding: "utf8",
    env: { ...process.env, LAB: lab.root, DIGEST: lab.digest, ...overrides },
    input: `
set -Eeuo pipefail
umask 077
root="$LAB"; revision="\${REVISION:-${revision}}"; source_dir="$root/release"; temp_dir="$root"
backup_dir="$root/backups"; backup_key_path="$root/key"
verification_path="$root/.virki-migration-verification"
migration_guard_path="$root/.virki-migration-integrity-guard"
maintenance_path="$root/.virki-maintenance"
recovery_target_revision='${revision}'
recovery_target_backup='${backupName}'
recovery_target_backup_sha256="\${TARGET_DIGEST:-$DIGEST}"
application_services=(hub email-worker)
fail() { printf '%s\\n' "$1" >&2; exit 77; }
log() { printf '%s\\n' "$*" >> "$root/log"; }
${slice("assert_backup_verified() {", "# This bridge accepts only")}
${slice("# Owner-authorized recovery", "\nrun_migration_status() {")}
compose() { [[ "$1" == ps ]] || { log "compose $*"; return 1; }; printf '%s\\n' postgres \${RUNNING:-}; }
docker() { log "docker $1"; case "$1" in exec) [[ -t 0 ]] || cat >/dev/null ;; esac; [[ "\${FAIL_AT:-}" != "docker-$1" ]]; }
node() { printf 'dump'; }
assert_backup_encryption_ready() { :; }
create_clone_storage() { :; }
wait_for_clone() { :; }
cleanup_clone() { log clone-cleaned; }
verify_clone_cleanup() { :; }
run_clone_migrations() { log clone-migrations; [[ "\${FAIL_AT:-}" != migrations ]] || fail 'Committed migrations failed.'; }
identity_snapshot() { if [[ -n "\${1:-}" ]]; then printf '%s\\n' "\${CLONE_IDENTITY:-${identity}}"; else printf '%s\\n' "\${PROD_IDENTITY:-${identity}}"; fi; }
recovery_snapshot() { if [[ -n "\${1:-}" ]]; then printf '%s\\n' "\${CLONE_RECOVERY:-${recoveryDigest}}"; else printf '%s\\n' '${recoveryDigest}'; fi; }
clone_admin_query() { printf 'count:User=3\\n'; }
database_query() { printf '%s\\n' "\${PROD_FINGERPRINT:-count:User=3}"; }
verify_email_worker_role_contract() { log "worker-contract \${1:+clone}"; }
verify_first_install_role_contract() { :; }
run_migration_status() { :; }
verify_migration_schema() { :; }
reconcile_application_database_roles() {
  log reconcile-production
  [[ "\${FAIL_AT:-}" != roles ]] || fail 'Email-worker database role initialization could not be applied.'
  [[ "\${FAIL_AT:-}" != interrupt ]] || kill -TERM $$
}
${command}
`
  });
}

function assertUntouched(lab, result, message) {
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, message);
  assert.match(lab.guard(), /^phase=PREPARED$/mu);
  assert.doesNotMatch(lab.log(), /reconcile-production/u, "production must not be modified");
  assert.ok(existsSync(lab.backupPath), "the original backup must survive");
  assert.ok(existsSync(path.join(lab.root, ".virki-maintenance")));
}

test("recovery rehearses on the isolated copy, then promotes the checkpoint without starting anything", linuxOnly, () => {
  const lab = fixture();
  try {
    const result = run(lab, "recover_prepared_migration");
    assert.equal(result.status, 0, result.stderr);
    assert.match(lab.guard(), /^phase=VERIFIED$/mu);
    const log = lab.log();
    assert.ok(log.indexOf("clone-cleaned") < log.indexOf("reconcile-production"), "rehearsal must finish before production changes");
    assert.match(log, /worker-contract clone/u);
    assert.doesNotMatch(log, /^compose (up|start|restart)/mu);
    assert.equal(statSync(lab.workerScript).mode & 0o777, 0o644);
    assert.ok(existsSync(path.join(lab.root, ".virki-maintenance")), "maintenance stays on");
    assert.equal(run(lab, "assert_migration_guard_verified").status, 0, "the normal resume checks must accept the result");
    const again = run(lab, "recover_prepared_migration");
    assert.match(again.stderr, /only to a PREPARED checkpoint/u);
  } finally {
    lab.dispose();
  }
});

test("rehearsal alone changes nothing in production", linuxOnly, () => {
  const lab = fixture();
  try {
    const before = lab.guard();
    const result = run(lab, "assert_prepared_recovery_target; rehearse_prepared_recovery");
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /count:User=3/u);
    assert.equal(lab.guard(), before);
    assert.doesNotMatch(lab.log(), /reconcile-production/u);
    assert.equal(statSync(lab.workerScript).mode & 0o777, 0o600);
  } finally {
    lab.dispose();
  }
});

for (const [name, options, env, message] of [
  ["another revision", {}, { REVISION: "c".repeat(40) }, /does not apply to this revision/u],
  ["a VERIFIED checkpoint", { phase: "VERIFIED" }, {}, /only to a PREPARED checkpoint/u],
  ["another backup", {}, { TARGET_DIGEST: "d".repeat(64) }, /does not match the reviewed recovery target/u],
  ["a running application service", {}, { RUNNING: "hub" }, /must be stopped/u],
  ["a running tunnel", {}, { RUNNING: "cloudflared" }, /must be stopped/u],
  ["a backup that does not match the baseline", {}, { CLONE_RECOVERY: "e".repeat(64) }, /does not match the checkpoint baseline/u],
  ["a failed restore", {}, { FAIL_AT: "docker-exec" }, /could not be restored/u],
  ["failed migrations on the copy", {}, { FAIL_AT: "migrations" }, /Committed migrations failed/u],
  ["production data differing from the copy", {}, { PROD_FINGERPRINT: "count:User=2" }, /differs from the restored/u],
  ["changed production accounts", {}, { PROD_IDENTITY: "1|1|2" }, /invariants/u]
]) {
  test(`recovery refuses ${name} and leaves production untouched`, linuxOnly, () => {
    const lab = fixture(options);
    try {
      const result = run(lab, "recover_prepared_migration", env);
      if (options.phase === "VERIFIED") {
        assert.match(result.stderr, message);
        assert.doesNotMatch(lab.log(), /reconcile-production/u);
      } else {
        assertUntouched(lab, result, message);
      }
    } finally {
      lab.dispose();
    }
  });
}

for (const [name, failAt] of [["a failed role step", "roles"], ["an interruption", "interrupt"]]) {
  test(`${name} keeps PREPARED and the backup, and a rerun completes`, linuxOnly, () => {
    const lab = fixture();
    try {
      const failed = run(lab, "recover_prepared_migration", { FAIL_AT: failAt });
      assert.notEqual(failed.status, 0);
      assert.match(lab.guard(), /^phase=PREPARED$/mu);
      assert.ok(existsSync(lab.backupPath));
      const rerun = run(lab, "recover_prepared_migration");
      assert.equal(rerun.status, 0, rerun.stderr);
      assert.match(lab.guard(), /^phase=VERIFIED$/mu);
    } finally {
      lab.dispose();
    }
  });
}

test("operator recovery commands target only the reviewed revision, behind the normal CI and preflight gates", () => {
  const head = "f".repeat(40);
  const config = { sshAlias: "lab", host: "lab.invalid", port: "22", root: "/srv/virki" };
  for (const command of ["rehearse-prepared", "recover-prepared"]) {
    const calls = [];
    let checkedRevision;
    const result = runRemoteProductionCommand([command], {
      config,
      inspectSource: () => ({ branch: "main", revision: head }),
      verifyCi: ({ revision: value }) => { checkedRevision = value; return { ok: true, lines: [] }; },
      preflight: () => ({ status: 0, lines: [] }),
      execute: (executable, args) => { calls.push([executable, ...args].join(" ")); return { status: 0, stdout: "ok" }; }
    });
    assert.equal(result.status, 0, result.lines.join("\n"));
    assert.equal(checkedRevision, head, "the recovery code itself must have passed CI");
    assert.match(calls.at(-1), new RegExp(`bash -s -- ${command} /srv/virki ${PREPARED_RECOVERY_REVISION}$`, "u"));
  }
  assert.ok(source.includes(`recovery_target_revision='${PREPARED_RECOVERY_REVISION}'`), "operator and server must pin the same revision");
});
