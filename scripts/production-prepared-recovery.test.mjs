import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

const source = readFileSync(new URL("./production-server.sh", import.meta.url), "utf8").replaceAll("\r\n", "\n");
function slice(from, to) {
  const start = source.indexOf(from);
  const end = source.indexOf(to, start + from.length);
  assert.ok(start >= 0 && end > start, `production code not found: ${from}`);
  return source.slice(start, end);
}
const linuxOnly = { skip: process.platform === "linux" ? false : "POSIX file modes require Linux" };
const recoveryTargetRevision = "3ff3b82dae97d3f34724e4fecff36db873e9c4db";
const revision = recoveryTargetRevision;
const recoveryDigest = "b".repeat(64);
const identity = "1|2|3";
const backupName = "virki-20000101-000000-deadbe.dump.enc";
const otherBackupName = "virki-20000101-000001-cafeba.dump.enc";

function fixture({
  phase = "PREPARED",
  verifiedAt = new Date(Date.now() - 60_000).toISOString(),
  checkpointRevision = revision,
  checkpointBackupName = backupName,
  originBackupName = checkpointBackupName,
  verificationRevision = revision,
  verificationBackupName = checkpointBackupName,
  maintenanceRevision = revision,
} = {}) {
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
  const backupPath = file(`backups/${checkpointBackupName}`, backup);
  if (verificationBackupName !== checkpointBackupName) file(`backups/${verificationBackupName}`, backup);
  const workerScript = file("release/infra/postgres-init/11-virki-email-worker-role.sh", "exit 0\n");
  file(".virki-maintenance", `revision=${maintenanceRevision}\n`);
  file(".virki-migration-verification", `revision=${verificationRevision}\nbackup_name=${verificationBackupName}\nbackup_sha256=${digest}\nverified_at=${verifiedAt}\n`);
  file(".virki-migration-integrity-guard", [
    `phase=${phase}`, `revision=${checkpointRevision}`, `backup_name=${checkpointBackupName}`, `backup_sha256=${digest}`,
    `snapshot_identity=${identity}`, `snapshot_recovery=${recoveryDigest}`,
    `origin_backup_name=${originBackupName}`, `origin_backup_sha256=${digest}`, ""
  ].join("\n"));
  return {
    root, digest, backupPath, workerScript,
    guard: () => readFileSync(path.join(root, ".virki-migration-integrity-guard"), "utf8"),
    verification: () => path.join(root, ".virki-migration-verification"),
    log: () => existsSync(path.join(root, "log")) ? readFileSync(path.join(root, "log"), "utf8") : "",
    dispose: () => rmSync(root, { recursive: true, force: true })
  };
}

test("pinned Tunnel retry marker requires the exact release and a private regular file", linuxOnly, () => {
  const root = mkdtempSync(path.join(os.tmpdir(), "virki-prepared-tunnel-marker-"));
  chmodSync(root, 0o700);
  const markerPath = path.join(root, ".virki-prepared-resume-pending");
  const markerFunction = slice("assert_prepared_resume_pending() {", "\nwrite_prepared_resume_pending() {");
  const writeFunction = slice("write_prepared_resume_pending() {", "\nclear_prepared_resume_pending() {");
  const run = ({ write = false, selectedRevision = revision } = {}) => spawnSync("bash", ["-s"], {
    encoding: "utf8",
    timeout: 5_000,
    env: {
      ...process.env,
      PENDING_MARKER: markerPath,
      TEST_ROOT: root,
      TEST_REVISION: selectedRevision,
      TEST_WRITE: String(write),
    },
    input: `
set -euo pipefail
action=maintenance-off-prepared
revision="$TEST_REVISION"
readonly prepared_recovery_revision='${recoveryTargetRevision}'
root="$TEST_ROOT"
prepared_resume_pending_path="$PENDING_MARKER"
fail() { printf '%s\\n' "$1" >&2; exit 79; }
${markerFunction}
${writeFunction}
if [[ "$TEST_WRITE" == true ]]; then write_prepared_resume_pending; else assert_prepared_resume_pending; fi
`,
  });

  try {
    assert.equal(run({ write: true }).status, 0, "the exact pinned marker is written and accepted");
    assert.equal(readFileSync(markerPath, "utf8"), `phase=VALIDATED\nrevision=${recoveryTargetRevision}\n`);
    chmodSync(markerPath, 0o644);
    assert.notEqual(run().status, 0, "a world-readable retry marker is refused");

    writeFileSync(markerPath, `revision=${"f".repeat(40)}\n`, { mode: 0o600 });
    chmodSync(markerPath, 0o600);
    assert.notEqual(run().status, 0, "a retry marker for another revision is refused");
    assert.notEqual(run({ selectedRevision: "f".repeat(40) }).status, 0, "another requested release cannot consume the marker");

    const target = path.join(root, "marker-target");
    writeFileSync(target, `revision=${recoveryTargetRevision}\n`, { mode: 0o600 });
    chmodSync(target, 0o600);
    rmSync(markerPath);
    symlinkSync(target, markerPath);
    assert.notEqual(run().status, 0, "a symlinked retry marker is refused");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("legacy OIDC row locks are accepted only for the pinned prepared recovery", () => {
  const roleContract = slice("verify_first_install_role_contract() {", "\nconfigured_audit_retention_days() {");
  const invoke = ({ policy = "legacy-absent", allowLegacy = "false", selectedRevision = revision } = {}) => spawnSync("bash", ["-s"], {
    encoding: "utf8",
    timeout: 5_000,
    input: `
set -euo pipefail
revision='${selectedRevision}'
readonly prepared_recovery_revision='${recoveryTargetRevision}'
fail() { printf '%s\\n' "$1" >&2; exit 79; }
configured_audit_retention_days() { printf '180\\n'; }
clone_query() { printf 'valid\\n'; }
clone_migration_query() {
  case "$2" in
    *lock_oidc*) printf '%s\\n' '${policy}' ;;
    *) printf 'valid\\n' ;;
  esac
}
${roleContract}
verify_first_install_role_contract fixture '${allowLegacy}'
`,
  });

  const pinnedLegacy = invoke({ allowLegacy: "true" });
  assert.equal(pinnedLegacy.status, 0, pinnedLegacy.stderr,
    "the exact accepted PREPARED release has neither post-merge OIDC row-lock function");
  assert.notEqual(invoke().status, 0, "normal schema verification must still require both OIDC row-lock functions");
  assert.notEqual(invoke({ allowLegacy: "true", selectedRevision: "e".repeat(40) }).status, 0,
    "legacy function absence must not be accepted for another revision");
  assert.notEqual(invoke({ policy: "invalid", allowLegacy: "true" }).status, 0,
    "a partial or invalid OIDC row-lock policy must remain rejected during prepared recovery");
});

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
readonly prepared_recovery_revision='${recoveryTargetRevision}'
application_services=(hub email-worker)
fail() { printf '%s\\n' "$1" >&2; exit 77; }
log() { printf '%s\\n' "$*" >> "$root/log"; }
${slice("assert_backup_verified() {", "# This bridge accepts only")}
${slice("# One-time, owner-authorized recovery", "\nrun_migration_status() {")}
compose() {
  [[ "$1" == ps ]] || { log "compose $*"; return 1; }
  shift
  local rows=\${COMPOSE_PS_ROWS-'cloudflared|exited
hub|exited
email-worker|exited
postgres|running'}
  if [[ -n "\${RUNNING:-}" ]]; then rows+=$'\\n'"$RUNNING|running"; fi
  if [[ " $* " == *" --status running "* ]]; then
    while IFS='|' read -r service state; do
      [[ "$state" != running ]] || printf '%s\\n' "$service"
    done <<< "$rows"
    return 0
  fi
  [[ " $* " == *" --all "* && " $* " == *" --format "* ]] || return 89
  [[ "\${COMPOSE_PS_FAIL:-0}" != 1 ]] || return 1
  printf '%s\\n' "$rows"
}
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
verify_email_worker_role_contract() {
  if [[ -n "\${1:-}" ]]; then
    log 'worker-contract clone'
    [[ "\${FAIL_AT:-}" != clone-role-contract ]] || fail 'Email-worker database role does not match the least-privilege contract.'
  else
    log 'worker-contract production'
    [[ "\${FAIL_AT:-}" != production-role-contract ]] || fail 'Email-worker database role does not match the least-privilege contract.'
  fi
}
verify_first_install_role_contract() {
  log "first-role-contract \${1:+clone}"
  [[ "\${FAIL_AT:-}" != first-role-contract ]] || fail 'Production database role contract could not be verified.'
}
run_migration_status() {
  log migration-status-current
  [[ "\${FAIL_AT:-}" != pending-migrations ]] || fail 'Production migration history is pending or partial; PREPARED remains unchanged.'
}
verify_migration_schema() {
  log schema-current
  [[ "\${FAIL_AT:-}" != schema ]] || fail 'Production schema does not match the accepted release; PREPARED remains unchanged.'
}
reconcile_application_database_roles() {
  log reconcile-production
  [[ "\${FAIL_AT:-}" != roles ]] || fail 'Email-worker database role initialization could not be applied.'
  verify_email_worker_role_contract
  [[ "\${FAIL_AT:-}" != interrupt ]] || kill -TERM $$
}
sync() { [[ "\${FAIL_AT:-}" != verification-marker-sync ]]; }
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
    assert.match(log, /migration-status-current/u, "production must already have all migrations applied");
    assert.match(log, /schema-current/u, "production schema must match the accepted release");
    assert.match(log, /first-role-contract/u);
    assert.match(log, /worker-contract production/u);
    assert.doesNotMatch(log, /^compose (up|start|restart)/mu);
    assert.equal(statSync(lab.workerScript).mode & 0o777, 0o644);
    assert.ok(existsSync(path.join(lab.root, ".virki-maintenance")), "maintenance stays on");
    assert.equal(run(lab, "assert_migration_guard_verified").status, 0, "the normal resume checks must accept the result");
    const verifiedGuard = lab.guard();
    const verification = readFileSync(lab.verification(), "utf8");
    const previousLog = lab.log();
    const again = run(lab, "recover_prepared_migration");
    assert.equal(again.status, 0, again.stderr);
    assert.match(again.stdout, /already VERIFIED/u);
    assert.equal(lab.guard(), verifiedGuard);
    assert.equal(readFileSync(lab.verification(), "utf8"), verification);
    assert.equal((lab.log().match(/reconcile-production/gu) ?? []).length, (previousLog.match(/reconcile-production/gu) ?? []).length,
      "an already VERIFIED rerun must not reapply production roles");
  } finally {
    lab.dispose();
  }
});

test("recovery renews an expired backup proof only after the isolated restore succeeds", linuxOnly, () => {
  const staleAt = "2000-01-01T00:00:00Z";
  const lab = fixture({ verifiedAt: staleAt });
  try {
    const oldMarker = readFileSync(lab.verification(), "utf8");
    const failedRestore = run(lab, "recover_prepared_migration", { FAIL_AT: "docker-exec" });
    assert.notEqual(failedRestore.status, 0);
    assert.match(failedRestore.stderr, /original pre-migration backup could not be restored/u);
    assert.equal(readFileSync(lab.verification(), "utf8"), oldMarker, "a failed isolated restore must not renew the marker");
    assert.match(lab.guard(), /^phase=PREPARED$/mu);

    const recovered = run(lab, "recover_prepared_migration");
    assert.equal(recovered.status, 0, recovered.stderr);
    assert.match(lab.guard(), /^phase=VERIFIED$/mu);
    const renewedMarker = readFileSync(lab.verification(), "utf8");
    assert.match(renewedMarker, /verified_at=(?!2000-01-01T00:00:00Z)/u);
    assert.equal(run(lab, "assert_backup_verified").status, 0, "the normal freshness gate must accept the renewed proof");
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
    assert.match(result.stdout, /Isolated restore matches production/u);
    assert.doesNotMatch(result.stdout, /virki-[0-9]{8}-[0-9]{6}-[a-f0-9]{6}\.dump\.enc/u,
      "successful rehearsal output must not disclose the private backup filename");
    assert.equal(lab.guard(), before);
    assert.doesNotMatch(lab.log(), /reconcile-production/u);
    assert.equal(statSync(lab.workerScript).mode & 0o777, 0o600);
  } finally {
    lab.dispose();
  }
});

test("recovery refuses a verified-backup marker whose digest differs from the guard", linuxOnly, () => {
  const lab = fixture();
  try {
    writeFileSync(lab.verification(), `revision=${revision}\nbackup_name=${backupName}\nbackup_sha256=${"c".repeat(64)}\nverified_at=${new Date().toISOString()}\n`, { mode: 0o600 });
    const result = run(lab, "recover_prepared_migration");
    assertUntouched(lab, result, /Verified production backup changed after restore validation/u);
  } finally {
    lab.dispose();
  }
});

test("recovery refuses a tampered immutable original backup and leaves PREPARED", linuxOnly, () => {
  const lab = fixture();
  try {
    writeFileSync(lab.backupPath, "tampered original backup");
    const result = run(lab, "recover_prepared_migration");
    assertUntouched(lab, result, /Original pre-migration backup digest changed/u);
  } finally {
    lab.dispose();
  }
});

test("recovery leaves PREPARED when the production role contract fails", linuxOnly, () => {
  const lab = fixture();
  try {
    const result = run(lab, "recover_prepared_migration", { FAIL_AT: "production-role-contract" });
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /least-privilege contract/u);
    assert.match(lab.guard(), /^phase=PREPARED$/mu);
    assert.ok(existsSync(lab.backupPath));
    assert.ok(existsSync(path.join(lab.root, ".virki-maintenance")));
  } finally {
    lab.dispose();
  }
});

for (const [name, options, env, message] of [
  ["a staged revision that does not match the checkpoint", {}, { REVISION: "e".repeat(40) }, /accepted release/u],
  ["an unaccepted revision even when its checkpoint and verification agree", { checkpointRevision: "e".repeat(40), verificationRevision: "e".repeat(40), maintenanceRevision: "e".repeat(40) }, { REVISION: "e".repeat(40) }, /pinned accepted release/u],
  ["a PREPARED checkpoint for a different pinned revision", { checkpointRevision: "e".repeat(40) }, {}, /revision/u],
  ["a PREPARED checkpoint whose backup differs from its original identity", { checkpointBackupName: otherBackupName, originBackupName: backupName }, {}, /backup identity/u],
  ["a PREPARED checkpoint with a different original backup identity", { originBackupName: otherBackupName }, {}, /backup identity/u],
  ["a verified marker that points to a different backup", { verificationBackupName: otherBackupName }, {}, /Verified backup identity does not match the PREPARED checkpoint/u],
  ["a running application service", {}, { RUNNING: "hub" }, /must be stopped/u],
  ["a running tunnel", {}, { RUNNING: "cloudflared" }, /must be stopped/u],
  ["a backup that does not match the baseline", {}, { CLONE_RECOVERY: "e".repeat(64) }, /does not match the checkpoint baseline/u],
  ["pending or partial production migrations", {}, { FAIL_AT: "pending-migrations" }, /pending or partial/u],
  ["a mismatched production schema", {}, { FAIL_AT: "schema" }, /schema does not match/u],
  ["a failed restore", {}, { FAIL_AT: "docker-exec" }, /could not be restored/u],
  ["failed migrations on the copy", {}, { FAIL_AT: "migrations" }, /Committed migrations failed/u],
  ["a failed cloned worker-role contract", {}, { FAIL_AT: "clone-role-contract" }, /least-privilege contract/u],
  ["production data differing from the copy", {}, { PROD_FINGERPRINT: "count:User=2" }, /differs from the restored/u],
  ["changed production accounts", {}, { PROD_IDENTITY: "1|1|2" }, /invariants/u]
]) {
  test(`recovery refuses ${name} and leaves production untouched`, linuxOnly, () => {
    const lab = fixture(options);
    try {
      const result = run(lab, "recover_prepared_migration", env);
      assertUntouched(lab, result, message);
    } finally {
      lab.dispose();
    }
  });
}

for (const [name, phase, command, overrides, message] of [
  ["a restarting Tunnel during PREPARED recovery", "PREPARED", "assert_prepared_recovery_target", {
    COMPOSE_PS_ROWS: ["cloudflared|restarting", "hub|exited", "email-worker|exited", "postgres|running"].join("\n")
  }, /stopped/u],
  ["a paused application service during PREPARED recovery", "PREPARED", "assert_prepared_recovery_target", {
    COMPOSE_PS_ROWS: ["cloudflared|exited", "hub|paused", "email-worker|exited", "postgres|running"].join("\n")
  }, /stopped/u],
  ["a restarting application service during VERIFIED confirmation", "VERIFIED", "assert_prepared_recovery_verified", {
    COMPOSE_PS_ROWS: ["cloudflared|exited", "hub|restarting", "email-worker|exited", "postgres|running"].join("\n")
  }, /stopped/u],
  ["a paused Tunnel during VERIFIED confirmation", "VERIFIED", "assert_prepared_recovery_verified", {
    COMPOSE_PS_ROWS: ["cloudflared|paused", "hub|exited", "email-worker|exited", "postgres|running"].join("\n")
  }, /stopped/u],
  ["an inconclusive Compose inspection during PREPARED recovery", "PREPARED", "assert_prepared_recovery_target", {
    COMPOSE_PS_FAIL: "1"
  }, /could not be inspected/u],
  ["malformed Compose state during VERIFIED confirmation", "VERIFIED", "assert_prepared_recovery_verified", {
    COMPOSE_PS_ROWS: "cloudflared"
  }, /could not be verified/u]
]) {
  test(`prepared recovery refuses ${name} without changing the checkpoint`, linuxOnly, () => {
    const lab = fixture({ phase });
    try {
      const result = run(lab, command, overrides);
      assert.notEqual(result.status, 0);
      assert.match(result.stderr, message);
      assert.match(lab.guard(), new RegExp(`^phase=${phase}$`, "mu"));
      assert.ok(existsSync(path.join(lab.root, ".virki-maintenance")));
      assert.doesNotMatch(lab.log(), /reconcile-production|migration-status-current|schema-current/u);
    } finally {
      lab.dispose();
    }
  });
}

for (const [name, failAt] of [["a failed role step", "roles"], ["an interruption during role reconciliation", "interrupt"], ["an interrupted backup-marker sync", "verification-marker-sync"]]) {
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
