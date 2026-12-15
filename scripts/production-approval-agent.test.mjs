import assert from "node:assert/strict";
import { test } from "node:test";
import { existsSync, fstatSync, fsyncSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { parseApprovedProductionPointer, planApprovedProductionAttempt, protectedContainerSnapshot,
  run as runProductionApprovalAgent, withExclusiveAgentLock } from "./production-approval-agent.mjs";
import { CANONICAL_OWNER, CANONICAL_REMOTE, CANONICAL_REPOSITORY } from "./lib/repository-identity.mjs";

const approved = {
  version: 1, source_commit: "a".repeat(40), approved_by: CANONICAL_OWNER,
  approved_at: "2026-10-15T00:00:00Z", ci_run: 123, codeql_run: 124, approval_run: 125,
  previous_approval: ""
};
test("the production approval pointer requires the exact schema and approving owner", () => {
  assert.equal(parseApprovedProductionPointer(JSON.stringify(approved)).source_commit, approved.source_commit);
  for (const patch of [
    { version: 2 }, { source_commit: "b" }, { approved_by: "attacker" },
    { ci_run: null }, { codeql_run: 0 }, { approval_run: 0 }, { approved_at: "yesterday" }
  ]) {
    assert.throws(() => parseApprovedProductionPointer({ ...approved, ...patch }));
  }
});
test("the agent never repeats or overwrites an unresolved production attempt", () => {
  assert.equal(planApprovedProductionAttempt(approved, null), "deploy");
  assert.equal(planApprovedProductionAttempt(approved, { sha: approved.source_commit, status: "success" }), "already-applied");
  for (const status of ["attempted", "failed"]) {
    assert.throws(() => planApprovedProductionAttempt(approved, { sha: approved.source_commit, status }));
    assert.throws(() => planApprovedProductionAttempt(approved, { sha: "b".repeat(40), status }));
  }
  assert.throws(() => planApprovedProductionAttempt(approved, { sha: "oops", status: "success" }));
  assert.equal(planApprovedProductionAttempt(approved, { sha: "b".repeat(40), status: "success" }), "deploy");
});

test("protected-container continuity requires every configured synthetic fixture name", () => {
  const config = { protectedContainerNames: ["fixture-protected-a", "fixture-protected-b"] };
  assert.equal(protectedContainerSnapshot(config, "fixture-protected-b\nfixture-protected-a\n"),
    "fixture-protected-a\nfixture-protected-b");
  assert.throws(() => protectedContainerSnapshot(config, "fixture-protected-a\n"), /configured protected container/u);
  assert.throws(() => protectedContainerSnapshot({}, "fixture-protected-a\n"), /configuration is missing or invalid/u);
});

test("a main advance during preflight blocks the actual approval run before latch and deployment", async () => {
  let remoteMain = approved.source_commit;
  let latched = false;
  let deployed = false;
  const calls = [];
  const approvedRun = {
    id: approved.approval_run,
    name: "Authorize Virki production release",
    event: "workflow_dispatch",
    status: "completed",
    conclusion: "success",
    head_branch: "main",
    head_sha: approved.source_commit,
    actor: { login: CANONICAL_OWNER },
  };
  const execute = (command, args) => {
    calls.push(`${command} ${args.join(" ")}`);
    if (command === "gh" && args[0] === "api" && args[1] === `repos/${CANONICAL_REPOSITORY}/contents/production.json?ref=production`) {
      return Buffer.from(JSON.stringify(approved)).toString("base64");
    }
    if (command === "gh" && args[0] === "api" && args[1] === `repos/${CANONICAL_REPOSITORY}/actions/runs/${approved.approval_run}`) {
      return JSON.stringify(approvedRun);
    }
    if (command === "git" && args[0] === "remote") return CANONICAL_REMOTE;
    if (command === "git" && args[0] === "branch") return "main";
    if (command === "git" && args[0] === "status") return "";
    if (command === "git" && args[0] === "fetch") return "";
    if (command === "git" && args[0] === "rev-parse") return approved.source_commit;
    if (command === "git" && args[0] === "merge") return "";
    if (command === "git" && args[0] === "ls-remote") return `${remoteMain}\trefs/heads/main\n`;
    if (command === "npm" && args[0] === "run" && args[1] === "preflight:prod") {
      remoteMain = "f".repeat(40);
      return "";
    }
    if (command === "npm" && args[0] === "run" && args[1] === "deploy:prod") {
      deployed = true;
      return "";
    }
    throw new Error(`Unexpected fixture command: ${command} ${args.join(" ")}`);
  };

  await assert.rejects(runProductionApprovalAgent({
    env: {
      VIRKI_AUTOMATED_DEPLOY_ENABLED: "true",
      GH_TOKEN: "DUMMY-TEST-TOKEN",
      VIRKI_APPROVAL_STATE_FILE: "/var/lib/virki-test/virki-approval-state.json",
    },
    platform: "linux",
    release: "fixture-linux",
    execute,
    validateStateLocation: () => {},
    readProductionConfig: () => ({}),
    isValidProductionConfig: () => true,
    readState: () => null,
    assertInitialized: () => {},
    protectedContainers: () => "fixture-protected-a\nfixture-protected-b",
    writeDurableApprovalState: () => { latched = true; },
  }), /origin\/main changed after approval preflight/u);

  assert.ok(calls.indexOf("npm run preflight:prod") < calls.findIndex((call) => call.startsWith("git ls-remote")));
  assert.equal(latched, false);
  assert.equal(deployed, false);
});

test("atomic lock refuses a concurrent deployment and releases on normal completion", { skip: process.platform !== "linux" }, async () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "virki-approval-agent-"));
  try {
    const stateFile = path.join(dir, "virki-approval-state.json");
    await withExclusiveAgentLock(stateFile, async () => {
      await assert.rejects(withExclusiveAgentLock(stateFile, async () => {}), { code: "EEXIST" });
    });
    await withExclusiveAgentLock(stateFile, async () => {});
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("approval lock persists on a failed deployment instead of enabling automatic retry", { skip: process.platform !== "linux" }, async () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "virki-approval-agent-failure-"));
  try {
    const stateFile = path.join(dir, "virki-approval-state.json");
    await assert.rejects(
      withExclusiveAgentLock(stateFile, async () => { throw new Error("interrupted deploy"); }),
      /interrupted deploy/u,
    );
    assert.equal(existsSync(stateFile + ".lock"), true, "an uncertain attempt requires manual reconciliation");
    await assert.rejects(withExclusiveAgentLock(stateFile, async () => {}), { code: "EEXIST" });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("approval lock must persist file and directory before any action", { skip: process.platform !== "linux" }, async () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "virki-approval-agent-sync-"));
  try {
    const stateFile = path.join(dir, "virki-approval-state.json");
    let actionStarted = false;
    const barriers = [];
    await assert.rejects(
      withExclusiveAgentLock(stateFile, async () => { actionStarted = true; }, (fd) => {
        const kind = fstatSync(fd).isDirectory() ? "directory" : "file";
        barriers.push(kind);
        if (kind === "directory") throw new Error("simulated directory fsync failure");
        fsyncSync(fd);
      }),
      /simulated directory fsync failure/u,
    );
    assert.deepEqual(barriers, ["file", "directory"]);
    assert.equal(actionStarted, false, "no deploy action before a durable lock");
    assert.equal(existsSync(stateFile + ".lock"), true, "uncertain lock remains for manual reconciliation");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("attempt state fsyncs file then directory and fails closed on either barrier", { skip: process.platform !== "linux" }, async () => {
  const { writeDurableApprovalState } = await import("./production-approval-agent.mjs");
  assert.equal(typeof writeDurableApprovalState, "function");
  const dir = mkdtempSync(path.join(os.tmpdir(), "virki-approval-state-sync-"));
  try {
    const stateFile = path.join(dir, "virki-approval-state.json");
    const barriers = [];
    const first = { sha: approved.source_commit, status: "attempted" };
    writeDurableApprovalState(stateFile, first, (fd) => {
      barriers.push(fstatSync(fd).isDirectory() ? "directory" : "file");
      fsyncSync(fd);
    });
    assert.deepEqual(barriers, ["file", "directory"]);
    assert.deepEqual(JSON.parse(readFileSync(stateFile, "utf8")), first);

    assert.throws(() => writeDurableApprovalState(stateFile, { ...first, status: "success" }, (fd) => {
      if (fstatSync(fd).isDirectory()) throw new Error("simulated state directory fsync failure");
      fsyncSync(fd);
    }), /simulated state directory fsync failure/u);
    assert.throws(() => writeDurableApprovalState(stateFile, { ...first, status: "failed" }, () => {
      throw new Error("simulated state file fsync failure");
    }), /simulated state file fsync failure/u);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("failed attempt-state persistence blocks deployment and retains the recovery lock", { skip: process.platform !== "linux" }, async () => {
  const { writeDurableApprovalState } = await import("./production-approval-agent.mjs");
  const dir = mkdtempSync(path.join(os.tmpdir(), "virki-approval-state-recovery-"));
  try {
    const stateFile = path.join(dir, "virki-approval-state.json");
    let deployed = false;
    await assert.rejects(withExclusiveAgentLock(stateFile, async () => {
      writeDurableApprovalState(stateFile, { sha: approved.source_commit, status: "attempted" }, () => {
        throw new Error("simulated ENOSPC while persisting attempt");
      });
      deployed = true;
    }), /simulated ENOSPC while persisting attempt/u);
    assert.equal(deployed, false);
    assert.equal(existsSync(stateFile + ".lock"), true);
    await assert.rejects(withExclusiveAgentLock(stateFile, async () => { deployed = true; }), { code: "EEXIST" });
    assert.equal(deployed, false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
