import assert from "node:assert/strict";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { codeqlEvidenceRunDisplayTitle, selectCodeqlEvidenceRun } from "./lib/codeql-evidence-selection.mjs";
import { classifyExactShaWorkflow, evaluateExactShaCi, evaluateExactShaRelease, verifyExactShaCi } from "./lib/production-ci.mjs";
import { CANONICAL_REPOSITORY, CANONICAL_SOURCE, EVIDENCE_IMAGE, MIGRATOR_IMAGE, RUNTIME_IMAGE,
  repositoryIdentityWorkflowOutputs } from "./lib/repository-identity.mjs";
import { codeqlDocument } from "./fixtures/codeql-documented-sarif.mjs";

const revision = "0123456789abcdef0123456789abcdef01234567";
const repositoryRoot = path.resolve(fileURLToPath(new URL("..", import.meta.url)));
const workflow = readFileSync(path.join(repositoryRoot, ".github", "workflows", "ci.yml"), "utf8");
const packageScripts = JSON.parse(readFileSync(path.join(repositoryRoot, "package.json"), "utf8")).scripts;
const isolatedRunner = readFileSync(path.join(repositoryRoot, "scripts", "e2e", "run-isolated-linux-docker.ps1"), "utf8");
const codeqlWorkflow = readFileSync(path.join(repositoryRoot, ".github", "workflows", "codeql.yml"), "utf8");
const codeqlEvidenceWorkflow = readFileSync(path.join(repositoryRoot, ".github", "workflows", "codeql-evidence.yml"), "utf8");
const approvalWorkflow = readFileSync(path.join(repositoryRoot, ".github", "workflows", "approve-production.yml"), "utf8");

test("Ubuntu Validate re-executes root-protected offline transport assertions, not just non-root skips", () => {
  assert.match(workflow,
    /validate:[\s\S]*?needs: identity[\s\S]*?run: npm run test:production-revision[\s\S]*?name: Root-protected offline transport test fixtures\s+if: \$\{\{ runner\.environment == 'github-hosted' && runner\.os == 'Linux' && needs\.identity\.outputs\.is_canonical_repository == 'true' \}\}[\s\S]*?run: sudo "\$\(command -v node\)" --test scripts\/offline-production-transport\.test\.mjs/u);
  const source = readFileSync(path.join(repositoryRoot, "scripts", "offline-production-transport.test.mjs"), "utf8");
  assert.match(source, /rootProtectedLinuxOnly = \{ skip: !nativeLinux \|\| process\.getuid\?\.\(\) !== 0 \}/u);
  assert.match(source, /test\("even newly re-signed local CI with failed stage is refused before Git or SSH", rootProtectedLinuxOnly/u);
});

test("CI, CodeQL evidence, and approval workflows load the checked-in canonical repository identity", () => {
  const canonicalOutputs = repositoryIdentityWorkflowOutputs(CANONICAL_REPOSITORY);
  assert.equal(canonicalOutputs.is_canonical_repository, "true");
  assert.equal(canonicalOutputs.repository_source, CANONICAL_SOURCE);
  assert.equal(canonicalOutputs.runtime_image, RUNTIME_IMAGE);
  assert.equal(canonicalOutputs.migrator_image, MIGRATOR_IMAGE);
  assert.equal(canonicalOutputs.evidence_image, EVIDENCE_IMAGE);
  assert.match(workflow, /id: canonical\s+run: node scripts\/repository-identity-cli\.mjs --workflow-output/u);
  assert.match(workflow, /is_canonical_repository: \$\{\{ steps\.canonical\.outputs\.is_canonical_repository \}\}/u);
  assert.match(codeqlEvidenceWorkflow, /id: canonical\s+run: node trusted-publisher\/scripts\/repository-identity-cli\.mjs --workflow-output/u);
  assert.match(approvalWorkflow, /id: canonical\s+run: node scripts\/repository-identity-cli\.mjs --workflow-output/u);
  assert.doesNotMatch(`${workflow}\n${codeqlEvidenceWorkflow}\n${approvalWorkflow}`,
    /bielxdh3|ghcr\.io\/bielxdh3|github\.com\/bielxdh3\/Virki/u);
  assert.match(approvalWorkflow, /github\.actor == github\.repository_owner/u,
    "production approval remains owner-only");
  assert.match(approvalWorkflow, /IS_CANONICAL_REPOSITORY.*GITHUB_ACTOR.*PROJECT_OWNER/u,
    "the approval gate also binds the owner action to the canonical repository identity");
});

test("prepared recovery CI is limited to canonical same-repository PR 211 on hosted Linux", () => {
  const stepGate = (name) => {
    const start = workflow.indexOf(`- name: ${name}`);
    assert.notEqual(start, -1, `missing CI step ${name}`);
    const next = workflow.indexOf("\n      - name:", start + name.length + 8);
    const step = workflow.slice(start, next < 0 ? workflow.length : next);
    const match = step.match(/^\s+if: (.+)$/mu);
    assert.ok(match, `missing CI gate for ${name}`);
    return match[1];
  };
  const steps = [
    "Checkout accepted prepared recovery release",
    "Rehearse synthetic PREPARED to VERIFIED recovery on disposable PostgreSQL",
    "Clean accepted prepared recovery checkout"
  ];

  for (const name of steps) {
    const gate = stepGate(name);
    assert.match(gate, /github.event_name == 'pull_request'/u);
    assert.match(gate, /github.event.pull_request.number == 211/u);
    assert.match(gate, /needs.identity.outputs.is_canonical_repository == 'true'/u);
    assert.match(gate, /github.event.pull_request.head.repo.full_name == github.repository/u);
    assert.match(gate, /runner.environment == 'github-hosted'/u);
    assert.match(gate, /runner.os == 'Linux'/u);
  }
  assert.match(stepGate("Clean accepted prepared recovery checkout"), /always\(\)/u);
});

test("CodeQL evidence replay uses trusted identity code when the analyzed SHA predates its CLI", () => {
  assert.match(codeqlEvidenceWorkflow,
    /- name: Check out the exact analyzed CodeQL revision[\s\S]*?ref: \$\{\{ github\.event\.workflow_run\.head_sha \}\}/u);
  assert.match(codeqlEvidenceWorkflow,
    /- name: Check out the trusted identity publisher code\s+uses: actions\/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1[\s\S]*?ref: \$\{\{ github\.workflow_sha \}\}[\s\S]*?path: trusted-publisher/u);
  const identityCommand = codeqlEvidenceWorkflow.match(/id: canonical\s+run: node ([^\r\n]+) --workflow-output/u)?.[1];
  assert.equal(identityCommand, "trusted-publisher/scripts/repository-identity-cli.mjs");
  assert.match(codeqlEvidenceWorkflow, /ACCEPTED_SHA: \$\{\{ github\.event\.workflow_run\.head_sha \}\}/u);
  assert.match(codeqlEvidenceWorkflow, /ACCEPTED_RUN_ID: \$\{\{ github\.event\.workflow_run\.id \}\}/u);
  assert.match(codeqlEvidenceWorkflow, /test "\$\(git rev-parse HEAD\)" = "\$ACCEPTED_SHA"/u);
  assert.match(codeqlEvidenceWorkflow, /name: codeql-sarif-\$\{\{ github\.event\.workflow_run\.id \}\}[\s\S]*?run-id: \$\{\{ github\.event\.workflow_run\.id \}\}/u);
  assert.match(codeqlEvidenceWorkflow, /ref="\$EVIDENCE_IMAGE:\$ACCEPTED_SHA-\$ACCEPTED_RUN_ID-codeql"/u);

  const directory = mkdtempSync(path.join(os.tmpdir(), "virki-codeql-legacy-checkout-"));
  try {
    const analyzedCheckout = path.join(directory, "analyzed-checkout");
    mkdirSync(analyzedCheckout);
    assert.equal(existsSync(path.join(analyzedCheckout, "scripts", "repository-identity-cli.mjs")), false);

    const trustedCli = path.join(directory, identityCommand);
    const trustedIdentityModule = path.join(directory, "trusted-publisher", "scripts", "lib", "repository-identity.mjs");
    mkdirSync(path.dirname(trustedIdentityModule), { recursive: true });
    copyFileSync(path.join(repositoryRoot, "scripts", "repository-identity-cli.mjs"), trustedCli);
    copyFileSync(path.join(repositoryRoot, "scripts", "lib", "repository-identity.mjs"), trustedIdentityModule);
    const outputFile = path.join(directory, "github-output");
    writeFileSync(outputFile, "", "utf8");
    const result = spawnSync(process.execPath, [trustedCli, "--workflow-output"], {
      cwd: directory,
      encoding: "utf8",
      env: { ...process.env, GITHUB_OUTPUT: outputFile, GITHUB_REPOSITORY: CANONICAL_REPOSITORY }
    });
    assert.equal(result.status, 0, result.stderr);
    assert.match(readFileSync(outputFile, "utf8"), /^is_canonical_repository=true$/mu);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("A02 hosted CI must execute the first-ADMIN bootstrap against a separately cloned virgin PostgreSQL", () => {
  assert.match(workflow, /CREATE DATABASE virki_bootstrap_virgin WITH TEMPLATE virki_e2e_test/u);
  assert.match(workflow, /REVOKE ALL ON DATABASE virki_bootstrap_virgin FROM PUBLIC/u);
  assert.match(workflow, /GRANT CONNECT ON DATABASE virki_bootstrap_virgin TO virki_runtime_test/u);
  assert.match(workflow, /VIRKI_BOOTSTRAP_TEST_DATABASE_CONFIRM=virgin[\s\S]{0,40}npm run test:integration -- packages\/auth\/src\/bootstrap-first-admin\.integration\.test\.ts/u);
  const migrated = workflow.indexOf("- name: Apply committed Prisma migrations to disposable PostgreSQL");
  const cloned = workflow.indexOf("CREATE DATABASE virki_bootstrap_virgin WITH TEMPLATE virki_e2e_test");
  const tested = workflow.indexOf("VIRKI_BOOTSTRAP_TEST_DATABASE_CONFIRM=virgin");
  const shared = workflow.indexOf("- name: Database integration tests");
  assert.ok(migrated !== -1 && cloned > migrated && tested > cloned && shared > tested,
    "CI must make the virgin bootstrap proof mandatory after migration and before any ordinary DB tests");
  assert.doesNotMatch(workflow.slice(cloned, shared), /continue-on-error:\s*true/u);
});

test("hosted passkey recovery requires physical USER Portal PASSKEY_ADMIN PASS and rejects silent SKIP", () => {
  const hasRequiredGate = (source) => {
    const start = source.indexOf("- name: Run isolated passkey recovery browser E2E");
    const diagnosticsStart = source.indexOf("- name: Upload isolated passkey recovery failure diagnostics");
    const end = source.indexOf("- name: Run mandatory native Hub browser E2E without Cloudflare Access JWT");
    if (start < 0 || diagnosticsStart <= start || end <= diagnosticsStart) return false;
    const stage = source.slice(start, diagnosticsStart);
    const diagnosticsStage = source.slice(diagnosticsStart, end);
    return stage.includes('VIRKI_E2E_PASSKEYS: "true"') &&
      stage.includes('VIRKI_E2E_REQUIRE_RECOVERY_PASSKEYS: "true"') &&
      stage.includes('VIRKI_E2E_FAILURE_DIAGNOSTICS: "true"') &&
      stage.includes("set -euo pipefail") &&
      stage.includes("--grep 'PASSKEY_|USER virtual authenticator' --forbid-only 2>&1 | tee") &&
      stage.includes('node scripts/e2e/verify-passkey-browser-gate.mjs "$output_file"') &&
      source.includes('scripts/production-ci.test.mjs scripts/e2e/verify-passkey-browser-gate.test.mjs') &&
      !/^ {8}(?:continue-on-error:|if:)/mu.test(stage) &&
      diagnosticsStage.includes("if: ${{ failure() && steps.isolated_passkey_recovery.outcome == 'failure' }}") &&
      diagnosticsStage.includes("test-results/**/trace.zip") &&
      diagnosticsStage.includes("test-results/**/test-failed-*.png") &&
      diagnosticsStage.includes("retention-days: 1");
  };
  assert.equal(hasRequiredGate(workflow), true);
  for (const mutation of [
    workflow.replace('VIRKI_E2E_REQUIRE_RECOVERY_PASSKEYS: "true"', 'VIRKI_E2E_REQUIRE_RECOVERY_PASSKEYS: "false"'),
    workflow.replace('node scripts/e2e/verify-passkey-browser-gate.mjs "$output_file"', "true"),
    workflow.replace("--grep 'PASSKEY_|USER virtual authenticator' --forbid-only", "--grep 'USER virtual authenticator'"),
    workflow.replace("--forbid-only 2>&1 | tee", "2>&1 | tee"),
    workflow.replace('scripts/production-ci.test.mjs scripts/e2e/verify-passkey-browser-gate.test.mjs', 'scripts/production-ci.test.mjs'),
    workflow.replace("Run isolated passkey recovery browser E2E", "Passkey disabled"),
    workflow.replace("- name: Run isolated passkey recovery browser E2E", "- name: Run isolated passkey recovery browser E2E\n        if: github.ref == 'refs/heads/main'"),
    workflow.replace("- name: Run isolated passkey recovery browser E2E", "- name: Run isolated passkey recovery browser E2E\n        continue-on-error: true")
  ]) {
    assert.equal(hasRequiredGate(mutation), false, "weakened passkey stage must not satisfy the CI contract");
  }
});

function publicationNeedsAreSafe(source) {
  // Parse the job-level portion of this workflow instead of matching a
  // "needs:" substring that might belong to another job or a comment.
  const lines = source.split(/\r?\n/u);
  const jobsStart = lines.findIndex((line) => line === "jobs:");
  if (jobsStart < 0 || lines.filter((line) => line === "jobs:").length !== 1) return false;
  const jobs = new Map();
  let current = null;
  for (const line of lines.slice(jobsStart + 1)) {
    if (line.length > 0 && !line.startsWith(" ") && !line.startsWith("#")) break;
    const match = /^ {2}([a-z][a-z0-9-]*):\s*$/u.exec(line);
    if (match) {
      if (jobs.has(match[1])) return false;
      current = match[1];
      jobs.set(current, []);
    } else if (current !== null) {
      jobs.get(current).push(line);
    }
  }
  const publisher = jobs.get("production-images");
  if (!publisher) return false;
  const needsLines = publisher.filter((line) => /^ {4}needs:/u.test(line));
  const ifLines = publisher.filter((line) => /^ {4}if:/u.test(line));
  if (needsLines.length !== 1 || ifLines.length !== 1) return false;
  if (ifLines[0].trim() !== "if: github.event_name == 'push' && github.ref == 'refs/heads/main' && needs.identity.outputs.is_canonical_repository == 'true'") return false;
  // A custom always() or success() expression here would override the
  // GitHub Actions default success() gating on every needs dependency.
  const needs = /^ {4}needs: \[([a-z0-9, -]+)\]\s*$/u.exec(needsLines[0]);
  if (!needs) return false;
  const members = needs[1].split(",").map((name) => name.trim());
  if (members.some((name) => !name) || new Set(members).size !== members.length) return false;
  for (const dependency of ["identity", "validate", "authenticated-e2e", "email-worker-hol", "recovery-pg18", "production-audit", "tooling-policy"]) {
    if (!members.includes(dependency) || !jobs.has(dependency)) return false;
  }
  for (const [jobName, auditScript] of [
    ["identity", "npm run identity:verify"],
    ["production-audit", "node scripts/production-dependency-audit.mjs"],
    ["tooling-policy", "node scripts/tooling-audit-policy.mjs"],
    ["email-worker-hol", "bash scripts/integration/worker-hol-ci.sh"],
    ["recovery-pg18", "node scripts/integration/recovery-pg18-disposable.mjs"]
  ]) {
    const job = jobs.get(jobName);
    if (job.some((line) => /^ {4}(if:|continue-on-error:)/u.test(line)) ||
        job.some((line) => /^\s+continue-on-error:\s*true\s*$/u.test(line)) ||
        !job.some((line) => line.trim() === "run: " + auditScript)) return false;
  }
  // GitHub marks a job successful when its sole required test step is SKIPPED
  // by `if: false`, allowing the publisher's `needs` gate to false-green.
  // Assert both the exact mandatory step and its unconditional execution.
  const holJob = jobs.get("email-worker-hol");
  const stepAt = holJob.findIndex((line) => line === "      - name: Run required HOL/CAS tests in exclusive PostgreSQL");
  if (stepAt < 0) return false;
  const followingStep = holJob.findIndex((line, index) => index > stepAt && /^ {6}- name:/u.test(line));
  const stepLines = holJob.slice(stepAt, followingStep < 0 ? undefined : followingStep);
  if (stepLines.filter((line) => line.trim() === "run: bash scripts/integration/worker-hol-ci.sh").length !== 1 ||
      stepLines.some((line) => /^ {8}(?:if:|continue-on-error:)/u.test(line))) return false;
  const recoveryJob = jobs.get("recovery-pg18");
  for (const [name, command] of [
    ["Reject skipped, shortened or unowned recovery PG18 proof", "node --test scripts/integration/recovery-pg18-contract.test.mjs"],
    ["Physically prove 5 ADMIN pair and 4 assisted recovery tests on separate PG18 databases", "node scripts/integration/recovery-pg18-disposable.mjs"]
  ]) {
    const start = recoveryJob.findIndex((line) => line === `      - name: ${name}`);
    if (start < 0) return false;
    const next = recoveryJob.findIndex((line, index) => index > start && /^ {6}- name:/u.test(line));
    const step = recoveryJob.slice(start, next < 0 ? undefined : next);
    if (step.filter((line) => line.trim() === `run: ${command}`).length !== 1 ||
        step.some((line) => /^ {8}(?:if:|continue-on-error:)/u.test(line))) return false;
  }
  return !publisher.some((line) => /^ {4}continue-on-error:/u.test(line));
}
const reviewedSarif = codeqlDocument([{
  ruleId: "js/file-access-to-http", path: "scripts/e2e/access-token.mts",
  lineFingerprint: "90e07734df8b1ab3:1", columnFingerprint: "6"
}]);
const historicalShellFindingsWithDifferentBytes = codeqlDocument([
  {
    ruleId: "js/shell-command-injection-from-environment",
    path: "scripts/staging-runbook-lifecycle.test.mjs",
    lineFingerprint: "2d350a82d76eabf3:1",
    columnFingerprint: "15"
  },
  {
    ruleId: "js/shell-command-injection-from-environment",
    path: "scripts/staging-runbook-lifecycle.test.mjs",
    lineFingerprint: "fbff554d652a47c5:1",
    columnFingerprint: "15"
  }
]);
const fakeEvidence = (document = reviewedSarif) => () => {
  const directory = mkdtempSync(path.join(os.tmpdir(), "virki-test-ghcr-evidence-"));
  const contents = path.join(directory, "contents");
  mkdirSync(contents);
  writeFileSync(path.join(contents, "javascript.sarif"), JSON.stringify(document));
  return { directory, contents };
};

const run = (overrides = {}) => ({
  databaseId: 12345,
  headSha: revision,
  status: "completed",
  conclusion: "success",
  event: "push",
  headBranch: "main",
  createdAt: "2026-10-04T12:00:00Z",
  ...overrides,
});
const evidencePublisherRun = (overrides = {}) => ({
  databaseId: 98765,
  displayTitle: `CodeQL evidence for ${revision} (analysis run 67890)`,
  status: "completed",
  conclusion: "success",
  event: "workflow_run",
  headBranch: "main",
  headSha: "f".repeat(40),
  createdAt: "2026-10-04T12:10:00Z",
  ...overrides,
});
const publisherLog = `Analyze JavaScript / TypeScript\tStore reviewed CodeQL SARIF in private GHCR evidence\t2026-10-11T04:00:00Z VIRKI_EVIDENCE_DIGEST revision=${revision} run=67890 kind=codeql platform=none digest=sha256:${"a".repeat(64)}\n`;

function githubRunResponse(args) {
  const workflowName = args[args.indexOf("--workflow") + 1];
  if (workflowName === "ci.yml") return [run({ databaseId: 12345 })];
  if (workflowName === "codeql.yml") return [run({ databaseId: 67890 })];
  if (workflowName === "codeql-evidence.yml") return [evidencePublisherRun()];
  return [];
}

test("accepts only the latest successful main push for the exact SHA", () => {
  assert.deepEqual(evaluateExactShaCi([run()], revision), { ok: true });
  assert.deepEqual(evaluateExactShaCi([run({ headSha: revision.toUpperCase() })], revision), { ok: true });
  assert.deepEqual(evaluateExactShaCi([run({ status: "in_progress" })], revision), { ok: false });
  assert.deepEqual(evaluateExactShaCi([run({ conclusion: "failure" })], revision), { ok: false });
  assert.deepEqual(evaluateExactShaCi([run({ event: "pull_request" })], revision), { ok: false });
  assert.deepEqual(evaluateExactShaCi([run({ headBranch: "feature" })], revision), { ok: false });
  assert.deepEqual(evaluateExactShaCi([run({ headSha: "f".repeat(40) })], revision), { ok: false });
});

test("release policy independently classifies exact-SHA CI and CodeQL outcomes", () => {
  assert.deepEqual(evaluateExactShaRelease([run()], [run({ databaseId: 67890 })], revision), {
    status: "PASS",
    ci: { status: "PASS", runId: 12345 },
    codeql: { status: "PASS", runId: 67890 },
  });
  assert.equal(evaluateExactShaRelease([run({ conclusion: "failure" })], [run({ databaseId: 67890 })], revision).status, "FAIL");
  assert.equal(evaluateExactShaRelease([run()], [run({ conclusion: "failure" })], revision).status, "FAIL");
  assert.equal(evaluateExactShaRelease([run()], [run({ conclusion: "skipped" })], revision).status, "SKIPPED");
  assert.equal(evaluateExactShaRelease([run()], [run({ status: "in_progress", conclusion: null })], revision).status, "PENDING");
  assert.equal(evaluateExactShaRelease([run()], [], revision).status, "BLOCKED");
  assert.equal(classifyExactShaWorkflow([run({ event: "schedule" })], revision).status, "BLOCKED");
  assert.equal(evaluateExactShaRelease([run({ headSha: "f".repeat(40) })], [run()], revision).status, "BLOCKED");
  assert.equal(evaluateExactShaRelease([run()], [run({ headSha: "f".repeat(40) })], revision).status, "BLOCKED");
  assert.equal(evaluateExactShaRelease([run()], [run({ event: "pull_request" })], revision).status, "BLOCKED");
});

test("latest eligible exact-SHA run breaks timestamp ties by database id and blocks malformed candidates", () => {
  const tied = evaluateExactShaRelease([
    run({ databaseId: 12345, conclusion: "success", createdAt: "2026-12-06T12:00:00Z" }),
    run({ databaseId: 12346, conclusion: "failure", createdAt: "2026-12-06T12:00:00Z" }),
  ], [run({ databaseId: 67890 })], revision);
  assert.deepEqual(tied.ci, { status: "FAIL", runId: 12346 });
  assert.equal(tied.status, "FAIL", "the higher database id is the newer run when timestamps tie");

  const malformedTimestamp = evaluateExactShaRelease([
    run({ databaseId: 12346, conclusion: "failure", createdAt: "not-a-timestamp" }),
    run({ databaseId: 12345, conclusion: "success", createdAt: "2026-12-06T12:00:00Z" }),
  ], [run({ databaseId: 67890 })], revision);
  assert.equal(malformedTimestamp.status, "BLOCKED", "invalid ordering data must not be skipped in favor of an older pass");

  const malformedId = evaluateExactShaRelease([
    run({ databaseId: 0, conclusion: "failure", createdAt: "2026-12-06T12:01:00Z" }),
    run({ databaseId: 12345, conclusion: "success", createdAt: "2026-12-06T12:00:00Z" }),
  ], [run({ databaseId: 67890 })], revision);
  assert.equal(malformedId.status, "BLOCKED", "invalid run identity must not be skipped");
});

test("CodeQL evidence selects the completed trusted publisher linked to the exact analysis run", () => {
  const title = codeqlEvidenceRunDisplayTitle(revision, 67890);
  assert.deepEqual(selectCodeqlEvidenceRun([evidencePublisherRun({ displayTitle: title })], revision, 67890), {
    status: "PASS",
    runId: 98765
  });
  assert.deepEqual(selectCodeqlEvidenceRun([evidencePublisherRun({ displayTitle: `CodeQL evidence for ${revision} (analysis run 67891)` })], revision, 67890), {
    status: "PENDING"
  });
  assert.deepEqual(selectCodeqlEvidenceRun([evidencePublisherRun({ status: "in_progress", conclusion: null })], revision, 67890), {
    status: "PENDING",
    runId: 98765
  });
  const olderSuccess = evidencePublisherRun({ databaseId: 98764, createdAt: "2026-10-04T12:10:00Z" });
  const newerFailure = evidencePublisherRun({ databaseId: 98766, conclusion: "failure", createdAt: "2026-10-04T12:11:00Z" });
  assert.deepEqual(selectCodeqlEvidenceRun([olderSuccess, newerFailure], revision, 67890), {
    status: "FAIL",
    runId: 98766
  });
  assert.deepEqual(selectCodeqlEvidenceRun([evidencePublisherRun({ event: "push" })], revision, 67890), {
    status: "BLOCKED"
  });
  assert.deepEqual(selectCodeqlEvidenceRun([evidencePublisherRun({ headBranch: "attacker-branch" })], revision, 67890), {
    status: "BLOCKED"
  });
  assert.deepEqual(selectCodeqlEvidenceRun([], revision, 67890), { status: "PENDING" });
});

test("CodeQL evidence command-line gates parse the exact publisher and analysis IDs", () => {
  const directory = mkdtempSync(path.join(os.tmpdir(), "virki-codeql-evidence-cli-"));
  const runsPath = path.join(directory, "runs.json");
  const logPath = path.join(directory, "publisher.log");
  try {
    writeFileSync(runsPath, JSON.stringify([evidencePublisherRun()]));
    const selection = spawnSync(process.execPath, [
      path.join(repositoryRoot, "scripts", "production-codeql-evidence-selector.mjs"),
      "--sha", revision, "--analysis-run", "67890", runsPath
    ], { encoding: "utf8" });
    assert.equal(selection.status, 0, selection.stderr);
    assert.equal(selection.stdout, "PASS 98765\n");

    writeFileSync(logPath, publisherLog);
    const verified = spawnSync(process.execPath, [
      path.join(repositoryRoot, "scripts", "production-codeql-evidence-log-check.mjs"),
      "--sha", revision, "--analysis-run", "67890", "--log", logPath
    ], { encoding: "utf8" });
    assert.equal(verified.status, 0, verified.stderr);
    assert.equal(verified.stdout, "Exact-SHA CodeQL evidence digest marker verified.\n");

    writeFileSync(logPath, publisherLog.replace("run=67890", "run=67891"));
    const rejected = spawnSync(process.execPath, [
      path.join(repositoryRoot, "scripts", "production-codeql-evidence-log-check.mjs"),
      "--sha", revision, "--analysis-run", "67890", "--log", logPath
    ], { encoding: "utf8" });
    assert.equal(rejected.status, 1);
    assert.equal(rejected.stderr, "CodeQL evidence log verification failed: exact digest marker is missing or invalid.\n");
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("the GitHub CLI query is pinned to the exact workflow SHA and fails closed", () => {
  const calls = [];
  const result = verifyExactShaCi({
    revision,
    repositoryRoot: "/repo",
    retrieveEvidence: ({ revision: observed, runId, logRunId, kind }) => {
      assert.equal(observed, revision);
      assert.equal(runId, 67890);
      assert.equal(logRunId, 98765, "the digest log belongs to the evidence publisher run");
      assert.equal(kind, "codeql");
      return fakeEvidence()();
    },
    execute: (command, args, options) => {
      calls.push({ command, args, options });
      if (args[0] === "run" && args[1] === "view") return { status: 0, stdout: publisherLog };
      return { status: 0, stdout: JSON.stringify(githubRunResponse(args)) };
    },
  });
  assert.equal(result.ok, true);
  assert.equal(result.runId, 12345);
  assert.equal(result.codeqlRunId, 67890);
  assert.equal(result.codeqlEvidenceRunId, 98765);
  assert.equal(result.sarifArtifactName, `virki-evidence:${revision}-67890-codeql`);
  assert.equal(result.sarifResults, 1);
  assert.equal(calls.length, 4);
  for (const call of calls.slice(0, 3)) {
    assert.equal(call.command, "gh");
    assert.equal(call.args[call.args.indexOf("--repo") + 1], CANONICAL_REPOSITORY);
    assert.equal(call.options.cwd, "/repo");
  }
  assert.ok(calls[0].args.includes("--commit"));
  assert.ok(calls[0].args.includes(revision));
  assert.ok(calls[1].args.includes("--commit"));
  assert.ok(calls[1].args.includes(revision));
  assert.ok(calls[0].args.includes("databaseId,headSha,status,conclusion,event,headBranch,createdAt"));
  assert.ok(calls[1].args.includes("databaseId,headSha,status,conclusion,event,headBranch,createdAt"));
  assert.ok(calls.some(({ args }) => args.includes("ci.yml")));
  assert.ok(calls.some(({ args }) => args.includes("codeql.yml")));
  const evidenceRunList = calls[2].args;
  assert.ok(evidenceRunList.includes("codeql-evidence.yml"));
  assert.ok(evidenceRunList.includes("workflow_run"));
  assert.ok(evidenceRunList.includes("databaseId,displayTitle,status,conclusion,event,headBranch,createdAt"));
  assert.deepEqual(calls[3].args, ["run", "view", "98765", "--repo", CANONICAL_REPOSITORY, "--log"]);

  const unavailable = verifyExactShaCi({
    revision,
    repositoryRoot: "/repo",
    execute: () => ({ status: 1, stdout: "" }),
  });
  assert.equal(unavailable.ok, false);

  const missingRunId = verifyExactShaCi({
    revision,
    repositoryRoot: "/repo",
    execute: (_command, args) => ({ status: 0, stdout: JSON.stringify([run({ databaseId: args.includes("ci.yml") ? null : 67890 })]) }),
  });
  assert.equal(missingRunId.ok, false);
  assert.equal(missingRunId.status, "BLOCKED");
});

test("the exact CodeQL artifact must be retrievable and pass the reviewed SARIF policy", () => {
  const runsResponse = (args) => JSON.stringify(githubRunResponse(args));
  const unavailable = verifyExactShaCi({
    revision,
    repositoryRoot: "/repo",
    retrieveEvidence: () => { throw new Error("registry inaccessible"); },
    execute: (_command, args) => args[0] === "run" && args[1] === "view"
      ? { status: 0, stdout: publisherLog }
      : { status: 0, stdout: runsResponse(args) }
  });
  assert.deepEqual(unavailable, {
    ok: false,
    status: "BLOCKED",
    lines: ["Exact-SHA private GHCR CodeQL SARIF evidence is missing, inaccessible, or invalid."]
  });

  const unreviewed = codeqlDocument([{
    ruleId: "js/redos", path: "scripts/deploy-production.mjs"
  }]);
  const rejected = verifyExactShaCi({
    revision,
    repositoryRoot: "/repo",
    retrieveEvidence: fakeEvidence(unreviewed),
    execute: (_command, args) => args[0] === "run" && args[1] === "view"
      ? { status: 0, stdout: publisherLog }
      : { status: 0, stdout: runsResponse(args) }
  });
  assert.deepEqual(rejected, {
    ok: false,
    status: "FAIL",
    lines: ["Reviewed exact-SHA CodeQL SARIF policy did not pass."]
  });
});

test("exact-SHA production verification rejects historical shell fingerprints from different SARIF bytes", () => {
  const runsResponse = (args) => JSON.stringify(githubRunResponse(args));
  const result = verifyExactShaCi({
    revision,
    repositoryRoot: "/repo",
    retrieveEvidence: fakeEvidence(historicalShellFindingsWithDifferentBytes),
    execute: (_command, args) => args[0] === "run" && args[1] === "view"
      ? { status: 0, stdout: publisherLog }
      : { status: 0, stdout: runsResponse(args) }
  });
  assert.deepEqual(result, {
    ok: false,
    status: "FAIL",
    lines: ["Reviewed exact-SHA CodeQL SARIF policy did not pass."]
  });
});

test("an exact-SHA CodeQL run cannot pass before its matching evidence publication completes", () => {
  const result = verifyExactShaCi({
    revision,
    repositoryRoot: "/repo",
    execute: (_command, args) => {
      const workflowName = args[args.indexOf("--workflow") + 1];
      if (workflowName === "ci.yml") return { status: 0, stdout: JSON.stringify([run({ databaseId: 12345 })]) };
      if (workflowName === "codeql.yml") return { status: 0, stdout: JSON.stringify([run({ databaseId: 67890 })]) };
      return { status: 0, stdout: JSON.stringify([]) };
    }
  });
  assert.deepEqual(result, {
    ok: false,
    status: "PENDING",
    lines: ["Exact-SHA CodeQL evidence publication is pending for analysis run 67890."]
  });
});

test("a publisher log naming another CodeQL run cannot satisfy the exact-SHA evidence gate", () => {
  const result = verifyExactShaCi({
    revision,
    repositoryRoot: "/repo",
    retrieveEvidence: () => assert.fail("SARIF must not be downloaded after a mismatched publisher log."),
    execute: (_command, args) => {
      if (args[0] === "run" && args[1] === "view") {
        return { status: 0, stdout: publisherLog.replace("run=67890", "run=67891") };
      }
      return { status: 0, stdout: JSON.stringify(githubRunResponse(args)) };
    }
  });
  assert.deepEqual(result, {
    ok: false,
    status: "BLOCKED",
    lines: ["Exact-SHA CodeQL evidence publication is missing or invalid for analysis run 67890."]
  });
});

test("private GHCR images publish only after exact main-push builds pass on both architectures", () => {
  assert.match(workflow, /production-images:[\s\S]*?if: github\.event_name == 'push' && github\.ref == 'refs\/heads\/main' && needs\.identity\.outputs\.is_canonical_repository == 'true'/u);
  assert.match(workflow, /needs: \[identity, validate, authenticated-e2e, email-worker-hol, recovery-pg18, tooling-policy, production-audit\][\s\S]*?arch: amd64[\s\S]*?runner: ubuntu-latest[\s\S]*?arch: arm64[\s\S]*?runner: ubuntu-24\.04-arm/u);
  assert.match(workflow, /--target production[\s\S]*?--target migrator/u);
  assert.match(workflow, /VIRKI_BUILD_REVISION=\$\{\{ github\.sha \}\}[\s\S]*?docker image inspect[\s\S]*?node scripts\/production-runtime-smoke\.mjs/u);
  assert.match(workflow, /--build-arg "VIRKI_PUBLIC_SITE_HOSTNAME=\$VIRKI_PUBLIC_SITE_HOSTNAME"[\s\S]*?--build-arg "VIRKI_PORTAL_HOSTNAME=\$VIRKI_PORTAL_HOSTNAME"[\s\S]*?--build-arg "VIRKI_HUB_HOSTNAME=\$VIRKI_HUB_HOSTNAME"/u);
  assert.match(workflow, /VIRKI_PUBLIC_SITE_HOSTNAME: \$\{\{ vars\.VIRKI_PUBLIC_SITE_HOSTNAME \}\}/u);
  assert.match(workflow, /VIRKI_PORTAL_HOSTNAME: \$\{\{ vars\.VIRKI_PORTAL_HOSTNAME \}\}/u);
  assert.match(workflow, /VIRKI_HUB_HOSTNAME: \$\{\{ vars\.VIRKI_HUB_HOSTNAME \}\}/u);
  assert.doesNotMatch(workflow, /VIRKI_(?:PUBLIC_SITE|PORTAL|HUB)_HOSTNAME:\s*\$\{\{\s*vars\.VIRKI_(?:PUBLIC_SITE|PORTAL|HUB)_HOSTNAME\s*\}\}:-/u);
  const migratorSmoke = workflow.indexOf("name: Production migrator image smoke");
  const publishStep = workflow.indexOf("name: Publish tested private GHCR images and record exact manifest digests");
  assert.ok(migratorSmoke >= 0 && publishStep > migratorSmoke);
  assert.ok(workflow.includes("VIRKI_MIGRATOR_IMAGE: virki-migrator-ci:${{ github.sha }}"));
  assert.ok(workflow.includes("node scripts/production-migrator-smoke.mjs"));
  assert.ok(workflow.includes("packages: write"));
  const publishEnd = workflow.indexOf("\n      - name:", publishStep + 1);
  const publishBlock = workflow.slice(publishStep, publishEnd < 0 ? undefined : publishEnd);
  for (const [name, output] of [
    ["PROJECT_OWNER", "repository_owner"], ["CONTAINER_REGISTRY", "container_registry"],
    ["RUNTIME_PACKAGE", "runtime_package"], ["MIGRATOR_PACKAGE", "migrator_package"],
    ["EVIDENCE_PACKAGE", "evidence_package"], ["RUNTIME_IMAGE", "runtime_image"],
    ["MIGRATOR_IMAGE", "migrator_image"], ["EVIDENCE_IMAGE", "evidence_image"],
  ]) {
    assert.ok(publishBlock.includes(`${name}: \${{ needs.identity.outputs.${output} }}`),
      `${name} must be wired from the canonical identity job output.`);
  }
  const runtimePackage = workflow.indexOf('runtime="$RUNTIME_IMAGE"');
  const migratorPackage = workflow.indexOf('migrator="$MIGRATOR_IMAGE"');
  assert.ok(runtimePackage >= 0 && migratorPackage > runtimePackage);
  const privacyCheck = workflow.indexOf('test "$visibility" = private');
  const registryLogin = workflow.indexOf('docker login "$CONTAINER_REGISTRY"');
  const registryPush = workflow.indexOf("docker push");
  const manifest = workflow.indexOf("virki-production-images.manifest");
  assert.ok(privacyCheck > publishStep && privacyCheck < registryLogin && registryLogin < registryPush && registryPush < manifest);
  assert.ok(workflow.includes("$ACCEPTED_SHA-$ACCEPTED_RUN_ID-images-$EXPECTED_ARCH"));
  assert.ok(!workflow.includes("docker save") && !workflow.includes("virki-production-images.tar.gz"));
  assert.ok(workflow.includes("Store exact-run image digests in private GHCR evidence"));
  assert.equal((workflow.match(/VIRKI_RUNTIME_IMAGE_ID="\$image_id"/gu) ?? []).length, 2);
  assert.equal((workflow.match(/VIRKI_RUNTIME_IMAGE_REVISION="\$image_revision"/gu) ?? []).length, 2);
  assert.equal((workflow.match(/VIRKI_RUNTIME_IMAGE_PLATFORM="\$image_platform"/gu) ?? []).length, 2);
  const productionImagesJob = workflow.match(/(?:^|\r?\n) {2}production-images:\r?\n([\s\S]*?)(?=\r?\n {2}[a-z][a-z0-9-]+:\r?\n|$)/u)?.[1];
  assert.ok(productionImagesJob, "the private image publishing job must remain identifiable");
  assert.ok(!productionImagesJob.includes("actions/upload-artifact"),
    "private production images and manifests must stay out of workflow artifacts");
  assert.doesNotMatch(workflow, /uses: actions\/(?:checkout|setup-node)@v/u);
});

test("PR runtime smoke builds and supplies the exact-revision migrator fixture", () => {
  const runtimeBuild = workflow.indexOf("name: Build production Docker image");
  const build = workflow.indexOf("name: Build production migrator image for runtime smoke");
  const smoke = workflow.indexOf("name: Production runtime smoke");
  assert.ok(runtimeBuild >= 0 && build > runtimeBuild && smoke > build,
    "the PR validation job must build both production images before running the production runtime smoke");
  const runtimeBuildStep = workflow.slice(runtimeBuild, build);
  assert.match(runtimeBuildStep, /--build-arg VIRKI_PUBLIC_SITE_HOSTNAME=www\.example\.test/u);
  assert.match(runtimeBuildStep, /--build-arg VIRKI_PORTAL_HOSTNAME=portal\.example\.test/u);
  assert.match(runtimeBuildStep, /--build-arg VIRKI_HUB_HOSTNAME=hub\.example\.test/u);
  const buildStep = workflow.slice(build, smoke);
  assert.match(buildStep, /if: github\.event_name == 'pull_request'/u);
  assert.match(buildStep, /--build-arg VIRKI_PUBLIC_SITE_HOSTNAME=www\.example\.test/u);
  assert.match(buildStep, /--build-arg VIRKI_PORTAL_HOSTNAME=portal\.example\.test/u);
  assert.match(buildStep, /--build-arg VIRKI_HUB_HOSTNAME=hub\.example\.test/u);
  assert.match(buildStep, /--target migrator --tag virki-migrator-ci:\$\{\{ github\.sha \}\}/u);
  const nextStep = workflow.indexOf("\n      - name:", smoke + 1);
  const smokeStep = workflow.slice(smoke, nextStep < 0 ? undefined : nextStep);
  assert.match(smokeStep, /VIRKI_MIGRATOR_IMAGE: virki-migrator-ci:\$\{\{ github\.sha \}\}/u);
  assert.match(smokeStep, /VIRKI_BUILD_REVISION: \$\{\{ github\.sha \}\}/u);
  assert.match(smokeStep, /VIRKI_PUBLIC_SITE_HOSTNAME: www\.example\.test/u);
  assert.match(smokeStep, /VIRKI_PORTAL_HOSTNAME: portal\.example\.test/u);
  assert.match(smokeStep, /VIRKI_HUB_HOSTNAME: hub\.example\.test/u);
});

test("all production Docker builds and the disposable role fixture provide required surface hostnames", () => {
  const normalized = workflow.replace(/\r\n/gu, "\n");
  const validate = normalized.match(/\n {2}validate:\n([\s\S]*?)(?=\n {2}[a-z][a-z-]*:\n|$)/u)?.[1] ?? "";
  const publisher = normalized.match(/\n {2}production-images:\n([\s\S]*?)(?=\n {2}[a-z][a-z-]*:\n|$)/u)?.[1] ?? "";
  const validateBuilds = [...validate.matchAll(/^\s*(?:run:\s+)?docker build[^\n]*infra\/Dockerfile\.prod \.$/gmu)].map(([line]) => line);
  assert.equal(validateBuilds.length, 2, "Validate must build both production and migrator images.");
  for (const [name, value] of [
    ["VIRKI_PUBLIC_SITE_HOSTNAME", "www.example.test"],
    ["VIRKI_PORTAL_HOSTNAME", "portal.example.test"],
    ["VIRKI_HUB_HOSTNAME", "hub.example.test"],
  ]) {
    for (const build of validateBuilds) assert.ok(build.includes(`--build-arg ${name}=${value}`), `${name} must be explicit in every validation image build.`);
  }

  const roleFixture = readFileSync(path.join(repositoryRoot, "scripts", "database-role-isolation.test.mjs"), "utf8");
  for (const [name, value] of [
    ["VIRKI_PUBLIC_SITE_HOSTNAME", "www.example.test"],
    ["VIRKI_PORTAL_HOSTNAME", "portal.example.test"],
    ["VIRKI_HUB_HOSTNAME", "hub.example.test"],
  ]) {
    assert.ok(roleFixture.includes(`"--build-arg", "${name}=${value}"`), `${name} must be supplied by the disposable role-test image build.`);
  }

  const buildStepStart = publisher.indexOf("- name: Build production and migrator images");
  const buildStepEnd = publisher.indexOf("\n      - name:", buildStepStart + 1);
  const buildStep = buildStepStart < 0 ? "" : publisher.slice(buildStepStart, buildStepEnd < 0 ? undefined : buildStepEnd);
  for (const name of ["VIRKI_PUBLIC_SITE_HOSTNAME", "VIRKI_PORTAL_HOSTNAME", "VIRKI_HUB_HOSTNAME"]) {
    assert.ok(buildStep.includes(`${name}: \${{ vars.${name} }}`), `${name} must come from the installation's repository variable for published images.`);
    assert.ok(buildStep.includes(`--build-arg "${name}=$${name}"`), `${name} must reach both main-branch production image builds.`);
  }
});

test("main production runtime smoke uses the repository hostnames supplied to the image build", () => {
  const publisher = workflow.match(/\n {2}production-images:\r?\n([\s\S]*?)(?=\n {2}[a-z][a-z-]*:\r?\n|$)/u)?.[1] ?? "";
  const build = publisher.indexOf("name: Build production and migrator images");
  const smoke = publisher.indexOf("name: Production runtime smoke");
  assert.ok(build >= 0 && smoke > build,
    "the main production job must build both images before the runtime smoke");
  const buildStep = publisher.slice(build, smoke);
  assert.match(buildStep, /VIRKI_PUBLIC_SITE_HOSTNAME: \$\{\{ vars\.VIRKI_PUBLIC_SITE_HOSTNAME \}\}/u);
  assert.match(buildStep, /VIRKI_PORTAL_HOSTNAME: \$\{\{ vars\.VIRKI_PORTAL_HOSTNAME \}\}/u);
  assert.match(buildStep, /VIRKI_HUB_HOSTNAME: \$\{\{ vars\.VIRKI_HUB_HOSTNAME \}\}/u);
  assert.match(buildStep, /--build-arg "VIRKI_PUBLIC_SITE_HOSTNAME=\$VIRKI_PUBLIC_SITE_HOSTNAME"[\s\S]*?--build-arg "VIRKI_PORTAL_HOSTNAME=\$VIRKI_PORTAL_HOSTNAME"[\s\S]*?--build-arg "VIRKI_HUB_HOSTNAME=\$VIRKI_HUB_HOSTNAME"/u);
  const smokeStep = publisher.slice(smoke).split("\n      - name:")[0];
  assert.match(smokeStep, /VIRKI_RUNTIME_IMAGE: virki-production-ci:\$\{\{ github\.sha \}\}/u);
  assert.match(smokeStep, /VIRKI_MIGRATOR_IMAGE: virki-migrator-ci:\$\{\{ github\.sha \}\}/u);
  assert.match(smokeStep, /VIRKI_BUILD_ARCH: \$\{\{ matrix\.arch \}\}/u);
  assert.match(smokeStep, /VIRKI_BUILD_REVISION: \$\{\{ github\.sha \}\}/u);
  assert.match(smokeStep, /VIRKI_PUBLIC_SITE_HOSTNAME: \$\{\{ vars\.VIRKI_PUBLIC_SITE_HOSTNAME \}\}/u);
  assert.match(smokeStep, /VIRKI_PORTAL_HOSTNAME: \$\{\{ vars\.VIRKI_PORTAL_HOSTNAME \}\}/u);
  assert.match(smokeStep, /VIRKI_HUB_HOSTNAME: \$\{\{ vars\.VIRKI_HUB_HOSTNAME \}\}/u);
  assert.match(smokeStep, /^ {8}run: node scripts\/production-runtime-smoke\.mjs$/mu);
  const runtimeSmokeSource = readFileSync(path.join(repositoryRoot, "scripts", "production-runtime-smoke.mjs"), "utf8");
  assert.match(runtimeSmokeSource, /readConfiguredProductionDomains/u);
  assert.doesNotMatch(runtimeSmokeSource, /(?:biel\.dev\.br|portal\.biel\.dev\.br|hub\.biel\.dev\.br)/u);
  const revision = "0123456789abcdef0123456789abcdef01234567";
  const runSmoke = (step) => {
    const envBlock = step.match(/^ {8}env:\r?\n([\s\S]*?)^ {8}run:/mu)?.[1] ?? "";
    const configured = Object.fromEntries([...envBlock.matchAll(/^ {10}([A-Z_]+): (.+)$/gmu)]
      .map((match) => [match[1], match[2]
        .replaceAll("${{ github.sha }}", revision)
        .replaceAll("${{ matrix.arch }}", "arm64")
        .replaceAll("${{ vars.VIRKI_PUBLIC_SITE_HOSTNAME }}", "biel.dev.br")
        .replaceAll("${{ vars.VIRKI_PORTAL_HOSTNAME }}", "portal.biel.dev.br")
        .replaceAll("${{ vars.VIRKI_HUB_HOSTNAME }}", "hub.biel.dev.br")]));
    const childEnv = { ...process.env, ...configured, VIRKI_BUILD_ARCH: "arm64",
      VIRKI_BUILD_REVISION: revision, GITHUB_ACTIONS: "false" };
    if (!Object.hasOwn(configured, "VIRKI_MIGRATOR_IMAGE")) delete childEnv.VIRKI_MIGRATOR_IMAGE;
    return spawnSync(process.execPath, [path.join(repositoryRoot,
      "scripts", "production-runtime-smoke.mjs")], { cwd: repositoryRoot, env: childEnv, encoding: "utf8" });
  };

  const configuredSmoke = runSmoke(smokeStep);
  assert.equal(configuredSmoke.status, 1);
  assert.match(configuredSmoke.stderr, /Disposable Docker session refused:/u,
    "the actual smoke must pass its exact-image guard before the local runner safety refusal");
  assert.doesNotMatch(configuredSmoke.stderr, /requires the exact-revision migrator image/u);

  const withoutMigrator = smokeStep.replace(
    /^ {10}VIRKI_MIGRATOR_IMAGE:.*\r?\n/mu, "");
  const brokenSmoke = runSmoke(withoutMigrator);
  assert.equal(brokenSmoke.status, 1);
  assert.match(brokenSmoke.stderr, /Runtime smoke requires the exact-revision migrator image\./u,
    "omitting the main-job image must reproduce the failed hosted smoke precondition");
});

test("CI replaces incident-specific prepared recovery coverage with the generic migration checkpoint gate", () => {
  assert.match(workflow, /Validate disposable migration Docker ownership, generic recovery, and CI admission[\s\S]*?production-migration-guard\.test\.mjs/u);
  assert.doesNotMatch(workflow, /production-prepared-recovery\.test\.mjs/u);
});

test("main-push image attestations bind both published digests to the exact hosted workflow", () => {
  const publisher = workflow.match(/\n {2}production-images:\r?\n([\s\S]*?)(?=\n {2}[a-z][a-z-]*:\r?\n|$)/u)?.[1] ?? "";
  assert.ok(publicationNeedsAreSafe(workflow));
  assert.match(publisher, /permissions:\s+contents: read\s+packages: write\s+id-token: write\s+attestations: write/u);
  assert.equal((workflow.match(/^\s+id-token: write\s*$/gmu) ?? []).length, 1);
  assert.equal((workflow.match(/^\s+attestations: write\s*$/gmu) ?? []).length, 1);
  const publish = publisher.indexOf("name: Publish tested private GHCR images and record exact manifest digests");
  const runtime = publisher.indexOf("name: Attest published runtime image");
  const migrator = publisher.indexOf("name: Attest published migrator image");
  const verify = publisher.indexOf("name: Verify published image attestations");
  const evidence = publisher.indexOf("name: Store exact-run image digests in private GHCR evidence");
  assert.ok(publish >= 0 && publish < runtime && runtime < migrator && migrator < verify && verify < evidence);
  const stages = publisher.slice(publish, evidence);
  assert.doesNotMatch(stages, /^ {8}(?:if|continue-on-error):/mu);
  assert.match(stages, /id: publish-images/u);
  assert.match(stages, /printf 'runtime_digest=%s\\nmigrator_digest=%s\\n' "\$runtime_digest" "\$migrator_digest" >> "\$GITHUB_OUTPUT"/u);
  for (const [name, start, end] of [["runtime", runtime, migrator], ["migrator", migrator, verify]]) {
    const step = publisher.slice(start, end);
    assert.match(step, /uses: actions\/attest@1e69f48acb82d1966a394da916b4c1698aa569d6/u);
    assert.ok(step.includes(`subject-name: \${{ needs.identity.outputs.${name}_image }}`));
    assert.ok(step.includes("subject-digest: ${{ steps.publish-images.outputs." + name + "_digest }}"));
    assert.match(step, /push-to-registry: false/u);
  }
  const verification = publisher.slice(verify, evidence);
  for (const requirement of [
    'RUNTIME_DIGEST: ${{ steps.publish-images.outputs.runtime_digest }}',
    'MIGRATOR_DIGEST: ${{ steps.publish-images.outputs.migrator_digest }}',
    'gh attestation verify "oci://$image@$digest"',
    '--repo "$PROJECT_REPOSITORY"',
    '--signer-workflow "$CI_WORKFLOW"',
    '--source-digest "$GITHUB_SHA"',
    '--signer-digest "$GITHUB_SHA"',
    '--source-ref refs/heads/main',
    '--deny-self-hosted-runners',
    '--predicate-type https://slsa.dev/provenance/v1',
    'verify_image "$RUNTIME_IMAGE" "$RUNTIME_DIGEST"',
    'verify_image "$MIGRATOR_IMAGE" "$MIGRATOR_DIGEST"'
  ]) assert.ok(verification.includes(requirement), requirement);
  assert.match(verification, /set -euo pipefail/u);
});

test("GHCR publication requires successful audit and physical recovery PG18 jobs in GitHub Actions needs closure", () => {
  assert.equal(publicationNeedsAreSafe(workflow), true, "all mandatory audit and recovery jobs must complete successfully before GHCR publication");

  for (const removed of ["identity", "tooling-policy", "production-audit", "validate", "authenticated-e2e", "email-worker-hol", "recovery-pg18"]) {
    const mutated = workflow.replace(
      /^ {4}needs: \[[^\]\n]+\]$/mu,
      (line) => line.replace(new RegExp(removed + "(?:, )?|, " + removed, "u"), "")
    );
    assert.notEqual(mutated, workflow);
    assert.equal(publicationNeedsAreSafe(mutated), false, "removing " + removed + " must block publication");
  }
  assert.equal(publicationNeedsAreSafe(workflow.replace("  production-audit:", "  renamed-production-audit:")), false);
  assert.equal(publicationNeedsAreSafe(workflow.replace("  tooling-policy:", "  renamed-tooling-policy:")), false);
  assert.equal(publicationNeedsAreSafe(workflow.replace("  email-worker-hol:", "  renamed-email-worker-hol:")), false);
  assert.equal(publicationNeedsAreSafe(workflow.replace("  recovery-pg18:", "  renamed-recovery-pg18:")), false);
  assert.equal(publicationNeedsAreSafe(workflow.replace("  identity:", "  renamed-identity:")), false);
  assert.equal(publicationNeedsAreSafe(workflow.replace(
    "    needs: [identity, validate, authenticated-e2e, email-worker-hol, recovery-pg18, tooling-policy, production-audit]",
    "    needs: [identity, validate, authenticated-e2e, email-worker-hol, recovery-pg18, tooling-policy, production-audit]\n    if: always()"
  )), false, "duplicate or bypassing job conditions must block publication");
  assert.equal(publicationNeedsAreSafe(workflow.replace(
    "        run: bash scripts/integration/worker-hol-ci.sh", "        run: echo skipped"
  )), false, "a removed exclusive PostgreSQL gate must block image publication");
  assert.equal(publicationNeedsAreSafe(workflow.replace(
    "        run: bash scripts/integration/worker-hol-ci.sh",
    "        run: bash scripts/integration/worker-hol-ci.sh\n        continue-on-error: true"
  )), false, "a soft-failed worker HOL job must block image publication");
  const skippedHol = workflow.replace(
    /(^ {6}- name: Run required HOL\/CAS tests in exclusive PostgreSQL\r?\n)/mu,
    "$1        if: false\n"
  );
  assert.notEqual(skippedHol, workflow, "the mutation must reach the physical worker HOL step");
  assert.equal(publicationNeedsAreSafe(skippedHol), false,
    "a skipped physical worker HOL step must block image publication");
  for (const bad of [
    workflow.replace("        run: node scripts/integration/recovery-pg18-disposable.mjs", "        run: echo recovery skipped"),
    workflow.replace("        run: node scripts/integration/recovery-pg18-disposable.mjs", "        if: false\n        run: node scripts/integration/recovery-pg18-disposable.mjs"),
    workflow.replace("        run: node --test scripts/integration/recovery-pg18-contract.test.mjs", "        continue-on-error: true\n        run: node --test scripts/integration/recovery-pg18-contract.test.mjs")
  ]) {
    assert.notEqual(bad, workflow, "the mutation must reach a mandatory recovery gate");
    assert.equal(publicationNeedsAreSafe(bad), false, "a bypassed, shortened or skipped recovery PG18 proof must block GHCR publication");
  }
  assert.equal(publicationNeedsAreSafe(workflow.replace(
    "        run: node scripts/production-dependency-audit.mjs",
    "        run: echo audit disabled"
  )), false, "removing the production audit step must block publication");
  assert.equal(publicationNeedsAreSafe(workflow.replace(
    "        run: node scripts/tooling-audit-policy.mjs",
    "        run: echo audit disabled"
  )), false, "removing the tooling audit step must block publication");
  assert.equal(publicationNeedsAreSafe(workflow.replace(
    "  tooling-policy:", "  tooling-policy:\n    if: always()"
  )), false, "an audit job with a custom condition must not authorize publishing");
  assert.equal(publicationNeedsAreSafe(workflow.replace(
    "        run: node scripts/production-dependency-audit.mjs",
    "        run: node scripts/production-dependency-audit.mjs\n        continue-on-error: true"
  )), false, "a soft-failed production audit must not authorize publishing");
});

test("Validate runs the passkey unit suite as a required CI step", () => {
  const normalized = workflow.replace(/\r\n/gu, "\n");
  const validate = normalized.match(/\n {2}validate:\n([\s\S]*?)(?=\n {2}[a-z][a-z-]*:\n|$)/u)?.[1] ?? "";
  const start = validate.indexOf("- name: Passkey unit tests");
  const next = validate.indexOf("\n      - name:", start + 1);
  const step = start < 0 ? "" : validate.slice(start, next < 0 ? undefined : next);
  assert.ok(start >= 0 && step.includes("run: npm run test:passkeys"));
  assert.doesNotMatch(step, /^\s+(?:if:|continue-on-error:)/mu);
  assert.match(packageScripts["test:passkeys"], /packages\/auth\/src\/passkeys\.test\.ts/u);
});

test("Docker safety inventory and native-image smoke checks are mandatory without weakening GHCR audit gates", () => {
  const normalized = workflow.replace(/\r\n/gu, "\n");
  const validate = normalized.match(/\n {2}validate:\n([\s\S]*?)(?=\n {2}[a-z][a-z-]*:\n|$)/u)?.[1] ?? "";
  const publisher = normalized.match(/\n {2}production-images:\n([\s\S]*?)(?=\n {2}[a-z][a-z-]*:\n|$)/u)?.[1] ?? "";
  assert.equal(packageScripts["test:production:docker-safety"],
    "node --test scripts/disposable-docker-cleanup.test.mjs scripts/disposable-docker-session.test.mjs scripts/e2e/isolated-docker-owner.mock.test.mjs");
  assert.match(validate, /- name: Disposable Docker safety tests\n\s+run: npm run test:production:docker-safety/u);
  assert.equal(publicationNeedsAreSafe(normalized), true);
  for (const name of [
    "Verify image revisions and runtime dependency boundary",
    "Production runtime smoke", "Production migrator image smoke",
  ]) {
    const start = publisher.indexOf(`- name: ${name}`);
    assert.ok(start >= 0, `missing hosted image smoke: ${name}`);
    const env = publisher.slice(start).match(/\n\s+env:\n([\s\S]*?)\n\s+run:/u)?.[1] ?? "";
    assert.match(env, /VIRKI_BUILD_ARCH: \$\{\{ matrix\.arch \}\}/u);
    assert.match(env, /VIRKI_BUILD_REVISION: \$\{\{ github\.sha \}\}/u);
  }
  for (const removed of ["identity", "production-audit", "tooling-policy", "email-worker-hol", "recovery-pg18"]) {
    const bad = normalized.replace(
      "needs: [identity, validate, authenticated-e2e, email-worker-hol, recovery-pg18, tooling-policy, production-audit]",
      `needs: [identity, validate, authenticated-e2e, email-worker-hol, recovery-pg18, tooling-policy, production-audit]`.replace(
        new RegExp(`(?:, )?${removed}`, "u"), "")
    );
    assert.notEqual(bad, normalized, "the test mutation must actually remove its target");
    assert.equal(publicationNeedsAreSafe(bad), false, `GHCR publication must block without ${removed}`);
  }
});

test("hosted Compose admission explicitly selects legacy access mode without mutating developer defaults", () => {
  const composeStep = workflow.split("- name: Validate production Compose config")[1]?.split("\n  production-images:")[0] ?? "";
  assert.match(composeStep, /VIRKI_HUB_PERIMETER_MODE: access/u,
    "the CI fixture must declare the currently deployed mode, since production no longer has an implicit default");
  assert.match(composeStep, /docker compose --env-file \.env -f infra\/docker-compose\.prod\.yml/u);
});

test("hosted Linux CI explicitly executes native machine-id race regression with root privileges", () => {
  const normalized = workflow.replace(/\r\n/gu, "\n");
  const command = 'sudo "$(command -v node)" --test infra/offline/trusted-owner-machine-id-race.test.mjs';
  assert.match(normalized, /- name: Verify native machine-id inode race defenses as root\n {8}if: \$\{\{ runner\.environment == 'github-hosted' && runner\.os == 'Linux' && needs\.identity\.outputs\.is_canonical_repository == 'true' \}\}\n(?:[^\n]*\n){0,4}\s+run: sudo "\$\(command -v node\)" --test infra\/offline\/trusted-owner-machine-id-race\.test\.mjs/u);
  assert.ok(normalized.includes(command), "root-only native race tests cannot disappear from CI unnoticed");
  assert.ok(!normalized.includes("|| true " + command), "the native test must fail the job on failure");
});

test("privileged source Git tests stay mandatory in isolated root Linux CI and the local production stage", () => {
  assert.doesNotMatch(packageScripts["test:production-revision"], /infra\/offline\/trusted-source-git\.test\.mjs/u);
  assert.equal(packageScripts["test:offline:source-git:root"], "node --test infra/offline/trusted-source-git.test.mjs");

  const validate = workflow.replace(/\r\n/gu, "\n").match(/\n {2}validate:\n([\s\S]*?)(?=\n {2}[a-z][a-z-]*:\n|$)/u)?.[1] ?? "";
  assert.match(validate, /runs-on: ubuntu-latest/u);
  assert.match(validate, /name: Production control tests\n {8}run: npm run test:production-revision/u);
  const rootStep = validate.match(/ {6}- name: Native root trusted source Git tests\n {8}run: \|\n((?: {10}[^\n]*\n)+)/u)?.[1] ?? "";
  assert.ok(rootStep, "root-only tests require an explicit, non-optional CI step");
  for (const guard of [
    /docker run --rm/u,
    /--network none/u,
    /--read-only/u,
    /--cap-drop ALL/u,
    /--security-opt no-new-privileges/u,
    /--user 0:0/u,
    /--mount type=bind,source="\$GITHUB_WORKSPACE",target=\/workspace,readonly/u,
    /--tmpfs \/var\/lib:rw,nosuid,nodev,size=128m,mode=0700/u,
    /--tmpfs \/tmp:rw,nosuid,nodev,size=128m,mode=1777/u,
    /--workdir \/workspace/u,
    /node:22\.23\.3-bookworm@sha256:0e5f906573693feaa1e21057ebdcfdb5bd5021f050b2dc7c9deceb629c7da2a8/u,
    /npm run test:offline:source-git:root/u,
  ]) assert.match(rootStep, guard);
  assert.doesNotMatch(rootStep, /--privileged|--network host|--cap-add|--device|secrets\.|--mount [^\n]*\/var\/run\/docker\.sock/u);
  assert.match(isolatedRunner, /Invoke-LoggedStage 'production-revision-tests' 'production-revision' 'npm run test:production-revision && npm run test:offline:source-git:root'/u);
});

test("authenticated E2E uses the real PostgreSQL role initializer and scoped disposable credentials", () => {
  const e2e = workflow.match(/authenticated-e2e:[\s\S]*?(?=\n\x20{2}[a-z-]+:|$)/u)?.[0] ?? "";
  assert.ok(e2e);
  assert.match(e2e, /Start least-privilege disposable PostgreSQL/u);
  assert.match(e2e, /VIRKI_E2E_ACCESS_DIAGNOSTICS: "true"/u);
  assert.match(e2e, /--health-cmd 'pg_isready -h 127\.0\.0\.1 -U virki_bootstrap -d virki_e2e_test'/u);
  assert.match(e2e, /infra\/postgres-init\/10-virki-database-roles\.sh[^\n]*:ro/u);
  assert.match(e2e, /scripts\/e2e\/20-virki-e2e-runtime-test-role\.sh[^\n]*:ro/u);
  assert.match(e2e, /--tmpfs \/var\/lib\/postgresql\/data:[^\n]*/u);
  assert.match(e2e, /VIRKI_E2E_DATABASE_URL=%s:\/\/%s:%s@127\.0\.0\.1:%s/u);
  assert.match(e2e, /DATABASE_URL=%s:\/\/%s:%s@127\.0\.0\.1:%s/u);
  assert.match(e2e, /MIGRATION_DATABASE_URL=%s:\/\/%s:%s@127\.0\.0\.1:%s/u);
  assert.match(e2e, /runtime_role=virki_runtime/u);
  assert.match(e2e, /migrator_role=virki_migrator/u);
  assert.match(e2e, /e2e_test_role=virki_runtime_test/u);
  assert.match(e2e, /Guard disposable E2E database target[\s\S]*?Apply committed Prisma migrations to disposable PostgreSQL/u);
  const cleanup = e2e.slice(e2e.indexOf("- name: Remove disposable PostgreSQL"));
  assert.match(cleanup, /if: always\(\)[\s\S]*?docker ps --all --quiet[\s\S]*?docker rm --force/u);
  assert.doesNotMatch(cleanup, /docker rm[^\n]*\|\| true/u);
  assert.doesNotMatch(e2e, /services:\r?\n\x20+postgres:/u);
});

test("public browser validation uses a deterministic origin before disposable database credentials", () => {
  const e2e = workflow.match(/authenticated-e2e:[\s\S]*?(?=\n\x20{2}[a-z-]+:|$)/u)?.[0] ?? "";
  const install = e2e.indexOf("- name: Install Playwright Chromium");
  const publicGate = e2e.indexOf("- name: Verify public production 200/404 CSP and navigation in real Chromium");
  const database = e2e.indexOf("- name: Start least-privilege disposable PostgreSQL");
  assert.ok(install >= 0 && install < publicGate && publicGate < database,
    "public Next build and browser validation must run before database credentials exist");
  const gate = e2e.slice(publicGate, database);
  assert.ok(e2e.includes("PUBLIC_SITE_URL: https://www.example.test"),
    "the E2E job must use its deterministic, non-production public origin");
  assert.ok(!gate.includes("PUBLIC_SITE_URL:"),
    "the browser step must inherit the test origin instead of overriding it with an unset production variable");
  assert.match(gate, /run: \|\r?\n\s+npm run build --workspace @virki\/public-site\r?\n\s+npm run test:issue119:public-browser/u);
  assert.doesNotMatch(gate, /(?:^|\n)\s*(?:if|continue-on-error):/u);
});

test("application builds use a canonical fictional HTTPS origin in CI", () => {
  const start = workflow.indexOf("- name: Build applications");
  assert.ok(start >= 0);
  const end = workflow.indexOf("\n      - name:", start + 1);
  const step = workflow.slice(start, end < 0 ? undefined : end);
  assert.ok(step.includes("PUBLIC_SITE_URL: https://www.example.test"));
  assert.ok(step.includes("VIRKI_PUBLIC_SITE_HOSTNAME: www.example.test"));
  assert.ok(step.includes("VIRKI_PORTAL_HOSTNAME: portal.example.test"));
  assert.ok(step.includes("VIRKI_HUB_HOSTNAME: hub.example.test"));
  assert.match(step, /run: npm run build/u);
});

test("CI and CodeQL run on stacked cdx pull requests while production builds remain main-push only", () => {
  for (const source of [workflow, codeqlWorkflow]) {
    assert.match(source, /pull_request:\r?\n\x20{4}branches:\r?\n\x20{6}- main\r?\n\x20{6}- ["']?cdx\/\*\*["']?/u);
    assert.match(source, /push:\r?\n\x20{4}branches:\r?\n\x20{6}- main/u);
  }
  assert.match(workflow, /production-images:[\s\S]*?if: github\.event_name == 'push' && github\.ref == 'refs\/heads\/main' && needs\.identity\.outputs\.is_canonical_repository == 'true'/u);
});

test("CodeQL analysis stays read-only and preserves SARIF for later trusted publication", () => {
  assert.match(codeqlWorkflow, /uses: actions\/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7\.0\.1/u);
  assert.match(codeqlWorkflow, /uses: github\/codeql-action\/init@915412ff23e8b7659517e607487dbeae018f2934 # v4\.39\.5/u);
  assert.match(codeqlWorkflow, /uses: github\/codeql-action\/analyze@915412ff23e8b7659517e607487dbeae018f2934 # v4\.39\.5/u);
  assert.doesNotMatch(codeqlWorkflow, /uses: [^\s]+@v\d/u);
  assert.match(codeqlWorkflow, /queries: security-extended/u);
  assert.match(codeqlWorkflow, /output: codeql-results[\s\S]*?upload: never/u);
  assert.match(codeqlWorkflow, /actions: read[\s\S]*?contents: read/u);
  assert.doesNotMatch(codeqlWorkflow, /packages: write|GHCR_PASSWORD:|secrets\.GITHUB_TOKEN|docker login ghcr\.io|docker push/u);
  assert.match(codeqlWorkflow, /actions\/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7\.0\.2/u);
  assert.match(codeqlWorkflow, /name: codeql-sarif-\$\{\{ github\.run_id \}\}[\s\S]*?retention-days: 2/u);
  assert.ok(codeqlWorkflow.includes("actions/upload-artifact"));
  assert.doesNotMatch(codeqlWorkflow, /security-events: write/u);
  assert.match(codeqlWorkflow, /contents: read/u);
});

test("CodeQL policy failure preserves SARIF diagnostics without approving publication", () => {
  assert.match(codeqlWorkflow, /- name: Enforce reviewed CodeQL SARIF policy\r?\n\s+run: node scripts\/codeql-sarif-policy\.mjs codeql-results/u);
  assert.match(
    codeqlWorkflow,
    /- name: Preserve SARIF for diagnostics and gated publication\r?\n\s+if: \$\{\{\s*!cancelled\(\)\s*\}\}\r?\n\s+uses: actions\/upload-artifact@/u,
  );
  assert.doesNotMatch(codeqlWorkflow, /continue-on-error:\s*true/u);
  assert.match(codeqlEvidenceWorkflow, /github\.event\.workflow_run\.conclusion == 'success'/u);
});

test("CodeQL analysis has no package-write credential and trusted main publication is isolated", () => {
  assert.doesNotMatch(codeqlWorkflow, /packages: write|GHCR_PASSWORD:|docker login ghcr\.io|docker push/u);
  assert.match(codeqlEvidenceWorkflow, /workflow_run:[\s\S]*?workflows:\s*\["CodeQL"\][\s\S]*?types:\s*\[completed\]/u);
  assert.match(codeqlEvidenceWorkflow, /event == 'push'[\s\S]*?head_branch == 'main'[\s\S]*?conclusion == 'success'/u);
  assert.match(codeqlEvidenceWorkflow, /head_repository\.full_name == github\.repository/u);
  assert.match(codeqlEvidenceWorkflow, /packages: write/u);
  assert.match(codeqlEvidenceWorkflow, /actions: read/u);
  assert.match(codeqlEvidenceWorkflow, /actions\/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8\.0\.2/u);
  assert.match(codeqlEvidenceWorkflow, /github\.event\.workflow_run\.head_sha/u);
  assert.match(codeqlEvidenceWorkflow, /run-name: CodeQL evidence for \$\{\{ github\.event\.workflow_run\.head_sha \}\} \(analysis run \$\{\{ github\.event\.workflow_run\.id \}\}\)/u);
  assert.match(codeqlEvidenceWorkflow, /node scripts\/codeql-sarif-policy\.mjs/u);
  assert.ok(codeqlEvidenceWorkflow.indexOf("node scripts/codeql-sarif-policy.mjs") < codeqlEvidenceWorkflow.indexOf('docker push "$ref"'));
  assert.match(codeqlEvidenceWorkflow, /codeql-sarif-\$\{\{ github\.event\.workflow_run\.id \}\}/u);
  assert.doesNotMatch(codeqlEvidenceWorkflow, /pull_request_target/u);
});

test("production approval waits for the exact CodeQL evidence publication and checks its analysis marker", () => {
  assert.match(approvalWorkflow, /gh run list --repo "\$GITHUB_REPOSITORY" --workflow codeql-evidence\.yml --event workflow_run/u);
  assert.match(approvalWorkflow, /production-codeql-evidence-selector\.mjs --sha "\$TARGET_SHA" --analysis-run "\$codeql_run"/u);
  assert.match(approvalWorkflow, /gh run view "\$evidence_run_id" --repo "\$GITHUB_REPOSITORY" --log/u);
  assert.match(approvalWorkflow, /production-codeql-evidence-log-check\.mjs --sha "\$TARGET_SHA" --analysis-run "\$codeql_run" --log/u);
  assert.match(approvalWorkflow, /Waiting for exact-SHA main CI, CodeQL, and its evidence publication/u);
});

test("production approval selects the latest successful exact main-push run by workflow and SHA", () => {
  assert.match(approvalWorkflow, /github\.actor == github\.repository_owner/u);
  assert.match(approvalWorkflow, /node scripts\/production-run-selector\.mjs --name "\$workflow" --sha "\$TARGET_SHA"/u);
  assert.doesNotMatch(approvalWorkflow, /\[\[ "\$count" -eq 1 \]\]/u);
  assert.match(approvalWorkflow, /Latest exact main-push \$workflow run failed or was cancelled/u);
  assert.doesNotMatch(approvalWorkflow, /select\(\.name == "CodeQL" and \.head_sha == \$sha and \.conclusion == "success"\)/u);
});
