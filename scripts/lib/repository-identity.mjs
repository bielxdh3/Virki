import { appendFileSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const identityPath = new URL("./repository-identity.json", import.meta.url);
const identity = JSON.parse(readFileSync(identityPath, "utf8"));
const validPackageNames = identity?.packages && !Array.isArray(identity.packages) &&
  Object.keys(identity.packages).sort().join(",") === "evidence,migrator,runtime" &&
  Object.values(identity.packages).every((name) => typeof name === "string" && /^[a-z0-9][a-z0-9-]{0,127}$/u.test(name));

if (!identity || typeof identity !== "object" || Array.isArray(identity) ||
  typeof identity.owner !== "string" || !/^[A-Za-z0-9-]{1,39}$/u.test(identity.owner) ||
  typeof identity.repository !== "string" || !/^[A-Za-z0-9_.-]{1,100}$/u.test(identity.repository) ||
  identity.registry !== "ghcr.io" || !validPackageNames) {
  throw new Error("Checked-in repository identity is invalid.");
}

export const CANONICAL_OWNER = identity.owner;
export const CANONICAL_REPOSITORY = `${identity.owner}/${identity.repository}`;
export const CANONICAL_REMOTE = `https://github.com/${CANONICAL_REPOSITORY}.git`;
export const CANONICAL_SOURCE = `https://github.com/${CANONICAL_REPOSITORY}`;
export const GHCR_REGISTRY = identity.registry;
export const RUNTIME_PACKAGE = identity.packages.runtime;
export const MIGRATOR_PACKAGE = identity.packages.migrator;
export const EVIDENCE_PACKAGE = identity.packages.evidence;
export const RUNTIME_IMAGE = `${GHCR_REGISTRY}/${CANONICAL_OWNER}/${RUNTIME_PACKAGE}`;
export const MIGRATOR_IMAGE = `${GHCR_REGISTRY}/${CANONICAL_OWNER}/${MIGRATOR_PACKAGE}`;
export const EVIDENCE_IMAGE = `${GHCR_REGISTRY}/${CANONICAL_OWNER}/${EVIDENCE_PACKAGE}`;

export function isCanonicalRepository(repository) {
  return repository === CANONICAL_REPOSITORY;
}

export function repositoryIdentityWorkflowOutputs(repository = process.env.GITHUB_REPOSITORY ?? "") {
  return Object.freeze({
    is_canonical_repository: String(isCanonicalRepository(repository)),
    canonical_repository: CANONICAL_REPOSITORY,
    repository_owner: CANONICAL_OWNER,
    repository_name: identity.repository,
    repository_source: CANONICAL_SOURCE,
    repository_remote: CANONICAL_REMOTE,
    container_registry: GHCR_REGISTRY,
    runtime_package: RUNTIME_PACKAGE,
    migrator_package: MIGRATOR_PACKAGE,
    evidence_package: EVIDENCE_PACKAGE,
    runtime_image: RUNTIME_IMAGE,
    migrator_image: MIGRATOR_IMAGE,
    evidence_image: EVIDENCE_IMAGE,
    ci_workflow: `${CANONICAL_REPOSITORY}/.github/workflows/ci.yml`,
  });
}

function writeWorkflowOutputs() {
  const outputPath = process.env.GITHUB_OUTPUT;
  if (!outputPath || !path.isAbsolute(outputPath)) throw new Error("GitHub Actions output file is unavailable.");
  const outputs = repositoryIdentityWorkflowOutputs();
  appendFileSync(outputPath, `${Object.entries(outputs).map(([key, value]) => `${key}=${value}`).join("\n")}\n`, "utf8");
}

function writeShellLines() {
  process.stdout.write([
    CANONICAL_OWNER,
    CANONICAL_REPOSITORY,
    CANONICAL_SOURCE,
    GHCR_REGISTRY,
    RUNTIME_IMAGE,
    MIGRATOR_IMAGE,
  ].join("\n") + "\n");
}

function isMainModule() {
  return Boolean(process.argv[1]) && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
}

if (isMainModule()) {
  if (process.argv.length !== 3) {
    process.stderr.write("Repository identity command is invalid.\n");
    process.exitCode = 2;
  } else if (process.argv[2] === "--workflow-output") {
    try {
      writeWorkflowOutputs();
    } catch {
      process.stderr.write("Canonical repository identity outputs could not be written.\n");
      process.exitCode = 1;
    }
  } else if (process.argv[2] === "--shell-lines") {
    writeShellLines();
  } else if (process.argv[2] === "--assert-github-repository") {
    if (!isCanonicalRepository(process.env.GITHUB_REPOSITORY)) {
      process.stderr.write("GitHub repository identity is not canonical.\n");
      process.exitCode = 1;
    }
  } else {
    process.stderr.write("Repository identity command is invalid.\n");
    process.exitCode = 2;
  }
}
