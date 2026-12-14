import { appendFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  CANONICAL_OWNER, CANONICAL_REPOSITORY, CANONICAL_SOURCE,
  GHCR_REGISTRY, MIGRATOR_IMAGE, RUNTIME_IMAGE, isCanonicalRepository,
  repositoryIdentityWorkflowOutputs,
} from "./lib/repository-identity.mjs";

function writeWorkflowOutputs() {
  const outputPath = process.env.GITHUB_OUTPUT;
  if (!outputPath || !path.isAbsolute(outputPath)) {
    throw new Error("GitHub Actions output file is unavailable.");
  }
  const outputs = repositoryIdentityWorkflowOutputs(process.env.GITHUB_REPOSITORY ?? "");
  appendFileSync(outputPath,
    Object.entries(outputs).map(([key, value]) => key + "=" + value).join("\n") + "\n", "utf8");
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
