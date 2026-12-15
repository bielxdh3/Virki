import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { spawnSync } from "node:child_process";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const cliPath = fileURLToPath(new URL("./repository-identity-cli.mjs", import.meta.url));

function runIdentityCli(args, env = {}) {
  return spawnSync(process.execPath, [cliPath, ...args], {
    encoding: "utf8",
    env: { ...process.env, ...env },
  });
}

test("repository identity CLI writes canonical GitHub Actions outputs", (t) => {
  const directory = mkdtempSync(path.join(os.tmpdir(), "virki-repository-identity-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const outputPath = path.join(directory, "github-output");
  const result = runIdentityCli(["--workflow-output"], {
    GITHUB_REPOSITORY: "bielxdh3/Virki",
    GITHUB_OUTPUT: outputPath,
  });

  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(readFileSync(outputPath, "utf8").trimEnd().split("\n"), [
    "is_canonical_repository=true",
    "canonical_repository=bielxdh3/Virki",
    "repository_owner=bielxdh3",
    "repository_name=Virki",
    "repository_source=https://github.com/bielxdh3/Virki",
    "repository_remote=https://github.com/bielxdh3/Virki.git",
    "container_registry=ghcr.io",
    "runtime_package=virki-runtime",
    "migrator_package=virki-migrator",
    "evidence_package=virki-evidence",
    "runtime_image=ghcr.io/bielxdh3/virki-runtime",
    "migrator_image=ghcr.io/bielxdh3/virki-migrator",
    "evidence_image=ghcr.io/bielxdh3/virki-evidence",
    "ci_workflow=bielxdh3/Virki/.github/workflows/ci.yml",
  ]);
});

test("repository identity CLI rejects a noncanonical GitHub repository", () => {
  const result = runIdentityCli(["--assert-github-repository"], {
    GITHUB_REPOSITORY: "untrusted/Virki",
  });

  assert.equal(result.status, 1);
  assert.equal(result.stderr, "GitHub repository identity is not canonical.\n");
});

test("repository identity CLI emits the production shell interface", () => {
  const result = runIdentityCli(["--shell-lines"]);

  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(result.stdout.trimEnd().split("\n"), [
    "bielxdh3",
    "bielxdh3/Virki",
    "https://github.com/bielxdh3/Virki",
    "ghcr.io",
    "ghcr.io/bielxdh3/virki-runtime",
    "ghcr.io/bielxdh3/virki-migrator",
  ]);
});
