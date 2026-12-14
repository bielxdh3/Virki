import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const identityPath = fileURLToPath(new URL("./lib/repository-identity.json", import.meta.url));
const modulePath = fileURLToPath(new URL("./lib/repository-identity.mjs", import.meta.url));

test("one checked-in identity pins the repository, GHCR packages, and source labels", async () => {
  assert.equal(existsSync(identityPath), true, "canonical repository identity JSON must be checked in");
  assert.equal(existsSync(modulePath), true, "canonical identity helpers must consume the checked-in file");
  const identity = JSON.parse(readFileSync(identityPath, "utf8"));
  assert.deepEqual(identity, {
    owner: "bielxdh3",
    repository: "Virki",
    registry: "ghcr.io",
    packages: { runtime: "virki-runtime", migrator: "virki-migrator", evidence: "virki-evidence" },
  });
  const canonical = await import(pathToFileURL(modulePath));
  assert.equal(canonical.CANONICAL_REPOSITORY, "bielxdh3/Virki");
  assert.equal(canonical.CANONICAL_REMOTE, "https://github.com/bielxdh3/Virki.git");
  assert.equal(canonical.RUNTIME_IMAGE, "ghcr.io/bielxdh3/virki-runtime");
  assert.equal(canonical.MIGRATOR_IMAGE, "ghcr.io/bielxdh3/virki-migrator");
  assert.equal(canonical.EVIDENCE_IMAGE, "ghcr.io/bielxdh3/virki-evidence");
});

test("runtime repository context cannot override the checked-in canonical identity", async () => {
  assert.equal(existsSync(modulePath), true, "canonical identity helpers must exist");
  const canonical = await import(pathToFileURL(modulePath));
  assert.equal(canonical.isCanonicalRepository("bielxdh3/Virki"), true);
  assert.equal(canonical.isCanonicalRepository("attacker/Virki"), false);
  assert.equal(canonical.CANONICAL_REPOSITORY, "bielxdh3/Virki");
});
