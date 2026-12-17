import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const repositoryRoot = fileURLToPath(new URL("..", import.meta.url));
const launcherPath = path.join(repositoryRoot, "scripts", "dev-issuer.mjs");
const rootPackage = JSON.parse(readFileSync(path.join(repositoryRoot, "package.json"), "utf8"));
const guide = readFileSync(path.join(repositoryRoot, "docs", "database-privilege-transition.md"), "utf8");
const runtimeDatabaseUrl = "postgresql://virki_runtime@127.0.0.1:5432/virki";
const issuerDatabaseUrl = "postgresql://virki_issuer@127.0.0.1:5432/virki";

test("direct npm run dev starts the Issuer with its dedicated database URL", () => {
  assert.match(rootPackage.scripts.dev, /"node scripts\/dev-issuer\.mjs"/u,
    "the direct development launcher must route Issuer startup through its URL mapper");

  const temporaryDirectory = mkdtempSync(path.join(os.tmpdir(), "virki-pr212-dev-issuer-"));
  try {
    const receiptPath = path.join(temporaryDirectory, "issuer-environment.json");
    const fakeNpmPath = path.join(temporaryDirectory, "fake-npm.mjs");
    writeFileSync(fakeNpmPath, [
      'import { writeFileSync } from "node:fs";',
      "writeFileSync(process.env.VIRKI_TEST_RECEIPT, JSON.stringify({ args: process.argv.slice(2), databaseUrl: process.env.DATABASE_URL, issuerDatabaseUrl: process.env.ISSUER_DATABASE_URL }));"
    ].join("\n"));

    const result = spawnSync(process.execPath, [launcherPath], {
      cwd: repositoryRoot,
      encoding: "utf8",
      env: {
        ...process.env,
        npm_execpath: fakeNpmPath,
        npm_node_execpath: process.execPath,
        DATABASE_URL: runtimeDatabaseUrl,
        ISSUER_DATABASE_URL: issuerDatabaseUrl,
        VIRKI_TEST_RECEIPT: receiptPath
      },
      timeout: 10_000,
      windowsHide: true
    });

    assert.equal(result.error, undefined, result.error?.message);
    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual(JSON.parse(readFileSync(receiptPath, "utf8")), {
      args: ["run", "start", "--workspace", "@virki/issuer"],
      databaseUrl: issuerDatabaseUrl,
      issuerDatabaseUrl
    });
  } finally {
    rmSync(temporaryDirectory, { force: true, recursive: true });
  }
});

test("direct Issuer startup fails closed when its dedicated URL is missing", () => {
  assert.match(rootPackage.scripts.dev, /"node scripts\/dev-issuer\.mjs"/u,
    "the missing-URL check exercises the direct development Issuer launcher");

  const temporaryDirectory = mkdtempSync(path.join(os.tmpdir(), "virki-pr212-dev-issuer-"));
  try {
    const receiptPath = path.join(temporaryDirectory, "issuer-environment.json");
    const fakeNpmPath = path.join(temporaryDirectory, "fake-npm.mjs");
    writeFileSync(fakeNpmPath, [
      'import { writeFileSync } from "node:fs";',
      "writeFileSync(process.env.VIRKI_TEST_RECEIPT, JSON.stringify({ databaseUrl: process.env.DATABASE_URL }));"
    ].join("\n"));

    const environment = {
      ...process.env,
      npm_execpath: fakeNpmPath,
      npm_node_execpath: process.execPath,
      DATABASE_URL: runtimeDatabaseUrl,
      VIRKI_TEST_RECEIPT: receiptPath
    };
    delete environment.ISSUER_DATABASE_URL;

    const result = spawnSync(process.execPath, [launcherPath], {
      cwd: repositoryRoot,
      encoding: "utf8",
      env: environment,
      timeout: 10_000,
      windowsHide: true
    });

    assert.equal(result.error, undefined, result.error?.message);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /ISSUER_DATABASE_URL/u);
    assert.equal(result.stderr.includes(runtimeDatabaseUrl), false);
    assert.equal(existsSync(receiptPath), false, "the Issuer process must not start with the legacy URL");
  } finally {
    rmSync(temporaryDirectory, { force: true, recursive: true });
  }
});

test("operator guide lists the Issuer lock-function exceptions and next-deployment passwords", () => {
  const serviceInventory = guide.split("## Runtime boundary")[0];
  assert.match(serviceInventory, /virki_security\.lock_oidc_interaction_connection\(text\)/u);
  assert.match(serviceInventory, /virki_security\.lock_oidc_authorization\(text, text\)/u);
  assert.match(serviceInventory, /No other routine execution is granted to the dedicated service roles/iu);

  const ownerTransition = guide.split("## Owner-controlled transition")[1]?.split("## Disposable evidence")[0] ?? "";
  assert.match(ownerTransition,
    /next owner-authorized production deployment requires three new independent 64-hex passwords[\s\S]{0,180}virki_hub[\s\S]{0,80}virki_issuer[\s\S]{0,80}virki_session_cleanup/iu);
  assert.match(ownerTransition, /protected operator secret store/u);
});
