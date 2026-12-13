import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const MAX_TEXT_FILE_BYTES = 1024 * 1024;
const scannerPath = fileURLToPath(new URL("./secret-scan.mjs", import.meta.url));

test("secret scan fails closed on oversized NUL-free text without printing its contents", () => {
  const repository = mkdtempSync(path.join(tmpdir(), "virki-secret-scan-"));
  const credentialField = ["pass", "word"].join("") + "=";
  const syntheticValue = ["local", "fixture", "value", "0123456789abcdef"].join("-");

  try {
    execFileSync("git", ["init", "--quiet"], { cwd: repository });
    const prefix = Buffer.from(`${credentialField}${syntheticValue}\n`, "utf8");
    const content = Buffer.concat([prefix, Buffer.alloc(MAX_TEXT_FILE_BYTES + 1 - prefix.length, 0x61)]);
    writeFileSync(path.join(repository, "large-source.txt"), content);
    execFileSync("git", ["add", "large-source.txt"], { cwd: repository });

    const result = spawnSync(process.execPath, [scannerPath], { cwd: repository, encoding: "utf8" });
    assert.equal(result.status, 1);
    assert.match(result.stderr, /large-source\.txt:1 oversized-text-file/u);
    assert.equal(`${result.stdout}${result.stderr}`.includes(syntheticValue), false);
  } finally {
    rmSync(repository, { recursive: true, force: true });
  }
});

test("exact-revision secret scan blocks credential paths and secret assignments without printing values", () => {
  const repository = mkdtempSync(path.join(tmpdir(), "virki-secret-revision-"));
  const value = ["test-fixture", "0123456789abcdef", "fedcba9876543210"].join("-");

  try {
    execFileSync("git", ["init", "--quiet"], { cwd: repository });
    writeFileSync(path.join(repository, "settings.json"), JSON.stringify({ access_token: value }));
    for (const [filePath, content] of [
      [".aws/credentials", "fixture only\n"],
      [".npmrc", "fixture only\n"],
      ["operations/.ghcr-read-token", "fixture only\n"],
      [".production.operator.json", "{}\n"],
      ["secrets/id_ed25519", "fixture only\n"],
      ["keys/signing.pem.gz", "fixture only\n"],
      ["keys/signing.pem.gz.gz", "fixture only\n"],
      ["keys/id_ed25519.gz", "fixture only\n"],
      ["keys/id_ed25519.gz.gz", "fixture only\n"],
      ["logs/app.log.1.gz", "fixture only\n"],
      ["database/prod.sqlite-journal", "fixture only\n"],
      ["backup/prod-20261003", "fixture only\n"],
      ["certs/private.der", Buffer.from([0x30, 0x00, 0x2a])],
      ["opaque.bin", Buffer.concat([Buffer.from([0xff, 0x00]), Buffer.from(JSON.stringify({ access_token: value }), "ascii")])],
      ["opaque-utf16le.bin", Buffer.from(JSON.stringify({ client_secret: value }), "utf16le")],
      ["opaque-utf16be.bin", Buffer.from(JSON.stringify({ client_secret: value }), "utf16le").swap16()],
    ]) {
      const absolutePath = path.join(repository, filePath);
      mkdirSync(path.dirname(absolutePath), { recursive: true });
      writeFileSync(absolutePath, content);
    }
    execFileSync("git", ["-c", "core.autocrlf=false", "add", "."], { cwd: repository });
    execFileSync("git", ["-c", "user.name=Secret Scan Test", "-c", "user.email=secret-scan@example.invalid", "commit", "--quiet", "-m", "fixture"], { cwd: repository });
    const revision = execFileSync("git", ["rev-parse", "HEAD"], { cwd: repository, encoding: "utf8" }).trim();

    const result = spawnSync(process.execPath, [scannerPath, "--revision", revision], { cwd: repository, encoding: "utf8" });
    assert.equal(result.status, 1);
    assert.match(result.stderr, /settings\.json:\d+ generic-secret-assignment/u);
    assert.match(result.stderr, /\.aws\/credentials:1 aws-credentials/u);
    assert.match(result.stderr, /\.npmrc:1 sensitive-operator-file/u);
    assert.match(result.stderr, /operations\/\.ghcr-read-token:1 sensitive-operator-file/u);
    assert.match(result.stderr, /\.production\.operator\.json:1 sensitive-operator-file/u);
    assert.match(result.stderr, /secrets\/id_ed25519:1 private-key-file/u);
    assert.match(result.stderr, /keys\/signing\.pem\.gz:1 private-key-file/u);
    assert.match(result.stderr, /keys\/signing\.pem\.gz\.gz:1 private-key-file/u);
    assert.match(result.stderr, /keys\/id_ed25519\.gz:1 private-key-file/u);
    assert.match(result.stderr, /keys\/id_ed25519\.gz\.gz:1 private-key-file/u);
    assert.match(result.stderr, /logs\/app\.log\.1\.gz:1 application-log/u);
    assert.match(result.stderr, /database\/prod\.sqlite-journal:1 database-dump/u);
    assert.match(result.stderr, /backup\/prod-20261003:1 sensitive-export-directory/u);
    assert.match(result.stderr, /certs\/private\.der:1 private-key-file/u);
    assert.match(result.stderr, /opaque\.bin:1 generic-secret-assignment/u);
    assert.match(result.stderr, /opaque-utf16le\.bin:1 generic-secret-assignment/u);
    assert.match(result.stderr, /opaque-utf16be\.bin:1 generic-secret-assignment/u);
    assert.equal(`${result.stdout}${result.stderr}`.includes(value), false);
  } finally {
    rmSync(repository, { recursive: true, force: true });
  }
});

test("exact-revision secret scan accepts safe tracked files and migration SQL", () => {
  const repository = mkdtempSync(path.join(tmpdir(), "virki-secret-revision-safe-"));

  try {
    execFileSync("git", ["init", "--quiet"], { cwd: repository });
    writeFileSync(path.join(repository, "README.md"), "Safe source fixture. Reference .npmrc and .ghcr-read-token by name.\n");
    writeFileSync(path.join(repository, "example.npmrc"), "registry=https://registry.npmjs.org/\n");
    const backupSentinelPath = path.join(repository, "infra", "backups", ".gitkeep");
    mkdirSync(path.dirname(backupSentinelPath), { recursive: true });
    writeFileSync(backupSentinelPath, "");
    const migrationPath = path.join(repository, "packages", "database", "prisma", "migrations", "20261001000000_fixture", "migration.sql");
    mkdirSync(path.dirname(migrationPath), { recursive: true });
    writeFileSync(migrationPath, "CREATE TABLE fixture (id TEXT PRIMARY KEY);\n");
    execFileSync("git", ["-c", "core.autocrlf=false", "add", "."], { cwd: repository });
    execFileSync("git", ["-c", "user.name=Secret Scan Test", "-c", "user.email=secret-scan@example.invalid", "commit", "--quiet", "-m", "fixture"], { cwd: repository });
    const revision = execFileSync("git", ["rev-parse", "HEAD"], { cwd: repository, encoding: "utf8" }).trim();

    const result = spawnSync(process.execPath, [scannerPath, "--revision", revision], { cwd: repository, encoding: "utf8" });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /Secret scan passed/u);
  } finally {
    rmSync(repository, { recursive: true, force: true });
  }
});

test("secret scan catches synthetic fine-grained GitHub PATs in worktree and exact revision", () => {
  const repository = mkdtempSync(path.join(tmpdir(), "virki-secret-github-pat-"));
  const prefix = ["github", "pat"].join("_") + "_";
  const syntheticPat = `${prefix}${"A1_b2".repeat(10)}`;

  try {
    execFileSync("git", ["init", "--quiet"], { cwd: repository });
    writeFileSync(path.join(repository, "config.txt"), `Synthetic format example ${syntheticPat}\n`);
    writeFileSync(path.join(repository, "README.md"), `Format reference: ${prefix}...\n`);
    execFileSync("git", ["add", "."], { cwd: repository });

    const worktreeResult = spawnSync(process.execPath, [scannerPath], { cwd: repository, encoding: "utf8" });
    assert.equal(worktreeResult.status, 1);
    assert.match(worktreeResult.stderr, /config\.txt:1 github-token/u);
    assert.doesNotMatch(worktreeResult.stderr, /README\.md:/u);
    assert.equal(`${worktreeResult.stdout}${worktreeResult.stderr}`.includes(syntheticPat), false);

    execFileSync("git", ["-c", "user.name=Secret Scan Test", "-c", "user.email=secret-scan@example.invalid", "commit", "--quiet", "-m", "synthetic fixture"], { cwd: repository });
    const revision = execFileSync("git", ["rev-parse", "HEAD"], { cwd: repository, encoding: "utf8" }).trim();
    const revisionResult = spawnSync(process.execPath, [scannerPath, "--revision", revision], { cwd: repository, encoding: "utf8" });
    assert.equal(revisionResult.status, 1);
    assert.match(revisionResult.stderr, /config\.txt:1 github-token/u);
    assert.doesNotMatch(revisionResult.stderr, /README\.md:/u);
    assert.equal(`${revisionResult.stdout}${revisionResult.stderr}`.includes(syntheticPat), false);
  } finally {
    rmSync(repository, { recursive: true, force: true });
  }
});


test("scanner covers prefixed keys in tracked formats and every credential URL on a line", () => {
  const repository = mkdtempSync(path.join(tmpdir(), "virki-secret-names-"));
  const value = ["synthetic", "scanner", "fixture", "0123456789abcdef"].join("-");
  try {
    execFileSync("git", ["init", "--quiet"], { cwd: repository });
    for (const [file, content] of [
      ["config.json", JSON.stringify({ PROD_API_KEY: value, VIRKI_HASH_SECRET: value })],
      ["settings.yml", `VIRKI_SIGNING_KEY: ${value}`],
      ["settings.toml", `encryption_key = "${value}"`],
      ["settings.ts", `export const PROD_API_KEY = "${value}";`],
      ["urls.md", `postgresql://test:placeholder@localhost/a postgresql://test:${value}@localhost/b`],
    ]) writeFileSync(path.join(repository, file), content);
    writeFileSync(path.join(repository, "safe.ts"), 'const PROD_API_KEY = process.env.PROD_API_KEY;\n');
    writeFileSync(path.join(repository, ".env.example"), 'POSTGRES_PASSWORD=change-me-in-your-local-env\nPROD_API_KEY=replace-with-local-secret\n');
    execFileSync("git", ["add", "."], { cwd: repository });
    const result = spawnSync(process.execPath, [scannerPath], { cwd: repository, encoding: "utf8" });
    assert.equal(result.status, 1);
    for (const file of ["config.json", "settings.yml", "settings.toml", "settings.ts", "urls.md"]) assert.ok(result.stderr.includes(`${file}:1`), file);
    assert.equal(result.stderr.includes(value), false);
    assert.equal(result.stderr.includes("safe.ts:"), false);
    assert.equal(result.stderr.includes(".env.example:"), false);
  } finally { rmSync(repository, { recursive: true, force: true }); }
});

test("scanner blocks template-literal and multiline credentials plus private JWKs without printing values", () => {
  const repository = mkdtempSync(path.join(tmpdir(), "virki-secret-modern-formats-"));
  const templateValue = ["synthetic", "template", "credential", "0123456789abcdef"].join("-");
  const multilineValue = ["synthetic", "multiline", "credential", "0123456789abcdef"].join("-");
  const jwkValue = ["synthetic", "jwk", "private", "0123456789abcdef"].join("-");

  try {
    execFileSync("git", ["init", "--quiet"], { cwd: repository });
    writeFileSync(path.join(repository, "settings.ts"), `export const APP_SECRET = \`${templateValue}\`;\nconst apiKey =\n  "${multilineValue}";\n`);
    writeFileSync(path.join(repository, "private-jwk.json"), JSON.stringify({
      kty: "EC",
      crv: "P-256",
      x: "public-coordinate-fixture",
      y: "public-coordinate-fixture",
      d: jwkValue
    }));
    writeFileSync(path.join(repository, "public-jwk.json"), JSON.stringify({
      kty: "EC",
      crv: "P-256",
      x: "public-coordinate-fixture",
      y: "public-coordinate-fixture"
    }));
    execFileSync("git", ["add", "."], { cwd: repository });

    const result = spawnSync(process.execPath, [scannerPath], { cwd: repository, encoding: "utf8" });
    assert.equal(result.status, 1);
    assert.match(result.stderr, /settings\.ts:1 application-key-assignment/u);
    assert.match(result.stderr, /settings\.ts:2 (?:generic-secret-assignment|multiline-secret-assignment)/u);
    assert.match(result.stderr, /private-jwk\.json:1 private-jwk/u);
    assert.doesNotMatch(result.stderr, /public-jwk\.json:/u);
    for (const value of [templateValue, multilineValue, jwkValue]) {
      assert.equal(`${result.stdout}${result.stderr}`.includes(value), false);
    }
  } finally {
    rmSync(repository, { recursive: true, force: true });
  }
});

test("introduced-history scan catches a synthetic secret removed before the PR head without printing it", () => {
  const repository = mkdtempSync(path.join(tmpdir(), "virki-secret-history-"));
  const fixtureSecret = ["synthetic", "history", "secret", "0123456789abcdef"].join("-");

  try {
    execFileSync("git", ["init", "--quiet"], { cwd: repository });
    writeFileSync(path.join(repository, "safe.txt"), "Safe base fixture.\n");
    execFileSync("git", ["-c", "core.autocrlf=false", "add", "."], { cwd: repository });
    execFileSync("git", ["-c", "user.name=Secret Scan Test", "-c", "user.email=secret-scan@example.invalid", "commit", "--quiet", "-m", "base"], { cwd: repository });
    const base = execFileSync("git", ["rev-parse", "HEAD"], { cwd: repository, encoding: "utf8" }).trim();

    writeFileSync(path.join(repository, "temporary.txt"), `api_key=${fixtureSecret}\n`);
    execFileSync("git", ["-c", "core.autocrlf=false", "add", "."], { cwd: repository });
    execFileSync("git", ["-c", "user.name=Secret Scan Test", "-c", "user.email=secret-scan@example.invalid", "commit", "--quiet", "-m", "synthetic secret added"], { cwd: repository });
    execFileSync("git", ["rm", "--quiet", "temporary.txt"], { cwd: repository });
    execFileSync("git", ["-c", "user.name=Secret Scan Test", "-c", "user.email=secret-scan@example.invalid", "commit", "--quiet", "-m", "synthetic secret removed"], { cwd: repository });
    const head = execFileSync("git", ["rev-parse", "HEAD"], { cwd: repository, encoding: "utf8" }).trim();

    const historyResult = spawnSync(process.execPath, [scannerPath, "--introduced-range", `${base}..${head}`], { cwd: repository, encoding: "utf8" });
    assert.equal(historyResult.status, 1);
    assert.match(historyResult.stderr, /temporary\.txt:1 (?:generic-secret-assignment|application-key-assignment)/u);
    assert.equal(`${historyResult.stdout}${historyResult.stderr}`.includes(fixtureSecret), false);

    const headResult = spawnSync(process.execPath, [scannerPath, "--revision", head], { cwd: repository, encoding: "utf8" });
    assert.equal(headResult.status, 0, headResult.stderr);
    assert.match(headResult.stdout, /Secret scan passed/u);

    const worktreeResult = spawnSync(process.execPath, [scannerPath], { cwd: repository, encoding: "utf8" });
    assert.equal(worktreeResult.status, 0, worktreeResult.stderr);
    assert.match(worktreeResult.stdout, /Secret scan passed/u);
  } finally {
    rmSync(repository, { recursive: true, force: true });
  }
});

test("introduced-history scan allows the known passkey test fixture only as an exact placeholder", () => {
  const repository = mkdtempSync(path.join(tmpdir(), "virki-secret-history-fixture-"));

  try {
    execFileSync("git", ["init", "--quiet"], { cwd: repository });
    writeFileSync(path.join(repository, "safe.txt"), "Safe base fixture.\n");
    execFileSync("git", ["-c", "core.autocrlf=false", "add", "."], { cwd: repository });
    execFileSync("git", ["-c", "user.name=Secret Scan Test", "-c", "user.email=secret-scan@example.invalid", "commit", "--quiet", "-m", "base"], { cwd: repository });
    const base = execFileSync("git", ["rev-parse", "HEAD"], { cwd: repository, encoding: "utf8" }).trim();

    writeFileSync(path.join(repository, "passkeys.test.ts"), 'const password = "valid-passkey-lookup-password";\n');
    execFileSync("git", ["-c", "core.autocrlf=false", "add", "."], { cwd: repository });
    execFileSync("git", ["-c", "user.name=Secret Scan Test", "-c", "user.email=secret-scan@example.invalid", "commit", "--quiet", "-m", "known test placeholder"], { cwd: repository });
    const placeholderHead = execFileSync("git", ["rev-parse", "HEAD"], { cwd: repository, encoding: "utf8" }).trim();
    const placeholderResult = spawnSync(process.execPath, [scannerPath, "--introduced-range", `${base}..${placeholderHead}`], { cwd: repository, encoding: "utf8" });
    assert.equal(placeholderResult.status, 0, placeholderResult.stderr);

    const extendedValue = ["valid-passkey-lookup-password", "extended"].join("-");
    writeFileSync(path.join(repository, "passkeys.test.ts"), `const password = "${extendedValue}";\n`);
    execFileSync("git", ["-c", "core.autocrlf=false", "add", "."], { cwd: repository });
    execFileSync("git", ["-c", "user.name=Secret Scan Test", "-c", "user.email=secret-scan@example.invalid", "commit", "--quiet", "-m", "extended password value"], { cwd: repository });
    const extendedHead = execFileSync("git", ["rev-parse", "HEAD"], { cwd: repository, encoding: "utf8" }).trim();
    const extendedResult = spawnSync(process.execPath, [scannerPath, "--introduced-range", `${base}..${extendedHead}`], { cwd: repository, encoding: "utf8" });
    assert.equal(extendedResult.status, 1);
    assert.match(extendedResult.stderr, /passkeys\.test\.ts:1 generic-secret-assignment/u);
    assert.doesNotMatch(`${extendedResult.stdout}${extendedResult.stderr}`, /valid-passkey-lookup-password/u);
  } finally {
    rmSync(repository, { recursive: true, force: true });
  }
});

test("introduced-history scan allows only the two published synthetic database fixtures", () => {
  const repository = mkdtempSync(path.join(tmpdir(), "virki-secret-history-db-fixture-"));
  const databaseScheme = ["postgresql:", "/", "/"].join("");
  const repeatedPassword = '${"c".repeat(64)}';
  const fixtureLines = (host = "database") => [
    "  const runtimeDatabaseUrl = `" + databaseScheme + "virki_runtime:" + repeatedPassword + "@" + host + ":5432/virki_validation`;",
    "  const goodUrl = `" + databaseScheme + "virki_migrator:" + repeatedPassword + "@" + host + ":5432/virki_validation?schema=public`;"
  ].join("\n") + "\n";

  try {
    execFileSync("git", ["init", "--quiet"], { cwd: repository });
    writeFileSync(path.join(repository, "safe.txt"), "Safe base fixture.\n");
    execFileSync("git", ["-c", "core.autocrlf=false", "add", "."], { cwd: repository });
    execFileSync("git", ["-c", "user.name=Secret Scan Test", "-c", "user.email=secret-scan@example.invalid", "commit", "--quiet", "-m", "base"], { cwd: repository });
    const base = execFileSync("git", ["rev-parse", "HEAD"], { cwd: repository, encoding: "utf8" }).trim();

    const fixturePath = path.join(repository, "scripts", "disposable-docker-session.test.mjs");
    mkdirSync(path.dirname(fixturePath), { recursive: true });
    writeFileSync(fixturePath, fixtureLines());
    execFileSync("git", ["-c", "core.autocrlf=false", "add", "."], { cwd: repository });
    execFileSync("git", ["-c", "user.name=Secret Scan Test", "-c", "user.email=secret-scan@example.invalid", "commit", "--quiet", "-m", "published synthetic fixtures"], { cwd: repository });
    let head = execFileSync("git", ["rev-parse", "HEAD"], { cwd: repository, encoding: "utf8" }).trim();
    let result = spawnSync(process.execPath, [scannerPath, "--introduced-range", `${base}..${head}`], { cwd: repository, encoding: "utf8" });
    assert.equal(result.status, 0, result.stderr);

    writeFileSync(path.join(repository, "other-fixture.mjs"), fixtureLines());
    execFileSync("git", ["-c", "core.autocrlf=false", "add", "."], { cwd: repository });
    execFileSync("git", ["-c", "user.name=Secret Scan Test", "-c", "user.email=secret-scan@example.invalid", "commit", "--quiet", "-m", "duplicate fixtures elsewhere"], { cwd: repository });
    head = execFileSync("git", ["rev-parse", "HEAD"], { cwd: repository, encoding: "utf8" }).trim();
    result = spawnSync(process.execPath, [scannerPath, "--introduced-range", `${base}..${head}`], { cwd: repository, encoding: "utf8" });
    assert.equal(result.status, 1);
    assert.match(result.stderr, /other-fixture\.mjs:1 database-url-with-password/u);

    writeFileSync(fixturePath, fixtureLines("other-database"));
    execFileSync("git", ["-c", "core.autocrlf=false", "add", "."], { cwd: repository });
    execFileSync("git", ["-c", "user.name=Secret Scan Test", "-c", "user.email=secret-scan@example.invalid", "commit", "--quiet", "-m", "alter fixture host"], { cwd: repository });
    head = execFileSync("git", ["rev-parse", "HEAD"], { cwd: repository, encoding: "utf8" }).trim();
    result = spawnSync(process.execPath, [scannerPath, "--introduced-range", `${base}..${head}`], { cwd: repository, encoding: "utf8" });
    assert.equal(result.status, 1);
    assert.match(result.stderr, /scripts\/disposable-docker-session\.test\.mjs:1 database-url-with-password/u);
    assert.doesNotMatch(`${result.stdout}${result.stderr}`, /c{24,}/u);
  } finally {
    rmSync(repository, { recursive: true, force: true });
  }
});
