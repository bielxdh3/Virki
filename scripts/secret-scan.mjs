import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";

const MAX_TEXT_FILE_BYTES = 1024 * 1024;
const MAX_GIT_BLOB_BYTES = 64 * 1024 * 1024;
const revisionArguments = process.argv.slice(2);
let revision = null;
let introducedRange = null;

if (revisionArguments.length > 0) {
  const revisionMode = revisionArguments.length === 2 && revisionArguments[0] === "--revision" && /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/iu.test(revisionArguments[1]);
  const historyMode = revisionArguments.length === 2 && revisionArguments[0] === "--introduced-range" && /^([a-f0-9]{40}|[a-f0-9]{64})\.\.([a-f0-9]{40}|[a-f0-9]{64})$/iu.test(revisionArguments[1]);
  if (!revisionMode && !historyMode) {
    console.error("Secret scan failed: invalid arguments.");
    process.exit(2);
  }
  if (revisionMode) revision = revisionArguments[1];
  else introducedRange = revisionArguments[1].split("..");
}

const gitEnvironment = { ...process.env, GIT_NO_REPLACE_OBJECTS: "1" };
const sensitiveDirectorySegments = new Set(["backup", "backups", "dumps", "gmail", "takeout", "google takeout", "attachments", "secrets"]);
// These are reviewed read-only verification queries, not database exports.
// Their contents still go through all secret-content checks below.
const verificationSqlFiles = new Set([
  "scripts/staging-local-hba-peer.sql",
  "scripts/staging-remote-hba-active.sql",
  "scripts/staging-remote-hba-rules.sql"
]);

const forbiddenPathRules = [
  {
    id: "sensitive-export-directory",
    test: (filePath) => filePath !== "infra/backups/.gitkeep" && filePath.split("/").some((segment) => sensitiveDirectorySegments.has(segment))
  },
  {
    id: "env-file",
    test: (filePath) => {
      const name = path.posix.basename(filePath);
      return name !== ".env.example" && (name === ".env" || name.startsWith(".env."));
    }
  },
  {
    id: "sensitive-operator-file",
    test: (filePath) => [".npmrc", ".ghcr-read-token", ".production.operator.json"].includes(path.posix.basename(filePath))
  },
  {
    id: "cloudflare-credentials-json",
    test: (filePath) => filePath.startsWith("infra/cloudflare/") && filePath.endsWith(".json")
  },
  {
    id: "aws-credentials",
    test: (filePath) => /(?:^|\/)\.aws\/(?:credentials|config)$/u.test(filePath)
  },
  {
    id: "database-dump",
    test: (filePath) =>
      /\.(?:bak|backup|db|dump|sqlite|sqlite3|sql)(?:\.(?:gz|gzip|bz2|xz|zst|lz4)|-(?:wal|shm|journal))?$/u.test(filePath) &&
      !/^packages\/database\/prisma\/migrations\/[^/]+\/migration\.sql$/i.test(filePath) &&
      !verificationSqlFiles.has(filePath)
  },
  {
    id: "application-log",
    test: (filePath) => /\.log(?:\.\d+)?(?:\.(?:gz|gzip|bz2|xz|zst|lz4))?$/u.test(filePath)
  },
  {
    id: "google-takeout-export",
    test: (filePath) => /(?:^|\/)(?:google[-_ ]?takeout|takeout)(?:\/|[-_.])/i.test(filePath)
  },
  {
    id: "gmail-export-or-attachment",
    test: (filePath) => /(?:^|\/)(?:gmail|mail-attachments?|attachments?)\//i.test(filePath)
  },
  {
    id: "private-key-file",
    test: (filePath) => /(?:^|\/)(?:id_(?:rsa|dsa|ecdsa|ed25519)(?:\.(?:gz|gzip|bz2|xz|zst|lz4))*|.*\.(?:pem|key|p12|pfx|der|jks|keystore)(?:\.(?:gz|gzip|bz2|xz|zst|lz4))*)$/iu.test(filePath)
  }
];

const contentRules = [
  {
    id: "private-key-block",
    pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----/
  },
  {
    id: "jwt",
    pattern: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/
  },
  {
    id: "aws-access-key",
    pattern: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/
  },
  {
    id: "google-api-key",
    pattern: /\bAIza[0-9A-Za-z_-]{35}\b/
  },
  {
    id: "github-token",
    pattern: /\b(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{36,}\b/
  },
  {
    id: "slack-token",
    pattern: /\bxox[baprs]-[A-Za-z0-9-]{20,}\b/
  },
  {
    id: "stripe-secret-key",
    pattern: /\bsk_(?:live|test)_[A-Za-z0-9]{20,}\b/
  },
  {
    id: "cloudflare-token-assignment",
    pattern:
      /\b(?:CLOUDFLARE_TUNNEL_TOKEN|TUNNEL_TOKEN|CF_API_TOKEN|CLOUDFLARE_API_TOKEN)\b\s*[:=]\s*["']?(?!$|<|replace|placeholder)[A-Za-z0-9._-]{20,}/i
  },
  {
    id: "generic-secret-assignment",
    pattern:
      /\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password|secret|token)\b["']?\s*[:=]\s*["'\x60]?(?!$|<|false|local-validation-only|owner@example\.invalid|placeholder|replace|valid-passkey-lookup-password(?=["'\x60]))[A-Za-z0-9_./+=-]{24,}/i
  }
];

const applicationKeyPattern = /\b(?:[a-z][a-z0-9]*[_-])*(?:(?:api|signing|encryption|private)[_-]?key|secret)\b["']?\s*[:=]\s*(["'\x60]?)([A-Za-z0-9_./+=-]{24,})/gi;
const multilineSecretAssignmentPattern = /\b(?:[a-z][a-z0-9]*[_-])*(?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password|secret|token)\b["']?\s*[:=]\s*\r?\n\s*["'\x60]([A-Za-z0-9_./+=-]{24,})/giu;
const databaseUrlPattern =
  /\b(?:(?:postgres(?:ql)?)|mysql|mongodb(?:\+srv)?):\/\/([^:\s/]+):([^@\s]+)@/gi;
const allowedPlaceholderValues = new Set([
  "local-validation-only",
  "synthetic-private-key-material",
  "placeholder",
  "replace",
  "replace-with-local-secret",
  "change-me-in-your-local-env"
]);
const publishedSyntheticDatabaseFixtureLines = new Set([
  ["  const runtimeDatabaseUrl = `postgresql:", "/", "/virki_runtime:", '${"c".repeat(64)}', "@database:5432/virki_validation`;"].join(""),
  ["  const goodUrl = `postgresql:", "/", "/virki_migrator:", '${"c".repeat(64)}', "@database:5432/virki_validation?schema=public`;"].join("")
]);

const findings = [];

const files = revision ? getRevisionFiles(revision) : introducedRange ? getIntroducedFiles(...introducedRange) : getRepositoryFiles();
for (const { filePath, objectId } of files) {
  scanFilePath(filePath);
  scanFileContents(filePath, objectId);
}

if (findings.length > 0) {
  console.error("Secret scan failed. Potential secret material was found:");

  for (const finding of findings) {
    console.error(`- ${finding.file}:${finding.line ?? 1} ${finding.rule}`);
  }

  console.error("No secret values were printed. Remove the file/value or replace it with a safe placeholder.");
  process.exit(1);
}

console.log("Secret scan passed.");

function getRepositoryFiles() {
  const output = execFileSync("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard"], {
    encoding: "buffer"
  });

  return output
    .toString("utf8")
    .split("\0")
    .filter(Boolean)
    .map((filePath) => ({ filePath: filePath.replaceAll("\\", "/"), objectId: null }));
}

function getRevisionFiles(sourceRevision) {
  const output = execFileSync("git", ["ls-tree", "-r", "-z", "--full-tree", sourceRevision], {
    encoding: "buffer",
    env: gitEnvironment
  });

  return output
    .toString("utf8")
    .split("\0")
    .filter(Boolean)
    .map((record) => {
      const separator = record.indexOf("\t");
      if (separator < 0) throw new Error("Invalid Git tree entry.");
      const [mode, type, objectId] = record.slice(0, separator).split(" ");
      if (type !== "blob" || !/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/iu.test(objectId ?? "")) return null;
      if (mode !== "100644" && mode !== "100755" && mode !== "120000") return null;
      return { filePath: record.slice(separator + 1).replaceAll("\\", "/"), objectId };
    })
    .filter((entry) => entry !== null);
}

function getIntroducedFiles(baseRevision, headRevision) {
  const commonAncestor = execFileSync("git", ["merge-base", baseRevision, headRevision], {
    encoding: "utf8",
    env: gitEnvironment
  }).trim();
  const commits = execFileSync("git", ["rev-list", "--reverse", "--topo-order", `${commonAncestor}..${headRevision}`], {
    encoding: "utf8",
    env: gitEnvironment
  }).trim().split(/\r?\n/u).filter(Boolean);
  const filesByPathAndObject = new Map();

  for (const commit of commits) {
    const output = execFileSync("git", ["diff-tree", "--root", "--no-commit-id", "--raw", "--no-renames", "--no-abbrev", "-r", "-m", "-z", commit], {
      encoding: "buffer",
      env: gitEnvironment
    });
    const records = output.toString("utf8").split("\0");

    for (let index = 0; index < records.length - 1;) {
      const header = records[index++];
      const filePath = records[index++].replaceAll("\\", "/");
      const match = /^:(\d{6}) (\d{6}) ([a-f0-9]{40}|[a-f0-9]{64}) ([a-f0-9]{40}|[a-f0-9]{64}) [A-Z][0-9]*$/iu.exec(header);
      if (!match) throw new Error("Invalid Git diff-tree entry.");
      if (!["100644", "100755", "120000"].includes(match[2])) continue;

      const objectId = match[4];
      if (objectId === "0".repeat(objectId.length)) continue;
      filesByPathAndObject.set(`${filePath}\0${objectId}`, { filePath, objectId });
    }
  }

  return [...filesByPathAndObject.values()];
}

function scanFilePath(filePath) {
  const normalizedPath = filePath.replaceAll("\\", "/").toLowerCase();
  for (const rule of forbiddenPathRules) {
    if (rule.test(normalizedPath)) {
      findings.push({
        file: filePath,
        rule: rule.id
      });
    }
  }
}

function scanFileContents(filePath, objectId) {
  let buffer;

  try {
    if (objectId) {
      buffer = execFileSync("git", ["cat-file", "blob", objectId], {
        encoding: "buffer",
        env: gitEnvironment,
        maxBuffer: MAX_GIT_BLOB_BYTES
      });
    } else {
      if (!existsSync(filePath)) return;
      buffer = readFileSync(filePath);
    }
  } catch {
    findings.push({
      file: filePath,
      rule: "unreadable-tracked-file"
    });
    return;
  }

  if (buffer.includes(0)) {
    let binaryText = buffer.toString("latin1");
    // NUL-delimited ASCII runs preserve UTF-16LE/BE text for the ordinary secret patterns.
    // eslint-disable-next-line no-control-regex -- binary NUL bytes must be collapsed before content scanning.
    binaryText = binaryText.replace(/([\x20-\x7e])\x00|\x00(?=[\x20-\x7e])/gu, "$1");
    // eslint-disable-next-line no-control-regex -- remaining binary control bytes separate unrelated text runs.
    binaryText = binaryText.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/gu, "\n");
    scanLine(filePath, 1, binaryText);
    return;
  }
  if (buffer.length > MAX_TEXT_FILE_BYTES) {
    findings.push({
      file: filePath,
      rule: "oversized-text-file"
    });
    return;
  }

  const text = buffer.toString("utf8");
  const lines = text.split(/\r?\n/);

  for (const [index, line] of lines.entries()) {
    scanLine(filePath, index + 1, line);
  }
  scanMultilineSecretAssignments(filePath, text);
  scanPrivateJwk(filePath, text);
}

function scanMultilineSecretAssignments(filePath, text) {
  for (const match of text.matchAll(multilineSecretAssignmentPattern)) {
    if (isAllowedPlaceholder(match[1])) continue;
    findings.push({
      file: filePath,
      line: text.slice(0, match.index).split(/\r?\n/u).length,
      rule: "multiline-secret-assignment"
    });
  }
}

function scanPrivateJwk(filePath, text) {
  let document;
  try {
    document = JSON.parse(text);
  } catch {
    return;
  }

  let hasPrivateKey = false;
  const visit = (value) => {
    if (hasPrivateKey || value === null || typeof value !== "object") return;
    if (Array.isArray(value)) {
      for (const entry of value) visit(entry);
      return;
    }
    const privateMember = value.kty === "oct" ? value.k : value.d;
    if (["RSA", "EC", "OKP", "oct"].includes(value.kty) && typeof privateMember === "string" && privateMember.length > 0 && !isAllowedPlaceholder(privateMember)) {
      hasPrivateKey = true;
      return;
    }
    for (const entry of Object.values(value)) visit(entry);
  };
  visit(document);
  if (hasPrivateKey) findings.push({ file: filePath, line: 1, rule: "private-jwk" });
}

function scanLine(filePath, lineNumber, line) {
  for (const rule of contentRules) {
    if (rule.pattern.test(line)) {
      findings.push({
        file: filePath,
        line: lineNumber,
        rule: rule.id
      });
    }
  }

  for (const match of line.matchAll(applicationKeyPattern)) {
    // Source identifiers and environment references are code; only literals are credential assignments there.
    if (/\.(?:[cm]?[jt]sx?)$/iu.test(filePath) && !match[1]) continue;
    if (isAllowedPlaceholder(match[2])) continue;
    findings.push({ file: filePath, line: lineNumber, rule: "application-key-assignment" });
  }

  const databaseUrlMatches = [...line.matchAll(databaseUrlPattern)];

  if (databaseUrlMatches.some((match) => !isAllowedPlaceholder(match[2])) && !isAllowedPublishedSyntheticDatabaseFixture(filePath, line)) {
    findings.push({
      file: filePath,
      line: lineNumber,
      rule: "database-url-with-password"
    });
  }
}

function isAllowedPublishedSyntheticDatabaseFixture(filePath, line) {
  return filePath.replaceAll("\\", "/") === "scripts/disposable-docker-session.test.mjs" &&
    publishedSyntheticDatabaseFixtureLines.has(line);
}

function isAllowedPlaceholder(value) {
  const normalized = value.trim().toLowerCase();
  return allowedPlaceholderValues.has(normalized) || normalized.startsWith("replace-") || /^\$(?:[a-z_][a-z\d_]*|\{[a-z_][a-z\d_]*\})$/iu.test(value.trim());
}
