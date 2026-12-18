import { createHash, randomBytes } from "node:crypto";
import { closeSync, constants, fstatSync, lstatSync, mkdtempSync, openSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { CANONICAL_OWNER, CANONICAL_REPOSITORY } from "./lib/repository-identity.mjs";
import {
  inspectProductionSource,
  ProductionRevisionError,
  processExitCodeForCommandStatus,
  runCommand,
} from "./lib/production-revision.mjs";
import { verifyExactShaCi } from "./lib/production-ci.mjs";
import { SSH_OPTIONS, runProductionPreflight } from "./production-preflight.mjs";
import { readProductionConfig, isValidProductionConfig } from "./lib/production-config.mjs";
import { verifyImageProvenance } from "./lib/production-image-provenance.mjs";
import { downloadGhcrEvidence } from "./lib/ghcr-evidence.mjs";
import { parseApprovedProductionPointer } from "./production-approval-agent.mjs";
import {
  addCleanupDiagnostic,
  createDeployDiagnostic,
  formatDeployFailure,
  stripDeployProtocolMarkers,
} from "./lib/production-diagnostics.mjs";

const repositoryRoot = path.resolve(fileURLToPath(new URL("..", import.meta.url)));
const serverScriptPath = "scripts/production-server.sh";
const secretScannerRelativePath = "scripts/secret-scan.mjs";
const backupDirectorySentinel = "infra/backups/.gitkeep";
// Reviewed read-only HBA probes, not database exports. Bind the exact Git blob
// contents as well as the path; a changed query must be reviewed and re-pinned.
const reviewedVerificationSql = new Map([
  ["scripts/staging-local-hba-peer.sql", "dfa87f453f52131bf4fc3a60f36e658ee4541eb96b39dac13ea39960f158aa89"],
  ["scripts/staging-remote-hba-active.sql", "9e623c50ee144ce9d93fd28759b03938108302e949819985b5393ed0593282b0"],
  ["scripts/staging-remote-hba-rules.sql", "81c18dbb35e3a60f2319c28b2ede9101ee4a9831251008e53170af709883c123"],
]);
const reservedArchiveSegments = new Set([
  ".env",
  ".ghcr-read-token",
  ".production.operator.json",
  ".virki-release",
  ".virki-production-host",
  ".npmrc",
  ".dev.vars",
  "backups",
  "backup",
  "dumps",
  "releases",
  "current",
  "google takeout",
  "takeout",
  "gmail",
  "attachments",
  "secrets",
]);
const sensitiveArchiveExtensions = new Set([
  "pem", "key", "p12", "pfx", "der", "jks", "keystore", "zip", "tar", "tgz", "mbox", "log"
]);
const compressionExtensions = new Set(["gz", "gzip", "bz2", "xz", "zst", "lz4"]);

function hasSensitiveArchiveExtension(name) {
  const parts = name.toLowerCase().split(".");
  if (parts.length < 2) return false;
  while (parts.length > 1 && compressionExtensions.has(parts.at(-1))) parts.pop();
  return parts.slice(1).some((extension) => sensitiveArchiveExtensions.has(extension));
}

function isSensitiveArchivePath(entry) {
  const normalizedEntry = entry.replaceAll("\\", "/").toLowerCase().replace(/\/+$/u, "");
  if (normalizedEntry === "infra/backups" || normalizedEntry === backupDirectorySentinel) return false;
  const segments = normalizedEntry.split("/");
  const normalizedSegments = segments;
  const name = segments.at(-1) ?? "";
  if (normalizedSegments.some((segment) => reservedArchiveSegments.has(segment) || segment.startsWith(".dev.vars.") ||
    (segment.startsWith(".env.") && segment !== ".env.example") || /^mail-attachments?$/u.test(segment) || /^takeout(?:[-_.]|$)/u.test(segment))) {
    return true;
  }
  if (normalizedSegments[0] === "infra" && normalizedSegments[1] === "cloudflare" && name.toLowerCase().endsWith(".json")) return true;
  if (/^(?:\.aws\/(?:credentials|config)|secrets\/[^/]+\.(?:pem|key))$/iu.test(normalizedEntry) ||
    /(?:^|\/)id_(?:rsa|dsa|ecdsa|ed25519)(?:\.(?:gz|gzip|bz2|xz|zst|lz4))*$/iu.test(normalizedEntry)) return true;
  if (hasSensitiveArchiveExtension(name)) return true;
  if (/\.(?:sqlite3?|db|dump|bak|backup|sql)(?:\.(?:gz|gzip|bz2|xz|zst|lz4)|-(?:wal|shm|journal))?$/iu.test(name) &&
    !/^packages\/database\/prisma\/migrations\/[^/]+\/migration\.sql$/iu.test(normalizedEntry)) return true;
  return false;
}

function requireSuccess(result, message, diagnosticOptions) {
  if (!result || result.status !== 0) {
    if (diagnosticOptions) {
      const diagnostic = createDeployDiagnostic(result ?? {}, { ...diagnosticOptions, summary: message });
      throw new ProductionRevisionError("COMMAND_FAILED", formatDeployFailure(message, diagnostic), diagnostic);
    }
    throw new ProductionRevisionError("COMMAND_FAILED", message);
  }
  return diagnosticOptions?.remote ? stripDeployProtocolMarkers(result.stdout ?? "") : result.stdout ?? "";
}

export function verifyOwnerApprovedFirstAdminRescue({ revision, ci, execute = runCommand }) {
  // Unlike a routine manual deploy, the exceptional pre-ADMIN path must have
  // an explicit owner approval recorded on the protected production pointer.
  let pointer, run;
  try {
    const encoded = requireSuccess(execute("gh", [
      "api", `repos/${CANONICAL_REPOSITORY}/contents/production.json?ref=production`, "--jq", ".content"
    ], { cwd: repositoryRoot }), "First ADMIN rescue approval pointer is unavailable.");
    pointer = parseApprovedProductionPointer(Buffer.from(encoded.replace(/\s/gu, ""), "base64").toString("utf8"));
    const raw = requireSuccess(execute("gh", [
      "api", `repos/${CANONICAL_REPOSITORY}/actions/runs/${pointer.approval_run}`
    ], { cwd: repositoryRoot }), "First ADMIN rescue approval provenance is unavailable.");
    run = JSON.parse(raw);
  } catch {
    throw new ProductionRevisionError("COMMAND_FAILED", "First ADMIN rescue owner approval is missing or invalid.");
  }
  if (pointer.source_commit !== revision || pointer.ci_run !== ci.runId ||
    pointer.codeql_run !== ci.codeqlRunId ||
    run.id !== pointer.approval_run || run.name !== "Authorize Virki production release" ||
    run.event !== "workflow_dispatch" || run.status !== "completed" ||
    run.conclusion !== "success" || run.head_branch !== "main" ||
    run.head_sha !== revision || run.actor?.login !== CANONICAL_OWNER) {
    throw new ProductionRevisionError("COMMAND_FAILED", "First ADMIN rescue requires a successful owner-approved exact-SHA release.");
  }
}

function sourceScript(revision, execute) {
  return requireSuccess(
    execute("git", ["show", `${revision}:${serverScriptPath}`], {
      cwd: repositoryRoot,
      env: { ...process.env, GIT_NO_REPLACE_OBJECTS: "1" },
    }),
    "Accepted production script could not be loaded from the verified source revision.",
  );
}

function makeArchive(revision, execute) {
  const directory = mkdtempSync(path.join(os.tmpdir(), "virki-production-"));
  try {
    const archivePath = path.join(directory, "source.tar");
    const gitEnvironment = { ...process.env, GIT_NO_REPLACE_OBJECTS: "1" };
    const archive = execute("git", ["archive", "--format=tar", `--output=${archivePath}`, revision], {
      cwd: repositoryRoot,
      env: gitEnvironment,
    });
    requireSuccess(archive, "Accepted production source archive could not be created.");

    const treeListing = requireSuccess(
      execute("git", ["ls-tree", "-r", "-t", "-z", "--full-tree", revision], {
        cwd: repositoryRoot,
        env: gitEnvironment,
      }),
      "Accepted production source tree could not be inspected.",
    );
    const sourcePaths = [];
    const verifiedSql = new Set();
    for (const record of treeListing.split("\0").filter(Boolean)) {
      const separator = record.indexOf("\t");
      if (separator < 0) throw new ProductionRevisionError("COMMAND_FAILED");
      const [mode, type, objectId] = record.slice(0, separator).split(" ");
      const entry = record.slice(separator + 1);
      if (mode !== "040000" && mode !== "100644" && mode !== "100755") {
        throw new ProductionRevisionError("COMMAND_FAILED");
      }
      sourcePaths.push(entry);
      const expectedSqlHash = reviewedVerificationSql.get(entry);
      if (expectedSqlHash !== undefined) {
        if (mode !== "100644" || type !== "blob" || !/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/iu.test(objectId ?? "")) {
          throw new ProductionRevisionError("COMMAND_FAILED", "Reviewed verification SQL has an invalid Git entry.");
        }
        const sizeText = requireSuccess(
          execute("git", ["cat-file", "-s", objectId], { cwd: repositoryRoot, env: gitEnvironment }),
          "Reviewed verification SQL size could not be inspected.",
        );
        const size = Number(sizeText.trim());
        if (!Number.isSafeInteger(size) || size <= 0 || size > 16384) {
          throw new ProductionRevisionError("COMMAND_FAILED", "Reviewed verification SQL size is invalid.");
        }
        const contents = requireSuccess(
          execute("git", ["cat-file", "blob", objectId], { cwd: repositoryRoot, env: gitEnvironment }),
          "Reviewed verification SQL could not be inspected.",
        );
        if (Buffer.byteLength(contents) !== size || createHash("sha256").update(contents).digest("hex") !== expectedSqlHash) {
          throw new ProductionRevisionError("COMMAND_FAILED", "Reviewed verification SQL content does not match its pinned digest.");
        }
        verifiedSql.add(entry);
      }
      if (entry.replaceAll("\\", "/").toLowerCase() === backupDirectorySentinel) {
        if (mode !== "100644" || type !== "blob" || !/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/iu.test(objectId ?? "")) {
          throw new ProductionRevisionError("COMMAND_FAILED");
        }
        const sentinelSizeText = requireSuccess(
          execute("git", ["cat-file", "-s", objectId], { cwd: repositoryRoot, env: gitEnvironment }),
          "Production backup sentinel could not be inspected.",
        );
        const sentinelSize = Number(sentinelSizeText.trim());
        if (!Number.isSafeInteger(sentinelSize) || sentinelSize > 64) throw new ProductionRevisionError("COMMAND_FAILED");
        const sentinelContents = requireSuccess(
          execute("git", ["cat-file", "blob", objectId], { cwd: repositoryRoot, env: gitEnvironment }),
          "Production backup sentinel could not be inspected.",
        );
        if (!/^[\t\r\n ]*$/u.test(sentinelContents)) throw new ProductionRevisionError("COMMAND_FAILED");
      }
      if (!verifiedSql.has(entry) && isSensitiveArchivePath(entry)) {
        throw new ProductionRevisionError("COMMAND_FAILED");
      }
    }

    const attributes = requireSuccess(
      execute("git", ["check-attr", "--cached", "-z", "export-ignore", "export-subst", "--stdin"], {
        cwd: repositoryRoot,
        env: gitEnvironment,
        input: sourcePaths.join("\0") + "\0",
      }),
      "Accepted production source attributes could not be inspected.",
    );
    const attributeFields = attributes.split("\0").filter(Boolean);
    if (attributeFields.length !== sourcePaths.length * 6) throw new ProductionRevisionError("COMMAND_FAILED");
    for (let index = 0; index < attributeFields.length; index += 3) {
      const attribute = attributeFields[index + 1];
      const value = attributeFields[index + 2];
      if (!["export-ignore", "export-subst"].includes(attribute) || !["unspecified", "unset", "false"].includes(value)) {
        throw new ProductionRevisionError("COMMAND_FAILED");
      }
    }

    const listing = requireSuccess(execute("tar", ["-tf", archivePath]), "Production source archive could not be inspected.");
    const paths = listing.split(/\r?\n/u).filter(Boolean);
    if (paths.some((entry) => !verifiedSql.has(entry) && isSensitiveArchivePath(entry))) {
      throw new ProductionRevisionError("COMMAND_FAILED");
    }

    const scannerSource = requireSuccess(
      execute("git", ["show", `${revision}:${secretScannerRelativePath}`], {
        cwd: repositoryRoot,
        env: gitEnvironment,
      }),
      "Accepted production secret scanner could not be loaded.",
    );
    const scannerPath = path.join(directory, "secret-scan.mjs");
    writeFileSync(scannerPath, scannerSource, { encoding: "utf8", flag: "wx", mode: 0o600 });
    requireSuccess(
      execute(process.execPath, [scannerPath, "--revision", revision], {
        cwd: repositoryRoot,
        env: gitEnvironment,
      }),
      "Accepted production source failed the secret scan.",
    );

    return {
      archivePath,
      directory,
      archiveHash: createHash("sha256").update(readFileSync(archivePath)).digest("hex"),
    };
  } catch (error) {
    rmSync(directory, { recursive: true, force: true });
    throw error;
  }
}

function copyArchive(archivePath, revision, archiveId, config, execute) {
  const remotePath = `${config.root}/.deploy-tmp/source-${revision}-${archiveId}.tar`;
  return execute("scp", [
    ...SSH_OPTIONS,
    archivePath,
    `${config.sshAlias}:${remotePath}`,
  ]);
}

function copyImageArchive(archivePath, revision, archiveId, config, execute) {
  const remotePath = `${config.root}/.deploy-tmp/images-${revision}-${archiveId}.manifest`;
  return execute("scp", [
    ...SSH_OPTIONS,
    archivePath,
    `${config.sshAlias}:${remotePath}`,
  ]);
}

async function downloadProductionImages({ runId, revision, platform, execute, retrieveEvidence }) {
  if (!Number.isSafeInteger(runId) || runId <= 0 || !["linux/amd64", "linux/arm64"].includes(platform)) {
    throw new ProductionRevisionError("COMMAND_FAILED");
  }
  const retrieved = retrieveEvidence({ revision, runId, kind: "images", platform: platform.slice(6), execute, repositoryRoot });
  const { directory, contents } = retrieved;
  try {
    const archiveName = "virki-production-images.manifest";
    const entries = readdirSync(contents);
    const archivePath = path.join(contents, archiveName);
    if (entries.length !== 1 || entries[0] !== archiveName) throw new ProductionRevisionError("COMMAND_FAILED");
    // Validate and hash the same opened file; refuse links and file replacement.
    const fd = openSync(archivePath, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
    let manifest;
    try {
      const opened = fstatSync(fd);
      const entry = lstatSync(archivePath);
      if (!opened.isFile() || !entry.isFile() || opened.dev !== entry.dev || opened.ino !== entry.ino || opened.size > 512) {
        throw new ProductionRevisionError("COMMAND_FAILED");
      }
      manifest = readFileSync(fd);
      if (manifest.length > 512) throw new ProductionRevisionError("COMMAND_FAILED");
      verifyImageProvenance(manifest.toString("utf8"), { revision, runId, platform });
    } finally {
      closeSync(fd);
    }
    return { archivePath, directory, archiveHash: createHash("sha256").update(manifest).digest("hex") };
  } catch (error) {
    rmSync(directory, { recursive: true, force: true });
    throw error;
  }
}

function runRemoteScript(action, revision, archiveHash, archiveId, imageHash, imageId, script, config, execute) {
  if (!isValidProductionConfig(config)) throw new ProductionRevisionError("OPERATOR_CONFIG_INVALID");
  const archiveArguments = archiveHash ? ` ${archiveHash} ${archiveId}` : "";
  const imageArguments = imageHash ? ` ${imageHash} ${imageId}` : "";
  const remoteCommand = `bash -s -- ${action} ${config.root} ${revision}${archiveArguments}${imageArguments}`;
  return execute("ssh", [...SSH_OPTIONS, config.sshAlias, remoteCommand], { input: script });
}

function cleanupRemoteStaging(revision, archiveId, script, config, execute) {
  if (!isValidProductionConfig(config) || !/^[0-9a-f]{40}$/u.test(revision) || !/^[a-f0-9]{24}$/u.test(archiveId)) {
    throw new ProductionRevisionError("COMMAND_FAILED", "Failed production artifact transfer could not be safely identified for cleanup.");
  }
  const remoteCommand = `bash -s -- cleanup-deploy-staging ${config.root} ${revision} ${archiveId}`;
  return execute("ssh", [...SSH_OPTIONS, config.sshAlias, remoteCommand], { input: script });
}

function cleanupAfterFailure(error, revision, archiveId, script, config, execute) {
  let cleanupResult;
  try {
    cleanupResult = cleanupRemoteStaging(revision, archiveId, script, config, execute);
  } catch (cleanupError) {
    const spawnErrorCode = typeof cleanupError?.code === "string" && /^[A-Z0-9_]{1,40}$/u.test(cleanupError.code)
      ? cleanupError.code
      : undefined;
    cleanupResult = { status: null, ...(spawnErrorCode ? { spawnErrorCode } : {}) };
  }
  const diagnostic = error?.diagnostic ?? createDeployDiagnostic({}, {
    phase: "remote_deploy",
    remote: true,
    summary: "Remote production operation failed.",
  });
  const withCleanup = addCleanupDiagnostic(diagnostic, cleanupResult, { remote: true });
  const message = formatDeployFailure(
    diagnostic.baseMessage ?? (error instanceof ProductionRevisionError ? error.message : "Remote production operation failed."),
    withCleanup,
  );
  throw new ProductionRevisionError("COMMAND_FAILED", message, withCleanup);
}

export async function deployProduction({
  action = "deploy",
  config = readProductionConfig(),
  execute = runCommand,
  inspectSource = inspectProductionSource,
  verifyCi = verifyExactShaCi,
  retrieveEvidence = downloadGhcrEvidence,
  preflight = runProductionPreflight,
} = {}) {
  if (!isValidProductionConfig(config)) throw new ProductionRevisionError("OPERATOR_CONFIG_INVALID");
  if (!["install", "deploy", "first-install", "first-install-recovery", "first-admin-rescue-prepare"].includes(action)) {
    throw new ProductionRevisionError("ARGUMENT_INVALID");
  }

  const source = inspectSource({ repositoryRoot, execute });
  const ci = verifyCi({ revision: source.revision, execute, repositoryRoot });
  if (!ci.ok) return { status: 1, lines: ci.lines };
  if (action === "first-admin-rescue-prepare") {
    verifyOwnerApprovedFirstAdminRescue({ revision: source.revision, ci, execute });
  }

  let archive;
  let imageArchive;
  const archiveId = randomBytes(12).toString("hex");
  try {
    archive = makeArchive(source.revision, execute);
    const sourceCode = sourceScript(source.revision, execute);
    const preflightResult = await preflight({ execute, config });
    if (preflightResult.status !== 0) return preflightResult;

    if (action === "deploy" || action === "first-install" || action === "first-install-recovery" || action === "first-admin-rescue-prepare") {
      imageArchive = await downloadProductionImages({
        runId: ci.runId,
        revision: source.revision,
        platform: preflightResult.platform,
        execute,
        retrieveEvidence,
      });
    }
    try {
      requireSuccess(
        copyArchive(archive.archivePath, source.revision, archiveId, config, execute),
        "Verified source archive transfer failed.",
        { phase: "source_transfer" },
      );
      if (imageArchive) {
        requireSuccess(
          copyImageArchive(imageArchive.archivePath, source.revision, archiveId, config, execute),
          "Exact-revision production image transfer failed.",
          { phase: "image_transfer" },
        );
      }
    } catch (error) {
      cleanupAfterFailure(error, source.revision, archiveId, sourceCode, config, execute);
    }

    if (action === "install") {
      const installed = requireSuccess(
        runRemoteScript("install-source", source.revision, archive.archiveHash, archiveId, "", "", sourceCode, config, execute),
        "Remote source staging failed.",
      );
      return { status: 0, lines: [...preflightResult.lines, ...installed.trim().split(/\r?\n/u).filter(Boolean), "Source staged; migration and services were not changed."] };
    }

    let deployed;
    try {
      deployed = requireSuccess(
        runRemoteScript(action, source.revision, archive.archiveHash, archiveId, imageArchive.archiveHash, archiveId, sourceCode, config, execute),
        action === "first-install"
          ? "Fresh Virki initialization stopped; any new Virki database volume was preserved and legacy services were not changed."
          : action === "first-install-recovery"
            ? "Partial Virki first-install recovery stopped; existing Virki database and verified backups were preserved."
          : action === "first-admin-rescue-prepare"
            ? "First ADMIN rescue preparation stopped; original installed release, identity markers, and persistent data were preserved."
          : "Remote deployment did not reach verified service resume.",
        { phase: "remote_deploy", remote: true },
      );
    } catch (error) {
      cleanupAfterFailure(error, source.revision, archiveId, sourceCode, config, execute);
    }
    return {
      status: 0,
      lines: [
        ...preflightResult.lines,
        ...deployed.trim().split(/\r?\n/u).filter(Boolean),
      ],
    };
  } finally {
    if (archive?.directory && path.dirname(archive.directory) === os.tmpdir()) {
      rmSync(archive.directory, { recursive: true, force: true });
    }
    if (imageArchive?.directory && path.dirname(imageArchive.directory) === os.tmpdir()) {
      rmSync(imageArchive.directory, { recursive: true, force: true });
    }
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  deployProduction({ action: process.argv[2] ?? "deploy" })
    .then((result) => {
      for (const line of result.lines ?? ["Remote deployment complete."]) console.log(line);
      process.exitCode = processExitCodeForCommandStatus(result.status);
    })
    .catch((error) => {
      console.error(error instanceof ProductionRevisionError ? error.message : "Remote deployment failed.");
      process.exitCode = 1;
    });
}
