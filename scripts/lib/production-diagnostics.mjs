export const MAX_PRODUCTION_DIAGNOSTIC_BYTES = 4096;

const allowedPhases = new Set([
  "deploy_setup",
  "compose_config",
  "maintenance",
  "backup",
  "prepared_checkpoint",
  "postgres_restart",
  "postgres_readiness",
  "database_role_transition",
  "migration_history",
  "migrator",
  "migration_status",
  "schema_verification",
  "role_reconciliation",
  "role_contract",
  "invariant_verification",
  "verified_checkpoint",
  "service_resume",
  "source_transfer",
  "image_transfer",
  "remote_deploy",
]);

const remoteStartedMarker = "VIRKI_REMOTE_DEPLOY_STARTED=1";
const diagnosticMarker = /^VIRKI_DEPLOY_DIAGNOSTIC phase=([a-z_]+) primary_status=(\d{1,3})$/u;
const completedDeployResultMarker = /^VIRKI_DEPLOY_RESULT=(completed_cleanup_failed|completed_after_resume_error) maintenance=inactive tunnel=running staging=(ok|failed) migrator_log=(ok|failed) post_resume_status=(\d{1,3})$/u;
const interruptedDeployResultMarker = /^VIRKI_DEPLOY_RESULT=interrupted maintenance=(active|inactive) tunnel_stop=(confirmed|not_confirmed) staging=(ok|failed) migrator_log=(ok|failed) primary_status=(\d{1,3})$/u;
const migratorCaptureFailureMarker = /^VIRKI_MIGRATOR_CAPTURE_FAILURE status=([1-9]\d{0,2})$/u;
const migratorLogPrefix = "VIRKI_MIGRATOR_LOG|";
const routedServiceStopMarker = /^VIRKI_ROUTED_SERVICE_STOP service=([a-z-]+) result=(confirmed|failed)$/u;
const routedServices = new Set([
  "cloudflared",
  "public-site",
  "hub",
  "oidc-issuer",
  "session-cleanup",
  "audit-maintenance",
  "email-worker",
]);
const safeCode = /^[A-Z0-9_]{1,40}$/u;

function validStatus(value) {
  return Number.isInteger(value) && value >= 0 && value <= 255;
}

function truncateUtf8(value, maxBytes) {
  if (maxBytes <= 0) return "";
  const bytes = Buffer.from(value, "utf8");
  if (bytes.byteLength <= maxBytes) return value;

  let truncated = bytes.subarray(0, maxBytes).toString("utf8");
  while (Buffer.byteLength(truncated, "utf8") > maxBytes) {
    truncated = Array.from(truncated).slice(0, -1).join("");
  }
  return truncated;
}

function sanitizeMigratorLog(lines, maxBytes) {
  let text = lines.join("\n").replace(
    /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/giu,
    "[REDACTED PRIVATE KEY]",
  );

  text = text.split(/\r?\n/u).map((line) => line
    // eslint-disable-next-line no-control-regex -- Strip terminal escapes from untrusted migrator output.
    .replace(/\u001b\[[0-9;]*[A-Za-z]/gu, "")
    .replace(/\b([A-Z0-9_.-]*(?:PASSWORD|PASSWD|TOKEN|SECRET|AUTHORIZATION|COOKIE|ACCESS[_-]?KEY|API[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIALS?|CLIENT[_-]?SECRET|DATABASE[_-]?(?:URL|URI)|DSN)[A-Z0-9_.-]*)\b["']?\s*[:=].*/giu, "$1=[REDACTED]")
    .replace(/\b((?:postgres(?:ql)?|mysql|mariadb|redis|mongodb(?:\+srv)?):\/\/[^:/\s@]+:)[^@/\s]+@/giu, "$1[REDACTED]@")
    .replace(/(Bearer\s+)[^\s,;]+/giu, "$1[REDACTED]")
    .replace(/\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/gu, "[REDACTED TOKEN]")
    // eslint-disable-next-line no-control-regex -- Replace control bytes before formatting untrusted logs.
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/gu, " "))
    .join("\n");

  return truncateUtf8(text, maxBytes);
}

function readProtocol(stdout = "", stderr = "") {
  let remoteStarted = false;
  let remotePhase;
  let remoteStatus;
  let remoteDeployResult;
  let migratorCaptureFailureStatus;
  const logLines = [];
  const routedServiceStops = new Map();

  for (const stream of [stdout, stderr]) {
    if (typeof stream !== "string") continue;
    for (const line of stream.split(/\r?\n/u)) {
      if (line === remoteStartedMarker) {
        remoteStarted = true;
        continue;
      }
      const completedDeployResult = line.match(completedDeployResultMarker);
      if (completedDeployResult) {
        const postResumeStatus = Number(completedDeployResult[4]);
        const stagingCleanupFailed = completedDeployResult[2] === "failed";
        const migratorLogCleanupFailed = completedDeployResult[3] === "failed";
        const cleanupFailed = stagingCleanupFailed || migratorLogCleanupFailed;
        if (postResumeStatus <= 255 && (completedDeployResult[1] === "completed_cleanup_failed" ? cleanupFailed : postResumeStatus > 0 && !cleanupFailed)) {
          remoteDeployResult = {
            kind: completedDeployResult[1],
            maintenanceState: "inactive",
            tunnelState: "running",
            stagingCleanupFailed,
            migratorLogCleanupFailed,
            postResumeStatus,
          };
        }
        continue;
      }
      const interruptedDeployResult = line.match(interruptedDeployResultMarker);
      if (interruptedDeployResult) {
        const primaryStatus = Number(interruptedDeployResult[5]);
        if (primaryStatus > 0 && primaryStatus <= 255) {
          remoteDeployResult = {
            kind: "interrupted",
            maintenanceState: interruptedDeployResult[1],
            tunnelStopResult: interruptedDeployResult[2],
            stagingCleanupFailed: interruptedDeployResult[3] === "failed",
            migratorLogCleanupFailed: interruptedDeployResult[4] === "failed",
            primaryStatus,
          };
        }
        continue;
      }
      if (line.startsWith("VIRKI_DEPLOY_RESULT=")) continue;
      const captureFailure = line.match(migratorCaptureFailureMarker);
      if (captureFailure) {
        const status = Number(captureFailure[1]);
        if (status <= 255) migratorCaptureFailureStatus = status;
        continue;
      }
      const diagnostic = line.match(diagnosticMarker);
      if (diagnostic && allowedPhases.has(diagnostic[1])) {
        const status = Number(diagnostic[2]);
        if (status > 0 && status <= 255) {
          remotePhase = diagnostic[1];
          remoteStatus = status;
        }
        continue;
      }
      if (line.startsWith("VIRKI_ROUTED_SERVICE_STOP ")) {
        const stop = line.match(routedServiceStopMarker);
        if (stop && routedServices.has(stop[1])) routedServiceStops.set(stop[1], stop[2]);
        continue;
      }
      if (line.startsWith(migratorLogPrefix)) logLines.push(line.slice(migratorLogPrefix.length));
    }
  }

  return {
    remoteStarted,
    remotePhase,
    remoteStatus,
    remoteDeployResult,
    migratorCaptureFailureStatus,
    routedServiceStops: [...routedServiceStops].map(([service, result]) => ({ service, result })),
    log: sanitizeMigratorLog(logLines, MAX_PRODUCTION_DIAGNOSTIC_BYTES),
  };
}

function classifyFailure(result, { remote = false, remoteStarted = false } = {}) {
  if (typeof result?.spawnErrorCode === "string" && safeCode.test(result.spawnErrorCode)) return "spawn";
  if (!validStatus(result?.status)) return "no_exit";
  if (remote && result.status === 255 && !remoteStarted) return "transport";
  return remote ? "remote" : "command";
}

function diagnosticStatus(value, spawnErrorCode, signal) {
  if (validStatus(value)) return String(value);
  if (typeof spawnErrorCode === "string" && safeCode.test(spawnErrorCode)) return `unavailable (${spawnErrorCode})`;
  if (typeof signal === "string" && /^SIG[A-Z0-9]+$/u.test(signal)) return `unavailable (${signal})`;
  return "unavailable";
}

export function createDeployDiagnostic(result, { phase = "remote_deploy", remote = false, summary } = {}) {
  const protocol = readProtocol(result?.stdout, result?.stderr);
  const spawnErrorCode = typeof result?.spawnErrorCode === "string" && safeCode.test(result.spawnErrorCode)
    ? result.spawnErrorCode
    : undefined;
  const signal = typeof result?.signal === "string" && /^SIG[A-Z0-9]+$/u.test(result.signal)
    ? result.signal
    : undefined;
  const fallbackPhase = allowedPhases.has(phase) ? phase : "remote_deploy";

  return {
    phase: protocol.remotePhase ?? fallbackPhase,
    remotePhase: protocol.remotePhase ?? null,
    primaryStatus: validStatus(protocol.remoteStatus) ? protocol.remoteStatus : validStatus(result?.status) ? result.status : null,
    cleanupStatus: null,
    failureKind: classifyFailure(result, { remote, remoteStarted: protocol.remoteStarted }),
    cleanupFailureKind: "not_run",
    migratorCaptureFailureStatus: protocol.migratorCaptureFailureStatus ?? null,
    primarySpawnErrorCode: spawnErrorCode,
    primarySignal: signal,
    cleanupSpawnErrorCode: undefined,
    cleanupSignal: undefined,
    routedServiceStops: protocol.routedServiceStops,
    remoteDeployResultKind: protocol.remoteDeployResult?.kind ?? null,
    deploymentCompleted: protocol.remoteDeployResult?.kind === "completed_cleanup_failed" || protocol.remoteDeployResult?.kind === "completed_after_resume_error",
    deploymentInterrupted: protocol.remoteDeployResult?.kind === "interrupted",
    remoteMaintenanceState: protocol.remoteDeployResult?.maintenanceState ?? null,
    remoteTunnelState: protocol.remoteDeployResult?.tunnelState ?? null,
    remoteTunnelStopResult: protocol.remoteDeployResult?.tunnelStopResult ?? null,
    remoteStagingCleanupFailed: protocol.remoteDeployResult?.stagingCleanupFailed ?? false,
    remoteMigratorLogCleanupFailed: protocol.remoteDeployResult?.migratorLogCleanupFailed ?? false,
    postResumeStatus: protocol.remoteDeployResult?.postResumeStatus ?? null,
    remotePrimaryStatus: protocol.remoteDeployResult?.primaryStatus ?? protocol.remoteStatus ?? null,
    log: protocol.log,
    baseMessage: summary,
  };
}

export function addCleanupDiagnostic(diagnostic, cleanupResult, { remote = true } = {}) {
  const status = validStatus(cleanupResult?.status) ? cleanupResult.status : null;
  const spawnErrorCode = typeof cleanupResult?.spawnErrorCode === "string" && safeCode.test(cleanupResult.spawnErrorCode)
    ? cleanupResult.spawnErrorCode
    : undefined;
  const signal = typeof cleanupResult?.signal === "string" && /^SIG[A-Z0-9]+$/u.test(cleanupResult.signal)
    ? cleanupResult.signal
    : undefined;

  return {
    ...diagnostic,
    cleanupStatus: status,
    cleanupFailureKind: status === 0
      ? "none"
      : classifyFailure(cleanupResult, { remote, remoteStarted: false }),
    cleanupSpawnErrorCode: spawnErrorCode,
    cleanupSignal: signal,
  };
}

export function formatDeployFailure(message, diagnostic) {
  if (diagnostic.deploymentInterrupted || diagnostic.deploymentCompleted) {
    const resultKind = diagnostic.remoteDeployResultKind ?? (diagnostic.deploymentInterrupted
      ? "interrupted"
      : diagnostic.remoteStagingCleanupFailed || diagnostic.remoteMigratorLogCleanupFailed
        ? "completed_cleanup_failed"
        : "completed_after_resume_error");
    const lines = [diagnostic.deploymentInterrupted
      ? "Remote deployment did not complete."
      : "Production deployment completed."];
    lines.push(`Deployment result: ${resultKind}.`);
    if (diagnostic.remotePhase) lines.push(`Remote phase: ${diagnostic.remotePhase}.`);
    if (validStatus(diagnostic.remotePrimaryStatus)) {
      const label = diagnostic.remotePhase === "migrator" ? "Migrator status" : "Primary status";
      lines.push(`${label}: ${diagnosticStatus(diagnostic.remotePrimaryStatus)}.`);
    }
    if (validStatus(diagnostic.migratorCaptureFailureStatus) && diagnostic.migratorCaptureFailureStatus > 0) {
      lines.push(`Migrator log capture failed with status=${diagnostic.migratorCaptureFailureStatus}.`);
    }
    if (diagnostic.deploymentCompleted) {
      lines.push(`Post-resume command status: ${diagnosticStatus(diagnostic.postResumeStatus)}.`);
    }
    const remoteCleanup = [
      `initial staging cleanup ${diagnostic.remoteStagingCleanupFailed ? "failed" : "confirmed"}`,
      `initial migrator log cleanup ${diagnostic.remoteMigratorLogCleanupFailed ? "failed" : "confirmed"}`,
    ];
    lines.push(`Remote cleanup: ${remoteCleanup.join("; ")}.`);
    if (diagnostic.deploymentInterrupted) {
      const tunnelStop = diagnostic.remoteTunnelStopResult === "confirmed" ? "confirmed" : "not confirmed";
      lines.push(`Maintenance marker/guard is ${diagnostic.remoteMaintenanceState}.`);
      lines.push(`Cloudflare tunnel stop was ${tunnelStop}.`);
    } else {
      lines.push(`Maintenance marker is ${diagnostic.remoteMaintenanceState}.`);
      lines.push(`Cloudflare Tunnel was verified ${diagnostic.remoteTunnelState}.`);
    }
    const routedServiceStops = (Array.isArray(diagnostic.routedServiceStops) ? diagnostic.routedServiceStops : [])
      .filter((stop) => stop && routedServices.has(stop.service) && (stop.result === "confirmed" || stop.result === "failed"))
      .map((stop) => `${stop.service}:${stop.result}`);
    if (routedServiceStops.length > 0) lines.push(`routed service stops=${routedServiceStops.join(",")}.`);
    const retryStatus = diagnosticStatus(
      diagnostic.cleanupStatus,
      diagnostic.cleanupSpawnErrorCode,
      diagnostic.cleanupSignal,
    );
    const retry = diagnostic.cleanupFailureKind === "none"
      ? `The client staging-cleanup retry confirmed removal (cleanup status=${retryStatus}).`
      : `The client staging-cleanup retry could not confirm removal (cleanup status=${retryStatus}; ${diagnostic.cleanupFailureKind}).`;
    lines.push(retry);
    if (diagnostic.log) {
      lines.push(`Sanitized migrator output (up to ${MAX_PRODUCTION_DIAGNOSTIC_BYTES} bytes):`);
      lines.push(diagnostic.log);
    }
    return lines.join("\n");
  }

  const primaryStatus = diagnosticStatus(
    diagnostic.primaryStatus,
    diagnostic.primarySpawnErrorCode,
    diagnostic.primarySignal,
  );
  const cleanupStatus = diagnosticStatus(
    diagnostic.cleanupStatus,
    diagnostic.cleanupSpawnErrorCode,
    diagnostic.cleanupSignal,
  );
  const cleanup = diagnostic.cleanupFailureKind === "none"
    ? `cleanup status=${cleanupStatus}`
    : `cleanup status=${cleanupStatus} (${diagnostic.cleanupFailureKind}; cleanup failed)`;
  const routedServiceStops = (Array.isArray(diagnostic.routedServiceStops) ? diagnostic.routedServiceStops : [])
    .filter((stop) => stop && routedServices.has(stop.service) && (stop.result === "confirmed" || stop.result === "failed"))
    .map((stop) => `${stop.service}:${stop.result}`);
  const routedStops = routedServiceStops.length > 0
    ? `; routed service stops=${routedServiceStops.join(",")}`
    : "";
  const migratorCaptureFailure = validStatus(diagnostic.migratorCaptureFailureStatus) && diagnostic.migratorCaptureFailureStatus > 0
    ? `; migrator log capture failed with status=${diagnostic.migratorCaptureFailureStatus}`
    : "";
  const details = `phase=${diagnostic.phase}; primary status=${primaryStatus} (${diagnostic.failureKind}); ${cleanup}${routedStops}${migratorCaptureFailure}`;
  const log = diagnostic.log
    ? `\nSanitized migrator output (up to ${MAX_PRODUCTION_DIAGNOSTIC_BYTES} bytes):\n${diagnostic.log}`
    : "";
  return `${message} (${details}).${log}`;
}

export function stripDeployProtocolMarkers(output = "") {
  return output.split(/\r?\n/u)
    .filter((line) => line !== remoteStartedMarker && !diagnosticMarker.test(line) &&
      !line.startsWith("VIRKI_DEPLOY_RESULT=") &&
      !migratorCaptureFailureMarker.test(line) && !line.startsWith("VIRKI_ROUTED_SERVICE_STOP ") &&
      !line.startsWith(migratorLogPrefix))
    .join("\n");
}
