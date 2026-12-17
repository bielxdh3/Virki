import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const dedicatedValues = [
  "VIRKI_HUB_DB_PASSWORD",
  "VIRKI_ISSUER_DB_PASSWORD",
  "VIRKI_SESSION_CLEANUP_DB_PASSWORD",
  "HUB_DATABASE_URL",
  "ISSUER_DATABASE_URL",
  "SESSION_CLEANUP_DATABASE_URL"
];

const dedicatedRoles = [
  { name: "hub", role: "virki_hub", envKey: "VIRKI_HUB_DB_PASSWORD", url: "HUB_DATABASE_URL" },
  { name: "issuer", role: "virki_issuer", envKey: "VIRKI_ISSUER_DB_PASSWORD", url: "ISSUER_DATABASE_URL" },
  { name: "sessionCleanup", role: "virki_session_cleanup", envKey: "VIRKI_SESSION_CLEANUP_DB_PASSWORD", url: "SESSION_CLEANUP_DATABASE_URL" }
];

const basePasswords = [
  "POSTGRES_PASSWORD",
  "VIRKI_RUNTIME_DB_PASSWORD",
  "VIRKI_MIGRATOR_DB_PASSWORD",
  "VIRKI_AUDIT_MAINTENANCE_DB_PASSWORD",
  "VIRKI_EMAIL_WORKER_DB_PASSWORD"
];

export const LEGACY_RUNTIME_DATABASE_WARNING =
  "Dedicated Hub, issuer, and session-cleanup database roles are not configured; the existing virki_runtime credential remains in use.";

export class RuntimeDatabaseRoleConfigurationError extends Error {
  constructor(code) {
    super("Runtime database role configuration is incomplete or invalid.");
    this.name = "RuntimeDatabaseRoleConfigurationError";
    this.code = code;
  }
}

export function parseProtectedEnvironmentFile(contents) {
  const values = Object.create(null);
  const relevantNames = new Set([...dedicatedValues, ...basePasswords, "POSTGRES_DB", "DATABASE_URL"]);
  for (const [index, rawLine] of contents.split(/\r?\n/u).entries()) {
    const line = index === 0 ? rawLine.replace(/^\uFEFF/u, "") : rawLine;
    const match = line.match(/^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/u);
    if (!match || !relevantNames.has(match[1])) continue;
    const [, name, value] = match;
    if (Object.hasOwn(values, name)) throw new RuntimeDatabaseRoleConfigurationError("DUPLICATE_KEY");
    values[name] = value;
  }
  return values;
}

export function resolveRuntimeDatabaseRoleConfiguration(env = process.env) {
  const populated = dedicatedValues.filter((name) => typeof env[name] === "string" && env[name].length > 0);
  if (populated.length === 0) {
    return {
      mode: "legacy",
      warning: LEGACY_RUNTIME_DATABASE_WARNING,
      urls: {
        hub: env.DATABASE_URL ?? "",
        issuer: env.DATABASE_URL ?? "",
        sessionCleanup: env.DATABASE_URL ?? ""
      }
    };
  }
  if (populated.length !== dedicatedValues.length) {
    throw new RuntimeDatabaseRoleConfigurationError("INCOMPLETE");
  }

  const databaseName = env.POSTGRES_DB || "virki";
  const allPasswords = [...basePasswords, ...dedicatedRoles.map((entry) => entry.envKey)]
    .map((name) => [name, env[name]])
    .filter(([, password]) => typeof password === "string" && password.length > 0);
  const seenPasswords = new Set();
  for (const [name, password] of allPasswords) {
    if (dedicatedRoles.some((entry) => entry.envKey === name) && !/^[0-9a-fA-F]{64}$/u.test(password)) {
      throw new RuntimeDatabaseRoleConfigurationError("PASSWORD_FORMAT");
    }
    if (seenPasswords.has(password)) throw new RuntimeDatabaseRoleConfigurationError("PASSWORD_REUSE");
    seenPasswords.add(password);
  }

  const urls = {};
  for (const entry of dedicatedRoles) {
    if (!isRuntimeDatabaseUrl(env[entry.url], entry.role, env[entry.envKey], databaseName)) {
      throw new RuntimeDatabaseRoleConfigurationError("URL_MISMATCH");
    }
    urls[entry.name] = env[entry.url];
  }
  return { mode: "dedicated", warning: null, urls };
}

export function resolveRuntimeDatabaseRoleConfigurationFromFile(filePath) {
  return resolveRuntimeDatabaseRoleConfiguration(parseProtectedEnvironmentFile(readFileSync(filePath, "utf8")));
}

function isRuntimeDatabaseUrl(value, role, password, databaseName) {
  try {
    const url = new URL(value);
    return ["postgres:", "postgresql:"].includes(url.protocol) &&
      decodeURIComponent(url.username) === role &&
      decodeURIComponent(url.password) === password &&
      url.hostname === "postgres" &&
      url.port === "5432" &&
      decodeURIComponent(url.pathname) === `/${databaseName}` &&
      url.searchParams.get("schema") === "public";
  } catch {
    return false;
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [, , flag, filePath] = process.argv;
  if (flag !== "--env-file" || !filePath) {
    console.error("Runtime database role configuration could not be validated.");
    process.exitCode = 1;
  } else {
    try {
      process.stdout.write(`${resolveRuntimeDatabaseRoleConfigurationFromFile(filePath).mode}\n`);
    } catch {
      console.error("Runtime database role configuration is incomplete or invalid.");
      process.exitCode = 1;
    }
  }
}
