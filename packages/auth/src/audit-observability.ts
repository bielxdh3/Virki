import type { Prisma } from "@virki/database";
import { AUDIT_CATEGORIES, buildAuditQuery, parseAuditFilters, type AuditSearchParams } from "./audit-query";

const MAX_AUDIT_WINDOW_DAYS = 31;
const MAX_AUDIT_PAGES = 20;
const ALLOWED_FILTER_KEYS = new Set(["from", "to", "event", "category", "result", "sort", "page"]);
const AUDIT_RESULTS = new Set(["SUCCESS", "FAILURE", "DENIED", "INFO"]);
const AUDIT_SEVERITIES = new Set(["INFO", "WARNING", "ERROR", "CRITICAL", "UNKNOWN"]);

const readOnlyAuditSelect = Object.freeze({
  createdAt: true,
  eventType: true,
  result: true,
  category: true,
  severity: true,
  action: true,
  actorRole: true
} as const satisfies Prisma.AuditLogSelect);

export type ReadOnlyAuditEvent = Readonly<{
  occurredAt: string;
  eventType: string;
  result: "SUCCESS" | "FAILURE" | "DENIED" | "INFO";
  category: typeof AUDIT_CATEGORIES[number];
  severity: "INFO" | "WARNING" | "ERROR" | "CRITICAL" | "UNKNOWN";
  action: string | null;
  actorRole: "ADMIN" | "USER" | null;
}>;

export class ReadOnlyAuditQueryError extends Error {
  constructor() {
    super("Invalid read-only audit query.");
  }
}

export class ReadOnlyAuditProjectionError extends Error {
  constructor() {
    super("Invalid audit event record.");
  }
}

export function buildReadOnlyAuditQuery(params: AuditSearchParams) {
  if (!params || typeof params !== "object" || Array.isArray(params)) throw new ReadOnlyAuditQueryError();
  const prototype = Object.getPrototypeOf(params);
  if (prototype !== Object.prototype && prototype !== null) throw new ReadOnlyAuditQueryError();
  if (Object.keys(params).some((key) => !ALLOWED_FILTER_KEYS.has(key))) throw new ReadOnlyAuditQueryError();

  let filters;
  try {
    filters = parseAuditFilters(params);
  } catch {
    throw new ReadOnlyAuditQueryError();
  }

  if (!filters.from || !filters.to || filters.page > MAX_AUDIT_PAGES) throw new ReadOnlyAuditQueryError();
  if (Date.parse(filters.to) - Date.parse(filters.from) > (MAX_AUDIT_WINDOW_DAYS - 1) * 86400000) {
    throw new ReadOnlyAuditQueryError();
  }

  return { ...buildAuditQuery(filters), select: readOnlyAuditSelect };
}

export function projectReadOnlyAuditEvent(input: unknown): ReadOnlyAuditEvent {
  if (!input || typeof input !== "object" || Array.isArray(input)) throw new ReadOnlyAuditProjectionError();
  const record = input as Record<string, unknown>;
  const createdAt = record.createdAt;
  const eventType = record.eventType;
  const result = record.result;
  const category = record.category;
  const severity = record.severity;

  if (!(createdAt instanceof Date) || !Number.isFinite(createdAt.getTime())) throw new ReadOnlyAuditProjectionError();
  if (typeof eventType !== "string" || !/^[A-Z0-9_]{3,80}$/u.test(eventType)) throw new ReadOnlyAuditProjectionError();
  if (typeof result !== "string" || !AUDIT_RESULTS.has(result)) throw new ReadOnlyAuditProjectionError();
  if (typeof category !== "string" || !(AUDIT_CATEGORIES as readonly string[]).includes(category)) throw new ReadOnlyAuditProjectionError();
  if (typeof severity !== "string" || !AUDIT_SEVERITIES.has(severity)) throw new ReadOnlyAuditProjectionError();

  const action = typeof record.action === "string" && /^[a-z][a-z0-9_.-]{0,79}$/u.test(record.action)
    ? record.action
    : null;
  const actorRole = record.actorRole === "ADMIN" || record.actorRole === "USER" ? record.actorRole : null;

  return Object.freeze({
    occurredAt: createdAt.toISOString(),
    eventType,
    result: result as ReadOnlyAuditEvent["result"],
    category: category as ReadOnlyAuditEvent["category"],
    severity: severity as ReadOnlyAuditEvent["severity"],
    action,
    actorRole
  });
}
