import assert from "node:assert/strict";
import test from "node:test";
import { hashAuditIdentifier } from "./audit";
import {
  AUDIT_EXPORT_COLUMNS,
  AUDIT_EXPORT_FORMATS,
  AUDIT_EXPORT_MAX_ROWS,
  buildAuditExportFilename,
  buildAuditExportRecord,
  formatAuditCsv,
  formatAuditJson,
  formatAuditPdf,
  formatAuditXlsx,
  neutralizeSpreadsheetFormula,
  renderAuditExport,
  type AuditExportRecord,
  type AuditExportSourceRow
} from "./audit-export";

const exportedAt = "2026-12-29T12:00:00.000Z";
const meta = { exportedAt, limit: AUDIT_EXPORT_MAX_ROWS, truncated: false };

function sourceRow(overrides: Partial<AuditExportSourceRow> = {}): AuditExportSourceRow {
  return {
    id: "event-12345678",
    createdAt: new Date("2026-01-01T02:03:00.000Z"),
    eventType: "AUTH_LOGIN_FAILURE",
    result: "FAILURE",
    resource: "hub",
    actorUserId: "actor-123",
    actorEmailHash: null,
    actorRef: null,
    actorRole: "ADMIN",
    category: "AUTH",
    severity: "WARNING",
    action: "auth.login.failure",
    reason: "rejected",
    schemaVersion: 1,
    requestId: null,
    sessionRef: null,
    deviceRef: null,
    targetRef: null,
    service: "hub",
    route: "/login",
    method: "POST",
    networkProvenance: "unavailable",
    beforeState: null,
    afterState: null,
    metadata: { source: "hub-login", enabled: false, private: "private@example.invalid", password: "synthetic-secret" },
    ...overrides
  };
}

function record(overrides: Partial<AuditExportRecord> = {}): AuditExportRecord {
  return { ...buildAuditExportRecord(sourceRow()), ...overrides };
}

function readStoredZipEntries(bytes: Uint8Array): Map<string, string> {
  const entries = new Map<string, string>();
  const buffer = Buffer.from(bytes);
  let offset = 0;
  while (offset + 30 <= buffer.length && buffer.readUInt32LE(offset) === 0x04034b50) {
    const method = buffer.readUInt16LE(offset + 8);
    assert.equal(method, 0, "test helper expects stored ZIP entries");
    const size = buffer.readUInt32LE(offset + 18);
    const nameLength = buffer.readUInt16LE(offset + 26);
    const extraLength = buffer.readUInt16LE(offset + 28);
    const name = buffer.subarray(offset + 30, offset + 30 + nameLength).toString("utf8");
    const dataStart = offset + 30 + nameLength + extraLength;
    entries.set(name, buffer.subarray(dataStart, dataStart + size).toString("utf8"));
    offset = dataStart + size;
  }
  return entries;
}

test("export uses the bounded safe field allowlist and pseudonymizes actors without private data", () => {
  assert.equal(AUDIT_EXPORT_MAX_ROWS, 10_000);
  assert.deepEqual([...AUDIT_EXPORT_FORMATS], ["csv", "xlsx", "json", "pdf"]);
  const entry = buildAuditExportRecord(sourceRow());
  assert.deepEqual(Object.keys(entry), [...AUDIT_EXPORT_COLUMNS]);
  assert.equal(entry.createdAt, "2026-01-01T02:03:00.000Z");
  assert.equal(entry.actorRef, hashAuditIdentifier("actor-123"));
  assert.equal(entry.actorRole, "ADMIN");
  assert.equal(entry.schemaVersion, 1);
  assert.ok(typeof entry.metadata === "string", "metadata is exported as serialized text");
  assert.match(entry.metadata, /"source":"hub-login"/u);
  assert.match(entry.metadata, /"enabled":false/u);
  assert.doesNotMatch(JSON.stringify(entry), /private@example|synthetic-secret|actor-123|actorEmailHash|actorUserId|"message"/u);
  const unsafe = buildAuditExportRecord(sourceRow({ eventType: "bad<type>", resource: "bad resource", actorRole: "ROOT", route: "javascript:alert(1)" }));
  assert.equal(unsafe.eventType, "");
  assert.equal(unsafe.resource, "");
  assert.equal(unsafe.actorRole, "");
  assert.equal(unsafe.route, "");
});

test("download filenames distinguish capped exports in every format", () => {
  const date = new Date(exportedAt);
  assert.equal(buildAuditExportFilename(date, "csv", false), "virki-audit-20261229T120000Z.csv");
  for (const format of AUDIT_EXPORT_FORMATS) {
    assert.equal(buildAuditExportFilename(date, format, true), `virki-audit-20261229T120000Z-truncated.${format}`);
  }
});

test("CSV neutralizes formula prefixes and quotes delimiters safely", () => {
  for (const raw of ["=SUM(A1)", "+1+1", "-2+3", "@cmd", "\t=1", "  =1"]) {
    assert.equal(neutralizeSpreadsheetFormula(raw), `'${raw}`, raw);
  }
  assert.equal(neutralizeSpreadsheetFormula("plain"), "plain");
  const invalidControls = String.fromCharCode(0, 1, 8, 11, 12, 14, 31);
  assert.equal(neutralizeSpreadsheetFormula(`before${invalidControls}after`), "beforeafter");
  assert.equal(neutralizeSpreadsheetFormula("line one\nline two"), "line one\nline two");
  const csv = formatAuditCsv([record({ resource: "-2+3", metadata: JSON.stringify({ source: "a,b\"c" }) })]);
  assert.match(csv, /^createdAt,id,eventType/u);
  assert.match(csv, /,'-2\+3,/u);
  assert.match(csv, /"\{""source"":""a,b\\""c""\}"/u);
  assert.ok(csv.endsWith("\r\n"));
});

test("XLSX is a valid stored zip package with guarded inline strings and escaped XML", () => {
  const xlsx = formatAuditXlsx([
    record({ resource: "-2+3", metadata: JSON.stringify({ source: "a<b&c" }) }),
    record({ resource: `safe${String.fromCharCode(1)}value` })
  ]);
  assert.deepEqual([...xlsx.slice(0, 4)], [0x50, 0x4b, 0x03, 0x04]);
  const entries = readStoredZipEntries(xlsx);
  for (const name of ["[Content_Types].xml", "_rels/.rels", "xl/workbook.xml", "xl/_rels/workbook.xml.rels", "xl/worksheets/sheet1.xml"]) {
    assert.ok(entries.has(name), name);
  }
  const sheet = entries.get("xl/worksheets/sheet1.xml") ?? "";
  assert.match(sheet, /<c r="[A-Z]+2" t="inlineStr">/u);
  assert.match(sheet, /&apos;-2\+3</u);
  assert.match(sheet, /a&lt;b&amp;c/u);
  assert.match(sheet, /safevalue/u);
  assert.doesNotMatch(sheet, /<f\b/u);
  assert.match(entries.get("xl/workbook.xml") ?? "", /name="Audit"/u);
});

test("JSON and PDF exports carry only sanitized records and include the clear limit metadata", () => {
  const rows = [record({ resource: "-2+3", metadata: "a(b)\\c" })];
  const json = JSON.parse(formatAuditJson(rows, { ...meta, truncated: true })) as { limit: number; truncated: boolean; count: number; events: AuditExportRecord[] };
  assert.equal(json.limit, 10_000);
  assert.equal(json.truncated, true);
  assert.equal(json.count, 1);
  assert.equal(json.events[0].resource, "-2+3");
  assert.doesNotMatch(JSON.stringify(json), /private@example|synthetic-secret|actorEmailHash|actorUserId/u);

  const pdf = Buffer.from(formatAuditPdf(rows, meta)).toString("latin1");
  assert.match(pdf, /^%PDF-1\.4/u);
  assert.match(pdf, /\/Encoding \/WinAnsiEncoding/u);
  assert.match(pdf, /Limite \/ Limit: 10000/u);
  assert.ok(pdf.includes("a\\(b\\)\\\\c"), "PDF escapes parentheses and backslashes");
  assert.match(pdf, /startxref\n\d+\n%%EOF/u);
  assert.doesNotMatch(pdf, /private@example|synthetic-secret/u);

  const rendered = {
    csv: renderAuditExport("csv", rows, meta),
    xlsx: renderAuditExport("xlsx", rows, meta),
    json: renderAuditExport("json", rows, meta),
    pdf: renderAuditExport("pdf", rows, meta)
  };
  assert.equal(rendered.csv.contentType, "text/csv; charset=utf-8");
  assert.equal(rendered.xlsx.contentType, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet");
  assert.equal(rendered.json.contentType, "application/json; charset=utf-8");
  assert.equal(rendered.pdf.contentType, "application/pdf");
});
