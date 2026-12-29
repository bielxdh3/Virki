import { hashAuditIdentifier, safeAuditState, safePersistedAuditMetadata } from "./audit";

export const AUDIT_EXPORT_MAX_ROWS = 10_000;
export const AUDIT_EXPORT_FORMATS = ["csv", "xlsx", "json", "pdf"] as const;
export type AuditExportFormat = (typeof AUDIT_EXPORT_FORMATS)[number];

export const AUDIT_EXPORT_COLUMNS = [
  "createdAt", "id", "eventType", "action", "category", "severity", "result", "reason",
  "actorRole", "actorRef", "resource", "targetRef", "sessionRef", "deviceRef", "requestId",
  "service", "route", "method", "networkProvenance", "schemaVersion", "beforeState", "afterState", "metadata"
] as const;
export type AuditExportColumn = (typeof AUDIT_EXPORT_COLUMNS)[number];

export type AuditExportSourceRow = {
  id: string;
  createdAt: Date;
  eventType: string;
  result: string;
  resource: string | null;
  actorUserId: string | null;
  actorEmailHash: string | null;
  actorRef: string | null;
  actorRole: string | null;
  category: string | null;
  severity: string | null;
  action: string | null;
  reason: string | null;
  schemaVersion: number | null;
  requestId: string | null;
  sessionRef: string | null;
  deviceRef: string | null;
  targetRef: string | null;
  service: string | null;
  route: string | null;
  method: string | null;
  networkProvenance: string | null;
  beforeState: unknown;
  afterState: unknown;
  metadata: unknown;
};

export type AuditExportRecord = Record<AuditExportColumn, string | number>;
export type AuditExportMeta = { exportedAt: string; limit: number; truncated: boolean };
export type RenderedAuditExport = { body: string | Uint8Array<ArrayBuffer>; contentType: string; extension: AuditExportFormat };

const outcomes = new Set(["SUCCESS", "FAILURE", "DENIED", "INFO"]);
const safeIdentifier = (value: string | null | undefined): string => value && /^[A-Za-z0-9_.-]{1,100}$/u.test(value) ? value : "";
const safeRef = (value: string | null | undefined): string => value && /^[a-f0-9]{64}$/u.test(value) ? value : "";
const safeRequestId = (value: string | null | undefined): string => value && /^[a-f0-9-]{36}$/u.test(value) ? value : "";
const safeRoute = (value: string | null | undefined): string => value && /^\/[a-zA-Z0-9/_.:-]{0,100}$/u.test(value) ? value : "";

export function parseAuditExportFormat(value: string | null | undefined): AuditExportFormat | null {
  return typeof value === "string" && (AUDIT_EXPORT_FORMATS as readonly string[]).includes(value) ? value as AuditExportFormat : null;
}

export function buildAuditExportFilename(exportedAt: Date, extension: AuditExportFormat, truncated: boolean): string {
  const timestamp = exportedAt.toISOString().replace(/[-:]/gu, "").replace(/\.\d+Z$/u, "Z");
  return `virki-audit-${timestamp}${truncated ? "-truncated" : ""}.${extension}`;
}

export function buildAuditExportRecord(row: AuditExportSourceRow): AuditExportRecord {
  const actorRef = safeRef(row.actorRef) ||
    (row.actorUserId ? hashAuditIdentifier(row.actorUserId) : row.actorEmailHash ? hashAuditIdentifier(row.actorEmailHash) : "");
  const metadata = safePersistedAuditMetadata(row.metadata);
  const beforeState = safeAuditState(row.beforeState);
  const afterState = safeAuditState(row.afterState);
  return {
    createdAt: row.createdAt.toISOString(),
    id: safeIdentifier(row.id),
    eventType: safeIdentifier(row.eventType),
    action: safeIdentifier(row.action ?? row.eventType),
    category: safeIdentifier(row.category),
    severity: safeIdentifier(row.severity),
    result: outcomes.has(row.result) ? row.result : "",
    reason: safeIdentifier(row.reason),
    actorRole: row.actorRole === "ADMIN" || row.actorRole === "USER" ? row.actorRole : "",
    actorRef,
    resource: safeIdentifier(row.resource),
    targetRef: safeRef(row.targetRef),
    sessionRef: safeRef(row.sessionRef),
    deviceRef: safeRef(row.deviceRef),
    requestId: safeRequestId(row.requestId),
    service: safeIdentifier(row.service),
    route: safeRoute(row.route),
    method: safeIdentifier(row.method),
    networkProvenance: row.networkProvenance === "unavailable" ? "unavailable" : "",
    schemaVersion: Number.isSafeInteger(row.schemaVersion) && (row.schemaVersion ?? 0) >= 0 ? row.schemaVersion as number : 0,
    beforeState: beforeState ? JSON.stringify(beforeState) : "",
    afterState: afterState ? JSON.stringify(afterState) : "",
    metadata: metadata ? JSON.stringify(metadata) : ""
  };
}

function removeUnsupportedXmlControlCharacters(value: string): string {
  let cleaned = "";
  for (const character of value) {
    const codePoint = character.codePointAt(0) ?? 0;
    if (codePoint === 0x09 || codePoint === 0x0a || codePoint === 0x0d || codePoint >= 0x20) cleaned += character;
  }
  return cleaned;
}

export function neutralizeSpreadsheetFormula(value: string): string {
  const cleaned = removeUnsupportedXmlControlCharacters(value);
  return /^[\t\r]/u.test(cleaned) || /^[\s]*[=+\-@]/u.test(cleaned) ? `'${cleaned}` : cleaned;
}

function csvCell(value: string): string {
  const guarded = neutralizeSpreadsheetFormula(value);
  return /[",\r\n]/u.test(guarded) ? `"${guarded.replaceAll("\"", "\"\"")}"` : guarded;
}

export function formatAuditCsv(records: AuditExportRecord[]): string {
  const lines = [AUDIT_EXPORT_COLUMNS.join(",")];
  for (const record of records) {
    lines.push(AUDIT_EXPORT_COLUMNS.map((column) => csvCell(String(record[column]))).join(","));
  }
  return `${lines.join("\r\n")}\r\n`;
}

function xmlEscape(value: string): string {
  return removeUnsupportedXmlControlCharacters(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll("\"", "&quot;")
    .replaceAll("'", "&apos;");
}

function columnName(index: number): string {
  let name = "";
  let current = index + 1;
  while (current > 0) {
    const remainder = (current - 1) % 26;
    name = String.fromCharCode(65 + remainder) + name;
    current = Math.floor((current - 1) / 26);
  }
  return name;
}

function xlsxWorksheet(records: AuditExportRecord[]): string {
  const header = `<row r="1">${AUDIT_EXPORT_COLUMNS.map((column, index) => `<c r="${columnName(index)}1" t="inlineStr"><is><t xml:space="preserve">${xmlEscape(column)}</t></is></c>`).join("")}</row>`;
  const rows = records.map((record, rowIndex) => {
    const rowNumber = rowIndex + 2;
    const cells = AUDIT_EXPORT_COLUMNS.map((column, index) => {
      const value = neutralizeSpreadsheetFormula(String(record[column]));
      return `<c r="${columnName(index)}${rowNumber}" t="inlineStr"><is><t xml:space="preserve">${xmlEscape(value)}</t></is></c>`;
    }).join("");
    return `<row r="${rowNumber}">${cells}</row>`;
  }).join("");
  return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>${header}${rows}</sheetData></worksheet>`;
}

const crcTable = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n += 1) {
    let c = n;
    for (let k = 0; k < 8; k += 1) c = (c & 1) ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(bytes: Uint8Array): number {
  let crc = 0xffffffff;
  for (const byte of bytes) crc = crcTable[(crc ^ byte) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

function zipStored(entries: Array<{ name: string; content: string }>, date = new Date()): Uint8Array<ArrayBuffer> {
  const year = Math.max(1980, date.getUTCFullYear());
  const dosTime = (date.getUTCHours() << 11) | (date.getUTCMinutes() << 5) | Math.floor(date.getUTCSeconds() / 2);
  const dosDate = ((year - 1980) << 9) | ((date.getUTCMonth() + 1) << 5) | date.getUTCDate();
  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let offset = 0;
  for (const entry of entries) {
    const name = Buffer.from(entry.name, "utf8");
    const data = Buffer.from(entry.content, "utf8");
    const checksum = crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x0800, 6);
    local.writeUInt16LE(0, 8);
    local.writeUInt16LE(dosTime, 10);
    local.writeUInt16LE(dosDate, 12);
    local.writeUInt32LE(checksum, 14);
    local.writeUInt32LE(data.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(name.length, 26);
    local.writeUInt16LE(0, 28);
    localParts.push(local, name, data);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x0800, 8);
    central.writeUInt16LE(0, 10);
    central.writeUInt16LE(dosTime, 12);
    central.writeUInt16LE(dosDate, 14);
    central.writeUInt32LE(checksum, 16);
    central.writeUInt32LE(data.length, 20);
    central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(name.length, 28);
    central.writeUInt16LE(0, 30);
    central.writeUInt16LE(0, 32);
    central.writeUInt16LE(0, 34);
    central.writeUInt16LE(0, 36);
    central.writeUInt32LE(0, 38);
    central.writeUInt32LE(offset, 42);
    centralParts.push(central, name);
    offset += local.length + name.length + data.length;
  }
  const centralSize = centralParts.reduce((total, part) => total + part.length, 0);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(0, 4);
  end.writeUInt16LE(0, 6);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(centralSize, 12);
  end.writeUInt32LE(offset, 16);
  end.writeUInt16LE(0, 20);
  const zip = Buffer.concat([...localParts, ...centralParts, end]);
  return new Uint8Array(zip);
}

export function formatAuditXlsx(records: AuditExportRecord[], date = new Date()): Uint8Array<ArrayBuffer> {
  const contentTypes = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/></Types>`;
  const rootRels = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>`;
  const workbook = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Audit" sheetId="1" r:id="rId1"/></sheets></workbook>`;
  const workbookRels = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>`;
  const styles = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><fonts count="1"><font><sz val="11"/><name val="Calibri"/></font></fonts><fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills><borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/></cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>`;
  return zipStored([
    { name: "[Content_Types].xml", content: contentTypes },
    { name: "_rels/.rels", content: rootRels },
    { name: "xl/workbook.xml", content: workbook },
    { name: "xl/_rels/workbook.xml.rels", content: workbookRels },
    { name: "xl/styles.xml", content: styles },
    { name: "xl/worksheets/sheet1.xml", content: xlsxWorksheet(records) }
  ], date);
}

export function formatAuditJson(records: AuditExportRecord[], meta: AuditExportMeta): string {
  return JSON.stringify({
    exportedAt: meta.exportedAt,
    limit: meta.limit,
    truncated: meta.truncated,
    count: records.length,
    fields: [...AUDIT_EXPORT_COLUMNS],
    events: records
  }, null, 2);
}

function pdfEscape(value: string): string {
  let mapped = "";
  for (const character of value) {
    const code = character.codePointAt(0) ?? 0;
    if (code === 0x09) mapped += " ";
    else if (code >= 0x20 && code <= 0x7e) mapped += character;
    else if (code >= 0xa0 && code <= 0xff) mapped += character;
    else mapped += "?";
  }
  return mapped.replaceAll("\\", "\\\\").replaceAll("(", "\\(").replaceAll(")", "\\)");
}

function wrapPdfLine(line: string, width = 125): string[] {
  if (line.length <= width) return [line];
  const wrapped: string[] = [];
  for (let index = 0; index < line.length; index += width) wrapped.push(line.slice(index, index + width));
  return wrapped;
}

export function formatAuditPdf(records: AuditExportRecord[], meta: AuditExportMeta): Uint8Array<ArrayBuffer> {
  const rawLines = [
    "Virki - Auditoria / Audit",
    `Exportado em / Exported at: ${meta.exportedAt}`,
    `Eventos / Events: ${records.length} | Limite / Limit: ${meta.limit}${meta.truncated ? " | Truncado / Truncated: sim/yes" : ""}`,
    ""
  ];
  for (const row of records) {
    rawLines.push(
      `${row.createdAt} | ${row.eventType} | ${row.result} | ${row.action} | ${row.id}`,
      `  ator/actor: ${row.actorRole || "-"} ${row.actorRef || "-"} | recurso/resource: ${row.resource || "-"}`,
      `  categoria/category: ${row.category || "-"} | gravidade/severity: ${row.severity || "-"} | motivo/reason: ${row.reason || "-"} | versao/version: ${row.schemaVersion}`,
      `  alvo/target: ${row.targetRef || "-"} | sessao/session: ${row.sessionRef || "-"} | dispositivo/device: ${row.deviceRef || "-"}`,
      `  requisicao/request: ${row.requestId || "-"} | servico/service: ${row.service || "-"} | rota/route: ${row.route || "-"} | metodo/method: ${row.method || "-"} | rede/network: ${row.networkProvenance || "-"}`,
      `  antes/before: ${row.beforeState || "-"}`,
      `  depois/after: ${row.afterState || "-"}`,
      `  metadados/metadata: ${row.metadata || "-"}`,
      ""
    );
  }
  const lines = rawLines.flatMap((line) => wrapPdfLine(line));
  const linesPerPage = 76;
  const pages: string[][] = [];
  for (let index = 0; index < lines.length; index += linesPerPage) pages.push(lines.slice(index, index + linesPerPage));
  if (pages.length === 0) pages.push([""]);

  const fontObject = 3 + pages.length * 2;
  const objects: Array<{ id: number; body: Buffer }> = [];
  const pageIds = pages.map((_, index) => 3 + index * 2);
  objects.push({ id: 1, body: Buffer.from("<< /Type /Catalog /Pages 2 0 R >>", "latin1") });
  objects.push({ id: 2, body: Buffer.from(`<< /Type /Pages /Kids [${pageIds.map((id) => `${id} 0 R`).join(" ")}] /Count ${pages.length} >>`, "latin1") });
  pages.forEach((pageLines, index) => {
    const pageId = pageIds[index];
    const contentId = pageId + 1;
    const commands = pageLines.map((line, lineIndex) => `BT /F1 8 Tf 1 0 0 1 36 ${800 - lineIndex * 10} Tm (${pdfEscape(line)}) Tj ET`).join("\n");
    const content = Buffer.from(commands, "latin1");
    objects.push({ id: pageId, body: Buffer.from(`<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 ${fontObject} 0 R >> >> /Contents ${contentId} 0 R >>`, "latin1") });
    objects.push({
      id: contentId,
      body: Buffer.concat([
        Buffer.from(`<< /Length ${content.length} >>\nstream\n`, "latin1"),
        content,
        Buffer.from("\nendstream", "latin1")
      ])
    });
  });
  objects.push({ id: fontObject, body: Buffer.from("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>", "latin1") });
  objects.sort((left, right) => left.id - right.id);

  const chunks: Buffer[] = [];
  let length = 0;
  const append = (chunk: Buffer) => { chunks.push(chunk); length += chunk.length; };
  append(Buffer.from("%PDF-1.4\n%\xE2\xE3\xCF\xD3\n", "latin1"));
  const offsets: number[] = [];
  for (const object of objects) {
    offsets[object.id] = length;
    append(Buffer.from(`${object.id} 0 obj\n`, "latin1"));
    append(object.body);
    append(Buffer.from("\nendobj\n", "latin1"));
  }
  const xrefOffset = length;
  append(Buffer.from(`xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`, "latin1"));
  for (const object of objects) append(Buffer.from(`${String(offsets[object.id]).padStart(10, "0")} 00000 n \n`, "latin1"));
  append(Buffer.from(`trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`, "latin1"));
  return new Uint8Array(Buffer.concat(chunks));
}

export function renderAuditExport(format: AuditExportFormat, records: AuditExportRecord[], meta: AuditExportMeta): RenderedAuditExport {
  if (format === "csv") return { body: formatAuditCsv(records), contentType: "text/csv; charset=utf-8", extension: "csv" };
  if (format === "xlsx") return { body: formatAuditXlsx(records, new Date(meta.exportedAt)), contentType: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", extension: "xlsx" };
  if (format === "json") return { body: formatAuditJson(records, meta), contentType: "application/json; charset=utf-8", extension: "json" };
  return { body: formatAuditPdf(records, meta), contentType: "application/pdf", extension: "pdf" };
}
