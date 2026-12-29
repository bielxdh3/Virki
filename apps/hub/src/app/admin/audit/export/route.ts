import { cookies, headers } from "next/headers";
import { NextResponse, type NextRequest } from "next/server";
import { createAuditRequestMetadata, hashAuditSessionReference, writeAuditLogRequired } from "@virki/auth";
import { AUDIT_EXPORT_MAX_ROWS, buildAuditExportRecord, parseAuditExportFormat, renderAuditExport } from "@virki/auth/audit-export";
import { AuditFilterError, buildAuditQuery, parseAuditFilters, type AuditSearchParams } from "@virki/auth/audit-query";
import { SESSION_COOKIE_NAME } from "@virki/auth/constants";
import { CSRF_FORM_FIELD_NAME } from "@virki/auth/csrf";
import { prisma } from "@virki/database";
import { adminMfaReady } from "../../../../lib/admin-mfa-state";
import { isAdminMfaEnrollmentSession, isAdminRequestAllowed, isAdminRole, isHubAdminMutationSurface } from "../../../../lib/admin-policy";
import { recordSecurityDenial, recordSessionCsrfDenial } from "../../../../lib/audit-denial";
import { withHubAuditRequest } from "../../../../lib/audit-request";
import { getCurrentSession } from "../../../../lib/auth";
import { isCloudflareAccessAllowed, validateHubCloudflareAccess } from "../../../../lib/cloudflare-access";
import { readBoundedFormData } from "../../../../lib/request-form";
import { validateSessionCsrfTokenFor } from "../../../../lib/session-csrf";
import { getSurface, hasSameOrigin } from "../../../../lib/surface";
import { auditSelect } from "../audit-view";

export const dynamic = "force-dynamic";

const FILTER_KEYS = ["q", "event", "category", "result", "actorRole", "actor", "resource", "id", "from", "to", "sort"] as const;

function noStoreError(status: number, message: string): NextResponse {
  return new NextResponse(message, {
    status,
    headers: { "Cache-Control": "no-store", "Content-Type": "text/plain; charset=utf-8", "X-Content-Type-Options": "nosniff" }
  });
}

export async function POST(request: NextRequest) {
  return withHubAuditRequest(async () => {
    const requestHeaders = await headers();
    const surface = getSurface(requestHeaders);
    if (!isHubAdminMutationSurface(surface)) {
      await recordSecurityDenial(requestHeaders, "admin-audit-export", "role");
      return noStoreError(403, "Forbidden");
    }
    const accessValid = isCloudflareAccessAllowed(await validateHubCloudflareAccess(requestHeaders, "admin-audit-export"));
    if (!isAdminRequestAllowed(surface, accessValid)) return noStoreError(403, "Forbidden");
    if (!hasSameOrigin(requestHeaders)) {
      await recordSecurityDenial(requestHeaders, "admin-audit-export", "csrf");
      return noStoreError(403, "Forbidden");
    }
    const formData = await readBoundedFormData(request, 16 * 1024);
    if (!formData) return noStoreError(400, "Requisição inválida / Invalid request");
    const csrf = formData.get(CSRF_FORM_FIELD_NAME);
    const sessionToken = (await cookies()).get(SESSION_COOKIE_NAME)?.value;
    if (typeof csrf !== "string" || !validateSessionCsrfTokenFor(sessionToken, csrf, "admin-audit")) {
      await recordSessionCsrfDenial(requestHeaders, "admin-audit-export", sessionToken);
      return noStoreError(403, "Forbidden");
    }
    const session = await getCurrentSession();
    if (!session || !isAdminRole(session.user.role)) {
      await recordSecurityDenial(requestHeaders, "admin-audit-export", "role", session);
      return noStoreError(403, "Forbidden");
    }
    if (!await adminMfaReady(session.user.id, session.authenticationMethods) || isAdminMfaEnrollmentSession(session.authenticationMethods)) {
      await recordSecurityDenial(requestHeaders, "admin-audit-export", "mfa", session);
      return noStoreError(403, "Forbidden");
    }

    const rawFormat = formData.get("format");
    const format = parseAuditExportFormat(typeof rawFormat === "string" ? rawFormat : null);
    if (!format) return noStoreError(400, "Formato inválido / Invalid format");

    let filters;
    try {
      const params: AuditSearchParams = {};
      for (const key of FILTER_KEYS) {
        const values = formData.getAll(key);
        if (values.length > 1) params[key] = values.map((value) => String(value));
        else if (values.length === 1) {
          const value = values[0];
          if (typeof value === "string") params[key] = value;
        }
      }
      filters = parseAuditFilters(params);
    } catch (error) {
      if (!(error instanceof AuditFilterError)) throw error;
      return noStoreError(400, "Filtros inválidos / Invalid filters");
    }

    const exportedAt = new Date();
    try {
      const query = buildAuditQuery({ ...filters, page: 1 });
      const rows = await prisma.auditLog.findMany({
        ...query,
        skip: 0,
        take: AUDIT_EXPORT_MAX_ROWS + 1,
        select: auditSelect
      });
      const truncated = rows.length > AUDIT_EXPORT_MAX_ROWS;
      const records = rows.slice(0, AUDIT_EXPORT_MAX_ROWS).map(buildAuditExportRecord);
      const rendered = renderAuditExport(format, records, {
        exportedAt: exportedAt.toISOString(),
        limit: AUDIT_EXPORT_MAX_ROWS,
        truncated
      });
      await writeAuditLogRequired({
        eventType: "AUDIT_LOG_EXPORTED",
        result: "SUCCESS",
        actorUserId: session.user.id,
        actorRole: "ADMIN",
        sessionRef: hashAuditSessionReference(session.id),
        resource: "audit",
        message: "Audit events exported.",
        metadata: {
          ...createAuditRequestMetadata(requestHeaders, "admin-audit-export"),
          exportFormat: format,
          exportedCount: records.length,
          truncated
        }
      });
      const filename = `virki-audit-${exportedAt.toISOString().replace(/[-:]/gu, "").replace(/\.\d+Z$/u, "Z")}.${rendered.extension}`;
      return new NextResponse(rendered.body, {
        status: 200,
        headers: {
          "Content-Type": rendered.contentType,
          "Content-Disposition": `attachment; filename="${filename}"`,
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
          "X-Virki-Audit-Export-Limit": String(AUDIT_EXPORT_MAX_ROWS),
          "X-Virki-Audit-Export-Count": String(records.length),
          "X-Virki-Audit-Export-Truncated": truncated ? "true" : "false"
        }
      });
    } catch {
      return noStoreError(503, "Falha ao exportar / Export failed");
    }
  });
}
