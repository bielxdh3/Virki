import assert from "node:assert/strict";
import test from "node:test";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { parseAuditFilters } from "@virki/auth/audit-query";
import { AuditView } from "./audit-view";
import AuditLayout from "./layout";
import AuditLoading from "./loading";

test("audit keeps one stable focus target around loading and settled route content", () => {
  (globalThis as typeof globalThis & { React: typeof React }).React = React;
  const loading = renderToStaticMarkup(<AuditLayout><AuditLoading /></AuditLayout>);
  const settled = renderToStaticMarkup(<AuditLayout><AuditView filters={parseAuditFilters({})} rows={[]} hasNext={false} /></AuditLayout>);
  for (const html of [loading, settled]) {
    assert.equal((html.match(/<main\b/gu) ?? []).length, 1);
    assert.match(html, /<main class="admin-main" id="admin-content" tabindex="-1">/u);
    assert.match(html, /<h1>Auditoria<\/h1>/u);
  }
  assert.doesNotMatch(loading, /Carregando eventos/u, "loading exposes aria-busy without a filler status line");
});

test("audit investigation renders safe references and collapsed details without raw legacy payloads", () => {
  (globalThis as typeof globalThis & { React: typeof React }).React = React;
  const html = renderToStaticMarkup(<AuditView filters={parseAuditFilters({ q: "AUTH" })} hasNext rows={[{
    id: "event-12345678", eventType: "AUTH_LOGIN_FAILURE", result: "FAILURE", resource: "hub", createdAt: new Date("2026-01-01T02:03:00Z"), actorUserId: "actor-123", actorEmailHash: null, actorRef: null, actorRole: null, category: "AUTH", severity: "WARNING", action: "auth.login.failure", reason: "rejected", schemaVersion: 1, requestId: null, sessionRef: null, deviceRef: null, targetRef: null, service: null, route: null, method: null, networkProvenance: "unavailable", beforeState: null, afterState: null,
    metadata: { source: "hub-login", private: "private@example.invalid", password: "synthetic-secret" }
  }]} />);
  assert.doesNotMatch(html, /private@example|synthetic-secret|<details open/u);
  assert.match(html, /31\/12\/2025, 22:03/u);
  assert.match(html, /Data inicial \(UTC−4\)/u);
  assert.match(html, /Conta [a-f0-9]{12}/u);
  assert.match(html, /name="q"/u);
  assert.match(html, /Próxima página/u);
  assert.match(html, /Detalhes seguros/u);
  assert.doesNotMatch(html, /Investigue eventos|Horários em|Tipo, ação, referência|Nunca insira e-mails|Use system|Informe as duas datas|evento\(s\) nesta página|filtro\(s\) ativo\(s\)/u);
});

test("audit export is one button with a format choice, preserved filters, CSRF and no help paragraph", () => {
  (globalThis as typeof globalThis & { React: typeof React }).React = React;
  const html = renderToStaticMarkup(<AuditView filters={parseAuditFilters({ q: "AUTH", result: "FAILURE", sort: "oldest", page: "3" })} rows={[]} hasNext={false} csrf="csrf-test" />);
  const form = html.match(/<form\b[^>]*action="\/admin\/audit\/export"[^>]*>[\s\S]*?<\/form>/u)?.[0] ?? "";
  assert.ok(form, "export form must post to the export route");
  assert.match(form, /method="post"/u);
  assert.match(form, /name="csrfToken" value="csrf-test"/u);
  assert.match(form, /name="q" value="AUTH"/u);
  assert.match(form, /name="result" value="FAILURE"/u);
  assert.match(form, /name="sort" value="oldest"/u);
  assert.doesNotMatch(form, /name="page"/u);
  assert.match(form, /<select\b[^>]*name="format"/u);
  for (const format of ["csv", "xlsx", "json", "pdf"]) assert.match(form, new RegExp(`value="${format}"`, "u"));
  assert.equal((form.match(/<button\b/gu) ?? []).length, 1);
  assert.match(form, /aria-label="Exportar auditoria"/u);
  assert.match(form, /<label>Formato/u);
  assert.doesNotMatch(form, /lang="en"|>Format<|>Export<|10\.000|10,000/u);
  assert.doesNotMatch(form, /<p\b/u);
  assert.match(html, /Nenhum evento corresponde aos filtros\./u);
  assert.doesNotMatch(html, /Ajuste a busca ou limpe os filtros\./u);
});
