import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import test from "node:test";
import { AccountSecurityFeedback, GoogleIdentityUnlinkControl } from "./google-link-feedback";

test("Google account section keeps its action without redundant help copy", () => {
  const page = readFileSync(new URL("./page.tsx", import.meta.url), "utf8");
  assert.match(page, /<h2 id="google-identity-title">Login com Google<\/h2>/u);
  assert.match(page, /<button className="button-secondary" type="submit">Vincular conta Google<\/button>/u);
  assert.doesNotMatch(page, /Para entrar com Google, confirme o segundo fator registrado para esta conta Virki\.|A vinculação exige uma sessão recente confirmada por MFA ou passkey\.|A verificacao de MFA ou passkey continua obrigatoria para entrar|Encerra outras sess\u00f5es iniciadas com Google\. Exige MFA ou passkey recente/u);
});

test("Google link failure announces only its specific accessible message", { timeout: 20_000 }, () => {
  const html = renderToStaticMarkup(React.createElement(AccountSecurityFeedback, { error: "google-link" }));
  assert.equal((html.match(/role="alert"/gu) ?? []).length, 1);
  assert.match(html, /Não foi possível vincular essa conta Google\. Confirme sua sessão/u);
  assert.doesNotMatch(html, /Confira o c\u00f3digo/u);
});

test("Google link success announces only its specific accessible message", { timeout: 20_000 }, () => {
  const html = renderToStaticMarkup(React.createElement(AccountSecurityFeedback, { status: "google-linked" }));
  assert.equal((html.match(/role="status"/gu) ?? []).length, 1);
  assert.match(html, /Conta Google vinculada/u);
  assert.doesNotMatch(html, /Altera\u00e7\u00e3o conclu\u00edda/u);
});

test("Google unlink asks for explicit confirmation in an accessible form", () => {
  const html = renderToStaticMarkup(React.createElement(GoogleIdentityUnlinkControl, { csrf: "session-csrf" }));
  assert.ok(html.includes('action="/api/account/security/google/unlink" method="post"'));
  assert.match(html, /name="csrfToken" value="session-csrf"/u);
  assert.match(html, /<label class="form-checkbox"><input type="checkbox"[^>]*required=""/u);
  assert.match(html, /name="confirmed" value="yes"/u);
  assert.match(html, /Confirmo que quero desvincular esta conta Google e encerrar as outras sess\u00f5es iniciadas com Google/u);
  assert.match(html, /Desvincular conta Google/u);
});

test("form-stack checkboxes stay compact and inline with their labels", () => {
  const css = readFileSync(new URL("../../globals.css", import.meta.url), "utf8");
  assert.match(css, /\.form-stack input\[type="checkbox"\]\s*\{[^}]*width:\s*1\.2rem;[^}]*height:\s*1\.2rem;/u);
  assert.match(css, /\.form-stack label\.form-checkbox\s*\{[^}]*display:\s*flex;/u);
});

test("Google unlink success names the sessions that were revoked", () => {
  const html = renderToStaticMarkup(React.createElement(AccountSecurityFeedback, { status: "google-unlinked" }));
  assert.match(html, /Conta Google desvinculada/u);
  assert.match(html, /Outras sess\u00f5es iniciadas com Google foram encerradas/u);
  assert.match(html, /esta sess\u00e3o continua ativa/u);
});

test("generic account security statuses do not add filler success paragraphs", () => {
  for (const status of ["session", "device"]) {
    const html = renderToStaticMarkup(React.createElement(AccountSecurityFeedback, { status }));
    assert.equal(html, "");
  }
});

test("saving the e-mail delay is announced to screen readers without visible text", () => {
  const html = renderToStaticMarkup(React.createElement(AccountSecurityFeedback, { status: "email-delay" }));
  assert.equal(html, '<p class="sr-only" role="status">Preferência salva.</p>');
});
