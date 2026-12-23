import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import test from "node:test";
import { AccountSecurityFeedback } from "./google-link-feedback";

test("Google account linking copy distinguishes fresh linking proof from the sign-in factor", () => {
  const page = readFileSync(new URL("./page.tsx", import.meta.url), "utf8");
  assert.match(page, /Para entrar com Google, confirme o segundo fator registrado para esta conta Virki\./u);
  assert.match(page, /A vinculação exige uma sessão recente confirmada por MFA ou passkey\./u);
  assert.doesNotMatch(page, /A verificacao de MFA ou passkey continua obrigatoria para entrar/u);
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
