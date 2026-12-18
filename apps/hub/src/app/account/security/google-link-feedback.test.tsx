import assert from "node:assert/strict";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import test from "node:test";
import { AccountSecurityFeedback } from "./google-link-feedback";

test("Google link failure announces only its specific accessible message", { timeout: 20_000 }, () => {
  const html = renderToStaticMarkup(React.createElement(AccountSecurityFeedback, { error: "google-link" }));
  assert.equal((html.match(/role="alert"/gu) ?? []).length, 1);
  assert.match(html, /Nao foi possivel vincular essa conta Google/u);
  assert.doesNotMatch(html, /Confira o c\u00f3digo/u);
});

test("Google link success announces only its specific accessible message", { timeout: 20_000 }, () => {
  const html = renderToStaticMarkup(React.createElement(AccountSecurityFeedback, { status: "google-linked" }));
  assert.equal((html.match(/role="status"/gu) ?? []).length, 1);
  assert.match(html, /Conta Google vinculada/u);
  assert.doesNotMatch(html, /Altera\u00e7\u00e3o conclu\u00edda/u);
});
