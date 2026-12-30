import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { PasskeyManager } from "./passkey-manager";
import { PasskeyLogin } from "../../login/passkey-login";
import { passkeyManagerProofPayload } from "./passkey-manager-proof";

const base = { csrfToken: "test-csrf", initialPasskeys: [], requiresTotp: true };

function renderPasskeys(role: "USER" | "ADMIN", adminMfaEnrollmentOnly = false, adminElevationOnly = false): string {
  // The repository's tsx test runner uses classic JSX, unlike Next's app build.
  // Match the existing security-controls.test.tsx harness without changing UI code.
  const globals = globalThis as typeof globalThis & { React?: typeof React };
  const previous = Object.getOwnPropertyDescriptor(globalThis, "React");
  globals.React = React;
  try {
    return renderToStaticMarkup(React.createElement(PasskeyManager, {
      ...base, role,
      requiresTotp: adminMfaEnrollmentOnly || adminElevationOnly ? false : base.requiresTotp,
      adminMfaEnrollmentOnly, adminElevationOnly
    }));
  } finally {
    if (previous) Object.defineProperty(globalThis, "React", previous);
    else Reflect.deleteProperty(globalThis, "React");
  }
}

function visibleText(html: string): string {
  return html.replace(/<[^>]+>/gu, " ");
}

test("passkey manager omits explanatory paragraphs and keeps fields and controls", () => {
  for (const html of [renderPasskeys("ADMIN"), renderPasskeys("USER")]) {
    assert.doesNotMatch(html, /<p\b/u);
    assert.match(html, /Nome da chave de acesso/u);
    assert.match(html, /Adicionar chave de acesso/u);
  }
  assert.doesNotMatch(renderPasskeys("ADMIN"), /Cloudflare Access|ADMIN_CREDENTIAL_CHANGE|perímetro externo/u);
});

test("empty passkey manager keeps its count without an empty-state paragraph", () => {
  const user = renderPasskeys("USER");
  assert.match(user, /Chaves de acesso \(0\)/u);
  assert.doesNotMatch(user, /Nenhuma chave de acesso cadastrada|Use chaves de acesso/u);
});

test("passkey login keeps one discoverable button and an explicit account-selection path", () => {
  const globals = globalThis as typeof globalThis & { React?: typeof React };
  const previous = Object.getOwnPropertyDescriptor(globalThis, "React");
  globals.React = React;
  try {
    for (const role of ["USER", "ADMIN"] as const) {
      const markup = renderToStaticMarkup(React.createElement(PasskeyLogin, { role, returnTo: "/" }));
      const copy = visibleText(markup);
      assert.match(copy, /Entrar com chave de acesso|Entrar no Hub com chave de acesso/u);
      assert.match(copy, /Selecionar chave por conta/u);
      assert.equal((markup.match(/<button\b/gu) ?? []).length, 1, "passkey login keeps a single primary button");
      assert.match(markup, /<button class="button-primary" type="button">/u, "autofilled fields do not disable discoverable login");
      assert.doesNotMatch(copy, /passkeys?/iu);
    }
  } finally {
    if (previous) Object.defineProperty(globalThis, "React", previous);
    else Reflect.deleteProperty(globalThis, "React");
  }
});

test("restricted ADMIN enrollment exposes a passkey setup path without ordinary ADMIN elevation", () => {
  const html = renderPasskeys("ADMIN", true);
  const copy = visibleText(html);
  assert.match(copy, /Cadastrar chave de acesso para o Hub/u);
  assert.doesNotMatch(copy, /passkeys?/iu);
  assert.doesNotMatch(html, /ADMIN_CREDENTIAL_CHANGE|credencial administrativa/u);
});

test("restricted ADMIN passkey enrollment receives the Hub security CSRF scope", () => {
  const page = readFileSync(new URL("./page.tsx", import.meta.url), "utf8");
  assert.match(page, /createSessionCsrfToken\("admin-security"\)/u);
  assert.match(page, /PasskeyManager csrfToken=\{passkeyCsrf\}/u);
});

test("elevated ADMIN passkey manager hides and omits password proof", () => {
  const html = renderPasskeys("ADMIN", false, true);
  assert.doesNotMatch(html, /Senha atual para autorizar altera/u);
  assert.doesNotMatch(html, /Para remover uma passkey é necessário confirmar sua senha/u);
  assert.deepEqual(passkeyManagerProofPayload(true, "synthetic-password", "123456"), {});
  assert.deepEqual(passkeyManagerProofPayload(false, "synthetic-password", "123456"), {
    password: "synthetic-password", totpCode: "123456"
  });
});
