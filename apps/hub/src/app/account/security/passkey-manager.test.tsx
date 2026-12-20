import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { PasskeyManager } from "./passkey-manager";
import { PasskeyLogin } from "../../login/passkey-login";
import { passkeyManagerProofPayload } from "./passkey-manager-proof";

const base = { csrfToken: "test-csrf", initialPasskeys: [], requiresTotp: true };

function renderPasskeys(role: "USER" | "ADMIN", nativePerimeter: boolean, adminMfaEnrollmentOnly = false, adminElevationOnly = false): string {
  // The repository's tsx test runner uses classic JSX, unlike Next's app build.
  // Match the existing security-controls.test.tsx harness without changing UI code.
  const globals = globalThis as typeof globalThis & { React?: typeof React };
  const previous = Object.getOwnPropertyDescriptor(globalThis, "React");
  globals.React = React;
  try {
    return renderToStaticMarkup(React.createElement(PasskeyManager, {
      ...base, role, nativePerimeter,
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

test("ADMIN passkey copy distinguishes Access and native trust boundaries", () => {
  const access = renderPasskeys("ADMIN", false);
  const native = renderPasskeys("ADMIN", true);

  for (const html of [access, native]) {
    assert.match(html, /ADMIN_CREDENTIAL_CHANGE/u);
    assert.match(html, /senha normal e do TOTP/u);
    assert.match(html, /credencial administrativa/u);
  }
  assert.match(access, /Cloudflare Access continua obrigatório/u);
  assert.doesNotMatch(native, /Cloudflare Access continua obrigatório/u);
  assert.match(native, /não exige JWT do Cloudflare Access/u);
  assert.match(native, /Virki autentica o ADMIN/u);
  assert.doesNotMatch(native, /perímetro externo de rede/u);
});

test("USER passkey copy is independent of the ADMIN perimeter", () => {
  const user = renderPasskeys("USER", true);
  const copy = visibleText(user);
  assert.match(copy, /Use chaves de acesso no portal/u);
  assert.match(copy, /Nenhuma chave de acesso cadastrada/u);
  assert.doesNotMatch(copy, /passkeys?/iu);
  assert.doesNotMatch(user, /Cloudflare Access|perímetro externo de rede/u);
});

test("login offers Portuguese only copy for the access key", () => {
  const globals = globalThis as typeof globalThis & { React?: typeof React };
  const previous = Object.getOwnPropertyDescriptor(globalThis, "React");
  globals.React = React;
  try {
    for (const role of ["USER", "ADMIN"] as const) {
      const copy = visibleText(renderToStaticMarkup(React.createElement(PasskeyLogin, { role, returnTo: "/" })));
      assert.match(copy, /Entrar com chave de acesso|Entrar no Hub com chave de acesso/u);
      assert.doesNotMatch(copy, /passkeys?/iu);
    }
  } finally {
    if (previous) Object.defineProperty(globalThis, "React", previous);
    else Reflect.deleteProperty(globalThis, "React");
  }
});

test("restricted ADMIN enrollment exposes a passkey setup path without ordinary ADMIN elevation", () => {
  const html = renderPasskeys("ADMIN", false, true);
  const copy = visibleText(html);
  assert.match(copy, /Cadastre uma chave de acesso neste Hub para entrar na conta ADMIN/u);
  assert.match(copy, /Cadastrar chave de acesso para o Hub/u);
  assert.doesNotMatch(copy, /passkeys?/iu);
  assert.doesNotMatch(html, /ADMIN_CREDENTIAL_CHANGE|credencial administrativa/u);
});

test("restricted ADMIN passkey enrollment receives the Hub security CSRF scope", () => {
  const page = readFileSync(new URL("./page.tsx", import.meta.url), "utf8");
  assert.match(page, /createSessionCsrfToken\("admin-security"\)/u);
  assert.match(page, /PasskeyManager csrfToken=\{passkeyCsrf\}/u);
});

test("ADMIN page sends the server-side perimeter decision to passkey copy", () => {
  const page = readFileSync(new URL("../../admin/security/page.tsx", import.meta.url), "utf8");
  assert.match(page, /nativePerimeter=\{isNativeHubPerimeterEnabled\(\)\}/u);
});

test("elevated ADMIN passkey manager hides and omits password proof", () => {
  const html = renderPasskeys("ADMIN", true, false, true);
  assert.match(html, /Gerencie as chaves de acesso deste Hub/u);
  assert.doesNotMatch(html, /Senha atual para autorizar altera/u);
  assert.doesNotMatch(html, /Para remover uma passkey é necessário confirmar sua senha/u);
  assert.match(html, /volte para a tarefa e confirme dois meios/u);
  assert.deepEqual(passkeyManagerProofPayload(true, "synthetic-password", "123456"), {});
  assert.deepEqual(passkeyManagerProofPayload(false, "synthetic-password", "123456"), {
    password: "synthetic-password", totpCode: "123456"
  });
});
