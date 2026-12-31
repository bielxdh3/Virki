import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import test from "node:test";
import * as controls from "./security-controls";
import * as accountSecurityErrors from "./account-security-error-message";

const { AccountSecurityErrorMessage } = accountSecurityErrors;

const { TotpControls } = controls;

test("a reloaded pending TOTP setup offers an explicit password-checked restart", () => {
  const testGlobals = globalThis as typeof globalThis & { React?: typeof React };
  const reactDescriptor = Object.getOwnPropertyDescriptor(globalThis, "React");
  testGlobals.React = React;
  try {
    const html = renderToStaticMarkup(React.createElement(TotpControls, { csrf: "test-csrf", active: false, pending: true }));
    assert.match(html, /id="totp"/u);
    assert.match(html, /A chave pendente não pode ser recuperada após recarregar esta página/u);
    assert.match(html, /name="password"/u);
    assert.match(html, /Reiniciar configuração do autenticador/u);
    assert.doesNotMatch(html, /name="code"/u, "the page does not imply that it can confirm a key it no longer has");
  } finally {
    if (reactDescriptor) Object.defineProperty(globalThis, "React", reactDescriptor);
    else Reflect.deleteProperty(globalThis, "React");
  }
});

test("bulk session revocation asks for deliberate confirmation and current password", () => {
  const component = (controls as Record<string, unknown>).SessionRevocationControl as React.ComponentType<{ csrf: string; otherSessionCount: number; role: string }>;
  assert.equal(typeof component, "function");
  const testGlobals = globalThis as typeof globalThis & { React?: typeof React };
  const reactDescriptor = Object.getOwnPropertyDescriptor(globalThis, "React");
  testGlobals.React = React;
  try {
    const html = renderToStaticMarkup(React.createElement(component, { csrf: "csrf-example", otherSessionCount: 55, role: "USER" }));
    assert.match(html, /<details[\s>]/u);
    assert.match(html, /<summary[^>]*>Encerrar todas as outras sessões<\/summary>/u);
    assert.match(html, /name="csrfToken" value="csrf-example"/u);
    assert.match(html, /<input[^>]*type="password"[^>]*required=""[^>]*name="password"/u);
    assert.match(html, /<input[^>]*type="checkbox"[^>]*required=""[^>]*name="confirmed"/u);
    assert.doesNotMatch(html, /Esta sessão continuará ativa/u);
    assert.doesNotMatch(html, /tokenHash|userAgent|192\.0\.2\./u);
  } finally {
    if (reactDescriptor) Object.defineProperty(globalThis, "React", reactDescriptor);
    else Reflect.deleteProperty(globalThis, "React");
  }
});

test("account password change presents only labeled password fields and the submit action", () => {
  const component = (controls as Record<string, unknown>).AccountPasswordChangeControl as React.ComponentType<{ csrf: string }>;
  assert.equal(typeof component, "function");
  const testGlobals = globalThis as typeof globalThis & { React?: typeof React };
  const reactDescriptor = Object.getOwnPropertyDescriptor(globalThis, "React");
  testGlobals.React = React;
  try {
    const html = renderToStaticMarkup(React.createElement(component, { csrf: "csrf-password" }));
    assert.match(html, /Trocar senha/u);
    assert.match(html, /name="csrfToken" value="csrf-password"/u);
    assert.match(html, /name="currentPassword"/u);
    assert.match(html, /autoComplete="current-password"/u);
    assert.match(html, /name="newPassword"/u);
    assert.match(html, /name="confirmPassword"/u);
    assert.match(html, /<button[^>]*type="submit"[^>]*>Trocar senha<\/button>/u);
    assert.doesNotMatch(html, /<p(?:\s|>)/u, "the form has no helper or explanatory copy");
  } finally {
    if (reactDescriptor) Object.defineProperty(globalThis, "React", reactDescriptor);
    else Reflect.deleteProperty(globalThis, "React");
  }
});

test("ADMIN account security does not render the USER bulk revocation control", () => {
  const component = (controls as Record<string, unknown>).SessionRevocationControl as React.ComponentType<{ csrf: string; otherSessionCount: number; role: string }>;
  const testGlobals = globalThis as typeof globalThis & { React?: typeof React };
  const reactDescriptor = Object.getOwnPropertyDescriptor(globalThis, "React");
  testGlobals.React = React;
  try {
    const html = renderToStaticMarkup(React.createElement(component, { csrf: "csrf-example", otherSessionCount: 1, role: "ADMIN" }));
    assert.equal(html, "");
  } finally {
    if (reactDescriptor) Object.defineProperty(globalThis, "React", reactDescriptor);
    else Reflect.deleteProperty(globalThis, "React");
  }
});

test("restricted ADMIN security announces a rejected recovery email finalization", () => {
  assert.equal(typeof AccountSecurityErrorMessage, "function", "account security errors must render through an alert component");
  const testGlobals = globalThis as typeof globalThis & { React?: typeof React };
  const reactDescriptor = Object.getOwnPropertyDescriptor(globalThis, "React");
  testGlobals.React = React;
  try {
    const html = renderToStaticMarkup(React.createElement(AccountSecurityErrorMessage, { error: "email-change" }));
    assert.match(html, /role="alert"/u);
    assert.match(html, /Não foi possível concluir a troca de e-mail/u);
    assert.doesNotMatch(html, /\u00c3/u);
  } finally {
    if (reactDescriptor) Object.defineProperty(globalThis, "React", reactDescriptor);
    else Reflect.deleteProperty(globalThis, "React");
  }
});

test("account security screens omit explanatory paragraphs removed by issue 235", () => {
  const component = (controls as Record<string, unknown>).RecoveryEmailRebindControl as React.ComponentType<{ csrf: string }>;
  assert.equal(typeof component, "function");
  const testGlobals = globalThis as typeof globalThis & { React?: typeof React };
  const reactDescriptor = Object.getOwnPropertyDescriptor(globalThis, "React");
  testGlobals.React = React;
  try {
    const html = renderToStaticMarkup(React.createElement(component, { csrf: "csrf-rebind" }));
    assert.match(html, /Confirmar novo e-mail e sair/u, "the rebind confirmation names its side effect");
    assert.doesNotMatch(html, /<p(?:\s|>)/u, "the recovery email form has no helper paragraphs");
    assert.doesNotMatch(html, /20 minutos|ser\u00e1 desconectado|O c\u00f3digo ser\u00e1 enviado ao novo endere\u00e7o/u);
  } finally {
    if (reactDescriptor) Object.defineProperty(globalThis, "React", reactDescriptor);
    else Reflect.deleteProperty(globalThis, "React");
  }
  const page = readFileSync(new URL("./page.tsx", import.meta.url), "utf8");
  for (const removed of [
    "O painel permanece bloqueado at\u00e9 concluir uma dessas op\u00e7\u00f5es",
    "O acesso ADMIN exige e-mail confirmado e TOTP ou chave de acesso",
    "Seu e-mail e o fator ADMIN est\u00e3o prontos",
    "Esta sess\u00e3o restrita n\u00e3o acessa o painel",
    "Esta sess\u00e3o confirmou a senha e o e-mail",
    "O endere\u00e7o ainda n\u00e3o foi confirmado",
    "Desvincular o Google cancela tentativas pendentes",
    "Encerra outras sess\u00f5es iniciadas com Google",
    "Exige MFA ou passkey recente e outra forma de entrar"
  ]) {
    assert.equal(page.includes(removed), false, `account security page still renders: ${removed}`);
  }
  const home = readFileSync(new URL("../../page.tsx", import.meta.url), "utf8");
  assert.doesNotMatch(home, /aria-hidden="true">Indispon\u00edvel/u, "the unavailable state is readable by assistive technology");
  const controlsSource = readFileSync(new URL("./security-controls.tsx", import.meta.url), "utf8");
  assert.equal(controlsSource.includes("Guarde-os fora deste dispositivo"), false);
});

test("a rejected recovery email waiting-period update has a specific announced message", () => {
  const component = (accountSecurityErrors as Record<string, unknown>).RecoveryEmailDelayErrorMessage as React.ComponentType<{ error?: string }>;
  assert.equal(typeof component, "function", "recovery email delay errors must render through an alert component");
  const testGlobals = globalThis as typeof globalThis & { React?: typeof React };
  const reactDescriptor = Object.getOwnPropertyDescriptor(globalThis, "React");
  testGlobals.React = React;
  try {
    const html = renderToStaticMarkup(React.createElement(component, { error: "email-delay" }));
    assert.match(html, /role="alert"/u);
    assert.match(html, /N\u00e3o foi poss\u00edvel salvar o prazo de espera\. Tente novamente\./u);
    assert.doesNotMatch(html, /c[o\u00f3]digo/u, "a settings failure must not tell the user to check a code");
    assert.equal(renderToStaticMarkup(React.createElement(component, { error: "sessions" })), "");
  } finally {
    if (reactDescriptor) Object.defineProperty(globalThis, "React", reactDescriptor);
    else Reflect.deleteProperty(globalThis, "React");
  }
});
