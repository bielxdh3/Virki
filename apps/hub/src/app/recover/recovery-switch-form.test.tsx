import assert from "node:assert/strict";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import test from "node:test";
import { RecoverySwitchForm } from "./recovery-switch-form";

test("legacy link switch remains disabled in SSR until the shared Web Lock callback hydrates", () => {
  const prior = Object.getOwnPropertyDescriptor(globalThis, "React");
  Object.defineProperty(globalThis, "React", { configurable: true, value: React });
  try {
    const markup = renderToStaticMarkup(<RecoverySwitchForm
      csrf="csrf-test"
      csrfFieldName="csrfToken"
      requestId="legacy-request"
      purpose="RECOVERY"
      hasOtherActiveRecovery={false}
    />);
    assert.match(markup, /name="csrfToken" value="csrf-test"/u);
    assert.match(markup, /name="requestId" value="legacy-request"/u);
    const submit = markup.match(/<button\b[^>]*type="submit"[^>]*>/u)?.[0];
    assert.ok(submit, "legacy switch submit control must exist");
    assert.match(submit, /\bdisabled=""/u,
      "SSR must not permit native submit before navigator.locks client handler exists");
  } finally {
    if (prior) Object.defineProperty(globalThis, "React", prior);
    else Reflect.deleteProperty(globalThis, "React");
  }
});

test("invitation link confirmation uses activation language", () => {
  const prior = Object.getOwnPropertyDescriptor(globalThis, "React");
  Object.defineProperty(globalThis, "React", { configurable: true, value: React });
  try {
    const markup = renderToStaticMarkup(<RecoverySwitchForm
      csrf="csrf-test"
      csrfFieldName="csrfToken"
      requestId="invitation-request"
      purpose="INVITATION"
      hasOtherActiveRecovery={false}
    />);
    assert.match(markup, /Confirme a abertura deste convite para ativar sua conta/u);
    assert.doesNotMatch(markup, /Outro link est\u00e1 aberto|Nenhuma solicita\u00e7\u00e3o anterior foi substitu\u00edda/u);
    assert.match(markup, /Continuar ativa\u00e7\u00e3o/u);
  } finally {
    if (prior) Object.defineProperty(globalThis, "React", prior);
    else Reflect.deleteProperty(globalThis, "React");
  }
});

test("recovery link confirmation keeps recovery language", () => {
  const prior = Object.getOwnPropertyDescriptor(globalThis, "React");
  Object.defineProperty(globalThis, "React", { configurable: true, value: React });
  try {
    const markup = renderToStaticMarkup(<RecoverySwitchForm
      csrf="csrf-test"
      csrfFieldName="csrfToken"
      requestId="recovery-request"
      purpose="RECOVERY"
      hasOtherActiveRecovery={false}
    />);
    assert.match(markup, /Confirme a abertura deste link para continuar a recupera\u00e7\u00e3o/u);
    assert.doesNotMatch(markup, /Nenhuma recupera\u00e7\u00e3o foi substitu\u00edda/u);
    assert.match(markup, />Continuar com este link<\/button>/u);
  } finally {
    if (prior) Object.defineProperty(globalThis, "React", prior);
    else Reflect.deleteProperty(globalThis, "React");
  }
});

test("invitation warning uses neutral browser progress language", () => {
  const prior = Object.getOwnPropertyDescriptor(globalThis, "React");
  Object.defineProperty(globalThis, "React", { configurable: true, value: React });
  try {
    const markup = renderToStaticMarkup(<RecoverySwitchForm
      csrf="csrf-test"
      csrfFieldName="csrfToken"
      requestId="invitation-request"
      purpose="INVITATION"
      hasOtherActiveRecovery
    />);
    assert.match(markup, /Continuar com este convite vai encerrar o progresso atual neste navegador/u);
    assert.doesNotMatch(markup, /progresso atual de recupera\u00e7\u00e3o/u);
  } finally {
    if (prior) Object.defineProperty(globalThis, "React", prior);
    else Reflect.deleteProperty(globalThis, "React");
  }
});
