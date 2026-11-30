import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const page = readFileSync(new URL("./page.tsx", import.meta.url), "utf8");
const switchForm = readFileSync(new URL("./recovery-switch-form.tsx", import.meta.url), "utf8");
const security = readFileSync(new URL("../../../../../packages/auth/src/security.ts", import.meta.url), "utf8");
const email = readFileSync(new URL("../../../../../packages/auth/src/email.ts", import.meta.url), "utf8");

test("initial invitation confirmation takes its purpose from persisted server state", () => {
  assert.match(page, /state\?\.purpose \?\? candidate\?\.purpose/u);
  assert.match(page, /purpose=\{candidate!?\.purpose\}/u);
  assert.match(switchForm, /Confirme a abertura deste convite para ativar sua conta/u);
  assert.match(switchForm, /Continuar ativa\u00e7\u00e3o/u);
});

test("genuine recovery confirmation keeps recovery language", () => {
  assert.match(switchForm, /purpose === "INVITATION"[\s\S]*?Confirme a abertura deste convite/u);
  assert.match(switchForm, /Confirme a abertura deste link para continuar a recupera\u00e7\u00e3o/u);
  assert.match(switchForm, /Continuar recupera\u00e7\u00e3o/u);
});

test("first-password notification uses invitation purpose while recovery keeps password-change copy", () => {
  const consume = security.slice(security.indexOf("export async function consumeApprovedAccountRecovery("));
  assert.match(consume, /purpose: true/u);
  assert.match(consume, /current\.purpose === "INVITATION" \? \{ accountPurpose: current\.purpose \}/u);
  assert.match(email, /accountPurpose === "INVITATION"/u);
  assert.match(email, /Conta ativada/u);
  assert.match(email, /Senha alterada/u);
});
