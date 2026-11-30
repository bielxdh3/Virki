import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";
import test from "node:test";

const page = readFileSync(new URL("./page.tsx", import.meta.url), "utf8");
const switchForm = readFileSync(new URL("./recovery-switch-form.tsx", import.meta.url), "utf8");
const security = readFileSync(new URL("../../../../../packages/auth/src/security.ts", import.meta.url), "utf8");
const email = readFileSync(new URL("../../../../../packages/auth/src/email.ts", import.meta.url), "utf8");

test("recovery page only displays candidate purpose for a matching switch request", () => {
  const confirmationExpression = page.match(/const confirmRecoverySwitch = Boolean\(([\s\S]*?)\);/u)?.[1];
  const headingPurposeExpression = page.match(/id="recover-title">\{(\(state\?\.purpose \?\? \(confirmRecoverySwitch \? candidate\?\.purpose : undefined\)\))\s*===\s*"INVITATION"/u)?.[1];
  assert.ok(confirmationExpression, "page must compute the switch confirmation from candidate and request ID");
  assert.ok(headingPurposeExpression, "page heading must derive its purpose from persisted state");

  // This mirrors the valid server-side candidate row resolved from the cookie.
  const candidateCookie = { id: "persisted-invitation-request", purpose: "INVITATION" };
  const mismatchedParams = { switch: "1", requestId: "different-request" };
  const confirmed = runInNewContext(`Boolean(${confirmationExpression})`, { candidate: candidateCookie, params: mismatchedParams });
  const mismatchedPurpose = runInNewContext(headingPurposeExpression, { state: null, candidate: candidateCookie, confirmRecoverySwitch: confirmed });
  assert.equal(confirmed, false, "a valid candidate cookie cannot confirm a different request ID");
  assert.equal(mismatchedPurpose, undefined, "an unmatched candidate must not supply the page heading purpose");
  const persistedRecoveryPurpose = runInNewContext(headingPurposeExpression, {
    state: { purpose: "RECOVERY" }, candidate: candidateCookie, confirmRecoverySwitch: confirmed
  });
  assert.equal(persistedRecoveryPurpose, "RECOVERY", "persisted request state keeps priority over an unmatched candidate");

  const matchedParams = { switch: "1", requestId: candidateCookie.id };
  const matched = runInNewContext(`Boolean(${confirmationExpression})`, { candidate: candidateCookie, params: matchedParams });
  const matchedPurpose = runInNewContext(headingPurposeExpression, { state: null, candidate: candidateCookie, confirmRecoverySwitch: matched });
  assert.equal(matchedPurpose, "INVITATION", "a matching confirmation still uses the persisted invitation purpose");
});

test("invitation switch copy does not claim an unverified browser flow is recovery", () => {
  const statusExpression = switchForm.match(/const status = ([\s\S]*?);/u)?.[1];
  assert.ok(statusExpression, "switch form must derive status text from its purpose and existing-flow state");
  const invitationConflictStatus = runInNewContext(statusExpression, { purpose: "INVITATION", hasExistingRecovery: true });
  assert.equal(invitationConflictStatus,
    "Outro link está aberto nesta sessão. Continuar com este convite vai encerrar o progresso atual neste navegador.");
  assert.doesNotMatch(invitationConflictStatus, /progresso atual de recuperação/u,
    "the existing cookie's purpose is not established by the invitation candidate");
});

test("initial invitation confirmation takes its purpose from persisted server state", () => {
  assert.match(page, /state\?\.purpose \?\? \(confirmRecoverySwitch \? candidate\?\.purpose : undefined\)/u);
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
