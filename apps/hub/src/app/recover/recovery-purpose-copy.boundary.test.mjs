import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";
import test from "node:test";

const page = readFileSync(new URL("./page.tsx", import.meta.url), "utf8");
const switchForm = readFileSync(new URL("./recovery-switch-form.tsx", import.meta.url), "utf8");
const verificationForm = readFileSync(new URL("./recovery-verification-form.tsx", import.meta.url), "utf8");
const completionForm = readFileSync(new URL("./recovery-completion-form.tsx", import.meta.url), "utf8");
const security = readFileSync(new URL("../../../../../packages/auth/src/security.ts", import.meta.url), "utf8");
const email = readFileSync(new URL("../../../../../packages/auth/src/email.ts", import.meta.url), "utf8");

test("recovery confirmation omits the next-step explanation", () => {
  for (const source of [page, verificationForm]) {
    assert.equal(source.includes("Se aprovada, voc\u00ea receber\u00e1"), false, "approval wording must stay out of the status line");
  }
});

test("unsupported-browser alert distinguishes invitation activation from recovery", () => {
  const alert = completionForm.match(/state\.status === "browser-error" \? <p className="form-error" role="alert">([^\n]+)<\/p>/u)?.[1];
  assert.ok(alert, "the unsupported-browser fallback remains an accessible alert");
  const message = (purpose) => alert.startsWith("{")
    ? runInNewContext(alert.slice(1, -1), { purpose })
    : alert;
  assert.equal(message("INVITATION"), "Não foi possível ativar sua conta neste navegador. Use uma versão atualizada com acesso seguro (HTTPS).");
  assert.equal(message("RECOVERY"), "Não foi possível concluir a recuperação neste navegador. Use uma versão atualizada com acesso seguro (HTTPS).");
});

test("completion status distinguishes invitation activation from account recovery", () => {
  const status = completionForm.match(/state\.status === "completed" \? <p role="status">([^\n]+)<\/p>/u)?.[1];
  assert.ok(status, "the completion message remains exposed as an accessible status");
  const message = (purpose) => status.startsWith("{")
    ? runInNewContext(status.slice(1, -1), { purpose })
    : status;
  assert.equal(message("INVITATION"), "Conta ativada. Abrindo sua conta…");
  assert.equal(message("RECOVERY"), "Recuperação concluída. Abrindo sua conta…");
});

test("active recovery warning compares trusted request IDs and reuses the candidate lookup", async () => {
  const activeRequestIdExpression = page.match(/const activeRequestId = ([\s\S]*?);/u)?.[1];
  const otherActiveExpression = page.match(/const hasOtherActiveRecovery = ([\s\S]*?);/u)?.[1];
  assert.ok(activeRequestIdExpression, "page must resolve the trusted active request ID");
  assert.ok(otherActiveExpression, "page must compare active and candidate IDs");

  const resolveActiveRequestId = async (context) => await runInNewContext(
    `(async () => (${activeRequestIdExpression}))()`, context
  );
  const candidate = { id: "invitation-request", purpose: "INVITATION" };
  let lookups = 0;
  const sameId = await resolveActiveRequestId({
    proven: null, requestKey: "same-key", candidateKey: "same-key", candidate,
    now: new Date(), expectedRole: "USER",
    getAccountRecoveryRequestId: async () => { lookups++; return candidate; }
  });
  assert.equal(sameId, candidate.id, "same cookie key reuses its candidate row");
  assert.equal(lookups, 0, "same key must not trigger a duplicate legacy lookup");
  assert.equal(runInNewContext(otherActiveExpression, { candidate, activeRequestId: sameId }), false);

  let absentCandidateLookups = 0;
  const absentCandidateId = await resolveActiveRequestId({
    proven: null, requestKey: "ordinary-recovery-key", candidateKey: "candidate-key", candidate: null,
    now: new Date(), expectedRole: "USER",
    getAccountRecoveryRequestId: async () => {
      absentCandidateLookups++;
      return { id: "ordinary-recovery-request" };
    }
  });
  assert.equal(absentCandidateId, undefined, "without a candidate, no active ID is needed for a switch warning");
  assert.equal(absentCandidateLookups, 0, "ordinary recovery pages must not perform the switch-only lookup");

  const sameIdDifferentKey = await resolveActiveRequestId({
    proven: null, requestKey: "different-key", candidateKey: "candidate-key", candidate,
    now: new Date(), expectedRole: "USER",
    getAccountRecoveryRequestId: async () => ({ id: candidate.id })
  });
  assert.equal(sameIdDifferentKey, candidate.id);
  assert.equal(runInNewContext(otherActiveExpression, { candidate, activeRequestId: sameIdDifferentKey }), false,
    "different cookie keys for the same request must not show an other-link warning");

  const differentId = await resolveActiveRequestId({
    proven: null, requestKey: "other-key", candidateKey: "candidate-key", candidate,
    now: new Date(), expectedRole: "USER",
    getAccountRecoveryRequestId: async () => ({ id: "other-active-request" })
  });
  assert.equal(runInNewContext(otherActiveExpression, { candidate, activeRequestId: differentId }), true);

  const invalidId = await resolveActiveRequestId({
    proven: null, requestKey: "expired-key", candidateKey: "candidate-key", candidate,
    now: new Date(), expectedRole: "USER",
    getAccountRecoveryRequestId: async () => null
  });
  assert.equal(invalidId, undefined);
  assert.equal(runInNewContext(otherActiveExpression, { candidate, activeRequestId: invalidId }), false);

  let provenLookup = 0;
  const provenId = await resolveActiveRequestId({
    proven: { requestId: "proven-active-request" }, requestKey: "other-key", candidateKey: "candidate-key", candidate,
    now: new Date(), expectedRole: "USER",
    getAccountRecoveryRequestId: async () => { provenLookup++; return { id: "wrong-legacy-request" }; }
  });
  assert.equal(provenId, "proven-active-request");
  assert.equal(provenLookup, 0, "a proven multi-method request is authoritative");
});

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
  const invitationConflictStatus = runInNewContext(statusExpression, {
    purpose: "INVITATION", hasOtherActiveRecovery: true
  });
  assert.equal(invitationConflictStatus,
    "Outro link está aberto nesta sessão. Continuar com este convite vai encerrar o progresso atual neste navegador.");
  assert.doesNotMatch(invitationConflictStatus, /progresso atual de recuperação/u,
    "the existing cookie's purpose is not established by the invitation candidate");
});

test("initial invitation confirmation takes its purpose from persisted server state", () => {
  assert.match(page, /state\?\.purpose \?\? \(confirmRecoverySwitch \? candidate\?\.purpose : undefined\)/u);
  assert.match(page, /hasOtherActiveRecovery=\{hasOtherActiveRecovery\}/u);
  assert.match(page, /purpose=\{candidate!?\.purpose\}/u);
  assert.match(switchForm, /Confirme a abertura deste convite para ativar sua conta/u);
  assert.match(switchForm, /Continuar ativa\u00e7\u00e3o/u);
});

test("genuine recovery confirmation keeps recovery language", () => {
  assert.match(switchForm, /purpose === "INVITATION"[\s\S]*?Confirme a abertura deste convite/u);
  assert.match(switchForm, /Confirme a abertura deste link para continuar a recupera\u00e7\u00e3o/u);
  assert.match(switchForm, /"Continuar ativa\u00e7\u00e3o" : "Continuar com este link"/u);
});

test("first-password notification uses invitation purpose while recovery keeps password-change copy", () => {
  const consume = security.slice(security.indexOf("export async function consumeApprovedAccountRecovery("));
  assert.match(consume, /purpose: true/u);
  assert.match(consume, /kind: current\.purpose === "INVITATION" \? "ACCOUNT_ACTIVATED" : "PASSWORD_CHANGED"/u);
  assert.match(email, /kind === "ACCOUNT_ACTIVATED"/u);
  assert.match(email, /Conta ativada/u);
  assert.match(email, /Senha alterada/u);
});
