import assert from "node:assert/strict";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import test from "node:test";
import { readFileSync } from "node:fs";
import { parseRecoveryStartMethod, recoveryMethodFromPolicy, recoveryPolicyFromMethod, RECOVERY_RESTART_METHOD_SUFFIX } from "./recovery-method-selection";
import { RecoveryRequestForm, truncateRecoveryComment, type RecoveryRequestMethod } from "./recovery-request-form";

function renderForm(availableMethods: RecoveryRequestMethod[], hasOtherActiveAdmin: boolean, initialMethod?: RecoveryRequestMethod, hasExistingBrowserRecovery = false): string {
  const original = Object.getOwnPropertyDescriptor(globalThis, "React");
  Object.defineProperty(globalThis, "React", { configurable: true, value: React });
  try {
    return renderToStaticMarkup(<RecoveryRequestForm
      action={async () => {}}
      resumeAction={async () => ({ requestId: null })}
      csrf="csrf-test"
      csrfFieldName="csrfToken"
      availableMethods={availableMethods}
      hasOtherActiveAdmin={hasOtherActiveAdmin}
      initialMethod={initialMethod}
      hasExistingBrowserRecovery={hasExistingBrowserRecovery}
    />);
  } finally {
    if (original) Object.defineProperty(globalThis, "React", original);
    else Reflect.deleteProperty(globalThis, "React");
  }
}

async function renderCompletionForm(): Promise<string> {
  const { RecoveryCompletionForm } = await import("./recovery-completion-form");
  const original = Object.getOwnPropertyDescriptor(globalThis, "React");
  Object.defineProperty(globalThis, "React", { configurable: true, value: React });
  try {
    return renderToStaticMarkup(<RecoveryCompletionForm
      csrf="csrf-test"
      csrfFieldName="csrfToken"
      requestId="recovery-request"
      expectedRole="USER"
      purpose="RECOVERY"
    />);
  } finally {
    if (original) Object.defineProperty(globalThis, "React", original);
    else Reflect.deleteProperty(globalThis, "React");
  }
}

test("normal password recovery offers all supported independent factor pairs without asking for admin", () => {
  const html = renderForm(["PASSKEY_EMAIL", "TOTP_EMAIL", "PASSKEY_TOTP"], false);
  for (const method of ["PASSKEY_EMAIL", "TOTP_EMAIL", "PASSKEY_TOTP"]) {
    assert.match(html, new RegExp(`value="${method}"`, "u"));
  }
  assert.match(html, /name="csrfToken" value="csrf-test"/u);
  assert.match(html, /name="email"/u);
  assert.doesNotMatch(html, /_ADMIN|name="comment"/u);
  assert.match(html, /disabled=""/u, "the submit button requires an explicit method choice");
});

test("recovery method group name includes one-factor recovery codes", () => {
  const html = renderForm(["RECOVERY_CODE", "PASSKEY_EMAIL"], false);
  const group = html.match(/<fieldset>[\s\S]*?<\/fieldset>/u)?.[0] ?? "";

  // A fieldset's legend supplies the accessible name for its native radio group.
  assert.match(group, /<legend>Confirmar com um ou dois fatores<\/legend>/u);
  assert.match(group, /<input type="radio"[^>]*name="method"[^>]*value="RECOVERY_CODE"/u);
});

test("ADMIN-assisted recovery requires an independent factor and never offers email-only approval", () => {
  const methods = (["RECOVERY_CODE", "PASSKEY_ADMIN", "TOTP_ADMIN"] as const)
    .filter(method => recoveryPolicyFromMethod(method, "ADMIN")) as RecoveryRequestMethod[];
  const html = renderForm(methods, true, "PASSKEY_ADMIN");
  for (const method of ["PASSKEY_ADMIN", "TOTP_ADMIN"]) {
    assert.match(html, new RegExp(`value="${method}"`, "u"));
  }
  assert.doesNotMatch(html, /value="RECOVERY_CODE"/u);
  assert.doesNotMatch(html, /EMAIL_ADMIN|E-mail \+ outro administrador/u);
  assert.deepEqual(recoveryPolicyFromMethod("RECOVERY_CODE"), { proofs: ["RECOVERY_CODE"], adminReview: false });
  assert.equal(recoveryPolicyFromMethod("EMAIL_ADMIN"), null);
  assert.match(html, /name="comment" maxLength="600"/u);
  assert.match(html, /outro administrador ativo/u);
  assert.doesNotMatch(html, /value="PASSKEY_TOTP"/u);
});

test("the same explicit replacement acknowledgement appears for synthetic and real browser pairs only", () => {
  const fresh = renderForm(["TOTP_EMAIL"], false, "TOTP_EMAIL", false);
  const active = renderForm(["TOTP_EMAIL"], false, "TOTP_EMAIL", true);
  assert.doesNotMatch(fresh, /confirmRecoveryRestart/u);
  assert.match(active, /name="confirmRecoveryRestart" value="yes"/u);
  assert.match(active, /substituir a recuperação anterior/u);
  assert.match(active, /outra aba/u);
  assert.match(active, /name="csrfToken" value="csrf-test"/u);
  assert.match(active, /Retomar recuperação anterior/u);
  assert.doesNotMatch(fresh, /Retomar recuperação anterior/u);
  assert.match(active, /type="submit"/u);
});

test("recovery method radios stay disabled until hydration can register their state change handlers", () => {
  const html = renderForm(["TOTP_EMAIL", "TOTP_ADMIN"], true, undefined, true);
  const radios = [...html.matchAll(/<input type="radio"[^>]*>/gu)].map(match => match[0]);
  for (const method of ["TOTP_EMAIL", "TOTP_ADMIN"]) {
    const radio = radios.find(tag => tag.includes(`value="${method}"`));
    assert.ok(radio, `the ${method} radio must exist`);
    assert.match(radio, /disabled=""/u, `the ${method} radio must await hydration`);
  }
  // Without this gate a pre-hydration click can check a visible radio without
  // setting React's `method` state, leaving a valid ADMIN restart button disabled.
});

test("only fixed recovery methods accept the explicit restart suffix; malformed variants never authorize replacing a pair", () => {
  for (const method of ["TOTP_EMAIL", "PASSKEY_EMAIL", "PASSKEY_TOTP", "RECOVERY_CODE", "TOTP_ADMIN", "PASSKEY_ADMIN"] as const) {
    assert.deepEqual(parseRecoveryStartMethod(method), { method, confirmedRestart: false });
    assert.deepEqual(parseRecoveryStartMethod(method + RECOVERY_RESTART_METHOD_SUFFIX),
      { method, confirmedRestart: true });
  }
  for (const candidate of [null, "", "EMAIL_ONLY:confirm-restart", "TOTP_EMAIL:confirm-restart:confirm-restart",
    "TOTP_EMAIL:confirm-restart-extra", "TOTP_EMAIL:confirm-restart ", "__proto__:confirm-restart",
    "TOTP_EMAIL+ADMIN:confirm-restart", " TOTP_EMAIL:confirm-restart"]) {
    assert.equal(parseRecoveryStartMethod(candidate), null);
  }
});

test("review comment counts 300 Unicode characters including emoji, while truncating pasted excess", () => {
  const accepted = truncateRecoveryComment("🙂".repeat(301));
  assert.equal([...accepted].length, 300);
  assert.equal(accepted, "🙂".repeat(300));
  assert.equal(truncateRecoveryComment("x".repeat(301)), "x".repeat(300));
});

test("no other active admin never exposes assisted request or comment even if backend lists assisted methods", () => {
  const html = renderForm(["TOTP_ADMIN"], false);
  assert.doesNotMatch(html, /value="TOTP_ADMIN"|name="comment"/u);
  assert.match(html, /disabled=""/u);
  assert.match(html, /Nenhum método de recuperação está disponível/u);
});

test("server capability list hides unsupported proof combinations", () => {
  const html = renderForm(["TOTP_EMAIL"], true);
  assert.match(html, /value="TOTP_EMAIL"/u);
  assert.doesNotMatch(html, /PASSKEY_|_ADMIN|name="comment"/u);
});

test("recovery method choices use stylesheet classes instead of CSP-blocked inline styles", () => {
  const html = renderForm(["TOTP_EMAIL"], false);
  assert.match(html, /class="recovery-method-choice"/u);
  assert.doesNotMatch(html, /\sstyle=/u);
});

test("recovery completion waits for hydration and shares the cross-tab cookie mutation lock", async () => {
  const html = await renderCompletionForm();
  assert.match(html, /name="csrfToken" value="csrf-test"/u);
  assert.match(html, /name="requestId" value="recovery-request"/u);
  const submit = html.match(/<button\b[^>]*type="submit"[^>]*>/u)?.[0];
  assert.ok(submit, "completion submit control must exist");
  assert.match(submit, /\bdisabled=""/u, "SSR must not submit before the cross-tab lock handler hydrates");
  const source = readFileSync(new URL("./recovery-completion-form.tsx", import.meta.url), "utf8");
  assert.match(source, /if \(!navigator\.locks\?\.request\)/u);
  assert.match(source, /navigator\.locks\.request\("virki-recovery-start-v1"/u);
  assert.match(source, /let completed = false;[\s\S]*?await navigator\.locks\.request\("virki-recovery-start-v1"[\s\S]*?completed = true;[\s\S]*?\}\);\s*if \(completed\) \{\s*\/\/ Release the cross-tab cookie mutation lock before navigating\.[\s\S]*?window\.location\.replace/u,
    "successful completion must release the cross-tab cookie mutation lock before navigating");
});

test("server-facing policies bind each selected method to exactly its required independent proofs", () => {
  assert.deepEqual(recoveryPolicyFromMethod("PASSKEY_EMAIL"), { proofs: ["PASSKEY", "EMAIL"], adminReview: false });
  assert.deepEqual(recoveryPolicyFromMethod("TOTP_EMAIL"), { proofs: ["TOTP", "EMAIL"], adminReview: false });
  assert.deepEqual(recoveryPolicyFromMethod("PASSKEY_TOTP"), { proofs: ["PASSKEY", "TOTP"], adminReview: false });
  assert.deepEqual(recoveryPolicyFromMethod("RECOVERY_CODE"), { proofs: ["RECOVERY_CODE"], adminReview: false });
  assert.deepEqual(recoveryPolicyFromMethod("PASSKEY_ADMIN"), { proofs: ["PASSKEY"], adminReview: true });
  assert.deepEqual(recoveryPolicyFromMethod("TOTP_ADMIN"), { proofs: ["TOTP"], adminReview: true });
  assert.equal(recoveryPolicyFromMethod("EMAIL_ADMIN"), null);
  assert.equal(recoveryPolicyFromMethod("EMAIL_ONLY"), null);
  assert.equal(recoveryPolicyFromMethod("__proto__"), null);
  assert.equal(recoveryPolicyFromMethod({ proofs: ["EMAIL"] }), null);
  assert.equal(recoveryPolicyFromMethod("RECOVERY_CODE", "ADMIN"), null,
    "ADMIN recovery must never accept a recovery-code method");
  assert.deepEqual(recoveryPolicyFromMethod("RECOVERY_CODE", "USER"),
    { proofs: ["RECOVERY_CODE"], adminReview: false }, "USER recovery keeps its recovery-code method");
  for (const method of ["PASSKEY_EMAIL", "TOTP_EMAIL", "PASSKEY_TOTP", "RECOVERY_CODE", "PASSKEY_ADMIN", "TOTP_ADMIN"] as const) {
    assert.equal(recoveryMethodFromPolicy(recoveryPolicyFromMethod(method)!), method,
      "restoring a UI hint must map only a fixed independent proof policy");
  }
  assert.equal(recoveryMethodFromPolicy({ proofs: ["EMAIL"], adminReview: false }), null);
});
