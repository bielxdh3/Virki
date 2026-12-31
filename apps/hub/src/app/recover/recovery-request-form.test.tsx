import assert from "node:assert/strict";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import test from "node:test";
import { readFileSync } from "node:fs";
import { parseRecoveryStartMethod, recoveryMethodFromChoices, recoveryMethodFromPolicy, recoveryPolicyFromMethod, RECOVERY_RESTART_METHOD_SUFFIX } from "./recovery-method-selection";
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

const allPairMethods: RecoveryRequestMethod[] = [
  "PASSKEY_EMAIL", "TOTP_EMAIL", "PASSKEY_TOTP", "EMAIL_RECOVERY_CODE", "PASSKEY_RECOVERY_CODE",
  "TOTP_RECOVERY_CODE", "EMAIL_ADMIN", "PASSKEY_ADMIN", "TOTP_ADMIN", "RECOVERY_CODE_ADMIN"
];

test("ADMIN recovery choices never include recovery-code methods", async () => {
  const availableRecoveryMethods = Reflect.get(
    await import("./recovery-method-selection"), "availableRecoveryMethods"
  ) as ((role: "USER" | "ADMIN", passkeysAvailable: boolean, hasOtherActiveAdmin: boolean) => RecoveryRequestMethod[]) | undefined;
  assert.equal(typeof availableRecoveryMethods, "function",
    "the role-specific method list must be testable at the same boundary used by /recover");
  if (!availableRecoveryMethods) return;

  const adminMethods = availableRecoveryMethods("ADMIN", true, true);
  assert.deepEqual(adminMethods, ["TOTP_EMAIL", "PASSKEY_EMAIL", "PASSKEY_TOTP", "EMAIL_ADMIN", "TOTP_ADMIN", "PASSKEY_ADMIN"]);
  assert.ok(adminMethods.every((method) => !method.includes("RECOVERY_CODE")));
  for (const method of ["EMAIL_RECOVERY_CODE", "PASSKEY_RECOVERY_CODE", "TOTP_RECOVERY_CODE", "RECOVERY_CODE_ADMIN"] as const) {
    assert.equal(recoveryPolicyFromMethod(method, "ADMIN"), null, `${method} must not be restored for an ADMIN account`);
  }
  assert.deepEqual(availableRecoveryMethods("USER", true, true), [
    "TOTP_EMAIL", "EMAIL_RECOVERY_CODE", "TOTP_RECOVERY_CODE", "PASSKEY_EMAIL", "PASSKEY_TOTP",
    "PASSKEY_RECOVERY_CODE", "EMAIL_ADMIN", "TOTP_ADMIN", "RECOVERY_CODE_ADMIN", "PASSKEY_ADMIN"
  ], "USER recovery retains all supported two-method choices, including recovery code");
});

test("the server recognizes every pair of two distinct recovery methods and no single or three-method selector", () => {
  const pairs: Array<[RecoveryRequestMethod, Parameters<typeof recoveryMethodFromPolicy>[0]]> = [
    ["PASSKEY_EMAIL", { proofs: ["PASSKEY", "EMAIL"], adminReview: false }],
    ["TOTP_EMAIL", { proofs: ["TOTP", "EMAIL"], adminReview: false }],
    ["PASSKEY_TOTP", { proofs: ["PASSKEY", "TOTP"], adminReview: false }],
    ["EMAIL_RECOVERY_CODE", { proofs: ["EMAIL", "RECOVERY_CODE"], adminReview: false }],
    ["PASSKEY_RECOVERY_CODE", { proofs: ["PASSKEY", "RECOVERY_CODE"], adminReview: false }],
    ["TOTP_RECOVERY_CODE", { proofs: ["TOTP", "RECOVERY_CODE"], adminReview: false }],
    ["EMAIL_ADMIN", { proofs: ["EMAIL"], adminReview: true }],
    ["PASSKEY_ADMIN", { proofs: ["PASSKEY"], adminReview: true }],
    ["TOTP_ADMIN", { proofs: ["TOTP"], adminReview: true }],
    ["RECOVERY_CODE_ADMIN", { proofs: ["RECOVERY_CODE"], adminReview: true }]
  ];

  for (const [method, policy] of pairs) {
    assert.deepEqual(recoveryPolicyFromMethod(method), policy, `${method} must be accepted`);
    assert.equal(recoveryMethodFromPolicy(policy), method, `${method} must survive intent restoration`);
  }
  for (const invalid of ["EMAIL", "RECOVERY_CODE", "EMAIL_EMAIL", "EMAIL_TOTP_RECOVERY_CODE", "EMAIL_ADMIN_TOTP"]) {
    assert.equal(recoveryPolicyFromMethod(invalid), null, `${invalid} must not authorize a recovery request`);
  }
});

test("recovery request shows one concise checkbox list and requires exactly two selections", () => {
  const html = renderForm(allPairMethods, true);

  assert.match(html, /Marque 2/u);
  assert.equal([...html.matchAll(/<input type="checkbox"/gu)].length, 5);
  assert.doesNotMatch(html, /<fieldset|<legend/u);
  assert.doesNotMatch(html, / \/ /u);
  assert.doesNotMatch(html, /recuperacion/iu);
  const submit = html.match(/<button\b[^>]*type="submit"[^>]*>/u)?.[0];
  assert.ok(submit);
  assert.match(submit, /\bdisabled=""/u, "the submit control starts disabled until two methods are selected");
});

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
  for (const choice of ["EMAIL", "TOTP", "PASSKEY"]) {
    assert.match(html, new RegExp(`<input type="checkbox"[^>]*value="${choice}"`, "u"));
  }
  assert.equal([...html.matchAll(/<input type="checkbox"/gu)].length, 3);
  assert.match(html, /name="csrfToken" value="csrf-test"/u);
  assert.match(html, /name="email"/u);
  assert.doesNotMatch(html, /_ADMIN|name="comment"/u);
  assert.match(html, /<button class="button-primary" type="submit" disabled=""/u,
    "the submit button requires an explicit two-method choice");
});

test("recovery-code selection appears with another method in the same list", () => {
  const html = renderForm(["EMAIL_RECOVERY_CODE", "TOTP_RECOVERY_CODE", "PASSKEY_RECOVERY_CODE"], false);
  assert.match(html, /<div class="recovery-method-list" role="group" aria-labelledby="recovery-method-prompt">/u);
  assert.match(html, /<p id="recovery-method-prompt">Marque 2<\/p>/u);
  assert.match(html, /<input type="checkbox"[^>]*value="RECOVERY_CODE"/u);
  assert.doesNotMatch(html, /<fieldset|<legend|value="RECOVERY_CODE"[^>]*name=/u);
});

test("ADMIN approval is a selectable second method only when another active ADMIN exists", () => {
  const html = renderForm(allPairMethods, true, "TOTP_ADMIN");
  const adminCheckbox = html.match(/<input type="checkbox"[^>]*value="ADMIN_REVIEW"[^>]*>/u)?.[0];
  assert.ok(adminCheckbox);
  assert.match(adminCheckbox, /checked=""/u);
  assert.deepEqual(recoveryPolicyFromMethod("EMAIL_ADMIN"), { proofs: ["EMAIL"], adminReview: true });
  assert.deepEqual(recoveryPolicyFromMethod("RECOVERY_CODE_ADMIN"), { proofs: ["RECOVERY_CODE"], adminReview: true });
  assert.match(html, /name="comment" maxLength="600"/u);
  assert.match(html, /Aprovação de outro administrador/u);
  const withoutAdmin = renderForm(allPairMethods, false);
  assert.doesNotMatch(withoutAdmin, /value="ADMIN_REVIEW"/u);
});

test("the same explicit replacement acknowledgement appears for synthetic and real browser pairs only", () => {
  const fresh = renderForm(["TOTP_EMAIL"], false, "TOTP_EMAIL", false);
  const active = renderForm(["TOTP_EMAIL"], false, "TOTP_EMAIL", true);
  assert.doesNotMatch(fresh, /confirmRecoveryRestart/u);
  assert.match(active, /<label class="form-checkbox"><input type="checkbox" disabled="" name="confirmRecoveryRestart" value="yes"\/>/u);
  assert.match(active, /substituir a recuperação anterior/u);
  assert.match(active, /outra aba/u);
  assert.match(active, /name="csrfToken" value="csrf-test"/u);
  assert.match(active, /Retomar recuperação anterior/u);
  assert.doesNotMatch(fresh, /Retomar recuperação anterior/u);
  assert.match(active, /type="submit"/u);
});

test("recovery method checkboxes stay disabled until hydration can register their state change handlers", () => {
  const html = renderForm(["TOTP_EMAIL", "TOTP_ADMIN"], true, undefined, true);
  const checkboxes = [...html.matchAll(/<input type="checkbox"[^>]*>/gu)].map(match => match[0]);
  for (const choice of ["EMAIL", "TOTP", "ADMIN_REVIEW"]) {
    const checkbox = checkboxes.find(tag => tag.includes(`value="${choice}"`));
    assert.ok(checkbox, `the ${choice} checkbox must exist`);
    assert.match(checkbox, /disabled=""/u, `the ${choice} checkbox must await hydration`);
  }
  // Without this gate a pre-hydration click could submit a stale hidden method.
});

test("only fixed recovery methods accept the explicit restart suffix; malformed variants never authorize replacing a pair", () => {
  for (const method of allPairMethods) {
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
  const html = renderForm(["TOTP_EMAIL", "TOTP_ADMIN"], false);
  assert.doesNotMatch(html, /value="ADMIN_REVIEW"|name="comment"/u);
  assert.match(html, /value="TOTP"/u);
  assert.match(html, /disabled=""/u);
});

test("server capability list hides unsupported proof combinations", () => {
  const html = renderForm(["TOTP_EMAIL"], true);
  assert.match(html, /name="method" value=""/u);
  assert.match(html, /value="EMAIL"/u);
  assert.match(html, /value="TOTP"/u);
  assert.doesNotMatch(html, /value="PASSKEY"|value="RECOVERY_CODE"|value="ADMIN_REVIEW"|name="comment"/u);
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
  assert.deepEqual(recoveryPolicyFromMethod("EMAIL_RECOVERY_CODE"), { proofs: ["EMAIL", "RECOVERY_CODE"], adminReview: false });
  assert.deepEqual(recoveryPolicyFromMethod("PASSKEY_RECOVERY_CODE"), { proofs: ["PASSKEY", "RECOVERY_CODE"], adminReview: false });
  assert.deepEqual(recoveryPolicyFromMethod("TOTP_RECOVERY_CODE"), { proofs: ["TOTP", "RECOVERY_CODE"], adminReview: false });
  assert.deepEqual(recoveryPolicyFromMethod("EMAIL_ADMIN"), { proofs: ["EMAIL"], adminReview: true });
  assert.deepEqual(recoveryPolicyFromMethod("PASSKEY_ADMIN"), { proofs: ["PASSKEY"], adminReview: true });
  assert.deepEqual(recoveryPolicyFromMethod("TOTP_ADMIN"), { proofs: ["TOTP"], adminReview: true });
  assert.deepEqual(recoveryPolicyFromMethod("RECOVERY_CODE_ADMIN"), { proofs: ["RECOVERY_CODE"], adminReview: true });
  assert.equal(recoveryPolicyFromMethod("RECOVERY_CODE"), null);
  assert.equal(recoveryPolicyFromMethod("EMAIL_ONLY"), null);
  assert.equal(recoveryPolicyFromMethod("__proto__"), null);
  assert.equal(recoveryPolicyFromMethod({ proofs: ["EMAIL"] }), null);
  for (const method of allPairMethods) {
    assert.equal(recoveryMethodFromPolicy(recoveryPolicyFromMethod(method)!), method,
      "restoring a UI hint must map only a fixed independent proof policy");
  }
  assert.equal(recoveryMethodFromPolicy({ proofs: ["EMAIL"], adminReview: false }), null);
});

test("the checkbox selector derives only an exact pair and rejects one, three, duplicate, or unknown choices", () => {
  assert.equal(recoveryMethodFromChoices(["EMAIL", "TOTP"]), "TOTP_EMAIL");
  assert.equal(recoveryMethodFromChoices(["RECOVERY_CODE", "ADMIN_REVIEW"]), "RECOVERY_CODE_ADMIN");
  for (const choices of [["EMAIL"], ["EMAIL", "TOTP", "PASSKEY"], ["EMAIL", "EMAIL"], ["EMAIL", "UNKNOWN"]]) {
    assert.equal(recoveryMethodFromChoices(choices), null);
  }
});
