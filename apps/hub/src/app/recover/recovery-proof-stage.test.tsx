import assert from "node:assert/strict";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import test from "node:test";
import { RecoveryProofStage, type RecoveryProof, type RecoveryProofActionState, type RecoveryPasskeyStartState } from "./recovery-proof-stage";

const verify = async (): Promise<RecoveryProofActionState> => ({ status: "error" });
const startPasskey = async (): Promise<RecoveryPasskeyStartState> => ({ status: "error" });

function render(requiredProofs: RecoveryProof[], verifiedProofs: RecoveryProof[], needsAdminReview = false, adminReviewed = false) {
  const descriptor = Object.getOwnPropertyDescriptor(globalThis, "React");
  Object.defineProperty(globalThis, "React", { configurable: true, value: React });
  try {
    return renderToStaticMarkup(<RecoveryProofStage
      csrf="csrf-value" csrfFieldName="csrfToken" requestId="request-value"
      requiredProofs={requiredProofs} verifiedProofs={verifiedProofs}
      needsAdminReview={needsAdminReview} adminReviewed={adminReviewed}
      verifyEmailAction={verify} verifyTotpAction={verify}
      verifyRecoveryCodeAction={verify}
      startPasskeyAction={startPasskey} verifyPasskeyAction={async () => ({ status: "error" })}
    />);
  } finally {
    if (descriptor) Object.defineProperty(globalThis, "React", descriptor);
    else Reflect.deleteProperty(globalThis, "React");
  }
}

test("EMAIL + TOTP request renders exactly its required proof forms with bound request and CSRF fields", () => {
  const html = render(["EMAIL", "TOTP"], []);
  assert.match(html, /E-mail cadastrado/u);
  assert.match(html, /Aplicativo autenticador/u);
  assert.match(html, /name="csrfToken" value="csrf-value"/u);
  assert.match(html, /name="requestId" value="request-value"/u);
  assert.doesNotMatch(html, /Confirmar com passkey/u);
  assert.doesNotMatch(html, /aprovação de outro administrador ativo/u);
});

test("passkey + TOTP request offers both proofs without an email verification dependency", () => {
  const html = render(["PASSKEY", "TOTP"], []);
  assert.match(html, /Confirmar chave de acesso/u);
  assert.match(html, /Aplicativo autenticador/u);
  assert.match(html, /confirme primeiro o autenticador e tente a chave de acesso novamente/u,
    "legacy non-discoverable keys require the selected TOTP proof first");
  assert.doesNotMatch(html, /confirme primeiro o e-mail|código de reserva/u,
    "the fallback guidance must name only the other selected proof");
  assert.doesNotMatch(html, /E-mail cadastrado/u);
});

test("passkey + email request names email as the non-discoverable key fallback proof", () => {
  const html = render(["PASSKEY", "EMAIL"], []);
  assert.match(html, /confirme primeiro o e-mail e tente a chave de acesso novamente/u);
  assert.doesNotMatch(html, /autenticador|código de reserva/u);
});

test("passkey + recovery code explains the non-discoverable key fallback", () => {
  const html = render(["PASSKEY", "RECOVERY_CODE"], []);
  assert.match(html, /confirme primeiro o código de reserva e tente a chave de acesso novamente/u);
  const hint = html.match(/<p class="muted">Se uma chave de segurança antiga[^<]*<\/p>/u)?.[0] ?? "";
  assert.ok(hint, "the non-discoverable key fallback is visible");
  assert.doesNotMatch(hint, /confirme primeiro o e-mail|autenticador/u);
});

test("EMAIL + RECOVERY_CODE request renders a bounded, accessible reserve-code form", () => {
  const html = render(["EMAIL", "RECOVERY_CODE"], []);
  assert.match(html, /Código de reserva/u);
  assert.match(html, /name="csrfToken" value="csrf-value"/u);
  assert.match(html, /name="requestId" value="request-value"/u);
  assert.match(html, /aria-label="Código de reserva"/u);
  assert.match(html, /maxLength="32"/u);
  const codeInput = [...html.matchAll(/<input[^>]*name="code"[^>]*>/gu)]
    .map((match) => match[0]).find((input) => input.includes('maxLength="32"'));
  const pattern = codeInput?.match(/pattern="([^"]+)"/u)?.[1];
  assert.ok(pattern);
  assert.match(pattern, /\{18,32\}/u);
  let validator: RegExp | undefined;
  assert.doesNotThrow(() => { validator = new RegExp(`^(?:${pattern})$`, "v"); },
    "the HTML pattern must compile under the Unicode Sets flag used by browsers");
  assert.equal(validator?.test("A1B2C3D4E5F6071829"), true, "an issued recovery code must pass client validation");
  assert.equal(validator?.test("A1B2-C3D4-E5F6-0718-29"), true, "display separators must remain accepted");
  assert.equal(validator?.test("A1B2 C3D4 E5F6 0718 29"), true, "display whitespace must remain accepted");
  assert.equal(validator?.test("A1B2" + String.fromCharCode(92) + "C3D4E5F6071829"), false,
    "backslashes must not become valid code characters");
  assert.equal(validator?.test("G1B2C3D4E5F6071829"), false, "non-hex characters must fail client validation");
  assert.match(html, /aria-label="Código de reserva"/u);
});

test("a verified recovery code stays confirmed and recovery proof copy is Portuguese only", () => {
  const html = render(["EMAIL", "RECOVERY_CODE"], ["RECOVERY_CODE"]);

  assert.doesNotMatch(html, / \/ /u);
  assert.match(html, /Código confirmado\./u);
  assert.equal([...html.matchAll(/name="code"/gu)].length, 1,
    "the already-verified recovery code is not requested again while email remains pending");
});

test("recovery-code validation errors keep an announced, correctly encoded message", async () => {
  const module = await import("./recovery-proof-stage");
  const ErrorMessage = Reflect.get(module, "RecoveryCodeProofErrorMessage") as React.ComponentType | undefined;
  assert.equal(typeof ErrorMessage, "function", "the recovery-code alert must be a renderable component");
  const descriptor = Object.getOwnPropertyDescriptor(globalThis, "React");
  Object.defineProperty(globalThis, "React", { configurable: true, value: React });
  try {
    const html = renderToStaticMarkup(React.createElement(ErrorMessage!));
    assert.match(html, /role="alert"/u);
    assert.match(html, /Não foi possível validar o código de reserva\./u);
    assert.doesNotMatch(html, /CÃ|NÃ/u);
  } finally {
    if (descriptor) Object.defineProperty(globalThis, "React", descriptor);
    else Reflect.deleteProperty(globalThis, "React");
  }
});

test("passkey + independent ADMIN review does not promise legacy-key fallback before the reviewer", () => {
  const html = render(["PASSKEY"], [], true);
  assert.doesNotMatch(html, /chave de segurança antiga/u);
  assert.match(html, /<button\b(?=[^>]*disabled="")[^>]*>Confirmar chave de acesso<\/button>/u,
    "server-rendered passkey controls must remain disabled until the client WebAuthn handler hydrates");
});

test("verified proof is never re-requested and assisted request waits for independent admin", () => {
  const html = render(["EMAIL"], ["EMAIL"], true);
  assert.match(html, /E-mail cadastrado/u);
  assert.match(html, /Confirmado/u);
  assert.match(html, /precisa da aprovação de outro administrador ativo/u);
  assert.doesNotMatch(html, /name="code"/u);
  assert.doesNotMatch(html, /etapa de definição da nova senha/u);
});

test("completed server-confirmed proofs and approval permit the next password stage", () => {
  const html = render(["PASSKEY"], ["PASSKEY"], true, true);
  assert.match(html, /Aprovação administrativa confirmada/u);
  assert.match(html, /etapa de definição da nova senha/u);
  assert.doesNotMatch(html, /Confirmar chave de acesso/u);
});
