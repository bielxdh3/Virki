import assert from "node:assert/strict";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import test from "node:test";
import { AdministrationMutationError } from "@virki/auth/administration";
import { AccountInvitationInputError } from "@virki/auth/account-invitation";

async function loadFeedbackModule() {
  const module = await import("./account-create-feedback").catch(() => null);
  assert.ok(module, "account creation must have a separately testable error classifier and feedback view");
  return module as unknown as {
    classifyAccountCreationFailure: (error: unknown) => string;
    AccountCreateFeedback: (props: { error?: string; elevationActive: boolean }) => React.ReactNode;
  };
}

test("duplicate email constraint is classified separately from unrelated unique constraints", async () => {
  const feedback = await loadFeedbackModule();
  assert.equal(feedback.classifyAccountCreationFailure({ code: "P2002", meta: { target: ["email"] } }), "duplicate");
  assert.equal(feedback.classifyAccountCreationFailure({ code: "P2002", meta: { target: "User_email_key" } }), "duplicate");
  assert.equal(feedback.classifyAccountCreationFailure({ code: "P2002", meta: { target: ["id"] } }), "error");
});

test("missing account elevation has a distinct result and a direct Security link", async () => {
  const feedback = await loadFeedbackModule();
  assert.equal(feedback.classifyAccountCreationFailure(new AdministrationMutationError()), "elevation-required");
  const markup = renderToStaticMarkup(React.createElement(feedback.AccountCreateFeedback, { error: "elevation-required", elevationActive: false }));
  assert.match(markup, /Libere o acesso em/u);
  assert.match(markup, /href="\/admin\/security"/u);
});

test("invalid account input has a distinct result", async () => {
  const feedback = await loadFeedbackModule();
  assert.equal(feedback.classifyAccountCreationFailure(new AccountInvitationInputError()), "invalid");
  const markup = renderToStaticMarkup(React.createElement(feedback.AccountCreateFeedback, { error: "invalid", elevationActive: false }));
  assert.match(markup, /Revise os dados da conta e tente novamente\./u);
});

test("duplicate email detail is rendered only while the ADMIN has the account elevation", async () => {
  const feedback = await loadFeedbackModule();
  const elevatedMarkup = renderToStaticMarkup(React.createElement(feedback.AccountCreateFeedback, { error: "duplicate", elevationActive: true }));
  const nonElevatedMarkup = renderToStaticMarkup(React.createElement(feedback.AccountCreateFeedback, { error: "duplicate", elevationActive: false }));
  assert.match(elevatedMarkup, /J\u00e1 existe uma conta com esse e-mail\./u);
  assert.doesNotMatch(nonElevatedMarkup, /J\u00e1 existe uma conta com esse e-mail\./u);
});
