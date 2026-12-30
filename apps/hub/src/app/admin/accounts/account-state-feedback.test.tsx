import assert from "node:assert/strict";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import test from "node:test";
import { AdministrationMutationError } from "@virki/auth/administration";
import { AccountCreateFeedback } from "./account-create-feedback";
import { AccountStateFeedback, classifyAccountStateFailure } from "./account-state-feedback";

test("account state elevation failure links to Security without account creation feedback", () => {
  const error = classifyAccountStateFailure(new AdministrationMutationError());
  assert.equal(error, "elevation-required");
  const markup = renderToStaticMarkup(React.createElement(React.Fragment, null,
    React.createElement(AccountCreateFeedback, { error, elevationActive: false }),
    React.createElement(AccountStateFeedback, { error })
  ));
  assert.match(markup, /Libere o acesso em <a href="\/admin\/security">Segurança<\/a> antes\./u);
  assert.doesNotMatch(markup, /A conta n[aã]o foi criada/iu);
});

test("other account state failures use state specific feedback", () => {
  const error = classifyAccountStateFailure(new Error("database unavailable"));
  assert.equal(error, "update");
  const markup = renderToStaticMarkup(React.createElement(React.Fragment, null,
    React.createElement(AccountCreateFeedback, { error, elevationActive: false }),
    React.createElement(AccountStateFeedback, { error })
  ));
  assert.match(markup, /Não foi possível alterar o estado da conta\./u);
  assert.doesNotMatch(markup, /A conta não foi criada/iu);
});
