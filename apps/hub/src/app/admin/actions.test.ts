import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import * as ts from "typescript";
import { ConnectionInputError, validateProjectLaunchUrl } from "../../lib/connection-policy";
import { ACTION_FIELD_MAX_LENGTH, readActionDraftString, readBoundedFormString } from "../../lib/action-input-limits";

const sourceText = readFileSync(new URL("./actions.ts", import.meta.url), "utf8");
const sourceFile = ts.createSourceFile("actions.ts", sourceText, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);

function nodesWithin<T extends ts.Node>(root: ts.Node, match: (node: ts.Node) => node is T): T[] {
  const result: T[] = [];
  const visit = (node: ts.Node) => {
    if (match(node)) result.push(node);
    ts.forEachChild(node, visit);
  };
  visit(root);
  return result;
}

function functionNamed(name: string): ts.FunctionDeclaration {
  const declaration = sourceFile.statements.find((statement): statement is ts.FunctionDeclaration =>
    ts.isFunctionDeclaration(statement) && statement.name?.text === name
  );
  assert.ok(declaration?.body, `expected ${name} to remain an inspectable function declaration`);
  return declaration;
}

function callsNamed(root: ts.Node, name: string): ts.CallExpression[] {
  return nodesWithin(root, (node): node is ts.CallExpression =>
    ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === name
  );
}

function rejectsNullLaunchUrl(action: ts.FunctionDeclaration): ts.IfStatement | undefined {
  const read = callsNamed(action, "readBoundedFormString").find((call) =>
    call.arguments[1]?.getText(sourceFile) === '"launchUrl"'
  );
  if (!read) return undefined;
  const declaration = nodesWithin(action, ts.isVariableDeclaration).find((node) => node.initializer === read);
  if (!declaration || !ts.isIdentifier(declaration.name)) return undefined;
  const variable = declaration.name.text;
  return nodesWithin(action, ts.isIfStatement).find((statement) => {
    const expression = statement.expression;
    const checksNull = ts.isBinaryExpression(expression)
      && expression.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken
      && ((ts.isIdentifier(expression.left) && expression.left.text === variable && expression.right.kind === ts.SyntaxKind.NullKeyword)
        || (ts.isIdentifier(expression.right) && expression.right.text === variable && expression.left.kind === ts.SyntaxKind.NullKeyword));
    const throwsInputError = nodesWithin(statement.thenStatement, ts.isThrowStatement).some((throwStatement) =>
      throwStatement.expression && ts.isNewExpression(throwStatement.expression)
      && ts.isIdentifier(throwStatement.expression.expression)
      && throwStatement.expression.expression.text === "ConnectionInputError"
    );
    return checksNull && throwsInputError;
  });
}

test("project connection actions reject an oversized launch URL before database writes", () => {
  const formData = new FormData();
  formData.set("launchUrl", "x".repeat(ACTION_FIELD_MAX_LENGTH + 1));
  assert.equal(readBoundedFormString(formData, "launchUrl", ACTION_FIELD_MAX_LENGTH), null);

  for (const name of ["createProjectConnectionAction", "updateProjectConnectionAction"]) {
    const action = functionNamed(name);
    const read = callsNamed(action, "readBoundedFormString").find((call) =>
      call.arguments[0]?.getText(sourceFile) === "formData"
      && call.arguments[1]?.getText(sourceFile) === '"launchUrl"'
      && call.arguments[2]?.getText(sourceFile) === "ACTION_FIELD_MAX_LENGTH"
    );
    assert.ok(read, `${name} must read launchUrl with the per-field bound`);

    const rejection = rejectsNullLaunchUrl(action);
    assert.ok(rejection, `${name} must reject a null bounded launchUrl with ConnectionInputError`);
    const transaction = nodesWithin(action, ts.isCallExpression).find((call) =>
      call.expression.getText(sourceFile) === "prisma.$transaction"
    );
    assert.ok(transaction, `${name} must keep its existing transaction`);
    assert.ok(rejection.end < transaction.pos, `${name} must reject the oversized field before any transaction write`);
  }
});

test("project connection update drafts keep oversized launch URLs non-empty and bounded", () => {
  const formData = new FormData();
  formData.set("launchUrl", "x".repeat(ACTION_FIELD_MAX_LENGTH + 1));
  const draftLaunchUrl = readActionDraftString(formData, "launchUrl");
  assert.equal(draftLaunchUrl.length, ACTION_FIELD_MAX_LENGTH);
  assert.ok(draftLaunchUrl.length > 2048, "a resubmitted draft must remain too long for URL validation");
  assert.throws(() => validateProjectLaunchUrl("https://project.example.invalid", draftLaunchUrl), ConnectionInputError);

  const action = functionNamed("updateProjectConnectionAction");
  const draftDeclaration = nodesWithin(action, ts.isVariableDeclaration).find((declaration) =>
    ts.isIdentifier(declaration.name) && declaration.name.text === "draft"
  );
  assert.ok(draftDeclaration?.initializer && ts.isObjectLiteralExpression(draftDeclaration.initializer));
  const launchUrl = draftDeclaration.initializer.properties.find((property): property is ts.PropertyAssignment =>
    ts.isPropertyAssignment(property) && ts.isIdentifier(property.name) && property.name.text === "launchUrl"
  );
  assert.ok(launchUrl, "update action must keep a launchUrl in the returned draft");
  assert.ok(ts.isCallExpression(launchUrl.initializer)
    && ts.isIdentifier(launchUrl.initializer.expression)
    && launchUrl.initializer.expression.text === "readActionDraftString"
    && launchUrl.initializer.arguments[0]?.getText(sourceFile) === "formData"
    && launchUrl.initializer.arguments[1]?.getText(sourceFile) === '"launchUrl"',
  "draft launchUrl must use the bounded raw value instead of turning an oversized value into an empty string");
});

test("account creation validates input before feedback and keeps the write behind the elevation guard", () => {
  const action = functionNamed("createAccountAction");
  const body = action.getText(sourceFile);
  const validate = callsNamed(action, "validateAccountInvitationInput")[0];
  const elevation = callsNamed(action, "hasActiveSecurityElevation")[0];
  const create = callsNamed(action, "provisionInvitedUserAccount")[0];
  assert.ok(validate && elevation && create, "account creation must validate, authorize, then provision");
  assert.ok(validate.end < elevation.pos, "invalid input must be classified before the elevation check");
  assert.ok(elevation.end < create.pos, "the account action must check for a current elevation before attempting the write");
  assert.match(body, /classifyAccountCreationFailure\(error\)/u);
  const invitationSource = readFileSync(new URL("../../../../../packages/auth/src/account-invitation.ts", import.meta.url), "utf8");
  assert.match(invitationSource, /requireSecurityElevationInTransaction\(transaction, actor\.id, sessionId, "ACCOUNT_STATE_CHANGE"/u,
    "the database transaction must keep the original security elevation guard");
});
