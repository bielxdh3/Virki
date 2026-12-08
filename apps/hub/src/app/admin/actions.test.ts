import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import * as ts from "typescript";
import { ACTION_FIELD_MAX_LENGTH, readBoundedFormString } from "../../lib/action-input-limits";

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
