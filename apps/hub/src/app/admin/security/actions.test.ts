import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import * as ts from "typescript";

const sourceText = readFileSync(new URL("./actions.ts", import.meta.url), "utf8");
const sourceFile = ts.createSourceFile("actions.ts", sourceText, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
const controlsText = readFileSync(new URL("./security-controls.tsx", import.meta.url), "utf8");
const fieldsText = readFileSync(new URL("./security-fields.tsx", import.meta.url), "utf8");

function nodesWithin<T extends ts.Node>(root: ts.Node, match: (node: ts.Node) => node is T): T[] {
  const result: T[] = [];
  const visit = (node: ts.Node) => { if (match(node)) result.push(node); ts.forEachChild(node, visit); };
  visit(root);
  return result;
}

function functionNamed(name: string): ts.FunctionDeclaration {
  const declaration = sourceFile.statements.find((statement): statement is ts.FunctionDeclaration =>
    ts.isFunctionDeclaration(statement) && statement.name?.text === name
  );
  assert.ok(declaration?.body, `expected ${name} to remain an inspectable function`);
  return declaration;
}

function callsNamed(root: ts.Node, name: string): ts.CallExpression[] {
  return nodesWithin(root, (node): node is ts.CallExpression =>
    ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === name
  );
}

test("ADMIN task action requires the guarded session and exactly two selected methods before issuing elevation", () => {
  const action = functionNamed("executeAdminSecurityTaskAction");
  const guard = callsNamed(action, "requireAdminMutation")[0];
  const selector = callsNamed(action, "selectAdminSecurityFactorPair")[0];
  const start = callsNamed(action, "startSecurityElevationWithFactors")[0];
  assert.ok(guard && selector && start);
  assert.equal(guard.arguments[0]?.getText(sourceFile), "formData");
  assert.equal(selector.arguments[0]?.getText(sourceFile), 'formData.getAll("proofMethod")');
  assert.ok(guard.end < selector.pos && selector.end < start.pos, "request, session and two-factor validation must precede elevation issuance");
  assert.match(action.getText(sourceFile), /if \(!task \|\| !methods\)/u);
});

test("ADMIN credential setup confirms the new password before consuming the proof", () => {
  const action = functionNamed("executeAdminSecurityTaskAction");
  const completion = callsNamed(action, "completeAdministrativeCredentialSetup")[0];
  assert.ok(completion);
  const mismatch = nodesWithin(action, ts.isIfStatement).find((statement) =>
    ts.isBinaryExpression(statement.expression) &&
    statement.expression.operatorToken.kind === ts.SyntaxKind.ExclamationEqualsEqualsToken &&
    statement.expression.left.getText(sourceFile) === "newPassword" &&
    statement.expression.right.getText(sourceFile) === "confirmPassword"
  );
  assert.ok(mismatch && mismatch.end < completion.pos);
  assert.match(mismatch.thenStatement.getText(sourceFile), /password-mismatch/u);
});

test("ADMIN session exit and account recovery still check their elevation inside the mutation transaction", () => {
  const action = functionNamed("executeAdminSecurityTaskAction");
  const runTask = functionNamed("runTask");
  const sessionMutation = sourceText.slice(sourceText.indexOf("async function revokeOtherAdminSessions"), sourceText.indexOf("async function runTask"));
  assert.match(sessionMutation, /requireSecurityElevationInTransaction\(transaction, userId, sessionId, "ACCOUNT_STATE_CHANGE"/u);
  assert.match(sessionMutation, /assertSecurityElevationCurrentAfterWrite\(transaction, userId, sessionId, "ACCOUNT_STATE_CHANGE", undefined, null, proofId, true\)/u,
    "session exit must explicitly preserve the exact full-elevation proof returned by its initial check");
  assert.equal(callsNamed(runTask, "approveAccountRecovery").length, 1);
  assert.match(runTask.getText(sourceFile), /await approveAccountRecovery\(session\.user, session\.id, requestId\);\s*return requestId;/u,
    "the successful Server Action must return the exact request it approved");
  assert.equal(callsNamed(action, "verifySecurityElevation").length, 1);
});

test("ADMIN task actions invalidate server data and refresh the visible client route after success", () => {
  const action = functionNamed("executeAdminSecurityTaskAction");
  const serverRefreshes = callsNamed(action, "refresh");
  assert.equal(serverRefreshes.length, 0,
    "the action is also invoked directly by the protected session compatibility action and integration tests");
  assert.ok(callsNamed(action, "revalidatePath").some((call) =>
    call.arguments[0]?.getText(sourceFile) === '"/admin/security"'),
  "successful mutations must invalidate the server route data");
  assert.match(controlsText, /const router = useRouter\(\)/u);
  assert.equal((controlsText.match(/router\.refresh\(\)/gu) ?? []).length, 2,
    "both client Server Action success paths must refresh the visible route after revalidation");
  assert.match(controlsText, /visibleAdminRecoveryRequests\(recoveryRequests, completedRecoveryRequestIds\)/u,
    "the recovery task must mask approvals confirmed by its own Server Action while refreshed props arrive");
  assert.equal((controlsText.match(/const completedRecoveryRequestId = completed\.completedRecoveryRequestId/gu) ?? []).length, 2,
    "both successful Server Action paths must read the authoritative request id");
  assert.equal((controlsText.match(/recordCompletedAdminRecoveryRequest\(current, completed, completedRecoveryRequestId\)/gu) ?? []).length, 2,
    "both successful Server Action paths must update the queue from the authoritative action result");
});

test("task errors after email proof preserve the verified elevation continuation", () => {
  const action = functionNamed("executeAdminSecurityTaskAction");
  const actionText = action.getText(sourceFile);
  assert.match(actionText, /await verifySecurityElevation\([\s\S]*?proofJustVerified = true;\s*const completedRecoveryRequestId = await runTask\(task, formData, session\)/u);
  assert.match(actionText, /const afterVerification = proofJustVerified \? \{ alreadyElevated: true as const \} : \{\}/u);
  assert.match(controlsText, /if \(result\.alreadyElevated\) formData\.set\("alreadyElevated", "true"\)/u);
});

test("ADMIN credential confirmation mismatch preserves a pending email proof before verification", () => {
  const actionText = functionNamed("executeAdminSecurityTaskAction").getText(sourceFile);
  const credentialPreflight = actionText.indexOf('if (task === "credential") {');
  const mismatch = actionText.indexOf("if (newPassword !== confirmPassword)", credentialPreflight);
  const emailVerification = actionText.indexOf("await verifySecurityElevation(");
  assert.ok(credentialPreflight >= 0 && mismatch > credentialPreflight && mismatch < emailVerification,
    "credential confirmation must be checked before an emailed proof is consumed");
  assert.match(actionText, /status: "password-mismatch",[\s\S]*\.\.\.\(requestKey \? \{ requestKey \} : \{\}\),[\s\S]*\.\.\.\(alreadyElevated && !requestKey \? \{ alreadyElevated: true as const \} : \{\}\)/u);
});

test("ADMIN recovery codes have no screen field, action or callable service path", () => {
  const pageText = readFileSync(new URL("./page.tsx", import.meta.url), "utf8");
  const authText = readFileSync(new URL("../../../../../../packages/auth/src/administration.ts", import.meta.url), "utf8");
  const exports = sourceFile.statements.filter((statement): statement is ts.FunctionDeclaration =>
    ts.isFunctionDeclaration(statement) && Boolean(statement.modifiers?.some((modifier) => modifier.kind === ts.SyntaxKind.ExportKeyword))
  ).map((statement) => statement.name?.text);
  const workspaceSource = `${pageText}\n${controlsText}\n${fieldsText}`;

  assert.doesNotMatch(workspaceSource, /Gerar novos c[oó]digos de recupera[cç][aã]o administrativa|Gerar c[oó]digos de recupera[cç][aã]o/u);
  assert.doesNotMatch(workspaceSource, /name="recoveryCode"|AdministrativeRecoveryCode/u);
  assert.ok(!exports.some((name) => name?.includes("RecoveryCode") || name?.includes("RecoveryByCode")));
  assert.doesNotMatch(authText, /administrativeRecoveryCode\.(?:createMany|deleteMany|findFirst|updateMany)/u);
  assert.doesNotMatch(authText, /export async function (?:recoverAdministrativeCredential|regenerateAdministrativeRecoveryCodes|startAdministrativeEmailRecovery|completeAdministrativeEmailRecovery)/u);
});

test("ADMIN task fields stay isolated, and access revocation uses a CSRF guarded row selector", () => {
  assert.match(fieldsText, /name="scope"/u);
  assert.match(fieldsText, /name="duration"/u);
  assert.match(fieldsText, /name="requestId"/u);
  assert.match(fieldsText, /name="newPassword"/u);
  assert.match(fieldsText, /name="passkeyAction"/u);
  assert.match(controlsText, /Sair dos outros aparelhos/u);
  assert.match(controlsText, /aria-pressed=\{choice\.id === task\}/u);
  const revoke = functionNamed("revokeElevationAction");
  assert.match(revoke.getText(sourceFile), /requireAdminMutation\(formData, "admin-elevation-revoke"\)/u);
  assert.match(revoke.getText(sourceFile), /requestKeyHash: hashRecoveryRequestKey\(legacyRequestKey\)/u);
});

test("passkey proof ceremonies require the protected ADMIN session and CSRF before verification", () => {
  const routeText = readFileSync(new URL("../../api/passkeys/route.ts", import.meta.url), "utf8");
  for (const [action, call] of [
    ["admin-security-options", "startSecurityElevationPasskey"],
    ["admin-security-verify", "finishSecurityElevationPasskey"]
  ]) {
    const branch = routeText.indexOf(`action === "${action}"`);
    const guard = routeText.indexOf("await requireProtectedSessionForRequest()", branch);
    const operation = routeText.indexOf(call, branch);
    assert.ok(branch >= 0 && guard > branch && operation > guard, `${action} must validate the ADMIN session and CSRF first`);
  }
});
