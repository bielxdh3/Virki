import { randomBytes, randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { expect, test, type Browser, type BrowserContext, type Page, type Request, type Response } from "@playwright/test";
import { PrismaClient } from "@virki/database";
import { hashPassword, hashSessionToken, verifyPassword } from "@virki/auth";
import { getSessionCookieName } from "@virki/auth/constants";
import { decryptEmailPayload } from "@virki/auth/email";
import { createTotpSecret, encryptTotpSecret, hashRecoveryRequestKey } from "@virki/auth/security";
import { addCloudflareAccessHeader } from "../scripts/e2e/access-token.mts";
import { recoveryChoiceLocator, selectRecoveryMethod } from "./recovery-methods.mts";
import { freshTotpCode } from "../scripts/e2e/totp.mts";

// @ts-expect-error The shared safety guard is intentionally a JavaScript module.
import { assertDisposableCoreTestDatabase } from "../scripts/core-test-database-safety.mjs";
import { tamperFormField } from "../scripts/e2e/tamper-form-field.mts";

const hub = "https://hub.localhost:3001";
const dbUrl = process.env.VIRKI_E2E_DATABASE_URL?.trim();
const fixtureFile = process.env.VIRKI_E2E_AUTH_FIXTURE_FILE?.trim();
const enabled = process.env.VIRKI_E2E_PASSKEYS === "true" &&
  process.env.VIRKI_E2E_ADMIN_PASSKEYS === "true" &&
  process.env.VIRKI_E2E_HUB_MODE !== "production";
// Explicitly enabling privileged passkeys makes this test a mandatory gate:
// absent browser/DB fixtures must FAIL, not silently count as a SKIP. Operators
// can also demand the gate without pre-enabling it through REQUIRE_ADMIN_PASSKEYS.
const mandatory = process.env.VIRKI_E2E_ADMIN_PASSKEYS === "true" ||
  process.env.VIRKI_E2E_REQUIRE_ADMIN_PASSKEYS === "true";

// Running playwright --list must never launch web servers, use an existing DB,
// install browser trust, or mutate Cloudflare/SMTP. The normal harness owns its
// per-run TLS trust and private DB only when physical execution is authorized.
test.skip(!mandatory && (!enabled || !dbUrl || !fixtureFile || !existsSync(fixtureFile)),
  "ADMIN passkey browser E2E is opt-in; an explicit ADMIN passkey/required gate may never SKIP.");

type Reviewer = { id: string; email: string; password: string; administrativePassword: string };
type Owner = { id: string; email: string; password: string; administrativePassword: string; totpSecret: string };
type OwnedSession = { id: string; token: string };

async function requireHarness(): Promise<{ db: PrismaClient; reviewer: Reviewer }> {
  if (!enabled || !dbUrl || !fixtureFile || process.env.VIRKI_CORE_TEST_DATABASE_CONFIRM !== "disposable") {
    throw new Error("Explicit ADMIN passkey flags and disposable E2E database are mandatory.");
  }
  if (process.env.NODE_ENV === "production" || process.env.VIRKI_E2E_HUB_MODE === "production") {
    throw new Error("ADMIN passkey E2E cannot run against production-mode Hub.");
  }
  assertDisposableCoreTestDatabase(dbUrl, process.env);
  const target = new URL(dbUrl);
  if (target.pathname !== "/virki_e2e_test" || !["127.0.0.1", "localhost", "postgres", "core-test-postgres"].includes(target.hostname)) {
    throw new Error("ADMIN passkey E2E requires the exact disposable harness database.");
  }
  const value: unknown = JSON.parse(await readFile(fixtureFile, "utf8"));
  if (!value || typeof value !== "object") throw new Error("Missing authenticated E2E fixture.");
  const reviewer = (value as { recoveryReviewer?: Reviewer }).recoveryReviewer;
  if (!reviewer || typeof reviewer.id !== "string" || typeof reviewer.email !== "string" ||
      typeof reviewer.password !== "string" || typeof reviewer.administrativePassword !== "string") {
    throw new Error("A distinct real ADMIN reviewer fixture is mandatory.");
  }
  return { db: new PrismaClient({ datasources: { db: { url: dbUrl } } }), reviewer };
}

async function createOwner(db: PrismaClient): Promise<Owner> {
  const password = randomBytes(32).toString("base64url");
  const administrativePassword = randomBytes(32).toString("base64url");
  const totpSecret = createTotpSecret();
  const email = `owned-admin-passkey-${randomUUID()}@e2e.invalid`;
  const owner = await db.user.create({ data: {
    email, emailNormalized: email, displayName: "Owned browser passkey recovery ADMIN", role: "ADMIN",
    accountStatus: "ACTIVE", isActive: true, emailVerifiedAt: new Date(),
    passwordHash: await hashPassword(password), secondFactorMethod: "TOTP",
    totpFactor: { create: {
      secretCiphertext: encryptTotpSecret(totpSecret), keyVersion: 1,
      status: "ACTIVE", confirmedAt: new Date()
    } },
    administrativeCredential: { create: { status: "ACTIVE", passwordHash: await hashPassword(administrativePassword) } }
  }, select: { id: true } });
  return { id: owner.id, email, password, administrativePassword, totpSecret };
}

async function attachSession(context: BrowserContext, db: PrismaClient, actorId: string): Promise<OwnedSession> {
  const token = randomBytes(32).toString("base64url");
  const session = await db.session.create({ data: {
    userId: actorId, tokenHash: hashSessionToken(token),
    expiresAt: new Date(Date.now() + 30 * 60_000), authenticationMethods: ["pwd", "otp", "mfa"]
  } });
  await context.addCookies([{ name: getSessionCookieName({ NODE_ENV: "development" }), value: token,
    url: hub, httpOnly: true, secure: true, sameSite: "Lax" }]);
  return { id: session.id, token };
}

async function latestCode(db: PrismaClient, email: string, kind: string, key?: string): Promise<string> {
  const message = await db.emailOutboxMessage.findFirst({
    where: { recipientEmail: email, kind: kind as "ADMIN_EMAIL_VERIFICATION", ...(key ? { idempotencyKey: `admin-elevation:${hashRecoveryRequestKey(key)}` } : {}) },
    orderBy: { createdAt: "desc" }, select: { payload: true }
  });
  const code = message && decryptEmailPayload(message.payload).code;
  expect(code, `test-only outbox must contain a ${kind} code`).toMatch(/^\d{6}$/u);
  return code!;
}

async function newHubContext(browser: Browser): Promise<{ context: BrowserContext; page: Page }> {
  const context = await browser.newContext();
  try {
    const page = await context.newPage();
    await addCloudflareAccessHeader(page); // Signed JWKS test principal, no real Cloudflare traffic.
    return { context, page };
  } catch (error) { await context.close(); throw error; }
}

async function installVirtualAuthenticator(context: BrowserContext, page: Page,
  onCredentialAsserted?: () => void) {
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  // Chromium fires this only when its virtual authenticator actually signs a
  // WebAuthn assertion; a Next Server Action or generic UI error cannot fake it.
  cdp.on("WebAuthn.credentialAsserted", () => { onCredentialAsserted?.(); });
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", { options: {
    protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true,
    isUserVerified: true, automaticPresenceSimulation: true
  } });
  return async () => {
    await cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId }).catch(() => undefined);
    await cdp.detach().catch(() => undefined);
  };
}

async function registerOwnedHubPasskey(page: Page, db: PrismaClient, owner: Owner) {
  await page.goto(`${hub}/admin/security`);
  await expect(page.getByRole("heading", { level: 1, name: "Segurança" })).toBeVisible();
  const workspace = page.locator(".admin-security-workspace");
  const manager = page.locator("section.surface").filter({ has: page.getByRole("heading", { name: /^Chaves de acesso/ }) });
  await expect(manager).toHaveCount(0);
  const csrfToken = await workspace.locator('form input[name="csrfToken"]').inputValue();
  const factor = await db.totpFactor.findUniqueOrThrow({
    where: { userId: owner.id }, select: { status: true, lastUsedStep: true }
  });
  expect(factor.status).toBe("ACTIVE");
  expect(await db.user.findUniqueOrThrow({ where: { id: owner.id }, select: { secondFactorMethod: true } }))
    .toMatchObject({ secondFactorMethod: "TOTP" });

  const deniedStatus = await page.evaluate(async ({ csrfToken, password, totpCode }) => {
    const response = await fetch("/api/passkeys", {
      method: "POST", headers: { "content-type": "application/json" }, credentials: "same-origin",
      body: JSON.stringify({ action: "admin-register-options", csrfToken, password, totpCode })
    });
    return response.status;
  }, {
    csrfToken, password: owner.password,
    totpCode: await freshTotpCode(owner.totpSecret, factor.lastUsedStep)
  });
  expect(deniedStatus, "a correct normal password and TOTP still need a fresh ADMIN elevation").toBe(403);
  expect(await db.passkeyCredential.count({ where: { userId: owner.id } })).toBe(0);

  await workspace.getByRole("button", { name: /^Chaves de acesso/u }).click();
  await expect(manager).toHaveCount(0);
  const proof = workspace.locator(".admin-security-proof");
  await proof.getByRole("button", { name: /^Senha de administrador/u }).click();
  await expect(manager).toHaveCount(0);
  await proof.getByRole("button", { name: /^App autenticador/u }).click();
  const form = workspace.locator(".admin-security-task-panel form");
  await form.getByLabel("Senha de administrador", { exact: true }).fill(owner.administrativePassword);
  const latestFactor = await db.totpFactor.findUniqueOrThrow({
    where: { userId: owner.id }, select: { status: true, lastUsedStep: true }
  });
  expect(latestFactor.status).toBe("ACTIVE");
  await form.getByLabel("Código do app autenticador", { exact: true })
    .fill(await freshTotpCode(owner.totpSecret, latestFactor.lastUsedStep));
  await form.getByRole("button", { name: "Confirmar ação", exact: true }).click();
  await expect(manager).toBeVisible();

  const optionsResponse = () => page.waitForResponse(response =>
    new URL(response.url()).pathname === "/api/passkeys" &&
    response.request().method() === "POST" &&
    response.request().postDataJSON()?.action === "admin-elevated-register-options",
  { timeout: 10_000 });
  const registrationResponse = () => page.waitForResponse(response =>
    new URL(response.url()).pathname === "/api/passkeys" &&
    response.request().method() === "POST" &&
    response.request().postDataJSON()?.action === "admin-elevated-register-verify",
  { timeout: 10_000 });
  const add = manager.getByRole("button", { name: "Adicionar chave de acesso", exact: true });
  await expect(add).toBeDisabled();
  await manager.getByLabel("Nome da chave de acesso", { exact: true }).fill("Owned Chromium ADMIN factor");
  const acceptedOptions = optionsResponse();
  const completedRegistration = registrationResponse();
  await add.click({ timeout: 6_000 });
  expect((await acceptedOptions).status(), "enrollment must reach the real server and start WebAuthn").toBe(200);
  const registration = await completedRegistration;
  expect(registration.status(), "enrollment must finish WebAuthn before its credential is persisted").toBe(200);
  const registrationBody = await registration.json() as { passkey?: Record<string, unknown> };
  expect(registrationBody.passkey).toMatchObject({ id: expect.any(String), name: "Owned Chromium ADMIN factor" });
  expect(registrationBody.passkey).not.toHaveProperty("credentialId");
  expect(registrationBody.passkey).not.toHaveProperty("publicKey");
  await expect(workspace.getByRole("button", { name: /^Chaves de acesso/u }))
    .toHaveAttribute("aria-pressed", "true");
  await expect(manager.getByText("Owned Chromium ADMIN factor", { exact: true }),
    "the registered ADMIN passkey must render before the next browser operation").toBeVisible({ timeout: 30_000 });
  await expect(manager.getByRole("status")).toContainText("Chave de acesso adicionada.");
  const rows = await db.passkeyCredential.findMany({ where: { userId: owner.id, revokedAt: null } });
  expect(rows).toHaveLength(1);
  expect(rows[0]!.id).toBe(registrationBody.passkey?.id);
  expect(rows[0]!.rpID).toBe("hub.localhost");
  expect(rows[0]!.credentialId.length).toBeGreaterThan(16);
  return rows[0]!;
}

async function startPasskeyAdminRecovery(page: Page, email: string) {
  await page.goto(`${hub}/recover`);
  await expect(page.getByRole("heading", { level: 1, name: "Recuperar acesso administrativo" })).toBeVisible();
  await expect(recoveryChoiceLocator(page, "PASSKEY")).toBeVisible();
  await expect(recoveryChoiceLocator(page, "ADMIN_REVIEW")).toBeVisible();
  await page.getByLabel("E-mail da conta", { exact: true }).fill(email);
  await selectRecoveryMethod(page, "PASSKEY_ADMIN");
  const post = page.waitForResponse(response => new URL(response.url()).pathname === "/recover" &&
    response.request().method() === "POST" && Boolean(response.request().headers()["next-action"]));
  await page.getByRole("button", { name: "Solicitar recuperação", exact: true }).click();
  const headers = await (await post).headersArray();
  for (const name of ["virki_recovery_v2", "virki_recovery_browser", "virki_recovery_intent"]) {
    const header = headers.find(item => item.name.toLowerCase() === "set-cookie" && item.value.startsWith(`${name}=`));
    expect(header, `the Next action must mint the ${name} capability`).toBeDefined();
    expect(/(?:^|;)\s*Domain=/iu.test(header!.value), "Hub recovery cookies must be host-only").toBe(false);
  }
  await expect(page).toHaveURL(/\/recover\?requestId=[A-Za-z0-9_-]{43}$/u);
  const requestId = new URL(page.url()).searchParams.get("requestId") ?? "";
  expect(requestId).toMatch(/^[A-Za-z0-9_-]{43}$/u);
  return requestId;
}

// Compare user-visible content and controls only. The known and synthetic
// ceremonies intentionally have different opaque request IDs and CSRF tokens.
async function publicRecoveryView(page: Page) {
  const main = page.locator("main.auth-page");
  await expect(main).toBeVisible();
  return {
    text: (await main.innerText()).replace(/\s+/gu, " ").trim(),
    buttons: (await main.locator("button:visible").allTextContents()).map(value => value.trim()),
    links: (await main.locator("a:visible").allTextContents()).map(value => value.trim()),
    inputs: await main.locator('input:not([type="hidden"]):visible').evaluateAll(inputs =>
      inputs.map(input => ({
        name: (input as HTMLInputElement).name,
        type: (input as HTMLInputElement).type,
        label: input.closest("label")?.textContent?.trim() ?? ""
      })))
  };
}

function assertRecoveryCookies(cookies: Awaited<ReturnType<BrowserContext["cookies"]>>, id: string) {
  for (const name of ["virki_recovery_v2", "virki_recovery_browser", "virki_recovery_intent"]) {
    const cookie = cookies.find(item => item.name === name);
    expect(cookie, `${name} must be scoped to its issuing Hub`).toBeDefined();
    expect(cookie!.domain).toBe("hub.localhost");
    expect(cookie!.path).toBe("/");
    expect(cookie!.httpOnly).toBe(true);
    expect(cookie!.sameSite).toBe("Lax");
    expect(cookie!.secure).toBe(false); // Dev mode only; production uses __Host- and Secure.
  }
  expect(cookies.find(item => item.name === "virki_recovery_intent")?.value).toBe(`${id}.PASSKEY_ADMIN`);
}

test("Chromium ADMIN: actual Hub RP passkey enrollment and PASSKEY_ADMIN recovery need separate reviewer and verified new mailbox", async ({ browser }) => {
  test.setTimeout(180_000);
  const { db, reviewer } = await requireHarness();
  const contexts: BrowserContext[] = [];
  let ownerSession: OwnedSession | undefined;
  let reviewerSession: OwnedSession | undefined;
  let removeAuthenticator: (() => Promise<void>) | undefined;
  try {
    const reviewerState = await db.user.findUniqueOrThrow({ where: { id: reviewer.id }, select: { role: true, isActive: true, accountStatus: true } });
    expect(reviewerState).toMatchObject({ role: "ADMIN", isActive: true, accountStatus: "ACTIVE" });
    const owner = await createOwner(db); // Unique account in the confirmed disposable DB only.
    expect(owner.id).not.toBe(reviewer.id);
    const target = await newHubContext(browser);
    contexts.push(target.context);
    ownerSession = await attachSession(target.context, db, owner.id);
    removeAuthenticator = await installVirtualAuthenticator(target.context, target.page);
    const enrolled = await registerOwnedHubPasskey(target.page, db, owner);

    // A key registered on the Hub cannot be invoked as a portal credential.
    const badRp = await target.page.evaluate(async () => {
      try {
        await navigator.credentials.get({ publicKey: {
          challenge: crypto.getRandomValues(new Uint8Array(32)),
          rpId: "portal.localhost", timeout: 1500, userVerification: "required"
        } });
        return "unexpected-success";
      } catch (error) { return error instanceof DOMException ? error.name : "rejected"; }
    });
    expect(badRp).toBe("SecurityError");

    await target.context.clearCookies(); // Recovery is unauthenticated but Hub Access still required.
    await target.page.goto(`${hub}/recover`);
    await expect(recoveryChoiceLocator(target.page, "RECOVERY_CODE"),
      "the Hub must never offer recovery codes for ADMIN accounts").toHaveCount(0);
    await target.page.getByLabel("E-mail da conta", { exact: true }).fill(owner.email);
    await selectRecoveryMethod(target.page, "PASSKEY_ADMIN");
    await tamperFormField(target.page.locator('form input[name="csrfToken"]').first(), "invalid-test-only-csrf");
    const csrfDenial = target.page.waitForResponse(response => new URL(response.url()).pathname === "/recover" &&
      response.request().method() === "POST" && Boolean(response.request().headers()["next-action"]));
    await target.page.getByRole("button", { name: "Solicitar recuperação", exact: true }).click();
    expect((await csrfDenial).status(), "tampered CSRF must be rejected at the Next action boundary").toBe(403);
    expect(await db.accountRecoveryRequest.count({ where: { userId: owner.id } })).toBe(0);
    expect((await target.context.cookies(hub)).some(cookie => cookie.name.includes("recovery") && Boolean(cookie.value))).toBe(false);
    const requestId = await startPasskeyAdminRecovery(target.page, owner.email);
    const issuedRecoveryCookies = await target.context.cookies(hub);
    assertRecoveryCookies(issuedRecoveryCookies, requestId);
    const pending = await db.accountRecoveryRequest.findUniqueOrThrow({ where: { id: requestId } });
    expect(pending).toMatchObject({ userId: owner.id, recoveryRole: "ADMIN", recoveryProofs: ["PASSKEY"], recoveryAdminReview: true, status: "PENDING" });

    // The public request ID and matching method choice carry no authority in a
    // second Chromium profile, and an unknown ADMIN receives the same UI.
    const stolen = await newHubContext(browser);
    contexts.push(stolen.context);
    const foreignUrl = `${hub}/recover?requestId=${requestId}`;
    const foreignDocument = await stolen.page.goto(foreignUrl);
    expect(foreignDocument?.status(), "foreign browser must get a real HTTP 200 document, not a forbidden or failed page").toBe(200);
    await expect(stolen.page).toHaveURL(foreignUrl);
    await expect(stolen.page.getByRole("heading", { level: 1, name: "Recuperar acesso administrativo", exact: true })).toBeVisible();
    await expect(stolen.page.locator('p.form-error[role="alert"]')).toContainText("Este link de recuperação não é mais válido");
    await expect(stolen.page.locator('[aria-label="Chave de acesso"] button')).toHaveCount(0);
    await expect(stolen.page.getByLabel("Nova senha", { exact: true })).toHaveCount(0);
    const synthetic = await newHubContext(browser);
    contexts.push(synthetic.context);
    const unknownId = await startPasskeyAdminRecovery(synthetic.page, `absent-${randomUUID()}@e2e.invalid`);
    expect(unknownId).not.toBe(requestId);
    expect(await db.accountRecoveryRequest.count({ where: { id: unknownId } })).toBe(0);
    // The Next Server Action can update the address bar to the redirect URL
    // before the App Router commits the new page. URL-only synchronization is
    // not proof that the synthetic pre-proof UI rendered. Compare two *real*
    // canonical document GETs instead, failing on Access/404/500 rather than
    // treating an error document as synthetic parity.
    const knownUrl = `${hub}/recover?requestId=${requestId}`;
    const syntheticUrl = `${hub}/recover?requestId=${unknownId}`;
    const knownDocument = await target.page.goto(knownUrl);
    expect(knownDocument?.status(), "known recovery must render a real Hub HTTP 200 document").toBe(200);
    await expect(target.page).toHaveURL(knownUrl);
    const syntheticDocument = await synthetic.page.goto(syntheticUrl);
    expect(syntheticDocument?.status(), "unknown recovery must render a real Hub HTTP 200 document").toBe(200);
    await expect(synthetic.page).toHaveURL(syntheticUrl);
    assertRecoveryCookies(await target.context.cookies(hub), requestId);
    assertRecoveryCookies(await synthetic.context.cookies(hub), unknownId);
    await expect(synthetic.page.getByRole("heading", { level: 1, name: "Recuperar acesso administrativo", exact: true })).toBeVisible();
    await expect(synthetic.page.locator('[aria-label="Chave de acesso"]').getByRole("button", { name: "Confirmar chave de acesso" })).toBeVisible();
    await expect(target.page.locator('[aria-label="Chave de acesso"]').getByRole("button", { name: "Confirmar chave de acesso" })).toBeVisible();
    expect(await publicRecoveryView(synthetic.page),
      "unknown ADMIN and enrolled ADMIN must have the same visible recovery page and actionable controls before proof")
      .toEqual(await publicRecoveryView(target.page));
    await expect(synthetic.page.getByLabel("Nova senha", { exact: true })).toHaveCount(0);

    const independent = await newHubContext(browser);
    contexts.push(independent.context);
    reviewerSession = await attachSession(independent.context, db, reviewer.id);
    await independent.page.goto(`${hub}/admin/security`);
    await expect(independent.page.getByRole("heading", { level: 1, name: "Segurança" })).toBeVisible();
    const workspace = independent.page.locator(".admin-security-workspace");
    await workspace.getByRole("button", { name: /^Aprovar recuperação/u }).click();
    const reviewRow = workspace.locator("article.list-row").filter({ hasText: owner.email });
    await expect(reviewRow,
      "an unverified PASSKEY_ADMIN request must not reach the independent reviewer's approvable queue").toHaveCount(0);

    const factor = target.page.locator('[aria-label="Chave de acesso"]');
    await factor.getByRole("button", { name: "Confirmar chave de acesso" }).click();
    await expect(factor.getByRole("status")).toContainText("Confirmada.");
    expect((await db.accountRecoveryRequest.findUniqueOrThrow({ where: { id: requestId } })).recoveryPasskeyVerifiedAt).not.toBeNull();
    await expect(target.page.getByLabel("Nova senha", { exact: true })).toHaveCount(0);

    await independent.page.reload();
    await workspace.getByRole("button", { name: /^Aprovar recuperação/u }).click();
    await expect(reviewRow).toBeVisible();
    const pendingRecoveryQueueButton = workspace.getByRole("button", { name: /^Aprovar recuperação \([1-9]\d*\)/u });
    await expect(pendingRecoveryQueueButton.locator("strong")).toHaveText(/^Aprovar recuperação \([1-9]\d*\)$/u);
    const pendingCountMatch = (await pendingRecoveryQueueButton.locator("strong").innerText()).match(/\((\d+)\)$/u);
    expect(pendingCountMatch, "the pending recovery queue must expose its current request count").not.toBeNull();
    const pendingRecoveryCountBeforeApproval = Number(pendingCountMatch![1]);
    const reviewForm = workspace.locator(".admin-security-task-panel form");
    const confirmApproval = reviewForm.getByRole("button", { name: "Confirmar ação", exact: true });
    await expect(confirmApproval, "ADMIN recovery must not expose a one-click approval").toBeDisabled();
    await reviewForm.locator('select[name="requestId"]').selectOption(requestId);
    await workspace.locator(".admin-security-proof").getByRole("button", { name: /^Senha de administrador/u }).click();
    await expect(reviewForm.getByLabel("Senha de administrador", { exact: true }),
      "a single factor must not expose its credential field").toHaveCount(0);
    await expect(confirmApproval, "one recovery-review factor cannot approve the request").toBeDisabled();
    const pendingBeforeApproval = await db.accountRecoveryRequest.findUniqueOrThrow({
      where: { id: requestId },
      select: { status: true, reviewedByUserId: true, approvedAt: true, recoveryPasskeyVerifiedAt: true,
        requestKeyHash: true, expiresAt: true }
    });
    expect(pendingBeforeApproval.status).toBe("PENDING");
    expect(pendingBeforeApproval.reviewedByUserId).toBeNull();
    expect(pendingBeforeApproval.approvedAt).toBeNull();
    expect(pendingBeforeApproval.recoveryPasskeyVerifiedAt).not.toBeNull();
    const successfulApprovalAuditBefore = await db.auditLog.count({
      where: { actorUserId: reviewer.id, eventType: "ACCOUNT_RECOVERY_APPROVED" }
    });
    expect(await db.accountRecoveryRequest.findUniqueOrThrow({
      where: { id: requestId },
      select: { status: true, reviewedByUserId: true, approvedAt: true }
    }), "the one-factor review attempt must leave the recovery pending")
      .toEqual({ status: "PENDING", reviewedByUserId: null, approvedAt: null });
    expect(await db.auditLog.count({ where: { actorUserId: reviewer.id, eventType: "ACCOUNT_RECOVERY_APPROVED" } }),
      "one factor must not write a successful account recovery approval audit")
      .toBe(successfulApprovalAuditBefore);

    await workspace.locator(".admin-security-proof").getByRole("button", { name: /^Código por e-mail/u }).click();
    await expect(confirmApproval, "recovery approval requires two different proof methods").toBeEnabled();
    await expect(reviewForm.getByLabel("Senha de administrador", { exact: true }),
      "the password field appears only after a distinct second factor is selected").toBeVisible();
    await reviewForm.getByLabel("Senha de administrador", { exact: true }).fill(reviewer.administrativePassword);
    const emailChallengePost = independent.page.waitForResponse(response =>
      new URL(response.url()).origin === hub && new URL(response.url()).pathname === "/admin/security" &&
      response.request().method() === "POST" && Boolean(response.request().headers()["next-action"]) &&
      Boolean(response.request().postData()?.includes(requestId)),
    { timeout: 10_000 });
    await confirmApproval.click({ timeout: 6_000 });
    const emailChallengeResponse = await emailChallengePost;
    expect(emailChallengeResponse.status(), "the first ADMIN factor must start the bound email proof")
      .toBeGreaterThanOrEqual(200);
    expect(emailChallengeResponse.status()).toBeLessThan(400);
    await expect(reviewForm.locator('input[name="emailCode"]')).toBeVisible();
    expect(await reviewForm.locator('input[name="requestId"]').inputValue(),
      "the selected recovery request must stay bound while the second ADMIN proof is pending").toBe(requestId);
    const elevationKey = await reviewForm.locator('input[name="requestKey"]').inputValue();
    const elevationCode = await latestCode(db, reviewer.email, "ADMIN_EMAIL_VERIFICATION", elevationKey);
    await reviewForm.locator('input[name="emailCode"]').fill(elevationCode);
    const recoveryApprovalDocumentMarker = randomUUID();
    await independent.page.evaluate(marker => {
      document.documentElement.dataset.recoveryApprovalDocumentMarker = marker;
    }, recoveryApprovalDocumentMarker);
    const approvedActionPost = independent.page.waitForResponse(response =>
      new URL(response.url()).origin === hub && new URL(response.url()).pathname === "/admin/security" &&
      response.request().method() === "POST" && Boolean(response.request().headers()["next-action"]) &&
      Boolean(response.request().postData()?.includes(requestId)),
    { timeout: 10_000 });
    await reviewForm.getByRole("button", { name: "Confirmar código e continuar", exact: true }).click();
    const approvedActionResponse = await approvedActionPost;
    expect(approvedActionResponse.status(), "two-factor approval must reach a successful real Server Action")
      .toBeGreaterThanOrEqual(200);
    expect(approvedActionResponse.status()).toBeLessThan(400);
    expect(approvedActionResponse.request().postData()).toContain(requestId);
    const approvedActionPayload = await approvedActionResponse.text();
    expect(approvedActionPayload.includes("completedRecoveryRequestId") && approvedActionPayload.includes(requestId),
      "the successful Server Action response must carry its validated recovery id to the client").toBe(true);
    expect(await db.accountRecoveryRequest.findUniqueOrThrow({ where: { id: requestId } }))
      .toMatchObject({ status: "APPROVED", reviewedByUserId: reviewer.id,
        recoveryPasskeyVerifiedAt: pendingBeforeApproval.recoveryPasskeyVerifiedAt });
    const refreshedRecoveryQueueButton = workspace.getByRole("button", { name: /^Aprovar recuperação \(\d+\)/u });
    await expect(refreshedRecoveryQueueButton.locator("strong"))
      .toHaveText(`Aprovar recuperação (${pendingRecoveryCountBeforeApproval - 1})`);
    const queuedRequestIds = await reviewForm.locator('select[name="requestId"] option')
      .evaluateAll(options => options.map(option => (option as HTMLOptionElement).value));
    expect(queuedRequestIds, "the exact request approved by this action must leave the queue").not.toContain(requestId);
    expect(await independent.page.evaluate(marker =>
      document.documentElement.dataset.recoveryApprovalDocumentMarker === marker, recoveryApprovalDocumentMarker),
    "revalidating the recovery queue must preserve the current document").toBe(true);
    expect(await db.auditLog.count({ where: { actorUserId: reviewer.id, eventType: "ACCOUNT_RECOVERY_APPROVED" } }))
      .toBe(successfulApprovalAuditBefore + 1);

    await target.page.reload();
    await expect(target.page.getByRole("heading", { name: "Confirme um novo e-mail antes de trocar a senha" })).toBeVisible();
    await expect(target.page.getByLabel("Nova senha", { exact: true })).toHaveCount(0);
    const replacement = `owned-new-mail-${randomUUID()}@e2e.invalid`;
    await target.page.getByLabel("Novo endereço de e-mail").fill(replacement);
    await target.page.getByRole("button", { name: "Enviar código ao novo e-mail" }).click();
    await expect(target.page.getByLabel("Código recebido no novo e-mail")).toBeVisible();
    await expect(target.page.getByLabel("Nova senha", { exact: true })).toHaveCount(0);
    const code = await latestCode(db, replacement, "RECOVERY_EMAIL_REBIND");

    // Exercise the actual Next completion Server Action BEFORE mailbox proof,
    // not merely a hidden input. The isolated owned request is temporarily
    // marked verified only to render a genuine React completion form; clear
    // that fixture-only marker BEFORE submitting. This mimics a stale rendered
    // completion form after factor state changes, without authorizing a reset.
    // Render the stale form in a second page of the original browser context
    // to leave the actively verifying new-mail form untouched.
    const beforeDenied = await db.user.findUniqueOrThrow({ where: { id: owner.id },
      select: { email: true, emailNormalized: true, emailVerifiedAt: true, passwordHash: true, secondFactorMethod: true } });
    const newMailBeforeDenied = await db.accountRecoveryRequest.findUniqueOrThrow({ where: { id: requestId },
      select: { status: true, recoveryNewEmailVerifiedAt: true, bootstrapSessionId: true } });
    expect(newMailBeforeDenied).toMatchObject({ status: "APPROVED", recoveryNewEmailVerifiedAt: null, bootstrapSessionId: null });
    const prematurePage = await target.context.newPage();
    await addCloudflareAccessHeader(prematurePage);
    await db.accountRecoveryRequest.update({ where: { id: requestId }, data: { recoveryNewEmailVerifiedAt: new Date() } });
    try {
      const preparedDocument = await prematurePage.goto(`${hub}/recover?requestId=${requestId}`);
      expect(preparedDocument?.status()).toBe(200);
      await expect(prematurePage.getByRole("heading", { level: 1, name: "Recuperar acesso administrativo" })).toBeVisible();
      await expect(prematurePage.getByLabel("Nova senha", { exact: true })).toBeVisible();
      await expect(prematurePage.locator('form input[name="requestId"]')).toHaveValue(requestId);
      await expect(prematurePage.locator('form input[name="csrfToken"]')).not.toHaveValue("");
    } finally {
      // Never leave an artificial verified marker behind if rendering fails.
      await db.accountRecoveryRequest.update({ where: { id: requestId }, data: { recoveryNewEmailVerifiedAt: null } });
    }
    expect((await db.accountRecoveryRequest.findUniqueOrThrow({ where: { id: requestId } })).recoveryNewEmailVerifiedAt).toBeNull();
    const unchangedCapabilities = await target.context.cookies(hub);
    assertRecoveryCookies(unchangedCapabilities, requestId);
    for (const name of ["virki_recovery_v2", "virki_recovery_browser", "virki_recovery_intent"]) {
      expect(unchangedCapabilities.find(cookie => cookie.name === name)?.value,
        `premature completion must still carry the original bound ${name} capability`)
        .toBe(issuedRecoveryCookies.find(cookie => cookie.name === name)?.value);
    }
    await expect(prematurePage.locator('form input[name="requestId"]')).toHaveValue(requestId);
    const prematurePassword = `premature-admin-${randomUUID()}-password`;
    await prematurePage.getByLabel("Nova senha", { exact: true }).fill(prematurePassword);
    const deniedAction = prematurePage.waitForResponse(response => new URL(response.url()).origin === hub &&
      new URL(response.url()).pathname === "/recover" && response.request().method() === "POST" &&
      Boolean(response.request().headers()["next-action"]));
    await prematurePage.getByRole("button", { name: "Concluir recuperação", exact: true }).click();
    const deniedResponse = await deniedAction;
    expect(deniedResponse.status(), "a denied mailbox proof must be handled by the real action (not Access/CSRF/HTTP500)")
      .toBeGreaterThanOrEqual(200);
    expect(deniedResponse.status()).toBeLessThan(400);
    expect(deniedResponse.request().headers().origin).toBe(hub);
    expect(deniedResponse.request().postDataBuffer()?.byteLength ?? 0,
      "the premature password must reach the real Server Action POST").toBeGreaterThan(0);
    expect(deniedResponse.request().postData()).toContain(requestId);
    await expect(prematurePage).toHaveURL(`${hub}/recover?requestId=${requestId}&error=1`);
    const afterDenied = await db.user.findUniqueOrThrow({ where: { id: owner.id },
      select: { email: true, emailNormalized: true, emailVerifiedAt: true, passwordHash: true, secondFactorMethod: true } });
    expect(afterDenied, "denied Server Action must not change the normal password, email or MFA").toEqual(beforeDenied);
    expect(await verifyPassword(afterDenied.passwordHash ?? "", prematurePassword)).toBe(false);
    const rejectedRecovery = await db.accountRecoveryRequest.findUniqueOrThrow({ where: { id: requestId },
      select: { status: true, recoveryNewEmailVerifiedAt: true, bootstrapSessionId: true } });
    expect(rejectedRecovery).toEqual(newMailBeforeDenied);
    await expect(target.page).toHaveURL(`${hub}/recover?requestId=${requestId}`);
    await expect(target.page.getByLabel("Nova senha", { exact: true })).toHaveCount(0);
    await expect(target.page.getByLabel("Código recebido no novo e-mail")).toBeVisible();

    await target.page.getByLabel("Código recebido no novo e-mail").fill(code);
    await target.page.getByRole("button", { name: "Confirmar novo e-mail" }).click();
    await expect(target.page.getByLabel("Nova senha", { exact: true })).toBeVisible();
    expect((await db.accountRecoveryRequest.findUniqueOrThrow({ where: { id: requestId } })).recoveryNewEmailVerifiedAt).not.toBeNull();

    // Preserve a fully rendered, authorized completion form and its original
    // browser capabilities in a separate cookie jar BEFORE the winning reset.
    // The winner will clear its own recovery cookies and receive a session;
    // a second tab in that same context would no longer exercise the old proof.
    const originalCookies = (await target.context.cookies(hub))
      .filter(cookie => ["virki_recovery_v2", "virki_recovery_browser", "virki_recovery_intent"].includes(cookie.name));
    expect(originalCookies, "replay requires all three original ADMIN recovery capabilities").toHaveLength(3);
    assertRecoveryCookies(originalCookies, requestId);
    const stale = await newHubContext(browser);
    contexts.push(stale.context);
    await stale.context.addCookies(originalCookies.map(cookie => ({
      url: `${hub}/`, name: cookie.name, value: cookie.value,
      httpOnly: cookie.httpOnly, secure: cookie.secure, sameSite: cookie.sameSite, expires: cookie.expires
    })));
    const staleUrl = `${hub}/recover?requestId=${requestId}`;
    // Secret-free lifecycle trace, reported only if the single replay click
    // never yields a browser response: document navigations, dev-server HMR
    // message kinds and page errors. It changes no request or assertion.
    const staleTrace: string[] = [];
    const traceStarted = Date.now();
    const traceStale = (entry: string) => { if (staleTrace.length < 120) staleTrace.push(`${Date.now() - traceStarted}ms ${entry}`); };
    stale.page.on("framenavigated", frame => {
      if (frame === stale.page.mainFrame()) traceStale(`navigated:${new URL(frame.url()).pathname}`);
    });
    stale.page.on("pageerror", error => traceStale(`pageerror:${error.name}`));
    stale.page.on("request", request => {
      const url = new URL(request.url());
      if (url.pathname.startsWith("/_next/static/")) return;
      const headers = request.headers();
      traceStale(`request:${request.method()}:${request.resourceType()}:${url.pathname}${headers.rsc ? ":rsc" : ""}${headers["next-action"] ? ":action" : ""}`);
    });
    stale.page.on("websocket", socket => {
      const path = new URL(socket.url()).pathname;
      traceStale(`ws:open:${path}`);
      socket.on("framereceived", frame => {
        let kind: string;
        try {
          const message = JSON.parse(String(frame.payload)) as { action?: unknown; type?: unknown; event?: unknown };
          const named = [message.action, message.type, message.event].find(value => typeof value === "string");
          kind = typeof named === "string" ? named : "other";
        } catch { kind = "unparsed"; }
        if (staleTrace.at(-1)?.endsWith(`ws:${kind}`) !== true) traceStale(`ws:${kind}`);
      });
      socket.on("close", () => traceStale(`ws:close:${path}`));
    });
    // CI traces showed the dev server's HMR channel fully reloading this tab
    // after the winner compiled new routes; the reloaded CONSUMED page has no
    // form, so the replay click never happened. The dev client needs HMR to
    // hydrate, so relay it until hydration and then stop server frames to this tab.
    let staleHmrFrozen = false;
    await stale.page.routeWebSocket(/\/_next\/(webpack-)?hmr/u, socket => {
      const server = socket.connectToServer();
      server.onMessage(message => { if (!staleHmrFrozen) socket.send(message); });
    });
    const staleDocument = await stale.page.goto(staleUrl);
    expect(staleDocument?.status(), "the second completion form must come from a real Hub document").toBe(200);
    await expect(stale.page).toHaveURL(staleUrl);
    await expect(stale.page.getByRole("heading", { level: 1, name: "Recuperar acesso administrativo" })).toBeVisible();
    await expect(stale.page.getByLabel("Nova senha", { exact: true })).toBeVisible();
    await expect(stale.page.locator('form input[name="requestId"]')).toHaveValue(requestId);
    await expect(stale.page.getByRole("button", { name: "Concluir recuperação" }))
      .toBeEnabled(); // RecoveryCompletionForm deliberately gates submit until hydration.
    staleHmrFrozen = true;
    const staleCsrf = await stale.page.locator('form input[name="csrfToken"]').inputValue();
    expect(/^v2\./u.test(staleCsrf), "stale form must have a genuine page-issued recovery CSRF token").toBe(true);
    const replayPassword = `replayed-normal-admin-${randomUUID()}-password`;
    await stale.page.getByLabel("Nova senha", { exact: true }).fill(replayPassword);

    // Preserve the genuine, hydrated stale browser form and its pre-existing
    // capabilities. Do NOT keep a Playwright route or Chromium fetch parked
    // during the winning action: some CI runs silently cancel that fetch before
    // it ever reaches the application, making the old fixture intermittently
    // time out without testing server-side replay rejection.
    expect((await db.accountRecoveryRequest.findUniqueOrThrow({
      where: { id: requestId }, select: { status: true }
    })).status, "stale browser form must exist before winner consumption").toBe("APPROVED");
    const changedPassword = `new-normal-admin-${randomUUID()}-password`;
    await target.page.getByLabel("Nova senha", { exact: true }).fill(changedPassword);
    // Recovery revokes ADMIN factors, so the bootstrap session must land on
    // restricted MFA enrollment before the Hub control plane can be reached.
    const enrollmentUrl = `${hub}/account/security?adminEnrollment=1`;
    const bootstrapDocument = target.page.waitForResponse(response => {
      const url = new URL(response.url());
      return url.origin === hub && url.pathname === "/account/security" &&
        url.searchParams.get("adminEnrollment") === "1" && response.request().method() === "GET" &&
        response.request().resourceType() === "document";
    });
    traceStale("marker:winner-click");
    await target.page.getByRole("button", { name: "Concluir recuperação" }).click();
    await expect(target.page).toHaveURL(enrollmentUrl);
    expect((await bootstrapDocument).status(), "bootstrap must load the restricted enrollment document over HTTP 200").toBe(200);
    await expect(target.page.getByRole("status").filter({ hasText: "O painel permanece bloqueado" })).toBeVisible();
    await expect(target.page.getByRole("heading", { level: 1, name: /Proteja o acesso administrativo/u })).toBeVisible();
    await expect(target.page.getByRole("heading", { level: 1, name: "Contas", exact: true })).toHaveCount(0);
    const deniedAdminDocument = await target.page.goto(`${hub}/admin/accounts`);
    expect(deniedAdminDocument?.status(), "direct control-plane access must return the restricted setup document").toBe(200);
    await expect(target.page).toHaveURL(enrollmentUrl);
    await expect(target.page.getByRole("heading", { level: 1, name: "Contas", exact: true })).toHaveCount(0);
    const lockStateAfterRecovery = await target.page.evaluate(async () => navigator.locks.query());
    expect(lockStateAfterRecovery.held?.some(lock => lock.name === "virki-recovery-start-v1")).toBe(false);
    const consumed = await db.accountRecoveryRequest.findUniqueOrThrow({ where: { id: requestId },
      select: { status: true, bootstrapSessionId: true } });
    expect(consumed.status).toBe("CONSUMED");
    expect(consumed.bootstrapSessionId, "recovery must persist its precise bootstrap session identity").toBeTruthy();
    const bootstrapSession = await db.session.findUniqueOrThrow({ where: { id: consumed.bootstrapSessionId! },
      select: { userId: true, tokenHash: true, revokedAt: true, expiresAt: true } });
    const updated = await db.user.findUniqueOrThrow({ where: { id: owner.id } });
    const administrative = await db.administrativeCredential.findUniqueOrThrow({ where: { userId: owner.id } });
    // Capture the winner's durable baseline BEFORE the stale browser submits
    // anything, so that the replay cannot alter credentials or mint extra
    // sessions/audit successes unnoticed.
    const sessionRowsBeforeReplay = await db.session.count({ where: { userId: owner.id } });
    const successfulConsumptionAudits = await db.auditLog.count({
      where: { eventType: "ACCOUNT_RECOVERY_CONSUMED", result: "SUCCESS" }
    });
    // Next Server Action/RSC response headers are not guaranteed to expose
    // the same request ID that the ingress forwarded to its action context.
    // Require one NEW durable denial for the exact recovery-complete source
    // across the single real browser POST, without accepting an unrelated
    // pre-existing denial from the same disposable test.
    const recoveryDenials = async () => (await db.auditLog.findMany({
      where: {
        eventType: "SECURITY_PROOF_REJECTED", result: "DENIED",
        reason: "rejected", resource: "identity.security",
        route: "/recover", method: "POST"
      }, select: { id: true, requestId: true, metadata: true }
    })).filter(row => row.metadata && typeof row.metadata === "object" &&
      !Array.isArray(row.metadata) &&
      (row.metadata as { source?: unknown }).source === "account-recovery-complete");
    const denialBaseline = await recoveryDenials();
    const staleCookies = await stale.context.cookies(hub);
    for (const original of originalCookies) {
      expect(staleCookies.find(cookie => cookie.name === original.name)?.value).toBe(original.value);
    }
    expect(staleCookies.some(cookie => cookie.name === getSessionCookieName({ NODE_ENV: "development" }))).toBe(false);
    // Register passive observers BEFORE the one real click; the existing
    // context-level route injects a signed Cloudflare Access test assertion.
    // No page.route, route.fetch, synthetic HTTP post, request replay or retry.
    const isReplayPost = (request: Request) => {
      const url = new URL(request.url());
      return url.origin === hub && url.pathname === "/recover" &&
        request.method() === "POST" && Boolean(request.headers()["next-action"]);
    };
    const observedPosts: Request[] = [];
    const failedPosts: Request[] = [];
    const responseSeen = new Set<Request>();
    const lateFailedPosts: Request[] = [];
    const onReplayRequest = (request: Request) => {
      if (isReplayPost(request)) observedPosts.push(request);
    };
    const onReplayResponse = (response: Response) => {
      if (isReplayPost(response.request())) responseSeen.add(response.request());
    };
    let onReplayFailed!: (request: Request) => void;
    const failedReplay = new Promise<never>((_, reject) => {
      onReplayFailed = request => {
        if (isReplayPost(request)) {
          // An RSC redirect can abandon the response stream AFTER HTTP headers
          // and the server's durable denial have been delivered. Such a late
          // network event is not evidence that the server missed this POST.
          // Fail closed for any abort BEFORE the first browser response event.
          if (responseSeen.has(request)) lateFailedPosts.push(request);
          else {
            failedPosts.push(request);
            reject(new Error("Real stale ADMIN browser POST failed before a handled denial response."));
          }
        }
      };
    });
    stale.page.on("request", onReplayRequest);
    stale.page.on("response", onReplayResponse);
    stale.page.on("requestfailed", onReplayFailed);
    traceStale("marker:stale-click");
    const responsePending = stale.page.waitForResponse(response => isReplayPost(response.request()),
      { timeout: 25_000 });
    const staleClickOutcome = stale.page.getByRole("button", { name: "Concluir recuperação", exact: true })
      .click({ noWaitAfter: true }).then(() => undefined, (error: unknown) => error);
    let replayResponse: Awaited<typeof responsePending>;
    try {
      replayResponse = await Promise.race([
        responsePending, failedReplay,
        staleClickOutcome.then(error => {
          if (error) throw error;
          return responsePending;
        })
      ]);
    expect(observedPosts, "a genuine hydrated stale browser must issue exactly ONE Next action POST").toHaveLength(1);
    const originalPost = observedPosts[0]!;
    expect(replayResponse.request(), "the handled response must belong to the observed browser-issued POST").toBe(originalPost);
    expect(originalPost.postDataBuffer()?.byteLength ?? 0, "browser-issued stale POST must contain real form data").toBeGreaterThan(0);
    expect(originalPost.postData(), "replay must carry the original recovery request").toContain(requestId);
    expect(originalPost.postData(), "replay must carry its own stale password").toContain(replayPassword);
    expect(originalPost.postData(), "replay must carry the page-issued CSRF").toContain(staleCsrf);
    const replayHeaders = await originalPost.allHeaders();
    expect(Boolean(replayHeaders["next-action"]), "replay must invoke a real hydrated Next Server Action").toBe(true);
    if (replayHeaders.origin) expect(replayHeaders.origin).toBe(hub);
    if (replayHeaders.referer) expect(new URL(replayHeaders.referer).origin).toBe(hub);
    for (const original of originalCookies) {
      expect(replayHeaders.cookie ?? "", `replay must carry original ${original.name} capability`)
        .toContain(`${original.name}=${original.value}`);
    }
    const deniedRequestId = await replayResponse.headerValue("x-virki-request-id");
    expect(deniedRequestId, "actual Hub ingress must assign an opaque request ID to the browser POST")
      .toMatch(/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u);
    expect(bootstrapSession.userId).toBe(owner.id);
    expect(bootstrapSession.revokedAt).toBeNull();
    expect(bootstrapSession.expiresAt.getTime()).toBeGreaterThan(Date.now());
    const sessionCookie = (await target.context.cookies(hub)).find(cookie => cookie.name === getSessionCookieName({ NODE_ENV: "development" }));
    expect(sessionCookie, "the browser must receive a protected host-only bootstrap session cookie").toBeDefined();
    expect(sessionCookie!.domain).toBe("hub.localhost");
    expect(sessionCookie!.path).toBe("/");
    expect(sessionCookie!.httpOnly).toBe(true);
    expect(sessionCookie!.sameSite).toBe("Lax");
    expect(hashSessionToken(sessionCookie!.value),
      "the active browser session must match bootstrapSessionId, not a leftover unrelated session").toBe(bootstrapSession.tokenHash);
    expect(await verifyPassword(updated.passwordHash ?? "", changedPassword)).toBe(true);
    expect(await verifyPassword(updated.passwordHash ?? "", owner.password)).toBe(false);
    // Recovery holds the verified replacement for the owner's cancellation
    // window; the account email changes only when that hold is finalized.
    expect(updated.emailNormalized).toBe(owner.email);
    const pendingEmailChange = await db.recoveryEmailChange.findFirstOrThrow({
      where: { userId: owner.id, cancelledAt: null, finalizedAt: null },
      select: { id: true, newEmail: true, holdUntil: true, cancellationTokenHash: true }
    });
    expect(pendingEmailChange.newEmail).toBe(replacement);
    expect(pendingEmailChange.holdUntil.getTime()).toBeGreaterThan(Date.now());
    expect(pendingEmailChange.cancellationTokenHash).toBeTruthy();
    const cancellationNotice = await db.emailOutboxMessage.findFirstOrThrow({ where: {
      idempotencyKey: `recovery-email-change-cancel:${pendingEmailChange.id}`,
      recipientEmail: owner.email, kind: "RECOVERY_EMAIL_CHANGE_CANCEL"
    }, select: { payload: true } });
    const cancellationUrl = new URL(decryptEmailPayload(cancellationNotice.payload).actionUrl ?? "");
    expect(cancellationUrl.pathname).toBe("/recover/email-change/cancel");
    expect((cancellationUrl.searchParams.get("token") ?? "").length).toBeGreaterThan(0);
    expect(updated.secondFactorMethod).toBe("EMAIL");
    expect(await verifyPassword(administrative.passwordHash, owner.administrativePassword)).toBe(true);
    expect(administrative.status).toBe("ACTIVE");
    expect((await db.passkeyCredential.findUniqueOrThrow({ where: { id: enrolled.id } })).revokedAt).not.toBeNull();
    expect((await db.session.findUniqueOrThrow({ where: { id: ownerSession.id } })).revokedAt).not.toBeNull();
    expect(await db.emailOutboxMessage.count({ where: { recipientEmail: owner.email, kind: "RECOVERY_EMAIL_REBIND_NOTICE" } }),
      "the finalized-change notice must wait for the hold to end").toBe(0);
    expect(await db.passkeyCredential.count({ where: { userId: owner.id, revokedAt: null } })).toBe(0);
    const staleClickError = await staleClickOutcome;
    if (staleClickError) throw staleClickError;
    expect(replayResponse.status(), "rejected ADMIN replay must finish as a handled Next action").toBeGreaterThanOrEqual(200);
    expect(replayResponse.status(), "403/500 is not a valid proof of one-time denial").toBeLessThan(400);
    expect(replayResponse.request().postDataBuffer()?.byteLength ?? 0,
      "the stale browser must submit the actual password completion form").toBeGreaterThan(0);
    expect(replayResponse.request().postData(), "only the observed stale browser form may reach the server")
      .toBe(originalPost.postData());
    expect(replayResponse.request().headers()["next-action"]).toBe(replayHeaders["next-action"]);
    expect(replayResponse.request().postData()).toContain(requestId);
    expect(replayResponse.request().postData()).toContain(replayPassword);
    // The stale tab's HMR is frozen, so the dev client may not apply the RSC
    // redirect itself. Prove the server's redirect target, then load it, as the
    // USER replay test does.
    const rejectedUrl = `${hub}/recover?requestId=${requestId}&error=1`;
    const actionRedirect = (await replayResponse.headerValue("x-action-redirect"))?.split(";", 1)[0] ??
      await replayResponse.headerValue("location");
    expect(actionRedirect, "rejected Server Action must redirect to the original request").toBeTruthy();
    expect(new URL(actionRedirect!, hub).href).toBe(rejectedUrl);
    const rejectedDocument = await stale.page.goto(rejectedUrl);
    expect(rejectedDocument?.status()).toBe(200);
    await expect(stale.page.locator('p.form-error[role="alert"]')).toBeVisible();
    await expect(stale.page.getByLabel("Nova senha", { exact: true })).toHaveCount(0);
    const addedDenials = (await recoveryDenials()).filter(row =>
      !denialBaseline.some(previous => previous.id === row.id));
    expect(addedDenials, "this single real browser replay must persist exactly one NEW recovery-complete denial")
      .toHaveLength(1);
    expect(addedDenials[0]!.requestId, "durable denial must record an independently generated ingress UUID")
      .toMatch(/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u);
    const afterReplay = await db.user.findUniqueOrThrow({ where: { id: owner.id } });
    expect(afterReplay.email).toBe(updated.email);
    expect(afterReplay.emailNormalized).toBe(updated.emailNormalized);
    expect(afterReplay.emailVerifiedAt).toEqual(updated.emailVerifiedAt);
    expect(afterReplay.passwordHash).toBe(updated.passwordHash);
    expect(afterReplay.secondFactorMethod).toBe(updated.secondFactorMethod);
    expect(afterReplay.accountStatus).toBe(updated.accountStatus);
    expect(afterReplay.isActive).toBe(updated.isActive);
    expect(await verifyPassword(afterReplay.passwordHash ?? "", changedPassword)).toBe(true);
    expect(await verifyPassword(afterReplay.passwordHash ?? "", replayPassword)).toBe(false);
    const administrativeAfterReplay = await db.administrativeCredential.findUniqueOrThrow({ where: { userId: owner.id } });
    expect(administrativeAfterReplay, "stale normal-password recovery must not modify the separate ADMIN credential")
      .toEqual(administrative);
    expect(await verifyPassword(administrativeAfterReplay.passwordHash, owner.administrativePassword)).toBe(true);
    const replayedRequest = await db.accountRecoveryRequest.findUniqueOrThrow({ where: { id: requestId } });
    expect(replayedRequest.status).toBe("CONSUMED");
    expect(replayedRequest.bootstrapSessionId).toBe(consumed.bootstrapSessionId);
    expect(replayedRequest.reviewedByUserId).toBe(reviewer.id);
    expect(await db.session.count({ where: {
      userId: owner.id, revokedAt: null, expiresAt: { gt: new Date() }
    } }), "replay must not mint a second active bootstrap session").toBe(1);
    expect(await db.session.count({ where: { userId: owner.id } }),
      "replay must not mint any additional session, even a revoked one").toBe(sessionRowsBeforeReplay);
    const bootstrapAfterReplay = await db.session.findUniqueOrThrow({ where: { id: consumed.bootstrapSessionId! } });
    expect(bootstrapAfterReplay.revokedAt).toBeNull();
    expect(bootstrapAfterReplay.tokenHash).toBe(bootstrapSession.tokenHash);
    expect((await db.passkeyCredential.findUniqueOrThrow({ where: { id: enrolled.id } })).revokedAt).not.toBeNull();
    expect(await db.auditLog.count({ where: { eventType: "ACCOUNT_RECOVERY_CONSUMED", result: "SUCCESS" } }),
      "replay must not record a second successful recovery consumption").toBe(successfulConsumptionAudits);
    expect(observedPosts, "the completed browser flow must not dispatch a second Next action POST").toHaveLength(1);
    expect(responseSeen.has(originalPost), "the real browser POST must have received HTTP response headers").toBe(true);
    expect(failedPosts, "a canceled POST before its HTTP response is NOT a valid replay denial").toHaveLength(0);
    expect(lateFailedPosts.every(request => request === originalPost),
      "only the same server-confirmed POST may report a late RSC/navigation abort").toBe(true);
    expect(lateFailedPosts.length, "a duplicate late transport failure is forbidden").toBeLessThanOrEqual(1);
    } catch (error) {
      const button = stale.page.getByRole("button", { name: "Concluir recuperação", exact: true });
      const formState = {
        url: new URL(stale.page.url()).pathname + new URL(stale.page.url()).search.replace(requestId, "<requestId>"),
        buttonCount: await button.count().catch(() => -1),
        buttonEnabled: await button.isEnabled({ timeout: 500 }).catch(() => null),
        passwordLength: await stale.page.getByLabel("Nova senha", { exact: true }).inputValue({ timeout: 500 })
          .then(value => value.length).catch(() => -1),
        observedPosts: observedPosts.length, failedPosts: failedPosts.length,
        locks: await stale.page.evaluate(async () => {
          const state = await navigator.locks.query();
          return { held: state.held?.map(lock => lock.name) ?? [], pending: state.pending?.map(lock => lock.name) ?? [] };
        }).catch(() => null)
      };
      console.log(`ADMIN stale replay diagnostics: ${JSON.stringify({ formState, trace: staleTrace })}`);
      throw error;
    } finally {
      stale.page.off("request", onReplayRequest);
      stale.page.off("response", onReplayResponse);
      stale.page.off("requestfailed", onReplayFailed);
    }
  } finally {
    await removeAuthenticator?.().catch(() => undefined);
    await Promise.allSettled(contexts.map(context => context.close()));
    if (reviewerSession) await db.session.updateMany({ where: { id: reviewerSession.id, revokedAt: null }, data: { revokedAt: new Date() } }).catch(() => undefined);
    // AuditLog is immutable and can reference the owned account. Never DELETE
    // that account or protected audit evidence; the disposable DB is destroyed
    // by the dedicated E2E harness, not this test.
    await db.$disconnect();
  }
});

test("Chromium ADMIN: a revoked Hub passkey cannot prove an already-bound PASSKEY_ADMIN recovery", async ({ browser }) => {
  test.setTimeout(90_000);
  const { db } = await requireHarness();
  let removeAuthenticator: (() => Promise<void>) | undefined;
  let context: BrowserContext | undefined;
  try {
    const owner = await createOwner(db);
    const current = await newHubContext(browser);
    context = current.context;
    await attachSession(current.context, db, owner.id);
    let signedAssertions = 0;
    removeAuthenticator = await installVirtualAuthenticator(current.context, current.page,
      () => { signedAssertions += 1; });
    const enrolled = await registerOwnedHubPasskey(current.page, db, owner);

    // Establish a REAL browser-bound PENDING request while the Hub credential
    // is live. If we revoke before requesting, the backend returns a synthetic
    // request without a DB row; its failure would never test revoked proof.
    expect(await db.accountRecoveryRequest.count({ where: { userId: owner.id } })).toBe(0);
    await current.context.clearCookies();
    const requestId = await startPasskeyAdminRecovery(current.page, owner.email);
    assertRecoveryCookies(await current.context.cookies(hub), requestId);
    expect(await db.accountRecoveryRequest.count({ where: { userId: owner.id } }),
      "the bound request must be persisted before revocation").toBe(1);
    const bound = await db.accountRecoveryRequest.findUniqueOrThrow({ where: { id: requestId } });
    expect(bound).toMatchObject({ userId: owner.id, recoveryRole: "ADMIN", recoveryProofs: ["PASSKEY"],
      recoveryAdminReview: true, status: "PENDING", recoveryPasskeyVerifiedAt: null,
      reviewedByUserId: null, bootstrapSessionId: null });
    expect(await current.page.evaluate(() => window.isSecureContext), "Hub WebAuthn requires a secure browser context").toBe(true);
    const proofButton = current.page.locator('[aria-label="Chave de acesso"]')
      .getByRole("button", { name: "Confirmar chave de acesso", exact: true });
    await expect(proofButton).toBeEnabled();
    // Let Chromium sign with the still-active resident credential. Intercept
    // the genuine Next assertion-finish POST only AFTER the browser has signed,
    // revoke the matching persisted credential, then forward that original
    // signed request to the server. This tests the finish-time revocation gate,
    // not a synthetic request or an authenticator with no usable credential.
    let signedFinishIntercepted = false;
    let revokedBeforeFinish = false;
    let interceptionFailure: string | undefined;
    const actionIds: string[] = [];
    const requestDiagnostics: Array<{ ordinal: number; bytes: number; kind: string }> = [];
    await current.page.route("**/recover**", async route => {
      const request = route.request();
      const url = new URL(request.url());
      const actionId = request.headers()["next-action"];
      if (url.origin !== hub || url.pathname !== "/recover" || request.method() !== "POST" || !actionId) {
        // The outer context.route injects the signed Cloudflare Access JWT.
        // continue() bypasses that handler, causing an HTTP 403 at START.
        await route.fallback();
        return;
      }
      actionIds.push(actionId);
      const ordinal = actionIds.length;
      requestDiagnostics.push({ ordinal, bytes: request.postDataBuffer()?.byteLength ?? 0,
        kind: request.headers()["content-type"]?.split(";", 1)[0] ?? "missing" });
      // Source RecoveryPasskeyProof.verify has precisely two sequential Next
      // actions: startAuthentication options, then finish after WebAuthn.get.
      // Next serializes FormData; looking for literal JSON field names in its
      // POST payload missed genuine signed requests on hosted Chromium.
      if (ordinal !== 2) { await route.fallback(); return; }
      signedFinishIntercepted = true;
      try {
        if (signedAssertions !== 1) throw new Error("Chromium must sign the assertion before the second real Next action");
        if (actionIds[0] === actionId) throw new Error("WebAuthn START and FINISH must use distinct Next Server Actions");
        if ((request.postDataBuffer()?.byteLength ?? 0) === 0) throw new Error("WebAuthn FINISH must submit a nonempty browser payload");
        const challengesAtFinish = await db.passkeyChallenge.findMany({ where: {
          userId: owner.id, ceremony: "RECOVERY", consumedAt: null, expiresAt: { gt: new Date() }
        } });
        if (challengesAtFinish.length !== 1 || challengesAtFinish[0]?.rpID !== "hub.localhost") {
          throw new Error("a live persisted Hub recovery challenge must precede the signed FINISH action");
        }
        const claimed = await db.passkeyCredential.updateMany({
          where: { id: enrolled.id, userId: owner.id, revokedAt: null }, data: { revokedAt: new Date() }
        });
        if (claimed.count !== 1) throw new Error("signed WebAuthn credential must be live until its finish POST");
        revokedBeforeFinish = true;
        // Preserve the real signed Hub Access header while forwarding the
        // browser's original assertion unchanged after the DB revocation.
        await route.fallback();
      } catch (error) {
        interceptionFailure = error instanceof Error ? error.message : "interception failed";
        await route.abort().catch(() => undefined);
      }
    });
    const actionCalls: Array<{ status: number; bytes: number }> = [];
    current.page.on("response", response => {
      if (new URL(response.url()).origin === hub && new URL(response.url()).pathname === "/recover" &&
          response.request().method() === "POST" && response.request().headers()["next-action"]) {
        actionCalls.push({ status: response.status(), bytes: response.request().postDataBuffer()?.byteLength ?? 0 });
      }
    });
    await proofButton.click();
    await expect(current.page.locator('[aria-label="Chave de acesso"] [role="alert"]'))
      .toContainText("chave de acesso");
    const diagnostics = JSON.stringify({ requests: requestDiagnostics, responses: actionCalls, cdPAsserted: signedAssertions });
    expect(interceptionFailure, `WebAuthn trace: ${diagnostics}`)
      .toBeUndefined();
    expect(signedAssertions, `Chromium must emit exactly one credentialAsserted event; trace: ${diagnostics}`).toBe(1);
    expect(signedFinishIntercepted, `the signed assertion must reach the second Next POST; trace: ${diagnostics}`).toBe(true);
    expect(revokedBeforeFinish, "the credential must be revoked BEFORE its signed assertion reaches the server").toBe(true);
    expect(actionIds.length, `expected separate WebAuthn START and signed FINISH actions; trace: ${JSON.stringify(requestDiagnostics)}`).toBe(2);
    expect(actionIds[0]).not.toBe(actionIds[1]);
    expect((await db.passkeyCredential.findUniqueOrThrow({ where: { id: enrolled.id } })).revokedAt).not.toBeNull();
    expect(actionCalls.length, "WebAuthn must run both the real START and assertion-finish actions").toBeGreaterThanOrEqual(2);
    for (const action of actionCalls) {
      expect(action.status, "failed WebAuthn proof must be handled by the real Server Action").toBeGreaterThanOrEqual(200);
      expect(action.status, "a 403/500 boundary failure is not an assertion denial").toBeLessThan(400);
      expect(action.bytes, "the WebAuthn Server Action must receive a nonempty submission").toBeGreaterThan(0);
    }
    const challenges = await db.passkeyChallenge.findMany({ where: { userId: owner.id, ceremony: "RECOVERY" } });
    expect(challenges.length, "START must persist a real recovery WebAuthn challenge").toBeGreaterThan(0);
    expect(challenges.every(challenge => challenge.consumedAt === null)).toBe(true);
    expect(await db.accountRecoveryRequest.count({ where: { userId: owner.id } })).toBe(1);
    const rejected = await db.accountRecoveryRequest.findUniqueOrThrow({ where: { id: requestId } });
    expect(rejected).toMatchObject({ userId: owner.id, status: "PENDING", recoveryPasskeyVerifiedAt: null,
      reviewedByUserId: null, bootstrapSessionId: null });
    await expect(current.page.getByLabel("Nova senha", { exact: true })).toHaveCount(0);
  } finally {
    await removeAuthenticator?.().catch(() => undefined);
    await context?.close().catch(() => undefined);
    // Deliberately retain the owned AuditLog-linked ADMIN until its disposable
    // database is destroyed; never mutate the audit ledger for test teardown.
    await db.$disconnect();
  }
});

test("Chromium ADMIN PASSKEY_SUPER_ELEVATION: needs the separate administrative password, is bound to the session and cannot be replayed", async ({ browser }) => {
  test.setTimeout(120_000);
  const { db } = await requireHarness();
  let removeAuthenticator: (() => Promise<void>) | undefined;
  let context: BrowserContext | undefined;
  try {
    const owner = await createOwner(db);
    const current = await newHubContext(browser);
    context = current.context;
    const session = await attachSession(current.context, db, owner.id);
    removeAuthenticator = await installVirtualAuthenticator(current.context, current.page);
    await registerOwnedHubPasskey(current.page, db, owner);

    const superRows = () => db.securityElevation.findMany({
      where: { userId: owner.id, sessionId: session.id, scope: "ADMIN_SUPER_ELEVATION" }
    });
    const passkeyApi = (request: Request, action: string) => new URL(request.url()).pathname === "/api/passkeys" &&
      request.method() === "POST" && request.postDataJSON()?.action === action;
    const openForm = async () => {
      await current.page.goto(`${hub}/admin/security`);
      await expect(current.page.getByRole("heading", { level: 1, name: "Segurança" })).toBeVisible();
      const workspace = current.page.locator(".admin-security-workspace");
      await workspace.getByRole("button", { name: "Acesso completo com passkey", exact: false }).click();
      const form = workspace.locator('form[data-super-elevation="passkey"]');
      await expect(form.getByRole("heading", { name: "Elevação completa com passkey", exact: true })).toBeVisible();
      return form;
    };
    // A fresh document may expose this controlled field before hydration;
    // retry real input until React enables the submit button.
    const submit = async (form: ReturnType<Page["locator"]>, administrativePassword: string) => {
      const input = form.getByLabel("Senha administrativa separada", { exact: true });
      const button = form.getByRole("button", { name: "Ativar com passkey por até uma hora", exact: true });
      await expect.poll(async () => {
        await input.fill(administrativePassword, { timeout: 3_000 });
        return (await input.inputValue()) === administrativePassword && await button.isEnabled();
      }, { message: "React-controlled super elevation field must enable the real button", timeout: 6_000,
        intervals: [100, 250, 500] }).toBe(true);
      await button.click({ timeout: 6_000 });
    };

    // 1. A wrong separate administrative password is rejected before any ceremony.
    const wrongForm = await openForm();
    const deniedOptions = current.page.waitForResponse(response =>
      passkeyApi(response.request(), "admin-super-elevation-options"), { timeout: 10_000 });
    await submit(wrongForm, `wrong-${randomUUID()}`);
    expect((await deniedOptions).status(), "a wrong administrative password must be rejected by the API").toBeGreaterThanOrEqual(400);
    await expect(wrongForm.getByRole("alert")).toContainText("Não foi possível ativar");
    expect(await superRows()).toHaveLength(0);
    expect(await db.passkeyChallenge.count({ where: { userId: owner.id, ceremony: "ADMIN_SUPER_ELEVATION" } })).toBe(0);

    // 2. The correct password plus the real virtual-authenticator assertion.
    const form = await openForm();
    const optionsResponse = current.page.waitForResponse(response =>
      passkeyApi(response.request(), "admin-super-elevation-options"), { timeout: 10_000 });
    const verifyRequest = current.page.waitForRequest(request =>
      passkeyApi(request, "admin-super-elevation-verify"), { timeout: 30_000 });
    await submit(form, owner.administrativePassword);
    const options = await optionsResponse;
    expect(options.status()).toBe(200);
    // Keep the ceremony's browser binding so the replay below is refused by
    // the consumed challenge, not merely by the discarded cookie.
    const browserCookie = (await options.headerValues("set-cookie"))
      .map(header => /^virki_passkey_browser=([A-Za-z0-9_-]{43});/u.exec(header)?.[1]).find(Boolean);
    const captured = await verifyRequest;
    expect(browserCookie, "the super elevation ceremony must be bound to a browser cookie").toBeTruthy();
    const verifyBody = captured.postDataJSON() as Record<string, unknown>;
    await expect(current.page).toHaveURL(`${hub}/admin/security?status=super-elevation#admin-content`);
    const rows = await superRows();
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ status: "ACTIVE", userId: owner.id, sessionId: session.id });
    expect(rows[0]!.activatedAt).not.toBeNull();
    expect(rows[0]!.expiresAt.getTime() - rows[0]!.activatedAt!.getTime()).toBeLessThanOrEqual(60 * 60_000);
    await expect(current.page.locator(".admin-security-workspace .admin-security-active article.list-row")
      .filter({ hasText: "Acesso administrativo completo" })).toBeVisible();
    const audits = (await db.auditLog.findMany({
      where: { actorUserId: owner.id, eventType: "ADMIN_ELEVATION_ACTIVATED", result: "SUCCESS" }, select: { metadata: true }
    })).filter(row => (row.metadata as { scope?: unknown } | null)?.scope === "ADMIN_SUPER_ELEVATION");
    expect(audits).toHaveLength(1);
    expect((audits[0]!.metadata as { verificationFactor?: unknown }).verificationFactor).toBe("webauthn");
    const challenges = await db.passkeyChallenge.findMany({ where: { userId: owner.id, ceremony: "ADMIN_SUPER_ELEVATION" } });
    expect(challenges).toHaveLength(1);
    expect(challenges[0]!.consumedAt, "the super elevation challenge must be consumed once").not.toBeNull();

    // 3. Replaying the captured signed finish request with its original
    // browser binding and a valid CSRF token must still be refused: the
    // challenge was consumed and the authenticator counter cannot repeat.
    await current.context.addCookies([{ name: "virki_passkey_browser", value: browserCookie!, domain: "hub.localhost", path: "/api/passkeys",
      httpOnly: true, secure: true, sameSite: "Strict" }]);
    const replayStatus = await current.page.evaluate(async body => (await fetch("/api/passkeys", {
      method: "POST", headers: { "content-type": "application/json" }, cache: "no-store",
      credentials: "same-origin", body: JSON.stringify(body)
    })).status, verifyBody);
    expect(replayStatus, "a consumed challenge must not verify twice").toBe(403);
    expect(await superRows()).toHaveLength(1);
  } finally {
    await removeAuthenticator?.().catch(() => undefined);
    await context?.close().catch(() => undefined);
    // Audit-linked ADMIN rows stay until the disposable database is destroyed.
    await db.$disconnect();
  }
});
