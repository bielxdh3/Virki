import { createHmac, randomBytes, randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { expect, test } from "@playwright/test";
import { hashPassword, hashSessionToken, verifyPassword } from "@virki/auth";
import { ELEVATION_PROTOCOL_VERSION } from "@virki/auth/administration";
import { getSessionCookieName } from "@virki/auth/constants";
import { decryptEmailPayload } from "@virki/auth/email";
import { createTotpSecret, encryptTotpSecret, hashRecoveryRequestKey } from "@virki/auth/security";
import { PrismaClient } from "@virki/database";
import { addCloudflareAccessHeader } from "../scripts/e2e/access-token.mts";

// @ts-expect-error The reviewed disposable database guard is JavaScript without a declaration.
import { assertDisposableCoreTestDatabase } from "../scripts/core-test-database-safety.mjs";

const productionHubMode = process.env.VIRKI_E2E_HUB_MODE === "production";
const hubUrl = productionHubMode ? "https://hub.localhost" : "https://hub.localhost:3001";
const databaseUrl = process.env.VIRKI_E2E_DATABASE_URL?.trim();
const fixturePath = process.env.VIRKI_E2E_AUTH_FIXTURE_FILE?.trim();
const sessionCookieName = getSessionCookieName({ NODE_ENV: productionHubMode ? "production" : "development" });

test.skip((!databaseUrl || !fixturePath) && process.env.VIRKI_E2E_REQUIRE_RECOVERY !== "true",
  "Requires isolated E2E resources; VIRKI_E2E_REQUIRE_RECOVERY=true makes this a mandatory browser gate.");

async function confirmedDatabase(): Promise<PrismaClient> {
  if (!databaseUrl || !fixturePath || !existsSync(fixturePath) ||
      process.env.VIRKI_CORE_TEST_DATABASE_CONFIRM !== "disposable") {
    throw new Error("ADMIN security workspace E2E requires a seeded disposable database.");
  }
  assertDisposableCoreTestDatabase(databaseUrl, process.env);
  if (new URL(databaseUrl).pathname !== "/virki_e2e_test") {
    throw new Error("ADMIN security workspace E2E is restricted to virki_e2e_test.");
  }
  const fixture: unknown = JSON.parse(await readFile(fixturePath, "utf8"));
  if (!fixture || typeof fixture !== "object" || !("admin" in fixture)) {
    throw new Error("An isolated E2E global-setup fixture is required.");
  }
  return new PrismaClient({ datasources: { db: { url: databaseUrl } } });
}

function totpAt(secret: string, now = new Date()): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bytes: number[] = [];
  let bits = 0;
  let buffer = 0;
  for (const character of secret) {
    const index = alphabet.indexOf(character);
    if (index < 0) throw new Error("Invalid owned TOTP seed.");
    buffer = (buffer << 5) | index;
    bits += 5;
    if (bits >= 8) {
      bytes.push((buffer >>> (bits - 8)) & 0xff);
      bits -= 8;
      buffer &= (1 << bits) - 1;
    }
  }
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(now.getTime() / 30_000)));
  const digest = createHmac("sha1", Buffer.from(bytes)).update(counter).digest();
  return String((digest.readUInt32BE(digest[digest.length - 1]! & 0xf) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

async function readAdminEmailCode(database: PrismaClient, email: string, requestKey: string): Promise<string> {
  const message = await database.emailOutboxMessage.findFirst({
    where: {
      idempotencyKey: `admin-elevation:${hashRecoveryRequestKey(requestKey)}`,
      recipientEmail: email,
      kind: "ADMIN_EMAIL_VERIFICATION"
    },
    select: { payload: true }
  });
  const code = message ? decryptEmailPayload(message.payload).code : null;
  if (!/^\d{6}$/u.test(code ?? "")) throw new Error("E2E ADMIN email proof is invalid.");
  return code!;
}

test("ADMIN proof continuation keeps email verification pending without reusing the password field", async ({ browser }) => {
  test.setTimeout(180_000);
  const context = await browser.newContext();
  const database = await confirmedDatabase();
  try {
    const email = `admin-security-${randomUUID()}@e2e.invalid`;
    const normalPassword = randomBytes(32).toString("base64url");
    const oldAdminPassword = randomBytes(32).toString("base64url");
    const newAdminPassword = randomBytes(32).toString("base64url");
    const totpSecret = createTotpSecret();
    const admin = await database.user.create({
      data: {
        email, emailNormalized: email, displayName: "ADMIN security workspace E2E",
        role: "ADMIN", isActive: true, accountStatus: "ACTIVE", emailVerifiedAt: new Date(),
        passwordHash: await hashPassword(normalPassword), secondFactorMethod: "TOTP",
        totpFactor: { create: {
          secretCiphertext: encryptTotpSecret(totpSecret), keyVersion: 1,
          confirmedAt: new Date(), status: "ACTIVE"
        } },
        administrativeCredential: { create: { passwordHash: await hashPassword(oldAdminPassword), status: "ACTIVE" } }
      },
      select: { id: true, passwordHash: true }
    });
    const sessionToken = randomBytes(32).toString("base64url");
    const session = await database.session.create({
      data: {
        userId: admin.id, tokenHash: hashSessionToken(sessionToken),
        expiresAt: new Date(Date.now() + 600_000), authenticationMethods: ["pwd", "otp", "mfa"]
      },
      select: { id: true }
    });
    await context.addCookies([{
      name: sessionCookieName, value: sessionToken, url: hubUrl,
      httpOnly: true, secure: true, sameSite: "Lax"
    }]);
    const page = await context.newPage();
    await addCloudflareAccessHeader(page);
    expect((await page.goto(`${hubUrl}/admin/security`))?.status()).toBe(200);
    await expect(page.getByRole("heading", { level: 1, name: "Segurança", exact: true })).toBeVisible();

    const workspace = page.locator(".admin-security-workspace");
    await workspace.getByRole("button", { name: /Trocar senha de administrador/u }).click();
    const form = workspace.locator("form");
    await form.locator('input[name="newPassword"]').fill(newAdminPassword);
    await form.locator('input[name="confirmPassword"]').fill(newAdminPassword);
    await form.getByRole("button", { name: /App autenticador/u }).click();
    await form.getByRole("button", { name: /Código por e-mail/u }).click();
    await form.locator('input[name="totpCode"]').fill(totpAt(totpSecret));
    await form.getByRole("button", { name: "Confirmar ação", exact: true }).click();
    await expect(form.locator('input[name="emailCode"]')).toBeVisible();

    const requestKey = await form.locator('input[name="requestKey"]').inputValue();
    const requestKeyHash = hashRecoveryRequestKey(requestKey);
    const emailedCode = await readAdminEmailCode(database, email, requestKey);
    const pendingProof = await database.securityElevation.findUniqueOrThrow({
      where: { requestKeyHash },
      select: { status: true, scope: true, sessionId: true, credentialKeyVersion: true, protocolVersion: true }
    });
    expect(pendingProof).toEqual({
      status: "PENDING", scope: "ADMIN_CREDENTIAL_CHANGE", sessionId: session.id,
      credentialKeyVersion: 1, protocolVersion: ELEVATION_PROTOCOL_VERSION
    });

    await form.locator('input[name="emailCode"]').fill(emailedCode);
    await form.locator('input[name="confirmPassword"]').fill(`${newAdminPassword}x`);
    await form.getByRole("button", { name: "Confirmar código e continuar", exact: true }).click();
    await expect(form.getByRole("alert")).toContainText("As duas senhas precisam ser iguais");
    expect(await database.securityElevation.findUniqueOrThrow({
      where: { requestKeyHash },
      select: { status: true, scope: true, sessionId: true, credentialKeyVersion: true, protocolVersion: true }
    })).toEqual(pendingProof);
    await expect(form.locator('input[name="requestKey"]')).toHaveValue(requestKey);
    await expect(form.locator('input[name="emailCode"]')).toBeVisible();

    await form.locator('input[name="confirmPassword"]').fill(newAdminPassword);
    await form.locator('input[name="emailCode"]').fill(emailedCode);
    const completedPageLoad = page.waitForNavigation({ waitUntil: "domcontentloaded" });
    await form.getByRole("button", { name: "Confirmar código e continuar", exact: true }).click();
    await completedPageLoad;
    const changedCredential = await database.administrativeCredential.findUniqueOrThrow({
      where: { userId: admin.id }, select: { passwordHash: true, status: true, keyVersion: true }
    });
    expect(changedCredential.status).toBe("ACTIVE");
    expect(changedCredential.keyVersion).toBe(2);
    expect(await verifyPassword(changedCredential.passwordHash, newAdminPassword)).toBe(true);
    expect(await verifyPassword(changedCredential.passwordHash, oldAdminPassword)).toBe(false);
    expect(await verifyPassword(admin.passwordHash ?? "", normalPassword)).toBe(true);
    expect(await database.administrativeRecoveryCode.count({ where: { userId: admin.id } })).toBe(0);
    await expect(page.getByText(/Códigos de recuperação/u)).toHaveCount(0);
    await page.goto(`${hubUrl}/admin/security`);
    const proofForm = page.locator(".admin-security-task-panel > form");
    await proofForm.getByRole("button", { name: /Senha de administrador/u }).click();
    await proofForm.getByRole("button", { name: /Código por e-mail/u }).click();
    await proofForm.locator('input[name="administrativePassword"]').fill(newAdminPassword);
    await proofForm.getByRole("button", { name: "Confirmar ação", exact: true }).click();

    const emailCode = proofForm.locator('input[name="emailCode"]');
    await expect(emailCode).toBeVisible();
    const emailCodeIsEmpty = await emailCode.evaluate((input) => input instanceof HTMLInputElement && input.value === "");
    expect(emailCodeIsEmpty).toBe(true);
    const passwordAppearsInTextInput = await proofForm.locator('input:not([type="hidden"]):not([type="password"]), textarea').evaluateAll(
      (fields, password) => fields.some((field) =>
        (field instanceof HTMLInputElement || field instanceof HTMLTextAreaElement) && field.value === password
      ),
      newAdminPassword
    );
    expect(passwordAppearsInTextInput).toBe(false);

    const emailRequestKey = await proofForm.locator('input[name="requestKey"]').inputValue();
    const emailRequestKeyHash = hashRecoveryRequestKey(emailRequestKey);
    await readAdminEmailCode(database, email, emailRequestKey);
    const emailPendingProof = await database.securityElevation.findUniqueOrThrow({
      where: { requestKeyHash: emailRequestKeyHash },
      select: { status: true, scope: true, sessionId: true, credentialKeyVersion: true, protocolVersion: true }
    });
    expect(emailPendingProof).toEqual({
      status: "PENDING", scope: "ACCOUNT_STATE_CHANGE", sessionId: session.id,
      credentialKeyVersion: 2, protocolVersion: ELEVATION_PROTOCOL_VERSION
    });
  } finally {
    await context.close();
    await database.$disconnect();
  }
});
