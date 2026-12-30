import { randomBytes } from "node:crypto";
import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { expect, test } from "@playwright/test";
import { getSessionCookieName } from "@virki/auth/constants";
import { hashSessionToken } from "@virki/auth";
import { PrismaClient } from "@virki/database";
import { addCloudflareAccessHeader } from "../scripts/e2e/access-token.mts";

const publicUrl = "http://127.0.0.1:3000";
const productionHubMode = process.env.VIRKI_E2E_HUB_MODE === "production";
const portalUrl = productionHubMode ? "https://portal.localhost" : "https://portal.localhost:3001";
const hubUrl = productionHubMode ? "https://hub.localhost" : "https://hub.localhost:3001";
const nodeEnv = productionHubMode ? "production" : process.env.NODE_ENV;
const sessionCookieName = getSessionCookieName({ NODE_ENV: nodeEnv });
const databaseUrl = process.env.VIRKI_E2E_DATABASE_URL?.trim();
const fixturePath = process.env.VIRKI_E2E_AUTH_FIXTURE_FILE;

test.skip(!databaseUrl || !fixturePath || !existsSync(fixturePath), "Responsive screen evidence requires the isolated E2E database and fixture.");

type Fixture = { user: { id: string }; admin: { id: string } };

for (const viewport of [
  { width: 1280, height: 800 },
  { width: 375, height: 812 }
]) {
  test(`captures issue 235 screens at ${viewport.width}px`, async ({ browser }, testInfo) => {
    test.setTimeout(120_000);
    const fixture = JSON.parse(await readFile(fixturePath!, "utf8")) as Fixture;
    const database = new PrismaClient({ datasources: { db: { url: databaseUrl! } } });
    const context = await browser.newContext({ viewport });
    const portalToken = randomBytes(32).toString("base64url");
    const hubToken = randomBytes(32).toString("base64url");
    const expiresAt = new Date(Date.now() + 10 * 60_000);
    const sessionIds: string[] = [];

    try {
      const portalSession = await database.session.create({ data: {
        userId: fixture.user.id,
        tokenHash: hashSessionToken(portalToken),
        expiresAt,
        authenticationMethods: ["pwd"]
      }, select: { id: true } });
      sessionIds.push(portalSession.id);
      const hubSession = await database.session.create({ data: {
        userId: fixture.admin.id,
        tokenHash: hashSessionToken(hubToken),
        expiresAt,
        authenticationMethods: ["pwd", "otp", "mfa"]
      }, select: { id: true } });
      sessionIds.push(hubSession.id);

      const page = await context.newPage();
      const capture = async (name: string, url: string, status: number) => {
        const response = await page.goto(url);
        expect(response?.status(), `${name} response status`).toBe(status);
        expect(page.url(), `${name} final URL`).toBe(new URL(url).toString());
        await expect(page.locator("main"), `${name} main landmark`).toBeVisible();
        await expect(page.locator("html"), `${name} client hydration`).toHaveAttribute("data-client-hydrated", "true");
        if (name === "admin-connections") {
          const googleSignup = page.locator('form.form-stack > label.form-checkbox > input[name="allowGoogleSignup"]').first();
          await expect(googleSignup).toBeVisible();
          await expect.poll(() => googleSignup.evaluate((input) => input.getBoundingClientRect().width)).toBeLessThan(24);
          await expect(googleSignup.locator("xpath=..")).toHaveCSS("display", "flex");
          await expect(page.getByRole("checkbox", { name: "Permitir cadastro com Google", exact: true }).first()).toBeVisible();
          const connectionRow = page.locator(".connection-row").first();
          await expect(connectionRow).toContainText(/Cadastro Google: (ativado|desativado)/u);
          await expect(connectionRow).not.toContainText("Google signup");
          await expect(page.getByText("Redirect URIs allowlisted", { exact: true })).toHaveCount(0);
          await expect(page.getByText("URIs de redirecionamento", { exact: true }).first()).toBeVisible();
        }
        if (name === "account-security") {
          await expect(page.getByText("O endereço anterior poderá cancelar a troca durante o prazo de espera.", { exact: true })).toHaveCount(0);
          await expect(page.getByText("Revogar impede que o dispositivo pule verificações de login.", { exact: true })).toHaveCount(0);
          await expect(page.getByRole("heading", { name: "Trocar senha", exact: true })).toBeVisible();
          const passwordChange = page.locator('section[aria-labelledby="account-password-change-title"]');
          await expect(passwordChange.getByLabel("Senha atual", { exact: true })).toBeVisible();
          await expect(passwordChange.getByLabel("Nova senha", { exact: true })).toBeVisible();
          await expect(passwordChange.getByLabel("Confirmar nova senha", { exact: true })).toBeVisible();
        }
        if (name === "recovery-email-change-complete") {
          await expect(page.getByText("O endereço anterior pode cancelar a troca durante o prazo de espera.", { exact: true })).toHaveCount(0);
        }
        if (name === "admin-audit") {
          const exportForm = page.locator("form.audit-export");
          const format = exportForm.locator('select[name="format"]');
          const exportButton = exportForm.locator('button[type="submit"]');
          await expect(exportForm).toHaveAttribute("aria-label", "Exportar auditoria");
          await expect.poll(async () => {
            const [selectBottom, buttonBottom] = await Promise.all([
              format.evaluate((element) => element.getBoundingClientRect().bottom),
              exportButton.evaluate((element) => element.getBoundingClientRect().bottom)
            ]);
            return Math.abs(selectBottom - buttonBottom);
          }).toBeLessThanOrEqual(1);
          await expect(format).toHaveCSS("min-height", "44px");
          await expect(format).toHaveCSS("border-top-color", "rgb(96, 112, 116)");
          await expect(exportForm.getByText("Format", { exact: true })).toHaveCount(0);
          await expect(exportForm.getByText("Export", { exact: true })).toHaveCount(0);
          await expect(exportForm).not.toContainText(/10[.,]000/u);
          await expect(page.getByText("Ajuste a busca ou limpe os filtros.", { exact: true })).toHaveCount(0);
        }
        const outputPath = testInfo.outputPath(`issue-235-screen-${name}-${viewport.width}.png`);
        await page.screenshot({ path: outputPath, fullPage: true, caret: "initial" });
        await testInfo.attach(`issue-235-screen-${name}-${viewport.width}`, {
          path: outputPath,
          contentType: "image/png"
        });
        if (name === "account-security") {
          await testInfo.attach(`issue-245-password-change-${viewport.width}`, {
            path: outputPath,
            contentType: "image/png"
          });
        }
      };

      await capture("public-home", publicUrl, 200);
      await capture("login", `${portalUrl}/login`, 200);
      await capture("recovery", `${portalUrl}/recover`, 200);
      await capture("recovery-email-change-complete", portalUrl + "/recover/email-change/complete", 200);
      await capture("public-not-found", `${publicUrl}/issue-235-capture-not-found`, 404);

      await context.addCookies([
        { name: sessionCookieName, value: portalToken, url: portalUrl, httpOnly: true, secure: true, sameSite: "Lax" },
        { name: sessionCookieName, value: hubToken, url: hubUrl, httpOnly: true, secure: true, sameSite: "Lax" }
      ]);
      await addCloudflareAccessHeader(page);
      await capture("account-security", `${portalUrl}/account/security`, 200);
      await capture("admin-access", `${hubUrl}/admin/access`, 200);
      await capture("admin-accounts", `${hubUrl}/admin/accounts`, 200);
      await capture("admin-security", `${hubUrl}/admin/security`, 200);
      await capture("admin-connections", `${hubUrl}/admin/connections`, 200);
      await capture("admin-audit", `${hubUrl}/admin/audit?resource=issue235.capture`, 200);
      await capture("hub-not-found", `${hubUrl}/issue-235-capture-not-found`, 404);
    } finally {
      try {
        if (sessionIds.length > 0) {
          await database.session.updateMany({
            where: { id: { in: sessionIds }, revokedAt: null },
            data: { revokedAt: new Date() }
          });
        }
      } finally {
        try {
          await context.close();
        } finally {
          await database.$disconnect();
        }
      }
    }
  });
}
