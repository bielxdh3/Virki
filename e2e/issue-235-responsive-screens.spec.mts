import { randomBytes, randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { expect, test, type BrowserContext, type Locator, type Page } from "@playwright/test";
import { getSessionCookieName } from "@virki/auth/constants";
import { hashPassword, hashSessionToken } from "@virki/auth";
import { ELEVATION_PROTOCOL_VERSION } from "@virki/auth/administration";
import { createTotpSecret, encryptTotpSecret, hashEmailAddress, hashRecoveryRequestKey, hashSecurityCode } from "@virki/auth/security";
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
const recoveryCookies = productionHubMode
  ? { key: "__Host-virki_recovery", candidate: "__Host-virki_recovery_candidate" }
  : { key: "virki_recovery_v2", candidate: "virki_recovery_candidate" };

test.skip(!databaseUrl || !fixturePath || !existsSync(fixturePath), "Responsive screen evidence requires the isolated E2E database and fixture.");

type Fixture = { user: { id: string }; admin: { id: string } };

for (const viewport of [
  { width: 1280, height: 800 },
  { width: 375, height: 812 }
]) {
  test(`captures issue 235 screens at ${viewport.width}px`, async ({ browser }, testInfo) => {
    test.setTimeout(300_000);
    const fixture = JSON.parse(await readFile(fixturePath!, "utf8")) as Fixture;
    const database = new PrismaClient({ datasources: { db: { url: databaseUrl! } } });
    const context = await browser.newContext({ viewport });
    const portalToken = randomBytes(32).toString("base64url");
    const hubToken = randomBytes(32).toString("base64url");
    const expiresAt = new Date(Date.now() + 30 * 60_000);
    const sessionIds: string[] = [];
    const createdUserIds: string[] = [];
    const temporaryFederatedIdentityIds: string[] = [];
    const temporaryConnectionIds: string[] = [];
    const temporaryElevationIds: string[] = [];
    let createdAdministrativeCredentialFor: string | undefined;
    let auxiliaryContext: BrowserContext | undefined;
    let recoveryContext: BrowserContext | undefined;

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
      const forbiddenToken = randomBytes(32).toString("base64url");
      const forbiddenSession = await database.session.create({ data: {
        userId: fixture.admin.id,
        tokenHash: hashSessionToken(forbiddenToken),
        expiresAt,
        authenticationMethods: ["pwd"]
      }, select: { id: true } });
      sessionIds.push(forbiddenSession.id);

      const page = await context.newPage();
      const shoot = async (target: Page, name: string, fullPage = true) => {
        const outputPath = testInfo.outputPath(`issue-235-screen-${name}-${viewport.width}.png`);
        await target.locator("nextjs-portal").evaluateAll((portals) => portals.forEach((portal) => portal.remove()));
        await target.screenshot({
          path: outputPath,
          fullPage,
          caret: "initial",
          mask: [target.locator('[data-sensitive-one-time-value="true"] code, code[data-sensitive-one-time-value="true"]')]
        });
        await testInfo.attach(`issue-235-screen-${name}-${viewport.width}`, {
          path: outputPath,
          contentType: "image/png"
        });
      };
      const visit = async (target: Page, name: string, url: string, status: number) => {
        const response = await target.goto(url);
        expect(response?.status(), `${name} response status`).toBe(status);
        expect(target.url(), `${name} final URL`).toBe(new URL(url).toString());
        await expect(target.locator("main"), `${name} main landmark`).toBeVisible();
      };
      const expectCompactCheckbox = async (input: Locator) => {
        await expect(input).toBeVisible();
        await expect.poll(() => input.evaluate((element) => element.getBoundingClientRect().width)).toBeLessThan(24);
        await expect.poll(() => input.evaluate((element) => element.getBoundingClientRect().height)).toBeLessThan(24);
        await expect(input.locator("xpath=..")).toHaveCSS("display", "flex");
      };
      const captureOn = async (target: Page, name: string, url: string, status: number) => {
        await visit(target, name, url, status);
        if (name === "admin-connections") {
          const googleSignup = target.locator('form.form-stack > label.form-checkbox > input[name="allowGoogleSignup"]').first();
          await expect(googleSignup).toBeVisible();
          await expect.poll(() => googleSignup.evaluate((input) => input.getBoundingClientRect().width)).toBeLessThan(24);
          await expect(googleSignup.locator("xpath=..")).toHaveCSS("display", "flex");
          await expect(target.getByRole("checkbox", { name: "Permitir cadastro com Google", exact: true }).first()).toBeVisible();
          const connectionRow = target.locator(".connection-row").first();
          await expect(connectionRow).toContainText(/Cadastro Google: (ativado|desativado)/u);
          await expect(connectionRow).not.toContainText("Google signup");
          await expect(target.getByText("Redirect URIs allowlisted", { exact: true })).toHaveCount(0);
          await expect(target.getByText("URIs de redirecionamento", { exact: true }).first()).toBeVisible();
        }
        if (name === "account-security") {
          await expect(target.getByText("O endereço anterior poderá cancelar a troca durante o prazo de espera.", { exact: true })).toHaveCount(0);
          await expect(target.getByText("Revogar impede que o dispositivo pule verificações de login.", { exact: true })).toHaveCount(0);
          await expect(target.getByRole("heading", { name: "Trocar senha", exact: true })).toBeVisible();
          const passwordChange = target.locator('section[aria-labelledby="account-password-change-title"]');
          await expect(passwordChange.getByLabel("Senha atual", { exact: true })).toBeVisible();
          await expect(passwordChange.getByLabel("Nova senha", { exact: true })).toBeVisible();
          await expect(passwordChange.getByLabel("Confirmar nova senha", { exact: true })).toBeVisible();
        }
        if (name === "recovery-email-change-complete") {
          await expect(target.getByText("O endereço anterior pode cancelar a troca durante o prazo de espera.", { exact: true })).toHaveCount(0);
        }
        if (name === "recovery-email-change-cancel") {
          await expect(target.getByRole("heading", { level: 1, name: "Cancelar troca de e-mail", exact: true })).toBeVisible();
        }
        if (name === "forbidden") {
          await expect(target.getByRole("heading", { level: 1, name: "Acesso negado", exact: true })).toBeVisible();
        }
        if (name === "admin-audit") {
          const exportForm = target.locator("form.audit-export");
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
          await expect(target.getByText("Ajuste a busca ou limpe os filtros.", { exact: true })).toHaveCount(0);
        }
        await shoot(target, name, name !== "authenticated-home");
        if (name === "account-security") {
          await testInfo.attach(`issue-245-password-change-${viewport.width}`, {
            path: testInfo.outputPath(`issue-235-screen-${name}-${viewport.width}.png`),
            contentType: "image/png"
          });
        }
      };

      await captureOn(page, "public-home", publicUrl, 200);
      await captureOn(page, "login", `${portalUrl}/login`, 200);
      await captureOn(page, "recovery", `${portalUrl}/recover`, 200);
      await captureOn(page, "recovery-email-change-complete", portalUrl + "/recover/email-change/complete", 200);
      await captureOn(page, "recovery-email-change-cancel", portalUrl + "/recover/email-change/cancel", 200);
      await captureOn(page, "public-not-found", `${publicUrl}/issue-235-capture-not-found`, 404);

      await context.addCookies([
        { name: sessionCookieName, value: portalToken, url: portalUrl, httpOnly: true, secure: true, sameSite: "Lax" },
        { name: sessionCookieName, value: hubToken, url: hubUrl, httpOnly: true, secure: true, sameSite: "Lax" }
      ]);
      await addCloudflareAccessHeader(page);
      await captureOn(page, "account-security", `${portalUrl}/account/security`, 200);
      await captureOn(page, "admin-access", `${hubUrl}/admin/access`, 200);
      await captureOn(page, "admin-accounts", `${hubUrl}/admin/accounts`, 200);
      await captureOn(page, "admin-security", `${hubUrl}/admin/security`, 200);
      await captureOn(page, "admin-connections", `${hubUrl}/admin/connections`, 200);
      await captureOn(page, "admin-audit", `${hubUrl}/admin/audit?resource=issue235.capture`, 200);
      await captureOn(page, "hub-not-found", `${hubUrl}/issue-235-capture-not-found`, 404);

      const unavailableSlug = `issue235-unavailable-${randomBytes(8).toString("hex")}`;
      const unavailableConnectionName = `Projeto indisponível ${randomUUID().slice(0, 8)}`;
      const unavailableConnection = await database.projectConnection.create({
        data: {
          name: unavailableConnectionName,
          slug: unavailableSlug,
          origin: "https://unavailable.e2e.invalid",
          launchUrl: null,
          enabled: true,
          allowGoogleSignup: false,
          clientId: `issue235-${randomBytes(8).toString("hex")}`,
          clientSecretCiphertext: "issue-235-fixture-ciphertext",
          redirectUris: []
        },
        select: { id: true }
      });
      temporaryConnectionIds.push(unavailableConnection.id);
      await database.userProjectGrant.create({ data: { userId: fixture.user.id, connectionId: unavailableConnection.id } });
      await captureOn(page, "authenticated-home", portalUrl, 200);
      await expect(page.getByRole("article", { name: /acesso em configuração/u })).toBeVisible();
      await context.addCookies([{ name: sessionCookieName, value: forbiddenToken, url: portalUrl, httpOnly: true, secure: true, sameSite: "Lax" }]);
      await captureOn(page, "forbidden", portalUrl, 403);
      await context.addCookies([{ name: sessionCookieName, value: portalToken, url: portalUrl, httpOnly: true, secure: true, sameSite: "Lax" }]);

      const googleIdentity = await database.federatedIdentity.create({
        data: { userId: fixture.user.id, issuer: "https://accounts.google.com", subjectHash: randomBytes(32).toString("hex") },
        select: { id: true }
      });
      temporaryFederatedIdentityIds.push(googleIdentity.id);
      await captureOn(page, "account-security-google-linked", `${portalUrl}/account/security`, 200);
      await expect(page.getByRole("heading", { name: "Login com Google", exact: true })).toBeVisible();
      await expect(page.getByRole("button", { name: "Desvincular conta Google", exact: true })).toBeVisible();
      await expectCompactCheckbox(page.locator('section[aria-labelledby="google-identity-title"] label.form-checkbox > input[name="confirmed"]'));

      auxiliaryContext = await browser.newContext({ viewport });
      const auxiliaryPage = await auxiliaryContext.newPage();
      await addCloudflareAccessHeader(auxiliaryPage);
      const useSession = async (targetContext: BrowserContext, url: string, token: string) => {
        await targetContext.clearCookies();
        await targetContext.addCookies([{ name: sessionCookieName, value: token, url, httpOnly: true, secure: true, sameSite: "Lax" }]);
      };
      const createTemporaryUser = async (role: "USER" | "ADMIN", options: { emailVerified?: boolean; totpSecret?: string } = {}) => {
        const email = `issue235-${randomUUID()}@e2e.invalid`;
        const user = await database.user.create({
          data: {
            email, emailNormalized: email, displayName: "Conta temporária 235", role,
            isActive: true, accountStatus: "ACTIVE", emailVerifiedAt: options.emailVerified === false ? null : new Date(),
            passwordHash: await hashPassword(randomBytes(24).toString("base64url")),
            ...(options.totpSecret ? {
              secondFactorMethod: "TOTP",
              totpFactor: { create: { secretCiphertext: encryptTotpSecret(options.totpSecret), keyVersion: 1, status: "ACTIVE", confirmedAt: new Date() } }
            } : {})
          },
          select: { id: true, email: true }
        });
        createdUserIds.push(user.id);
        return user;
      };
      const createSessionFor = async (userId: string, authenticationMethods: string[]) => {
        const token = randomBytes(32).toString("base64url");
        const session = await database.session.create({
          data: { userId, tokenHash: hashSessionToken(token), expiresAt: new Date(Date.now() + 15 * 60_000), authenticationMethods },
          select: { id: true }
        });
        sessionIds.push(session.id);
        return { id: session.id, token };
      };

      const unverifiedUser = await createTemporaryUser("USER", { emailVerified: false });
      const unverifiedSession = await createSessionFor(unverifiedUser.id, ["pwd"]);
      await useSession(auxiliaryContext, portalUrl, unverifiedSession.token);
      await visit(auxiliaryPage, "account-security-unverified-email", `${portalUrl}/account/security`, 200);
      await expect(auxiliaryPage.getByRole("heading", { name: "Confirme seu e-mail", exact: true })).toBeVisible();
      await expect(auxiliaryPage.getByRole("button", { name: "Sair e verificar e-mail", exact: true })).toBeVisible();
      await shoot(auxiliaryPage, "account-security-unverified-email");

      const adminSetupUser = await createTemporaryUser("ADMIN");
      const adminSetupSession = await createSessionFor(adminSetupUser.id, ["pwd"]);
      await useSession(auxiliaryContext, hubUrl, adminSetupSession.token);
      await visit(auxiliaryPage, "account-security-admin-setup", `${hubUrl}/account/security`, 200);
      await expect(auxiliaryPage.getByRole("heading", { level: 1, name: "Proteja o acesso administrativo", exact: true })).toBeVisible();
      await expect(auxiliaryPage.getByRole("status").filter({ hasText: "Confirme seu fator ADMIN" })).toBeVisible();
      await shoot(auxiliaryPage, "account-security-admin-setup");

      const totpSecret = createTotpSecret();
      const totpUser = await createTemporaryUser("USER", { totpSecret });
      const totpSession = await createSessionFor(totpUser.id, ["pwd"]);
      await useSession(auxiliaryContext, portalUrl, totpSession.token);
      await visit(auxiliaryPage, "account-security-totp-active", `${portalUrl}/account/security`, 200);
      const totpSection = auxiliaryPage.locator("#totp");
      await expect(totpSection.getByLabel("Confirme com TOTP para substituir códigos de recuperação", { exact: true })).toBeVisible();
      await expect(totpSection.getByRole("button", { name: "Gerar novos códigos", exact: true })).toBeVisible();
      await expect(totpSection.getByRole("button", { name: "Desativar TOTP", exact: true })).toBeVisible();
      await shoot(auxiliaryPage, "account-security-totp-active");

      const rebindUser = await createTemporaryUser("USER");
      const rebindSession = await createSessionFor(rebindUser.id, ["recovery"]);
      await database.accountRecoveryRequest.create({
        data: {
          userId: rebindUser.id,
          requestKeyHash: hashRecoveryRequestKey(randomBytes(24).toString("base64url")),
          emailAddressHash: hashEmailAddress(rebindUser.email),
          emailChallengeHash: hashSecurityCode("000000"),
          status: "CONSUMED",
          purpose: "RECOVERY",
          recoveryRole: "USER",
          recoveryProofs: ["TOTP"],
          recoveryAdminReview: false,
          consumedAt: new Date(),
          expiresAt: new Date(Date.now() + 15 * 60_000),
          bootstrapSessionId: rebindSession.id
        }
      });
      await useSession(auxiliaryContext, portalUrl, rebindSession.token);
      await visit(auxiliaryPage, "account-security-recovery-email-rebind", `${portalUrl}/account/security`, 200);
      await expect(auxiliaryPage.getByRole("heading", { name: "Recuperar acesso ao e-mail da conta", exact: true })).toBeVisible();
      await shoot(auxiliaryPage, "account-security-recovery-email-rebind");

      const pendingChangeUser = await createTemporaryUser("USER");
      const pendingChangeSession = await createSessionFor(pendingChangeUser.id, ["pwd"]);
      await database.recoveryEmailChange.create({
        data: {
          userId: pendingChangeUser.id,
          oldEmailHash: hashEmailAddress(pendingChangeUser.email),
          newEmail: `novo-${randomUUID()}@e2e.invalid`,
          newEmailVerifiedAt: new Date(),
          holdUntil: new Date(Date.now() + 24 * 60 * 60_000)
        }
      });
      await useSession(auxiliaryContext, portalUrl, pendingChangeSession.token);
      await visit(auxiliaryPage, "account-security-pending-email-change", `${portalUrl}/account/security`, 200);
      await expect(auxiliaryPage.getByRole("heading", { name: "Segurança da troca de e-mail", exact: true })).toBeVisible();
      await expect(auxiliaryPage.getByText(/O novo endereço .* foi confirmado e ficará pendente até/u)).toBeVisible();
      await shoot(auxiliaryPage, "account-security-pending-email-change");
      await auxiliaryContext.close();
      auxiliaryContext = undefined;

      const additionalGrantUser = await createTemporaryUser("USER");
      await database.userProjectGrant.create({ data: { userId: additionalGrantUser.id, connectionId: unavailableConnection.id } });
      await visit(page, "admin-connections-delete-open", `${hubUrl}/admin/connections`, 200);
      const temporaryConnectionRow = page.locator(".connection-row").filter({ hasText: unavailableConnectionName });
      await expect(temporaryConnectionRow).toHaveCount(1);
      const deleteDetails = temporaryConnectionRow.locator("details").filter({ hasText: "Excluir conexão" });
      await expect(deleteDetails).toHaveCount(1);
      await deleteDetails.locator("summary").click();
      await expect(deleteDetails).toContainText("Entendo que excluir remove 2 concessões e o acesso dos usuários a este projeto");
      await expectCompactCheckbox(deleteDetails.locator('label.form-checkbox > input[name="confirmDelete"]'));
      await shoot(page, "admin-connections-delete-open", false);

      const existingCredential = await database.administrativeCredential.findUnique({ where: { userId: fixture.admin.id }, select: { status: true, keyVersion: true, revokedAt: true } });
      let credentialKeyVersion = existingCredential?.status === "ACTIVE" && !existingCredential.revokedAt ? existingCredential.keyVersion : undefined;
      if (credentialKeyVersion === undefined) {
        await database.administrativeCredential.upsert({
          where: { userId: fixture.admin.id },
          create: { userId: fixture.admin.id, status: "ACTIVE", passwordHash: await hashPassword(randomBytes(24).toString("base64url")) },
          update: { status: "ACTIVE", revokedAt: null, passwordHash: await hashPassword(randomBytes(24).toString("base64url")) },
          select: { keyVersion: true }
        });
        createdAdministrativeCredentialFor = fixture.admin.id;
        credentialKeyVersion = (await database.administrativeCredential.findUniqueOrThrow({ where: { userId: fixture.admin.id }, select: { keyVersion: true } })).keyVersion;
      }
      const elevation = await database.securityElevation.create({
        data: {
          requestKeyHash: hashRecoveryRequestKey(randomBytes(24).toString("base64url")),
          userId: fixture.admin.id,
          sessionId: hubSession.id,
          protocolVersion: ELEVATION_PROTOCOL_VERSION,
          credentialKeyVersion,
          scope: "PROJECT_CONNECTION_MANAGE",
          challengeHash: "issue-235-capture",
          status: "ACTIVE",
          manualUntilRevoked: true,
          expiresAt: new Date(Date.now() + 15 * 60_000),
          activatedAt: new Date()
        },
        select: { id: true }
      });
      temporaryElevationIds.push(elevation.id);
      await visit(page, "admin-connections-rotated", `${hubUrl}/admin/connections`, 200);
      const rotateRow = temporaryConnectionRow;
      await expect(rotateRow).toHaveCount(1);
      await rotateRow.getByRole("button", { name: "Rotacionar secret", exact: true }).click();
      const rotatedPanel = rotateRow.locator("[data-sensitive-one-time-value='true']");
      await expect(rotatedPanel).toBeVisible({ timeout: 15_000 });
      await expect(rotatedPanel).toHaveAttribute("aria-label", "Novo client secret");
      await expect(rotatedPanel.locator("code")).toBeVisible();
      await expect(rotatedPanel.getByRole("button", { name: "Copiar", exact: true })).toBeVisible();
      await shoot(page, "admin-connections-secret-rotated", false);

      recoveryContext = await browser.newContext({ viewport });
      const recoveryPage = await recoveryContext.newPage();
      const invitationUser = await createTemporaryUser("USER");
      const addRecoveryCookie = async (name: string, value: string) => {
        await recoveryContext!.addCookies([{ name, value, url: portalUrl, httpOnly: true, secure: productionHubMode, sameSite: "Lax" }]);
      };
      const createLegacyRecoveryRequest = async (emailVerifiedAt?: Date) => {
        const requestKey = randomBytes(24).toString("base64url");
        const request = await database.accountRecoveryRequest.create({
          data: {
            userId: invitationUser.id,
            requestKeyHash: hashRecoveryRequestKey(requestKey),
            emailAddressHash: hashEmailAddress(invitationUser.email),
            emailChallengeHash: hashSecurityCode("000000"),
            status: "PENDING",
            purpose: "INVITATION",
            recoveryProofs: [],
            expiresAt: new Date(Date.now() + 15 * 60_000),
            ...(emailVerifiedAt ? { emailVerifiedAt } : {})
          },
          select: { id: true }
        });
        return { id: request.id, requestKey };
      };

      const switchRequest = await createLegacyRecoveryRequest();
      await recoveryContext.clearCookies();
      await addRecoveryCookie(recoveryCookies.candidate, switchRequest.requestKey);
      await visit(recoveryPage, "recovery-link-confirmation", `${portalUrl}/recover?switch=1&requestId=${encodeURIComponent(switchRequest.id)}`, 200);
      await expect(recoveryPage.getByRole("heading", { level: 1, name: "Ativar sua conta", exact: true })).toBeVisible();
      await expect(recoveryPage.getByRole("status").filter({ hasText: "Confirme a abertura deste convite para ativar sua conta." })).toBeVisible();
      await shoot(recoveryPage, "recovery-link-confirmation");

      const confirmedRequest = await createLegacyRecoveryRequest(new Date());
      await recoveryContext.clearCookies();
      await addRecoveryCookie(recoveryCookies.key, confirmedRequest.requestKey);
      await visit(recoveryPage, "recovery-email-confirmed", `${portalUrl}/recover?requestId=${encodeURIComponent(confirmedRequest.id)}`, 200);
      await expect(recoveryPage.getByRole("status").filter({ hasText: "E-mail confirmado. Um administrador analisará a solicitação." })).toBeVisible();
      await shoot(recoveryPage, "recovery-email-confirmed");

      await recoveryContext.clearCookies();
      await addRecoveryCookie(recoveryCookies.key, randomBytes(24).toString("base64url"));
      await visit(recoveryPage, "recovery-restart-preserved", `${portalUrl}/recover?restart=1`, 200);
      await expect(recoveryPage.getByRole("status").filter({ hasText: "A recuperação anterior foi preservada." })).toBeVisible();
      await expectCompactCheckbox(recoveryPage.locator('form.form-stack label.form-checkbox > input[name="confirmRecoveryRestart"]'));
      await shoot(recoveryPage, "recovery-restart-preserved");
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
          if (temporaryFederatedIdentityIds.length > 0) await database.federatedIdentity.deleteMany({ where: { id: { in: temporaryFederatedIdentityIds } } });
          if (temporaryConnectionIds.length > 0) {
            await database.userProjectGrant.deleteMany({ where: { connectionId: { in: temporaryConnectionIds } } });
            await database.projectConnection.deleteMany({ where: { id: { in: temporaryConnectionIds } } });
          }
          if (temporaryElevationIds.length > 0) await database.securityElevation.deleteMany({ where: { id: { in: temporaryElevationIds } } });
          if (createdAdministrativeCredentialFor) await database.administrativeCredential.deleteMany({ where: { userId: createdAdministrativeCredentialFor } });
          if (createdUserIds.length > 0) await database.user.deleteMany({ where: { id: { in: createdUserIds } } });
        } finally {
          try {
            await auxiliaryContext?.close();
          } finally {
            try {
              await recoveryContext?.close();
            } finally {
              try {
                await context.close();
              } finally {
                await database.$disconnect();
              }
            }
          }
        }
      }
    }
  });

  test(`PASSKEY_ captures issue 235 passkey screens at ${viewport.width}px`, async ({ browser }, testInfo) => {
    test.skip(process.env.VIRKI_E2E_PASSKEYS !== "true" || productionHubMode, "Passkey capture requires the explicit isolated passkey E2E opt-in.");
    test.setTimeout(180_000);
    const fixture = JSON.parse(await readFile(fixturePath!, "utf8")) as Fixture;
    const database = new PrismaClient({ datasources: { db: { url: databaseUrl! } } });
    const context = await browser.newContext({ viewport });
    const loginContext = await browser.newContext({ viewport });
    const portalToken = randomBytes(32).toString("base64url");
    const hubToken = randomBytes(32).toString("base64url");
    const expiresAt = new Date(Date.now() + 30 * 60_000);
    const sessionIds: string[] = [];
    const addedPasskeyIds: string[] = [];

    try {
      const portalSession = await database.session.create({ data: {
        userId: fixture.user.id,
        tokenHash: hashSessionToken(portalToken),
        expiresAt,
        authenticationMethods: ["pwd", "webauthn"]
      }, select: { id: true } });
      sessionIds.push(portalSession.id);
      const hubSession = await database.session.create({ data: {
        userId: fixture.admin.id,
        tokenHash: hashSessionToken(hubToken),
        expiresAt,
        authenticationMethods: ["pwd", "otp", "mfa"]
      }, select: { id: true } });
      sessionIds.push(hubSession.id);
      for (const [userId, rpID, name] of [
        [fixture.user.id, "portal.localhost", "Chave de acesso 235"],
        [fixture.admin.id, "hub.localhost", "Chave administrativa 235"]
      ] as const) {
        const passkey = await database.passkeyCredential.create({
          data: {
            userId, rpID, name,
            credentialId: randomBytes(24).toString("base64url"),
            publicKey: Buffer.from([1, 2, 3]),
            counter: 0n,
            transports: ["internal"],
            backupEligible: false,
            backupState: false
          },
          select: { id: true }
        });
        addedPasskeyIds.push(passkey.id);
      }
      const shoot = async (target: Page, name: string) => {
        const outputPath = testInfo.outputPath(`issue-235-screen-${name}-${viewport.width}.png`);
        await target.locator("nextjs-portal").evaluateAll((portals) => portals.forEach((portal) => portal.remove()));
        await target.screenshot({
          path: outputPath,
          fullPage: true,
          caret: "initial",
          mask: [target.locator('[data-sensitive-one-time-value="true"] code, code[data-sensitive-one-time-value="true"]')]
        });
        await testInfo.attach(`issue-235-screen-${name}-${viewport.width}`, {
          path: outputPath,
          contentType: "image/png"
        });
      };
      const page = await context.newPage();
      await context.addCookies([
        { name: sessionCookieName, value: portalToken, url: portalUrl, httpOnly: true, secure: true, sameSite: "Lax" },
        { name: sessionCookieName, value: hubToken, url: hubUrl, httpOnly: true, secure: true, sameSite: "Lax" }
      ]);
      await addCloudflareAccessHeader(page);
      await page.goto(`${portalUrl}/account/security`);
      await expect(page.getByRole("heading", { name: "Chaves de acesso (1)", exact: true })).toBeVisible();
      const manager = page.locator('section[aria-labelledby="passkey-title"]');
      await expect(manager.getByText("Chave de acesso 235", { exact: true })).toBeVisible();
      await expect(manager.getByRole("button", { name: "Renomear a chave de acesso Chave de acesso 235", exact: true })).toBeVisible();
      await expect(manager.locator("p")).toHaveCount(0);
      await shoot(page, "account-security-passkeys");

      const loginPage = await loginContext.newPage();
      await loginPage.goto(`${portalUrl}/login`);
      await loginPage.getByRole("link", { name: "Selecionar chave por conta", exact: true }).click();
      await expect(loginPage.getByRole("link", { name: "Buscar chave automaticamente", exact: true })).toBeVisible();
      await expect(loginPage.locator(".passkey-login p")).toHaveCount(0);
      await shoot(loginPage, "login-passkey-account-selection");

      await page.goto(`${hubUrl}/admin/security?task=passkeys`);
      await expect(page.getByRole("heading", { name: "Chaves de acesso", exact: true })).toBeVisible();
      const proof = page.locator(".admin-security-proof");
      const passkeyProof = proof.getByRole("button", { name: "Chave de acesso", exact: true });
      await expect(passkeyProof).toBeVisible();
      await expect(proof.getByRole("link", { name: /Chave de acesso: ainda não configurado/u })).toHaveCount(0);
      await shoot(page, "admin-security-passkeys");
    } finally {
      try {
        if (sessionIds.length > 0) {
          await database.session.updateMany({ where: { id: { in: sessionIds }, revokedAt: null }, data: { revokedAt: new Date() } });
        }
      } finally {
        try {
          if (addedPasskeyIds.length > 0) await database.passkeyCredential.deleteMany({ where: { id: { in: addedPasskeyIds } } });
        } finally {
          try {
            await loginContext.close();
          } finally {
            try {
              await context.close();
            } finally {
              await database.$disconnect();
            }
          }
        }
      }
    }
  });
}
