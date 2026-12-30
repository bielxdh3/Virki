import { randomBytes, randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { expect, test, type Browser, type BrowserContext, type Page } from "@playwright/test";
import { hashPassword, hashSessionToken } from "@virki/auth";
import { getSessionCookieName } from "@virki/auth/constants";
import { hashGoogleSubject } from "@virki/auth/google-federation";
import { createTotpSecret, encryptTotpSecret } from "@virki/auth/security";
import { PrismaClient } from "@virki/database";
import { freshTotpCode } from "../scripts/e2e/totp.mts";

// @ts-expect-error This existing JavaScript safety helper has no declaration file.
import { assertDisposableCoreTestDatabase } from "../scripts/core-test-database-safety.mjs";

// Google is faked: the Hub answers its own server-side calls in-process (scripts/e2e/fake-google-oidc.mjs)
// and this spec plays the consent screen. Chromium cannot resolve accounts.google.com.
const productionHubMode = process.env.VIRKI_E2E_HUB_MODE === "production";
const portalUrl = "https://portal.localhost:3001";
const issuer = "https://accounts.google.com";
const fixturePath = process.env.VIRKI_E2E_AUTH_FIXTURE_FILE;
const databaseUrl = process.env.VIRKI_E2E_DATABASE_URL?.trim();
const sessionCookieName = getSessionCookieName({ NODE_ENV: process.env.NODE_ENV });

test.skip(productionHubMode || !databaseUrl || !fixturePath || !existsSync(fixturePath),
  "Google E2E requires the development Hub and the disposable database fixture.");

type Identity = { subject: string; email: string; emailVerified: boolean };

let prisma: PrismaClient;
let clientSecretCiphertext: string;

test.beforeAll(async () => {
  assertDisposableCoreTestDatabase(databaseUrl, process.env);
  prisma = new PrismaClient({ datasources: { db: { url: databaseUrl } } });
  const fixture = JSON.parse(await readFile(fixturePath!, "utf8")) as { projectConnectionId: string };
  clientSecretCiphertext = (await prisma.projectConnection.findUniqueOrThrow({
    where: { id: fixture.projectConnectionId }, select: { clientSecretCiphertext: true }
  })).clientSecretCiphertext;
});

test.afterAll(async () => {
  await prisma?.$disconnect();
});

test("linked Google account signs in after the Virki second factor", async ({ browser }) => {
  test.setTimeout(180_000);
  const user = await createUser();
  const identity = newIdentity(user.email);
  await linkInDatabase(user.id, identity);

  await withPage(browser, async (page, context) => {
    await signInWithGoogle(page, identity);
    await expect(page).toHaveURL(/\/login\/verify\?.*factor=totp/u);
    expect(await hasSession(context)).toBe(false);
    await page.getByLabel("Código").fill(await freshTotpCode(user.totpSecret, null));
    await page.getByRole("button", { name: "Continuar", exact: true }).click();
    await expect(page).toHaveURL(`${portalUrl}/`);
    expect(await hasSession(context)).toBe(true);
  });
  const session = await prisma.session.findFirstOrThrow({ where: { userId: user.id }, select: { authenticationMethods: true } });
  expect(session.authenticationMethods).toContain("federated");
});

test("unlinked Google account is refused, even when the e-mail matches a Virki account", async ({ browser }) => {
  const user = await createUser();
  await withPage(browser, async (page, context) => {
    await signInWithGoogle(page, newIdentity(user.email));
    await expect(page).toHaveURL(/\/login\?error=google-login/u);
    await expect(page.getByRole("alert").filter({ hasText: "Não foi possível entrar com Google" })).toBeVisible();
    expect(await hasSession(context)).toBe(false);
  });
  expect(await prisma.federatedIdentity.count({ where: { userId: user.id } })).toBe(0);
  expect(await prisma.session.count({ where: { userId: user.id } })).toBe(0);
});

test("with Google signup disabled for the project, no account is created", async ({ browser }) => {
  const connection = await createConnection(false);
  const identity = newIdentity(`${randomUUID()}.google-off@e2e.invalid`);
  await withPage(browser, async (page, context) => {
    const callback = await startProjectGoogleLogin(page, connection.clientId, identity);
    expect(callback.searchParams.get("state")).toBeTruthy();
    expect(callback.searchParams.get("error")).toBe("access_denied");
    expect(callback.searchParams.get("code")).toBeNull();
    expect(await hasSession(context)).toBe(false);
  });
  expect(await prisma.user.count({ where: { emailNormalized: identity.email } })).toBe(0);
});

test("with Google signup enabled for the project, the account is created with access to that project only", async ({ browser }) => {
  test.setTimeout(180_000);
  const connection = await createConnection(true);
  const identity = newIdentity(`${randomUUID()}.google-on@e2e.invalid`);
  await withPage(browser, async (page, context) => {
    const callback = await startProjectGoogleLogin(page, connection.clientId, identity);
    expect(callback.searchParams.get("state")).toBeTruthy();
    expect(callback.searchParams.get("code")).toBeTruthy();
    expect(callback.searchParams.get("error")).toBeNull();
    expect(await hasSession(context)).toBe(true);
  });
  const user = await prisma.user.findUniqueOrThrow({
    where: { emailNormalized: identity.email },
    select: { passwordHash: true, role: true, projectGrants: { select: { connectionId: true } }, federatedIdentities: { select: { subjectHash: true } } }
  });
  expect(user.passwordHash).toBeNull();
  expect(user.role).toBe("USER");
  expect(user.projectGrants).toEqual([{ connectionId: connection.id }]);
  expect(user.federatedIdentities).toEqual([{ subjectHash: hashGoogleSubject(issuer, identity.subject) }]);
});

test("project Google login without idp_hint still requires email for a no-factor USER", async ({ browser }) => {
  const connection = await createConnection(true);
  const identity = newIdentity(`${randomUUID()}.google-no-hint@e2e.invalid`);
  await withPage(browser, async (page, context) => {
    await startProjectAuthorization(page, connection.clientId);
    await continueWithGoogle(page, identity);
    await expect(page).toHaveURL(/\/login\/verify\?.*factor=email/u);
    expect(await hasSession(context)).toBe(false);
  });
});

test("a project loa:2-only acr_values request keeps the email proof for a no-factor Google USER", async ({ browser }) => {
  const connection = await createConnection(true);
  const identity = newIdentity(`${randomUUID()}.google-loa2@e2e.invalid`);
  await withPage(browser, async (page, context) => {
    await answerGoogleConsent(page, "**/api/login/google/start?**", identity);
    await startProjectAuthorization(page, connection.clientId, { idpHint: "google", acrValues: "urn:virki:loa:2" });
    await expect(page).toHaveURL(/\/login\/verify\?.*factor=email/u);
    expect(await hasSession(context)).toBe(false);
  });
});

test("an essential loa:2 claim keeps the email proof for a no-factor Google USER", async ({ browser }) => {
  const connection = await createConnection(true);
  const identity = newIdentity(`${randomUUID()}.google-essential-loa2@e2e.invalid`);
  await withPage(browser, async (page, context) => {
    await answerGoogleConsent(page, "**/api/login/google/start?**", identity);
    await startProjectAuthorization(page, connection.clientId, { idpHint: "google", essentialAcrValue: "urn:virki:loa:2" });
    await expect(page).toHaveURL(/\/login\/verify\?.*factor=email/u);
    expect(await hasSession(context)).toBe(false);
  });
});

test("USER links Google from account security, unlinks it, and can no longer sign in with it", async ({ browser }) => {
  test.setTimeout(180_000);
  const user = await createUser();
  const identity = newIdentity(user.email);

  await withPage(browser, async (page, context) => {
    // A just-created MFA session is the recent proof that linking and unlinking require.
    const token = randomBytes(32).toString("base64url");
    await prisma.session.create({ data: {
      userId: user.id, tokenHash: hashSessionToken(token),
      expiresAt: new Date(Date.now() + 600_000), authenticationMethods: ["pwd", "otp", "mfa"]
    } });
    await context.addCookies([{ name: sessionCookieName, value: token, url: portalUrl, httpOnly: true, secure: true, sameSite: "Lax" }]);

    await page.goto(`${portalUrl}/account/security`);
    await answerGoogleConsent(page, "**/api/account/security/google/start", identity);
    await page.getByRole("button", { name: "Vincular conta Google" }).click();
    await expect(page).toHaveURL(`${portalUrl}/account/security?status=google-linked`);
    await expect(page.getByRole("status").filter({ hasText: "Conta Google vinculada" })).toBeVisible();
    expect(await prisma.federatedIdentity.count({ where: { userId: user.id } })).toBe(1);

    await page.getByRole("checkbox", { name: /desvincular esta conta Google/u }).check();
    await page.getByRole("button", { name: "Desvincular conta Google" }).click();
    await expect(page).toHaveURL(`${portalUrl}/account/security?status=google-unlinked`);
    await expect(page.getByRole("button", { name: "Vincular conta Google" })).toBeVisible();
    expect(await prisma.federatedIdentity.count({ where: { userId: user.id } })).toBe(0);
  });

  await withPage(browser, async (page, context) => {
    await signInWithGoogle(page, identity);
    await expect(page).toHaveURL(/\/login\?error=google-login/u);
    expect(await hasSession(context)).toBe(false);
  });
});

/** Takes the Hub's redirect to Google and answers it as Google would after the user picks `identity`. */
async function answerGoogleConsent(page: Page, startPattern: string, identity: Identity): Promise<void> {
  await page.context().route(startPattern, async (route) => {
    const response = await route.fetch({ maxRedirects: 0 });
    const authorization = new URL(response.headers().location ?? "", portalUrl);
    expect(authorization.origin).toBe(issuer);
    expect(authorization.searchParams.get("code_challenge_method")).toBe("S256");
    const redirectUri = authorization.searchParams.get("redirect_uri")!;
    const callback = new URL(redirectUri);
    callback.searchParams.set("state", authorization.searchParams.get("state")!);
    callback.searchParams.set("code", Buffer.from(JSON.stringify({
      ...identity,
      redirectUri,
      nonce: authorization.searchParams.get("nonce"),
      codeChallenge: authorization.searchParams.get("code_challenge")
    })).toString("base64url"));
    await route.fulfill({ response, headers: { ...response.headers(), location: callback.href } });
  });
}

async function continueWithGoogle(page: Page, identity: Identity): Promise<void> {
  await answerGoogleConsent(page, "**/api/login/google/start?**", identity);
  await page.getByRole("link", { name: "Continuar com Google" }).click();
}

async function signInWithGoogle(page: Page, identity: Identity): Promise<void> {
  await page.goto(`${portalUrl}/login`);
  await continueWithGoogle(page, identity);
}

async function startProjectAuthorization(page: Page, clientId: string, options: {
  idpHint?: "google";
  acrValues?: string;
  essentialAcrValue?: string;
} = {}): Promise<void> {
  const discovery = await page.request.get(`${portalUrl}/.well-known/openid-configuration`);
  const url = new URL((await discovery.json() as { authorization_endpoint: string }).authorization_endpoint);
  const parameters = new URLSearchParams({
    client_id: clientId,
    redirect_uri: "https://rp.e2e.invalid/callback",
    response_type: "code",
    scope: "openid",
    state: randomBytes(32).toString("base64url"),
    nonce: randomBytes(32).toString("base64url"),
    code_challenge: randomBytes(32).toString("base64url"),
    code_challenge_method: "S256"
  });
  if (options.idpHint) parameters.set("idp_hint", options.idpHint);
  if (options.acrValues) parameters.set("acr_values", options.acrValues);
  if (options.essentialAcrValue) parameters.set("claims", JSON.stringify({ id_token: { acr: { essential: true, value: options.essentialAcrValue } } }));
  url.search = parameters.toString();

  if (options.idpHint === "google") {
    // Playwright routes only the initiating URL in a redirect chain. Read the
    // issuer/login redirects first, then navigate directly to the Google start
    // endpoint so the consent fixture can answer it before DNS reaches Google.
    const readRedirect = async (requestUrl: URL): Promise<URL> => {
      const response = await page.request.get(requestUrl.href, { maxRedirects: 0 });
      const location = response.headers().location;
      if (!location || response.status() < 300 || response.status() >= 400) {
        throw new Error(`Expected ${requestUrl.pathname} to redirect during project Google sign-in.`);
      }
      return new URL(location, requestUrl);
    };
    const interactionUrl = await readRedirect(url);
    const loginUrl = await readRedirect(interactionUrl);
    const googleStartUrl = await readRedirect(loginUrl);
    if (loginUrl.pathname !== "/login" || loginUrl.searchParams.get("idp_hint") !== "google" ||
        googleStartUrl.origin !== new URL(portalUrl).origin || googleStartUrl.pathname !== "/api/login/google/start") {
      throw new Error("Project Google sign-in did not redirect through the expected login start flow.");
    }
    await page.goto(googleStartUrl.href);
    return;
  }

  await page.goto(url.href);
}

async function startProjectGoogleLogin(page: Page, clientId: string, identity: Identity): Promise<URL> {
  await answerGoogleConsent(page, "**/api/login/google/start?**", identity);
  const callbackRequest = page.waitForRequest((request) => {
    const url = new URL(request.url());
    return url.origin === "https://rp.e2e.invalid" && url.pathname === "/callback";
  });
  const navigation = startProjectAuthorization(page, clientId, { idpHint: "google" });
  const request = await Promise.race([
    callbackRequest,
    navigation.then(() => {
      throw new Error("Successful project Google sign-in did not request the registered project callback.");
    })
  ]);
  await navigation.catch(() => undefined);
  return new URL(request.url());
}

async function withPage(browser: Browser, run: (page: Page, context: BrowserContext) => Promise<void>): Promise<void> {
  const context = await browser.newContext();
  try {
    await run(await context.newPage(), context);
  } finally {
    await context.close();
  }
}

async function hasSession(context: BrowserContext): Promise<boolean> {
  return (await context.cookies(portalUrl)).some((cookie) => cookie.name === sessionCookieName && cookie.value !== "");
}

function newIdentity(email: string): Identity {
  return { subject: `e2e-${randomUUID()}`, email, emailVerified: true };
}

async function createUser(): Promise<{ id: string; email: string; totpSecret: string }> {
  const email = `${randomUUID()}.google@e2e.invalid`;
  const totpSecret = createTotpSecret();
  const now = new Date();
  const { id } = await prisma.user.create({
    data: {
      email, emailNormalized: email, displayName: "E2E Google User",
      passwordHash: await hashPassword(randomBytes(32).toString("base64url")),
      role: "USER", isActive: true, accountStatus: "ACTIVE", emailVerifiedAt: now, secondFactorMethod: "TOTP",
      totpFactor: { create: { secretCiphertext: encryptTotpSecret(totpSecret), keyVersion: 1, confirmedAt: now, status: "ACTIVE" } }
    },
    select: { id: true }
  });
  return { id, email, totpSecret };
}

async function linkInDatabase(userId: string, identity: Identity): Promise<void> {
  await prisma.federatedIdentity.create({ data: { userId, issuer, subjectHash: hashGoogleSubject(issuer, identity.subject) } });
}

async function createConnection(allowGoogleSignup: boolean): Promise<{ id: string; clientId: string }> {
  const slug = `e2e-google-${randomUUID()}`;
  return prisma.projectConnection.create({
    data: {
      name: `E2E Google ${slug.slice(-8)}`, slug, clientId: slug, clientSecretCiphertext, allowGoogleSignup,
      origin: "https://rp.e2e.invalid", launchUrl: "https://rp.e2e.invalid/launch",
      redirectUris: ["https://rp.e2e.invalid/callback"]
    },
    select: { id: true, clientId: true }
  });
}
