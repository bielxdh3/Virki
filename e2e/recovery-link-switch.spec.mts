import { randomBytes, randomUUID } from "node:crypto";
import { expect, test } from "@playwright/test";
import { PrismaClient } from "@virki/database";
import { addCloudflareAccessHeader } from "../scripts/e2e/access-token.mts";

// @ts-expect-error The disposable-database guard is a JavaScript safety helper without a declaration file.
import { assertDisposableCoreTestDatabase } from "../scripts/core-test-database-safety.mjs";

const hubUrl = process.env.VIRKI_E2E_HUB_MODE === "production" ? "https://hub.localhost" : "https://hub.localhost:3001";
const productionHubMode = process.env.VIRKI_E2E_HUB_MODE === "production";
const recoveryCookieName = productionHubMode ? "__Host-virki_recovery" : "virki_recovery_v2";
const recoveryCandidateCookieName = productionHubMode ? "__Host-virki_recovery_candidate" : "virki_recovery_candidate";
const databaseUrl = process.env.VIRKI_E2E_DATABASE_URL?.trim();
test.skip(!databaseUrl, "Recovery link E2E requires the explicit disposable database.");

test("ADMIN email-only recovery requests and retired links fail closed", async ({ browser }) => {
  test.setTimeout(45_000);
  if (!databaseUrl) throw new Error("Recovery link E2E database is unavailable.");
  assertDisposableCoreTestDatabase(databaseUrl, process.env);
  process.env.DATABASE_URL = databaseUrl;
  process.env.VIRKI_HUB_URL = hubUrl;
  process.env.VIRKI_HUB_HOSTNAME = "hub.localhost";

  const [{ prisma }, security] = await Promise.all([
    import("@virki/database"),
    import("@virki/auth/security")
  ]);
  const context = await browser.newContext();
  const database = new PrismaClient({ datasources: { db: { url: databaseUrl } } });
  try {
    const email = `${randomUUID()}.retired-admin-recovery@e2e.invalid`;
    const account = await database.user.create({ data: {
      email,
      emailNormalized: email,
      displayName: "Retired ADMIN recovery fixture",
      role: "ADMIN",
      isActive: true,
      accountStatus: "ACTIVE",
      emailVerifiedAt: new Date()
    }, select: { id: true } });
    const requestKey = randomBytes(24).toString("base64url");
    const createdAt = new Date();
    const legacy = await database.accountRecoveryRequest.create({ data: {
      userId: account.id,
      requestKeyHash: security.hashRecoveryRequestKey(requestKey),
      emailAddressHash: security.hashEmailAddress(email),
      emailChallengeHash: security.hashSecurityCode("123456"),
      status: "APPROVED",
      purpose: "RECOVERY",
      emailVerifiedAt: createdAt,
      approvedAt: createdAt,
      expiresAt: new Date(Date.now() + 25 * 60_000)
    }, select: { id: true } });

    await security.requestAdministrativeAccountRecovery(email, "pt-BR");
    expect(await database.accountRecoveryRequest.count({ where: { userId: account.id } })).toBe(1);
    expect(await database.emailOutboxMessage.count({ where: { recipientEmail: email, kind: "ACCOUNT_RECOVERY" } })).toBe(0);
    expect(await security.getAccountRecoveryRequestId(requestKey, new Date(), "ADMIN")).toBeNull();
    expect(await security.getAccountRecoveryState(legacy.id, requestKey, new Date(), "ADMIN")).toBeNull();
    await expect(security.consumeApprovedAccountRecovery(
      legacy.id, requestKey, "Legacy-email-only-must-not-reset-123", new Date(), "ADMIN"
    )).rejects.toThrow();

    const page = await context.newPage();
    await addCloudflareAccessHeader(page);
    await page.goto(`${hubUrl}/recover/open?request=${encodeURIComponent(requestKey)}`);
    await expect(page).toHaveURL(`${hubUrl}/recover?error=1`);
    await expect(page.getByLabel("Nova senha", { exact: true })).toHaveCount(0);
    const cookiesAfterRetiredLink = await context.cookies(hubUrl);
    expect(cookiesAfterRetiredLink.find(cookie => cookie.name === recoveryCookieName)?.value ?? "").toBe("");
    expect(cookiesAfterRetiredLink.find(cookie => cookie.name === recoveryCandidateCookieName)?.value ?? "").toBe("");

    await page.goto(`${hubUrl}/recover`);
    await expect(page.getByRole("heading", { level: 1, name: "Recuperar acesso administrativo", exact: true })).toBeVisible();
    await expect(page.getByText(/Recuperação administrativa anterior, por e-mail e aprovação/u)).toHaveCount(0);
  } finally {
    await context.close();
    await database.$disconnect();
    await prisma.$disconnect();
  }
});
