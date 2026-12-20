// Shared fixtures for *.integration.test.ts files. They run only through scripts/integration/run.mjs,
// which guards the disposable database target; elsewhere every integration test is skipped.
import { randomBytes, randomUUID } from "node:crypto";
import { prisma } from "@virki/database";
import { decryptEmailPayload } from "./email";
import { hashPassword } from "./index";
import { hashRecoveryRequestKey } from "./selector-storage";
import { createTotpSecret, encryptTotpSecret } from "./security";
import { ELEVATION_PROTOCOL_VERSION, type ElevationScope } from "./elevation-scopes";

export const integrationEnabled = process.env.VIRKI_INTEGRATION_ENABLED === "true";
export const integrationOptions = { skip: integrationEnabled ? false : "disposable integration database not configured" } as const;

// Keep real-database integration fixtures bound to the existing tested host pair.
process.env.VIRKI_PORTAL_HOSTNAME = "portal.biel.dev.br";
process.env.VIRKI_HUB_HOSTNAME = "hub.biel.dev.br";

export function uniqueEmail(label: string): string {
  // RFC mailbox local parts are at most 64 UTF-8 bytes. All fixture labels
  // are ASCII; preserve the UUID's uniqueness while respecting that bound.
  return `${label.slice(0, 27)}-${randomUUID()}@integration.invalid`;
}

export async function createTestUser(input: {
  role?: "USER" | "ADMIN";
  password?: string;
  emailVerified?: boolean;
  totpSecret?: string;
  label?: string;
} = {}): Promise<{ id: string; email: string; password: string }> {
  const email = uniqueEmail(input.label ?? "user");
  const password = input.password ?? randomBytes(18).toString("base64url");
  const user = await prisma.user.create({
    data: {
      email,
      emailNormalized: email,
      displayName: "Integration",
      passwordHash: await hashPassword(password),
      role: input.role ?? "USER",
      emailVerifiedAt: input.emailVerified === false ? null : new Date(),
      secondFactorMethod: input.totpSecret ? "TOTP" : "EMAIL",
      ...(input.totpSecret
        ? { totpFactor: { create: { secretCiphertext: encryptTotpSecret(input.totpSecret), keyVersion: 1, status: "ACTIVE", confirmedAt: new Date() } } }
        : {})
    },
    select: { id: true }
  });
  return { id: user.id, email, password };
}

export async function seedAdminSessionWithElevation(userId: string, scope: ElevationScope, now = new Date()): Promise<{ sessionId: string; elevationId: string }> {
  const user = await prisma.user.findUnique({ where: { id: userId }, select: { role: true, secondFactorMethod: true, totpFactor: { select: { status: true, confirmedAt: true } } } });
  if (!user || user.role !== "ADMIN") throw new Error("ADMIN fixture session requires an ADMIN account.");
  if (user.totpFactor?.status !== "ACTIVE" || !user.totpFactor.confirmedAt) {
    const secret = createTotpSecret();
    await prisma.totpFactor.upsert({
      where: { userId },
      create: { userId, secretCiphertext: encryptTotpSecret(secret), keyVersion: 1, status: "ACTIVE", confirmedAt: now },
      update: { secretCiphertext: encryptTotpSecret(secret), keyVersion: 1, status: "ACTIVE", confirmedAt: now, lastUsedStep: null }
    });
  }
  if (user.secondFactorMethod !== "TOTP") await prisma.user.update({ where: { id: userId }, data: { secondFactorMethod: "TOTP" } });
  const credential = await prisma.administrativeCredential.upsert({
    where: { userId },
    create: { userId, passwordHash: await hashPassword(randomBytes(24).toString("base64url")), status: "ACTIVE" },
    update: {},
    select: { keyVersion: true }
  });
  const session = await prisma.session.create({
    data: { userId, tokenHash: randomBytes(32).toString("base64url"), authenticationMethods: ["pwd", "otp", "mfa"], expiresAt: new Date(now.getTime() + 24 * 60 * 60 * 1000) },
    select: { id: true }
  });
  const elevation = await prisma.securityElevation.create({
    data: {
      userId,
      sessionId: session.id,
      requestKeyHash: hashRecoveryRequestKey(randomBytes(24).toString("base64url")),
      protocolVersion: ELEVATION_PROTOCOL_VERSION,
      credentialKeyVersion: credential.keyVersion,
      scope,
      challengeHash: "integration-fixture",
      status: "ACTIVE",
      expiresAt: new Date(now.getTime() + 24 * 60 * 60 * 1000)
    },
    select: { id: true }
  });
  return { sessionId: session.id, elevationId: elevation.id };
}

// Decrypts queued (never sent) outbox payloads so tests can follow emailed codes and links.
export async function queuedEmails(recipientEmail: string): Promise<Array<{ kind: string; code?: string; actionUrl?: string }>> {
  const messages = await prisma.emailOutboxMessage.findMany({ where: { recipientEmail }, orderBy: { createdAt: "asc" }, select: { kind: true, payload: true } });
  return messages.map((message) => {
    const payload = decryptEmailPayload(message.payload, process.env);
    return { kind: message.kind, code: payload.code, actionUrl: payload.actionUrl };
  });
}

export function requestKeyFromActionUrl(actionUrl: string | undefined): string {
  const key = actionUrl ? new URL(actionUrl).searchParams.get("request") : null;
  if (!key) throw new Error("Queued recovery email has no action link.");
  return key;
}

export function deviceToken(): string {
  return randomBytes(32).toString("base64url");
}
