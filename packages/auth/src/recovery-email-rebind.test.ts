import assert from "node:assert/strict";
import test from "node:test";
import type { Prisma } from "@virki/database";
import { createPendingRecoveryEmailChangeInTransaction, getRecoveryEmailHoldUntil, isRecoveryEmailChangeCancellable, isRecoveryEmailChangeFinalizable, isRecoveryEmailRebindSession, normalizeNewRecoveryEmail, RECOVERY_EMAIL_REBIND_WINDOW_MS } from "./recovery-email-rebind";
import { renderEmailMessage, protectEmailPayload, decryptEmailPayload } from "./email";

function actor(now = new Date()) {
  return {
    id: "synthetic-session",
    createdAt: new Date(now.getTime() - 2_000),
    expiresAt: new Date(now.getTime() + 60_000),
    authenticationMethods: ["recovery", "passkey", "totp"],
    user: { id: "synthetic-user", email: "lost@example.invalid", role: "USER" }
  };
}

test("only a live and newly created recovery session can rebind a mailbox", () => {
  const now = new Date("2026-11-09T12:00:00.000Z");
  const valid = actor(now);
  assert.equal(isRecoveryEmailRebindSession(valid, now), true);
  assert.equal(isRecoveryEmailRebindSession({ ...valid, authenticationMethods: ["pwd", "email"] }, now), false);
  assert.equal(isRecoveryEmailRebindSession({ ...valid, authenticationMethods: ["recovery"], user: { ...valid.user, role: "GUEST" } }, now), false);
  assert.equal(isRecoveryEmailRebindSession({ ...valid, createdAt: new Date(now.getTime() + 1) }, now), false);
  assert.equal(isRecoveryEmailRebindSession({ ...valid, createdAt: new Date(now.getTime() - RECOVERY_EMAIL_REBIND_WINDOW_MS) }, now), false);
  assert.equal(isRecoveryEmailRebindSession({ ...valid, expiresAt: now }, now), false);
  assert.equal(isRecoveryEmailRebindSession({ ...valid, createdAt: new Date(NaN) }, now), false);
});

test("new mailbox accepts a single normalized address, never an address list or header", () => {
  assert.equal(normalizeNewRecoveryEmail(" New+Alias@Exemplo.COM "), "new+alias@exemplo.com");
  for (const value of ["", "a@b", "a@b.invalid, b@c.invalid", "Name <a@b.invalid>", "a@b.invalid\r\nBcc:c@d.invalid", "a..b@example.invalid"]) {
    assert.equal(normalizeNewRecoveryEmail(value), null, value);
  }
});

test("recovery email delay accepts only account settings of 24, 48, or 72 hours", () => {
  const startedAt = new Date("2026-12-10T12:00:00.000Z");
  for (const hours of [24, 48, 72] as const) {
    const holdUntil = getRecoveryEmailHoldUntil(hours, startedAt);
    assert.ok(holdUntil);
    assert.equal(holdUntil.toISOString(), new Date(startedAt.getTime() + hours * 60 * 60_000).toISOString());
  }
  for (const hours of [0, 12, 36, 96, NaN]) assert.equal(getRecoveryEmailHoldUntil(hours, startedAt), null);
});

test("veto wins only before the hold deadline and finalization starts at the deadline", () => {
  const holdUntil = new Date("2026-12-11T12:00:00.000Z");
  const pending = { newEmailVerifiedAt: new Date("2026-12-10T12:00:00.000Z"), holdUntil, cancelledAt: null, finalizedAt: null };
  assert.equal(isRecoveryEmailChangeCancellable(pending, new Date(holdUntil.getTime() - 1)), true);
  assert.equal(isRecoveryEmailChangeCancellable(pending, holdUntil), false);
  assert.equal(isRecoveryEmailChangeFinalizable(pending, new Date(holdUntil.getTime() - 1)), false);
  assert.equal(isRecoveryEmailChangeFinalizable(pending, holdUntil), true);
  assert.equal(isRecoveryEmailChangeCancellable({ ...pending, finalizedAt: holdUntil }, new Date(holdUntil.getTime() - 1)), false);
  assert.equal(isRecoveryEmailChangeFinalizable({ ...pending, cancelledAt: holdUntil }, holdUntil), false);
});

test("verified replacement is held and one-use cancellation is enqueued to the old address", async (context) => {
  const names = ["NODE_ENV", "VIRKI_PORTAL_URL", "VIRKI_PORTAL_HOSTNAME"] as const;
  const previous = new Map(names.map(name => [name, process.env[name]]));
  Object.assign(process.env, { NODE_ENV: "test", VIRKI_PORTAL_URL: "https://portal.biel.dev.br", VIRKI_PORTAL_HOSTNAME: "portal.biel.dev.br" });
  context.after(() => {
    for (const [name, value] of previous) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  });

  let change: Record<string, unknown> | undefined;
  let message: Record<string, unknown> | undefined;
  const tx = {
    recoveryEmailChange: {
      updateMany: async () => ({ count: 0 }),
      create: async ({ data }: { data: Record<string, unknown> }) => { change = data; return { id: "synthetic-email-change" }; }
    },
    emailOutboxMessage: { upsert: async ({ create }: { create: Record<string, unknown> }) => { message = create; return {}; } },
    auditLog: { create: async () => ({}) }
  } as unknown as Prisma.TransactionClient;
  const startedAt = new Date("2026-12-10T12:00:00.000Z");
  await createPendingRecoveryEmailChangeInTransaction(tx, {
    userId: "synthetic-owner", oldEmail: "old@example.invalid", newEmail: "new@example.invalid",
    displayName: "Synthetic owner", role: "USER", newEmailVerifiedAt: startedAt,
    startedAt, delayHours: 48
  });

  assert.equal(change?.newEmail, "new@example.invalid");
  assert.equal((change?.holdUntil as Date).toISOString(), "2026-12-12T12:00:00.000Z");
  assert.match(String(change?.cancellationTokenHash), /^[a-f0-9]{64}$/u);
  assert.equal(message?.kind, "RECOVERY_EMAIL_CHANGE_CANCEL");
  assert.equal(message?.recipientEmail, "old@example.invalid");
  assert.equal(message?.idempotencyKey, "recovery-email-change-cancel:synthetic-email-change");
  const payload = decryptEmailPayload(message?.payload as never);
  assert.equal(payload.actionUrl?.includes("token="), true);
  assert.equal(JSON.stringify(message).includes(payload.actionUrl ?? "missing"), false,
    "the cancellation bearer appears only inside the encrypted outbox payload");
  const rendered = renderEmailMessage("RECOVERY_EMAIL_CHANGE_CANCEL", "pt-BR", { ...payload, recipientEmail: "old@example.invalid" });
  assert.equal(rendered.to, "old@example.invalid");
  assert.match(rendered.text, /uso único/u);
  assert.match(rendered.text, /cancel\?token=/u);
});

test("new-mail OTP uses the encrypted outbox and the old-mail notice contains no code", () => {
  const fixtureEnv = { NODE_ENV: "test" };
  const stored = protectEmailPayload({ publicValues: { displayName: "Account" }, protectedValues: { code: "123456" } }, fixtureEnv);
  assert.equal(JSON.stringify(stored).includes("123456"), false);
  const decoded = decryptEmailPayload(stored, fixtureEnv);
  assert.equal(decoded.code, "123456");
  const newMail = renderEmailMessage("RECOVERY_EMAIL_REBIND", "pt-BR", { ...decoded, recipientEmail: "new@example.invalid" });
  assert.equal(newMail.to, "new@example.invalid");
  assert.match(newMail.text, /123456/u);
  assert.equal(Object.hasOwn(newMail, "html"), false);
  const notice = renderEmailMessage("RECOVERY_EMAIL_REBIND_NOTICE", "pt-BR", { recipientEmail: "old@example.invalid" });
  assert.equal(notice.to, "old@example.invalid");
  assert.doesNotMatch(notice.text, /123456|new@example.invalid/u);
});
