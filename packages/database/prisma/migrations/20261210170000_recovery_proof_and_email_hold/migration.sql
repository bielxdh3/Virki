-- Disable outstanding email-only assisted recovery ceremonies at deploy time.
UPDATE "AccountRecoveryRequest"
SET "status" = 'EXPIRED'::"RecoveryRequestStatus",
    "updatedAt" = (clock_timestamp() AT TIME ZONE 'UTC')
WHERE "purpose" = 'RECOVERY'::"RecoveryRequestPurpose"
  AND "status" IN ('PENDING'::"RecoveryRequestStatus", 'APPROVED'::"RecoveryRequestStatus")
  AND (cardinality("recoveryProofs") = 0
       OR (cardinality("recoveryProofs") = 1 AND "recoveryProofs"[1] = 'EMAIL'));

ALTER TYPE "EmailMessageKind" ADD VALUE IF NOT EXISTS 'RECOVERY_EMAIL_CHANGE_CANCEL';

ALTER TABLE "User"
  ADD COLUMN "recoveryEmailChangeDelayHours" INTEGER NOT NULL DEFAULT 24,
  ADD CONSTRAINT "User_recoveryEmailChangeDelayHours_check" CHECK ("recoveryEmailChangeDelayHours" IN (24, 48, 72));

ALTER TABLE "AccountRecoveryRequest"
  ADD COLUMN "recoveryCodeVerifiedAt" TIMESTAMP(3),
  ADD COLUMN "recoveryCodeId" TEXT;

CREATE TABLE "RecoveryEmailChange" (
  "id" TEXT NOT NULL,
  "userId" TEXT NOT NULL,
  "oldEmailHash" TEXT NOT NULL,
  "newEmail" TEXT NOT NULL,
  "newEmailVerifiedAt" TIMESTAMP(3) NOT NULL,
  "holdUntil" TIMESTAMP(3) NOT NULL,
  "cancellationTokenHash" TEXT,
  "cancelledAt" TIMESTAMP(3),
  "finalizedAt" TIMESTAMP(3),
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "RecoveryEmailChange_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "RecoveryEmailChange_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE UNIQUE INDEX "RecoveryEmailChange_active_newEmail_key" ON "RecoveryEmailChange"("newEmail")
  WHERE "cancelledAt" IS NULL AND "finalizedAt" IS NULL;
CREATE UNIQUE INDEX "RecoveryEmailChange_cancellationTokenHash_key" ON "RecoveryEmailChange"("cancellationTokenHash");
CREATE INDEX "RecoveryEmailChange_userId_holdUntil_cancelledAt_finalizedAt_idx"
  ON "RecoveryEmailChange"("userId", "holdUntil", "cancelledAt", "finalizedAt");
