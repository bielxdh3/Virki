ALTER TYPE "EmailMessageKind" ADD VALUE 'RECOVERY_EMAIL_CHANGE_COMPLETE';

ALTER TABLE "RecoveryEmailChange"
ADD COLUMN "finalizationTokenHash" TEXT;

CREATE UNIQUE INDEX "RecoveryEmailChange_finalizationTokenHash_key"
ON "RecoveryEmailChange"("finalizationTokenHash");
