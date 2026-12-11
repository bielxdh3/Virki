CREATE TABLE "OidcPairwiseSubject" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "connectionId" TEXT NOT NULL,
    "subjectHash" TEXT NOT NULL,
    "subjectCiphertext" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "OidcPairwiseSubject_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "OidcPairwiseSubject_userId_connectionId_key" ON "OidcPairwiseSubject"("userId", "connectionId");
CREATE UNIQUE INDEX "OidcPairwiseSubject_connectionId_subjectHash_key" ON "OidcPairwiseSubject"("connectionId", "subjectHash");
CREATE INDEX "OidcPairwiseSubject_userId_idx" ON "OidcPairwiseSubject"("userId");

ALTER INDEX "RecoveryEmailChange_userId_holdUntil_cancelledAt_finalizedAt_id"
  RENAME TO "RecoveryEmailChange_userId_holdUntil_cancelledAt_finalizedA_idx";

ALTER TABLE "OidcPairwiseSubject"
  ADD CONSTRAINT "OidcPairwiseSubject_userId_fkey"
  FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  ADD CONSTRAINT "OidcPairwiseSubject_connectionId_fkey"
  FOREIGN KEY ("connectionId") REFERENCES "ProjectConnection"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "SecurityElevation" ADD COLUMN "requestKeyHash" TEXT;
UPDATE "SecurityElevation"
SET "requestKeyHash" = encode(digest("requestKey", 'sha256'), 'hex');
ALTER TABLE "SecurityElevation" ALTER COLUMN "requestKeyHash" SET NOT NULL;
CREATE UNIQUE INDEX "SecurityElevation_requestKeyHash_key" ON "SecurityElevation"("requestKeyHash");
DROP INDEX "SecurityElevation_requestKey_key";
ALTER TABLE "SecurityElevation" DROP COLUMN "requestKey";

ALTER TABLE "TrustedDevice" ADD COLUMN "deviceKeyHash" TEXT;
UPDATE "TrustedDevice"
SET "deviceKeyHash" = encode(digest("deviceKey", 'sha256'), 'hex');
ALTER TABLE "TrustedDevice" ALTER COLUMN "deviceKeyHash" SET NOT NULL;
CREATE UNIQUE INDEX "TrustedDevice_deviceKeyHash_key" ON "TrustedDevice"("deviceKeyHash");
DROP INDEX "TrustedDevice_deviceKey_key";
ALTER TABLE "TrustedDevice" DROP COLUMN "deviceKey";

ALTER TABLE "DeviceChallenge" ADD COLUMN "ceremonyIdHash" TEXT;
UPDATE "DeviceChallenge"
SET "ceremonyIdHash" = encode(digest("ceremonyId", 'sha256'), 'hex');
ALTER TABLE "DeviceChallenge" ALTER COLUMN "ceremonyIdHash" SET NOT NULL;
CREATE UNIQUE INDEX "DeviceChallenge_ceremonyIdHash_key" ON "DeviceChallenge"("ceremonyIdHash");
DROP INDEX "DeviceChallenge_ceremonyId_key";
ALTER TABLE "DeviceChallenge" RENAME COLUMN "ceremonyId" TO "ceremonyIdCiphertext";

UPDATE "EmailOutboxMessage"
SET "idempotencyKey" = 'admin-elevation:' || encode(digest(substring("idempotencyKey" FROM char_length('admin-elevation:') + 1), 'sha256'), 'hex')
WHERE "idempotencyKey" LIKE 'admin-elevation:%';

UPDATE "EmailOutboxMessage"
SET "idempotencyKey" = 'admin-credential-email-recovered:' || encode(digest(substring("idempotencyKey" FROM char_length('admin-credential-email-recovered:') + 1), 'sha256'), 'hex')
WHERE "idempotencyKey" LIKE 'admin-credential-email-recovered:%';

UPDATE "EmailOutboxMessage"
SET "idempotencyKey" = 'security-ceremony:' || encode(digest(substring("idempotencyKey" FROM char_length('security-ceremony:') + 1), 'sha256'), 'hex')
WHERE "idempotencyKey" LIKE 'security-ceremony:%';

UPDATE "EmailOutboxMessage"
SET "idempotencyKey" = 'security-ceremony-email-proof:' || encode(digest(substring("idempotencyKey" FROM char_length('security-ceremony-email-proof:') + 1), 'sha256'), 'hex')
WHERE "idempotencyKey" LIKE 'security-ceremony-email-proof:%';

UPDATE "EmailOutboxMessage"
SET "idempotencyKey" = 'account-recovery-approved:' || encode(digest(substring("idempotencyKey" FROM char_length('account-recovery-approved:') + 1), 'sha256'), 'hex')
WHERE "idempotencyKey" LIKE 'account-recovery-approved:%';

UPDATE "EmailOutboxMessage"
SET "idempotencyKey" = 'recovery-new-mail:' || encode(digest(substring("idempotencyKey" FROM char_length('recovery-new-mail:') + 1), 'sha256'), 'hex')
WHERE "idempotencyKey" LIKE 'recovery-new-mail:%';
