ALTER TABLE "Session"
  ADD COLUMN "deviceIdHash" TEXT;

CREATE INDEX "Session_userId_deviceIdHash_revokedAt_idx"
  ON "Session"("userId", "deviceIdHash", "revokedAt");
