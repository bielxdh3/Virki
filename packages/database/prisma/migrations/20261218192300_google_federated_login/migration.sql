CREATE TYPE "GoogleOidcAttemptIntent" AS ENUM ('LOGIN', 'LINK');

ALTER TABLE "DeviceChallenge"
ADD COLUMN "primaryAuthenticationMethod" TEXT NOT NULL DEFAULT 'pwd';

CREATE TABLE "FederatedIdentity" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "issuer" TEXT NOT NULL,
    "subjectHash" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "FederatedIdentity_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "FederatedIdentity_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE
);

CREATE TABLE "GoogleOidcAttempt" (
    "id" TEXT NOT NULL,
    "stateHash" TEXT NOT NULL,
    "nonceHash" TEXT NOT NULL,
    "codeVerifierHash" TEXT NOT NULL,
    "intent" "GoogleOidcAttemptIntent" NOT NULL,
    "userId" TEXT,
    "sessionId" TEXT,
    "returnTo" TEXT NOT NULL,
    "reauth" BOOLEAN NOT NULL DEFAULT false,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "consumedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "GoogleOidcAttempt_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "GoogleOidcAttempt_intent_context_check" CHECK (
      ("intent" = 'LOGIN' AND "userId" IS NULL AND "sessionId" IS NULL)
      OR ("intent" = 'LINK' AND "userId" IS NOT NULL AND "sessionId" IS NOT NULL)
    ),
    CONSTRAINT "GoogleOidcAttempt_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "GoogleOidcAttempt_sessionId_fkey" FOREIGN KEY ("sessionId") REFERENCES "Session"("id") ON DELETE CASCADE ON UPDATE CASCADE
);

CREATE UNIQUE INDEX "FederatedIdentity_issuer_subjectHash_key" ON "FederatedIdentity"("issuer", "subjectHash");
CREATE UNIQUE INDEX "FederatedIdentity_userId_issuer_key" ON "FederatedIdentity"("userId", "issuer");
CREATE INDEX "FederatedIdentity_userId_idx" ON "FederatedIdentity"("userId");
CREATE UNIQUE INDEX "GoogleOidcAttempt_stateHash_key" ON "GoogleOidcAttempt"("stateHash");
CREATE INDEX "GoogleOidcAttempt_expiresAt_idx" ON "GoogleOidcAttempt"("expiresAt");
CREATE INDEX "GoogleOidcAttempt_sessionId_consumedAt_idx" ON "GoogleOidcAttempt"("sessionId", "consumedAt");
CREATE INDEX "GoogleOidcAttempt_userId_consumedAt_idx" ON "GoogleOidcAttempt"("userId", "consumedAt");

GRANT USAGE ON TYPE public."GoogleOidcAttemptIntent" TO virki_hub;
GRANT SELECT, INSERT ON TABLE public."FederatedIdentity" TO virki_hub;
REVOKE UPDATE, DELETE ON TABLE public."FederatedIdentity" FROM virki_hub;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public."GoogleOidcAttempt" TO virki_hub;
GRANT SELECT ("expiresAt"), DELETE ON TABLE public."GoogleOidcAttempt" TO virki_issuer;
