-- Admit task-scoped ADMIN security WebAuthn ceremonies at the database boundary.
-- These ceremonies remain bound to an active ADMIN session and a proof hash.
ALTER TABLE "PasskeyChallenge"
  DROP CONSTRAINT "PasskeyChallenge_ceremony_check";
ALTER TABLE "PasskeyChallenge"
  ADD CONSTRAINT "PasskeyChallenge_ceremony_check"
  CHECK ("ceremony" IN (
    'REGISTRATION', 'AUTHENTICATION', 'RECOVERY', 'ADMIN_SUPER_ELEVATION',
    'ADMIN_SECURITY_ELEVATION'
  ));

ALTER TABLE "PasskeyChallenge"
  DROP CONSTRAINT "PasskeyChallenge_registration_context_check";
ALTER TABLE "PasskeyChallenge"
  ADD CONSTRAINT "PasskeyChallenge_registration_context_check"
  CHECK (
    ("ceremony" = 'REGISTRATION' AND "userId" IS NOT NULL AND "sessionId" IS NOT NULL)
    OR ("ceremony" = 'AUTHENTICATION' AND "sessionId" IS NULL)
    OR ("ceremony" = 'RECOVERY' AND "userId" IS NOT NULL AND "sessionId" IS NULL AND "proofHash" IS NOT NULL)
    OR ("ceremony" = 'ADMIN_SUPER_ELEVATION' AND "userId" IS NOT NULL AND "sessionId" IS NOT NULL AND "proofHash" IS NOT NULL)
    OR ("ceremony" = 'ADMIN_SECURITY_ELEVATION' AND "userId" IS NOT NULL AND "sessionId" IS NOT NULL AND "proofHash" IS NOT NULL)
  );
