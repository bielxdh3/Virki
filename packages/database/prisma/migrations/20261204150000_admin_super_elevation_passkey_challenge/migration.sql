-- Admit the ADMIN super elevation WebAuthn ceremony at the database boundary.
-- It is always bound to the ADMIN, the live session and a proof hash of the
-- separate administrative credential. Existing ceremonies keep their rules.
ALTER TABLE "PasskeyChallenge"
  DROP CONSTRAINT "PasskeyChallenge_ceremony_check";
ALTER TABLE "PasskeyChallenge"
  ADD CONSTRAINT "PasskeyChallenge_ceremony_check"
  CHECK ("ceremony" IN ('REGISTRATION', 'AUTHENTICATION', 'RECOVERY', 'ADMIN_SUPER_ELEVATION'));

ALTER TABLE "PasskeyChallenge"
  DROP CONSTRAINT "PasskeyChallenge_registration_context_check";
ALTER TABLE "PasskeyChallenge"
  ADD CONSTRAINT "PasskeyChallenge_registration_context_check"
  CHECK (
    ("ceremony" = 'REGISTRATION' AND "userId" IS NOT NULL AND "sessionId" IS NOT NULL)
    OR ("ceremony" = 'AUTHENTICATION' AND "sessionId" IS NULL)
    OR ("ceremony" = 'RECOVERY' AND "userId" IS NOT NULL AND "sessionId" IS NULL AND "proofHash" IS NOT NULL)
    OR ("ceremony" = 'ADMIN_SUPER_ELEVATION' AND "userId" IS NOT NULL AND "sessionId" IS NOT NULL AND "proofHash" IS NOT NULL)
  );
