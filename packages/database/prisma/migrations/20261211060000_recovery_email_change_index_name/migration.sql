-- PostgreSQL truncates identifiers at 63 bytes. The pairwise migration may
-- already have renamed this index, so only rename it when the truncated name
-- remains and fail if neither expected name exists.
DO $$
BEGIN
  IF to_regclass('"RecoveryEmailChange_userId_holdUntil_cancelledAt_finalizedAt_id"') IS NOT NULL THEN
    ALTER INDEX "RecoveryEmailChange_userId_holdUntil_cancelledAt_finalizedAt_id"
      RENAME TO "RecoveryEmailChange_userId_holdUntil_cancelledAt_finalizedA_idx";
  ELSIF to_regclass('"RecoveryEmailChange_userId_holdUntil_cancelledAt_finalizedA_idx"') IS NULL THEN
    RAISE EXCEPTION 'Expected recovery email hold index was not found';
  END IF;
END $$;
