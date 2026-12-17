DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'virki_hub')
     OR NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'virki_issuer')
     OR NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'virki_session_cleanup') THEN
    RAISE EXCEPTION 'Dedicated service database roles must be provisioned before migrations.';
  END IF;
END
$$;

REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM virki_hub, virki_issuer, virki_session_cleanup;
REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM virki_hub, virki_issuer, virki_session_cleanup;

DO $$
DECLARE
  routine record;
BEGIN
  FOR routine IN
    SELECT namespace.nspname AS schema_name, proc.proname AS routine_name,
      pg_get_function_identity_arguments(proc.oid) AS identity_arguments
    FROM pg_proc AS proc
    JOIN pg_namespace AS namespace ON namespace.oid = proc.pronamespace
    WHERE namespace.nspname = 'public'
      AND proc.proowner = (SELECT oid FROM pg_roles WHERE rolname = current_user)
  LOOP
    EXECUTE format(
      'REVOKE ALL PRIVILEGES ON ROUTINE %I.%I(%s) FROM virki_hub, virki_issuer, virki_session_cleanup',
      routine.schema_name, routine.routine_name, routine.identity_arguments
    );
  END LOOP;
END
$$;

DO $$
BEGIN
  IF to_regnamespace('virki_security') IS NOT NULL THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON SCHEMA virki_security FROM virki_hub, virki_issuer, virki_session_cleanup';
  END IF;
END
$$;

DO $$
DECLARE
  item record;
BEGIN
  FOR item IN
    SELECT namespace.nspname AS schema_name, relation.relname AS relation_name, attribute.attname AS column_name
    FROM pg_class AS relation
    JOIN pg_namespace AS namespace ON namespace.oid = relation.relnamespace
    JOIN pg_attribute AS attribute ON attribute.attrelid = relation.oid
    WHERE namespace.nspname = 'public'
      AND relation.relkind IN ('r', 'p', 'v', 'm', 'f')
      AND attribute.attnum > 0 AND NOT attribute.attisdropped
  LOOP
    EXECUTE format(
      'REVOKE ALL PRIVILEGES (%I) ON TABLE %I.%I FROM virki_hub, virki_issuer, virki_session_cleanup',
      item.column_name, item.schema_name, item.relation_name
    );
  END LOOP;
  FOR item IN
    SELECT t.typname
    FROM pg_type AS t
    JOIN pg_namespace AS n ON n.oid = t.typnamespace
    WHERE n.nspname = 'public' AND t.typtype IN ('d', 'e', 'm', 'r')
      AND NOT EXISTS (
        SELECT 1 FROM pg_depend AS dependency
        WHERE dependency.classid = 'pg_type'::regclass
          AND dependency.objid = t.oid
          AND dependency.refclassid = 'pg_extension'::regclass
          AND dependency.deptype = 'e'
      )
  LOOP
    EXECUTE format('REVOKE ALL PRIVILEGES ON TYPE public.%I FROM virki_hub, virki_issuer, virki_session_cleanup', item.typname);
  END LOOP;
END
$$;

ALTER DEFAULT PRIVILEGES FOR ROLE virki_migrator
  REVOKE ALL PRIVILEGES ON TABLES FROM virki_hub, virki_issuer, virki_session_cleanup;
ALTER DEFAULT PRIVILEGES FOR ROLE virki_migrator IN SCHEMA public
  REVOKE ALL PRIVILEGES ON TABLES FROM virki_hub, virki_issuer, virki_session_cleanup;
ALTER DEFAULT PRIVILEGES FOR ROLE virki_migrator
  REVOKE ALL PRIVILEGES ON SEQUENCES FROM virki_hub, virki_issuer, virki_session_cleanup;
ALTER DEFAULT PRIVILEGES FOR ROLE virki_migrator IN SCHEMA public
  REVOKE ALL PRIVILEGES ON SEQUENCES FROM virki_hub, virki_issuer, virki_session_cleanup;
ALTER DEFAULT PRIVILEGES FOR ROLE virki_migrator
  REVOKE ALL PRIVILEGES ON ROUTINES FROM virki_hub, virki_issuer, virki_session_cleanup;
ALTER DEFAULT PRIVILEGES FOR ROLE virki_migrator IN SCHEMA public
  REVOKE ALL PRIVILEGES ON ROUTINES FROM virki_hub, virki_issuer, virki_session_cleanup;
ALTER DEFAULT PRIVILEGES FOR ROLE virki_migrator
  REVOKE USAGE ON TYPES FROM virki_hub, virki_issuer, virki_session_cleanup;
ALTER DEFAULT PRIVILEGES FOR ROLE virki_migrator IN SCHEMA public
  REVOKE USAGE ON TYPES FROM virki_hub, virki_issuer, virki_session_cleanup;
ALTER DEFAULT PRIVILEGES FOR ROLE virki_migrator IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE ON TABLES TO virki_hub;
ALTER DEFAULT PRIVILEGES FOR ROLE virki_migrator IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO virki_hub;
ALTER DEFAULT PRIVILEGES FOR ROLE virki_migrator IN SCHEMA public
  GRANT USAGE ON TYPES TO virki_hub;

GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO virki_hub;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO virki_hub;
GRANT SELECT ON TABLE public."User", public."Session", public."UserProjectGrant", public."ProjectConnection",
  public."LoginRateLimit", public."OidcArtifact", public."OidcPairwiseSubject", public."PasskeyChallenge",
  public."DeviceChallenge", public."AccountRecoveryRequest", public."RecoveryEmailRebind", public."TrustedDevice",
  public."SecurityElevation" TO virki_issuer;
GRANT INSERT, UPDATE ON TABLE public."LoginRateLimit", public."OidcArtifact", public."OidcPairwiseSubject" TO virki_issuer;
GRANT DELETE ON TABLE public."LoginRateLimit", public."OidcArtifact", public."PasskeyChallenge",
  public."DeviceChallenge", public."AccountRecoveryRequest", public."RecoveryEmailRebind", public."TrustedDevice",
  public."SecurityElevation" TO virki_issuer;
GRANT UPDATE ON TABLE public."SecurityElevation" TO virki_issuer;
GRANT SELECT, DELETE ON TABLE public."Session", public."LoginRateLimit" TO virki_session_cleanup;

DO $$
DECLARE
  item record;
  table_name text;
BEGIN
  FOREACH table_name IN ARRAY ARRAY[
    'AccountRecoveryRequest', 'AdministrativeRecoveryCode', 'DeviceChallenge', 'LoginRateLimit', 'OidcArtifact',
    'PasskeyChallenge', 'ProjectConnection', 'RecoveryCode', 'RecoveryEmailRebind', 'SecurityElevation', 'Session', 'TrustedDevice'
  ] LOOP
    EXECUTE format('GRANT DELETE ON TABLE public.%I TO virki_hub', table_name);
  END LOOP;
  IF to_regclass('public."AuditLog"') IS NOT NULL THEN
    EXECUTE 'REVOKE UPDATE, DELETE ON TABLE public."AuditLog" FROM virki_hub, virki_issuer, virki_session_cleanup';
    EXECUTE 'REVOKE INSERT ON TABLE public."AuditLog" FROM virki_hub, virki_issuer, virki_session_cleanup';
    EXECUTE 'REVOKE INSERT ("createdAt") ON TABLE public."AuditLog" FROM virki_hub, virki_issuer, virki_session_cleanup';
    EXECUTE 'GRANT INSERT ("id", "eventType", "actorUserId", "actorEmailHash", "result", "resource", "message", "metadata", "schemaVersion", "category", "severity", "action", "reason", "actorRef", "actorRole", "targetRef", "sessionRef", "deviceRef", "requestId", "service", "route", "method", "networkProvenance", "beforeState", "afterState") ON TABLE public."AuditLog" TO virki_hub, virki_issuer, virki_session_cleanup';
    EXECUTE 'GRANT INSERT ("createdAt") ON TABLE public."AuditLog" TO virki_hub, virki_issuer, virki_session_cleanup';
    EXECUTE 'GRANT SELECT ("id") ON TABLE public."AuditLog" TO virki_issuer, virki_session_cleanup';
  END IF;
  IF to_regclass('public."SanitizedAuditReference"') IS NOT NULL THEN
    EXECUTE 'REVOKE INSERT, UPDATE, DELETE ON TABLE public."SanitizedAuditReference" FROM virki_hub';
    EXECUTE 'GRANT SELECT ON TABLE public."SanitizedAuditReference" TO virki_hub';
  END IF;
  IF to_regclass('public."_prisma_migrations"') IS NOT NULL THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON TABLE public."_prisma_migrations" FROM virki_hub, virki_issuer, virki_session_cleanup';
  END IF;
  FOR item IN
    SELECT DISTINCT t.typname
    FROM pg_attribute AS attribute
    JOIN pg_class AS relation ON relation.oid = attribute.attrelid
    JOIN pg_namespace AS namespace ON namespace.oid = relation.relnamespace
    JOIN pg_type AS t ON t.oid = attribute.atttypid
    WHERE namespace.nspname = 'public'
      AND relation.relname = ANY(ARRAY[
        'User', 'Session', 'UserProjectGrant', 'ProjectConnection', 'LoginRateLimit', 'OidcArtifact', 'OidcPairwiseSubject',
        'PasskeyChallenge', 'DeviceChallenge', 'AccountRecoveryRequest', 'RecoveryEmailRebind', 'TrustedDevice', 'SecurityElevation', 'AuditLog'
      ])
      AND attribute.attnum > 0 AND NOT attribute.attisdropped AND t.typtype IN ('d', 'e', 'm', 'r')
  LOOP
    EXECUTE format('GRANT USAGE ON TYPE public.%I TO virki_issuer', item.typname);
  END LOOP;
  FOR item IN
    SELECT DISTINCT t.typname
    FROM pg_attribute AS attribute
    JOIN pg_class AS relation ON relation.oid = attribute.attrelid
    JOIN pg_namespace AS namespace ON namespace.oid = relation.relnamespace
    JOIN pg_type AS t ON t.oid = attribute.atttypid
    WHERE namespace.nspname = 'public'
      AND relation.relname = ANY(ARRAY['Session', 'LoginRateLimit', 'AuditLog'])
      AND attribute.attnum > 0 AND NOT attribute.attisdropped AND t.typtype IN ('d', 'e', 'm', 'r')
  LOOP
    EXECUTE format('GRANT USAGE ON TYPE public.%I TO virki_session_cleanup', item.typname);
  END LOOP;
END
$$;

-- The issuer must serialize authorization against connection/grant/account changes,
-- but SELECT FOR UPDATE requires UPDATE on the locked tables. Keep that lock
-- capability behind these two narrowly scoped functions instead of granting
-- UPDATE on ProjectConnection, UserProjectGrant, or User.
CREATE OR REPLACE FUNCTION virki_security.lock_oidc_interaction_connection(requested_client_id text)
RETURNS TABLE (connection_id text)
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
  SELECT connection_record."id"
  FROM public."ProjectConnection" AS connection_record
  WHERE connection_record."clientId" = requested_client_id
    AND connection_record."enabled" IS TRUE
  FOR UPDATE OF connection_record
$function$;
ALTER FUNCTION virki_security.lock_oidc_interaction_connection(text) OWNER TO virki_migrator;

CREATE OR REPLACE FUNCTION virki_security.lock_oidc_authorization(requested_client_id text, requested_account_id text)
RETURNS TABLE (grant_id text, redirect_uris jsonb)
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
  WITH connection_record AS MATERIALIZED (
    SELECT connection."id", connection."redirectUris"
    FROM public."ProjectConnection" AS connection
    WHERE connection."clientId" = requested_client_id
      AND connection."enabled" IS TRUE
    FOR UPDATE OF connection
  )
  SELECT grant_record."id", connection_record."redirectUris"
  FROM public."UserProjectGrant" AS grant_record
  INNER JOIN public."User" AS account_record ON account_record."id" = grant_record."userId"
  INNER JOIN connection_record ON connection_record."id" = grant_record."connectionId"
  WHERE grant_record."userId" = requested_account_id
    AND grant_record."revokedAt" IS NULL
    AND account_record."role" = 'USER'
    AND account_record."isActive" IS TRUE
    AND account_record."accountStatus" = 'ACTIVE'
  FOR UPDATE OF grant_record, account_record
$function$;
ALTER FUNCTION virki_security.lock_oidc_authorization(text, text) OWNER TO virki_migrator;

REVOKE ALL PRIVILEGES ON SCHEMA virki_security FROM PUBLIC, virki_hub, virki_issuer, virki_session_cleanup;
REVOKE ALL ON FUNCTION virki_security.lock_oidc_interaction_connection(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION virki_security.lock_oidc_authorization(text, text) FROM PUBLIC;
DO $$
DECLARE
  role_name text;
BEGIN
  FOR role_name IN
    SELECT rolname FROM pg_roles
    WHERE rolname IN ('virki_runtime', 'virki_runtime_test', 'virki_hub', 'virki_issuer',
      'virki_session_cleanup', 'virki_audit_maintenance')
  LOOP
    EXECUTE format('REVOKE ALL ON FUNCTION virki_security.lock_oidc_interaction_connection(text) FROM %I', role_name);
    EXECUTE format('REVOKE ALL ON FUNCTION virki_security.lock_oidc_authorization(text, text) FROM %I', role_name);
  END LOOP;
END
$$;
GRANT USAGE ON SCHEMA virki_security TO virki_issuer;
GRANT EXECUTE ON FUNCTION virki_security.lock_oidc_interaction_connection(text) TO virki_issuer;
GRANT EXECUTE ON FUNCTION virki_security.lock_oidc_authorization(text, text) TO virki_issuer;
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'virki_runtime_test') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON SCHEMA virki_security FROM virki_runtime_test';
    EXECUTE 'GRANT USAGE ON SCHEMA virki_security TO virki_runtime_test';
    EXECUTE 'GRANT EXECUTE ON FUNCTION virki_security.lock_oidc_interaction_connection(text) TO virki_runtime_test';
    EXECUTE 'GRANT EXECUTE ON FUNCTION virki_security.lock_oidc_authorization(text, text) TO virki_runtime_test';
  END IF;
END
$$;
DO $$
BEGIN
  IF to_regprocedure('virki_security.delete_expired_audit_logs()') IS NOT NULL THEN
    EXECUTE 'REVOKE ALL ON FUNCTION virki_security.delete_expired_audit_logs() FROM virki_issuer';
  END IF;
END
$$;
