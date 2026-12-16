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
