-- Read-only catalog check. Run in the Supabase SQL Editor after the migrations.
WITH function_specs(signature, authenticated_exec, anon_exec) AS (
  VALUES
    ('app_private.has_app_role(public.app_role)', true, false),
    ('app_private.can_manage_listing_image(text)', true, false),
    ('app_private.can_read_listing_image(text)', true, true),
    ('public.get_my_business_listings()', true, false),
    ('public.moderate_business_listing(uuid, public.listing_status)', true, false),
    ('public.bootstrap_auth_user()', false, false),
    ('public.prepare_business_listing_update()', false, false)
),
resolved_functions AS (
  SELECT
    signature,
    authenticated_exec,
    anon_exec,
    to_regprocedure(signature) AS routine
  FROM function_specs
),
checks AS (
  SELECT
    'function'::text AS object_type,
    f.signature AS object_name,
    CASE
      WHEN f.routine IS NULL THEN 'MISSING'
      WHEN NOT coalesce(p.prosecdef, false) THEN 'NOT SECURITY DEFINER'
      WHEN has_function_privilege('authenticated'::name, f.routine::oid, 'EXECUTE'::text)
             IS DISTINCT FROM f.authenticated_exec
        OR has_function_privilege('anon'::name, f.routine::oid, 'EXECUTE'::text)
             IS DISTINCT FROM f.anon_exec
        THEN 'GRANT MISMATCH'
      ELSE 'OK'
    END AS status
  FROM resolved_functions AS f
  LEFT JOIN pg_proc AS p ON p.oid = f.routine::oid

  UNION ALL

  SELECT
    'function',
    'public.has_app_role(public.app_role)',
    CASE
      WHEN to_regprocedure('public.has_app_role(public.app_role)') IS NULL
        THEN 'OK (not exposed)'
      ELSE 'UNEXPECTEDLY PRESENT'
    END

  UNION ALL

  SELECT
    'schema privilege',
    'app_private USAGE for anon and authenticated',
    CASE
      WHEN NOT EXISTS (
        SELECT 1 FROM pg_namespace WHERE nspname = 'app_private'
      ) THEN 'MISSING SCHEMA'
      WHEN has_schema_privilege('anon'::name, 'app_private'::text, 'USAGE'::text)
        AND has_schema_privilege('authenticated'::name, 'app_private'::text, 'USAGE'::text)
        THEN 'OK'
      ELSE 'GRANT MISMATCH'
    END

  UNION ALL

  SELECT
    'table',
    expected.table_name || ' RLS',
    CASE
      WHEN EXISTS (
        SELECT 1
        FROM pg_class AS c
        WHERE c.oid = to_regclass(expected.table_name)
          AND c.relrowsecurity
      ) THEN 'OK'
      ELSE 'MISSING TABLE OR RLS'
    END
  FROM (VALUES
    ('public.user_roles'),
    ('public.business_listings'),
    ('storage.objects')
  ) AS expected(table_name)

  UNION ALL

  SELECT
    'column',
    'public.business_listings.image_path',
    CASE
      WHEN EXISTS (
        SELECT 1
        FROM information_schema.columns
        WHERE table_schema = 'public'
          AND table_name = 'business_listings'
          AND column_name = 'image_path'
      ) THEN 'OK'
      ELSE 'MISSING'
    END

  UNION ALL

  SELECT
    'constraint',
    expected.constraint_name,
    CASE
      WHEN EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conrelid = to_regclass('public.business_listings')
          AND conname = expected.constraint_name
      ) THEN 'OK'
      ELSE 'MISSING'
    END
  FROM (VALUES
    ('business_listings_image_path_check'),
    ('business_listings_website_length_check'),
    ('business_listings_website_format_check')
  ) AS expected(constraint_name)

  UNION ALL

  SELECT
    'policy',
    format('%I.%I / %s', expected.schema_name, expected.table_name, expected.policy_name),
    CASE
      WHEN EXISTS (
        SELECT 1
        FROM pg_policies AS policy
        WHERE policy.schemaname = expected.schema_name
          AND policy.tablename = expected.table_name
          AND policy.policyname = expected.policy_name
      ) THEN 'OK'
      ELSE 'MISSING'
    END
  FROM (VALUES
    ('public', 'user_roles', 'Users can read their own roles'),
    ('public', 'business_listings', 'Anyone can read approved listings'),
    ('public', 'business_listings', 'Vendors can read their own listings'),
    ('public', 'business_listings', 'Admins can read all listings'),
    ('public', 'business_listings', 'Vendors can create pending listings'),
    ('public', 'business_listings', 'Vendors can update their own listings'),
    ('public', 'business_listings', 'Admins can update listings'),
    ('public', 'business_listings', 'Vendors can delete their own listings'),
    ('public', 'business_listings', 'Admins can delete listings'),
    ('storage', 'objects', 'Approved and owned listing images can be read'),
    ('storage', 'objects', 'Vendors can upload images for their listings'),
    ('storage', 'objects', 'Vendors can delete images for their listings')
  ) AS expected(schema_name, table_name, policy_name)

  UNION ALL

  SELECT
    'trigger',
    expected.table_name || ' / ' || expected.trigger_name,
    CASE
      WHEN EXISTS (
        SELECT 1
        FROM pg_trigger AS trigger_info
        WHERE trigger_info.tgrelid = to_regclass(expected.table_name)
          AND trigger_info.tgname = expected.trigger_name
          AND NOT trigger_info.tgisinternal
      ) THEN 'OK'
      ELSE 'MISSING'
    END
  FROM (VALUES
    ('auth.users', 'on_auth_user_created_assign_customer'),
    ('public.business_listings', 'prepare_business_listing_update')
  ) AS expected(table_name, trigger_name)

  UNION ALL

  SELECT
    'storage bucket',
    'business-listing-images (private, 5 MB, JPEG/PNG/WebP)',
    CASE
      WHEN EXISTS (
        SELECT 1
        FROM storage.buckets
        WHERE id = 'business-listing-images'
          AND public = false
          AND file_size_limit = 5242880
          AND allowed_mime_types = ARRAY['image/jpeg', 'image/png', 'image/webp']::text[]
      ) THEN 'OK'
      ELSE 'MISSING OR MISCONFIGURED'
    END
)
SELECT object_type, object_name, status
FROM checks
ORDER BY object_type, object_name;
