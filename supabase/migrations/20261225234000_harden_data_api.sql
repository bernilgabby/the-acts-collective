BEGIN;

CREATE SCHEMA IF NOT EXISTS app_private AUTHORIZATION postgres;
ALTER SCHEMA app_private OWNER TO postgres;
REVOKE ALL ON SCHEMA app_private FROM PUBLIC, anon, authenticated, service_role;
GRANT USAGE ON SCHEMA app_private TO authenticated;

ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
  REVOKE ALL ON TABLES FROM anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
  REVOKE ALL ON SEQUENCES FROM anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
  REVOKE ALL ON FUNCTIONS FROM anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

CREATE OR REPLACE FUNCTION app_private.has_app_role(_role public.app_role)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.user_roles
    WHERE user_id = (SELECT auth.uid())
      AND role = _role
  );
$$;

REVOKE ALL ON FUNCTION app_private.has_app_role(public.app_role)
  FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION app_private.has_app_role(public.app_role) TO authenticated;

CREATE OR REPLACE FUNCTION public.get_my_business_listings()
RETURNS TABLE (
  id uuid,
  name text,
  category text,
  description text,
  location text,
  website text,
  status public.listing_status,
  created_at timestamptz
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT
    listing.id,
    listing.name,
    listing.category,
    listing.description,
    listing.location,
    listing.website,
    listing.status,
    listing.created_at
  FROM public.business_listings AS listing
  WHERE listing.owner_id = (SELECT auth.uid())
    AND (SELECT app_private.has_app_role('vendor'::public.app_role))
  ORDER BY listing.created_at DESC;
$$;

REVOKE ALL ON FUNCTION public.get_my_business_listings()
  FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.get_my_business_listings() TO authenticated;

CREATE OR REPLACE FUNCTION public.prepare_business_listing_update()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  NEW.updated_at := now();

  IF (SELECT auth.uid()) = OLD.owner_id
     AND NOT app_private.has_app_role('admin'::public.app_role) THEN
    NEW.status := 'pending';
  END IF;

  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.prepare_business_listing_update()
  FROM PUBLIC, anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION public.moderate_business_listing(
  _listing_id uuid,
  _status public.listing_status
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  IF NOT app_private.has_app_role('admin'::public.app_role) THEN
    RAISE EXCEPTION 'Admin role required' USING ERRCODE = '42501';
  END IF;

  UPDATE public.business_listings
  SET status = _status
  WHERE id = _listing_id;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Listing not found' USING ERRCODE = 'P0002';
  END IF;
END;
$$;

REVOKE ALL ON FUNCTION public.moderate_business_listing(uuid, public.listing_status)
  FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.moderate_business_listing(uuid, public.listing_status)
  TO authenticated;

DROP POLICY IF EXISTS "Vendors can read their own listings" ON public.business_listings;
CREATE POLICY "Vendors can read their own listings"
ON public.business_listings
FOR SELECT
TO authenticated
USING (
  owner_id = (SELECT auth.uid())
  AND (SELECT app_private.has_app_role('vendor'::public.app_role))
);

DROP POLICY IF EXISTS "Admins can read all listings" ON public.business_listings;
CREATE POLICY "Admins can read all listings"
ON public.business_listings
FOR SELECT
TO authenticated
USING ((SELECT app_private.has_app_role('admin'::public.app_role)));

DROP POLICY IF EXISTS "Vendors can create pending listings" ON public.business_listings;
CREATE POLICY "Vendors can create pending listings"
ON public.business_listings
FOR INSERT
TO authenticated
WITH CHECK (
  owner_id = (SELECT auth.uid())
  AND status = 'pending'
  AND (SELECT app_private.has_app_role('vendor'::public.app_role))
);

DROP POLICY IF EXISTS "Vendors can update their own listings" ON public.business_listings;
CREATE POLICY "Vendors can update their own listings"
ON public.business_listings
FOR UPDATE
TO authenticated
USING (
  owner_id = (SELECT auth.uid())
  AND (SELECT app_private.has_app_role('vendor'::public.app_role))
)
WITH CHECK (
  owner_id = (SELECT auth.uid())
  AND (SELECT app_private.has_app_role('vendor'::public.app_role))
);

DROP POLICY IF EXISTS "Admins can update listings" ON public.business_listings;
CREATE POLICY "Admins can update listings"
ON public.business_listings
FOR UPDATE
TO authenticated
USING ((SELECT app_private.has_app_role('admin'::public.app_role)))
WITH CHECK ((SELECT app_private.has_app_role('admin'::public.app_role)));

DROP POLICY IF EXISTS "Vendors can delete their own listings" ON public.business_listings;
CREATE POLICY "Vendors can delete their own listings"
ON public.business_listings
FOR DELETE
TO authenticated
USING (
  owner_id = (SELECT auth.uid())
  AND (SELECT app_private.has_app_role('vendor'::public.app_role))
);

DROP POLICY IF EXISTS "Admins can delete listings" ON public.business_listings;
CREATE POLICY "Admins can delete listings"
ON public.business_listings
FOR DELETE
TO authenticated
USING ((SELECT app_private.has_app_role('admin'::public.app_role)));

DROP FUNCTION IF EXISTS public.has_app_role(public.app_role);

NOTIFY pgrst, 'reload schema';

COMMIT;
