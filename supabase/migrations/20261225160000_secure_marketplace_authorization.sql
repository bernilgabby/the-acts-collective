BEGIN;

DO $$
BEGIN
  CREATE TYPE public.app_role AS ENUM ('customer', 'vendor', 'admin');
EXCEPTION
  WHEN duplicate_object THEN NULL;
END;
$$;

DO $$
BEGIN
  CREATE TYPE public.listing_status AS ENUM ('pending', 'approved', 'rejected', 'suspended');
EXCEPTION
  WHEN duplicate_object THEN NULL;
END;
$$;

CREATE TABLE IF NOT EXISTS public.user_roles (
  user_id uuid NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
  role public.app_role NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, role)
);

CREATE TABLE IF NOT EXISTS public.business_listings (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_id uuid NOT NULL DEFAULT auth.uid() REFERENCES auth.users (id) ON DELETE CASCADE,
  name text NOT NULL CHECK (char_length(btrim(name)) BETWEEN 1 AND 120),
  category text NOT NULL CHECK (char_length(btrim(category)) BETWEEN 1 AND 80),
  description text NOT NULL CHECK (char_length(btrim(description)) BETWEEN 1 AND 2000),
  location text CHECK (location IS NULL OR char_length(location) <= 120),
  website text CHECK (
    website IS NULL
    OR (
      char_length(website) <= 500
      AND website ~* '^https?://[^[:space:]]+$'
    )
  ),
  status public.listing_status NOT NULL DEFAULT 'pending',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS business_listings_owner_id_idx
  ON public.business_listings (owner_id);
CREATE INDEX IF NOT EXISTS business_listings_public_status_idx
  ON public.business_listings (status, created_at DESC);

ALTER TABLE public.user_roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.business_listings ENABLE ROW LEVEL SECURITY;

CREATE OR REPLACE FUNCTION public.has_app_role(_role public.app_role)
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

REVOKE ALL ON FUNCTION public.has_app_role(public.app_role) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.has_app_role(public.app_role) TO authenticated, service_role;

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
    AND (SELECT public.has_app_role('vendor'::public.app_role))
  ORDER BY listing.created_at DESC;
$$;

REVOKE ALL ON FUNCTION public.get_my_business_listings() FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.get_my_business_listings() TO authenticated;

CREATE OR REPLACE FUNCTION public.bootstrap_auth_user()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  INSERT INTO public.user_roles (user_id, role)
  VALUES (NEW.id, 'customer')
  ON CONFLICT (user_id, role) DO NOTHING;

  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.bootstrap_auth_user() FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.bootstrap_auth_user() TO supabase_auth_admin;

DROP TRIGGER IF EXISTS on_auth_user_created_assign_customer ON auth.users;
CREATE TRIGGER on_auth_user_created_assign_customer
AFTER INSERT ON auth.users
FOR EACH ROW
EXECUTE FUNCTION public.bootstrap_auth_user();

INSERT INTO public.user_roles (user_id, role)
SELECT id, 'customer'
FROM auth.users
ON CONFLICT (user_id, role) DO NOTHING;

CREATE OR REPLACE FUNCTION public.prepare_business_listing_update()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  NEW.updated_at := now();

  IF (SELECT auth.uid()) = OLD.owner_id
     AND NOT public.has_app_role('admin'::public.app_role) THEN
    NEW.status := 'pending';
  END IF;

  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.prepare_business_listing_update() FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.prepare_business_listing_update() TO authenticated, service_role;

DROP TRIGGER IF EXISTS prepare_business_listing_update ON public.business_listings;
CREATE TRIGGER prepare_business_listing_update
BEFORE UPDATE ON public.business_listings
FOR EACH ROW
EXECUTE FUNCTION public.prepare_business_listing_update();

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
  IF NOT public.has_app_role('admin'::public.app_role) THEN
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
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.moderate_business_listing(uuid, public.listing_status)
  TO authenticated;

GRANT USAGE ON SCHEMA public TO anon, authenticated;
GRANT USAGE ON TYPE public.app_role, public.listing_status TO anon, authenticated, service_role;
REVOKE ALL ON TABLE public.user_roles, public.business_listings
  FROM PUBLIC, anon, authenticated;
GRANT ALL ON TABLE public.user_roles, public.business_listings TO service_role;

GRANT SELECT ON TABLE public.user_roles TO authenticated;
GRANT SELECT (id, name, category, description, location, website, status, created_at)
  ON TABLE public.business_listings TO anon, authenticated;
GRANT INSERT (name, category, description, location, website)
  ON TABLE public.business_listings TO authenticated;
GRANT UPDATE (name, category, description, location, website)
  ON TABLE public.business_listings TO authenticated;
GRANT DELETE ON TABLE public.business_listings TO authenticated;

DROP POLICY IF EXISTS "Users can read their own roles" ON public.user_roles;
CREATE POLICY "Users can read their own roles"
ON public.user_roles
FOR SELECT
TO authenticated
USING ((SELECT auth.uid()) = user_id);

DROP POLICY IF EXISTS "Anyone can read approved listings" ON public.business_listings;
CREATE POLICY "Anyone can read approved listings"
ON public.business_listings
FOR SELECT
TO anon, authenticated
USING (status = 'approved');

DROP POLICY IF EXISTS "Vendors can read their own listings" ON public.business_listings;
CREATE POLICY "Vendors can read their own listings"
ON public.business_listings
FOR SELECT
TO authenticated
USING (
  owner_id = (SELECT auth.uid())
  AND (SELECT public.has_app_role('vendor'::public.app_role))
);

DROP POLICY IF EXISTS "Admins can read all listings" ON public.business_listings;
CREATE POLICY "Admins can read all listings"
ON public.business_listings
FOR SELECT
TO authenticated
USING ((SELECT public.has_app_role('admin'::public.app_role)));

DROP POLICY IF EXISTS "Vendors can create pending listings" ON public.business_listings;
CREATE POLICY "Vendors can create pending listings"
ON public.business_listings
FOR INSERT
TO authenticated
WITH CHECK (
  owner_id = (SELECT auth.uid())
  AND status = 'pending'
  AND (SELECT public.has_app_role('vendor'::public.app_role))
);

DROP POLICY IF EXISTS "Vendors can update their own listings" ON public.business_listings;
CREATE POLICY "Vendors can update their own listings"
ON public.business_listings
FOR UPDATE
TO authenticated
USING (
  owner_id = (SELECT auth.uid())
  AND (SELECT public.has_app_role('vendor'::public.app_role))
)
WITH CHECK (
  owner_id = (SELECT auth.uid())
  AND (SELECT public.has_app_role('vendor'::public.app_role))
);

DROP POLICY IF EXISTS "Admins can update listings" ON public.business_listings;
CREATE POLICY "Admins can update listings"
ON public.business_listings
FOR UPDATE
TO authenticated
USING ((SELECT public.has_app_role('admin'::public.app_role)))
WITH CHECK ((SELECT public.has_app_role('admin'::public.app_role)));

DROP POLICY IF EXISTS "Vendors can delete their own listings" ON public.business_listings;
CREATE POLICY "Vendors can delete their own listings"
ON public.business_listings
FOR DELETE
TO authenticated
USING (
  owner_id = (SELECT auth.uid())
  AND (SELECT public.has_app_role('vendor'::public.app_role))
);

DROP POLICY IF EXISTS "Admins can delete listings" ON public.business_listings;
CREATE POLICY "Admins can delete listings"
ON public.business_listings
FOR DELETE
TO authenticated
USING ((SELECT public.has_app_role('admin'::public.app_role)));

NOTIFY pgrst, 'reload schema';

COMMIT;
