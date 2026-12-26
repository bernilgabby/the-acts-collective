BEGIN;

ALTER TABLE public.business_listings
  ADD COLUMN IF NOT EXISTS image_path text;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conrelid = 'public.business_listings'::regclass
      AND conname = 'business_listings_image_path_check'
  ) THEN
    ALTER TABLE public.business_listings
      ADD CONSTRAINT business_listings_image_path_check
      CHECK (
        image_path IS NULL
        OR image_path ~ (
          '^' || owner_id::text || '/' || id::text ||
          '/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}[.](jpg|png|webp)$'
        )
      )
      NOT VALID;
  END IF;
END;
$$;

ALTER TABLE public.business_listings
  VALIDATE CONSTRAINT business_listings_image_path_check;

GRANT SELECT (image_path) ON TABLE public.business_listings TO anon, authenticated;
GRANT UPDATE (image_path) ON TABLE public.business_listings TO authenticated;

INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
VALUES (
  'business-listing-images',
  'business-listing-images',
  false,
  5242880,
  ARRAY['image/jpeg', 'image/png', 'image/webp']
)
ON CONFLICT (id) DO UPDATE
SET name = EXCLUDED.name,
    public = false,
    file_size_limit = EXCLUDED.file_size_limit,
    allowed_mime_types = EXCLUDED.allowed_mime_types;

d uuid;
  path_listing_id uuid;
BEGIN
  IF _path IS NULL
     OR char_length(_path) > 120
     OR _path !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}[.](jpg|png|webp)$' THEN
    RETURN false;
  END IF;

  path_owner_id := split_part(_path, '/', 1)::uuid;
  path_listing_id := split_part(_path, '/', 2)::uuid;

  RETURN path_owner_id = (SELECT auth.uid())
    AND (SELECT app_private.has_app_role('vendor'::public.app_role))
    AND EXISTS (
      SELECT 1
      FROM public.business_listings AS listing
      WHERE listing.id = path_listing_id
        AND listing.owner_id = path_owner_id
    );
END;
$$;
CREATE OR REPLACE FUNCTION app_private.can_manage_listing_image(_path text)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  path_owner_i
CREATE OR REPLACE FUNCTION app_private.can_read_listing_image(_path text)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  path_owner_id uuid;
  path_listing_id uuid;
BEGIN
  IF _path IS NULL
     OR char_length(_path) > 120
     OR _path !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}[.](jpg|png|webp)$' THEN
    RETURN false;
  END IF;

  path_owner_id := split_part(_path, '/', 1)::uuid;
  path_listing_id := split_part(_path, '/', 2)::uuid;

  RETURN EXISTS (
    SELECT 1
    FROM public.business_listings AS listing
    WHERE listing.id = path_listing_id
      AND listing.owner_id = path_owner_id
      AND (
        listing.status = 'approved'
        OR (
          listing.owner_id = (SELECT auth.uid())
          AND (SELECT app_private.has_app_role('vendor'::public.app_role))
        )
        OR (SELECT app_private.has_app_role('admin'::public.app_role))
      )
  );
END;
$$;

REVOKE ALL ON FUNCTION app_private.can_manage_listing_image(text)
  FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION app_private.can_read_listing_image(text)
  FROM PUBLIC, anon, authenticated, service_role;
GRANT USAGE ON SCHEMA app_private TO anon, authenticated;
GRANT EXECUTE ON FUNCTION app_private.can_manage_listing_image(text) TO authenticated;
GRANT EXECUTE ON FUNCTION app_private.can_read_listing_image(text) TO anon, authenticated;

DROP POLICY IF EXISTS "Approved and owned listing images can be read" ON storage.objects;
CREATE POLICY "Approved and owned listing images can be read"
ON storage.objects
FOR SELECT
TO anon, authenticated
USING (
  bucket_id = 'business-listing-images'
  AND (SELECT app_private.can_read_listing_image(name))
);

DROP POLICY IF EXISTS "Vendors can upload images for their listings" ON storage.objects;
CREATE POLICY "Vendors can upload images for their listings"
ON storage.objects
FOR INSERT
TO authenticated
WITH CHECK (
  bucket_id = 'business-listing-images'
  AND (SELECT app_private.can_manage_listing_image(name))
);

DROP POLICY IF EXISTS "Vendors can delete images for their listings" ON storage.objects;
CREATE POLICY "Vendors can delete images for their listings"
ON storage.objects
FOR DELETE
TO authenticated
USING (
  bucket_id = 'business-listing-images'
  AND (SELECT app_private.can_manage_listing_image(name))
);

DROP FUNCTION IF EXISTS public.get_my_business_listings();
CREATE FUNCTION public.get_my_business_listings()
RETURNS TABLE (
  id uuid,
  name text,
  category text,
  description text,
  location text,
  website text,
  status public.listing_status,
  created_at timestamptz,
  image_path text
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
    listing.created_at,
    listing.image_path
  FROM public.business_listings AS listing
  WHERE listing.owner_id = (SELECT auth.uid())
    AND (SELECT app_private.has_app_role('vendor'::public.app_role))
  ORDER BY listing.created_at DESC;
$$;

REVOKE ALL ON FUNCTION public.get_my_business_listings()
  FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.get_my_business_listings() TO authenticated;

NOTIFY pgrst, 'reload schema';

COMMIT;
