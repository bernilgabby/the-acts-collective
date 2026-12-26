BEGIN;

DO $$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM public.business_listings
    WHERE website IS NOT NULL
      AND website !~* '^https?://[^[:space:]/?#@]+([/?#][^[:space:]]*)?$'
  ) THEN
    RAISE EXCEPTION
      'Existing listing websites contain invalid or credential-bearing URLs. Clean them up before applying this migration.';
  END IF;
END;
$$;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conrelid = 'public.business_listings'::regclass
      AND conname = 'business_listings_website_format_check'
  ) THEN
    ALTER TABLE public.business_listings
      ADD CONSTRAINT business_listings_website_format_check
      CHECK (
        website IS NULL
        OR website ~* '^https?://[^[:space:]/?#@]+([/?#][^[:space:]]*)?$'
      )
      NOT VALID;
  END IF;
END;
$$;

ALTER TABLE public.business_listings
  VALIDATE CONSTRAINT business_listings_website_format_check;

COMMIT;
