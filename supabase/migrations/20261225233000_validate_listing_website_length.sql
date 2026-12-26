BEGIN;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conrelid = 'public.business_listings'::regclass
      AND conname = 'business_listings_website_length_check'
  ) THEN
    ALTER TABLE public.business_listings
      ADD CONSTRAINT business_listings_website_length_check
      CHECK (website IS NULL OR char_length(website) <= 500)
      NOT VALID;
  END IF;
END;
$$;

ALTER TABLE public.business_listings
  VALIDATE CONSTRAINT business_listings_website_length_check;

COMMIT;
