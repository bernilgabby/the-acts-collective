# Supabase authorization setup

## Apply the database migration

1. Open the Supabase project dashboard and choose **SQL Editor**.
2. Open `migrations/20261225160000_secure_marketplace_authorization.sql`, copy its contents, and run it once.
3. Run `migrations/20261225233000_validate_listing_website_length.sql` to add the database-side website length limit. This second migration is safe to rerun.
4. Run `migrations/20261225234000_harden_data_api.sql` to create `app_private.has_app_role(public.app_role)`, hide the authorization helper from the exposed API schema, and secure the role-dependent RPCs and RLS policies. It is safe to rerun.
5. Run `migrations/20261225235000_secure_listing_image_uploads.sql` to create the private image bucket and ownership-aware Storage policies. It depends on the `app_private` schema and helper created in step 4.
6. Run `migrations/20261226012700_validate_listing_website_authority.sql` to enforce valid HTTP(S) website authorities without embedded credentials. It is safe to rerun; it stops with a clear error if existing listing data needs cleanup first.
7. Reload the website. Until the authorization migration has been applied, the directory and role dashboard cannot load.

If the image migration reports that `app_private.has_app_role(public.app_role)` does not exist, step 4 has not completed successfully (or the image migration was run first). Run step 4 after step 2, then retry step 5. The hardening migration does not drop tables or rows; it removes the obsolete `public.has_app_role` helper after replacing its dependent policies and functions.

After applying the migrations, run `verify_marketplace_setup.sql` in the Supabase SQL Editor to check expected functions and grants, RLS policies, triggers, constraints, and the private image bucket. This diagnostic is read-only.

The migration assigns new and existing accounts the `customer` role. This is the regular-user role: customers can read approved listings. Vendors can create, edit, and delete their own listings; edits return to `pending` review. Administrators can review all listings and approve, reject, or suspend them.

The admin dashboard is a client-side panel, so hiding it in the page is only a presentation measure. PostgreSQL RLS controls which listings the account can read or modify, and the moderation RPC checks the admin role on every call. Browser users cannot grant themselves roles; role changes must be made from the trusted Supabase dashboard or another trusted server.

## Promote an account to administrator

Users cannot assign roles to themselves. First, create and confirm the account. In SQL Editor, replace the example email, then run:

```sql
DO $$
DECLARE
  target_email text := 'you@example.com';
  target_user_id uuid;
  matching_users integer;
BEGIN
  SELECT count(*)
  INTO matching_users
  FROM auth.users
  WHERE lower(email) = lower(target_email);

  IF matching_users <> 1 THEN
    RAISE EXCEPTION 'Expected exactly one Auth user for that email; found %.', matching_users;
  END IF;

  SELECT id
  INTO target_user_id
  FROM auth.users
  WHERE lower(email) = lower(target_email);

  INSERT INTO public.user_roles (user_id, role)
  VALUES
    (target_user_id, 'customer'::public.app_role),
    (target_user_id, 'admin'::public.app_role)
  ON CONFLICT (user_id, role) DO NOTHING;
END;
$$;
```

The account keeps its regular `customer` role and also gains admin access. To verify:

```sql
SELECT u.email, r.role
FROM auth.users AS u
JOIN public.user_roles AS r ON r.user_id = u.id
WHERE lower(u.email) = lower('you@example.com')
ORDER BY r.role;
```

## Set an account to regular-user access

Replace the example email and run this only when you intend to remove that specific user's vendor and admin permissions:

```sql
DO $$
DECLARE
  target_email text := 'user@example.com';
  target_user_id uuid;
  matching_users integer;
BEGIN
  SELECT count(*)
  INTO matching_users
  FROM auth.users
  WHERE lower(email) = lower(target_email);

  IF matching_users <> 1 THEN
    RAISE EXCEPTION 'Expected exactly one Auth user for that email; found %.', matching_users;
  END IF;

  SELECT id
  INTO target_user_id
  FROM auth.users
  WHERE lower(email) = lower(target_email);

  INSERT INTO public.user_roles (user_id, role)
  VALUES (target_user_id, 'customer'::public.app_role)
  ON CONFLICT (user_id, role) DO NOTHING;

  DELETE FROM public.user_roles
  WHERE user_id = target_user_id
    AND role IN ('vendor'::public.app_role, 'admin'::public.app_role);
END;
$$;
```

To grant vendor tools instead, use `vendor` in place of `admin` in the promotion SQL. Run role changes only from the trusted Supabase dashboard or a trusted server. Never put a service-role or secret key in website code.

## Auth settings and deployment

- Enable email/password under **Authentication → Providers → Email** and keep email confirmation required.
- Set Supabase's minimum password length to at least 8 characters. The page also caps new passwords at 128 characters, but client-side checks can be bypassed, so enforce the minimum in Supabase too.
- Keep Supabase's built-in Auth rate limits enabled; review and adjust them under **Authentication → Rate Limits** for the project's expected traffic. If you enable CAPTCHA there, also integrate the selected provider's widget and token into the signup flow.
- Under **Authentication → URL Configuration**, set **Site URL** to the deployed website origin. Add the exact local development URL (`http://127.0.0.1:8765/`) and deployed HTTPS page URL under **Redirect URLs**. Add `http://localhost:8765/` too if you use that host. Signup confirmation and password recovery both return to the current page URL, which must be allowlisted.
- Deploy and use the site over HTTPS. Browser authentication uses Supabase's PKCE flow; the publishable key in the static page is not a secret.
- The Supabase browser SDK is self-hosted at `vendor/supabase-js-2.121.0.js`, pinned to an exact release and protected by an SRI hash. When upgrading it, verify the package integrity, update the versioned file, and update the matching `integrity` value in `index.html`.
- Never put a Supabase service-role/secret key, database password, OAuth client secret, or other private credential in `index.html`, JavaScript, CSS, or any file published from `dist/`. Static-site build variables are not private if they are inserted into browser assets. Keep server-only credentials in a trusted backend or Netlify Function environment and never return them to the browser.
- `netlify.toml` adds a restrictive Content Security Policy and security headers. The CSP allows only the site, the configured Supabase project, Formspree, Google Fonts, and Unsplash assets. Its `script-src` hash is for the inline application script; if that script changes, recalculate and update the hash or the browser will block it.
- The sign-in panel includes password recovery. Its email uses the current page as the redirect target; users choose a new 8-to-128-character password after following the recovery link.
- For Netlify, deploy this folder with the included `netlify.toml`. Its build publishes only `index.html`, `styles.css`, and the pinned browser SDK under `vendor/`, leaving SQL migrations and other source files out of the public site. After the first deploy, open **Domain management → HTTPS**, wait for the certificate, then enable **Force HTTPS**. Copy the assigned `https://<site-name>.netlify.app/` URL into **Site URL** and **Redirect URLs** above.
- This folder is not a Git repository, so use the Netlify CLI from PowerShell at the project root: run `npx netlify-cli login`, then `npx netlify-cli deploy --remote --prod`. Follow the prompts to create and link your Netlify site. The remote Linux build runs the command in `netlify.toml` and publishes the production files from `dist/`.
- In **Integrations → Data API**, keep only intended schemas exposed (currently `public`) and turn off automatic exposure of new tables. `app_private` must not be added to the exposed schemas. The hardening migration also revokes default API privileges for new objects created by `postgres`.
- Business photos use a private Storage bucket, signed URLs, a 5 MB per-file limit, and JPEG/PNG/WebP allowlisting. Storage RLS restricts upload/delete to a vendor's own listing and image reads to approved listings, that vendor, or an administrator.
- The waitlist form posts to Formspree, so configure its spam protection and allowed domains in Formspree. Marketplace listing ownership and permissions are enforced with PostgreSQL grants and RLS; input limits and website format are checked by PostgreSQL constraints, not only in the browser.
