# Mohamed Awad – Real Estate CRM

Static single-page CRM (plain HTML + Supabase). No build step.

## Deploy with GitHub Pages
1. Create a new repository on GitHub (e.g. `crm`). Public is fine: the file only contains the Supabase *publishable* key, and your data is protected by the database policies (see below). Never commit a `service_role` / secret key.
2. Upload every file in this folder to the repository root (Add file -> Upload files), then Commit.
3. Repository -> Settings -> Pages -> Build and deployment -> Source: **Deploy from a branch** -> Branch: `main` / `/ (root)` -> Save.
4. After about a minute the site is live at `https://<your-username>.github.io/<repo-name>/`.
5. Supabase -> Authentication -> URL Configuration: set **Site URL** to that address (and add it to Redirect URLs).

## Database security (run once, in this order, in Supabase -> SQL Editor)
1. `supabase-security.sql`: every user can only read/write their own data.
2. `supabase-admin.sql`: profiles table + read-only admin access. Then make your admin account with the commented `update auth.users ...` statement at the bottom of that file.
3. Authentication -> turn OFF "Allow new users to sign up" so nobody can create their own account. Add users from the dashboard.

## Behaviour
- Signs the user out after 5 minutes away from the site and wipes local data.
- Admin link appears only for accounts with `app_metadata.role = admin`.
