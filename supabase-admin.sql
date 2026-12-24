-- Run AFTER supabase-security.sql. Adds the data the Admin screen needs.
-- 1) A profiles table so the admin can see each user's email (the app cannot read auth.users).
create table if not exists public.profiles (
  user_id uuid primary key references auth.users(id) on delete cascade,
  email text,
  created_at timestamptz default now()
);
alter table public.profiles enable row level security;
do $$ declare r record; begin
  for r in select policyname from pg_policies where schemaname='public' and tablename='profiles' loop
    execute format('drop policy %I on public.profiles', r.policyname);
  end loop;
end $$;
create policy "profiles_select_own" on public.profiles for select to authenticated
  using (user_id = (select auth.uid()));
create policy "profiles_admin_read_all" on public.profiles for select to authenticated
  using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');
revoke all on public.profiles from anon;
grant select on public.profiles to authenticated;

-- 2) Fill it automatically for every new user, and for the users you already have.
create or replace function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  insert into public.profiles (user_id, email) values (new.id, new.email) on conflict do nothing;
  return new;
end $$;
revoke execute on function public.handle_new_user() from public, anon, authenticated;
drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users
  for each row execute function public.handle_new_user();
insert into public.profiles (user_id, email) select id, email from auth.users on conflict do nothing;

-- 3) Let an admin READ every user's CRM data (read-only; nobody can write other users' rows).
drop policy if exists "crm_admin_read_all" on public.crm_data;
create policy "crm_admin_read_all" on public.crm_data for select to authenticated
  using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');

-- 4) Make ONE account the admin (change the email, run, then sign out and in again):
-- update auth.users
--    set raw_app_meta_data = coalesce(raw_app_meta_data, '{}'::jsonb) || '{"role":"admin"}'::jsonb
--  where email = 'admin@example.com';
