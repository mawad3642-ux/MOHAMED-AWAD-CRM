-- =====================================================================
-- Mohamed Awad CRM: admin powers (view all users' leads, edit, reassign)
-- SAFE / ADDITIVE: this script does NOT delete or change any existing
-- rows, users, tables or policies. It only
--   1) adds a "version" column to public.crm_data,
--   2) creates functions whose names start with crm_ ,
--   3) marks ONE account as admin (last statement).
-- Run once in Supabase -> SQL Editor. Then sign out and in again.
-- =====================================================================

alter table public.crm_data add column if not exists version integer not null default 0;

-- Who is admin? Only accounts whose app_metadata has role = admin
-- (app_metadata can NOT be edited by the users themselves).
create or replace function public.crm_is_admin() returns boolean
language sql stable set search_path = '' as $$
  select coalesce((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin', false);
$$;

-- A normal user saving their own data. Refuses to overwrite if the admin
-- changed the row meanwhile (returns -1 so the app reloads instead).
create or replace function public.crm_save_mine(p_clients jsonb, p_meetings jsonb, p_base integer)
returns integer language plpgsql set search_path = '' as $$
declare v integer;
begin
  update public.crm_data
     set clients = p_clients, meetings = p_meetings, version = version + 1, updated_at = now()
   where user_id = (select auth.uid()) and version = p_base
  returning version into v;
  return coalesce(v, -1);
end $$;

-- internal helper: make sure a user has a row
create or replace function public.crm_admin_ensure_row(p_user uuid) returns void
language sql security definer set search_path = '' as $$
  insert into public.crm_data (user_id, clients, meetings, updated_at)
  values (p_user, '[]'::jsonb, '[]'::jsonb, now())
  on conflict (user_id) do nothing;
$$;

-- Admin: every user (even users with no data yet) with their leads and meetings
create or replace function public.crm_admin_overview()
returns table (user_id uuid, email text, clients jsonb, meetings jsonb, version integer, updated_at timestamptz)
language plpgsql security definer set search_path = '' as $$
begin
  if not public.crm_is_admin() then raise exception 'Admins only'; end if;
  return query
    select u.id, u.email::text, coalesce(d.clients, '[]'::jsonb), coalesce(d.meetings, '[]'::jsonb),
           coalesce(d.version, 0), d.updated_at
      from auth.users u
      left join public.crm_data d on d.user_id = u.id
     order by u.email;
end $$;

-- Admin: save one lead inside its owner's list (replace if it exists, else add)
create or replace function public.crm_admin_upsert_lead(p_owner uuid, p_lead jsonb)
returns integer language plpgsql security definer set search_path = '' as $$
declare v_id numeric; v_cl jsonb; v_ver integer;
begin
  if not public.crm_is_admin() then raise exception 'Admins only'; end if;
  v_id := (p_lead ->> 'id')::numeric;
  if v_id is null then raise exception 'Lead id is required'; end if;
  perform public.crm_admin_ensure_row(p_owner);
  select d.clients into v_cl from public.crm_data d where d.user_id = p_owner for update;
  v_cl := coalesce(v_cl, '[]'::jsonb);
  if exists (select 1 from jsonb_array_elements(v_cl) e where (e ->> 'id')::numeric = v_id) then
    select coalesce(jsonb_agg(case when (t.e ->> 'id')::numeric = v_id then p_lead else t.e end order by t.n), '[]'::jsonb)
      into v_cl from jsonb_array_elements(v_cl) with ordinality as t(e, n);
  else
    v_cl := v_cl || jsonb_build_array(p_lead);
  end if;
  update public.crm_data d set clients = v_cl, version = d.version + 1, updated_at = now()
   where d.user_id = p_owner returning d.version into v_ver;
  return v_ver;
end $$;

-- Admin: delete a lead (and its meetings) from its owner
create or replace function public.crm_admin_delete_lead(p_owner uuid, p_lead_id numeric)
returns integer language plpgsql security definer set search_path = '' as $$
declare v_cl jsonb; v_m jsonb; v_ver integer;
begin
  if not public.crm_is_admin() then raise exception 'Admins only'; end if;
  select d.clients, d.meetings into v_cl, v_m from public.crm_data d where d.user_id = p_owner for update;
  select coalesce(jsonb_agg(t.e order by t.n), '[]'::jsonb) into v_cl
    from jsonb_array_elements(coalesce(v_cl, '[]'::jsonb)) with ordinality as t(e, n)
   where (t.e ->> 'id')::numeric <> p_lead_id;
  select coalesce(jsonb_agg(t.m order by t.n), '[]'::jsonb) into v_m
    from jsonb_array_elements(coalesce(v_m, '[]'::jsonb)) with ordinality as t(m, n)
   where (nullif(t.m ->> 'client', '')::numeric) is distinct from p_lead_id;
  update public.crm_data d set clients = v_cl, meetings = v_m, version = d.version + 1, updated_at = now()
   where d.user_id = p_owner returning d.version into v_ver;
  return v_ver;
end $$;

-- Admin: move a lead (with ALL its comments/history and its meetings) to another user
create or replace function public.crm_admin_reassign_lead(p_from uuid, p_to uuid, p_lead_id numeric)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  v_admin text := coalesce(auth.jwt() ->> 'email', 'Admin');
  v_from_email text; v_to_email text;
  v_src_cl jsonb; v_src_m jsonb; v_dst_cl jsonb; v_dst_m jsonb;
  v_lead jsonb; v_new_id numeric; v_moved jsonb; v_keep jsonb; v_note jsonb;
begin
  if not public.crm_is_admin() then raise exception 'Admins only'; end if;
  if p_from = p_to then raise exception 'Choose a different user'; end if;
  perform public.crm_admin_ensure_row(p_from);
  perform public.crm_admin_ensure_row(p_to);
  perform 1 from public.crm_data d where d.user_id in (p_from, p_to) order by d.user_id for update;

  select d.clients, d.meetings into v_src_cl, v_src_m from public.crm_data d where d.user_id = p_from;
  select d.clients, d.meetings into v_dst_cl, v_dst_m from public.crm_data d where d.user_id = p_to;
  select u.email::text into v_from_email from auth.users u where u.id = p_from;
  select u.email::text into v_to_email from auth.users u where u.id = p_to;

  select e into v_lead from jsonb_array_elements(coalesce(v_src_cl, '[]'::jsonb)) e
   where (e ->> 'id')::numeric = p_lead_id limit 1;
  if v_lead is null then raise exception 'Lead not found for the source user'; end if;

  v_new_id := p_lead_id;
  if exists (select 1 from jsonb_array_elements(coalesce(v_dst_cl, '[]'::jsonb)) e where (e ->> 'id')::numeric = p_lead_id) then
    v_new_id := (extract(epoch from clock_timestamp()) * 1000)::bigint;   -- id already used by the new owner
  end if;

  v_note := jsonb_build_object(
    'id', (extract(epoch from clock_timestamp()) * 1000)::bigint,
    't', to_char(now() at time zone 'utc', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
    'type', 'system', 'channel', 'Reassigned', 'by', v_admin,
    'text', 'Reassigned from ' || coalesce(v_from_email, p_from::text) || ' to ' || coalesce(v_to_email, p_to::text) || ' by ' || v_admin);
  v_lead := jsonb_set(v_lead, '{id}', to_jsonb(v_new_id));
  v_lead := jsonb_set(v_lead, '{comments}', coalesce(v_lead -> 'comments', '[]'::jsonb) || jsonb_build_array(v_note), true);

  select coalesce(jsonb_agg(jsonb_set(t.m, '{client}', to_jsonb(v_new_id::text)) order by t.n), '[]'::jsonb) into v_moved
    from jsonb_array_elements(coalesce(v_src_m, '[]'::jsonb)) with ordinality as t(m, n)
   where (nullif(t.m ->> 'client', '')::numeric) = p_lead_id;
  select coalesce(jsonb_agg(t.m order by t.n), '[]'::jsonb) into v_keep
    from jsonb_array_elements(coalesce(v_src_m, '[]'::jsonb)) with ordinality as t(m, n)
   where (nullif(t.m ->> 'client', '')::numeric) is distinct from p_lead_id;

  update public.crm_data d
     set clients = coalesce((select jsonb_agg(t.e order by t.n)
                               from jsonb_array_elements(coalesce(v_src_cl, '[]'::jsonb)) with ordinality as t(e, n)
                              where (t.e ->> 'id')::numeric <> p_lead_id), '[]'::jsonb),
         meetings = v_keep, version = d.version + 1, updated_at = now()
   where d.user_id = p_from;
  update public.crm_data d
     set clients = coalesce(v_dst_cl, '[]'::jsonb) || jsonb_build_array(v_lead),
         meetings = coalesce(v_dst_m, '[]'::jsonb) || v_moved, version = d.version + 1, updated_at = now()
   where d.user_id = p_to;

  return jsonb_build_object('lead_id', v_new_id, 'from', v_from_email, 'to', v_to_email,
                            'meetings_moved', jsonb_array_length(v_moved));
end $$;

-- Who may call what
revoke all on function public.crm_is_admin() from public, anon;
revoke all on function public.crm_save_mine(jsonb, jsonb, integer) from public, anon;
revoke all on function public.crm_admin_ensure_row(uuid) from public, anon, authenticated;
revoke all on function public.crm_admin_overview() from public, anon;
revoke all on function public.crm_admin_upsert_lead(uuid, jsonb) from public, anon;
revoke all on function public.crm_admin_delete_lead(uuid, numeric) from public, anon;
revoke all on function public.crm_admin_reassign_lead(uuid, uuid, numeric) from public, anon;
grant execute on function public.crm_is_admin() to authenticated;
grant execute on function public.crm_save_mine(jsonb, jsonb, integer) to authenticated;
grant execute on function public.crm_admin_overview() to authenticated;
grant execute on function public.crm_admin_upsert_lead(uuid, jsonb) to authenticated;
grant execute on function public.crm_admin_delete_lead(uuid, numeric) to authenticated;
grant execute on function public.crm_admin_reassign_lead(uuid, uuid, numeric) to authenticated;

-- Make the owner account the admin (adds a role flag only; password and data untouched)
update auth.users
   set raw_app_meta_data = coalesce(raw_app_meta_data, '{}'::jsonb) || '{"role":"admin"}'::jsonb
 where lower(email) = lower('mohamed.awad.dxb@gmail.com');

-- Shows the result: you should see one row with "role": "admin"
select email, raw_app_meta_data from auth.users where lower(email) = lower('mohamed.awad.dxb@gmail.com');
