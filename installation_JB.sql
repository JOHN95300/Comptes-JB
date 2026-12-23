-- Projet Supabase dédié. Créer les deux utilisateurs dans Authentication > Users.
create table public.jb_members (id uuid primary key references auth.users(id), name text not null);
create unique index jb_single_member on public.jb_members ((true));
create table public.jb_entries (id uuid primary key, data jsonb not null, revision integer not null default 1, author uuid not null default auth.uid(), changed_at timestamptz not null default now());
create table public.jb_history (id bigint generated always as identity primary key, entry_id uuid, old_data jsonb, new_data jsonb, author uuid, changed_at timestamptz default now());
alter table public.jb_members enable row level security;
alter table public.jb_entries enable row level security;
alter table public.jb_history enable row level security;
create policy member_read on public.jb_members for select to authenticated using (id=auth.uid());
create policy entry_read on public.jb_entries for select to authenticated using (exists(select 1 from public.jb_members where id=auth.uid()));
create policy history_read on public.jb_history for select to authenticated using (exists(select 1 from public.jb_members where id=auth.uid()));
revoke all on public.jb_members,public.jb_entries,public.jb_history from anon,authenticated;
grant select on public.jb_members,public.jb_entries,public.jb_history to authenticated;
create function public.jb_save_entry(p_id uuid,p_data jsonb,p_revision integer) returns integer language plpgsql security definer set search_path='' as $$
declare oldrow public.jb_entries%rowtype; r integer;
begin
 if not exists(select 1 from public.jb_members where id=auth.uid()) then raise exception 'Accès interdit'; end if;
 perform pg_advisory_xact_lock(hashtextextended(p_id::text,0));
 select * into oldrow from public.jb_entries where id=p_id;
 if coalesce(oldrow.revision,0)<>p_revision then raise exception 'Conflit de modification'; end if;
 r:=p_revision+1;
 insert into public.jb_entries(id,data,revision,author) values(p_id,p_data,r,auth.uid()) on conflict(id) do update set data=excluded.data,revision=r,author=auth.uid(),changed_at=now();
 insert into public.jb_history(entry_id,old_data,new_data,author) values(p_id,oldrow.data,p_data,auth.uid());
 return r;
end $$;
revoke all on function public.jb_save_entry(uuid,jsonb,integer) from public,anon;
grant execute on function public.jb_save_entry(uuid,jsonb,integer) to authenticated;
alter publication supabase_realtime add table public.jb_entries;
-- Après création des utilisateurs, exécuter séparément :
-- insert into public.jb_members(id,name) select id,'Jean' from auth.users where email='EMAIL_JEAN';
-- insert into public.jb_members(id,name) select id,'Épouse' from auth.users where email='EMAIL_EPOUSE';

begin;
-- Sérialise toutes les écritures, y compris les clôtures.
create or replace function public.jb_save_entry(p_id uuid,p_data jsonb,p_revision integer) returns integer language plpgsql security definer set search_path='' as $$
declare oldrow public.jb_entries%rowtype; r integer; m text; k text;
begin
 if not exists(select 1 from public.jb_members where id=auth.uid()) then raise exception 'Accès interdit'; end if;
 perform pg_catalog.pg_advisory_xact_lock(140014::bigint);
 select * into oldrow from public.jb_entries where id=p_id;
 if coalesce(oldrow.revision,0)<>p_revision then raise exception 'Conflit de modification'; end if;
 k:=p_data->>'type';
 if k is null or k not in ('expense','income','allocation','release','initial','reference','template','skip','closure','account','transfer') then raise exception 'Type invalide'; end if;
 if k='account' then
 if p_data->>'kind' not in ('bank','savings') or nullif(trim(p_data->>'name'),'') is null or nullif(trim(p_data->>'bankName'),'') is null or coalesce((p_data->>'deleted')::boolean,false) then raise exception 'Compte invalide'; end if;
 if oldrow.id is not null and (oldrow.data->>'type' is distinct from 'account' or oldrow.data->>'kind' is distinct from p_data->>'kind') then raise exception 'Type de compte immuable'; end if;
 elsif k in ('expense','income','allocation','release','initial','transfer','template','skip') then
 if not exists(select 1 from public.jb_entries where id=(p_data->>'account')::uuid and data->>'type'='account') then raise exception 'Compte requis'; end if;
 if k<>'template' and (p_data->>'date' is null or (p_data->>'date')::date not between date '2025-01-01' and date '2035-12-31') then raise exception 'Date invalide'; end if;
 if p_data->>'amount' is null or abs((p_data->>'amount')::bigint::numeric)>9007199254740991 or (k<>'initial' and (p_data->>'amount')::bigint<=0) then raise exception 'Montant invalide'; end if;
 if k='transfer' and ((p_data->>'destination') is not distinct from (p_data->>'account') or not exists(select 1 from public.jb_entries where id=(p_data->>'destination')::uuid and data->>'type'='account')) then raise exception 'Destination invalide'; end if;
 end if;
 if oldrow.data->>'type'='account' and k<>'account' then raise exception 'Compte protégé'; end if;
 if oldrow.data->>'type'='closure' and k<>'closure' then raise exception 'Clôture protégée'; end if;
 if k='closure' then
 m:=p_data->>'month';
 if m is null or m !~ '^20[0-9]{2}-(0[1-9]|1[0-2])$' then raise exception 'Mois invalide'; end if;
 if oldrow.id is not null and (oldrow.data->>'type'<>'closure' or oldrow.data->>'month'<>m) then raise exception 'Clôture incompatible'; end if;
 if exists(select 1 from public.jb_entries where id<>p_id and data->>'type'='closure' and data->>'month'=m) then raise exception 'Clôture déjà existante'; end if;
 if not coalesce((p_data->>'deleted')::boolean,false) and m>=to_char(current_timestamp at time zone 'Europe/Paris','YYYY-MM') then raise exception 'Mois non terminé'; end if;
 else
 if exists(select 1 from public.jb_entries where data->>'type'='closure' and not coalesce((data->>'deleted')::boolean,false) and data->>'month' in (left(p_data->>'date',7),left(oldrow.data->>'date',7))) then raise exception 'Mois clôturé'; end if;
 end if;
 if oldrow.data->>'occurrence' is not null and (oldrow.data->>'occurrence') is distinct from (p_data->>'occurrence') then raise exception 'Échéance protégée'; end if;
 if p_data->>'occurrence' is not null and exists(select 1 from public.jb_entries where id<>p_id and data->>'occurrence'=p_data->>'occurrence') then raise exception 'Échéance déjà enregistrée'; end if;
 r:=p_revision+1;
 insert into public.jb_entries(id,data,revision,author) values(p_id,p_data,r,auth.uid()) on conflict(id) do update set data=excluded.data,revision=r,author=auth.uid(),changed_at=now();
 insert into public.jb_history(entry_id,old_data,new_data,author) values(p_id,oldrow.data,p_data,auth.uid());
 return r;
end $$;
revoke all on function public.jb_save_entry(uuid,jsonb,integer) from public,anon;
grant execute on function public.jb_save_entry(uuid,jsonb,integer) to authenticated;
revoke all on public.jb_members,public.jb_entries,public.jb_history from anon,authenticated;
grant select on public.jb_members,public.jb_entries,public.jb_history to authenticated;
alter table public.jb_members enable row level security;
alter table public.jb_entries enable row level security;
alter table public.jb_history enable row level security;
commit;

begin;
create or replace function public.jb_initialize_household(p_date date,p_bank bigint,p_reserves jsonb) returns void language plpgsql security definer set search_path='' as $$
declare x jsonb; d jsonb;
begin
 if not exists(select 1 from public.jb_members where id=auth.uid()) then raise exception 'Accès interdit'; end if;
 perform pg_catalog.pg_advisory_xact_lock(140014::bigint);
 if exists(select 1 from public.jb_entries where data->>'type' is distinct from 'reference') then raise exception 'Base non vide : aucune donnée modifiée'; end if;
 if p_date is null or p_date < date '2025-01-01' or p_date > date '2035-12-31' or p_bank is null or abs(p_bank::numeric)>9007199254740991 then raise exception 'Date ou solde invalide'; end if;
 if p_reserves is null or jsonb_typeof(p_reserves)<>'array' or jsonb_array_length(p_reserves)>100 then raise exception 'Réserves invalides'; end if;
 d:=jsonb_build_object('type','initial','date',p_date,'amount',p_bank,'category','Solde initial','checked',true);
 perform public.jb_save_entry(gen_random_uuid(),d,0);
 for x in select value from jsonb_array_elements(p_reserves) loop
 if coalesce(trim(x->>'reserve'),'')='' or coalesce((x->>'amount')::bigint,0)<=0 or (x->>'amount')::numeric>9007199254740991 then raise exception 'Réserve invalide'; end if;
 d:=jsonb_build_object('type','allocation','date',p_date,'amount',(x->>'amount')::bigint,'reserve',trim(x->>'reserve'),'category',trim(x->>'reserve'),'checked',true);
 perform public.jb_save_entry(gen_random_uuid(),d,0);
 end loop;
end $$;
revoke all on function public.jb_initialize_household(date,bigint,jsonb) from public,anon;
grant execute on function public.jb_initialize_household(date,bigint,jsonb) to authenticated;
commit;

begin;
create or replace function public.jb_restore_household_v18(p_rows jsonb) returns integer
language plpgsql security definer set search_path='' as $$
declare x jsonb; d jsonb; ident uuid; n integer:=0; existing jsonb;
begin
 if not exists(select 1 from public.jb_members where id=auth.uid()) then raise exception 'Accès interdit'; end if;
 perform pg_catalog.pg_advisory_xact_lock(140014::bigint);
 if exists(select 1 from public.jb_entries where data->>'type' is distinct from 'reference') then raise exception 'Restauration complète réservée à une base sans écritures'; end if;
 if p_rows is null or jsonb_typeof(p_rows)<>'array' then raise exception 'Format invalide'; end if;
 if jsonb_array_length(p_rows)>20000 then raise exception 'Sauvegarde trop volumineuse'; end if;
 if exists(select 1 from jsonb_array_elements(p_rows) a group by (a->>'id')::uuid having count(*)>1) then raise exception 'Identifiants en double'; end if;
 for x in select value from jsonb_array_elements(p_rows) order by case when value->'data'->>'type'='closure' then 2 when value->'data'->>'type'='account' then 0 else 1 end loop
  ident:=(x->>'id')::uuid; d:=x->'data';
  if ident is null or d is null or jsonb_typeof(d)<>'object' then raise exception 'Écriture invalide'; end if;
  if d->>'type' in ('expense','income','allocation','release','initial','transfer') then
   if d->>'date' is null or (d->>'date')::date not between date '2025-01-01' and date '2035-12-31' or d->>'amount' is null or abs((d->>'amount')::bigint::numeric)>9007199254740991 then raise exception 'Date ou montant invalide'; end if;
  end if;
  select data into existing from public.jb_entries where id=ident;
  if found then
   if existing is distinct from d then raise exception 'Référentiel incompatible'; end if;
  else
   perform public.jb_save_entry(ident,d,0); n:=n+1;
  end if;
 end loop;
 return n;
end $$;
revoke all on function public.jb_restore_household_v18(jsonb) from public,anon;
grant execute on function public.jb_restore_household_v18(jsonb) to authenticated;
commit;

begin;
select pg_catalog.pg_advisory_xact_lock(140014::bigint);
create table if not exists public.jb_household_generation (singleton boolean primary key check(singleton), epoch integer not null check(epoch>=0));
insert into public.jb_household_generation values(true,0) on conflict do nothing;
alter table public.jb_household_generation enable row level security;
revoke all on public.jb_household_generation from public,anon,authenticated;
create or replace function public.jb_household_epoch() returns integer language plpgsql security definer set search_path='' as $$
begin
 if not exists(select 1 from public.jb_members where id=auth.uid()) then raise exception 'Accès interdit'; end if;
 return (select epoch from public.jb_household_generation where singleton);
end $$;
create or replace function public.jb_save_entry_v193(p_epoch integer,p_id uuid,p_data jsonb,p_revision integer) returns integer language plpgsql security definer set search_path='' as $$
begin
 perform pg_catalog.pg_advisory_xact_lock(140014::bigint);
 if p_epoch is distinct from public.jb_household_epoch() then raise exception 'Ancienne génération : écriture refusée'; end if;
 return public.jb_save_entry(p_id,p_data,p_revision);
end $$;
revoke all on function public.jb_save_entry(uuid,jsonb,integer) from public,anon,authenticated;
revoke all on function public.jb_save_entry_v193(integer,uuid,jsonb,integer) from public,anon;
grant execute on function public.jb_save_entry_v193(integer,uuid,jsonb,integer) to authenticated;
create or replace function public.jb_initialize_household_v193(p_epoch integer,p_date date,p_bank bigint,p_reserves jsonb) returns void language plpgsql security definer set search_path='' as $$
begin
 perform pg_catalog.pg_advisory_xact_lock(140014::bigint);
 if p_epoch is distinct from public.jb_household_epoch() then raise exception 'Ancienne génération : écriture refusée'; end if;
 perform public.jb_initialize_household(p_date,p_bank,p_reserves);
end $$;
revoke all on function public.jb_initialize_household(date,bigint,jsonb) from public,anon,authenticated;
revoke all on function public.jb_initialize_household_v193(integer,date,bigint,jsonb) from public,anon;
grant execute on function public.jb_initialize_household_v193(integer,date,bigint,jsonb) to authenticated;
create or replace function public.jb_restore_household_v193(p_epoch integer,p_rows jsonb) returns integer language plpgsql security definer set search_path='' as $$
begin
 perform pg_catalog.pg_advisory_xact_lock(140014::bigint);
 if p_epoch is distinct from public.jb_household_epoch() then raise exception 'Ancienne génération : écriture refusée'; end if;
 return public.jb_restore_household_v18(p_rows);
end $$;
revoke all on function public.jb_restore_household_v18(jsonb) from public,anon,authenticated;
revoke all on function public.jb_restore_household_v193(integer,jsonb) from public,anon;
grant execute on function public.jb_restore_household_v193(integer,jsonb) to authenticated;
revoke all on function public.jb_household_epoch() from public,anon;
grant execute on function public.jb_household_epoch() to authenticated;
commit;

revoke all on function public.jb_initialize_household_v193(integer,date,bigint,jsonb) from public,anon,authenticated;
create function public.jb_identity() returns text language sql stable as $$ select 'comptes-jb-v1'::text $$;
revoke all on function public.jb_identity() from public,anon;
grant execute on function public.jb_identity() to authenticated;
