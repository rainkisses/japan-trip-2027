-- Supabase SQL Editor에서 1회 실행. <공유코드>를 셋이 정한 코드로 바꿔 실행하세요. 원문은 저장소에 넣지 마세요.
create table if not exists public.japan_trip_state(id int primary key,state jsonb not null default '{"votes":{},"proposals":[],"checks":{}}');
insert into public.japan_trip_state(id) values(1) on conflict(id) do nothing;
create table if not exists public.japan_trip_secrets(id int primary key,token_hash text not null);
insert into public.japan_trip_secrets(id,token_hash) values(1,encode(extensions.digest('<공유코드>','sha256'),'hex')) on conflict(id) do update set token_hash=excluded.token_hash;
alter table public.japan_trip_state enable row level security;
alter table public.japan_trip_secrets enable row level security;
revoke all on public.japan_trip_state,public.japan_trip_secrets from anon,authenticated;
create or replace function public.japan_trip_state(p_token text) returns jsonb language plpgsql security definer set search_path=public as $$
begin if not exists(select 1 from japan_trip_secrets where token_hash=encode(extensions.digest(trim(p_token),'sha256'),'hex')) then return null; end if;
return (select state from japan_trip_state where id=1); end $$;
create or replace function public.japan_trip_apply(p_token text,p_actor text,p_kind text,p_payload jsonb) returns jsonb language plpgsql security definer set search_path=public as $$
declare s jsonb; idx int; likes jsonb;
begin if not exists(select 1 from japan_trip_secrets where token_hash=encode(extensions.digest(trim(p_token),'sha256'),'hex')) then return null; end if;
select state into s from japan_trip_state where id=1 for update;
if p_kind='vote' then s=jsonb_set(s,array['votes',p_actor],to_jsonb(p_payload->>'city'));
elsif p_kind='proposal' then s=jsonb_set(s,'{proposals}',jsonb_build_array(jsonb_build_object('title',p_payload->>'title','body',p_payload->>'body','by',p_actor,'likes','[]'::jsonb))||(s->'proposals'));
elsif p_kind='check' then s=jsonb_set(s,array['checks',p_payload->>'index'],p_payload->'value');
elsif p_kind='like' then idx=(p_payload->>'index')::int; likes=s->'proposals'->idx->'likes';
 if likes ? p_actor then likes=(select coalesce(jsonb_agg(x),'[]') from jsonb_array_elements_text(likes)x where x<>p_actor); else likes=likes||to_jsonb(p_actor); end if;
 s=jsonb_set(s,array['proposals',idx::text,'likes'],likes); end if;
update japan_trip_state set state=s where id=1; return s; end $$;
grant execute on function public.japan_trip_state(text),public.japan_trip_apply(text,text,text,jsonb) to anon;
