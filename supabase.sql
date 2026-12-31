-- Supabase SQL Editor에서 1회 실행하세요.
-- 미리 정해진 공유 코드는 없습니다. 셋 중 한 명이 앱에서 방 코드를 직접 만들면
-- 그때 코드 원문이 아니라 SHA-256 해시만 아래 표에 등록되고, 나머지는 같은 코드로 접속합니다.
-- 기존 japan_trip_state / japan_trip_secrets 단일 방 표는 건드리지 않습니다.

create extension if not exists pgcrypto with schema extensions;

create table if not exists public.japan_trip_rooms (
  token_hash text primary key,
  state jsonb not null default '{"votes":{},"proposals":[],"checks":{}}'::jsonb,
  created_at timestamptz not null default now()
);

alter table public.japan_trip_rooms enable row level security;
revoke all on public.japan_trip_rooms from anon, authenticated;

-- 방 만들기: 처음 보는 코드 해시면 새 방을 만들고 'created',
-- 이미 있는 코드면 덮어쓰지 않고 'exists'를 돌려줍니다.
create or replace function public.japan_trip_create(p_token text, p_state jsonb)
returns text
language plpgsql
security definer
set search_path = public
as $$
declare
  h text;
  inserted int;
begin
  if p_token is null or length(trim(p_token)) < 10 or length(trim(p_token)) > 200 then
    return 'invalid';
  end if;
  if p_state is null
     or jsonb_typeof(p_state) <> 'object'
     or jsonb_typeof(p_state -> 'votes') <> 'object'
     or jsonb_typeof(p_state -> 'proposals') <> 'array'
     or jsonb_typeof(p_state -> 'checks') <> 'object'
     or octet_length(p_state::text) > 200000 then
    return 'invalid';
  end if;

  h := encode(extensions.digest(trim(p_token), 'sha256'), 'hex');
  insert into public.japan_trip_rooms (token_hash, state)
  values (h, p_state)
  on conflict (token_hash) do nothing;
  get diagnostics inserted = row_count;
  return case when inserted = 1 then 'created' else 'exists' end;
end $$;

-- 방 접속/조회: 코드 해시가 등록된 방이 있을 때만 상태를 돌려줍니다.
create or replace function public.japan_trip_state(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
begin
  if p_token is null or length(trim(p_token)) < 10 then
    return null;
  end if;
  return (
    select state
    from public.japan_trip_rooms
    where token_hash = encode(extensions.digest(trim(p_token), 'sha256'), 'hex')
  );
end $$;

-- 제안·투표·체크 반영: 등록된 방 코드일 때만 동작합니다.
create or replace function public.japan_trip_apply(p_token text, p_actor text, p_kind text, p_payload jsonb)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  h text;
  s jsonb;
  idx int;
  likes jsonb;
begin
  if p_token is null or length(trim(p_token)) < 10 then
    return null;
  end if;
  if p_actor not in ('민영', '유빈', '도은') then
    return null;
  end if;
  if p_payload is null or octet_length(p_payload::text) > 20000 then
    return null;
  end if;

  h := encode(extensions.digest(trim(p_token), 'sha256'), 'hex');
  select state into s
  from public.japan_trip_rooms
  where token_hash = h
  for update;
  if not found then
    return null;
  end if;

  if p_kind = 'vote' then
    if coalesce(p_payload ->> 'city', '') not in ('', '후쿠오카', '오사카', '도쿄') then
      return null;
    end if;
    s := jsonb_set(s, array['votes', p_actor], to_jsonb(p_payload ->> 'city'));
  elsif p_kind = 'proposal' then
    if length(trim(coalesce(p_payload ->> 'title', ''))) = 0
       or length(p_payload ->> 'title') > 200
       or length(coalesce(p_payload ->> 'body', '')) > 5000 then
      return null;
    end if;
    s := jsonb_set(
      s,
      '{proposals}',
      jsonb_build_array(jsonb_build_object(
        'title', p_payload ->> 'title',
        'body', coalesce(p_payload ->> 'body', ''),
        'by', p_actor,
        'likes', '[]'::jsonb
      )) || (s -> 'proposals')
    );
  elsif p_kind = 'check' then
    if coalesce(p_payload ->> 'index', '') !~ '^[0-9]{1,2}$'
       or jsonb_typeof(p_payload -> 'value') <> 'boolean' then
      return null;
    end if;
    s := jsonb_set(s, array['checks', p_payload ->> 'index'], p_payload -> 'value');
  elsif p_kind = 'like' then
    if coalesce(p_payload ->> 'index', '') !~ '^[0-9]{1,4}$' then
      return null;
    end if;
    idx := (p_payload ->> 'index')::int;
    if idx >= jsonb_array_length(s -> 'proposals') then
      return null;
    end if;
    likes := s -> 'proposals' -> idx -> 'likes';
    if likes ? p_actor then
      likes := (
        select coalesce(jsonb_agg(x), '[]'::jsonb)
        from jsonb_array_elements_text(likes) as x
        where x <> p_actor
      );
    else
      likes := likes || to_jsonb(p_actor);
    end if;
    s := jsonb_set(s, array['proposals', idx::text, 'likes'], likes);
  elsif p_kind = 'confirmed' then
    if jsonb_typeof(p_payload) <> 'object'
       or length(coalesce(p_payload ->> 'city', '')) > 50
       or length(coalesce(p_payload ->> 'flight', '')) > 300
       or length(coalesce(p_payload ->> 'hotel', '')) > 300 then
      return null;
    end if;
    s := jsonb_set(s, '{confirmed}', jsonb_build_object(
      'city', coalesce(p_payload ->> 'city', ''),
      'flight', coalesce(p_payload ->> 'flight', ''),
      'hotel', coalesce(p_payload ->> 'hotel', '')));
  else
    return null;
  end if;

  update public.japan_trip_rooms set state = s where token_hash = h;
  return s;
end $$;

revoke all on function public.japan_trip_create(text, jsonb) from public;
revoke all on function public.japan_trip_state(text) from public;
revoke all on function public.japan_trip_apply(text, text, text, jsonb) from public;
grant execute on function public.japan_trip_create(text, jsonb) to anon;
grant execute on function public.japan_trip_state(text) to anon;
grant execute on function public.japan_trip_apply(text, text, text, jsonb) to anon;

-- 공유용 캡처: 방 비밀번호로 접속한 셋만 보고 올리고 지웁니다.
-- 개인용 캡처는 서버에 오지 않고 각자 폰(IndexedDB)에 PIN 잠금으로 저장됩니다.
-- 사진은 앱에서 가로·세로 최대 1400px JPEG로 줄여 data URL로 저장합니다.
-- 방당 최대 30개, 개당 data 1,200,000자(약 900KB)까지만 받습니다.
create table if not exists public.japan_trip_caps (
  id uuid primary key default gen_random_uuid(),
  token_hash text not null references public.japan_trip_rooms(token_hash) on delete cascade,
  name text not null,
  type text not null,
  data text not null,
  by_actor text not null,
  created_at timestamptz not null default now()
);
alter table public.japan_trip_caps enable row level security;
revoke all on public.japan_trip_caps from anon, authenticated;

create or replace function public.japan_trip_cap_add(p_token text, p_actor text, p_name text, p_type text, p_data text)
returns text language plpgsql security definer set search_path = public as $$
declare h text; n int;
begin
  if p_token is null or length(trim(p_token)) < 10 then return 'invalid'; end if;
  if p_actor not in ('민영','유빈','도은') then return 'invalid'; end if;
  if length(coalesce(p_name,'')) = 0 or length(p_name) > 200 then return 'invalid'; end if;
  if p_type not in ('image/jpeg','image/png','image/webp','application/pdf') then return 'invalid'; end if;
  if p_data is null or p_data not like 'data:%' then return 'invalid'; end if;
  if length(p_data) > 1200000 then return 'big'; end if;
  h := encode(extensions.digest(trim(p_token),'sha256'),'hex');
  if not exists (select 1 from public.japan_trip_rooms where token_hash=h) then return 'invalid'; end if;
  select count(*) into n from public.japan_trip_caps where token_hash=h;
  if n >= 30 then return 'full'; end if;
  insert into public.japan_trip_caps(token_hash,name,type,data,by_actor)
  values(h,p_name,p_type,p_data,p_actor);
  return 'ok';
end $$;

create or replace function public.japan_trip_cap_list(p_token text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare h text;
begin
  if p_token is null or length(trim(p_token)) < 10 then return null; end if;
  h := encode(extensions.digest(trim(p_token),'sha256'),'hex');
  if not exists (select 1 from public.japan_trip_rooms where token_hash=h) then return null; end if;
  return coalesce((select jsonb_agg(jsonb_build_object(
      'id',id,'name',name,'type',type,'data',data,'by',by_actor,'at',created_at)
      order by created_at desc)
    from public.japan_trip_caps where token_hash=h),'[]'::jsonb);
end $$;

create or replace function public.japan_trip_cap_delete(p_token text, p_id uuid)
returns text language plpgsql security definer set search_path = public as $$
declare h text; n int;
begin
  if p_token is null or length(trim(p_token)) < 10 then return 'invalid'; end if;
  h := encode(extensions.digest(trim(p_token),'sha256'),'hex');
  delete from public.japan_trip_caps where token_hash=h and id=p_id;
  get diagnostics n = row_count;
  return case when n=1 then 'ok' else 'invalid' end;
end $$;

revoke all on function public.japan_trip_cap_add(text,text,text,text,text) from public;
revoke all on function public.japan_trip_cap_list(text) from public;
revoke all on function public.japan_trip_cap_delete(text,uuid) from public;
grant execute on function public.japan_trip_cap_add(text,text,text,text,text) to anon;
grant execute on function public.japan_trip_cap_list(text) to anon;
grant execute on function public.japan_trip_cap_delete(text,uuid) to anon;
