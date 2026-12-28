-- JJAPSHOONG 가입제 사이트 — Supabase 스키마
-- 기존 JJAPSHOONG 사이트와 같은 Supabase 프로젝트를 공유하지만,
-- 테이블·함수 이름이 전부 acct_ 접두사라 기존 settings/questions/answers/
-- admin_sessions 테이블과 충돌하지 않습니다. 기존 테이블은 건드리지 않습니다.
-- Supabase 대시보드 > SQL Editor에 전체를 붙여넣고 한 번 실행하세요.
-- 테이블 직접 접근은 막고(RLS + 정책 없음), 아래 RPC 함수로만 접근합니다.

create extension if not exists pgcrypto;

-- 사이트 관리자 (한 명). owner_username = 동영상 첨부가 허용되는 주인 계정 아이디.
create table if not exists public.acct_site_admin (
  id int primary key check (id = 1),
  admin_hash text,
  owner_username text
);

create table if not exists public.acct_accounts (
  id uuid primary key default gen_random_uuid(),
  username text not null unique
    check (username ~ '^[a-z0-9_]{3,20}$'),
  password_hash text not null,
  room_title text not null default 'JJAPSHOONG',
  intro text not null default '자유롭게 질문을 남겨주세요!',
  profile_data text,
  bg_data text,
  bgm_data text,
  views bigint not null default 0,
  created_at timestamptz not null default now()
);

create table if not exists public.acct_sessions (
  token_hash text primary key,
  kind text not null check (kind in ('site', 'account')),
  account_id uuid references public.acct_accounts(id) on delete cascade,
  expires_at timestamptz not null
);

create table if not exists public.acct_invite_codes (
  code text primary key check (code ~ '^[A-Z0-9]{6}$'),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  used_at timestamptz,
  used_by_username text
);

create table if not exists public.acct_questions (
  id uuid primary key default gen_random_uuid(),
  account_id uuid not null references public.acct_accounts(id) on delete cascade,
  body text not null default '',
  photo_data text,
  created_at timestamptz not null default now()
);

create table if not exists public.acct_answers (
  id uuid primary key default gen_random_uuid(),
  question_id uuid not null references public.acct_questions(id) on delete cascade,
  account_id uuid not null references public.acct_accounts(id) on delete cascade,
  body text not null default '',
  photo_data text,
  created_at timestamptz not null default now()
);

create table if not exists public.acct_reports (
  id uuid primary key default gen_random_uuid(),
  account_id uuid not null references public.acct_accounts(id) on delete cascade,
  reason text not null,
  created_at timestamptz not null default now()
);

create index if not exists acct_questions_account_idx
  on public.acct_questions (account_id, created_at);
create index if not exists acct_answers_question_idx
  on public.acct_answers (question_id, created_at);
create index if not exists acct_reports_account_idx
  on public.acct_reports (account_id, created_at);

insert into public.acct_site_admin (id) values (1)
on conflict (id) do nothing;

alter table public.acct_site_admin enable row level security;
alter table public.acct_accounts enable row level security;
alter table public.acct_sessions enable row level security;
alter table public.acct_invite_codes enable row level security;
alter table public.acct_questions enable row level security;
alter table public.acct_answers enable row level security;
alter table public.acct_reports enable row level security;

revoke all on public.acct_site_admin, public.acct_accounts, public.acct_sessions,
  public.acct_invite_codes, public.acct_questions, public.acct_answers,
  public.acct_reports
  from public, anon, authenticated;

-- ---------- 내부 헬퍼 ----------

create or replace function public.acct_check_site_admin(p_token text)
returns void
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  if p_token is null or length(p_token) < 32 then
    raise exception '사이트 관리자 로그인이 필요합니다.';
  end if;
  delete from public.acct_sessions where expires_at <= now();
  if not exists (
    select 1 from public.acct_sessions
    where token_hash = encode(digest(p_token, 'sha256'), 'hex')
      and kind = 'site' and expires_at > now()
  ) then
    raise exception '사이트 관리자 로그인이 만료됐어요. 다시 로그인해 주세요.';
  end if;
end;
$$;

create or replace function public.acct_check_account(p_token text)
returns uuid
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_account_id uuid;
begin
  if p_token is null or length(p_token) < 32 then
    raise exception '로그인이 필요합니다.';
  end if;
  delete from public.acct_sessions where expires_at <= now();
  select account_id into v_account_id
    from public.acct_sessions
   where token_hash = encode(digest(p_token, 'sha256'), 'hex')
     and kind = 'account' and expires_at > now();
  if v_account_id is null then
    raise exception '로그인이 만료됐어요. 다시 로그인해 주세요.';
  end if;
  return v_account_id;
end;
$$;

create or replace function public.acct_new_session(p_kind text, p_account_id uuid)
returns text
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_token text := encode(gen_random_bytes(32), 'hex');
begin
  delete from public.acct_sessions where expires_at <= now();
  insert into public.acct_sessions (token_hash, kind, account_id, expires_at)
  values (encode(digest(v_token, 'sha256'), 'hex'), p_kind, p_account_id,
          now() + interval '30 days');
  return v_token;
end;
$$;

-- 이미지 검증. p_allow_video가 true일 때만 동영상 data URL도 허용합니다.
create or replace function public.acct_valid_media(p_data text, p_allow_video boolean)
returns boolean
language sql
immutable
set search_path = public, extensions
as $$
  select p_data is not null
     and ((length(p_data) <= 7500000
           and p_data ~ '^data:image/(png|jpeg|gif|webp);base64,[A-Za-z0-9+/=]+$')
       or (p_allow_video
           and length(p_data) <= 14000000
           and p_data ~ '^data:video/(mp4|webm|quicktime);base64,[A-Za-z0-9+/=]+$'));
$$;

create or replace function public.acct_is_owner(p_username text)
returns boolean
language sql
stable
security definer
set search_path = public, extensions
as $$
  select exists (
    select 1 from public.acct_site_admin
     where id = 1 and owner_username is not null
       and owner_username = p_username
  );
$$;

revoke execute on function
  public.acct_check_site_admin(text), public.acct_check_account(text),
  public.acct_new_session(text, uuid), public.acct_valid_media(text, boolean),
  public.acct_is_owner(text)
  from public, anon, authenticated;

-- ---------- 사이트 관리자 RPC ----------

create or replace function public.acct_site_status()
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_admin public.acct_site_admin%rowtype;
begin
  select * into v_admin from public.acct_site_admin where id = 1;
  return jsonb_build_object(
    'admin_is_set', v_admin.admin_hash is not null,
    'owner_username', v_admin.owner_username
  );
end;
$$;

create or replace function public.acct_site_setup(p_password text)
returns text
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  if p_password is null or length(p_password) < 4 then
    raise exception '비밀번호는 4자 이상으로 정해 주세요.';
  end if;
  update public.acct_site_admin
     set admin_hash = crypt(p_password, gen_salt('bf'))
   where id = 1 and admin_hash is null;
  if not found then
    raise exception '사이트 관리자 비밀번호가 이미 설정돼 있어요.';
  end if;
  return public.acct_new_session('site', null);
end;
$$;

create or replace function public.acct_site_login(p_password text)
returns text
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_hash text;
begin
  select admin_hash into v_hash from public.acct_site_admin where id = 1;
  if v_hash is null then
    raise exception '사이트 관리자 비밀번호가 아직 설정되지 않았어요.';
  end if;
  if p_password is null or crypt(p_password, v_hash) <> v_hash then
    raise exception '비밀번호가 맞지 않아요.';
  end if;
  return public.acct_new_session('site', null);
end;
$$;

create or replace function public.acct_site_logout(p_token text)
returns void
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  if p_token is not null then
    delete from public.acct_sessions
     where token_hash = encode(digest(p_token, 'sha256'), 'hex')
       and kind = 'site';
  end if;
end;
$$;

create or replace function public.acct_verify_site(p_token text)
returns boolean
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  perform public.acct_check_site_admin(p_token);
  return true;
exception when others then
  return false;
end;
$$;

-- 가입 코드 발급: 영어 대문자+숫자 6자리, 10분 만료, 1회용
create or replace function public.acct_issue_code(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_chars constant text := 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
  v_code text;
  v_row public.acct_invite_codes%rowtype;
  i int;
  tries int := 0;
begin
  perform public.acct_check_site_admin(p_token);
  loop
    tries := tries + 1;
    v_code := '';
    for i in 1..6 loop
      v_code := v_code || substr(v_chars, 1 + floor(random() * 36)::int, 1);
    end loop;
    begin
      insert into public.acct_invite_codes (code, expires_at)
      values (v_code, now() + interval '10 minutes')
      returning * into v_row;
      exit;
    exception when unique_violation then
      if tries >= 20 then
        raise exception '코드를 만들지 못했어요. 다시 시도해 주세요.';
      end if;
    end;
  end loop;
  return jsonb_build_object(
    'code', v_row.code,
    'created_at', v_row.created_at,
    'expires_at', v_row.expires_at,
    'used_at', v_row.used_at,
    'used_by_username', v_row.used_by_username
  );
end;
$$;

create or replace function public.acct_list_codes(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  perform public.acct_check_site_admin(p_token);
  return coalesce((
    select jsonb_agg(
             jsonb_build_object(
               'code', c.code,
               'created_at', c.created_at,
               'expires_at', c.expires_at,
               'used_at', c.used_at,
               'used_by_username', c.used_by_username
             ) order by c.created_at desc)
      from (select * from public.acct_invite_codes
             order by created_at desc limit 50) c
  ), '[]'::jsonb);
end;
$$;

-- 동영상 첨부가 가능한 주인 계정 지정 (p_username이 null/''이면 해제)
create or replace function public.acct_set_owner(p_token text, p_username text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_username text := nullif(btrim(coalesce(p_username, '')), '');
begin
  perform public.acct_check_site_admin(p_token);
  if v_username is not null and not exists (
    select 1 from public.acct_accounts where username = v_username
  ) then
    raise exception '그 아이디의 계정이 없어요. 먼저 가입해 주세요.';
  end if;
  update public.acct_site_admin set owner_username = v_username where id = 1;
  return jsonb_build_object('owner_username', v_username);
end;
$$;

create or replace function public.acct_admin_overview(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_owner text;
begin
  perform public.acct_check_site_admin(p_token);
  select owner_username into v_owner from public.acct_site_admin where id = 1;
  return jsonb_build_object(
    'owner_username', v_owner,
    'accounts', coalesce((
      select jsonb_agg(
               jsonb_build_object(
                 'username', a.username,
                 'room_title', a.room_title,
                 'views', a.views,
                 'questions', (select count(*) from public.acct_questions q
                                where q.account_id = a.id),
                 'answers', (select count(*) from public.acct_answers an
                              where an.account_id = a.id),
                 'reports', (select count(*) from public.acct_reports r
                              where r.account_id = a.id),
                 'is_owner', v_owner is not null and a.username = v_owner,
                 'created_at', a.created_at
               ) order by a.created_at)
        from public.acct_accounts a
    ), '[]'::jsonb),
    'reports', coalesce((
      select jsonb_agg(
               jsonb_build_object(
                 'id', r.id,
                 'username', a.username,
                 'room_title', a.room_title,
                 'reason', r.reason,
                 'created_at', r.created_at
               ) order by r.created_at desc)
        from public.acct_reports r
        join public.acct_accounts a on a.id = r.account_id
    ), '[]'::jsonb)
  );
end;
$$;

-- 계정 삭제: 방·질문·답변·신고·세션까지 함께 삭제 (FK cascade)
create or replace function public.acct_delete_account(p_token text, p_username text)
returns void
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  perform public.acct_check_site_admin(p_token);
  delete from public.acct_accounts where username = p_username;
  if not found then
    raise exception '그 아이디의 계정이 없어요.';
  end if;
  update public.acct_site_admin
     set owner_username = null
   where id = 1 and owner_username = p_username;
end;
$$;

create or replace function public.acct_delete_report(p_token text, p_id uuid)
returns void
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  perform public.acct_check_site_admin(p_token);
  delete from public.acct_reports where id = p_id;
end;
$$;

-- 아이디 중복/사용 가능 여부 확인 (jjapshoong 등 예약 아이디 포함)
create or replace function public.acct_check_username(p_username text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_username text := lower(btrim(coalesce(p_username, '')));
begin
  if v_username !~ '^[a-z0-9_]{3,20}$' then
    return jsonb_build_object('available', false);
  end if;
  if v_username in ('admin','jjapshoong','signup','login','api','www','root',
                    'support','help','official','system','null','undefined',
                    'room','home','index','assets','config','supabase','github') then
    return jsonb_build_object('available', false);
  end if;
  return jsonb_build_object('available',
    not exists (select 1 from public.acct_accounts where username = v_username));
end;
$$;

-- ---------- 가입 / 계정 로그인 RPC ----------

create or replace function public.acct_signup(
  p_code text, p_username text, p_password text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_code text := upper(btrim(coalesce(p_code, '')));
  v_username text := lower(btrim(coalesce(p_username, '')));
  v_invite public.acct_invite_codes%rowtype;
  v_account public.acct_accounts%rowtype;
begin
  if v_username !~ '^[a-z0-9_]{3,20}$' then
    raise exception '아이디는 영문 소문자·숫자·밑줄(_) 3~20자로 정해 주세요.';
  end if;
  if v_username in ('admin','jjapshoong','signup','login','api','www','root',
                    'support','help','official','system','null','undefined',
                    'room','home','index','assets','config','supabase','github') then
    raise exception '그 아이디는 쓸 수 없어요.';
  end if;
  if p_password is null or length(p_password) < 4 then
    raise exception '비밀번호는 4자 이상으로 정해 주세요.';
  end if;
  if exists (select 1 from public.acct_accounts where username = v_username) then
    raise exception '이미 있는 아이디예요. 다른 아이디를 정해 주세요.';
  end if;

  select * into v_invite
    from public.acct_invite_codes
   where code = v_code
   for update;
  if not found then
    raise exception '가입 코드가 맞지 않아요.';
  end if;
  if v_invite.used_at is not null then
    raise exception '이미 사용된 가입 코드예요.';
  end if;
  if v_invite.expires_at <= now() then
    raise exception '가입 코드가 만료됐어요. 새 코드를 받아 주세요.';
  end if;

  insert into public.acct_accounts (username, password_hash)
  values (v_username, crypt(p_password, gen_salt('bf')))
  returning * into v_account;

  update public.acct_invite_codes
     set used_at = now(), used_by_username = v_username
   where code = v_code;

  return jsonb_build_object(
    'token', public.acct_new_session('account', v_account.id),
    'username', v_account.username
  );
end;
$$;

create or replace function public.acct_account_login(p_username text, p_password text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_account public.acct_accounts%rowtype;
begin
  select * into v_account
    from public.acct_accounts
   where username = lower(btrim(coalesce(p_username, '')));
  if not found or p_password is null
     or crypt(p_password, v_account.password_hash) <> v_account.password_hash then
    raise exception '아이디나 비밀번호가 맞지 않아요.';
  end if;
  return jsonb_build_object(
    'token', public.acct_new_session('account', v_account.id),
    'username', v_account.username
  );
end;
$$;

create or replace function public.acct_account_logout(p_token text)
returns void
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  if p_token is not null then
    delete from public.acct_sessions
     where token_hash = encode(digest(p_token, 'sha256'), 'hex')
       and kind = 'account';
  end if;
end;
$$;

-- 토큰이 이 방 주인 것인지 확인
create or replace function public.acct_verify_account(p_token text, p_username text)
returns boolean
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_account_id uuid;
begin
  v_account_id := public.acct_check_account(p_token);
  return exists (
    select 1 from public.acct_accounts
     where id = v_account_id and username = p_username
  );
exception when others then
  return false;
end;
$$;

-- ---------- 방 RPC ----------

create or replace function public.acct_get_room(p_username text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_account public.acct_accounts%rowtype;
  v_questions jsonb;
begin
  select * into v_account
    from public.acct_accounts
   where username = lower(btrim(coalesce(p_username, '')));
  if not found then
    raise exception '방을 찾을 수 없어요.';
  end if;

  select coalesce(jsonb_agg(q order by q_created), '[]'::jsonb)
    into v_questions
  from (
    select
      qq.created_at as q_created,
      jsonb_build_object(
        'id', qq.id,
        'body', qq.body,
        'photo_data', qq.photo_data,
        'created_at', qq.created_at,
        'answers', coalesce((
          select jsonb_agg(
                   jsonb_build_object('id', a.id, 'body', a.body,
                                      'photo_data', a.photo_data,
                                      'created_at', a.created_at)
                   order by a.created_at)
          from public.acct_answers a
          where a.question_id = qq.id
        ), '[]'::jsonb)
      ) as q
    from public.acct_questions qq
   where qq.account_id = v_account.id
  ) sub;

  return jsonb_build_object(
    'username', v_account.username,
    'is_owner', public.acct_is_owner(v_account.username),
    'settings', jsonb_build_object(
      'room_title', v_account.room_title,
      'intro', v_account.intro,
      'profile_data', v_account.profile_data,
      'bg_data', v_account.bg_data,
      'bgm_data', null,
      'views', v_account.views
    ),
    'questions', v_questions,
    'counts', jsonb_build_object(
      'views', v_account.views,
      'questions', (select count(*) from public.acct_questions
                     where account_id = v_account.id),
      'answers', (select count(*) from public.acct_answers
                   where account_id = v_account.id)
    )
  );
end;
$$;

create or replace function public.acct_get_bgm(p_username text)
returns text
language sql
security definer
set search_path = public, extensions
as $$ select bgm_data from public.acct_accounts where username = lower(btrim(coalesce(p_username, ''))) $$;

create or replace function public.acct_increment_view(p_username text)
returns bigint
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_views bigint;
begin
  update public.acct_accounts set views = views + 1
   where username = lower(btrim(coalesce(p_username, '')))
  returning views into v_views;
  return v_views;
end;
$$;

create or replace function public.acct_post_question(
  p_username text, p_body text, p_photo text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_body text := coalesce(btrim(p_body), '');
  v_account public.acct_accounts%rowtype;
  v_row public.acct_questions%rowtype;
begin
  select * into v_account
    from public.acct_accounts
   where username = lower(btrim(coalesce(p_username, '')));
  if not found then
    raise exception '방을 찾을 수 없어요.';
  end if;
  if length(v_body) > 1000 then
    raise exception '질문은 1000자까지 쓸 수 있어요.';
  end if;
  if v_body = '' and p_photo is null then
    raise exception '질문을 입력하거나 사진을 첨부해 주세요.';
  end if;
  -- 동영상은 주인 계정 방에서만 허용
  if p_photo is not null
     and not public.acct_valid_media(p_photo, public.acct_is_owner(v_account.username)) then
    if p_photo like 'data:video/%' then
      raise exception '이 방에서는 동영상을 첨부할 수 없어요.';
    end if;
    raise exception '사진 형식이 올바르지 않거나 너무 커요.';
  end if;
  if exists (select 1 from public.acct_questions
              where account_id = v_account.id
                and created_at > now() - interval '2 seconds') then
    raise exception '잠시 후 다시 시도해 주세요.';
  end if;
  insert into public.acct_questions (account_id, body, photo_data)
  values (v_account.id, v_body, p_photo)
  returning * into v_row;
  return jsonb_build_object(
    'id', v_row.id, 'body', v_row.body,
    'photo_data', v_row.photo_data, 'created_at', v_row.created_at,
    'answers', '[]'::jsonb
  );
end;
$$;

create or replace function public.acct_add_answer(
  p_token text, p_question_id uuid, p_body text, p_photo text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_body text := coalesce(btrim(p_body), '');
  v_account_id uuid;
  v_username text;
  v_row public.acct_answers%rowtype;
begin
  v_account_id := public.acct_check_account(p_token);
  select username into v_username
    from public.acct_accounts where id = v_account_id;
  if v_body = '' and p_photo is null then
    raise exception '답변을 입력하거나 사진을 첨부해 주세요.';
  end if;
  if length(v_body) > 1000 then
    raise exception '답변은 1000자까지 쓸 수 있어요.';
  end if;
  -- 동영상은 주인 계정만 허용
  if p_photo is not null
     and not public.acct_valid_media(p_photo, public.acct_is_owner(v_username)) then
    if p_photo like 'data:video/%' then
      raise exception '동영상 첨부는 주인 계정만 할 수 있어요.';
    end if;
    raise exception '사진 형식이 올바르지 않거나 너무 커요.';
  end if;
  if not exists (select 1 from public.acct_questions
                  where id = p_question_id and account_id = v_account_id) then
    raise exception '질문을 찾을 수 없어요.';
  end if;
  insert into public.acct_answers (question_id, account_id, body, photo_data)
  values (p_question_id, v_account_id, v_body, p_photo)
  returning * into v_row;
  return jsonb_build_object('id', v_row.id, 'body', v_row.body,
                            'photo_data', v_row.photo_data,
                            'created_at', v_row.created_at);
end;
$$;

create or replace function public.acct_delete_question(p_token text, p_id uuid)
returns void
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_account_id uuid;
begin
  v_account_id := public.acct_check_account(p_token);
  delete from public.acct_questions
   where id = p_id and account_id = v_account_id;
end;
$$;

create or replace function public.acct_delete_answer(p_token text, p_id uuid)
returns void
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_account_id uuid;
begin
  v_account_id := public.acct_check_account(p_token);
  delete from public.acct_answers
   where id = p_id and account_id = v_account_id;
end;
$$;

-- p_profile_data / p_bg_data: null = 그대로, '' = 지우기(기본값), 그 외 = 새 이미지
create or replace function public.acct_update_custom(
  p_token text,
  p_room_title text,
  p_intro text,
  p_profile_data text,
  p_bg_data text,
  p_bgm_data text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_title text := coalesce(btrim(p_room_title), '');
  v_intro text := coalesce(btrim(p_intro), '');
  v_account_id uuid;
  v_account public.acct_accounts%rowtype;
begin
  v_account_id := public.acct_check_account(p_token);
  if v_title = '' or length(v_title) > 50 then
    raise exception '방 이름은 1~50자로 정해 주세요.';
  end if;
  if length(v_intro) > 200 then
    raise exception '소개는 200자까지 쓸 수 있어요.';
  end if;
  if p_profile_data is not null and p_profile_data <> ''
     and not public.acct_valid_media(p_profile_data, false) then
    raise exception '프로필 사진 형식이 올바르지 않거나 너무 커요.';
  end if;
  if p_bg_data is not null and p_bg_data <> ''
     and not public.acct_valid_media(p_bg_data, false) then
    raise exception '배경 사진 형식이 올바르지 않거나 너무 커요.';
  end if;

  if p_bgm_data is not null and p_bgm_data <> ''
     and (length(p_bgm_data) > 7500000
          or p_bgm_data !~ '^data:audio/(mpeg|mp4|x-m4a|ogg|wav|webm);base64,') then
    raise exception '배경음 파일은 MP3·M4A·OGG·WAV 5MB 이하만 넣을 수 있어요.';
  end if;

  update public.acct_accounts
     set room_title = v_title,
         intro = v_intro,
         profile_data = case
           when p_profile_data is null then profile_data
           when p_profile_data = '' then null
           else p_profile_data end,
         bg_data = case
           when p_bg_data is null then bg_data
           when p_bg_data = '' then null
           else p_bg_data end,
         bgm_data = case
           when p_bgm_data is null then bgm_data
           when p_bgm_data = '' then null
           else p_bgm_data end
   where id = v_account_id
  returning * into v_account;

  return jsonb_build_object(
    'room_title', v_account.room_title,
    'intro', v_account.intro,
    'profile_data', v_account.profile_data,
    'bg_data', v_account.bg_data,
    'bgm_data', v_account.bgm_data,
    'views', v_account.views
  );
end;
$$;

create or replace function public.acct_report_room(p_username text, p_reason text)
returns void
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_reason text := coalesce(btrim(p_reason), '');
  v_account_id uuid;
begin
  select id into v_account_id
    from public.acct_accounts
   where username = lower(btrim(coalesce(p_username, '')));
  if v_account_id is null then
    raise exception '방을 찾을 수 없어요.';
  end if;
  if v_reason = '' or length(v_reason) > 500 then
    raise exception '신고 사유는 1~500자로 적어 주세요.';
  end if;
  if exists (select 1 from public.acct_reports
              where account_id = v_account_id
                and created_at > now() - interval '10 seconds') then
    raise exception '잠시 후 다시 시도해 주세요.';
  end if;
  insert into public.acct_reports (account_id, reason)
  values (v_account_id, v_reason);
end;
$$;

-- ---------- 실행 권한 ----------

revoke execute on function
  public.acct_site_status(), public.acct_site_setup(text),
  public.acct_site_login(text), public.acct_site_logout(text),
  public.acct_verify_site(text), public.acct_issue_code(text),
  public.acct_list_codes(text), public.acct_set_owner(text, text),
  public.acct_admin_overview(text), public.acct_delete_account(text, text),
  public.acct_delete_report(text, uuid),
  public.acct_check_username(text),
  public.acct_signup(text, text, text), public.acct_account_login(text, text),
  public.acct_account_logout(text), public.acct_verify_account(text, text),
  public.acct_get_room(text), public.acct_get_bgm(text), public.acct_increment_view(text),
  public.acct_post_question(text, text, text),
  public.acct_add_answer(text, uuid, text, text),
  public.acct_delete_question(text, uuid), public.acct_delete_answer(text, uuid),
  public.acct_update_custom(text, text, text, text, text, text),
  public.acct_report_room(text, text)
  from public;

grant execute on function
  public.acct_site_status(), public.acct_site_setup(text),
  public.acct_site_login(text), public.acct_site_logout(text),
  public.acct_verify_site(text), public.acct_issue_code(text),
  public.acct_list_codes(text), public.acct_set_owner(text, text),
  public.acct_admin_overview(text), public.acct_delete_account(text, text),
  public.acct_delete_report(text, uuid),
  public.acct_check_username(text),
  public.acct_signup(text, text, text), public.acct_account_login(text, text),
  public.acct_account_logout(text), public.acct_verify_account(text, text),
  public.acct_get_room(text), public.acct_get_bgm(text), public.acct_increment_view(text),
  public.acct_post_question(text, text, text),
  public.acct_add_answer(text, uuid, text, text),
  public.acct_delete_question(text, uuid), public.acct_delete_answer(text, uuid),
  public.acct_update_custom(text, text, text, text, text, text),
  public.acct_report_room(text, text)
  to anon, authenticated;
