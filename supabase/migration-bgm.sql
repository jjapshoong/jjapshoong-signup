alter table public.acct_accounts add column if not exists bgm_data text;
drop function if exists public.acct_update_custom(text, text, text, text, text);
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
      'bgm_data', v_account.bgm_data,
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
revoke execute on function public.acct_update_custom(text, text, text, text, text, text) from public;
grant execute on function public.acct_update_custom(text, text, text, text, text, text) to anon, authenticated;
select column_name from information_schema.columns where table_schema='public' and table_name='acct_accounts' and column_name='bgm_data';