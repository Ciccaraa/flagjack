-- Flagjack: phone notifications.
-- Run once in Supabase: SQL Editor → New query → paste all of this → Run.
-- Run 0004, 0005, 0006 and 0007 first. Safe to run again.
--
-- How it works: when something happens (a message, a request to join, ...), a trigger calls
-- notify_golfer(). That saves a short-lived row in `notifications` and, if the person has a phone
-- registered, asks Expo's push service to deliver it. A problem here never blocks the thing
-- that caused it: the message still sends, the request still goes through.

do $$ begin
  if to_regclass('public.trip_requests') is null or to_regclass('public.post_comments') is null then
    raise exception 'Run 0005_clubs.sql and 0007_round_requests_and_recaps.sql first, then run this file again.';
  end if;
end $$;

-- Lets the database call Expo's push service.
create extension if not exists pg_net;

-- ═══════════════════════════ 1. Tables ═══════════════════════════
-- A phone's address for push. Nobody can read these through the app, not even their own.
create table if not exists public.push_tokens (
  token text primary key check (token ~ '^Expo(nent)?PushToken\[[A-Za-z0-9_-]{1,100}\]$'),
  user_id uuid not null references public.profiles (id) on delete cascade,
  updated_at timestamptz not null default now()
);
create index if not exists push_tokens_user on public.push_tokens (user_id);

-- What each golfer wants to hear about. No row means everything is on.
create table if not exists public.notification_settings (
  user_id uuid primary key default auth.uid() references public.profiles (id) on delete cascade,
  messages boolean not null default true, -- chat messages
  rounds boolean not null default true,   -- requests to join, answers, people leaving, cancellations
  friends boolean not null default true,  -- friend requests, and friends accepting yours
  replies boolean not null default true   -- replies to your posts
);

-- Recent notifications. The app shows these itself while it's open on a phone that can't get push.
create table if not exists public.notifications (
  id bigint generated always as identity primary key,
  user_id uuid not null references public.profiles (id) on delete cascade,
  actor_id uuid references public.profiles (id) on delete cascade, -- who caused it
  kind text not null check (kind in ('messages', 'rounds', 'friends', 'replies')),
  title text not null,
  body text not null,
  data jsonb not null default '{}', -- which screen to open: {"screen": "Chat", "id": "..."}
  created_at timestamptz not null default now()
);
create index if not exists notifications_pair on public.notifications (user_id, actor_id, created_at desc);
create index if not exists notifications_age on public.notifications (created_at);

alter table public.push_tokens enable row level security;
alter table public.notification_settings enable row level security;
alter table public.notifications enable row level security;
revoke all on public.push_tokens, public.notification_settings, public.notifications from anon, authenticated;
grant select, insert, update on public.notification_settings to authenticated;
grant select on public.notifications to authenticated;
drop policy if exists "notification settings own" on public.notification_settings;
create policy "notification settings own" on public.notification_settings for all to authenticated
  using (user_id = auth.uid()) with check (user_id = auth.uid());
drop policy if exists "notifications read own" on public.notifications;
create policy "notifications read own" on public.notifications for select to authenticated using (user_id = auth.uid());

-- ═══════════════════════════ 2. Phones ═══════════════════════════
-- Called when the app opens. If someone else was signed in on this phone before, it's yours now.
create or replace function public.save_push_token(new_token text)
returns void language plpgsql security definer set search_path = public as $$
declare me uuid := auth.uid();
begin
  if me is null then raise exception 'not signed in'; end if;
  insert into push_tokens (token, user_id) values (new_token, me)
    on conflict (token) do update set user_id = me, updated_at = now();
  delete from push_tokens where user_id = me and token not in (
    select token from push_tokens where user_id = me order by updated_at desc limit 5
  );
  -- Expo's recent answers name phones that deleted the app. Stop sending to those.
  begin
    delete from push_tokens where token <> new_token and token in (
      select (regexp_matches(r.content, 'Expo(?:nent)?PushToken\[[A-Za-z0-9_-]+\]', 'g'))[1]
      from net._http_response r where r.content like '%DeviceNotRegistered%'
    );
  exception when others then
    raise warning 'push token cleanup: %', sqlerrm;
  end;
end $$;

-- Called when you sign out, so the next person on this phone doesn't get your messages.
create or replace function public.remove_push_token(old_token text)
returns void language sql security definer set search_path = public as $$
  delete from push_tokens where token = old_token and user_id = auth.uid();
$$;

-- ═══════════════════════════ 3. Sending ═══════════════════════════
create or replace function public.notify_golfer(who uuid, actor uuid, kind text, title text, body text, data jsonb)
returns void language plpgsql security definer set search_path = public as $$
#variable_conflict use_column
declare wanted boolean; phones jsonb;
begin
  if who is null or who = actor then return; end if;
  -- While an account is being deleted its profile is already gone.
  if not exists (select 1 from profiles p where p.id = who) then return; end if;
  if actor is not null and (is_blocked(who, actor) or not exists (select 1 from profiles p where p.id = actor)) then return; end if;

  select case notify_golfer.kind when 'messages' then s.messages when 'rounds' then s.rounds when 'friends' then s.friends else s.replies end
    into wanted from notification_settings s where s.user_id = who;
  if wanted is false then return; end if;

  -- One person can't flood someone's phone: at most 30 in 10 minutes, and asking, taking it
  -- back and asking again only buzzes once an hour.
  if (select count(*) from notifications n where n.user_id = who and n.actor_id = actor and n.created_at > now() - interval '10 minutes') >= 30 then return; end if;
  if notify_golfer.kind <> 'messages' and exists (
    select 1 from notifications n where n.user_id = who and n.actor_id = actor and n.created_at > now() - interval '1 hour'
      and n.title = notify_golfer.title and n.body = notify_golfer.body and n.data = notify_golfer.data
  ) then return; end if;

  insert into notifications (user_id, actor_id, kind, title, body, data)
    values (who, actor, notify_golfer.kind, notify_golfer.title, notify_golfer.body, notify_golfer.data);
  -- Old ones aren't needed. "skip locked" keeps two people's clean-ups from waiting on each other.
  delete from notifications where id in (
    select n.id from notifications n where n.created_at < now() - interval '1 day' limit 200 for update skip locked
  );

  select jsonb_agg(t.token) into phones from push_tokens t where t.user_id = who;
  if phones is not null then
    perform net.http_post(
      url := 'https://exp.host/--/api/v2/push/send',
      headers := '{"Content-Type": "application/json", "Accept": "application/json"}'::jsonb,
      body := jsonb_build_object('to', phones, 'title', notify_golfer.title, 'body', notify_golfer.body, 'data', notify_golfer.data,
        'sound', 'default', 'priority', 'high', 'channelId', 'default')
    );
  end if;
exception when others then
  raise warning 'notify_golfer: %', sqlerrm;
end $$;

-- "Sat, Jan 3"
create or replace function public.short_day(d date)
returns text language sql stable set search_path = public as $$
  select to_char(d, 'FMDy, Mon FMDD');
$$;

-- ═══════════════════════════ 4. What sends one ═══════════════════════════
-- Chat messages, to everyone else in the chat.
create or replace function public.notify_message()
returns trigger language plpgsql security definer set search_path = public as $$
declare c chats; m uuid; heading text;
begin
  if new.system or new.sender_id is null then return new; end if;
  select * into c from chats where id = new.chat_id;
  heading := first_name(new.sender_id) || case when c.kind = 'dm' then '' when c.title = '' then ' in your group' else ' in ' || c.title end;
  for m in select user_id from chat_members where chat_id = new.chat_id and user_id <> new.sender_id loop
    perform notify_golfer(m, new.sender_id, 'messages', heading, left(new.body, 160), jsonb_build_object('screen', 'Chat', 'id', new.chat_id));
  end loop;
  return new;
end $$;
drop trigger if exists messages_notify on public.messages;
create trigger messages_notify after insert on public.messages for each row execute function public.notify_message();

-- Someone asks to join your round, and the host says no. (A yes is in notify_trip_member.)
create or replace function public.notify_trip_request()
returns trigger language plpgsql security definer set search_path = public as $$
declare x trips; d jsonb;
begin
  select * into x from trips where id = new.trip_id;
  d := jsonb_build_object('screen', 'Trip', 'id', x.id);
  if tg_op = 'INSERT' then
    if new.status = 'pending' then
      perform notify_golfer(x.host_id, new.user_id, 'rounds', first_name(new.user_id) || ' wants to join your ' || case x.kind when 'multi' then 'trip' else 'round' end,
        x.title || ', ' || short_day(x.start_date), d);
    end if;
  elsif old.status = 'pending' and new.status = 'declined' then
    perform notify_golfer(new.user_id, x.host_id, 'rounds', 'You’re not in this one', 'The host didn’t accept your request for ' || x.title || ', ' || short_day(x.start_date) || '.', d);
  end if;
  return new;
end $$;
drop trigger if exists trip_requests_notify on public.trip_requests;
create trigger trip_requests_notify after insert or update of status on public.trip_requests for each row execute function public.notify_trip_request();

-- The host let you in or added you; or, for the host, someone left.
create or replace function public.notify_trip_member()
returns trigger language plpgsql security definer set search_path = public as $$
declare x trips; me uuid := auth.uid();
begin
  if tg_op = 'INSERT' then
    select * into x from trips where id = new.trip_id;
    if new.user_id <> x.host_id and me is distinct from new.user_id then
      perform notify_golfer(new.user_id, x.host_id, 'rounds', 'You’re in: ' || x.title, first_name(x.host_id) || ' added you for ' || short_day(x.start_date) || '.', jsonb_build_object('screen', 'Trip', 'id', x.id));
    end if;
    return new;
  end if;
  select * into x from trips where id = old.trip_id;
  if x.id is not null and me = old.user_id and coalesce(x.end_date, x.start_date) >= local_today() then
    -- If the host left, host_id is already the next host.
    perform notify_golfer(x.host_id, old.user_id, 'rounds', first_name(old.user_id) || ' left ' || x.title, 'You’re the host, and a spot is open for ' || short_day(x.start_date) || '.', jsonb_build_object('screen', 'Trip', 'id', x.id));
  end if;
  return old;
end $$;
drop trigger if exists trip_members_notify on public.trip_members;
create trigger trip_members_notify after insert or delete on public.trip_members for each row execute function public.notify_trip_member();

-- A round that hasn't been played is cancelled: tell everyone in it or waiting to get in.
create or replace function public.notify_trip_cancelled()
returns trigger language plpgsql security definer set search_path = public as $$
declare m uuid;
begin
  if coalesce(old.end_date, old.start_date) >= local_today() then
    for m in select user_id from trip_members where trip_id = old.id
        union select user_id from trip_requests where trip_id = old.id and status = 'pending' loop
      if m <> old.host_id then
        perform notify_golfer(m, null, 'rounds', 'Cancelled: ' || old.title, 'It was planned for ' || short_day(old.start_date) || '.', jsonb_build_object('screen', 'Home'));
      end if;
    end loop;
  end if;
  return old;
end $$;
drop trigger if exists trips_notify_cancelled on public.trips;
create trigger trips_notify_cancelled before delete on public.trips for each row execute function public.notify_trip_cancelled();

-- Friend requests, and yours being accepted.
create or replace function public.notify_friendship()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  if tg_op = 'INSERT' and new.status = 'pending' then
    perform notify_golfer(new.addressee, new.requester, 'friends', first_name(new.requester) || ' sent you a friend request', 'See their game and answer.', jsonb_build_object('screen', 'Golfer', 'id', new.requester));
  elsif tg_op = 'UPDATE' and old.status = 'pending' and new.status = 'accepted' then
    perform notify_golfer(new.requester, new.addressee, 'friends', 'You and ' || first_name(new.addressee) || ' are friends', 'They accepted your request. Plan a round together.', jsonb_build_object('screen', 'Golfer', 'id', new.addressee));
  end if;
  return new;
end $$;
drop trigger if exists friendships_notify on public.friendships;
create trigger friendships_notify after insert or update of status on public.friendships for each row execute function public.notify_friendship();

-- Replies to your post.
create or replace function public.notify_comment()
returns trigger language plpgsql security definer set search_path = public as $$
declare author uuid;
begin
  select author_id into author from posts where id = new.post_id;
  perform notify_golfer(author, new.author_id, 'replies', first_name(new.author_id) || ' replied to your post', left(new.body, 160), jsonb_build_object('screen', 'Post', 'id', new.post_id));
  return new;
end $$;
drop trigger if exists post_comments_notify on public.post_comments;
create trigger post_comments_notify after insert on public.post_comments for each row execute function public.notify_comment();

-- ═══════════════════════════ 5. Access ═══════════════════════════
-- Only the database itself sends notifications; the app can only register its own phone.
revoke execute on function
  public.notify_golfer(uuid, uuid, text, text, text, jsonb), public.short_day(date), public.notify_message(), public.notify_trip_request(),
  public.notify_trip_member(), public.notify_trip_cancelled(), public.notify_friendship(), public.notify_comment(),
  public.save_push_token(text), public.remove_push_token(text)
from public, anon, authenticated;
grant execute on function public.save_push_token(text), public.remove_push_token(text) to authenticated;

do $$ begin
  if not exists (select 1 from pg_publication_tables where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'notifications') then
    alter publication supabase_realtime add table public.notifications;
  end if;
end $$;
notify pgrst, 'reload schema';
