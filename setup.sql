-- Challenge #1: database setup
-- Run this whole file once in Supabase SQL Editor.
create extension if not exists pgcrypto;

-- Ensure the admin table exists and only the project owner can grant admin access.
create table if not exists public.challenge_admins (
  user_id uuid primary key references auth.users(id) on delete cascade
);
alter table public.challenge_admins enable row level security;
revoke all on public.challenge_admins from anon, authenticated;

create or replace function public.is_challenge_admin()
returns boolean language sql stable security definer
set search_path = public
as $$
  select exists (select 1 from public.challenge_admins where user_id = auth.uid());
$$;
revoke all on function public.is_challenge_admin() from public;
grant execute on function public.is_challenge_admin() to authenticated;

create table if not exists public.daily_questions (
  id bigint generated always as identity primary key,
  challenge_date date not null,
  question_no integer not null check (question_no between 1 and 3),
  question_text text not null,
  answer_hash text not null,
  unique (challenge_date, question_no)
);
create table if not exists public.daily_prizes (
  id bigint generated always as identity primary key,
  prize_code text not null,
  prize_label text not null
);
create table if not exists public.daily_prize_layout (
  challenge_date date not null,
  envelope_no integer not null check (envelope_no between 1 and 9),
  prize_id bigint references public.daily_prizes(id),
  primary key (challenge_date, envelope_no)
);
create table if not exists public.daily_attempts (
  id bigint generated always as identity primary key,
  visitor_id uuid not null,
  challenge_date date not null,
  completed_at timestamptz not null default now(),
  unique (visitor_id, challenge_date)
);

alter table public.daily_questions enable row level security;
alter table public.daily_prizes enable row level security;
alter table public.daily_prize_layout enable row level security;
alter table public.daily_attempts enable row level security;

-- Clear old policies so this script can safely be re-run.
drop policy if exists "Admin manage questions" on public.daily_questions;
drop policy if exists "Admin manage prizes" on public.daily_prizes;
drop policy if exists "Admin manage prize layout" on public.daily_prize_layout;

create policy "Admin manage questions" on public.daily_questions
for all to authenticated using (public.is_challenge_admin())
with check (public.is_challenge_admin());
create policy "Admin manage prizes" on public.daily_prizes
for all to authenticated using (public.is_challenge_admin())
with check (public.is_challenge_admin());
create policy "Admin manage prize layout" on public.daily_prize_layout
for all to authenticated using (public.is_challenge_admin())
with check (public.is_challenge_admin());

-- Add the nine agreed prizes if they are not already present.
insert into public.daily_prizes (prize_code, prize_label)
select v.code, v.label
from (values
 ('ZONK','ZONK'), ('ZONK','ZONK'), ('PAP3','PAP 3'), ('PAP4','PAP 4'),
 ('PAP5','PAP 5'), ('PAP7','PAP 7'), ('PAP10','PAP 10'), ('PAP14','PAP 14'),
 ('PAP25','PAP 25')
) as v(code,label)
where not exists (
  select 1 from public.daily_prizes p
  where p.prize_code = v.code and p.prize_label = v.label
);

-- Public RPC: questions only, never expose answer hashes.
create or replace function public.get_today_questions()
returns table(question_no integer, question_text text)
language sql stable security definer set search_path = public
as $$
  select q.question_no, q.question_text
  from public.daily_questions q
  where q.challenge_date = (now() at time zone 'Asia/Jakarta')::date
  order by q.question_no;
$$;
revoke all on function public.get_today_questions() from public;
grant execute on function public.get_today_questions() to anon, authenticated;

-- Public RPC: validate all answers and reserve one play for this browser UUID.
-- A successful play creates a stable daily randomized layout and returns the nine envelopes.
create or replace function public.submit_daily_answers(p_visitor_id uuid, p_answers text[])
returns table(envelope_no integer, prize_label text)
language plpgsql security definer set search_path = public
as $$
declare
  d date := (now() at time zone 'Asia/Jakarta')::date;
  q_count integer;
  correct_count integer;
begin
  if p_visitor_id is null or coalesce(array_length(p_answers,1),0) <> 3 then
    raise exception 'Isi ketiga jawaban terlebih dahulu.';
  end if;

  if exists (select 1 from public.daily_attempts a
             where a.visitor_id = p_visitor_id and a.challenge_date = d) then
    raise exception 'Kamu sudah menggunakan kesempatan hari ini.';
  end if;

  select count(*) into q_count from public.daily_questions where challenge_date = d;
  if q_count <> 3 then raise exception 'Pertanyaan hari ini belum lengkap.'; end if;

  select count(*) into correct_count
  from public.daily_questions q
  where q.challenge_date = d
    and encode(digest(lower(regexp_replace(trim(p_answers[q.question_no]), '\s+', ' ', 'g')), 'sha256'), 'hex')
        = q.answer_hash;

  if correct_count <> 3 then
    raise exception 'Masih ada jawaban yang belum tepat. Coba periksa lagi.';
  end if;

  insert into public.daily_attempts(visitor_id, challenge_date) values (p_visitor_id, d);

  if not exists (select 1 from public.daily_prize_layout where challenge_date = d) then
    insert into public.daily_prize_layout(challenge_date, envelope_no, prize_id)
    select d, row_number() over (), shuffled.id
    from (select id from public.daily_prizes order by gen_random_uuid()) shuffled;
  end if;

  return query
  select l.envelope_no, p.prize_label
  from public.daily_prize_layout l
  join public.daily_prizes p on p.id = l.prize_id
  where l.challenge_date = d
  order by l.envelope_no;
end;
$$;
revoke all on function public.submit_daily_answers(uuid,text[]) from public;
grant execute on function public.submit_daily_answers(uuid,text[]) to anon, authenticated;

-- Admin-only RPC to save today's questions. Answers are hashed server-side.
create or replace function public.admin_save_questions(p_questions text[], p_answers text[])
returns void language plpgsql security definer set search_path = public
as $$
declare d date := (now() at time zone 'Asia/Jakarta')::date;
begin
  if not public.is_challenge_admin() then raise exception 'Admin only.'; end if;
  if array_length(p_questions,1) <> 3 or array_length(p_answers,1) <> 3 then
    raise exception 'Harus mengisi tepat tiga pertanyaan dan jawaban.';
  end if;
  delete from public.daily_questions where challenge_date = d;
  insert into public.daily_questions(challenge_date, question_no, question_text, answer_hash)
  select d, n, trim(p_questions[n]),
    encode(digest(lower(regexp_replace(trim(p_answers[n]), '\s+', ' ', 'g')), 'sha256'), 'hex')
  from generate_series(1,3) n;
  delete from public.daily_prize_layout where challenge_date = d;
end;
$$;
revoke all on function public.admin_save_questions(text[],text[]) from public;
grant execute on function public.admin_save_questions(text[],text[]) to authenticated;

-- Allow the admin browser session to verify its own status.
create or replace function public.admin_status()
returns boolean language sql stable security definer set search_path = public
as $$ select public.is_challenge_admin(); $$;
revoke all on function public.admin_status() from public;
grant execute on function public.admin_status() to authenticated;

-- IMPORTANT: After running this SQL, add your own auth user to challenge_admins:
-- insert into public.challenge_admins(user_id)
-- select id from auth.users where email = 'YOUR_LOGIN_EMAIL';
