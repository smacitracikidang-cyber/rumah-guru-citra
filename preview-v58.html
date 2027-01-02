-- RGC V58: Chat Internal, Notifikasi, dan penyimpanan ilustrasi asesmen
-- Jalankan satu kali di Supabase SQL Editor setelah meninjau backup proyek.
-- Tidak mengubah tabel auth/profiles/asesmen yang sudah ada.

begin;

-- 1) Bucket gambar asesmen. Public read dipakai agar gambar dapat tampil pada pratinjau/tautan soal.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('assessment-images', 'assessment-images', true, 2097152, array['image/jpeg','image/png','image/webp'])
on conflict (id) do update set
  public = excluded.public,
  file_size_limit = excluded.file_size_limit,
  allowed_mime_types = excluded.allowed_mime_types;

drop policy if exists "RGC V58 upload own assessment images" on storage.objects;
create policy "RGC V58 upload own assessment images"
on storage.objects for insert to authenticated
with check (bucket_id = 'assessment-images' and (storage.foldername(name))[1] = auth.uid()::text);

drop policy if exists "RGC V58 update own assessment images" on storage.objects;
create policy "RGC V58 update own assessment images"
on storage.objects for update to authenticated
using (bucket_id = 'assessment-images' and (storage.foldername(name))[1] = auth.uid()::text)
with check (bucket_id = 'assessment-images' and (storage.foldername(name))[1] = auth.uid()::text);

drop policy if exists "RGC V58 delete own assessment images" on storage.objects;
create policy "RGC V58 delete own assessment images"
on storage.objects for delete to authenticated
using (bucket_id = 'assessment-images' and (storage.foldername(name))[1] = auth.uid()::text);

-- 2) Direktori pengguna aktif untuk pilihan penerima chat.
create or replace function public.rgc_chat_user_directory()
returns table(id uuid, full_name text, email text, role text)
language sql
stable
security definer
set search_path = public
as $$
  select p.id, p.full_name, p.email, p.role
  from public.profiles p
  where coalesce(p.is_active, true) = true
  order by p.full_name nulls last, p.email;
$$;
revoke all on function public.rgc_chat_user_directory() from public;
grant execute on function public.rgc_chat_user_directory() to authenticated;

-- 3) Tabel percakapan, anggota, pesan, dan notifikasi.
create table if not exists public.rgc_chat_conversations (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  conversation_type text not null check (conversation_type in ('direct','group','announcement')),
  created_by uuid not null references auth.users(id) on delete restrict,
  created_at timestamptz not null default now()
);

create table if not exists public.rgc_chat_members (
  conversation_id uuid not null references public.rgc_chat_conversations(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  joined_at timestamptz not null default now(),
  last_read_at timestamptz,
  primary key (conversation_id, user_id)
);

create table if not exists public.rgc_chat_messages (
  id uuid primary key default gen_random_uuid(),
  conversation_id uuid not null references public.rgc_chat_conversations(id) on delete cascade,
  sender_id uuid not null references auth.users(id) on delete restrict,
  body text not null check (char_length(trim(body)) between 1 and 10000),
  created_at timestamptz not null default now()
);

create table if not exists public.rgc_chat_notifications (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  conversation_id uuid not null references public.rgc_chat_conversations(id) on delete cascade,
  message_id uuid not null references public.rgc_chat_messages(id) on delete cascade,
  is_read boolean not null default false,
  created_at timestamptz not null default now(),
  unique (user_id, message_id)
);

create index if not exists rgc_chat_members_user_idx on public.rgc_chat_members(user_id);
create index if not exists rgc_chat_messages_conversation_created_idx on public.rgc_chat_messages(conversation_id, created_at);
create index if not exists rgc_chat_notifications_user_unread_idx on public.rgc_chat_notifications(user_id, is_read, created_at desc);

alter table public.rgc_chat_conversations enable row level security;
alter table public.rgc_chat_members enable row level security;
alter table public.rgc_chat_messages enable row level security;
alter table public.rgc_chat_notifications enable row level security;

-- Helper SECURITY DEFINER mencegah policy RLS membaca tabel anggota secara rekursif.
create or replace function public.rgc_chat_is_member(p_conversation_id uuid)
returns boolean language sql stable security definer set search_path=public
as $$ select exists (select 1 from public.rgc_chat_members m where m.conversation_id=p_conversation_id and m.user_id=auth.uid()); $$;
create or replace function public.rgc_chat_is_creator(p_conversation_id uuid)
returns boolean language sql stable security definer set search_path=public
as $$ select exists (select 1 from public.rgc_chat_conversations c where c.id=p_conversation_id and c.created_by=auth.uid()); $$;
create or replace function public.rgc_chat_can_announce()
returns boolean language sql stable security definer set search_path=public
as $$ select exists (select 1 from public.profiles p where p.id=auth.uid() and lower(p.role) in ('admin','kepala_sekolah')); $$;
revoke all on function public.rgc_chat_is_member(uuid) from public;
revoke all on function public.rgc_chat_is_creator(uuid) from public;
revoke all on function public.rgc_chat_can_announce() from public;
grant execute on function public.rgc_chat_is_member(uuid) to authenticated;
grant execute on function public.rgc_chat_is_creator(uuid) to authenticated;
grant execute on function public.rgc_chat_can_announce() to authenticated;

-- Conversation: hanya anggota dapat membaca; pembuat membuat percakapan.
drop policy if exists "RGC V58 members read conversations" on public.rgc_chat_conversations;
create policy "RGC V58 members read conversations" on public.rgc_chat_conversations
for select to authenticated using (
  public.rgc_chat_is_member(id)
);
drop policy if exists "RGC V58 create conversations" on public.rgc_chat_conversations;
create policy "RGC V58 create conversations" on public.rgc_chat_conversations
for insert to authenticated with check (
  created_by = auth.uid() and (
    conversation_type <> 'announcement' or public.rgc_chat_can_announce()
  )
);

-- Anggota: anggota dapat melihat daftar anggota; hanya pembuat percakapan yang dapat menambahkan anggota.
drop policy if exists "RGC V58 members read members" on public.rgc_chat_members;
create policy "RGC V58 members read members" on public.rgc_chat_members
for select to authenticated using (
  public.rgc_chat_is_member(conversation_id)
);
drop policy if exists "RGC V58 creator adds members" on public.rgc_chat_members;
create policy "RGC V58 creator adds members" on public.rgc_chat_members
for insert to authenticated with check (
  public.rgc_chat_is_creator(conversation_id)
);
drop policy if exists "RGC V58 users update own read marker" on public.rgc_chat_members;
create policy "RGC V58 users update own read marker" on public.rgc_chat_members
for update to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());

-- Pesan: hanya anggota dapat membaca; pengirim harus dirinya sendiri dan anggota percakapan.
drop policy if exists "RGC V58 members read messages" on public.rgc_chat_messages;
create policy "RGC V58 members read messages" on public.rgc_chat_messages
for select to authenticated using (
  public.rgc_chat_is_member(conversation_id)
);
drop policy if exists "RGC V58 members send messages" on public.rgc_chat_messages;
create policy "RGC V58 members send messages" on public.rgc_chat_messages
for insert to authenticated with check (
  sender_id = auth.uid() and public.rgc_chat_is_member(conversation_id)
);

-- Notifikasi: pengguna hanya membaca/memperbarui notifikasi miliknya.
drop policy if exists "RGC V58 users read own notifications" on public.rgc_chat_notifications;
create policy "RGC V58 users read own notifications" on public.rgc_chat_notifications
for select to authenticated using (user_id = auth.uid());
drop policy if exists "RGC V58 users update own notifications" on public.rgc_chat_notifications;
create policy "RGC V58 users update own notifications" on public.rgc_chat_notifications
for update to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());

-- Trigger membuat notifikasi untuk seluruh anggota selain pengirim.
create or replace function public.rgc_chat_create_notifications()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  insert into public.rgc_chat_notifications(user_id, conversation_id, message_id)
  select m.user_id, new.conversation_id, new.id
  from public.rgc_chat_members m
  where m.conversation_id = new.conversation_id
    and m.user_id <> new.sender_id
  on conflict (user_id, message_id) do nothing;
  return new;
end;
$$;
drop trigger if exists trg_rgc_chat_create_notifications on public.rgc_chat_messages;
create trigger trg_rgc_chat_create_notifications
after insert on public.rgc_chat_messages
for each row execute function public.rgc_chat_create_notifications();

-- Aktifkan Realtime untuk tabel yang dipakai UI (abaikan jika sudah menjadi anggota publication).
do $$
begin
  if not exists (select 1 from pg_publication_tables where pubname='supabase_realtime' and schemaname='public' and tablename='rgc_chat_messages') then
    alter publication supabase_realtime add table public.rgc_chat_messages;
  end if;
  if not exists (select 1 from pg_publication_tables where pubname='supabase_realtime' and schemaname='public' and tablename='rgc_chat_notifications') then
    alter publication supabase_realtime add table public.rgc_chat_notifications;
  end if;
end $$;

-- Hak akses tabel untuk role aplikasi.
grant select, insert on public.rgc_chat_conversations to authenticated;
grant select, insert, update on public.rgc_chat_members to authenticated;
grant select, insert on public.rgc_chat_messages to authenticated;
grant select, update on public.rgc_chat_notifications to authenticated;

commit;

-- Catatan: bucket gambar dibuat publik untuk memudahkan pemuatan gambar di lembar soal.
-- Jangan menyimpan gambar berisi data pribadi/sensitif siswa. Hapus file yatim secara berkala
-- setelah memastikan URL tersebut tidak lagi dipakai oleh soal aktif/arsip.
