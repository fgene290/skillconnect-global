-- SkillConnect marketplace feature schema
-- Run this entire file once in Supabase Dashboard > SQL Editor.
begin;

alter table public.profiles
  add column if not exists account_type text not null default 'client',
  add column if not exists portfolio_url text,
  add column if not exists avatar_url text;

create table if not exists public.services (
  id uuid primary key default gen_random_uuid(),
  provider_id uuid not null references public.profiles(id) on delete cascade,
  title text not null check (length(trim(title)) between 3 and 120),
  category text not null,
  description text not null default '',
  price numeric(12,2) not null default 0 check (price >= 0),
  currency text not null default 'USD',
  delivery_days integer not null default 7 check (delivery_days between 1 and 365),
  is_active boolean not null default true,
  created_at timestamptz not null default now()
);

create table if not exists public.orders (
  id uuid primary key default gen_random_uuid(),
  service_id uuid references public.services(id) on delete set null,
  client_id uuid not null references public.profiles(id) on delete cascade,
  provider_id uuid not null references public.profiles(id) on delete cascade,
  service_title text not null,
  requirements text not null default '',
  amount numeric(12,2) not null default 0,
  currency text not null default 'USD',
  status text not null default 'pending'
    check (status in ('pending','accepted','in_progress','completed','cancelled')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.messages (
  id uuid primary key default gen_random_uuid(),
  order_id uuid references public.orders(id) on delete cascade,
  sender_id uuid not null references public.profiles(id) on delete cascade,
  recipient_id uuid not null references public.profiles(id) on delete cascade,
  body text not null check (length(trim(body)) between 1 and 4000),
  created_at timestamptz not null default now(),
  read_at timestamptz
);

create table if not exists public.reviews (
  id uuid primary key default gen_random_uuid(),
  order_id uuid not null unique references public.orders(id) on delete cascade,
  client_id uuid not null references public.profiles(id) on delete cascade,
  provider_id uuid not null references public.profiles(id) on delete cascade,
  rating integer not null check (rating between 1 and 5),
  comment text not null default '',
  created_at timestamptz not null default now()
);

create table if not exists public.favorites (
  user_id uuid not null references public.profiles(id) on delete cascade,
  service_id uuid not null references public.services(id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (user_id, service_id)
);

create table if not exists public.notifications (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  title text not null,
  body text not null default '',
  link text not null default 'dashboard.html',
  created_at timestamptz not null default now(),
  read_at timestamptz
);

create table if not exists public.payments (
  id uuid primary key default gen_random_uuid(),
  order_id uuid not null unique references public.orders(id) on delete cascade,
  payer_id uuid not null references public.profiles(id) on delete cascade,
  provider_id uuid not null references public.profiles(id) on delete cascade,
  amount numeric(12,2) not null check (amount >= 0),
  currency text not null default 'USD',
  status text not null default 'pending'
    check (status in ('pending','processing','paid','failed','refunded')),
  gateway text,
  gateway_reference text,
  checkout_url text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists services_active_category_idx on public.services(is_active, category);
create index if not exists orders_client_created_idx on public.orders(client_id, created_at desc);
create index if not exists orders_provider_created_idx on public.orders(provider_id, created_at desc);
create index if not exists messages_recipient_created_idx on public.messages(recipient_id, created_at desc);
create index if not exists notifications_user_created_idx on public.notifications(user_id, created_at desc);

alter table public.profiles enable row level security;
alter table public.services enable row level security;
alter table public.orders enable row level security;
alter table public.messages enable row level security;
alter table public.reviews enable row level security;
alter table public.favorites enable row level security;
alter table public.notifications enable row level security;
alter table public.payments enable row level security;

-- Remove only policies created by this migration so it can safely be re-run.
drop policy if exists "profiles admin read all" on public.profiles;
create policy "profiles admin read all" on public.profiles
for select using (auth.jwt()->'app_metadata'->>'role' = 'admin');

drop policy if exists "services public and owner read" on public.services;
drop policy if exists "providers manage own services" on public.services;
drop policy if exists "orders participants read" on public.orders;
drop policy if exists "clients create orders" on public.orders;
drop policy if exists "orders participants update" on public.orders;
drop policy if exists "messages participants read" on public.messages;
drop policy if exists "send messages as self" on public.messages;
drop policy if exists "recipients mark messages read" on public.messages;
drop policy if exists "reviews public read" on public.reviews;
drop policy if exists "clients review completed orders" on public.reviews;
drop policy if exists "favorites own rows" on public.favorites;
drop policy if exists "notifications own rows" on public.notifications;
drop policy if exists "payment participants read" on public.payments;

create policy "services public and owner read" on public.services
for select using (is_active or provider_id = auth.uid() or auth.jwt()->'app_metadata'->>'role' = 'admin');
create policy "providers manage own services" on public.services
for all using (provider_id = auth.uid() or auth.jwt()->'app_metadata'->>'role' = 'admin')
with check (provider_id = auth.uid() or auth.jwt()->'app_metadata'->>'role' = 'admin');

create policy "orders participants read" on public.orders
for select using (client_id = auth.uid() or provider_id = auth.uid() or auth.jwt()->'app_metadata'->>'role' = 'admin');
create policy "clients create orders" on public.orders
for insert with check (
  client_id = auth.uid()
  and exists (select 1 from public.services s where s.id = service_id and s.provider_id = provider_id and s.is_active)
);
create policy "orders participants update" on public.orders
for update using (client_id = auth.uid() or provider_id = auth.uid() or auth.jwt()->'app_metadata'->>'role' = 'admin')
with check (client_id = auth.uid() or provider_id = auth.uid() or auth.jwt()->'app_metadata'->>'role' = 'admin');

create policy "messages participants read" on public.messages
for select using (sender_id = auth.uid() or recipient_id = auth.uid() or auth.jwt()->'app_metadata'->>'role' = 'admin');
create policy "send messages as self" on public.messages
for insert with check (
  sender_id = auth.uid()
  and exists (select 1 from public.orders o
    where o.id = order_id
      and (o.client_id = auth.uid() or o.provider_id = auth.uid())
      and (o.client_id = recipient_id or o.provider_id = recipient_id))
);
create policy "recipients mark messages read" on public.messages
for update using (recipient_id = auth.uid()) with check (recipient_id = auth.uid());

create policy "reviews public read" on public.reviews for select using (true);
create policy "clients review completed orders" on public.reviews
for insert with check (
  client_id = auth.uid()
  and exists (select 1 from public.orders o where o.id = order_id
    and o.client_id = auth.uid() and o.provider_id = provider_id and o.status = 'completed')
);

create policy "favorites own rows" on public.favorites
for all using (user_id = auth.uid()) with check (user_id = auth.uid());
create policy "notifications own rows" on public.notifications
for all using (user_id = auth.uid()) with check (user_id = auth.uid());
create policy "payment participants read" on public.payments
for select using (payer_id = auth.uid() or provider_id = auth.uid() or auth.jwt()->'app_metadata'->>'role' = 'admin');

-- Create in-app notifications for new orders and messages.
create or replace function public.skillconnect_notify_order()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  insert into public.notifications(user_id,title,body,link)
  values (new.provider_id,'New service request',new.service_title,'dashboard.html#orders');
  return new;
end; $$;

drop trigger if exists skillconnect_order_notification on public.orders;
create trigger skillconnect_order_notification after insert on public.orders
for each row execute function public.skillconnect_notify_order();

create or replace function public.skillconnect_notify_message()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  insert into public.notifications(user_id,title,body,link)
  values (new.recipient_id,'New message',left(new.body,160),'dashboard.html#messages');
  return new;
end; $$;

drop trigger if exists skillconnect_message_notification on public.messages;
create trigger skillconnect_message_notification after insert on public.messages
for each row execute function public.skillconnect_notify_message();

commit;
