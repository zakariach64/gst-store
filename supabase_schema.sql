-- =====================================================================
-- 1. إنشاء الجداول الأساسية لمتجر GST - Groupe Solutions Techniques
-- =====================================================================

-- جدول صلاحيات المستخدمين (تحديد المديرين)
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text,
  phone text,
  wilaya text,
  role text not null default 'customer' check (role in ('customer', 'admin')),
  banned boolean not null default false,
  created_at timestamptz not null default now()
);

-- جدول التصنيفات
create table if not exists public.categories (
  id text primary key,
  name text not null,
  created_at timestamptz not null default now()
);

-- جدول المنتجات
create table if not exists public.products (
  id text primary key,
  name text not null,
  category text references public.categories(id) on delete set null,
  retail_price numeric not null default 0,
  wholesale_price numeric not null default 0,
  min_wholesale_qty integer default 3,
  stock integer not null default 0,
  description text default '',
  image_url text default '',
  icon text default '🔧',
  color text default 'linear-gradient(135deg,#0f2b5b,#1d4ed8)',
  created_at timestamptz not null default now()
);

-- جدول ألبومات الخدمات
create table if not exists public.services (
  id text primary key,
  title text not null,
  icon text default '🛠️',
  price text default 'حسب المعاينة',
  description text default '',
  photos jsonb not null default '[]'::jsonb,
  created_at timestamptz not null default now()
);

-- جدول الطلبات (منتجات + طلبات خدمات)
create table if not exists public.orders (
  id text primary key,
  customer_id uuid references auth.users(id) on delete set null,
  customer_name text not null,
  phone text not null,
  wilaya text not null,
  delivery_type text not null default 'home',
  delivery_fee numeric not null default 0,
  address text default '',
  is_service_request boolean not null default false,
  items jsonb not null default '[]'::jsonb,
  subtotal numeric not null default 0,
  total numeric not null default 0,
  status text not null default 'قيد الانتظار',
  stock_deducted boolean not null default false,
  cancelled_by text,
  completed_at timestamptz,
  created_at timestamptz not null default now()
);

-- جدول التعليقات والتقييمات
create table if not exists public.comments (
  id text primary key,
  product_id text not null references public.products(id) on delete cascade,
  author text not null,
  rating integer not null default 5 check (rating between 1 and 5),
  text text not null,
  date_label text default '',
  created_at timestamptz not null default now()
);

-- جدول الإعدادات العامة (اسم المتجر، الشعار، البانر، الولايات، أسعار التوصيل)
create table if not exists public.store_settings (
  id integer primary key default 1,
  store_name text not null default 'GST - Groupe Solutions Techniques',
  logo_url text default '',
  banner_url text default '',
  whatsapp text default '213550000000',
  min_wholesale_qty integer default 3,
  enabled_wilayas jsonb not null default '[]'::jsonb,
  delivery_prices jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);

insert into public.store_settings (id) values (1) on conflict (id) do nothing;

-- =====================================================================
-- 2. دالة مساعدة للتحقق هل المستخدم الحالي مدير (Admin)
-- =====================================================================
create or replace function public.is_admin()
returns boolean
language sql
security definer
stable
as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid() and role = 'admin'
  );
$$;

-- إنشاء سجل profile تلقائياً عند تسجيل مستخدم جديد
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
as $$
begin
  insert into public.profiles (id, full_name, phone, wilaya, role)
  values (
    new.id,
    coalesce(new.raw_user_meta_data->>'full_name', ''),
    coalesce(new.raw_user_meta_data->>'phone', ''),
    coalesce(new.raw_user_meta_data->>'wilaya', '47 - غرداية'),
    'customer'
  )
  on conflict (id) do nothing;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute procedure public.handle_new_user();

-- =====================================================================
-- 3. تفعيل سياسات الأمان Row Level Security (RLS)
-- =====================================================================
alter table public.profiles enable row level security;
alter table public.categories enable row level security;
alter table public.products enable row level security;
alter table public.services enable row level security;
alter table public.orders enable row level security;
alter table public.comments enable row level security;
alter table public.store_settings enable row level security;

-- Profiles
create policy "Users can view own profile or admin all"
  on public.profiles for select
  using (auth.uid() = id or public.is_admin());
create policy "Admin can update profiles"
  on public.profiles for update
  using (public.is_admin());

-- Categories (قراءة للجميع، تعديل للمدير فقط)
create policy "Public read categories" on public.categories for select using (true);
create policy "Admin write categories" on public.categories for all using (public.is_admin());

-- Products (قراءة للجميع، تعديل للمدير فقط)
create policy "Public read products" on public.products for select using (true);
create policy "Admin write products" on public.products for all using (public.is_admin());

-- Services (قراءة للجميع، تعديل للمدير فقط)
create policy "Public read services" on public.services for select using (true);
create policy "Admin write services" on public.services for all using (public.is_admin());

-- Store Settings (قراءة للجميع، تعديل للمدير فقط)
create policy "Public read settings" on public.store_settings for select using (true);
create policy "Admin write settings" on public.store_settings for all using (public.is_admin());

-- Comments (قراءة للجميع، إضافة للمسجلين، حذف للمدير فقط)
create policy "Public read comments" on public.comments for select using (true);
create policy "Authenticated insert comments" on public.comments for insert with check (auth.role() = 'authenticated');
create policy "Admin delete comments" on public.comments for delete using (public.is_admin());

-- Orders (إضافة متاحة للجميع، القراءة والتعديل للمدير أو صاحب الطلب)
create policy "Anyone can create order" on public.orders for insert with check (true);
create policy "Admin or owner read orders" on public.orders for select
  using (public.is_admin() or auth.uid() = customer_id);
create policy "Admin update orders" on public.orders for update using (public.is_admin());
create policy "Owner cancel pending order" on public.orders for update
  using (auth.uid() = customer_id and status = 'قيد الانتظار');

-- =====================================================================
-- 4. إعداد Storage لرفع صور المنتجات والخدمات والشعار والبانر
-- =====================================================================
insert into storage.buckets (id, name, public)
values ('gst-media', 'gst-media', true)
on conflict (id) do nothing;

create policy "Public view gst-media"
  on storage.objects for select
  using (bucket_id = 'gst-media');

create policy "Admin upload gst-media"
  on storage.objects for insert
  with check (bucket_id = 'gst-media' and public.is_admin());

create policy "Admin delete gst-media"
  on storage.objects for delete
  using (bucket_id = 'gst-media' and public.is_admin());

-- =====================================================================
-- 5. ملاحظة لترقية حسابك إلى مدير (Admin):
-- بعد إنشاء حسابك عبر واجهة الموقع أو لوحة Supabase Auth، نفّذ الأمر التالي:
-- update public.profiles set role = 'admin' where phone = '0550000000';
-- =====================================================================