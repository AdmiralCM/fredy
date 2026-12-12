-- Tabelle fuer gespeicherte Analysen (dctrace investigate --supabase)
create table if not exists public.investigations (
  id bigint generated always as identity primary key,
  created_at timestamptz not null default now(),
  indicator text not null,
  host text not null,
  ip inet not null,
  asn integer,
  as_name text,
  cloud_provider text,
  cloud_region text,
  lat double precision,
  lon double precision,
  radius_km double precision,
  verdict text,
  confidence real,
  report jsonb not null
);
create index if not exists investigations_ip_idx on public.investigations (ip);
create index if not exists investigations_asn_idx on public.investigations (asn);
-- Zugriff nur mit Service-Key (RLS aktiv, keine oeffentlichen Policies)
alter table public.investigations enable row level security;
