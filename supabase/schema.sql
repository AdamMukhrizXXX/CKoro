create extension if not exists pgcrypto;

create or replace function public.set_updated_at()
returns trigger
language plpgsql
as $$
begin
  new.updated_at = now();
  return new;
end;
$$;

create table if not exists public.workspaces (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
  name text not null check (char_length(name) between 1 and 80),
  github_repo text,
  supabase_project_ref text,
  drive_folder_id text,
  calendar_tag text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.ai_memory (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null references public.workspaces(id) on delete cascade,
  user_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
  key text not null check (char_length(key) between 1 and 120),
  summary text not null check (char_length(summary) > 0),
  compressed boolean not null default false,
  metadata jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (workspace_id, key)
);

create table if not exists public.ai_skills (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null references public.workspaces(id) on delete cascade,
  user_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
  name text not null check (char_length(name) between 1 and 120),
  description text not null default '',
  kind text not null check (kind in ('markdown', 'python')),
  content text not null check (char_length(content) > 0),
  active boolean not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (workspace_id, name)
);

create or replace function public.owns_workspace(target_workspace_id uuid)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1
    from public.workspaces
    where id = target_workspace_id
      and user_id = auth.uid()
  );
$$;

create index if not exists workspaces_user_id_idx on public.workspaces (user_id);
create index if not exists ai_memory_workspace_id_idx on public.ai_memory (workspace_id);
create index if not exists ai_memory_user_id_idx on public.ai_memory (user_id);
create index if not exists ai_skills_workspace_id_idx on public.ai_skills (workspace_id);
create index if not exists ai_skills_user_id_idx on public.ai_skills (user_id);

alter table public.workspaces enable row level security;
alter table public.ai_memory enable row level security;
alter table public.ai_skills enable row level security;

drop policy if exists workspaces_select_own on public.workspaces;
create policy workspaces_select_own on public.workspaces
  for select to authenticated
using (auth.uid() = user_id);

drop policy if exists workspaces_insert_own on public.workspaces;
create policy workspaces_insert_own on public.workspaces
  for insert to authenticated
  with check (auth.uid() = user_id);

drop policy if exists workspaces_update_own on public.workspaces;
create policy workspaces_update_own on public.workspaces
  for update to authenticated
using (auth.uid() = user_id)
  with check (auth.uid() = user_id);

drop policy if exists workspaces_delete_own on public.workspaces;
create policy workspaces_delete_own on public.workspaces
  for delete to authenticated
using (auth.uid() = user_id);

drop policy if exists ai_memory_select_own on public.ai_memory;
create policy ai_memory_select_own on public.ai_memory
  for select to authenticated
using (auth.uid() = user_id and public.owns_workspace(workspace_id));

drop policy if exists ai_memory_insert_own on public.ai_memory;
create policy ai_memory_insert_own on public.ai_memory
  for insert to authenticated
  with check (auth.uid() = user_id and public.owns_workspace(workspace_id));

drop policy if exists ai_memory_update_own on public.ai_memory;
create policy ai_memory_update_own on public.ai_memory
  for update to authenticated
using (auth.uid() = user_id and public.owns_workspace(workspace_id))
  with check (auth.uid() = user_id and public.owns_workspace(workspace_id));

drop policy if exists ai_memory_delete_own on public.ai_memory;
create policy ai_memory_delete_own on public.ai_memory
  for delete to authenticated
using (auth.uid() = user_id and public.owns_workspace(workspace_id));

drop policy if exists ai_skills_select_own on public.ai_skills;
create policy ai_skills_select_own on public.ai_skills
  for select to authenticated
using (auth.uid() = user_id and public.owns_workspace(workspace_id));

drop policy if exists ai_skills_insert_own on public.ai_skills;
create policy ai_skills_insert_own on public.ai_skills
  for insert to authenticated
  with check (auth.uid() = user_id and public.owns_workspace(workspace_id));

drop policy if exists ai_skills_update_own on public.ai_skills;
create policy ai_skills_update_own on public.ai_skills
  for update to authenticated
using (auth.uid() = user_id and public.owns_workspace(workspace_id))
  with check (auth.uid() = user_id and public.owns_workspace(workspace_id));

drop policy if exists ai_skills_delete_own on public.ai_skills;
create policy ai_skills_delete_own on public.ai_skills
  for delete to authenticated
using (auth.uid() = user_id and public.owns_workspace(workspace_id));

drop trigger if exists workspaces_set_updated_at on public.workspaces;
create trigger workspaces_set_updated_at
  before update on public.workspaces
  for each row execute function public.set_updated_at();

drop trigger if exists ai_memory_set_updated_at on public.ai_memory;
create trigger ai_memory_set_updated_at
  before update on public.ai_memory
  for each row execute function public.set_updated_at();

drop trigger if exists ai_skills_set_updated_at on public.ai_skills;
create trigger ai_skills_set_updated_at
  before update on public.ai_skills
  for each row execute function public.set_updated_at();

revoke all on function public.owns_workspace(uuid) from public, anon;
grant execute on function public.owns_workspace(uuid) to authenticated;
revoke all on public.workspaces, public.ai_memory, public.ai_skills from anon;
grant select, insert, update, delete on public.workspaces, public.ai_memory, public.ai_skills to authenticated;
