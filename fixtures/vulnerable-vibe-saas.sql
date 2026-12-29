-- Vulnerable Vibe-Coded Supabase Multi-Tenant SaaS Migration
-- Demonstrates all 12 RowFence RLS & Zero-Downtime Migration rules (RF-RLS-001..008, RF-MIG-001..004)

-- 1. Public table missing ENABLE ROW LEVEL SECURITY (RF-RLS-001)
CREATE TABLE public.api_keys (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  key_prefix text NOT NULL,
  key_hash text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

-- 2. Projects table with blanket USING (true) permissive policy (RF-RLS-002, RF-RLS-008)
CREATE TABLE public.projects (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  name text NOT NULL
);

ALTER TABLE public.projects ENABLE ROW LEVEL SECURITY;

CREATE POLICY "projects_open_read"
  ON public.projects
  AS PERMISSIVE
  FOR SELECT
  TO authenticated
  USING (true);

-- 3. Invoices table trusting user-modifiable user_metadata (RF-RLS-003, RF-RLS-008)
CREATE TABLE public.invoices (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL,
  amount_cents integer NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;

CREATE POLICY "invoices_admin_meta"
  ON public.invoices
  FOR ALL
  TO authenticated
  USING ((auth.jwt() -> 'user_metadata' ->> 'org_id')::uuid = org_id)
  WITH CHECK ((auth.jwt() -> 'user_metadata' ->> 'org_id')::uuid = org_id);

-- 4. SECURITY DEFINER function missing explicit SET search_path = '' (RF-RLS-004)
CREATE OR REPLACE FUNCTION public.promote_workspace_owner(target_org uuid, target_user uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
AS $body$
BEGIN
  -- Simulated helper inside dollar-quoted function body
  PERFORM 1;
END;
$body$;

-- 5. Messages policy omitting TO <role> -> defaults to PUBLIC (exposes anon!) (RF-RLS-005)
CREATE TABLE public.messages (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL,
  body text NOT NULL
);

ALTER TABLE public.messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.messages FORCE ROW LEVEL SECURITY;

CREATE POLICY "messages_owner_all"
  ON public.messages
  FOR ALL
  USING (auth.uid() = user_id)
  WITH CHECK (auth.uid() = user_id);

CREATE INDEX CONCURRENTLY idx_messages_user_id ON public.messages (user_id);

-- 6. Documents UPDATE policy missing WITH CHECK (cross-tenant ownership hijack) + unindexed user_id (RF-RLS-006, RF-MIG-004)
CREATE TABLE public.documents (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL,
  title text NOT NULL
);

ALTER TABLE public.documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.documents FORCE ROW LEVEL SECURITY;

CREATE POLICY "documents_update_no_check"
  ON public.documents
  FOR UPDATE
  TO authenticated
  USING (auth.uid() = user_id);

-- 7. Sensitive table granted directly to anon (RF-RLS-007)
CREATE TABLE public.payments (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  amount_cents integer NOT NULL
);

ALTER TABLE public.payments ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.payments FORCE ROW LEVEL SECURITY;

GRANT ALL ON TABLE public.payments TO anon;

-- 8. Supabase Storage bucket policy missing folder/owner scoping (RF-RLS-008)
CREATE POLICY "avatars_unscoped_read"
  ON storage.objects
  FOR SELECT
  TO authenticated
  USING (bucket_id = 'avatars');

-- 9. Non-concurrent index locks writes in production (RF-MIG-001)
CREATE INDEX idx_invoices_created_at ON public.invoices (created_at);

-- 10. ADD COLUMN NOT NULL without DEFAULT breaks zero-downtime deploy (RF-MIG-002)
CREATE TABLE public.profiles (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL
);

ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.profiles FORCE ROW LEVEL SECURITY;
ALTER TABLE public.profiles ADD COLUMN billing_tier text NOT NULL;

CREATE POLICY "profiles_self_select"
  ON public.profiles
  FOR SELECT
  TO authenticated
  USING ((SELECT auth.uid()) = user_id);

CREATE INDEX CONCURRENTLY idx_profiles_user_id ON public.profiles (user_id);

-- 11. Unguarded destructive DROP TABLE (RF-MIG-003)
DROP TABLE public.legacy_sessions;
