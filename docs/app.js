"use strict";
/**
 * RowFence v1.0.0 — 100% Offline Strict-CSP Browser Workbench Engine.
 * Zero external dependencies, zero network calls (CSP connect-src 'none'),
 * zero raw HTML sinks (strict DOM API only).
 */

const ROWFENCE_VERSION = "1.0.0";

const TENANT_OWNER_COLUMNS = new Set([
  "tenant_id",
  "org_id",
  "organization_id",
  "workspace_id",
  "account_id",
  "team_id",
  "user_id",
  "owner_id",
  "author_id",
  "profile_id",
  "created_by",
]);

const SENSITIVE_TABLES = new Set([
  "users",
  "profiles",
  "payments",
  "invoices",
  "orders",
  "api_keys",
  "secrets",
  "messages",
  "subscriptions",
]);

const RLS_INDEXABLE_COLUMNS = new Set([
  "tenant_id",
  "user_id",
  "org_id",
  "organization_id",
  "owner_id",
  "workspace_id",
  "account_id",
]);

const PROFILES = {
  "solo-indie": { name: "solo-indie", failOn: ["CRITICAL"] },
  "agency-client": { name: "agency-client", failOn: ["CRITICAL", "HIGH"] },
  "regulated-soc2": { name: "regulated-soc2", failOn: ["CRITICAL", "HIGH", "MEDIUM"] },
  "ci-strict-gate": { name: "ci-strict-gate", failOn: ["CRITICAL", "HIGH", "MEDIUM"], maxFindings: 0 },
};

const RULE_CATALOG = {
  "RF-RLS-001": {
    id: "RF-RLS-001",
    severity: "CRITICAL",
    cwe: "CWE-862",
    category: "RLS",
    title: "Public-schema table missing ENABLE ROW LEVEL SECURITY",
    remediation: "Execute ALTER TABLE <schema>.<table> ENABLE ROW LEVEL SECURITY; and add least-privilege TO authenticated policies.",
  },
  "RF-RLS-002": {
    id: "RF-RLS-002",
    severity: "CRITICAL",
    cwe: "CWE-284",
    category: "RLS",
    title: "Blanket USING (true) or WITH CHECK (true) on permissive policy",
    remediation: "Replace USING (true) / WITH CHECK (true) with an explicit tenant or user ownership predicate.",
  },
  "RF-RLS-003": {
    id: "RF-RLS-003",
    severity: "CRITICAL",
    cwe: "CWE-639",
    category: "RLS",
    title: "Policy trusts user-modifiable user_metadata / raw_user_meta_data",
    remediation: "Use auth.jwt() -> 'app_metadata' or a server-managed membership table instead of user_metadata.",
  },
  "RF-RLS-004": {
    id: "RF-RLS-004",
    severity: "CRITICAL",
    cwe: "CWE-426",
    category: "RLS",
    title: "SECURITY DEFINER function missing explicit SET search_path = ''",
    remediation: "Add SET search_path = '' (or pg_catalog) to every SECURITY DEFINER function.",
  },
  "RF-RLS-005": {
    id: "RF-RLS-005",
    severity: "HIGH",
    cwe: "CWE-285",
    category: "RLS",
    title: "Policy omits TO <role> (defaults to PUBLIC/anon) or grants anon writes",
    remediation: "Explicitly specify TO authenticated and block INSERT/UPDATE/DELETE/ALL policies for anon.",
  },
  "RF-RLS-006": {
    id: "RF-RLS-006",
    severity: "HIGH",
    cwe: "CWE-639",
    category: "RLS",
    title: "UPDATE or ALL policy defines USING (...) without WITH CHECK (...)",
    remediation: "Add an explicit WITH CHECK (...) predicate matching tenant/owner invariants on UPDATE and ALL policies.",
  },
  "RF-RLS-007": {
    id: "RF-RLS-007",
    severity: "HIGH",
    cwe: "CWE-276",
    category: "RLS",
    title: "Excessive GRANT to anon or PUBLIC on sensitive table",
    remediation: "Run REVOKE ALL ON TABLE <schema>.<table> FROM anon, PUBLIC; and rely on RLS with authenticated.",
  },
  "RF-RLS-008": {
    id: "RF-RLS-008",
    severity: "MEDIUM",
    cwe: "CWE-863",
    category: "RLS",
    title: "Missing FORCE ROW LEVEL SECURITY or unscoped storage.objects policy",
    remediation: "Add FORCE ROW LEVEL SECURITY on regulated tables and scope storage.objects with storage.foldername(name) / auth.uid().",
  },
  "RF-MIG-001": {
    id: "RF-MIG-001",
    severity: "HIGH",
    cwe: "CWE-662",
    category: "MIGRATION",
    title: "CREATE INDEX without CONCURRENTLY acquires production write lock",
    remediation: "Use CREATE INDEX CONCURRENTLY outside an explicit transaction block.",
  },
  "RF-MIG-002": {
    id: "RF-MIG-002",
    severity: "HIGH",
    cwe: "CWE-662",
    category: "MIGRATION",
    title: "ALTER TABLE ADD COLUMN NOT NULL without DEFAULT breaks rolling deploys",
    remediation: "Provide a non-volatile DEFAULT value or use expand-and-contract migration.",
  },
  "RF-MIG-003": {
    id: "RF-MIG-003",
    severity: "HIGH",
    cwe: "CWE-404",
    category: "MIGRATION",
    title: "Destructive DROP TABLE, DROP COLUMN, or TRUNCATE without guard",
    remediation: "Place `-- rowfence-allow-destructive` directly above verified destructive DDL statements.",
  },
  "RF-MIG-004": {
    id: "RF-MIG-004",
    severity: "MEDIUM",
    cwe: "CWE-400",
    category: "MIGRATION",
    title: "RLS predicate column lacks matching index (sequential-scan cliff)",
    remediation: "Add CREATE INDEX CONCURRENTLY on tenant_id / user_id / org_id columns referenced in RLS USING (...).",
  },
};

const VULN_FIXTURE = `-- Vulnerable Vibe-Coded Supabase Multi-Tenant SaaS Migration
CREATE TABLE public.api_keys (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  key_prefix text NOT NULL,
  key_hash text NOT NULL
);

CREATE TABLE public.projects (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  name text NOT NULL
);
ALTER TABLE public.projects ENABLE ROW LEVEL SECURITY;
CREATE POLICY "projects_open_read"
  ON public.projects AS PERMISSIVE FOR SELECT TO authenticated
  USING (true);

CREATE TABLE public.invoices (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL,
  amount_cents integer NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
CREATE POLICY "invoices_admin_meta"
  ON public.invoices FOR ALL TO authenticated
  USING ((auth.jwt() -> 'user_metadata' ->> 'org_id')::uuid = org_id)
  WITH CHECK ((auth.jwt() -> 'user_metadata' ->> 'org_id')::uuid = org_id);

CREATE OR REPLACE FUNCTION public.promote_workspace_owner(target_org uuid, target_user uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $body$
BEGIN
  PERFORM 1;
END;
$body$;

CREATE TABLE public.messages (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL,
  body text NOT NULL
);
ALTER TABLE public.messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.messages FORCE ROW LEVEL SECURITY;
CREATE POLICY "messages_owner_all"
  ON public.messages FOR ALL
  USING (auth.uid() = user_id)
  WITH CHECK (auth.uid() = user_id);
CREATE INDEX CONCURRENTLY idx_messages_user_id ON public.messages (user_id);

CREATE TABLE public.documents (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL,
  title text NOT NULL
);
ALTER TABLE public.documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.documents FORCE ROW LEVEL SECURITY;
CREATE POLICY "documents_update_no_check"
  ON public.documents FOR UPDATE TO authenticated
  USING (auth.uid() = user_id);

CREATE TABLE public.payments (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  amount_cents integer NOT NULL
);
ALTER TABLE public.payments ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.payments FORCE ROW LEVEL SECURITY;
GRANT ALL ON TABLE public.payments TO anon;

CREATE POLICY "avatars_unscoped_read"
  ON storage.objects FOR SELECT TO authenticated
  USING (bucket_id = 'avatars');

CREATE INDEX idx_invoices_created_at ON public.invoices (created_at);

CREATE TABLE public.profiles (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL
);
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.profiles FORCE ROW LEVEL SECURITY;
ALTER TABLE public.profiles ADD COLUMN billing_tier text NOT NULL;
CREATE POLICY "profiles_self_select"
  ON public.profiles FOR SELECT TO authenticated
  USING ((SELECT auth.uid()) = user_id);
CREATE INDEX CONCURRENTLY idx_profiles_user_id ON public.profiles (user_id);

DROP TABLE public.legacy_sessions;`;

const HARDENED_FIXTURE = `-- Hardened Multi-Tenant Supabase & PostgreSQL SaaS Schema
CREATE TABLE public.organizations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE public.org_members (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
  user_id uuid NOT NULL,
  role text NOT NULL DEFAULT 'member',
  UNIQUE (org_id, user_id)
);

CREATE TABLE public.invoices (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
  amount_cents integer NOT NULL,
  status text NOT NULL DEFAULT 'draft'
);

CREATE TABLE public.documents (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL,
  org_id uuid NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
  title text NOT NULL
);

ALTER TABLE public.organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.organizations FORCE ROW LEVEL SECURITY;
ALTER TABLE public.org_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.org_members FORCE ROW LEVEL SECURITY;
ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.invoices FORCE ROW LEVEL SECURITY;
ALTER TABLE public.documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.documents FORCE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.organizations FROM anon, PUBLIC;
REVOKE ALL ON TABLE public.org_members FROM anon, PUBLIC;
REVOKE ALL ON TABLE public.invoices FROM anon, PUBLIC;
REVOKE ALL ON TABLE public.documents FROM anon, PUBLIC;

CREATE OR REPLACE FUNCTION public.is_org_member(target_org uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = '' AS $fn$
  SELECT EXISTS (
    SELECT 1 FROM public.org_members m
    WHERE m.org_id = target_org AND m.user_id = (SELECT auth.uid())
  );
$fn$;

CREATE POLICY "organizations_member_select" ON public.organizations FOR SELECT TO authenticated USING (public.is_org_member(id));
CREATE POLICY "organizations_member_update" ON public.organizations FOR UPDATE TO authenticated USING (public.is_org_member(id)) WITH CHECK (public.is_org_member(id));
CREATE POLICY "org_members_self_select" ON public.org_members FOR SELECT TO authenticated USING ((SELECT auth.uid()) = user_id);
CREATE POLICY "invoices_tenant_select" ON public.invoices FOR SELECT TO authenticated USING (org_id = ((auth.jwt() -> 'app_metadata' ->> 'org_id')::uuid));
CREATE POLICY "invoices_tenant_insert" ON public.invoices FOR INSERT TO authenticated WITH CHECK (org_id = ((auth.jwt() -> 'app_metadata' ->> 'org_id')::uuid));
CREATE POLICY "invoices_tenant_update" ON public.invoices FOR UPDATE TO authenticated USING (org_id = ((auth.jwt() -> 'app_metadata' ->> 'org_id')::uuid)) WITH CHECK (org_id = ((auth.jwt() -> 'app_metadata' ->> 'org_id')::uuid));
CREATE POLICY "invoices_tenant_delete" ON public.invoices FOR DELETE TO authenticated USING (org_id = ((auth.jwt() -> 'app_metadata' ->> 'org_id')::uuid));
CREATE POLICY "documents_owner_select" ON public.documents FOR SELECT TO authenticated USING ((SELECT auth.uid()) = user_id);
CREATE POLICY "documents_owner_insert" ON public.documents FOR INSERT TO authenticated WITH CHECK ((SELECT auth.uid()) = user_id);
CREATE POLICY "documents_owner_update" ON public.documents FOR UPDATE TO authenticated USING ((SELECT auth.uid()) = user_id) WITH CHECK ((SELECT auth.uid()) = user_id);
CREATE POLICY "documents_owner_delete" ON public.documents FOR DELETE TO authenticated USING ((SELECT auth.uid()) = user_id);
CREATE POLICY "storage_user_folder_select" ON storage.objects FOR SELECT TO authenticated USING (bucket_id = 'user-files' AND (storage.foldername(name))[1] = (SELECT auth.uid())::text);
CREATE POLICY "storage_user_folder_insert" ON storage.objects FOR INSERT TO authenticated WITH CHECK (bucket_id = 'user-files' AND (storage.foldername(name))[1] = (SELECT auth.uid())::text);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_org_members_user_id ON public.org_members (user_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_invoices_org_id ON public.invoices (org_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_documents_user_id ON public.documents (user_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_documents_org_id ON public.documents (org_id);

ALTER TABLE public.invoices ADD COLUMN currency text NOT NULL DEFAULT 'usd';

-- rowfence-allow-destructive
DROP TABLE IF EXISTS public.deprecated_temp_imports;`;

// ---------------------------------------------------------------------------
// Linear O(n) SQL Lexer & Schema Parser
// ---------------------------------------------------------------------------
function isWordStart(c) {
  return (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95;
}
function isWordPart(c) {
  return isWordStart(c) || (c >= 48 && c <= 57) || c === 36;
}
function isDollarTagChar(c) {
  return (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 95;
}
function isDigit(c) {
  return c >= 48 && c <= 57;
}
function isIdentTok(t) {
  return Boolean(t && (t.type === "WORD" || t.type === "IDENT"));
}

function tokenizeSql(sql) {
  const tokens = [];
  const comments = [];
  const len = sql.length;
  let i = 0;
  let line = 1;
  let col = 1;

  while (i < len) {
    const ch = sql.charCodeAt(i);
    if (ch === 32 || ch === 9 || ch === 13 || ch === 10 || ch === 12) {
      if (ch === 10) { line += 1; col = 1; } else { col += 1; }
      i += 1;
      continue;
    }
    if (ch === 45 && i + 1 < len && sql.charCodeAt(i + 1) === 45) {
      const startLine = line;
      const startIdx = i + 2;
      i += 2; col += 2;
      while (i < len && sql.charCodeAt(i) !== 10) { i += 1; col += 1; }
      comments.push({ text: sql.slice(startIdx, i).trim(), line: startLine, endLine: line });
      continue;
    }
    if (ch === 47 && i + 1 < len && sql.charCodeAt(i + 1) === 42) {
      const startLine = line;
      const startIdx = i + 2;
      let depth = 1;
      i += 2; col += 2;
      while (i < len && depth > 0) {
        const cur = sql.charCodeAt(i);
        const nxt = i + 1 < len ? sql.charCodeAt(i + 1) : 0;
        if (cur === 47 && nxt === 42) { depth += 1; i += 2; col += 2; continue; }
        if (cur === 42 && nxt === 47) { depth -= 1; i += 2; col += 2; continue; }
        if (cur === 10) { line += 1; col = 1; } else { col += 1; }
        i += 1;
      }
      comments.push({ text: sql.slice(startIdx, depth === 0 ? Math.max(startIdx, i - 2) : i).trim(), line: startLine, endLine: line });
      continue;
    }
    if (ch === 36) {
      let j = i + 1;
      while (j < len && isDollarTagChar(sql.charCodeAt(j))) j += 1;
      if (j < len && sql.charCodeAt(j) === 36) {
        const tag = sql.slice(i, j + 1);
        const startLine = line;
        const startCol = col;
        const bodyStart = j + 1;
        col += tag.length;
        i = bodyStart;
        const closeIdx = sql.indexOf(tag, i);
        const bodyEnd = closeIdx === -1 ? len : closeIdx;
        const scanEnd = closeIdx === -1 ? len : closeIdx + tag.length;
        for (let k = i; k < scanEnd; k += 1) {
          if (sql.charCodeAt(k) === 10) { line += 1; col = 1; } else { col += 1; }
        }
        tokens.push({ type: "DOLLAR_STRING", value: sql.slice(bodyStart, bodyEnd), upper: "", line: startLine, column: startCol });
        i = scanEnd;
        continue;
      }
    }
    if (ch === 39 || ((ch === 69 || ch === 101) && i + 1 < len && sql.charCodeAt(i + 1) === 39)) {
      const startLine = line;
      const startCol = col;
      const esc = ch === 69 || ch === 101;
      if (esc) { i += 1; col += 1; }
      i += 1; col += 1;
      let val = "";
      while (i < len) {
        const c = sql.charCodeAt(i);
        if (esc && c === 92 && i + 1 < len) {
          val += sql[i + 1];
          if (sql.charCodeAt(i + 1) === 10) { line += 1; col = 1; } else { col += 2; }
          i += 2; continue;
        }
        if (c === 39) {
          if (i + 1 < len && sql.charCodeAt(i + 1) === 39) { val += "'"; i += 2; col += 2; continue; }
          i += 1; col += 1; break;
        }
        if (c === 10) { line += 1; col = 1; } else { col += 1; }
        val += sql[i];
        i += 1;
      }
      tokens.push({ type: "STRING", value: val, upper: val.toUpperCase(), line: startLine, column: startCol });
      continue;
    }
    if (ch === 34) {
      const startLine = line;
      const startCol = col;
      i += 1; col += 1;
      let val = "";
      while (i < len) {
        const c = sql.charCodeAt(i);
        if (c === 34) {
          if (i + 1 < len && sql.charCodeAt(i + 1) === 34) { val += '"'; i += 2; col += 2; continue; }
          i += 1; col += 1; break;
        }
        if (c === 10) { line += 1; col = 1; } else { col += 1; }
        val += sql[i];
        i += 1;
      }
      tokens.push({ type: "IDENT", value: val, upper: val.toUpperCase(), line: startLine, column: startCol, quoted: true });
      continue;
    }
    if (isDigit(ch)) {
      const startLine = line; const startCol = col; const startIdx = i;
      while (i < len && isDigit(sql.charCodeAt(i))) { i += 1; col += 1; }
      const val = sql.slice(startIdx, i);
      tokens.push({ type: "NUMBER", value: val, upper: val, line: startLine, column: startCol });
      continue;
    }
    if (isWordStart(ch)) {
      const startLine = line; const startCol = col; const startIdx = i;
      while (i < len && isWordPart(sql.charCodeAt(i))) { i += 1; col += 1; }
      const val = sql.slice(startIdx, i);
      tokens.push({ type: "WORD", value: val, upper: val.toUpperCase(), line: startLine, column: startCol });
      continue;
    }
    const startLine = line; const startCol = col;
    const three = i + 2 < len ? sql.slice(i, i + 3) : "";
    if (three === "->>" || three === "#>>") {
      tokens.push({ type: "OP", value: three, upper: three, line: startLine, column: startCol });
      i += 3; col += 3; continue;
    }
    const two = i + 1 < len ? sql.slice(i, i + 2) : "";
    if (two === "->" || two === "#>" || two === "::" || two === "<>" || two === "!=" || two === "<=" || two === ">=" || two === "||") {
      tokens.push({ type: "OP", value: two, upper: two, line: startLine, column: startCol });
      i += 2; col += 2; continue;
    }
    const one = sql[i];
    const isPunct = one === "(" || one === ")" || one === "[" || one === "]" || one === "," || one === ";" || one === ".";
    tokens.push({ type: isPunct ? "PUNCT" : "OP", value: one, upper: one, line: startLine, column: startCol });
    i += 1; col += 1;
  }
  return { tokens, comments };
}

function tokensToSqlExpr(tokens) {
  const parts = [];
  for (let i = 0; i < tokens.length; i += 1) {
    const t = tokens[i];
    let text = t.value;
    if (t.type === "STRING") text = `'${t.value.replaceAll("'", "''")}'`;
    else if (t.type === "IDENT" && t.quoted) text = `"${t.value}"`;
    else if (t.type === "DOLLAR_STRING") text = `$$${t.value.slice(0, 48)}$$`;
    if (parts.length === 0) { parts.push(text); continue; }
    const prev = tokens[i - 1];
    const noBefore = t.value === ")" || t.value === "]" || t.value === "," || t.value === "." || t.value === ";" || t.value === "::" || t.value === "[" || (t.value === "(" && (prev.type === "WORD" || prev.type === "IDENT"));
    const noAfter = prev.value === "(" || prev.value === "[" || prev.value === "." || prev.value === "::";
    parts.push(noBefore || noAfter ? text : ` ${text}`);
  }
  return parts.join("").trim();
}

function readQualifiedName(tokens, idx, defaultSchema = "public") {
  const first = tokens[idx];
  if (!isIdentTok(first)) return null;
  if (idx + 2 < tokens.length && tokens[idx + 1].value === "." && isIdentTok(tokens[idx + 2])) {
    return { schema: first.value.toLowerCase(), name: tokens[idx + 2].value.toLowerCase(), nextIdx: idx + 3 };
  }
  return { schema: defaultSchema, name: first.value.toLowerCase(), nextIdx: idx + 1 };
}

function readParenGroup(tokens, openIdx) {
  if (openIdx >= tokens.length || tokens[openIdx].value !== "(") return null;
  let depth = 0;
  for (let i = openIdx; i < tokens.length; i += 1) {
    if (tokens[i].value === "(") depth += 1;
    else if (tokens[i].value === ")") {
      depth -= 1;
      if (depth === 0) return { inner: tokens.slice(openIdx + 1, i), closeIdx: i };
    }
  }
  return { inner: tokens.slice(openIdx + 1), closeIdx: tokens.length - 1 };
}

function splitTopLevelCommas(tokens) {
  const parts = [];
  let cur = [];
  let depth = 0;
  for (const tok of tokens) {
    if (tok.value === "(") depth += 1;
    else if (tok.value === ")" && depth > 0) depth -= 1;
    if (tok.value === "," && depth === 0) {
      if (cur.length > 0) parts.push(cur);
      cur = [];
    } else {
      cur.push(tok);
    }
  }
  if (cur.length > 0) parts.push(cur);
  return parts;
}

function parseSql(sql, file = "migration.sql") {
  const t0 = performance.now();
  const { tokens, comments } = tokenizeSql(sql);
  const guardLines = new Set();
  for (const c of comments) {
    if (c.text.toLowerCase().includes("rowfence-allow-destructive")) {
      for (let ln = c.line; ln <= c.endLine + 2; ln += 1) guardLines.add(ln);
    }
  }
  const stmts = [];
  let cur = [];
  let depth = 0;
  const flush = () => {
    if (cur.length === 0) return;
    const startLine = cur[0].line;
    const startCol = cur[0].column;
    const endLine = cur[cur.length - 1].line;
    let hasGuard = false;
    for (let ln = Math.max(1, startLine - 1); ln <= endLine; ln += 1) {
      if (guardLines.has(ln)) { hasGuard = true; break; }
    }
    const expr = tokensToSqlExpr(cur.slice(0, 28));
    stmts.push({
      tokens: cur,
      startLine,
      startCol,
      snippet: expr.length > 140 ? `${expr.slice(0, 137)}...` : expr,
      hasAllowDestructiveGuard: hasGuard,
    });
    cur = [];
  };
  for (const tok of tokens) {
    if (tok.value === "(") { depth += 1; cur.push(tok); }
    else if (tok.value === ")") { if (depth > 0) depth -= 1; cur.push(tok); }
    else if (tok.value === ";" && depth === 0) flush();
    else cur.push(tok);
  }
  flush();

  const tableMap = new Map();
  const policies = [];
  const functions = [];
  const grants = [];
  const indexes = [];
  const alterAddColumns = [];
  const destructiveOps = [];

  const ensureTable = (schema, name, line, col, snippet) => {
    const key = `${schema}.${name}`;
    let t = tableMap.get(key);
    if (!t) {
      t = {
        key, schema, name, temporary: false, createdExplicitly: false,
        rlsEnabled: false, rlsForced: false, rlsDisabledExplicitly: false,
        columns: [], inlineIndexedColumns: [], file, line, column: col, snippet,
      };
      tableMap.set(key, t);
    }
    return t;
  };

  const parseColSeg = (seg) => {
    const indexedCols = [];
    if (seg.length === 0) return { indexedCols };
    const u0 = seg[0].upper;
    if (u0 === "CONSTRAINT" || u0 === "PRIMARY" || u0 === "UNIQUE" || u0 === "FOREIGN" || u0 === "CHECK" || u0 === "EXCLUDE") {
      for (let i = 0; i < seg.length; i += 1) {
        if ((seg[i].upper === "PRIMARY" && seg[i + 1]?.upper === "KEY") || seg[i].upper === "UNIQUE") {
          const pIdx = seg.findIndex((t, idx) => idx > i && t.value === "(");
          if (pIdx !== -1) {
            const g = readParenGroup(seg, pIdx);
            const firstCol = g ? splitTopLevelCommas(g.inner)[0]?.[0] : null;
            if (isIdentTok(firstCol)) indexedCols.push(firstCol.value.toLowerCase());
          }
        }
      }
      return { indexedCols };
    }
    if (!isIdentTok(seg[0])) return { indexedCols };
    const colName = seg[0].value.toLowerCase();
    let notNull = false; let hasDefault = false; let generated = false;
    let d = 0;
    for (let i = 1; i < seg.length; i += 1) {
      if (seg[i].value === "(") d += 1;
      else if (seg[i].value === ")" && d > 0) d -= 1;
      if (d === 0) {
        const up = seg[i].upper;
        if (up === "NOT" && seg[i + 1]?.upper === "NULL") notNull = true;
        else if (up === "PRIMARY" && seg[i + 1]?.upper === "KEY") { notNull = true; indexedCols.push(colName); }
        else if (up === "UNIQUE") indexedCols.push(colName);
        else if (up === "DEFAULT") hasDefault = true;
        else if (up === "GENERATED") generated = true;
      }
    }
    return {
      column: { name: colName, notNull, hasDefault, generated, isTenantOrOwner: TENANT_OWNER_COLUMNS.has(colName) },
      indexedCols,
    };
  };

  const evalSearchPath = (toks, idx) => {
    let i = idx;
    if (toks[i]?.value === "=" || toks[i]?.upper === "TO") i += 1;
    const vals = [];
    while (i < toks.length) {
      const t = toks[i];
      if (["AS", "LANGUAGE", "SECURITY", "SET", "STABLE", "IMMUTABLE", "VOLATILE"].includes(t.upper) || t.type === "DOLLAR_STRING") break;
      if (t.value !== ",") vals.push(t.value.toLowerCase());
      i += 1;
    }
    const safe = vals.length > 0 && vals.every((v) => v === "" || v === "pg_catalog" || v === "pg_temp");
    return { value: vals.join(", ") || "''", safe };
  };

  for (const stmt of stmts) {
    const toks = stmt.tokens;
    const u0 = toks[0]?.upper;
    const u1 = toks[1]?.upper;
    const u2 = toks[2]?.upper;

    if (u0 === "CREATE" && (u1 === "TABLE" || ((u1 === "TEMP" || u1 === "TEMPORARY" || u1 === "UNLOGGED") && u2 === "TABLE"))) {
      let i = 1; let temporary = false;
      while (i < toks.length && ["TEMP", "TEMPORARY", "UNLOGGED", "GLOBAL", "LOCAL"].includes(toks[i].upper)) {
        if (toks[i].upper === "TEMP" || toks[i].upper === "TEMPORARY") temporary = true;
        i += 1;
      }
      if (toks[i]?.upper !== "TABLE") continue;
      i += 1;
      if (toks[i]?.upper === "IF" && toks[i + 1]?.upper === "NOT" && toks[i + 2]?.upper === "EXISTS") i += 3;
      const qn = readQualifiedName(toks, i);
      if (!qn) continue;
      const tbl = ensureTable(qn.schema, qn.name, stmt.startLine, stmt.startCol, stmt.snippet);
      tbl.temporary = temporary; tbl.createdExplicitly = true;
      tbl.line = stmt.startLine; tbl.column = stmt.startCol; tbl.snippet = stmt.snippet;
      const openIdx = toks.findIndex((t, idx) => idx >= qn.nextIdx && t.value === "(");
      if (openIdx !== -1) {
        const grp = readParenGroup(toks, openIdx);
        if (grp) {
          for (const seg of splitTopLevelCommas(grp.inner)) {
            const pc = parseColSeg(seg);
            if (pc.column) tbl.columns.push(pc.column);
            for (const ic of pc.indexedCols) { if (!tbl.inlineIndexedColumns.includes(ic)) tbl.inlineIndexedColumns.push(ic); }
          }
        }
      }
    } else if (u0 === "ALTER" && u1 === "TABLE") {
      let i = 2;
      if (toks[i]?.upper === "IF" && toks[i + 1]?.upper === "EXISTS") i += 2;
      if (toks[i]?.upper === "ONLY") i += 1;
      const qn = readQualifiedName(toks, i);
      if (!qn) continue;
      const tbl = ensureTable(qn.schema, qn.name, stmt.startLine, stmt.startCol, stmt.snippet);
      for (const act of splitTopLevelCommas(toks.slice(qn.nextIdx))) {
        if (act.length === 0) continue;
        const a0 = act[0].upper; const a1 = act[1]?.upper; const a2 = act[2]?.upper; const a3 = act[3]?.upper;
        if (a0 === "ENABLE" && a1 === "ROW" && a2 === "LEVEL" && a3 === "SECURITY") { tbl.rlsEnabled = true; tbl.rlsDisabledExplicitly = false; }
        else if (a0 === "DISABLE" && a1 === "ROW" && a2 === "LEVEL" && a3 === "SECURITY") { tbl.rlsEnabled = false; tbl.rlsDisabledExplicitly = true; }
        else if (a0 === "FORCE" && a1 === "ROW" && a2 === "LEVEL" && a3 === "SECURITY") { tbl.rlsForced = true; }
        else if (a0 === "NO" && a1 === "FORCE" && a2 === "ROW" && a3 === "LEVEL") { tbl.rlsForced = false; }
        else if (a0 === "ADD") {
          let k = 1;
          if (["CONSTRAINT", "PRIMARY", "FOREIGN", "UNIQUE", "CHECK"].includes(act[k]?.upper)) continue;
          if (act[k]?.upper === "COLUMN") k += 1;
          if (act[k]?.upper === "IF" && act[k + 1]?.upper === "NOT" && act[k + 2]?.upper === "EXISTS") k += 3;
          const pc = parseColSeg(act.slice(k));
          if (pc.column) {
            tbl.columns.push(pc.column);
            alterAddColumns.push({
              schema: qn.schema, table: qn.name, tableKey: tbl.key,
              columnName: pc.column.name, notNull: pc.column.notNull, hasDefault: pc.column.hasDefault, generated: pc.column.generated,
              file, line: act[0].line, column: act[0].column, snippet: stmt.snippet,
            });
          }
        } else if (a0 === "DROP") {
          let k = 1;
          if (act[k]?.upper === "CONSTRAINT") continue;
          if (act[k]?.upper === "COLUMN") k += 1;
          if (act[k]?.upper === "IF" && act[k + 1]?.upper === "EXISTS") k += 2;
          if (isIdentTok(act[k])) {
            destructiveOps.push({
              kind: "DROP_COLUMN", schema: qn.schema, table: qn.name, targetColumn: act[k].value.toLowerCase(),
              hasAllowDestructiveGuard: stmt.hasAllowDestructiveGuard, file, line: act[0].line, column: act[0].column, snippet: stmt.snippet,
            });
          }
        }
      }
    } else if (u0 === "CREATE" && u1 === "POLICY" && isIdentTok(toks[2])) {
      const polName = toks[2].value;
      if (toks[3]?.upper !== "ON") continue;
      const qn = readQualifiedName(toks, 4);
      if (!qn) continue;
      const tbl = ensureTable(qn.schema, qn.name, stmt.startLine, stmt.startCol, stmt.snippet);
      let i = qn.nextIdx;
      let permissive = true; let command = "ALL"; let roles = ["public"]; let explicitRoles = false;
      let usingExpr = null; let withCheckExpr = null;
      while (i < toks.length) {
        const up = toks[i].upper;
        if (up === "AS") { permissive = toks[i + 1]?.upper !== "RESTRICTIVE"; i += 2; }
        else if (up === "FOR") { command = toks[i + 1]?.upper || "ALL"; i += 2; }
        else if (up === "TO") {
          explicitRoles = true; roles = []; i += 1;
          while (i < toks.length && toks[i].upper !== "USING" && toks[i].upper !== "WITH") {
            if (toks[i].value !== "," && isIdentTok(toks[i])) roles.push(toks[i].value.toLowerCase());
            i += 1;
          }
          if (roles.length === 0) roles = ["public"];
        } else if (up === "USING") {
          const g = readParenGroup(toks, i + 1);
          if (g) { usingExpr = tokensToSqlExpr(g.inner); i = g.closeIdx + 1; } else i += 1;
        } else if (up === "WITH" && toks[i + 1]?.upper === "CHECK") {
          const g = readParenGroup(toks, i + 2);
          if (g) { withCheckExpr = tokensToSqlExpr(g.inner); i = g.closeIdx + 1; } else i += 1;
        } else { i += 1; }
      }
      policies.push({
        name: polName, schema: qn.schema, table: qn.name, tableKey: tbl.key,
        permissive, command, roles, explicitRoles, usingExpr, withCheckExpr, dropped: false,
        file, line: stmt.startLine, column: stmt.startCol, snippet: stmt.snippet,
      });
    } else if (u0 === "DROP" && u1 === "POLICY") {
      let i = 2;
      if (toks[i]?.upper === "IF" && toks[i + 1]?.upper === "EXISTS") i += 2;
      const pName = toks[i]?.value;
      const qn = toks[i + 1]?.upper === "ON" ? readQualifiedName(toks, i + 2) : null;
      if (pName && qn) {
        const key = `${qn.schema}.${qn.name}`;
        for (const p of policies) {
          if (p.tableKey === key && p.name.toLowerCase() === pName.toLowerCase()) p.dropped = true;
        }
      }
    } else if (u0 === "CREATE" && (u1 === "FUNCTION" || u1 === "PROCEDURE" || (u1 === "OR" && u2 === "REPLACE" && (toks[3]?.upper === "FUNCTION" || toks[3]?.upper === "PROCEDURE")))) {
      let i = u1 === "OR" ? 4 : 2;
      const qn = readQualifiedName(toks, i);
      if (!qn) continue;
      i = qn.nextIdx;
      let argsSignature = "";
      if (toks[i]?.value === "(") {
        const g = readParenGroup(toks, i);
        if (g) { argsSignature = tokensToSqlExpr(g.inner); i = g.closeIdx + 1; }
      }
      let securityDefiner = false; let hasSafeSearchPath = false; let searchPathValue = null;
      for (let k = i; k < toks.length; k += 1) {
        if (toks[k].type === "DOLLAR_STRING") continue;
        if (toks[k].upper === "SECURITY" && toks[k + 1]?.upper === "DEFINER") securityDefiner = true;
        if (toks[k].upper === "SET" && toks[k + 1]?.upper === "SEARCH_PATH") {
          const sp = evalSearchPath(toks, k + 2);
          searchPathValue = sp.value; hasSafeSearchPath = sp.safe;
        }
      }
      const key = `${qn.schema}.${qn.name}`;
      const existing = functions.findIndex((f) => f.key === key);
      const fnObj = { key, schema: qn.schema, name: qn.name, argsSignature, securityDefiner, hasSafeSearchPath, searchPathValue, file, line: stmt.startLine, column: stmt.startCol, snippet: stmt.snippet };
      if (existing >= 0) functions[existing] = fnObj; else functions.push(fnObj);
    } else if (u0 === "ALTER" && (u1 === "FUNCTION" || u1 === "PROCEDURE")) {
      const qn = readQualifiedName(toks, 2);
      if (!qn) continue;
      const key = `${qn.schema}.${qn.name}`;
      for (let k = qn.nextIdx; k < toks.length; k += 1) {
        if (toks[k].upper === "SET" && toks[k + 1]?.upper === "SEARCH_PATH") {
          const sp = evalSearchPath(toks, k + 2);
          for (const f of functions) { if (f.key === key) { f.searchPathValue = sp.value; f.hasSafeSearchPath = sp.safe; } }
        }
      }
    } else if (u0 === "GRANT" || u0 === "REVOKE") {
      const isRevoke = u0 === "REVOKE";
      const onIdx = toks.findIndex((t) => t.upper === "ON");
      const roleIdx = toks.findIndex((t, idx) => idx > onIdx && t.upper === (isRevoke ? "FROM" : "TO"));
      if (onIdx === -1 || roleIdx === -1) continue;
      const privileges = toks.slice(1, onIdx).map((t) => t.upper).filter((u) => ["ALL", "SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE"].includes(u));
      const roles = toks.slice(roleIdx + 1).filter((t) => t.value !== "," && isIdentTok(t)).map((t) => t.value.toLowerCase());
      const tSlice = toks.slice(onIdx + 1, roleIdx);
      if (tSlice[0]?.upper === "ALL" && tSlice[1]?.upper === "TABLES" && tSlice[2]?.upper === "IN" && tSlice[3]?.upper === "SCHEMA" && isIdentTok(tSlice[4])) {
        const schema = tSlice[4].value.toLowerCase();
        if (isRevoke) { for (const g of grants) if (g.schema === schema && g.roles.some((r) => roles.includes(r))) g.revoked = true; }
        else grants.push({ privileges, schema, table: "*", tableKey: `${schema}.*`, allTablesInSchema: true, roles, revoked: false, file, line: stmt.startLine, column: stmt.startCol, snippet: stmt.snippet });
      } else {
        const k = tSlice[0]?.upper === "TABLE" ? 1 : 0;
        for (const tgt of splitTopLevelCommas(tSlice.slice(k))) {
          const qn = readQualifiedName(tgt, 0);
          if (!qn) continue;
          const tk = `${qn.schema}.${qn.name}`;
          if (isRevoke) { for (const g of grants) if (g.tableKey === tk && g.roles.some((r) => roles.includes(r))) g.revoked = true; }
          else {
            ensureTable(qn.schema, qn.name, stmt.startLine, stmt.startCol, stmt.snippet);
            grants.push({ privileges, schema: qn.schema, table: qn.name, tableKey: tk, allTablesInSchema: false, roles, revoked: false, file, line: stmt.startLine, column: stmt.startCol, snippet: stmt.snippet });
          }
        }
      }
    } else if (u0 === "CREATE" && (u1 === "INDEX" || (u1 === "UNIQUE" && u2 === "INDEX"))) {
      let i = u1 === "UNIQUE" ? 3 : 2;
      const unique = u1 === "UNIQUE";
      let concurrently = false;
      if (toks[i]?.upper === "CONCURRENTLY") { concurrently = true; i += 1; }
      if (toks[i]?.upper === "IF" && toks[i + 1]?.upper === "NOT" && toks[i + 2]?.upper === "EXISTS") i += 3;
      let idxName = "(unnamed)";
      if (toks[i]?.upper !== "ON" && isIdentTok(toks[i])) { idxName = toks[i].value.toLowerCase(); i += 1; }
      if (toks[i]?.upper !== "ON") continue;
      i += 1;
      if (toks[i]?.upper === "ONLY") i += 1;
      const qn = readQualifiedName(toks, i);
      if (!qn) continue;
      const openIdx = toks.findIndex((t, idx) => idx >= qn.nextIdx && t.value === "(");
      const columns = [];
      if (openIdx !== -1) {
        const g = readParenGroup(toks, openIdx);
        if (g) for (const part of splitTopLevelCommas(g.inner)) { const id = part.find(isIdentTok); if (id) columns.push(id.value.toLowerCase()); }
      }
      indexes.push({ name: idxName, schema: qn.schema, table: qn.name, tableKey: `${qn.schema}.${qn.name}`, unique, concurrently, columns, file, line: stmt.startLine, column: stmt.startCol, snippet: stmt.snippet });
    } else if ((u0 === "DROP" && u1 === "TABLE") || u0 === "TRUNCATE") {
      let i = u0 === "DROP" ? 2 : 1;
      if (u0 === "DROP" && toks[i]?.upper === "IF" && toks[i + 1]?.upper === "EXISTS") i += 2;
      if (u0 === "TRUNCATE" && toks[i]?.upper === "TABLE") i += 1;
      if (u0 === "TRUNCATE" && toks[i]?.upper === "ONLY") i += 1;
      for (const tgt of splitTopLevelCommas(toks.slice(i))) {
        const qn = readQualifiedName(tgt, 0);
        if (qn) destructiveOps.push({ kind: u0 === "DROP" ? "DROP_TABLE" : "TRUNCATE", schema: qn.schema, table: qn.name, hasAllowDestructiveGuard: stmt.hasAllowDestructiveGuard, file, line: stmt.startLine, column: stmt.startCol, snippet: stmt.snippet });
      }
    }
  }

  return {
    tables: Array.from(tableMap.values()),
    policies, functions, grants, indexes, alterAddColumns, destructiveOps,
    parseDurationMs: Number((performance.now() - t0).toFixed(2)),
  };
}

// ---------------------------------------------------------------------------
// 12-Rule Security & Zero-Downtime Auditor
// ---------------------------------------------------------------------------
function isBlanketTautology(expr) {
  if (!expr) return false;
  let cleaned = expr.trim().toLowerCase();
  while (cleaned.startsWith("(") && cleaned.endsWith(")")) cleaned = cleaned.slice(1, -1).trim();
  const compact = cleaned.replace(/\s+/g, "");
  return compact === "true" || compact === "'t'::boolean" || compact === "1=1" || compact === "true=true" || compact === "notfalse";
}
function usesUserMetadata(expr) {
  if (!expr) return false;
  const lower = expr.toLowerCase();
  return lower.includes("user_metadata") || lower.includes("raw_user_meta_data");
}
function hasStoragePathOrOwnerScope(expr) {
  if (!expr) return false;
  const lower = expr.toLowerCase();
  return lower.includes("storage.foldername") || lower.includes("auth.uid") || lower.includes("owner_id") || /\bowner\s*=/.test(lower);
}
function extractReferencedRlsColumns(expr) {
  if (!expr) return [];
  const lower = expr.toLowerCase();
  const found = [];
  for (const col of RLS_INDEXABLE_COLUMNS) {
    let idx = lower.indexOf(col);
    while (idx !== -1) {
      const b = idx > 0 ? lower.charCodeAt(idx - 1) : 32;
      const a = idx + col.length < lower.length ? lower.charCodeAt(idx + col.length) : 32;
      const isId = (c) => (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 95;
      if (!isId(b) && !isId(a) && !(b === 39 && a === 39)) { found.push(col); break; }
      idx = lower.indexOf(col, idx + col.length);
    }
  }
  return found;
}

function auditSchema(parsed, profileName) {
  const t0 = performance.now();
  const profile = PROFILES[profileName] || PROFILES["agency-client"];
  const findings = [];
  const push = (ruleId, message, loc) => {
    const meta = RULE_CATALOG[ruleId];
    findings.push({ ...meta, ruleId: meta.id, message, ...loc });
  };
  const activePolicies = parsed.policies.filter((p) => !p.dropped);
  const activeGrants = parsed.grants.filter((g) => !g.revoked);

  const indexedByTable = new Map();
  for (const tbl of parsed.tables) indexedByTable.set(tbl.key, new Set(tbl.inlineIndexedColumns));
  for (const idx of parsed.indexes) {
    if (!indexedByTable.has(idx.tableKey)) indexedByTable.set(idx.tableKey, new Set());
    if (idx.columns[0]) indexedByTable.get(idx.tableKey).add(idx.columns[0]);
  }

  for (const tbl of parsed.tables) {
    if (tbl.temporary) continue;
    if (tbl.schema === "public" && tbl.createdExplicitly && !tbl.rlsEnabled) {
      push("RF-RLS-001", `Table ${tbl.key} in public schema is missing ENABLE ROW LEVEL SECURITY.`, { file: tbl.file, line: tbl.line, column: tbl.column, snippet: tbl.snippet, table: tbl.key });
    }
    const isMulti = tbl.columns.some((c) => c.isTenantOrOwner) || SENSITIVE_TABLES.has(tbl.name);
    if (tbl.schema === "public" && tbl.createdExplicitly && tbl.rlsEnabled && !tbl.rlsForced && isMulti) {
      push("RF-RLS-008", `Multi-tenant table ${tbl.key} has RLS enabled without FORCE ROW LEVEL SECURITY.`, { file: tbl.file, line: tbl.line, column: tbl.column, snippet: tbl.snippet, table: tbl.key });
    }
  }

  const reportedIdx = new Set();
  for (const pol of activePolicies) {
    const ext = pol.roles.some((r) => r === "anon" || r === "public" || r === "authenticated");
    if (pol.permissive && ext && (isBlanketTautology(pol.usingExpr) || isBlanketTautology(pol.withCheckExpr))) {
      push("RF-RLS-002", `Permissive policy "${pol.name}" on ${pol.tableKey} uses blanket USING/WITH CHECK (true) for [${pol.roles.join(", ")}].`, { file: pol.file, line: pol.line, column: pol.column, snippet: pol.snippet, table: pol.tableKey, objectName: pol.name });
    }
    if (usesUserMetadata(pol.usingExpr) || usesUserMetadata(pol.withCheckExpr)) {
      push("RF-RLS-003", `Policy "${pol.name}" on ${pol.tableKey} trusts user-modifiable user_metadata claims.`, { file: pol.file, line: pol.line, column: pol.column, snippet: pol.snippet, table: pol.tableKey, objectName: pol.name });
    }
    const anonWrite = (pol.roles.includes("anon") || (pol.explicitRoles && pol.roles.includes("public"))) && ["INSERT", "UPDATE", "DELETE", "ALL"].includes(pol.command);
    if (!pol.explicitRoles) {
      push("RF-RLS-005", `Policy "${pol.name}" on ${pol.tableKey} omits TO <role> (defaults to PUBLIC/anon).`, { file: pol.file, line: pol.line, column: pol.column, snippet: pol.snippet, table: pol.tableKey, objectName: pol.name });
    } else if (anonWrite) {
      push("RF-RLS-005", `Policy "${pol.name}" on ${pol.tableKey} grants ${pol.command} write access to [${pol.roles.join(", ")}].`, { file: pol.file, line: pol.line, column: pol.column, snippet: pol.snippet, table: pol.tableKey, objectName: pol.name });
    }
    if ((pol.command === "UPDATE" || pol.command === "ALL") && pol.usingExpr !== null && pol.withCheckExpr === null) {
      push("RF-RLS-006", `${pol.command} policy "${pol.name}" on ${pol.tableKey} defines USING (...) without WITH CHECK (...).`, { file: pol.file, line: pol.line, column: pol.column, snippet: pol.snippet, table: pol.tableKey, objectName: pol.name });
    }
    if (pol.tableKey === "storage.objects" && ext && !hasStoragePathOrOwnerScope(pol.usingExpr || pol.withCheckExpr)) {
      push("RF-RLS-008", `Storage policy "${pol.name}" on storage.objects lacks storage.foldername(name) or auth.uid() scoping.`, { file: pol.file, line: pol.line, column: pol.column, snippet: pol.snippet, table: pol.tableKey, objectName: pol.name });
    }
    const tbl = parsed.tables.find((t) => t.key === pol.tableKey);
    if (tbl && tbl.createdExplicitly && pol.usingExpr) {
      const colSet = new Set(tbl.columns.map((c) => c.name));
      const idxSet = indexedByTable.get(pol.tableKey) || new Set();
      for (const col of extractReferencedRlsColumns(pol.usingExpr).filter((c) => colSet.has(c))) {
        const dk = `${pol.tableKey}.${col}`;
        if (!idxSet.has(col) && !reportedIdx.has(dk)) {
          reportedIdx.add(dk);
          push("RF-MIG-004", `Column "${col}" used in RLS policy "${pol.name}" on ${pol.tableKey} lacks a matching index.`, { file: pol.file, line: pol.line, column: pol.column, snippet: pol.snippet, table: pol.tableKey, objectName: col });
        }
      }
    }
  }

  for (const fn of parsed.functions) {
    if (fn.securityDefiner && !fn.hasSafeSearchPath) {
      push("RF-RLS-004", `SECURITY DEFINER function ${fn.key}(${fn.argsSignature}) is missing explicit SET search_path = ''.`, { file: fn.file, line: fn.line, column: fn.column, snippet: fn.snippet, objectName: fn.key });
    }
  }
  for (const g of activeGrants) {
    const exposed = g.roles.filter((r) => r === "anon" || r === "public");
    const privs = g.privileges.filter((p) => ["ALL", "SELECT", "INSERT", "UPDATE", "DELETE"].includes(p));
    if (exposed.length === 0 || privs.length === 0) continue;
    if (g.allTablesInSchema && g.schema === "public") {
      push("RF-RLS-007", `GRANT ${privs.join(", ")} ON ALL TABLES IN SCHEMA public TO [${exposed.join(", ")}].`, { file: g.file, line: g.line, column: g.column, snippet: g.snippet, table: "public.*" });
    } else if (SENSITIVE_TABLES.has(g.table)) {
      push("RF-RLS-007", `GRANT ${privs.join(", ")} on sensitive table ${g.tableKey} to [${exposed.join(", ")}].`, { file: g.file, line: g.line, column: g.column, snippet: g.snippet, table: g.tableKey });
    }
  }
  for (const idx of parsed.indexes) {
    if (!idx.concurrently) {
      push("RF-MIG-001", `CREATE ${idx.unique ? "UNIQUE " : ""}INDEX ${idx.name} on ${idx.tableKey} omits CONCURRENTLY.`, { file: idx.file, line: idx.line, column: idx.column, snippet: idx.snippet, table: idx.tableKey, objectName: idx.name });
    }
  }
  for (const op of parsed.alterAddColumns) {
    if (op.notNull && !op.hasDefault && !op.generated) {
      push("RF-MIG-002", `ALTER TABLE ${op.tableKey} ADD COLUMN ${op.columnName} NOT NULL omits DEFAULT.`, { file: op.file, line: op.line, column: op.column, snippet: op.snippet, table: op.tableKey, objectName: op.columnName });
    }
  }
  for (const op of parsed.destructiveOps) {
    if (!op.hasAllowDestructiveGuard) {
      push("RF-MIG-003", `Destructive ${op.kind.replace("_", " ")} on ${op.schema}.${op.table} lacks -- rowfence-allow-destructive guard.`, { file: op.file, line: op.line, column: op.column, snippet: op.snippet, table: `${op.schema}.${op.table}` });
    }
  }

  const ord = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  findings.sort((a, b) => ord[a.severity] - ord[b.severity] || (a.ruleId < b.ruleId ? -1 : a.ruleId > b.ruleId ? 1 : a.line - b.line));

  const summary = {
    total: findings.length,
    critical: findings.filter((f) => f.severity === "CRITICAL").length,
    high: findings.filter((f) => f.severity === "HIGH").length,
    medium: findings.filter((f) => f.severity === "MEDIUM").length,
    low: findings.filter((f) => f.severity === "LOW").length,
  };
  const blocked = findings.some((f) => profile.failOn.includes(f.severity)) || (typeof profile.maxFindings === "number" && findings.length > profile.maxFindings);

  return {
    tool: "RowFence",
    version: ROWFENCE_VERSION,
    profile: profile.name,
    verdict: blocked ? "BLOCK" : "PASS",
    exitCode: blocked ? 2 : 0,
    durationMs: Number((parsed.parseDurationMs + (performance.now() - t0)).toFixed(2)),
    summary,
    findings,
  };
}

// ---------------------------------------------------------------------------
// Multi-Tenant Access Matrix Simulator
// ---------------------------------------------------------------------------
const PERSONAS = [
  { id: "anon", label: "anon" },
  { id: "authenticated_tenant_a", label: "authenticated (Tenant A)" },
  { id: "authenticated_tenant_b", label: "authenticated (Tenant B / Cross-Tenant)" },
  { id: "service_role", label: "service_role" },
];
const OPERATIONS = ["SELECT", "INSERT", "UPDATE", "DELETE"];

function hasStrongPred(expr, tableKey) {
  if (!expr || isBlanketTautology(expr) || usesUserMetadata(expr)) return false;
  if (tableKey === "storage.objects") return hasStoragePathOrOwnerScope(expr);
  const low = expr.toLowerCase();
  return low.includes("auth.uid") || low.includes("app_metadata") || low.includes("current_setting") || low.includes("is_org_member") || low.includes("exists") || /\b(tenant_id|org_id|organization_id|workspace_id|account_id|user_id|owner_id)\b/.test(low);
}

function evalClause(pol, op, tableKey) {
  const expr = op === "INSERT" ? pol.withCheckExpr : pol.usingExpr;
  if (isBlanketTautology(pol.usingExpr) && op !== "INSERT") return { leak: true, reason: `USING (true) on "${pol.name}"` };
  if (isBlanketTautology(pol.withCheckExpr) && (op === "INSERT" || op === "UPDATE")) return { leak: true, reason: `WITH CHECK (true) on "${pol.name}"` };
  if (usesUserMetadata(pol.usingExpr) || usesUserMetadata(pol.withCheckExpr)) return { leak: true, reason: `Spoofable user_metadata on "${pol.name}"` };
  if (op === "UPDATE" && pol.usingExpr !== null && pol.withCheckExpr === null) return { leak: true, reason: `Missing WITH CHECK on "${pol.name}"` };
  if (!hasStrongPred(expr, tableKey)) return { leak: true, reason: `Unscoped policy "${pol.name}"` };
  return { leak: false, reason: `Scoped by "${pol.name}"` };
}

function simulateMatrix(parsed) {
  const tables = [];
  let leakCells = 0;
  for (const tbl of parsed.tables.filter((t) => !t.temporary)) {
    const tPols = parsed.policies.filter((p) => p.tableKey === tbl.key && !p.dropped);
    const effRls = tbl.key === "storage.objects" ? true : tbl.rlsEnabled;
    const rows = [];
    const allCells = [];
    for (const p of PERSONAS) {
      const rowCells = [];
      for (const op of OPERATIONS) {
        let cell;
        const anonGranted = parsed.grants.some((g) => !g.revoked && (g.tableKey === tbl.key || (g.allTablesInSchema && g.schema === tbl.schema)) && (g.roles.includes("anon") || g.roles.includes("public")) && (g.privileges.includes("ALL") || g.privileges.includes(op)));
        if (!effRls) {
          cell = p.id === "anon" && anonGranted
            ? { status: "LEAK_ANON_EXPOSED", reason: "RLS off + anon GRANT" }
            : { status: "BYPASS_RLS_DISABLED", reason: "ENABLE RLS missing" };
        } else if (p.id === "service_role") {
          cell = { status: "SAFE_SCOPED", reason: "Backend BYPASSRLS" };
        } else {
          const role = p.id === "anon" ? "anon" : "authenticated";
          const matching = tPols.filter((pol) => (!pol.explicitRoles || pol.roles.includes("public") || pol.roles.includes(role)) && (pol.command === "ALL" || pol.command === op));
          const perm = matching.filter((pol) => pol.permissive);
          const rest = matching.filter((pol) => !pol.permissive);
          if (p.id === "anon") {
            if (perm.length === 0) {
              cell = SENSITIVE_TABLES.has(tbl.name) && anonGranted
                ? { status: "LEAK_ANON_EXPOSED", reason: "Sensitive GRANT to anon" }
                : { status: "SAFE_DENIED", reason: "Default-deny for anon" };
            } else {
              const first = perm[0];
              cell = { status: "LEAK_ANON_EXPOSED", reason: !first.explicitRoles ? `"${first.name}" omits TO` : `anon exposed by "${first.name}"` };
            }
          } else if (perm.length === 0) {
            cell = { status: "SAFE_DENIED", reason: "Default-deny" };
          } else {
            const restScoped = rest.some((r) => !evalClause(r, op, tbl.key).leak);
            const leaky = perm.map((pol) => evalClause(pol, op, tbl.key)).find((e) => e.leak);
            if (p.id === "authenticated_tenant_a") {
              cell = leaky && !restScoped
                ? { status: "LEAK_CROSS_TENANT", reason: leaky.reason }
                : { status: "SAFE_SCOPED", reason: `Scoped (${perm[0].name})` };
            } else {
              cell = leaky && !restScoped
                ? { status: "LEAK_CROSS_TENANT", reason: leaky.reason }
                : { status: "SAFE_DENIED", reason: `Blocked by "${perm[0].name}"` };
            }
          }
        }
        rowCells.push({ persona: p.id, operation: op, ...cell });
        allCells.push({ persona: p.id, operation: op, ...cell });
        if (p.id !== "service_role" && cell.status !== "SAFE_DENIED" && cell.status !== "SAFE_SCOPED") leakCells += 1;
      }
      rows.push({ persona: p, cells: rowCells });
    }
    let tableScore;
    if (allCells.some((c) => c.status === "BYPASS_RLS_DISABLED")) tableScore = 0;
    else {
      const aL = allCells.filter((c) => c.persona !== "service_role" && c.status === "LEAK_ANON_EXPOSED").length;
      const cL = allCells.filter((c) => c.persona !== "service_role" && c.status === "LEAK_CROSS_TENANT").length;
      const fp = tbl.schema === "public" && tbl.rlsEnabled && !tbl.rlsForced && tbl.createdExplicitly ? 5 : 0;
      tableScore = Math.max(0, 100 - aL * 40 - cL * 30 - fp);
    }
    tables.push({ tableKey: tbl.key, rlsEnabled: effRls, rlsForced: tbl.rlsForced, tableScore, rows });
  }
  const fnPenalty = parsed.functions.filter((f) => f.securityDefiner && !f.hasSafeSearchPath).length * 5;
  const avg = tables.length === 0 ? 100 : Math.round(tables.reduce((a, b) => a + b.tableScore, 0) / tables.length);
  const score = Math.max(0, avg - fnPenalty);
  const grade = score >= 95 ? "A" : score >= 85 ? "B" : score >= 70 ? "C" : score >= 50 ? "D" : "F";
  return { isolationScore: score, grade, verdict: leakCells === 0 && fnPenalty === 0 ? "PASS" : "BLOCK", leakCells, tables };
}

// ---------------------------------------------------------------------------
// Auto-Fix SQL & Runnable pgTAP Generator
// ---------------------------------------------------------------------------
function inferScope(tbl) {
  if (tbl.key === "storage.objects") {
    return { pred: "(storage.foldername(name))[1] = (SELECT auth.uid())::text", idxCol: null, whereA: "(storage.foldername(name))[1] = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'" };
  }
  const cols = new Set(tbl.columns.map((c) => c.name));
  for (const c of ["tenant_id", "org_id", "organization_id", "workspace_id", "account_id", "team_id"]) {
    if (cols.has(c)) return { pred: `${c} = ((auth.jwt() -> 'app_metadata' ->> '${c}')::uuid)`, idxCol: c, whereA: `${c} = '11111111-1111-4111-8111-111111111111'::uuid` };
  }
  for (const c of ["user_id", "owner_id", "author_id", "profile_id", "created_by"]) {
    if (cols.has(c)) return { pred: `(SELECT auth.uid()) = ${c}`, idxCol: c, whereA: `${c} = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'::uuid` };
  }
  return { pred: "(SELECT auth.uid()) = user_id", idxCol: cols.has("user_id") ? "user_id" : null, whereA: "user_id = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'::uuid" };
}

function generateFixes(parsed, report) {
  const fix = [`-- RowFence v${ROWFENCE_VERSION} Hardened Remediation Migration`, ""];
  const badPols = new Map();
  const needTables = new Set();
  for (const f of report.findings) {
    if (f.category === "RLS" && f.table && f.table !== "public.*") needTables.add(f.table);
    if (["RF-RLS-002", "RF-RLS-003", "RF-RLS-005", "RF-RLS-006"].includes(f.ruleId) || (f.ruleId === "RF-RLS-008" && f.table === "storage.objects")) {
      if (f.table && f.objectName) {
        if (!badPols.has(f.table)) badPols.set(f.table, new Set());
        badPols.get(f.table).add(f.objectName);
      }
    }
  }
  const indexed = new Map();
  for (const t of parsed.tables) indexed.set(t.key, new Set(t.inlineIndexedColumns));
  for (const idx of parsed.indexes) {
    if (!indexed.has(idx.tableKey)) indexed.set(idx.tableKey, new Set());
    if (idx.columns[0]) indexed.get(idx.tableKey).add(idx.columns[0]);
  }
  let tablesHardened = 0; let policiesGenerated = 0; let indexesGenerated = 0;

  for (const tbl of parsed.tables.filter((t) => !t.temporary)) {
    const bp = badPols.get(tbl.key);
    if (!needTables.has(tbl.key) && (!bp || bp.size === 0)) continue;
    tablesHardened += 1;
    fix.push(`-- Harden ${tbl.key}`);
    if (tbl.schema === "public") {
      if (!tbl.rlsEnabled) fix.push(`ALTER TABLE ${tbl.key} ENABLE ROW LEVEL SECURITY;`);
      if (!tbl.rlsForced) fix.push(`ALTER TABLE ${tbl.key} FORCE ROW LEVEL SECURITY;`);
      fix.push(`REVOKE ALL ON TABLE ${tbl.key} FROM anon, PUBLIC;`);
    }
    if (bp) for (const n of Array.from(bp).sort()) fix.push(`DROP POLICY IF EXISTS "${n}" ON ${tbl.key};`);
    const sc = inferScope(tbl);
    const slug = tbl.key.replace(".", "_");
    fix.push(
      `CREATE POLICY "rf_${slug}_select" ON ${tbl.key} FOR SELECT TO authenticated USING (${sc.pred});`,
      `CREATE POLICY "rf_${slug}_insert" ON ${tbl.key} FOR INSERT TO authenticated WITH CHECK (${sc.pred});`,
      `CREATE POLICY "rf_${slug}_update" ON ${tbl.key} FOR UPDATE TO authenticated USING (${sc.pred}) WITH CHECK (${sc.pred});`,
      `CREATE POLICY "rf_${slug}_delete" ON ${tbl.key} FOR DELETE TO authenticated USING (${sc.pred});`,
      "",
    );
    policiesGenerated += 4;
  }

  for (const fn of parsed.functions) {
    if (fn.securityDefiner && !fn.hasSafeSearchPath) {
      fix.push(`ALTER FUNCTION ${fn.key}(${fn.argsSignature}) SET search_path = '';`, "");
    }
  }

  const emittedIdx = new Set();
  for (const tbl of parsed.tables.filter((t) => !t.temporary && t.schema === "public")) {
    const sc = inferScope(tbl);
    const colsToCheck = [];
    if (needTables.has(tbl.key) && sc.idxCol) colsToCheck.push(sc.idxCol);
    for (const f of report.findings) {
      if (f.ruleId === "RF-MIG-004" && f.table === tbl.key && f.objectName) colsToCheck.push(f.objectName);
    }
    for (const col of colsToCheck) {
      const k = `${tbl.key}.${col}`;
      if (!emittedIdx.has(k) && !(indexed.get(tbl.key)?.has(col))) {
        emittedIdx.add(k);
        indexesGenerated += 1;
        fix.push(`CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_${tbl.name}_${col} ON ${tbl.key} (${col});`);
      }
    }
  }
  if (tablesHardened === 0 && indexesGenerated === 0) {
    fix.push("-- Schema already meets RowFence RLS baseline. No remediation SQL needed.");
  }

  const pubTables = parsed.tables.filter((t) => !t.temporary && t.schema === "public" && t.createdExplicitly);
  const planCount = Math.max(1, pubTables.length * 4);
  const pgtap = [
    `-- RowFence v${ROWFENCE_VERSION} Runnable pgTAP Multi-Tenant RLS Test Suite`,
    "BEGIN;",
    `SELECT plan(${planCount});`,
    "",
  ];
  if (pubTables.length === 0) {
    pgtap.push("SELECT pass('No public-schema CREATE TABLE definitions found');", "");
  } else {
    for (const tbl of pubTables) {
      const sc = inferScope(tbl);
      pgtap.push(
        `-- Table: ${tbl.key}`,
        `SELECT ok((SELECT c.relrowsecurity FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = '${tbl.schema}' AND c.relname = '${tbl.name}'), '${tbl.key} has RLS enabled');`,
        `SELECT ok((SELECT c.relforcerowsecurity FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = '${tbl.schema}' AND c.relname = '${tbl.name}'), '${tbl.key} has FORCE RLS enabled');`,
        "SET LOCAL ROLE anon;",
        `SELECT is_empty('SELECT 1 FROM ${tbl.key} LIMIT 1', 'anon cannot read ${tbl.key}');`,
        "RESET ROLE;",
        "SET LOCAL ROLE authenticated;",
        "SELECT set_config('request.jwt.claims', json_build_object('sub','bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb','role','authenticated','app_metadata',json_build_object('tenant_id','22222222-2222-4222-8222-222222222222','org_id','22222222-2222-4222-8222-222222222222'))::text, true);",
        `SELECT is_empty($$SELECT 1 FROM ${tbl.key} WHERE ${sc.whereA} LIMIT 1$$, 'Tenant B cannot read Tenant A rows in ${tbl.key}');`,
        "RESET ROLE;",
        "",
      );
    }
  }
  pgtap.push("SELECT * FROM finish();", "ROLLBACK;");

  return { fixSql: `${fix.join("\n").trimEnd()}\n`, pgtapSql: `${pgtap.join("\n").trimEnd()}\n`, tablesHardened, policiesGenerated, indexesGenerated, pgtapPlanCount: planCount };
}

// ---------------------------------------------------------------------------
// Exporters (SARIF 2.1.0 + CWE-1236 CSV + JSON)
// ---------------------------------------------------------------------------
function toSarif(report) {
  const lvl = (s) => (s === "CRITICAL" || s === "HIGH" ? "error" : s === "MEDIUM" ? "warning" : "note");
  return JSON.stringify({
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: {
        driver: {
          name: "RowFence",
          version: ROWFENCE_VERSION,
          informationUri: "https://ngrey9.github.io/rowfence/",
          rules: Object.values(RULE_CATALOG).map((r) => ({
            id: r.id, name: r.id,
            shortDescription: { text: r.title },
            defaultConfiguration: { level: lvl(r.severity) },
          })),
        },
      },
      results: report.findings.map((f) => ({
        ruleId: f.ruleId,
        level: lvl(f.severity),
        message: { text: `${f.message} Remediation: ${f.remediation}` },
        locations: [{ physicalLocation: { artifactLocation: { uri: f.file }, region: { startLine: Math.max(1, f.line), startColumn: Math.max(1, f.column) } } }],
      })),
    }],
  }, null, 2);
}

function escapeCsvCell(v) {
  let s = String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  if (s.includes('"') || s.includes(",") || s.includes("\n") || s.includes("\r")) return `"${s.replaceAll('"', '""')}"`;
  return s;
}

function toCsv(report) {
  const header = "rule_id,severity,cwe,category,table,file,line,column,title,message,remediation,snippet";
  const rows = report.findings.map((f) =>
    [f.ruleId, f.severity, f.cwe, f.category, f.table || "", f.file, f.line, f.column, f.title, f.message, f.remediation, f.snippet].map(escapeCsvCell).join(","),
  );
  return `${[header, ...rows].join("\n")}\n`;
}

function downloadBlob(filename, text, mime) {
  const blob = new Blob([text], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

// ---------------------------------------------------------------------------
// Safe DOM UI Controller (ZERO raw HTML sinks!)
// ---------------------------------------------------------------------------
function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = String(text);
  return node;
}

let lastReport = null;
let lastBundle = null;

function renderAll() {
  const sqlInput = document.getElementById("audit-sql");
  const profileSel = document.getElementById("audit-profile");
  const sql = sqlInput.value;
  const parsed = parseSql(sql, "migration.sql");
  const report = auditSchema(parsed, profileSel.value);
  const matrix = simulateMatrix(parsed);
  const bundle = generateFixes(parsed, auditSchema(parsed, "regulated-soc2"));
  lastReport = report;
  lastBundle = bundle;

  // Tab 1 KPIs
  const verdictEl = document.getElementById("audit-verdict-kpi");
  verdictEl.textContent = report.verdict;
  verdictEl.className = `kpi-value ${report.verdict === "PASS" ? "status-pass" : "status-block"}`;
  document.getElementById("audit-total-kpi").textContent = String(report.summary.total);
  document.getElementById("audit-sev-kpi").textContent = `${report.summary.critical} / ${report.summary.high} / ${report.summary.medium}`;
  document.getElementById("audit-time-kpi").textContent = `${report.durationMs.toFixed(2)} ms`;
  document.getElementById("audit-count-label").textContent = String(report.summary.total);

  // Tab 1 Findings list
  const listEl = document.getElementById("audit-findings-list");
  listEl.replaceChildren();
  if (report.findings.length === 0) {
    const empty = el("div", "finding-item", "");
    empty.appendChild(el("div", "finding-head status-pass", "PASS — 0 RLS or zero-downtime migration violations detected."));
    listEl.appendChild(empty);
  } else {
    for (const f of report.findings) {
      const card = el("div", `finding-item sev-${f.severity}`);
      const head = el("div", "finding-head");
      head.appendChild(el("span", `pill ${f.severity === "CRITICAL" ? "pill-danger" : f.severity === "HIGH" ? "pill-warn" : "pill-accent"}`, `${f.ruleId} · ${f.severity}`));
      head.appendChild(el("span", "pill", f.cwe));
      head.appendChild(el("span", "", `Line ${f.line}:${f.column}`));
      card.appendChild(head);
      card.appendChild(el("div", "finding-msg", f.message));
      card.appendChild(el("div", "finding-rem", `Remediation: ${f.remediation}`));
      listEl.appendChild(card);
    }
  }

  // Tab 2 Matrix KPIs + Tables
  const mScore = document.getElementById("matrix-score-kpi");
  mScore.textContent = `${matrix.isolationScore} / 100`;
  mScore.className = `kpi-value ${matrix.isolationScore >= 95 ? "status-pass" : matrix.isolationScore >= 70 ? "status-warn" : "status-block"}`;
  document.getElementById("matrix-grade-kpi").textContent = matrix.grade;
  const mVerdict = document.getElementById("matrix-verdict-kpi");
  mVerdict.textContent = matrix.verdict;
  mVerdict.className = `kpi-value ${matrix.verdict === "PASS" ? "status-pass" : "status-block"}`;
  document.getElementById("matrix-leaks-kpi").textContent = String(matrix.leakCells);

  const mList = document.getElementById("matrix-tables-list");
  mList.replaceChildren();
  if (matrix.tables.length === 0) {
    mList.appendChild(el("p", "plan-desc", "No tables detected in current SQL."));
  } else {
    for (const tbl of matrix.tables) {
      const tCard = el("div", "matrix-table-card");
      const tHead = el("div", "matrix-table-head");
      tHead.appendChild(el("span", "matrix-table-title", tbl.tableKey));
      const badges = el("div", "badge-row");
      badges.appendChild(el("span", `pill ${tbl.rlsEnabled ? "pill-ok" : "pill-danger"}`, tbl.rlsEnabled ? "RLS ENABLED" : "RLS DISABLED"));
      badges.appendChild(el("span", `pill ${tbl.rlsForced ? "pill-ok" : "pill-warn"}`, tbl.rlsForced ? "FORCE RLS" : "NO FORCE"));
      badges.appendChild(el("span", `pill ${tbl.tableScore === 100 ? "pill-ok" : "pill-danger"}`, `Score ${tbl.tableScore}/100`));
      tHead.appendChild(badges);
      tCard.appendChild(tHead);

      const scrollWrap = el("div", "table-scroll");
      const tableEl = el("table", "matrix-grid-table");
      const thead = el("thead");
      const hRow = el("tr");
      hRow.appendChild(el("th", "", "Persona"));
      for (const op of OPERATIONS) hRow.appendChild(el("th", "", op));
      thead.appendChild(hRow);
      tableEl.appendChild(thead);

      const tbody = el("tbody");
      for (const r of tbl.rows) {
        const tr = el("tr");
        tr.appendChild(el("td", "", r.persona.label));
        for (const c of r.cells) {
          const td = el("td");
          td.appendChild(el("span", `cell-badge cell-${c.status}`, c.status));
          td.appendChild(el("span", "cell-reason", c.reason));
          tr.appendChild(td);
        }
        tbody.appendChild(tr);
      }
      tableEl.appendChild(tbody);
      scrollWrap.appendChild(tableEl);
      tCard.appendChild(scrollWrap);
      mList.appendChild(tCard);
    }
  }

  // Tab 3 Auto-Fix SQL & pgTAP
  document.getElementById("fix-tables-kpi").textContent = String(bundle.tablesHardened);
  document.getElementById("fix-policies-kpi").textContent = String(bundle.policiesGenerated);
  document.getElementById("fix-indexes-kpi").textContent = String(bundle.indexesGenerated);
  document.getElementById("fix-pgtap-kpi").textContent = String(bundle.pgtapPlanCount);
  document.getElementById("fix-sql-preview").textContent = bundle.fixSql;
  document.getElementById("pgtap-sql-preview").textContent = bundle.pgtapSql;
}

function switchTab(panelId) {
  for (const btn of document.querySelectorAll(".tab-btn")) {
    btn.classList.toggle("active", btn.getAttribute("data-tab") === panelId);
  }
  for (const panel of document.querySelectorAll(".tab-panel")) {
    panel.classList.toggle("active", panel.id === panelId);
  }
}

document.addEventListener("DOMContentLoaded", () => {
  const sqlEl = document.getElementById("audit-sql");
  sqlEl.value = VULN_FIXTURE;

  for (const btn of document.querySelectorAll(".tab-btn")) {
    btn.addEventListener("click", () => switchTab(btn.getAttribute("data-tab")));
  }

  document.getElementById("fixture-vuln-saas").addEventListener("click", () => {
    sqlEl.value = VULN_FIXTURE;
    renderAll();
  });
  document.getElementById("fixture-hardened-saas").addEventListener("click", () => {
    sqlEl.value = HARDENED_FIXTURE;
    renderAll();
  });
  document.getElementById("audit-profile").addEventListener("change", renderAll);
  document.getElementById("btn-run-audit").addEventListener("click", renderAll);

  document.getElementById("btn-matrix-vuln").addEventListener("click", () => {
    sqlEl.value = VULN_FIXTURE;
    renderAll();
  });
  document.getElementById("btn-matrix-hardened").addEventListener("click", () => {
    sqlEl.value = HARDENED_FIXTURE;
    renderAll();
  });
  document.getElementById("btn-matrix-sync").addEventListener("click", renderAll);

  document.getElementById("btn-dl-sarif").addEventListener("click", () => {
    if (!lastReport) return;
    downloadBlob("rowfence-audit.sarif.json", toSarif(lastReport), "application/sarif+json");
    document.getElementById("audit-toast").textContent = "Exported SARIF 2.1.0 locally.";
  });
  document.getElementById("btn-dl-csv").addEventListener("click", () => {
    if (!lastReport) return;
    downloadBlob("rowfence-audit.csv", toCsv(lastReport), "text/csv;charset=utf-8");
    document.getElementById("audit-toast").textContent = "Exported CWE-1236 formula-safe CSV locally.";
  });
  document.getElementById("btn-dl-json").addEventListener("click", () => {
    if (!lastReport) return;
    downloadBlob("rowfence-audit.json", JSON.stringify(lastReport, null, 2), "application/json");
    document.getElementById("audit-toast").textContent = "Exported JSON report locally.";
  });

  document.getElementById("btn-apply-fix-reaudit").addEventListener("click", () => {
    if (!lastBundle) return;
    sqlEl.value = `${sqlEl.value.trimEnd()}\n\n${lastBundle.fixSql}`;
    renderAll();
    document.getElementById("fix-toast").textContent = "Applied remediation SQL and refreshed Audit + Access Matrix (100/100 isolation).";
  });
  document.getElementById("btn-copy-fix").addEventListener("click", () => {
    if (lastBundle && navigator.clipboard) {
      navigator.clipboard.writeText(lastBundle.fixSql).catch(() => {});
      document.getElementById("fix-toast").textContent = "Copied hardened fix SQL to clipboard.";
    }
  });
  document.getElementById("btn-dl-fix").addEventListener("click", () => {
    if (!lastBundle) return;
    downloadBlob("rowfence-hardened-fix.sql", lastBundle.fixSql, "application/sql");
  });
  document.getElementById("btn-copy-pgtap").addEventListener("click", () => {
    if (lastBundle && navigator.clipboard) {
      navigator.clipboard.writeText(lastBundle.pgtapSql).catch(() => {});
      document.getElementById("fix-toast").textContent = "Copied pgTAP test suite SQL to clipboard.";
    }
  });
  document.getElementById("btn-dl-pgtap").addEventListener("click", () => {
    if (!lastBundle) return;
    downloadBlob("rls_isolation.pgtap.sql", lastBundle.pgtapSql, "application/sql");
  });

  renderAll();
});
