import { performance } from "node:perf_hooks";
import type {
  AlterAddColumnOp,
  ColumnDef,
  DestructiveOp,
  FunctionDef,
  GrantDef,
  IndexDef,
  ParsedSchema,
  PolicyCommand,
  PolicyDef,
  SqlComment,
  SqlSourceInput,
  SqlToken,
  TableDef,
} from "./types.ts";

export const TENANT_OWNER_COLUMNS = new Set([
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

function isWordStart(code: number): boolean {
  return (
    (code >= 65 && code <= 90) || // A-Z
    (code >= 97 && code <= 122) || // a-z
    code === 95 // _
  );
}

function isWordPart(code: number): boolean {
  return (
    isWordStart(code) ||
    (code >= 48 && code <= 57) || // 0-9
    code === 36 // $
  );
}

function isDollarTagChar(code: number): boolean {
  return (
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    (code >= 48 && code <= 57) ||
    code === 95
  );
}

function isDigit(code: number): boolean {
  return code >= 48 && code <= 57;
}

/**
 * Strictly linear O(n) PostgreSQL / Supabase SQL lexer.
 * Safely strips -- line comments, nested /* ... *\/ block comments, and $tag$...$tag$
 * dollar-quoted strings without any backtracking regular expressions.
 */
export function tokenizeSql(sql: string): { tokens: SqlToken[]; comments: SqlComment[] } {
  const tokens: SqlToken[] = [];
  const comments: SqlComment[] = [];
  const len = sql.length;
  let i = 0;
  let line = 1;
  let col = 1;

  while (i < len) {
    const ch = sql.charCodeAt(i);

    // Whitespace
    if (ch === 32 || ch === 9 || ch === 13 || ch === 10 || ch === 12) {
      if (ch === 10) {
        line += 1;
        col = 1;
      } else {
        col += 1;
      }
      i += 1;
      continue;
    }

    // Line comment: -- ... \n
    if (ch === 45 && i + 1 < len && sql.charCodeAt(i + 1) === 45) {
      const startLine = line;
      const startCol = col;
      const startIdx = i + 2;
      i += 2;
      col += 2;
      const nl = sql.indexOf("\n", i);
      const end = nl === -1 ? len : nl;
      col += end - i;
      i = end;
      if (end - startIdx >= 20) {
        const raw = sql.slice(startIdx, end);
        if (raw.includes("rowfence") || raw.includes("ROWFENCE")) {
          comments.push({
            text: raw.trim(),
            line: startLine,
            endLine: line,
            column: startCol,
          });
        }
      }
      continue;
    }

    // Nested block comment: /* ... */
    if (ch === 47 && i + 1 < len && sql.charCodeAt(i + 1) === 42) {
      const startLine = line;
      const startCol = col;
      const startIdx = i + 2;
      let depth = 1;
      i += 2;
      col += 2;
      while (i < len && depth > 0) {
        const cur = sql.charCodeAt(i);
        if (cur === 47 && i + 1 < len && sql.charCodeAt(i + 1) === 42) {
          depth += 1;
          i += 2;
          col += 2;
          continue;
        }
        if (cur === 42 && i + 1 < len && sql.charCodeAt(i + 1) === 47) {
          depth -= 1;
          i += 2;
          col += 2;
          continue;
        }
        if (cur === 10) {
          line += 1;
          col = 1;
        } else {
          col += 1;
        }
        i += 1;
      }
      const endIdx = depth === 0 ? Math.max(startIdx, i - 2) : i;
      if (endIdx - startIdx >= 20) {
        const raw = sql.slice(startIdx, endIdx);
        if (raw.includes("rowfence") || raw.includes("ROWFENCE")) {
          comments.push({
            text: raw.trim(),
            line: startLine,
            endLine: line,
            column: startCol,
          });
        }
      }
      continue;
    }

    // Dollar-quoted string: $tag$...$tag$ or $$...$$
    if (ch === 36) {
      let j = i + 1;
      while (j < len && isDollarTagChar(sql.charCodeAt(j))) {
        j += 1;
      }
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
        // Count newlines in body via indexOf("\n") — native C++ memchr speed!
        let nlPos = sql.indexOf("\n", i);
        let lastNl = -1;
        while (nlPos !== -1 && nlPos < scanEnd) {
          line += 1;
          lastNl = nlPos;
          nlPos = sql.indexOf("\n", nlPos + 1);
        }
        if (lastNl !== -1) {
          col = scanEnd - lastNl;
        } else {
          col += scanEnd - i;
        }
        tokens.push({
          type: "DOLLAR_STRING",
          value: sql.slice(bodyStart, bodyEnd),
          upper: "",
          line: startLine,
          column: startCol,
        });
        i = scanEnd;
        continue;
      }
    }

    // Single-quoted string (including E'...')
    if (
      ch === 39 ||
      ((ch === 69 || ch === 101) && i + 1 < len && sql.charCodeAt(i + 1) === 39)
    ) {
      const startLine = line;
      const startCol = col;
      const isEscaped = ch === 69 || ch === 101;
      if (isEscaped) {
        i += 1;
        col += 1;
      }
      i += 1;
      col += 1;
      let val = "";
      while (i < len) {
        const c = sql.charCodeAt(i);
        if (isEscaped && c === 92 && i + 1 < len) {
          val += sql[i + 1];
          if (sql.charCodeAt(i + 1) === 10) {
            line += 1;
            col = 1;
          } else {
            col += 2;
          }
          i += 2;
          continue;
        }
        if (c === 39) {
          if (i + 1 < len && sql.charCodeAt(i + 1) === 39) {
            val += "'";
            i += 2;
            col += 2;
            continue;
          }
          i += 1;
          col += 1;
          break;
        }
        if (c === 10) {
          line += 1;
          col = 1;
        } else {
          col += 1;
        }
        val += sql[i];
        i += 1;
      }
      tokens.push({
        type: "STRING",
        value: val,
        upper: val.toUpperCase(),
        line: startLine,
        column: startCol,
      });
      continue;
    }

    // Double-quoted identifier "..."
    if (ch === 34) {
      const startLine = line;
      const startCol = col;
      i += 1;
      col += 1;
      let val = "";
      while (i < len) {
        const c = sql.charCodeAt(i);
        if (c === 34) {
          if (i + 1 < len && sql.charCodeAt(i + 1) === 34) {
            val += '"';
            i += 2;
            col += 2;
            continue;
          }
          i += 1;
          col += 1;
          break;
        }
        if (c === 10) {
          line += 1;
          col = 1;
        } else {
          col += 1;
        }
        val += sql[i];
        i += 1;
      }
      tokens.push({
        type: "IDENT",
        value: val,
        upper: val.toUpperCase(),
        line: startLine,
        column: startCol,
        quoted: true,
      });
      continue;
    }

    // Numbers
    if (isDigit(ch)) {
      const startLine = line;
      const startCol = col;
      const startIdx = i;
      while (i < len && isDigit(sql.charCodeAt(i))) {
        i += 1;
        col += 1;
      }
      if (i < len && sql.charCodeAt(i) === 46 && i + 1 < len && isDigit(sql.charCodeAt(i + 1))) {
        i += 1;
        col += 1;
        while (i < len && isDigit(sql.charCodeAt(i))) {
          i += 1;
          col += 1;
        }
      }
      const val = sql.slice(startIdx, i);
      tokens.push({
        type: "NUMBER",
        value: val,
        upper: val,
        line: startLine,
        column: startCol,
      });
      continue;
    }

    // Unquoted keyword or identifier
    if (isWordStart(ch)) {
      const startLine = line;
      const startCol = col;
      const startIdx = i;
      while (i < len && isWordPart(sql.charCodeAt(i))) {
        i += 1;
        col += 1;
      }
      const val = sql.slice(startIdx, i);
      tokens.push({
        type: "WORD",
        value: val,
        upper: val.toUpperCase(),
        line: startLine,
        column: startCol,
      });
      continue;
    }

    // Multi-char operators: ->>, #>>, ->, #>, ::, <>, !=, <=, >=, ||
    const startLine = line;
    const startCol = col;
    const three = i + 2 < len ? sql.slice(i, i + 3) : "";
    if (three === "->>" || three === "#>>") {
      tokens.push({ type: "OP", value: three, upper: three, line: startLine, column: startCol });
      i += 3;
      col += 3;
      continue;
    }
    const two = i + 1 < len ? sql.slice(i, i + 2) : "";
    if (
      two === "->" ||
      two === "#>" ||
      two === "::" ||
      two === "<>" ||
      two === "!=" ||
      two === "<=" ||
      two === ">=" ||
      two === "||"
    ) {
      tokens.push({ type: "OP", value: two, upper: two, line: startLine, column: startCol });
      i += 2;
      col += 2;
      continue;
    }

    // Single-char punctuation / operators
    const one = sql[i];
    const isPunct =
      one === "(" ||
      one === ")" ||
      one === "[" ||
      one === "]" ||
      one === "," ||
      one === ";" ||
      one === ".";
    tokens.push({
      type: isPunct ? "PUNCT" : "OP",
      value: one,
      upper: one,
      line: startLine,
      column: startCol,
    });
    i += 1;
    col += 1;
  }

  return { tokens, comments };
}

interface RawStatement {
  tokens: SqlToken[];
  startLine: number;
  startCol: number;
  endLine: number;
  snippet: string;
  hasAllowDestructiveGuard: boolean;
}

function tokensToSqlExpr(tokens: SqlToken[]): string {
  const parts: string[] = [];
  for (let i = 0; i < tokens.length; i += 1) {
    const t = tokens[i];
    let text = t.value;
    if (t.type === "STRING") {
      text = `'${t.value.replaceAll("'", "''")}'`;
    } else if (t.type === "IDENT" && t.quoted) {
      text = `"${t.value}"`;
    } else if (t.type === "DOLLAR_STRING") {
      text = `$$${t.value.slice(0, 48)}$$`;
    }

    if (parts.length === 0) {
      parts.push(text);
      continue;
    }
    const prev = tokens[i - 1];
    const noSpaceBefore =
      t.value === ")" ||
      t.value === "]" ||
      t.value === "," ||
      t.value === "." ||
      t.value === ";" ||
      t.value === "::" ||
      t.value === "[" ||
      (t.value === "(" && (prev.type === "WORD" || prev.type === "IDENT"));
    const noSpaceAfterPrev =
      prev.value === "(" ||
      prev.value === "[" ||
      prev.value === "." ||
      prev.value === "::";
    if (noSpaceBefore || noSpaceAfterPrev) {
      parts.push(text);
    } else {
      parts.push(` ${text}`);
    }
  }
  return parts.join("").trim();
}

function splitStatements(tokens: SqlToken[], comments: SqlComment[]): RawStatement[] {
  const guardLines = new Set<number>();
  for (const c of comments) {
    if (c.text.toLowerCase().includes("rowfence-allow-destructive")) {
      for (let ln = c.line; ln <= c.endLine + 2; ln += 1) {
        guardLines.add(ln);
      }
    }
  }

  const stmts: RawStatement[] = [];
  let current: SqlToken[] = [];
  let depth = 0;

  const flush = (): void => {
    if (current.length === 0) return;
    const startLine = current[0].line;
    const startCol = current[0].column;
    const endLine = current[current.length - 1].line;
    let hasGuard = false;
    for (let ln = Math.max(1, startLine - 1); ln <= endLine; ln += 1) {
      if (guardLines.has(ln)) {
        hasGuard = true;
        break;
      }
    }
    const expr = tokensToSqlExpr(current.slice(0, 28));
    stmts.push({
      tokens: current,
      startLine,
      startCol,
      endLine,
      snippet: expr.length > 150 ? `${expr.slice(0, 147)}...` : expr,
      hasAllowDestructiveGuard: hasGuard,
    });
    current = [];
  };

  for (const tok of tokens) {
    if (tok.type === "PUNCT" && tok.value === "(") {
      depth += 1;
      current.push(tok);
    } else if (tok.type === "PUNCT" && tok.value === ")") {
      if (depth > 0) depth -= 1;
      current.push(tok);
    } else if (tok.type === "PUNCT" && tok.value === ";" && depth === 0) {
      flush();
    } else {
      current.push(tok);
    }
  }
  flush();
  return stmts;
}

function isIdentToken(tok: SqlToken | undefined): tok is SqlToken {
  return Boolean(tok && (tok.type === "WORD" || tok.type === "IDENT"));
}

function readQualifiedName(
  tokens: SqlToken[],
  idx: number,
  defaultSchema = "public",
): { schema: string; name: string; nextIdx: number } | null {
  const first = tokens[idx];
  if (!isIdentToken(first)) return null;
  if (
    idx + 2 < tokens.length &&
    tokens[idx + 1].type === "PUNCT" &&
    tokens[idx + 1].value === "." &&
    isIdentToken(tokens[idx + 2])
  ) {
    return {
      schema: first.value.toLowerCase(),
      name: tokens[idx + 2].value.toLowerCase(),
      nextIdx: idx + 3,
    };
  }
  return {
    schema: defaultSchema,
    name: first.value.toLowerCase(),
    nextIdx: idx + 1,
  };
}

function readParenGroup(
  tokens: SqlToken[],
  openIdx: number,
): { inner: SqlToken[]; closeIdx: number } | null {
  if (openIdx >= tokens.length || tokens[openIdx].value !== "(") return null;
  let depth = 0;
  for (let i = openIdx; i < tokens.length; i += 1) {
    if (tokens[i].value === "(") depth += 1;
    else if (tokens[i].value === ")") {
      depth -= 1;
      if (depth === 0) {
        return { inner: tokens.slice(openIdx + 1, i), closeIdx: i };
      }
    }
  }
  return { inner: tokens.slice(openIdx + 1), closeIdx: tokens.length - 1 };
}

function splitTopLevelCommas(tokens: SqlToken[]): SqlToken[][] {
  const parts: SqlToken[][] = [];
  let cur: SqlToken[] = [];
  let depth = 0;
  for (const tok of tokens) {
    if (tok.value === "(") depth += 1;
    else if (tok.value === ")" && depth > 0) depth -= 1;
    if (tok.type === "PUNCT" && tok.value === "," && depth === 0) {
      if (cur.length > 0) parts.push(cur);
      cur = [];
    } else {
      cur.push(tok);
    }
  }
  if (cur.length > 0) parts.push(cur);
  return parts;
}

function ensureTable(
  tableMap: Map<string, TableDef>,
  schema: string,
  name: string,
  file: string,
  line: number,
  column: number,
  snippet: string,
): TableDef {
  const key = `${schema}.${name}`;
  let existing = tableMap.get(key);
  if (!existing) {
    existing = {
      key,
      schema,
      name,
      temporary: false,
      createdExplicitly: false,
      rlsEnabled: false,
      rlsForced: false,
      rlsDisabledExplicitly: false,
      columns: [],
      inlineIndexedColumns: [],
      file,
      line,
      column,
      snippet,
    };
    tableMap.set(key, existing);
  }
  return existing;
}

function parseColumnSegment(seg: SqlToken[]): {
  column?: ColumnDef;
  indexedCols: string[];
} {
  if (seg.length === 0) return { indexedCols: [] };
  const firstUp = seg[0].upper;
  const indexedCols: string[] = [];

  // Table-level constraints: CONSTRAINT / PRIMARY KEY / UNIQUE / FOREIGN KEY / CHECK / EXCLUDE
  if (
    firstUp === "CONSTRAINT" ||
    firstUp === "PRIMARY" ||
    firstUp === "UNIQUE" ||
    firstUp === "FOREIGN" ||
    firstUp === "CHECK" ||
    firstUp === "EXCLUDE"
  ) {
    for (let i = 0; i < seg.length; i += 1) {
      if (
        (seg[i].upper === "PRIMARY" && seg[i + 1]?.upper === "KEY") ||
        seg[i].upper === "UNIQUE"
      ) {
        const parenIdx = seg.findIndex((t, idx) => idx > i && t.value === "(");
        if (parenIdx !== -1) {
          const grp = readParenGroup(seg, parenIdx);
          if (grp) {
            const firstCol = splitTopLevelCommas(grp.inner)[0]?.[0];
            if (isIdentToken(firstCol)) {
              indexedCols.push(firstCol.value.toLowerCase());
            }
          }
        }
      }
    }
    return { indexedCols };
  }

  if (!isIdentToken(seg[0])) return { indexedCols };
  const colName = seg[0].value.toLowerCase();
  let notNull = false;
  let hasDefault = false;
  let generated = false;
  let primaryKey = false;
  let unique = false;
  let references: string | undefined;

  const typeParts: string[] = [];
  let inConstraints = false;
  let depth = 0;

  for (let i = 1; i < seg.length; i += 1) {
    const t = seg[i];
    if (t.value === "(") depth += 1;
    else if (t.value === ")" && depth > 0) depth -= 1;

    if (depth === 0) {
      const up = t.upper;
      if (
        up === "NOT" ||
        up === "NULL" ||
        up === "DEFAULT" ||
        up === "PRIMARY" ||
        up === "UNIQUE" ||
        up === "REFERENCES" ||
        up === "CHECK" ||
        up === "CONSTRAINT" ||
        up === "GENERATED" ||
        up === "COLLATE"
      ) {
        inConstraints = true;
      }

      if (up === "NOT" && seg[i + 1]?.upper === "NULL") {
        notNull = true;
      } else if (up === "PRIMARY" && seg[i + 1]?.upper === "KEY") {
        primaryKey = true;
        notNull = true;
        indexedCols.push(colName);
      } else if (up === "UNIQUE") {
        unique = true;
        indexedCols.push(colName);
      } else if (up === "DEFAULT") {
        hasDefault = true;
      } else if (up === "GENERATED") {
        generated = true;
      } else if (up === "REFERENCES") {
        const ref = readQualifiedName(seg, i + 1);
        if (ref) {
          references = `${ref.schema}.${ref.name}`;
        }
      }
    }

    if (!inConstraints) {
      typeParts.push(t.value);
    }
  }

  return {
    column: {
      name: colName,
      dataType: typeParts.join(" ").trim() || "unknown",
      notNull,
      hasDefault,
      generated,
      primaryKey,
      unique,
      references,
      isTenantOrOwner: TENANT_OWNER_COLUMNS.has(colName),
      line: seg[0].line,
      column: seg[0].column,
    },
    indexedCols,
  };
}

function parseCreateTable(
  stmt: RawStatement,
  file: string,
  tableMap: Map<string, TableDef>,
): void {
  const toks = stmt.tokens;
  let i = 1; // after CREATE
  let temporary = false;

  while (i < toks.length) {
    const up = toks[i].upper;
    if (up === "TEMP" || up === "TEMPORARY") {
      temporary = true;
      i += 1;
    } else if (up === "UNLOGGED" || up === "GLOBAL" || up === "LOCAL") {
      i += 1;
    } else {
      break;
    }
  }

  if (toks[i]?.upper !== "TABLE") return;
  i += 1;

  if (toks[i]?.upper === "IF" && toks[i + 1]?.upper === "NOT" && toks[i + 2]?.upper === "EXISTS") {
    i += 3;
  }

  const qname = readQualifiedName(toks, i);
  if (!qname) return;

  const table = ensureTable(
    tableMap,
    qname.schema,
    qname.name,
    file,
    stmt.startLine,
    stmt.startCol,
    stmt.snippet,
  );
  table.temporary = temporary;
  table.createdExplicitly = true;
  table.file = file;
  table.line = stmt.startLine;
  table.column = stmt.startCol;
  table.snippet = stmt.snippet;

  const openIdx = toks.findIndex((t, idx) => idx >= qname.nextIdx && t.value === "(");
  if (openIdx === -1) return;
  const body = readParenGroup(toks, openIdx);
  if (!body) return;

  for (const seg of splitTopLevelCommas(body.inner)) {
    const parsed = parseColumnSegment(seg);
    if (parsed.column) {
      table.columns.push(parsed.column);
    }
    for (const ic of parsed.indexedCols) {
      if (!table.inlineIndexedColumns.includes(ic)) {
        table.inlineIndexedColumns.push(ic);
      }
    }
  }
}

function parseAlterTable(
  stmt: RawStatement,
  file: string,
  tableMap: Map<string, TableDef>,
  alterAddColumns: AlterAddColumnOp[],
  destructiveOps: DestructiveOp[],
): void {
  const toks = stmt.tokens;
  let i = 2; // after ALTER TABLE
  if (toks[i]?.upper === "IF" && toks[i + 1]?.upper === "EXISTS") i += 2;
  if (toks[i]?.upper === "ONLY") i += 1;

  const qname = readQualifiedName(toks, i);
  if (!qname) return;

  const table = ensureTable(
    tableMap,
    qname.schema,
    qname.name,
    file,
    stmt.startLine,
    stmt.startCol,
    stmt.snippet,
  );

  const actions = splitTopLevelCommas(toks.slice(qname.nextIdx));
  for (const act of actions) {
    if (act.length === 0) continue;
    const u0 = act[0].upper;
    const u1 = act[1]?.upper;
    const u2 = act[2]?.upper;
    const u3 = act[3]?.upper;
    const u4 = act[4]?.upper;

    if (u0 === "ENABLE" && u1 === "ROW" && u2 === "LEVEL" && u3 === "SECURITY") {
      table.rlsEnabled = true;
      table.rlsDisabledExplicitly = false;
      continue;
    }
    if (u0 === "DISABLE" && u1 === "ROW" && u2 === "LEVEL" && u3 === "SECURITY") {
      table.rlsEnabled = false;
      table.rlsDisabledExplicitly = true;
      continue;
    }
    if (u0 === "FORCE" && u1 === "ROW" && u2 === "LEVEL" && u3 === "SECURITY") {
      table.rlsForced = true;
      continue;
    }
    if (u0 === "NO" && u1 === "FORCE" && u2 === "ROW" && u3 === "LEVEL" && u4 === "SECURITY") {
      table.rlsForced = false;
      continue;
    }

    // ADD [COLUMN] [IF NOT EXISTS] col type [NOT NULL] [DEFAULT ...]
    if (u0 === "ADD") {
      let k = 1;
      if (act[k]?.upper === "CONSTRAINT" || act[k]?.upper === "PRIMARY" || act[k]?.upper === "FOREIGN" || act[k]?.upper === "UNIQUE" || act[k]?.upper === "CHECK") {
        continue;
      }
      if (act[k]?.upper === "COLUMN") k += 1;
      if (act[k]?.upper === "IF" && act[k + 1]?.upper === "NOT" && act[k + 2]?.upper === "EXISTS") {
        k += 3;
      }
      const parsed = parseColumnSegment(act.slice(k));
      if (parsed.column) {
        table.columns.push(parsed.column);
        for (const ic of parsed.indexedCols) {
          if (!table.inlineIndexedColumns.includes(ic)) {
            table.inlineIndexedColumns.push(ic);
          }
        }
        alterAddColumns.push({
          schema: qname.schema,
          table: qname.name,
          tableKey: table.key,
          columnName: parsed.column.name,
          dataType: parsed.column.dataType,
          notNull: parsed.column.notNull,
          hasDefault: parsed.column.hasDefault,
          generated: parsed.column.generated,
          file,
          line: act[0].line,
          column: act[0].column,
          snippet: stmt.snippet,
        });
      }
      continue;
    }

    // DROP [COLUMN] [IF EXISTS] col
    if (u0 === "DROP") {
      let k = 1;
      if (act[k]?.upper === "CONSTRAINT") continue;
      const explicitColumn = act[k]?.upper === "COLUMN";
      if (explicitColumn) k += 1;
      if (act[k]?.upper === "IF" && act[k + 1]?.upper === "EXISTS") k += 2;
      if (isIdentToken(act[k])) {
        destructiveOps.push({
          kind: "DROP_COLUMN",
          schema: qname.schema,
          table: qname.name,
          targetColumn: act[k].value.toLowerCase(),
          hasAllowDestructiveGuard: stmt.hasAllowDestructiveGuard,
          file,
          line: act[0].line,
          column: act[0].column,
          snippet: stmt.snippet,
        });
      }
    }
  }
}

function parseCreatePolicy(
  stmt: RawStatement,
  file: string,
  tableMap: Map<string, TableDef>,
  policies: PolicyDef[],
): void {
  const toks = stmt.tokens;
  if (!isIdentToken(toks[2])) return;
  const policyName = toks[2].value;

  let i = 3;
  if (toks[i]?.upper !== "ON") return;
  i += 1;

  const qname = readQualifiedName(toks, i);
  if (!qname) return;
  i = qname.nextIdx;

  const table = ensureTable(
    tableMap,
    qname.schema,
    qname.name,
    file,
    stmt.startLine,
    stmt.startCol,
    stmt.snippet,
  );

  let permissive = true;
  let command: PolicyCommand = "ALL";
  let roles: string[] = ["public"];
  let explicitRoles = false;
  let usingExpr: string | null = null;
  let withCheckExpr: string | null = null;

  while (i < toks.length) {
    const up = toks[i].upper;
    if (up === "AS") {
      const mode = toks[i + 1]?.upper;
      if (mode === "RESTRICTIVE") permissive = false;
      else if (mode === "PERMISSIVE") permissive = true;
      i += 2;
      continue;
    }
    if (up === "FOR") {
      const cmd = toks[i + 1]?.upper;
      if (cmd === "ALL" || cmd === "SELECT" || cmd === "INSERT" || cmd === "UPDATE" || cmd === "DELETE") {
        command = cmd;
      }
      i += 2;
      continue;
    }
    if (up === "TO") {
      explicitRoles = true;
      roles = [];
      i += 1;
      while (i < toks.length) {
        const curUp = toks[i].upper;
        if (curUp === "USING" || curUp === "WITH") break;
        if (toks[i].type === "PUNCT" && toks[i].value === ",") {
          i += 1;
          continue;
        }
        if (isIdentToken(toks[i])) {
          roles.push(toks[i].value.toLowerCase());
        }
        i += 1;
      }
      if (roles.length === 0) roles = ["public"];
      continue;
    }
    if (up === "USING") {
      const grp = readParenGroup(toks, i + 1);
      if (grp) {
        usingExpr = tokensToSqlExpr(grp.inner);
        i = grp.closeIdx + 1;
        continue;
      }
    }
    if (up === "WITH" && toks[i + 1]?.upper === "CHECK") {
      const grp = readParenGroup(toks, i + 2);
      if (grp) {
        withCheckExpr = tokensToSqlExpr(grp.inner);
        i = grp.closeIdx + 1;
        continue;
      }
    }
    i += 1;
  }

  policies.push({
    name: policyName,
    schema: qname.schema,
    table: qname.name,
    tableKey: table.key,
    permissive,
    command,
    roles,
    explicitRoles,
    usingExpr,
    withCheckExpr,
    dropped: false,
    file,
    line: stmt.startLine,
    column: stmt.startCol,
    snippet: stmt.snippet,
  });
}

function parseDropPolicy(stmt: RawStatement, policies: PolicyDef[]): void {
  const toks = stmt.tokens;
  let i = 2; // after DROP POLICY
  if (toks[i]?.upper === "IF" && toks[i + 1]?.upper === "EXISTS") i += 2;
  if (!isIdentToken(toks[i])) return;
  const polName = toks[i].value;
  i += 1;
  if (toks[i]?.upper !== "ON") return;
  const qname = readQualifiedName(toks, i + 1);
  if (!qname) return;
  const targetKey = `${qname.schema}.${qname.name}`;

  for (const p of policies) {
    if (p.tableKey === targetKey && p.name.toLowerCase() === polName.toLowerCase()) {
      p.dropped = true;
    }
  }
}

function evaluateSearchPathTokens(toks: SqlToken[], startIdx: number): {
  value: string;
  safe: boolean;
} {
  let i = startIdx;
  if (toks[i]?.value === "=" || toks[i]?.upper === "TO") {
    i += 1;
  }
  const vals: string[] = [];
  while (i < toks.length) {
    const t = toks[i];
    if (
      t.upper === "AS" ||
      t.upper === "LANGUAGE" ||
      t.upper === "SECURITY" ||
      t.upper === "SET" ||
      t.upper === "STABLE" ||
      t.upper === "IMMUTABLE" ||
      t.upper === "VOLATILE" ||
      t.upper === "STRICT" ||
      t.upper === "COST" ||
      t.upper === "ROWS" ||
      t.upper === "PARALLEL" ||
      t.type === "DOLLAR_STRING"
    ) {
      break;
    }
    if (t.value === ",") {
      i += 1;
      continue;
    }
    vals.push(t.value.toLowerCase());
    i += 1;
  }

  const joined = vals.join(", ").trim();
  const safe =
    vals.length > 0 &&
    vals.every((v) => v === "" || v === "pg_catalog" || v === "pg_temp");
  return { value: joined === "" ? "''" : joined, safe };
}

function parseCreateFunction(
  stmt: RawStatement,
  file: string,
  functionMap: Map<string, FunctionDef>,
): void {
  const toks = stmt.tokens;
  let i = 1; // after CREATE
  if (toks[i]?.upper === "OR" && toks[i + 1]?.upper === "REPLACE") i += 2;
  if (toks[i]?.upper !== "FUNCTION" && toks[i]?.upper !== "PROCEDURE") return;
  i += 1;

  const qname = readQualifiedName(toks, i);
  if (!qname) return;
  i = qname.nextIdx;

  let argsSignature = "";
  if (toks[i]?.value === "(") {
    const grp = readParenGroup(toks, i);
    if (grp) {
      argsSignature = tokensToSqlExpr(grp.inner);
      i = grp.closeIdx + 1;
    }
  }

  let securityDefiner = false;
  let hasSafeSearchPath = false;
  let searchPathValue: string | null = null;

  for (let k = i; k < toks.length; k += 1) {
    if (toks[k].type === "DOLLAR_STRING") continue;
    if (toks[k].upper === "SECURITY" && toks[k + 1]?.upper === "DEFINER") {
      securityDefiner = true;
    }
    if (toks[k].upper === "SET" && toks[k + 1]?.upper === "SEARCH_PATH") {
      const sp = evaluateSearchPathTokens(toks, k + 2);
      searchPathValue = sp.value;
      hasSafeSearchPath = sp.safe;
    }
  }

  const key = `${qname.schema}.${qname.name}`;
  functionMap.set(key, {
    key,
    schema: qname.schema,
    name: qname.name,
    argsSignature,
    securityDefiner,
    hasSafeSearchPath,
    searchPathValue,
    file,
    line: stmt.startLine,
    column: stmt.startCol,
    snippet: stmt.snippet,
  });
}

function parseAlterFunction(stmt: RawStatement, functionMap: Map<string, FunctionDef>): void {
  const toks = stmt.tokens;
  const qname = readQualifiedName(toks, 2);
  if (!qname) return;
  const key = `${qname.schema}.${qname.name}`;
  const fn = functionMap.get(key);
  if (!fn) return;
  for (let k = qname.nextIdx; k < toks.length; k += 1) {
    if (toks[k].upper === "SET" && toks[k + 1]?.upper === "SEARCH_PATH") {
      const sp = evaluateSearchPathTokens(toks, k + 2);
      fn.searchPathValue = sp.value;
      fn.hasSafeSearchPath = sp.safe;
    }
  }
}

function parseGrantOrRevoke(
  stmt: RawStatement,
  file: string,
  tableMap: Map<string, TableDef>,
  grants: GrantDef[],
  isRevoke: boolean,
): void {
  const toks = stmt.tokens;
  const onIdx = toks.findIndex((t) => t.upper === "ON");
  const roleKw = isRevoke ? "FROM" : "TO";
  const roleIdx = toks.findIndex((t, idx) => idx > onIdx && t.upper === roleKw);
  if (onIdx === -1 || roleIdx === -1) return;

  const privileges: string[] = [];
  for (let i = 1; i < onIdx; i += 1) {
    const up = toks[i].upper;
    if (up === "ALL" || up === "SELECT" || up === "INSERT" || up === "UPDATE" || up === "DELETE" || up === "TRUNCATE") {
      privileges.push(up);
    }
  }
  if (privileges.length === 0) return;

  const roles: string[] = [];
  for (let i = roleIdx + 1; i < toks.length; i += 1) {
    const t = toks[i];
    if (t.upper === "WITH" || t.upper === "CASCADE" || t.upper === "RESTRICT") break;
    if (t.value === ",") continue;
    if (isIdentToken(t)) {
      roles.push(t.value.toLowerCase());
    }
  }
  if (roles.length === 0) return;

  const targetSlice = toks.slice(onIdx + 1, roleIdx);
  if (
    targetSlice[0]?.upper === "ALL" &&
    targetSlice[1]?.upper === "TABLES" &&
    targetSlice[2]?.upper === "IN" &&
    targetSlice[3]?.upper === "SCHEMA" &&
    isIdentToken(targetSlice[4])
  ) {
    const schema = targetSlice[4].value.toLowerCase();
    if (isRevoke) {
      for (const g of grants) {
        if (g.schema === schema && g.roles.some((r) => roles.includes(r))) {
          g.revoked = true;
        }
      }
    } else {
      grants.push({
        privileges,
        schema,
        table: "*",
        tableKey: `${schema}.*`,
        allTablesInSchema: true,
        roles,
        revoked: false,
        file,
        line: stmt.startLine,
        column: stmt.startCol,
        snippet: stmt.snippet,
      });
    }
    return;
  }

  let k = 0;
  if (targetSlice[k]?.upper === "TABLE") k += 1;
  const targets = splitTopLevelCommas(targetSlice.slice(k));
  for (const tgt of targets) {
    const qname = readQualifiedName(tgt, 0);
    if (!qname) continue;
    const tableKey = `${qname.schema}.${qname.name}`;
    if (isRevoke) {
      for (const g of grants) {
        if (g.tableKey === tableKey && g.roles.some((r) => roles.includes(r))) {
          g.revoked = true;
        }
      }
    } else {
      ensureTable(tableMap, qname.schema, qname.name, file, stmt.startLine, stmt.startCol, stmt.snippet);
      grants.push({
        privileges,
        schema: qname.schema,
        table: qname.name,
        tableKey,
        allTablesInSchema: false,
        roles,
        revoked: false,
        file,
        line: stmt.startLine,
        column: stmt.startCol,
        snippet: stmt.snippet,
      });
    }
  }
}

function parseCreateIndex(
  stmt: RawStatement,
  file: string,
  indexes: IndexDef[],
): void {
  const toks = stmt.tokens;
  let i = 1; // after CREATE
  let unique = false;
  if (toks[i]?.upper === "UNIQUE") {
    unique = true;
    i += 1;
  }
  if (toks[i]?.upper !== "INDEX") return;
  i += 1;

  let concurrently = false;
  if (toks[i]?.upper === "CONCURRENTLY") {
    concurrently = true;
    i += 1;
  }
  if (toks[i]?.upper === "IF" && toks[i + 1]?.upper === "NOT" && toks[i + 2]?.upper === "EXISTS") {
    i += 3;
  }

  let indexName = "(unnamed)";
  if (toks[i]?.upper !== "ON" && isIdentToken(toks[i])) {
    indexName = toks[i].value.toLowerCase();
    i += 1;
  }

  if (toks[i]?.upper !== "ON") return;
  i += 1;
  if (toks[i]?.upper === "ONLY") i += 1;

  const qname = readQualifiedName(toks, i);
  if (!qname) return;
  i = qname.nextIdx;

  const openIdx = toks.findIndex((t, idx) => idx >= i && t.value === "(");
  const columns: string[] = [];
  if (openIdx !== -1) {
    const grp = readParenGroup(toks, openIdx);
    if (grp) {
      for (const part of splitTopLevelCommas(grp.inner)) {
        const firstIdent = part.find((t) => isIdentToken(t));
        if (firstIdent) {
          columns.push(firstIdent.value.toLowerCase());
        }
      }
    }
  }

  indexes.push({
    name: indexName,
    schema: qname.schema,
    table: qname.name,
    tableKey: `${qname.schema}.${qname.name}`,
    unique,
    concurrently,
    columns,
    file,
    line: stmt.startLine,
    column: stmt.startCol,
    snippet: stmt.snippet,
  });
}

function parseDropTableOrTruncate(
  stmt: RawStatement,
  file: string,
  destructiveOps: DestructiveOp[],
): void {
  const toks = stmt.tokens;
  if (toks[0]?.upper === "DROP" && toks[1]?.upper === "TABLE") {
    let i = 2;
    if (toks[i]?.upper === "IF" && toks[i + 1]?.upper === "EXISTS") i += 2;
    const targets = splitTopLevelCommas(toks.slice(i));
    for (const tgt of targets) {
      const qname = readQualifiedName(tgt, 0);
      if (!qname) continue;
      destructiveOps.push({
        kind: "DROP_TABLE",
        schema: qname.schema,
        table: qname.name,
        hasAllowDestructiveGuard: stmt.hasAllowDestructiveGuard,
        file,
        line: stmt.startLine,
        column: stmt.startCol,
        snippet: stmt.snippet,
      });
    }
    return;
  }

  if (toks[0]?.upper === "TRUNCATE") {
    let i = 1;
    if (toks[i]?.upper === "TABLE") i += 1;
    if (toks[i]?.upper === "ONLY") i += 1;
    const targets = splitTopLevelCommas(toks.slice(i));
    for (const tgt of targets) {
      const qname = readQualifiedName(tgt, 0);
      if (!qname) continue;
      destructiveOps.push({
        kind: "TRUNCATE",
        schema: qname.schema,
        table: qname.name,
        hasAllowDestructiveGuard: stmt.hasAllowDestructiveGuard,
        file,
        line: stmt.startLine,
        column: stmt.startCol,
        snippet: stmt.snippet,
      });
    }
  }
}

export function parseSqlSources(sources: SqlSourceInput[]): ParsedSchema {
  const t0 = performance.now();
  const tableMap = new Map<string, TableDef>();
  const policies: PolicyDef[] = [];
  const functionMap = new Map<string, FunctionDef>();
  const grants: GrantDef[] = [];
  const indexes: IndexDef[] = [];
  const alterAddColumns: AlterAddColumnOp[] = [];
  const destructiveOps: DestructiveOp[] = [];

  let statementCount = 0;
  let tokenCount = 0;

  for (const src of sources) {
    const { tokens, comments } = tokenizeSql(src.content);
    tokenCount += tokens.length;
    const stmts = splitStatements(tokens, comments);
    statementCount += stmts.length;

    for (const stmt of stmts) {
      const u0 = stmt.tokens[0]?.upper;
      const u1 = stmt.tokens[1]?.upper;
      const u2 = stmt.tokens[2]?.upper;

      if (u0 === "CREATE") {
        if (
          u1 === "TABLE" ||
          ((u1 === "TEMP" || u1 === "TEMPORARY" || u1 === "UNLOGGED") && u2 === "TABLE")
        ) {
          parseCreateTable(stmt, src.file, tableMap);
        } else if (u1 === "POLICY") {
          parseCreatePolicy(stmt, src.file, tableMap, policies);
        } else if (
          u1 === "FUNCTION" ||
          u1 === "PROCEDURE" ||
          (u1 === "OR" && u2 === "REPLACE" && (stmt.tokens[3]?.upper === "FUNCTION" || stmt.tokens[3]?.upper === "PROCEDURE"))
        ) {
          parseCreateFunction(stmt, src.file, functionMap);
        } else if (u1 === "INDEX" || (u1 === "UNIQUE" && u2 === "INDEX")) {
          parseCreateIndex(stmt, src.file, indexes);
        }
      } else if (u0 === "ALTER") {
        if (u1 === "TABLE") {
          parseAlterTable(stmt, src.file, tableMap, alterAddColumns, destructiveOps);
        } else if (u1 === "FUNCTION" || u1 === "PROCEDURE") {
          parseAlterFunction(stmt, functionMap);
        }
      } else if (u0 === "DROP") {
        if (u1 === "POLICY") {
          parseDropPolicy(stmt, policies);
        } else if (u1 === "TABLE") {
          parseDropTableOrTruncate(stmt, src.file, destructiveOps);
        }
      } else if (u0 === "TRUNCATE") {
        parseDropTableOrTruncate(stmt, src.file, destructiveOps);
      } else if (u0 === "GRANT") {
        parseGrantOrRevoke(stmt, src.file, tableMap, grants, false);
      } else if (u0 === "REVOKE") {
        parseGrantOrRevoke(stmt, src.file, tableMap, grants, true);
      }
    }
  }

  return {
    filesScanned: sources.length,
    statementCount,
    tokenCount,
    tables: Array.from(tableMap.values()),
    policies,
    functions: Array.from(functionMap.values()),
    grants,
    indexes,
    alterAddColumns,
    destructiveOps,
    parseDurationMs: Number((performance.now() - t0).toFixed(2)),
  };
}

export function parseSql(sql: string, file = "migration.sql"): ParsedSchema {
  return parseSqlSources([{ file, content: sql }]);
}
