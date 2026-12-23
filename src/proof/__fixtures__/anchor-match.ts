// Independent evaluators for the anchor tests: an EventBridge event-pattern matcher and an interpreter for the WHERE
// clause of the canonical Lake query. Each reads the rendered string or object the product sends to AWS, so a test
// that passes here says the bytes AWS receives select the golden records, not that two copies of one helper agree.

type Json = unknown;
const isObj = (v: Json): v is Record<string, Json> => typeof v === "object" && v !== null && !Array.isArray(v);

const wildcardRe = (w: string): RegExp =>
  new RegExp(
    `^${w
      .split("*")
      .map((s) => s.replace(/[.+?^${}()|[\]\\]/g, "\\$&"))
      .join(".*")}$`,
    "s",
  );

function leafMatches(rule: Json, present: boolean, value: Json): boolean {
  if (isObj(rule)) {
    if ("exists" in rule) return rule.exists === present;
    if (!present) return false;
    if ("prefix" in rule) return typeof value === "string" && value.startsWith(String(rule.prefix));
    if ("wildcard" in rule) return typeof value === "string" && wildcardRe(String(rule.wildcard)).test(value);
    throw new Error(`unsupported pattern rule ${JSON.stringify(rule)}`);
  }
  return present && value === rule;
}

/** Whether `event` matches an EventBridge pattern of exact values, prefix, wildcard, exists and `$or`. */
export function eventMatches(pattern: Json, event: Json): boolean {
  if (!isObj(pattern)) throw new Error("a pattern is an object");
  const ev = isObj(event) ? event : {};
  for (const [k, rule] of Object.entries(pattern)) {
    if (k === "$or") {
      if (!Array.isArray(rule) || !rule.some((alt) => eventMatches(alt, ev))) return false;
      continue;
    }
    const present = k in ev && ev[k] !== undefined;
    const value = ev[k];
    if (Array.isArray(rule)) {
      const values = Array.isArray(value) ? value : [value];
      if (
        !rule.some((r) =>
          Array.isArray(value) ? values.some((v) => leafMatches(r, present, v)) : leafMatches(r, present, value),
        )
      ) {
        return false;
      }
    } else if (isObj(rule)) {
      if (!eventMatches(rule, isObj(value) ? value : {})) return false;
    } else {
      throw new Error(`pattern key ${k} holds neither a list nor an object`);
    }
  }
  return true;
}

// ---- the Lake WHERE clause ----

type Tok = { t: "id" | "str" | "op" | "kw" | "(" | ")"; v: string };

function tokens(sql: string): Tok[] {
  const out: Tok[] = [];
  const re = /\s*(?:('(?:[^']|'')*')|(>=|<=|<>|=|<|>)|(\(|\))|([A-Za-z0-9_][\w.-]*)|(\S))/gy;
  for (let m = re.exec(sql); m !== null && m[0] !== ""; m = re.exec(sql)) {
    if (m[1] !== undefined) out.push({ t: "str", v: m[1].slice(1, -1).replaceAll("''", "'") });
    else if (m[2] !== undefined) out.push({ t: "op", v: m[2] });
    else if (m[3] !== undefined) out.push({ t: m[3] as "(" | ")", v: m[3] });
    else if (m[4] !== undefined) {
      const up = m[4].toUpperCase();
      out.push(
        ["AND", "OR", "LIKE", "WHERE", "ORDER", "BY", "SELECT", "FROM"].includes(up)
          ? { t: "kw", v: up }
          : { t: "id", v: m[4] },
      );
    } else if (m[5] !== undefined && m[5] !== ",") throw new Error(`unexpected ${m[5]}`);
  }
  return out;
}

function lookup(rec: Json, path: string): Json {
  let cur: Json = rec;
  for (const part of path.split(".")) cur = isObj(cur) ? cur[part] : undefined;
  return cur;
}

const likeRe = (p: string): RegExp =>
  new RegExp(
    `^${[...p].map((c) => (c === "%" ? ".*" : c === "_" ? "." : c.replace(/[.+?^${}()|[\]\\*]/g, "\\$&"))).join("")}$`,
    "s",
  );

/** The store id named in FROM and a predicate built from WHERE, for the subset of SQL the canonical query uses. */
export function compileQuery(sql: string): { readonly from: string; readonly where: (rec: Json) => boolean } {
  const toks = tokens(sql);
  const fromAt = toks.findIndex((k) => k.t === "kw" && k.v === "FROM");
  const whereAt = toks.findIndex((k) => k.t === "kw" && k.v === "WHERE");
  const orderAt = toks.findIndex((k) => k.t === "kw" && k.v === "ORDER");
  const from = toks[fromAt + 1]?.v ?? "";
  const body = toks.slice(whereAt + 1, orderAt < 0 ? toks.length : orderAt);
  let i = 0;
  const peek = (): Tok | undefined => body[i];
  const take = (): Tok => {
    const k = body[i++];
    if (k === undefined) throw new Error("query ended early");
    return k;
  };
  type Pred = (r: Json) => boolean;
  const factor = (): Pred => {
    if (peek()?.t === "(") {
      take();
      const e = expr();
      if (take().t !== ")") throw new Error("unbalanced parenthesis");
      return e;
    }
    const field = take();
    const op = take();
    const lit = take();
    if (field.t !== "id" || lit.t !== "str") throw new Error(`bad comparison at ${field.v}`);
    const get = (r: Json): Json => {
      const v = lookup(r, field.v);
      // Lake compares eventTime as a timestamp; the record holds ISO 8601, the query 'YYYY-MM-DD HH:MM:SS'.
      return field.v === "eventTime" && typeof v === "string" ? v.replace("T", " ").replace("Z", "") : v;
    };
    if (op.v === "LIKE") return (r) => typeof get(r) === "string" && likeRe(lit.v).test(get(r) as string);
    if (op.v === "=") return (r) => get(r) === lit.v;
    if (op.v === ">=") return (r) => typeof get(r) === "string" && (get(r) as string) >= lit.v;
    if (op.v === "<") return (r) => typeof get(r) === "string" && (get(r) as string) < lit.v;
    throw new Error(`unsupported operator ${op.v}`);
  };
  const term = (): Pred => {
    const fs = [factor()];
    while (peek()?.v === "AND") {
      take();
      fs.push(factor());
    }
    return (r) => fs.every((f) => f(r));
  };
  const expr = (): Pred => {
    const ts = [term()];
    while (peek()?.v === "OR") {
      take();
      ts.push(term());
    }
    return (r) => ts.some((t) => t(r));
  };
  const where = expr();
  if (i !== body.length) throw new Error("trailing tokens in WHERE");
  return { from, where };
}
