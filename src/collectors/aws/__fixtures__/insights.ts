// The Logs Insights subset the eks-audit request queries use (filter, fields, stats … by, sort), run over audit
// records in process, so a test reads what the query text itself keeps.

type Value = string | number | boolean | undefined;
type Rec = Record<string, Value>;
type Expr = (r: Rec) => Value;

export function flatten(o: unknown, prefix = "", out: Rec = {}): Rec {
  if (Array.isArray(o)) for (const [i, v] of o.entries()) flatten(v, `${prefix}.${i}`, out);
  else if (o !== null && typeof o === "object")
    for (const [k, v] of Object.entries(o)) flatten(v, prefix === "" ? k : `${prefix}.${k}`, out);
  else out[prefix] = o as Value;
  return out;
}

type Tok = { t: "id" | "str" | "re" | "num" | "p"; v: string };
const TOKEN = /\s*(?:`([^`]*)`|"((?:[^"\\]|\\.)*)"|(\/(?:[^/\\]|\\.)*\/)|(\d+)|([()[\],=])|([@A-Za-z_][\w.@]*))/y;

function lex(s: string): Tok[] {
  const out: Tok[] = [];
  TOKEN.lastIndex = 0;
  while (TOKEN.lastIndex < s.trimEnd().length) {
    const m = TOKEN.exec(s);
    if (m === null) throw new Error(`cannot read ${s.slice(TOKEN.lastIndex, TOKEN.lastIndex + 20)}`);
    if (m[1] !== undefined || m[6] !== undefined) out.push({ t: "id", v: (m[1] ?? m[6]) as string });
    else if (m[2] !== undefined) out.push({ t: "str", v: m[2] });
    else if (m[3] !== undefined) out.push({ t: "re", v: m[3].slice(1, -1).replace(/\\\//g, "/") });
    else if (m[4] !== undefined) out.push({ t: "num", v: m[4] });
    else out.push({ t: "p", v: m[5] as string });
  }
  return out;
}

const truthy = (v: Value): boolean => v === true || (typeof v === "number" && v !== 0);

class Parser {
  i = 0;
  constructor(readonly toks: Tok[]) {}
  peek(v?: string): boolean {
    const t = this.toks[this.i];
    return t !== undefined && (v === undefined || t.v === v);
  }
  next(): Tok {
    const t = this.toks[this.i++];
    if (t === undefined) throw new Error("unexpected end");
    return t;
  }
  eat(v: string): void {
    const t = this.next();
    if (t.v !== v) throw new Error(`expected ${v}, read ${t.v}`);
  }
  or(): Expr {
    let l = this.and();
    while (this.peek("or")) {
      this.next();
      const [a, b] = [l, this.and()];
      l = (r) => truthy(a(r)) || truthy(b(r));
    }
    return l;
  }
  and(): Expr {
    let l = this.not();
    while (this.peek("and")) {
      this.next();
      const [a, b] = [l, this.not()];
      l = (r) => truthy(a(r)) && truthy(b(r));
    }
    return l;
  }
  not(): Expr {
    if (this.peek("not")) {
      this.next();
      const e = this.not();
      return (r) => !truthy(e(r));
    }
    return this.cmp();
  }
  cmp(): Expr {
    const l = this.primary();
    if (this.peek("=")) {
      this.next();
      const v = this.primary();
      return (r) => l(r) !== undefined && String(l(r)) === String(v(r));
    }
    if (this.peek("in")) {
      this.next();
      this.eat("[");
      const xs: string[] = [];
      while (!this.peek("]")) {
        xs.push(this.next().v);
        if (this.peek(",")) this.next();
      }
      this.eat("]");
      return (r) => l(r) !== undefined && xs.includes(String(l(r)));
    }
    if (this.peek("like")) {
      this.next();
      const re = new RegExp(this.next().v);
      return (r) => l(r) !== undefined && re.test(String(l(r)));
    }
    return l;
  }
  primary(): Expr {
    const t = this.next();
    if (t.v === "(") {
      const e = this.or();
      this.eat(")");
      return e;
    }
    if (t.t === "str") return () => t.v;
    if (t.t === "num") return () => Number(t.v);
    if (t.t === "id" && this.peek("(")) {
      this.next();
      const args: Expr[] = [this.or()];
      while (this.peek(",")) {
        this.next();
        args.push(this.or());
      }
      this.eat(")");
      const [a, b, c] = args as [Expr, Expr, Expr];
      if (t.v === "ispresent") return (r) => a(r) !== undefined;
      if (t.v === "strcontains") return (r) => (a(r) === undefined ? undefined : String(a(r)).includes(String(b(r))));
      if (t.v === "coalesce") return (r) => a(r) ?? b(r);
      if (t.v === "if") return (r) => (truthy(a(r)) ? b(r) : c(r));
      throw new Error(`function ${t.v}`);
    }
    if (t.t === "id") return (r) => r[t.v];
    throw new Error(`unexpected ${t.v}`);
  }
}

function list(src: string): Parser[] {
  const p = new Parser(lex(src));
  const parts: Parser[] = [];
  let start = 0;
  let depth = 0;
  p.toks.forEach((t, i) => {
    if (t.v === "(" || t.v === "[") depth++;
    if (t.v === ")" || t.v === "]") depth--;
    if (t.v === "," && depth === 0) {
      parts.push(new Parser(p.toks.slice(start, i)));
      start = i + 1;
    }
  });
  parts.push(new Parser(p.toks.slice(start)));
  return parts;
}

const render = (v: Value): string | undefined =>
  v === undefined ? undefined : typeof v === "boolean" ? (v ? "1" : "0") : String(v);

/**
 * The query's result rows over the records, as GetQueryResults folds them: one row per stats group with its count, its
 * by-fields rendered as Insights renders them, in the query's sort order, at most `limit` rows.
 */
export function runInsights(query: string, records: readonly unknown[], limit = Number.POSITIVE_INFINITY) {
  let recs = records.map((r) => flatten(r));
  let rows: Record<string, string>[] = [];
  for (const raw of query.split("\n")) {
    const line = raw.replace(/^\|\s*/, "");
    const [cmd, ...rest] = line.split(" ");
    const body = rest.join(" ");
    if (cmd === "filter") {
      const e = new Parser(lex(body)).or();
      recs = recs.filter((r) => truthy(e(r)));
    } else if (cmd === "fields") {
      const defs = list(body).map((p) => {
        const e = p.or();
        p.eat("as");
        return [p.next().v, e] as const;
      });
      recs = recs.map((r) => ({ ...r, ...Object.fromEntries(defs.map(([k, e]) => [k, e(r)])) }));
    } else if (cmd === "stats") {
      const by = list(body.slice(body.lastIndexOf(" by ") + 4)).map((p) => p.next().v);
      const groups = new Map<string, Record<string, string>>();
      const names = new Map<string, Set<string>>();
      const named = body.includes("count(objectRef.name) as named_requests");
      const distinct = body.includes("count_distinct(objectRef.name) as workload_names");
      const latest = body.includes("latest(objectRef.name) as workload_name");
      for (const r of recs) {
        const fields = by.flatMap((k) => (render(r[k]) === undefined ? [] : [[k, render(r[k]) as string] as const]));
        const key = JSON.stringify(by.map((k) => render(r[k]) ?? null));
        const g: Record<string, string> = groups.get(key) ?? { ...Object.fromEntries(fields), n: "0", sources: "1" };
        g.n = String(Number(g.n) + 1);
        const name = render(r["objectRef.name"]);
        if (named) g.named_requests = String(Number(g.named_requests ?? 0) + Number(name !== undefined));
        if (distinct) {
          const seen = names.get(key) ?? new Set<string>();
          if (name !== undefined) seen.add(name);
          names.set(key, seen);
          g.workload_names = String(seen.size);
        }
        // The collector uses the latest name only when every request has the same one.
        if (latest && name !== undefined) g.workload_name = name;
        groups.set(key, g);
      }
      rows = [...groups.values()];
    } else if (cmd === "sort") {
      const keys = list(body).map((p) => [p.next().v, p.peek("desc") ? -1 : 1] as const);
      const val = (r: Record<string, string>, k: string) => Number(r[k] ?? 0);
      rows = rows
        .map((r, i) => ({ r, i }))
        .sort((a, b) => {
          for (const [k, d] of keys) if (val(a.r, k) !== val(b.r, k)) return (val(a.r, k) - val(b.r, k)) * d;
          return a.i - b.i;
        })
        .map((x) => x.r);
    } else throw new Error(`command ${cmd}`);
  }
  return rows.slice(0, limit);
}
