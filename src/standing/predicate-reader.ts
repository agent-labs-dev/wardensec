// The strict reader of WDP1 predicates (verifier/standing/predicate.ts), run at build time on a template's `where`
// (template-reader.ts) and in tests, never in the verifier: the verifier evaluates only predicates this reader passed.

import { parseNet } from "../verifier/actions/ipset.js";
import { type Lit, WDP1_FIELDS, WDP1_IP_CLASSES, type Wdp1, type Wdp1Field } from "../verifier/standing/predicate.js";

export const WDP1_LIMITS = Object.freeze({
  depth: 4,
  nodes: 64,
  children: 16,
  in: 64,
  cidrs: 32,
  accounts: 64,
  literal: 256,
  bytes: 8192,
});

/** Closed refusal codes, each a sentence on the order form (WDC1's codes, WDP_ for the profile). */
export const WDP1_REFUSALS = Object.freeze(["WDP_SCHEMA", "WDP_FIELD", "WDP_OP", "WDP_LIMIT"] as const);
export type Wdp1Refusal = (typeof WDP1_REFUSALS)[number];

export type Wdp1Parse =
  | { readonly ok: true; readonly predicate: Wdp1 }
  | { readonly ok: false; readonly code: Wdp1Refusal; readonly at: string };

const PRINTABLE = /^[\x20-\x7e]+$/;
const ACCOUNT = /^[0-9]{12}$/;
const OPERATORS = new Set(["all", "any", "not", "eq", "ne", "in", "exists", "cidr_in", "account_in"]);

class Refused extends Error {
  constructor(
    readonly code: Wdp1Refusal,
    readonly at: string,
  ) {
    super(code);
  }
}

function isPlain(v: unknown): v is Record<string, unknown> {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

function field(v: unknown, at: string): Wdp1Field {
  if (typeof v !== "string") throw new Refused("WDP_SCHEMA", at);
  if (!Object.hasOwn(WDP1_FIELDS, v)) throw new Refused("WDP_FIELD", at);
  return v as Wdp1Field;
}

function literal(f: Wdp1Field, v: unknown, at: string): Lit {
  const t = WDP1_FIELDS[f];
  if (typeof v === "boolean") {
    if (t !== "bool") throw new Refused("WDP_OP", at);
    return v;
  }
  if (typeof v !== "string") throw new Refused("WDP_SCHEMA", at);
  if (v.length > WDP1_LIMITS.literal) throw new Refused("WDP_LIMIT", at);
  if (!PRINTABLE.test(v)) throw new Refused("WDP_SCHEMA", at);
  if (t === "bool") throw new Refused("WDP_OP", at);
  if (t === "account" && !ACCOUNT.test(v)) throw new Refused("WDP_SCHEMA", at);
  if (t === "ip_class" && !(WDP1_IP_CLASSES as readonly string[]).includes(v)) throw new Refused("WDP_SCHEMA", at);
  return v;
}

function pair(v: unknown, at: string): [unknown, unknown] {
  if (!Array.isArray(v) || v.length !== 2) throw new Refused("WDP_SCHEMA", at);
  return [v[0], v[1]];
}

function list(v: unknown, max: number, at: string): unknown[] {
  if (!Array.isArray(v) || v.length === 0) throw new Refused("WDP_SCHEMA", at);
  if (v.length > max) throw new Refused("WDP_LIMIT", at);
  return v;
}

function node(v: unknown, depth: number, count: { n: number }, at: string): Wdp1 {
  if (depth > WDP1_LIMITS.depth) throw new Refused("WDP_LIMIT", at);
  count.n += 1;
  if (count.n > WDP1_LIMITS.nodes) throw new Refused("WDP_LIMIT", at);
  if (!isPlain(v)) throw new Refused("WDP_SCHEMA", at);
  const keys = Object.keys(v);
  if (keys.length !== 1) throw new Refused("WDP_SCHEMA", at);
  const op = keys[0] as string;
  if (!OPERATORS.has(op)) throw new Refused("WDP_SCHEMA", `${at}.${op}`);
  const arg = v[op];
  const here = `${at}.${op}`;
  switch (op) {
    case "all":
    case "any": {
      const kids = list(arg, WDP1_LIMITS.children, here).map((k, i) => node(k, depth + 1, count, `${here}[${i}]`));
      return op === "all" ? { all: kids } : { any: kids };
    }
    case "not":
      return { not: node(arg, depth + 1, count, here) };
    case "exists":
      return { exists: field(arg, here) };
    case "eq":
    case "ne": {
      const [f, lit] = pair(arg, here);
      const name = field(f, here);
      const value = literal(name, lit, here);
      return op === "eq" ? { eq: [name, value] } : { ne: [name, value] };
    }
    case "in": {
      const [f, lits] = pair(arg, here);
      const name = field(f, here);
      return { in: [name, list(lits, WDP1_LIMITS.in, here).map((l) => literal(name, l, here))] };
    }
    case "cidr_in": {
      const [f, cidrs] = pair(arg, here);
      const name = field(f, here);
      if (WDP1_FIELDS[name] !== "address") throw new Refused("WDP_OP", here);
      const out = list(cidrs, WDP1_LIMITS.cidrs, here).map((c) => {
        if (typeof c !== "string" || c.length > 64 || !c.includes("/") || parseNet(c) === null) {
          throw new Refused("WDP_SCHEMA", here);
        }
        return c;
      });
      return { cidr_in: [name, out] };
    }
    default: {
      const [f, accounts] = pair(arg, here);
      const name = field(f, here);
      if (WDP1_FIELDS[name] !== "account") throw new Refused("WDP_OP", here);
      const out = list(accounts, WDP1_LIMITS.accounts, here).map((a) => {
        if (typeof a !== "string" || !ACCOUNT.test(a)) throw new Refused("WDP_SCHEMA", here);
        return a;
      });
      return { account_in: [name, out] };
    }
  }
}

/** Validate a signed predicate. Never throws: anything else is a closed refusal. */
export function parsePredicate(json: unknown): Wdp1Parse {
  try {
    let bytes: number;
    try {
      bytes = JSON.stringify(json)?.length ?? Number.POSITIVE_INFINITY;
    } catch {
      return { ok: false, code: "WDP_SCHEMA", at: "$" };
    }
    if (bytes > WDP1_LIMITS.bytes) return { ok: false, code: "WDP_LIMIT", at: "$" };
    return { ok: true, predicate: node(json, 1, { n: 0 }, "$") };
  } catch (e) {
    if (e instanceof Refused) return { ok: false, code: e.code, at: e.at };
    return { ok: false, code: "WDP_SCHEMA", at: "$" };
  }
}

/** The number of nodes and the depth of a validated predicate (the order form shows both). */
export function measure(p: Wdp1): { nodes: number; depth: number } {
  const kids = "all" in p ? p.all : "any" in p ? p.any : "not" in p ? [p.not] : [];
  let nodes = 1;
  let depth = 0;
  for (const k of kids) {
    const m = measure(k);
    nodes += m.nodes;
    depth = Math.max(depth, m.depth);
  }
  return { nodes, depth: depth + 1 };
}
