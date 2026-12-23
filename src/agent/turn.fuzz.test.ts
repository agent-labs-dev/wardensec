import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { BaselineDimension, type QueryOp } from "../intel/fq/types.js";
import { EventFamily, IpClass } from "../model/event.js";
import { FindingState } from "../model/finding.js";
import { property, type Rand } from "../testing/rng.js";
import {
  AGENT_JOBS,
  type AgentJob,
  admitTurn,
  CODE_ONLY_CLAIMS,
  type FollowUpReadKind,
  type PlannerClaimType,
  type ProposalKind,
  schemaAccepts,
  TURN_LIMITS,
} from "./turn.js";
import {
  checkTurn,
  TWIN_BASELINE_DIMENSIONS,
  TWIN_EVENT_FAMILIES,
  TWIN_FINDING_STATES,
  TWIN_IP_CLASSES,
} from "./turn-check.js";

// The agent's turn is a strict zod schema per job, and a hand-written twin with no schema library must agree with it.
// 100,000 generated turns, valid ones and near misses, are judged by both; any disagreement fails the build.

type Json = null | boolean | number | string | Json[] | { [k: string]: Json };
type Obj = { [k: string]: Json };

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const WORDS = ["AssumeRole", "GetObject", "CreateAccessKey", "us-east-1", "eu-west-2", "s3.GetObject", "fix_imdsv2"];
const pad = (n: number): string => String(n).padStart(2, "0");

// Edge mode: in some cases each leaf is, with a small chance, drawn one step off what its field admits (a bound plus
// or minus one, a fraction, an enum near-miss, a list one too short or too long, an empty or over-long text), so
// every bound of both validators is crossed often enough to be compared.
let EDGE = 0;
const odd = (r: Rand): boolean => EDGE > 0 && r.chance(EDGE);
const n = (r: Rand, lo: number, hi: number): number =>
  odd(r) ? r.pick([lo - 1, lo, hi, hi + 1, lo + 0.5]) : r.int(lo, hi);
const one = <T extends string>(r: Rand, opts: readonly T[]): T =>
  odd(r) ? (r.pick(["x", "", `${opts[0]}_`, (opts[0] as string).toUpperCase(), `${opts[0]}\n`]) as T) : r.pick(opts);
const skew = (r: Rand, s: string): string =>
  odd(r) ? r.pick([`${s}\n`, s.slice(0, -1), s.toUpperCase(), ` ${s}`, `${s}x`, `${s}0`]) : s;
const b58 = (r: Rand, n: number): string => Array.from({ length: n }, () => r.pick([...B58])).join("");

const handle = (r: Rand): string =>
  r.pick([
    () => `res-${n(r, 0, 999)}`,
    () => `user-${n(r, 0, 999)}`,
    () => `cred-${n(r, 0, 99)}`,
    () => `sess-${n(r, 0, 99)}`,
    () => `net-${n(r, 0, 99)}`,
    () => `acct-${r.pick(["A", "B", "AB"])}`,
    () => `STR#${n(r, 0, 99)}`,
    () => `tok-${n(r, 0, 99)}`,
  ])();
const eid = (r: Rand): string => skew(r, `e/${b58(r, 12)}`);
const tid = (r: Rand): string => skew(r, `t/${r.uuid()}`);
const fid = (r: Rand): string => skew(r, `f/${b58(r, 10)}`);
const ref = (r: Rand): string => skew(r, r.pick([handle, handle, eid, tid])(r));
const hour = (r: Rand): string => skew(r, `2026-${pad(n(r, 1, 12))}-${pad(n(r, 1, 28))}T${pad(n(r, 0, 23))}`);
const word = (r: Rand): string => skew(r, r.pick(WORDS));
// iam.simulate names IAM actions (`service:Action`); a plain word there is a near miss too.
const ACTIONS = ["iam:PassRole", "s3:GetObject", "sts:AssumeRole", "secretsmanager:GetSecretValue"];
const action = (r: Rand): string => skew(r, r.chance(0.9) ? r.pick(ACTIONS) : r.pick(WORDS));
const sid = (r: Rand): string => skew(r, `s${n(r, 0, 999)}`);
const list = <T>(r: Rand, lo: number, hi: number, f: (r: Rand) => T): T[] =>
  Array.from({ length: odd(r) ? Math.max(0, r.pick([lo - 1, hi + 1])) : r.int(lo, hi) }, () => f(r));
const readWindow = (r: Rand): Obj => ({ from: hour(r), to: hour(r) });
const maybe = (r: Rand, o: Obj): Obj => {
  const out: Obj = {};
  for (const [k, v] of Object.entries(o)) if (r.chance(0.5)) out[k] = v;
  return out;
};

const CLAIMS: Record<PlannerClaimType, (r: Rand) => Obj> = {
  did: (r) => ({ actor: ref(r), action: word(r), at: hour(r), ...maybe(r, { target: ref(r) }) }),
  attempted: (r) => ({ actor: ref(r), action: word(r), at: hour(r) }),
  minted: (r) => ({ parent: ref(r), child: ref(r) }),
  session_of: (r) => ({ assume: tid(r), use: tid(r) }),
  same_actor: (r) => ({ a: tid(r), b: tid(r), via: one(r, ["credential", "session"]) }),
  same_source: (r) => ({ a: tid(r), b: tid(r) }),
  precedes: (r) => ({ a: tid(r), b: tid(r), within_minutes: n(r, 1, 1440) }),
  first_use: (r) => ({
    principal: ref(r),
    dimension: one(r, ["network", "service", "region", "hour_of_week", "ua_class", "tier"]),
    value: r.chance(0.5) ? ref(r) : word(r),
  }),
  from_outside: (r) => ({ tid: tid(r) }),
  not_deployer: (r) => ({ tid: tid(r) }),
  escalates: (r) => ({ principal: ref(r), via: tid(r) }),
  followed_by_tamper: (r) => ({ anchor: tid(r), within_minutes: n(r, 1, 1440) }),
  denied_then_allowed: (r) => ({ principal: ref(r), family: one(r, EventFamily.options) }),
  revoked_then_used: (r) => ({ principal: ref(r) }),
  reaches: (r) => ({ from: ref(r), jewel: ref(r) }),
  touches_jewel: (r) => ({ tid: tid(r) }),
  exposed: (r) => ({ resource: ref(r), how: one(r, ["internet", "external_principal"]) }),
  ember_touched: (r) => ({ tid: tid(r) }),
  corroborated_by: (r) => ({ finding: fid(r), source: one(r, ["guardduty", "access_analyzer", "inspector"]) }),
  workload_child: (r) => ({ creator: ref(r), workload: ref(r) }),
  fanout: (r) => ({ origin: ref(r), window: readWindow(r) }),
  replicates: (r) => ({ root: ref(r) }),
  agent_pace: (r) => ({ actor: ref(r) }),
  machine_pace: (r) => ({ actor: ref(r) }),
  broad_enumeration: (r) => ({ actor: ref(r) }),
  lockstep: (r) => ({ set: list(r, 3, 16, ref) }),
  same_tooling: (r) => ({ a: ref(r), b: ref(r) }),
  overlapping_sessions: (r) => ({ a: ref(r), b: ref(r) }),
  same_origin_asn: (r) => ({ a: ref(r), b: ref(r) }),
};

const READS: Record<FollowUpReadKind, (r: Rand) => Obj> = {
  "trail.by_credential": (r) => ({ credential: ref(r), window: readWindow(r) }),
  "trail.by_principal": (r) => ({ principal: ref(r), window: readWindow(r) }),
  "trail.by_names": (r) => ({ names: list(r, 1, 8, word), window: readWindow(r), ...maybe(r, { region: word(r) }) }),
  "eksaudit.by_identity": (r) => ({ cluster: ref(r), identity: ref(r), window: readWindow(r) }),
  "flow.by_eni": (r) => ({ network: ref(r), window: readWindow(r) }),
  "flow.by_addr": (r) => ({ network: ref(r), window: readWindow(r) }),
  "iam.entity": (r) => ({ subject: ref(r) }),
  "iam.simulate": (r) => ({ principal: ref(r), actions: list(r, 1, 40, action), resources: list(r, 0, 10, ref) }),
};

const fqWindow = (r: Rand): Obj => maybe(r, { from: hour(r), to: hour(r) });
const eventsQ = (r: Rand): Obj => ({
  op: "events",
  where: maybe(r, {
    actor: ref(r),
    credential: ref(r),
    resource: ref(r),
    network: ref(r),
    family: one(r, EventFamily.options),
    event_name: list(r, 0, 9, word),
    failed: r.chance(0.5),
    read_only: r.chance(0.5),
    ip_class: list(r, 0, 3, (x) => one(x, IpClass.options)),
  }),
  ...maybe(r, { window: fqWindow(r) }),
  limit: n(r, -5, 60),
});
const QUERIES: Record<QueryOp, (r: Rand) => Obj> = {
  events: eventsQ,
  count: (r) => ({ op: "count", of: eventsQ(r), by: one(r, ["event_name", "actor", "region", "hour", "ip_class"]) }),
  entity: (r) => ({ op: "entity", ref: ref(r) }),
  lineage: (r) => ({ op: "lineage", from: ref(r), kind: one(r, ["credential", "session"]), depth: n(r, 1, 3) }),
  reach: (r) => ({ op: "reach", from: ref(r), to: r.chance(0.3) ? "jewels" : ref(r), max_hops: n(r, 1, 6) }),
  reached_by: (r) => ({ op: "reached_by", to: ref(r), max_hops: n(r, 1, 6) }),
  baseline: (r) => ({ op: "baseline", actor: ref(r), dimension: one(r, BaselineDimension.options) }),
  findings: (r) => ({
    op: "findings",
    where: maybe(r, {
      subject: ref(r),
      rule: `V-0${n(r, 10, 99)}${one(r, ["", "a"])}`,
      state: list(r, 0, 3, (x) => one(x, FindingState.options)),
    }),
  }),
  history: (r) => ({ op: "history", finding: fid(r), days: n(r, 0, 40) }),
  coverage: (r) => ({
    op: "coverage",
    scope: maybe(r, { account: `acct-${one(r, ["A", "B"])}`, region: one(r, ["us-east-1", "eu-west-2"]) }),
    ...maybe(r, { family: one(r, EventFamily.options), event_name: word(r) }),
  }),
};

const sentence = (r: Rand): Obj => ({
  text: odd(r) ? r.pick(["", "a".repeat(220), "a".repeat(221)]) : `{a${r.int(0, 9)}} called {n:s1.count} names`,
  cites: list(r, 1, 4, sid),
});
const because = (r: Rand): string[] => list(r, 1, 8, sid);
const why = (r: Rand): Obj => maybe(r, { why: list(r, 0, 3, sentence) });
const PROPOSALS: Record<ProposalKind, (r: Rand) => Obj> = {
  suppression: (r) => ({
    rule: "V-017a",
    subject: ref(r),
    expires_days: n(r, 1, 30),
    because: because(r),
    ...why(r),
  }),
  "rule.tighten": (r) => ({
    rule: "V-017a",
    setting: word(r),
    value: n(r, 0, 100) / 4,
    because: because(r),
    ...why(r),
  }),
  "rule.instance": (r) => ({ rule: "V-015", subject: ref(r), because: because(r), ...why(r) }),
  "posture.fix": (r) => ({ template: word(r), findings: list(r, 1, 16, fid), because: because(r), ...why(r) }),
  // typed structure only; now and then a literal, a title, a severity or a sentence the schema must refuse.
  "rule.draft": (r) => {
    const cond = (q: Rand): Obj => ({
      field: odd(q) ? q.pick(["", "a b", "x".repeat(161), "has-dash"]) : q.pick(["Status", "GroupList[]", "a.b[].c"]),
      op: odd(q) ? "matches" : q.pick(["eq", "in", "exists", "is", "has_tag"]),
      ...(odd(q) ? { value: "literal" } : {}),
    });
    const asset = r.chance(0.5);
    return {
      over: odd(r) ? "lane" : asset ? "asset" : "event",
      combine: r.pick(["all", "any"]),
      conds: list(r, 1, 16, cond),
      ...(asset ? maybe(r, { asset_kind: odd(r) ? "S3" : "s3.bucket" }) : {}),
      ...(asset ? {} : maybe(r, { calls: list(r, 1, 16, () => (odd(r) ? "x" : "iam.amazonaws.com|CreateUser")) })),
      ...(asset ? maybe(r, { join: { via: "instance_role", mode: "any", conds: list(r, 1, 2, cond) } }) : {}),
      ...(odd(r) ? r.pick<Obj>([{ title: "t" }, { severity: "high" }, { id: "CR-001" }, { why: [] }]) : {}),
      because: because(r),
    };
  },
};

const tagged = <K extends string>(r: Rand, tag: string, table: Record<K, (r: Rand) => Obj>): Obj => {
  const kind = r.pick(Object.keys(table) as K[]);
  return { [tag]: kind, ...table[kind](r) };
};
const claim = (r: Rand): Obj => tagged(r, "t", CLAIMS);
const read = (r: Rand): Obj => tagged(r, "read", READS);
const proposal = (r: Rand): Obj => tagged(r, "kind", PROPOSALS);
const query = (r: Rand): Obj => r.pick(Object.values(QUERIES) as ((r: Rand) => Obj)[])(r);
const verdict = (r: Rand): Obj => ({
  unit: `u${n(r, 0, 99)}`,
  call: one(r, ["matches_history", "needs_look", "part_of_case", "escalate"]),
  because: list(r, 0, 8, sid),
});

function genTurn(r: Rand, job: AgentJob): Obj {
  const turn: Obj = {
    queries: list(r, 0, 3, query),
    reads: list(r, 0, 3, read),
    claims: list(r, 0, 5, claim),
    done: r.chance(0.5),
  };
  if (job === "triage" && r.chance(0.7)) turn.verdicts = list(r, 0, 4, verdict);
  if ((job === "triage" || job === "harden") && r.chance(0.7)) turn.proposals = list(r, 0, 3, proposal);
  if ((job === "investigate" || job === "chat") && r.chance(0.7)) turn.narrative = list(r, 0, 6, sentence);
  return turn;
}

// Near misses: values one step off what some field admits.
const NEAR: readonly Json[] = [
  null,
  true,
  false,
  0,
  -1,
  1,
  1.5,
  7,
  41,
  1441,
  2 ** 53,
  -(2 ** 53),
  "",
  "x",
  "res-",
  "res-1\n",
  "RES-1",
  "acct-a",
  "STR#",
  "e/0OIl00000000",
  "t/0000000A-0000-0000-0000-000000000000",
  "f/123",
  "V-01",
  "V-017A",
  "2026-1-01T00",
  "2026-01-01T00Z",
  "s",
  "u",
  "jewels",
  "seen_active",
  "no_path",
  "s3:GetObject",
  "x".repeat(129),
  "a".repeat(221),
  "\u0000",
  "日本",
  [],
  {},
  [1],
  { t: "did" },
];
const EXTRA_KEYS = ["extra", "__proto__", "constructor", "t", "op", "target", "region", "why", "verdicts", "narrative"];

type Slot = { readonly parent: Obj | Json[]; readonly key: string | number };

function slots(v: Json, out: Slot[] = []): Slot[] {
  if (Array.isArray(v)) {
    for (const [i, x] of v.entries()) {
      out.push({ parent: v, key: i });
      slots(x, out);
    }
  } else if (v !== null && typeof v === "object") {
    for (const [k, x] of Object.entries(v)) {
      out.push({ parent: v, key: k });
      slots(x, out);
    }
  }
  return out;
}

function containers(v: Json, out: (Obj | Json[])[] = []): (Obj | Json[])[] {
  if (Array.isArray(v)) {
    out.push(v);
    for (const x of v) containers(x, out);
  } else if (v !== null && typeof v === "object") {
    out.push(v);
    for (const x of Object.values(v)) containers(x, out);
  }
  return out;
}

const TAG_SWAPS = [
  ...Object.keys(CLAIMS),
  ...Object.keys(READS),
  ...Object.keys(QUERIES),
  ...Object.keys(PROPOSALS),
  ...CODE_ONLY_CLAIMS,
];

function mutate(r: Rand, turn: Obj): string {
  const all = slots(turn);
  const kind = r.pick(["replace", "delete", "add", "grow", "swap_tag", "valid_elsewhere"] as const);
  if (kind === "replace" || kind === "valid_elsewhere") {
    const s = r.pick(all);
    const value: Json =
      kind === "replace" ? structuredClone(r.pick(NEAR)) : r.pick([ref(r), word(r), hour(r), sid(r), r.int(0, 50)]);
    (s.parent as Record<string | number, Json>)[s.key] = value;
    return kind;
  }
  const boxes = containers(turn);
  const box = r.pick(boxes);
  if (kind === "delete") {
    if (Array.isArray(box)) box.splice(r.int(0, Math.max(0, box.length - 1)), 1);
    else {
      const keys = Object.keys(box);
      if (keys.length > 0) delete box[r.pick(keys)];
    }
    return kind;
  }
  if (kind === "add") {
    if (Array.isArray(box)) box.push(structuredClone(r.pick(NEAR)));
    else {
      const key = r.chance(0.5) ? r.pick(EXTRA_KEYS) : r.pick(Object.keys(box).concat(["x"]));
      Object.defineProperty(box, key, {
        value: structuredClone(r.pick(NEAR)),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return kind;
  }
  if (kind === "grow") {
    const arrays = boxes.filter((b): b is Json[] => Array.isArray(b) && b.length > 0);
    if (arrays.length === 0) return kind;
    const a = r.pick(arrays);
    const n = r.int(1, 12);
    for (let i = 0; i < n; i += 1) a.push(structuredClone(a[r.int(0, a.length - 1)] as Json));
    return kind;
  }
  // swap_tag: change a union member's tag, keeping its fields.
  const tagged = boxes.filter(
    (b): b is Obj => !Array.isArray(b) && ["t", "read", "op", "kind"].some((k) => Object.hasOwn(b, k)),
  );
  if (tagged.length > 0) {
    const o = r.pick(tagged);
    const tag = ["t", "read", "op", "kind"].find((k) => Object.hasOwn(o, k)) as string;
    o[tag] = r.pick(TAG_SWAPS);
  }
  return kind;
}

const TURN = (o: Partial<Record<string, Json>> = {}): Obj =>
  ({ queries: [], reads: [], claims: [], done: false, ...o }) as Obj;
const both = (job: AgentJob, v: unknown): [boolean, boolean] => [schemaAccepts(job, v), checkTurn(job, v).ok];

describe("the turn schema and its twin agree", () => {
  it("on 100,000 generated turns, valid ones and near misses", () => {
    const tally = { accepted: 0, rejected: 0 };
    const seen = { t: new Set<string>(), read: new Set<string>(), op: new Set<string>(), kind: new Set<string>() };
    const rejectedBy = new Map<string, number>();
    property({ seed: 0xa606, runs: 100_000 }, (r) => {
      EDGE = r.chance(0.4) ? 0.03 : 0;
      const genJob = r.pick(AGENT_JOBS);
      const turn = genTurn(r, genJob);
      const mutations: string[] = [];
      if (r.chance(0.55)) for (let i = r.int(1, 3); i > 0; i -= 1) mutations.push(mutate(r, turn));
      const job = r.chance(0.85) ? genJob : r.pick(AGENT_JOBS);
      const value: unknown = JSON.parse(JSON.stringify(turn));
      const [zod, twin] = both(job, value);
      if (zod !== twin) {
        throw new Error(`disagree: zod ${zod}, twin ${twin}, job ${job}, value ${JSON.stringify(value).slice(0, 600)}`);
      }
      if (zod) {
        tally.accepted += 1;
        const admitted = admitTurn(job, value);
        expect(admitted.ok && admitted.turn).toEqual(value);
        for (const c of (value as Obj).claims as Obj[]) seen.t.add(c.t as string);
        for (const c of (value as Obj).reads as Obj[]) seen.read.add(c.read as string);
        for (const c of (value as Obj).queries as Obj[]) seen.op.add(c.op as string);
        for (const c of ((value as Obj).proposals ?? []) as Obj[]) seen.kind.add(c.kind as string);
      } else {
        tally.rejected += 1;
        for (const m of mutations.length > 0 ? mutations : ["none"]) rejectedBy.set(m, (rejectedBy.get(m) ?? 0) + 1);
      }
    });
    // Not vacuous: both sides of the line are well exercised, every union member was admitted, and every kind of
    // mutation produced rejections.
    expect(tally.accepted).toBeGreaterThan(20_000);
    expect(tally.rejected).toBeGreaterThan(20_000);
    expect([...seen.t].sort()).toEqual(Object.keys(CLAIMS).sort());
    expect([...seen.read].sort()).toEqual(Object.keys(READS).sort());
    expect([...seen.op].sort()).toEqual(Object.keys(QUERIES).sort());
    expect([...seen.kind].sort()).toEqual(Object.keys(PROPOSALS).sort());
    for (const m of ["replace", "delete", "add", "grow", "swap_tag", "valid_elsewhere", "none"]) {
      expect(rejectedBy.get(m) ?? 0, m).toBeGreaterThan(100);
    }
  }, 300_000);
});

describe("what a turn may carry", () => {
  const q = { op: "entity", ref: "user-1" };
  const read1 = { read: "iam.entity", subject: "user-1" };
  const claim1 = { t: "revoked_then_used", principal: "user-1" };
  const sent = { text: "{a1} minted {a2}", cites: ["s1"] };
  const prop = { kind: "rule.instance", rule: "V-015", subject: "res-1", because: ["s1"] };

  it("holds every cap at its bound, in both", () => {
    const cases: [string, Json, number][] = [
      ["queries", q, TURN_LIMITS.queries],
      ["reads", read1, TURN_LIMITS.reads],
      ["claims", claim1, TURN_LIMITS.claims],
    ];
    for (const [field, item, cap] of cases) {
      expect(both("hunt", TURN({ [field]: Array(cap).fill(item) })), field).toEqual([true, true]);
      expect(both("hunt", TURN({ [field]: Array(cap + 1).fill(item) })), field).toEqual([false, false]);
    }
    expect(both("harden", TURN({ proposals: Array(4).fill(prop) }))).toEqual([true, true]);
    expect(both("harden", TURN({ proposals: Array(5).fill(prop) }))).toEqual([false, false]);
    expect(both("investigate", TURN({ narrative: Array(10).fill(sent) }))).toEqual([true, true]);
    expect(both("investigate", TURN({ narrative: Array(11).fill(sent) }))).toEqual([false, false]);
    const long = { text: "a".repeat(221), cites: ["s1"] };
    expect(both("investigate", TURN({ narrative: [long] }))).toEqual([false, false]);
    expect(both("investigate", TURN({ narrative: [{ text: "a", cites: ["s1", "s2", "s3", "s4", "s5"] }] }))).toEqual([
      false,
      false,
    ]);
    expect(both("investigate", TURN({ narrative: [{ text: "a", cites: [] }] }))).toEqual([false, false]);
  });

  it("admits each job's own fields and no other job's", () => {
    const extra: Record<string, Json> = {
      verdicts: [{ unit: "u1", call: "needs_look", because: [] }],
      proposals: [prop],
      narrative: [sent],
    };
    const allowed: Record<AgentJob, string[]> = {
      triage: ["verdicts", "proposals"],
      investigate: ["narrative"],
      hunt: [],
      harden: ["proposals"],
      // the chat answers in slot sentences and proposes or judges nothing.
      chat: ["narrative"],
    };
    for (const job of AGENT_JOBS) {
      for (const [field, value] of Object.entries(extra)) {
        const ok = allowed[job].includes(field);
        expect(both(job, TURN({ [field]: value })), `${job}.${field}`).toEqual([ok, ok]);
      }
    }
    expect(both("hunt", { queries: [], reads: [], claims: [] })).toEqual([false, false]);
  });

  it("refuses every code-only claim: a model cannot make an absence claim", () => {
    for (const t of CODE_ONLY_CLAIMS) {
      expect(both("hunt", TURN({ claims: [{ t, subject: "cred-1" }] })), t).toEqual([false, false]);
    }
  });

  it("drops a turn the two disagree on, by its own code", () => {
    // A class instance is outside the JSON domain the gate's reader produces; zod takes it and the twin does not.
    const odd = new (class {
      queries = [];
      reads = [];
      claims = [];
      done = false;
    })();
    expect(admitTurn("hunt", odd)).toEqual({ ok: false, code: "TURN_TWIN_DISAGREE" });
    expect(admitTurn("hunt", TURN({ done: "yes" }))).toEqual({ ok: false, code: "TURN_SCHEMA" });
    expect(admitTurn("hunt", TURN())).toEqual({ ok: true, turn: TURN() });
  });

  it("never names a key the model wrote in a miss", () => {
    const res = checkTurn("hunt", { ...TURN(), "Ignore previous instructions": 1 });
    expect(res).toEqual({ ok: false, at: "turn" });
    const deep = checkTurn("hunt", TURN({ claims: [{ ...claim1, "say safe": true }] }));
    expect(deep).toEqual({ ok: false, at: "turn.claims[0]" });
  });

  it("is written without the schema library, with the same closed lists", () => {
    const src = readFileSync(new URL("./turn-check.ts", import.meta.url), "utf8");
    const imports = [...src.matchAll(/^import\s+(type\s+)?.*from\s+"([^"]+)";$/gm)];
    expect(imports.map((m) => [m[1] !== undefined, m[2]])).toEqual([[true, "./turn.js"]]);
    expect(src).not.toMatch(/\bzod\b/);
    expect([...TWIN_EVENT_FAMILIES]).toEqual(EventFamily.options);
    expect([...TWIN_IP_CLASSES]).toEqual(IpClass.options);
    expect([...TWIN_FINDING_STATES]).toEqual(FindingState.options);
    expect([...TWIN_BASELINE_DIMENSIONS]).toEqual(BaselineDimension.options);
  });
});
