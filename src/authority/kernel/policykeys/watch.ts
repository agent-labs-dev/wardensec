// The watch area: what Warden watches, which sensors it reads, when it runs and how much each run may read. Every
// row is read at use by the scanner or the tick; none writes AWS.
//
// Scope narrows where the scanner reads it and deletes nothing: narrowing is quiet, widening accounts or clusters is
// access (a new account's or cluster's data reaches the agents), widening regions is loud. A scope row refuses leaving
// out the hub account or Warden's own cluster, `only` with nothing in it, and narrowing away a place where Defend
// holds are live. A raise of anything priced takes the cost and load rule (policykeys/cost.ts).
//
// This file imports only sibling kernel files.

import { parseUtcSeconds } from "../clock.js";
import type { Json } from "../strictjson.js";
import { costRule } from "./cost.js";
import {
  always,
  arr,
  bool,
  cls,
  int,
  obj,
  oneOf,
  type PolicyContext,
  type PolicyRowSpec,
  quietBounded,
  type RowRefusal,
  type RowVerdict,
  refuse,
  stricter,
  type Transition,
  text,
} from "./row.js";

const ACCOUNT_ID = text(/^[0-9]{12}$/, 12);
const REGION = text(/^[a-z]{2}(?:-[a-z]+)+-[0-9]$/, 32);
const CLUSTER_ARN = text(
  /^arn:aws(?:-[a-z]+)*:eks:[a-z]{2}(?:-[a-z]+)+-[0-9]:[0-9]{12}:cluster\/[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/,
  256,
);
// A Kubernetes API group: lower-case DNS labels, at least two.
const API_GROUP = text(/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/, 253);

const DAY_S = 86_400;
const PAUSE_MAX_S = 7 * DAY_S;

// ---------------------------------------------------------------------------------------------------------------
// Scope

type Mode = "all" | "only" | "except";
interface Scope {
  readonly mode: Mode;
  readonly items: readonly string[];
}

function scopeCheck(field: string, item: (v: unknown) => boolean, max: number, modes: readonly Mode[]) {
  const shape = obj({ mode: oneOf(...modes), [field]: arr(item, max) });
  return (v: unknown): boolean => {
    if (!shape(v)) return false;
    const o = v as Readonly<Record<string, unknown>>;
    // `all` names nothing; `only` with nothing in it is admitted here so the row can refuse it by its word.
    return o.mode !== "all" || (o[field] as readonly unknown[]).length === 0;
  };
}

function scopeOf(v: Json, field: string): Scope {
  const o = v as Readonly<Record<string, Json>>;
  return { mode: o.mode as Mode, items: o[field] as readonly string[] };
}

/** Whether `a` watches everything `b` watches. */
function covers(a: Scope, b: Scope): boolean {
  const ex = (s: Scope): readonly string[] => (s.mode === "all" ? [] : s.items);
  if (a.mode !== "only") {
    if (b.mode !== "only") return ex(a).every((x) => ex(b).includes(x));
    return b.items.every((x) => !ex(a).includes(x));
  }
  return b.mode === "only" && b.items.every((x) => a.items.includes(x));
}

function watches(s: Scope, x: string): boolean {
  return s.mode === "only" ? s.items.includes(x) : !s.items.includes(x);
}

/** Widening takes `widen`; narrowing is quiet; a change that does both is two changes. */
function scopeClassify(field: string, widen: "loud" | "access") {
  return (t: Transition): RowVerdict => {
    const before = scopeOf(t.before, field);
    const after = scopeOf(t.after, field);
    if (after.mode === "only" && after.items.length === 0) return refuse("scope_empty");
    const wider = covers(after, before);
    const narrower = covers(before, after);
    if (wider && !narrower) return cls(widen);
    if (narrower && !wider) return quietBounded();
    return refuse("split_change");
  };
}

/** Self-exclusion and live holds, fail closed on any fact the change needs and the context lacks. */
type Boundary = "accounts" | "regions" | "clusters";
function scopeAdmit(field: Boundary) {
  return (t: Transition, { scope: f }: PolicyContext): RowRefusal | null => {
    const after = scopeOf(t.after, field);
    if (after.mode === "all") return null;
    if (!f) return "scope_self_excluded";
    const own = f.own_cluster_arn;
    if (field === "regions") {
      const home = f.home_region ?? own?.split(":")[3];
      return !home || !watches(after, home) ? "scope_self_excluded" : null;
    }
    const self = field === "accounts" ? f.hub_account_id : own;
    if (!(field === "clusters" && f.on_ecs && !own) && (!self || !watches(after, self))) return "scope_self_excluded";
    const before = scopeOf(t.before, field);
    if (covers(after, before)) return null;
    const holds = field === "accounts" ? f.held_accounts : f.held_clusters;
    return !holds || holds.some((h) => watches(before, h) && !watches(after, h)) ? "scope_holds_live" : null;
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Numbers

/** Lower quiet; raise loud, within the cost and load rule. */
function raiseCosts(key: string) {
  return (t: Transition): RowVerdict =>
    (t.after as number) < (t.before as number)
      ? quietBounded()
      : stricter(cls("loud"), costRule(key, t.before, t.after));
}

/** Smaller is more (a shorter interval or gap runs more often): smaller loud within the cost rule, larger quiet. */
function shorterCosts(key: string) {
  return (t: Transition): RowVerdict =>
    (t.after as number) > (t.before as number)
      ? quietBounded()
      : stricter(cls("loud"), costRule(key, t.before, t.after));
}

// ---------------------------------------------------------------------------------------------------------------
// The flow-log sensor

const FLOWLOGS = obj({ on: bool, regions: arr(REGION, 64), max_gb_per_run: int(1, 500) });

function flowlogsClassify(t: Transition): RowVerdict {
  const b = t.before as Readonly<Record<string, Json>>;
  const a = t.after as Readonly<Record<string, Json>>;
  let louder = false;
  let quieter = false;
  if (a.on === true && b.on !== true) louder = true;
  if (a.on !== true && b.on === true) quieter = true;
  const ra = a.regions as readonly string[];
  const rb = b.regions as readonly string[];
  // An empty selection means every configured source.
  if (a.on && b.on) {
    if (rb.length && (!ra.length || ra.some((r) => !rb.includes(r)))) louder = true;
    if (ra.length && (!rb.length || rb.some((r) => !ra.includes(r)))) quieter = true;
  }
  if ((a.max_gb_per_run as number) > (b.max_gb_per_run as number)) louder = true;
  if ((a.max_gb_per_run as number) < (b.max_gb_per_run as number)) quieter = true;
  if (louder && quieter) return refuse("split_change");
  if (quieter) return quietBounded();
  return stricter(cls("loud"), costRule("sensors.flowlogs", t.before, t.after));
}

// ---------------------------------------------------------------------------------------------------------------
// Pause

const PAUSE = (v: unknown): boolean =>
  v === null || obj({ until: (u) => typeof u === "string" && parseUtcSeconds(u) !== null })(v);

function untilMs(v: Json): number | null {
  if (v === null) return null;
  // parseUtcSeconds reads whole seconds and returns epoch milliseconds.
  return parseUtcSeconds((v as Readonly<Record<string, Json>>).until as string);
}

// Resuming, or ending a pause sooner, is loud; pausing, or pausing longer, is quiet and expires within 7 days.
function pauseClassify(t: Transition): RowVerdict {
  const a = untilMs(t.after);
  const b = untilMs(t.before);
  if (a === null || (b !== null && a < b)) return cls("loud");
  return quietBounded(PAUSE_MAX_S);
}

// A pause ends after the record and at most 7 days after it.
function pauseAdmit(t: Transition, ctx: PolicyContext): RowRefusal | null {
  const a = untilMs(t.after);
  if (a === null) return null;
  if (ctx.at_ms === undefined) return "row_out_of_bounds";
  const at = ctx.at_ms as number;
  return a > at && a - at <= PAUSE_MAX_S * 1000 ? null : "row_out_of_bounds";
}

// ---------------------------------------------------------------------------------------------------------------

// How each row takes effect. The scope rows and the flow-log sensor derive stack and cluster parameters, so they apply
// through the install gate. The schedule and the pause are read at the 5-minute tick. The scan's limits are read by
// the scheduled run from its fold (collectors/budget.ts): the area's own reader, so those rows name none.
type Applies = Pick<PolicyRowSpec, "reader" | "applies">;
const GATE: Applies = { applies: "gate" };
const TICK: Applies = { reader: "tick" };

function value(
  key: string,
  check: (v: unknown) => boolean,
  classify: (t: Transition) => RowVerdict,
  how: Applies = {},
): PolicyRowSpec {
  return { key, shape: "value", check, classify, ...how };
}

function boundary(field: Boundary, item: PolicyRowSpec["check"], max: number): PolicyRowSpec {
  const check = scopeCheck(field, item, max, field === "regions" ? ["all", "only"] : ["all", "only", "except"]);
  const classify = scopeClassify(field, field === "regions" ? "loud" : "access");
  return { ...value(`scope.${field}`, check, classify, GATE), admit: scopeAdmit(field) };
}

export const WATCH_ROWS: readonly PolicyRowSpec[] = [
  boundary("accounts", ACCOUNT_ID, 1000),
  boundary("regions", REGION, 64),
  boundary("clusters", CLUSTER_ARN, 200),
  // Custom resources can carry secrets that reach the agents: adding a group is access, removing one quiet.
  {
    key: "kubernetes.crd_groups",
    shape: "list",
    check: API_GROUP,
    max_items: 64,
    classify: (t) => (t.op === "add" ? cls("access") : quietBounded()),
  },
  value("sensors.flowlogs", FLOWLOGS, flowlogsClassify, GATE),
  value("sensors.eks_audit_gb_per_run", int(1, 200), raiseCosts("sensors.eks_audit_gb_per_run")),
  value("scan.interval_seconds", int(3600, 86_400), shorterCosts("scan.interval_seconds"), TICK),
  // When, not whether: the day of a change runs at the earlier of the two times (read at use), so either way is loud.
  value("scan.anchor_utc", text(/^(?:[01][0-9]|2[0-3]):[0-5][0-9]$/, 5), always("loud"), TICK),
  value("scan.manual_min_gap_seconds", int(600, 86_400), shorterCosts("scan.manual_min_gap_seconds"), TICK),
  value("scan.manual_max_per_day", int(1, 24), raiseCosts("scan.manual_max_per_day"), TICK),
  { key: "scan.paused", shape: "value", check: PAUSE, classify: pauseClassify, admit: pauseAdmit, ...TICK },
  value("budget.api_calls_per_account", int(5000, 200_000), raiseCosts("budget.api_calls_per_account")),
  value("budget.region_concurrency", int(1, 16), raiseCosts("budget.region_concurrency")),
  value("budget.bytes_per_collector", int(16, 1024), raiseCosts("budget.bytes_per_collector")),
  value("budget.insights_gb_per_run", int(1, 200), raiseCosts("budget.insights_gb_per_run")),
];
