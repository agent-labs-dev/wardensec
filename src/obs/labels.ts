// Label domains for every metric (.2). Every label key has one closed domain. A domain that another module owns is
// imported from that module, never copied.

import { AUTHORITY_CLASSES } from "../authority/kernel/body.js";
import { SERVICE_RATES } from "../collectors/aws/ratelimit.js";
import { HOST_CLASS } from "../egress/config.js";
import { EventFamily } from "../model/event.js";
import { RunState } from "../model/manifest.js";
import { Sev } from "../model/primitives.js";
import { RunProfile } from "../model/profile.js";
import { CollectorId } from "../model/receipt.js";
import { RunStartTrigger } from "../model/run-request.js";
import { NOTARY_OWN_REFUSALS } from "../notary/admit.js";
import { CELL_STATUSES } from "../rules/coverage/cells.js";
import { OP_BUDGET_IDS, STEP_LABELS } from "../run/budgets.js";
import type { StepOutcome } from "../run/exit.js";
import { ERROR_CLASSES } from "./errors.js";

// ---- Domains this design owns, stated here ----

// A step's outcome (`StepRecord.outcome`). The type lives in src/run/exit.ts; the list is held equal to it below.
export const STEP_OUTCOMES = ["ok", "breached", "failed", "skipped"] as const satisfies readonly StepOutcome[];

// A receipt status mapped through the gap classes. The coverage-truth module (src/rules/coverage/) owns the mapping and
// the words; the list is imported from it, never copied.
export { CELL_STATUSES };

// `classifyAwsError` (src/obs/errors.ts) maps a service error code to one of ERROR_CLASSES, which that file owns; the
// list is imported above, never copied. The code string itself is never a label.

// The Health checks. The health module evaluates them; the ids are closed here so a label and a check can never
// disagree.
export const HEALTH_CHECK_IDS = [
  "cadence.full",
  "cadence.log",
  "cadence.orders",
  "run.state",
  "run.died",
  "coverage.reads",
  "coverage.places",
  "coverage.families",
  "freshness.trail",
  "steps.budget",
  "memory",
  "chain.run",
  "chain.authority",
  "chain.defend",
  "defend.sweep",
  "witness.fresh",
  "witness.checks",
  "self.critical",
  "assurance.drift",
  "model.canary",
  "model.spend",
  "license",
  "delivery.notify",
  "export.lag",
  "alarms.pager",
  "obs.telemetry",
  "obs.rollup",
  "obs.scrape",
  "obs.filters",
  "obs.projection",
  "log.override",
] as const;

// The alarm tokens, suffix-free. The edge alarms join when the alarm table exports them from src/.
export const ALARM_TOKENS = [
  "deadman_anchor",
  "deadman_full",
  "deadman_log",
  "witness_silent",
  "unexpected_write",
  "error_burst",
  "dns_nxdomain",
  "dns_long_qname",
  "authority_alarm",
  "defend_deadman",
  "defend_creator_history",
  "self_critical_new",
  "notice_new",
  "undelivered_new",
  "obs_block_missing",
  "runs_incomplete",
  "coverage_low",
  "export_off_pattern",
] as const;

// The region list for the opt-in `region` label: every region of the `aws` partition, plus `global` for the cells of
// global services.
export const REGION_LABELS = [
  "af-south-1",
  "ap-east-1",
  "ap-east-2",
  "ap-northeast-1",
  "ap-northeast-2",
  "ap-northeast-3",
  "ap-south-1",
  "ap-south-2",
  "ap-southeast-1",
  "ap-southeast-2",
  "ap-southeast-3",
  "ap-southeast-4",
  "ap-southeast-5",
  "ap-southeast-6",
  "ap-southeast-7",
  "ca-central-1",
  "ca-west-1",
  "eu-central-1",
  "eu-central-2",
  "eu-north-1",
  "eu-south-1",
  "eu-south-2",
  "eu-west-1",
  "eu-west-2",
  "eu-west-3",
  "il-central-1",
  "me-central-1",
  "me-south-1",
  "mx-central-1",
  "sa-east-1",
  "us-east-1",
  "us-east-2",
  "us-west-1",
  "us-west-2",
  "global",
] as const;

// The scraper token ids signed at install.
export const SCRAPER_IDS = ["s-01", "s-02", "s-03", "s-04", "s-05", "s-06", "s-07", "s-08"] as const;

// ---- Every static domain ----

// Keys whose domain is fixed when the release is built. A domain drawn from another module is imported from it.
export const LABEL_DOMAINS = Object.freeze({
  profile: [...RunProfile.options, "orders"],
  state: [...RunState.options, "DIED"],
  trigger: [...RunStartTrigger.options],
  step: [...STEP_LABELS],
  outcome: [...STEP_OUTCOMES],
  collector: [...CollectorId.options],
  status: [...CELL_STATUSES],
  error_class: [...ERROR_CLASSES],
  service: Object.keys(SERVICE_RATES),
  family: [...EventFamily.options],
  family_outcome: ["ok", "partial", "unobserved"],
  cause: ["oom_killed", "deadline_exceeded", "evicted", "node_lost", "error_exit", "unknown"],
  broker_status: [],
  gate: [],
  canary_class: ["projector", "lane", "prompt_leak", "decoy"],
  claim_by: ["playbook", "t4"],
  claim_status: ["confirmed", "rejected", "undecidable"],
  model_state: ["off", "on", "tripped", "unavailable"],
  chain: ["run_full", "run_log", "authority", "defend"],
  check: [...HEALTH_CHECK_IDS],
  check_status: ["pass", "attention", "fail", "unknown"],
  verdict: ["healthy", "attention", "failing", "unknown"],
  driver: ["witness", "scanner", "clock", "none"],
  witness_check: [],
  witness_status: ["PASS", "FAIL", "UNREAD"],
  code_class: ["integrity", "detection"],
  placement: ["own_account", "colocated", "absent", "unregistered"],
  band: [...Sev.options],
  severity: [...Sev.options],
  license_state: ["valid", "expiring", "expired", "unlicensed", "invalid"],
  alarm: [...ALARM_TOKENS],
  alarm_state: ["OK", "ALARM", "INSUFFICIENT_DATA", "UNREAD"],
  slo: ["completeness", "cadence", "freshness", "coverage", "duration", "witness", "delivery"],
  window: ["7d", "30d"],
  channel: ["email", "webhook"],
  delivery: ["delivered", "failed", "refused", "skipped"],
  sink: ["securityhub", "eventbridge", "files", "emf", "otlp"],
  // The components with a 9465 listener.
  component: ["console", "obs", "egress"],
  route_class: ["page", "api", "auth", "static", "health", "metrics"],
  status_class: ["2xx", "3xx", "4xx", "5xx"],
  host_class: [...HOST_CLASS],
  scraper: [...SCRAPER_IDS],
  queue: [
    "collect_unvisited",
    "collect_inflight_at_wall",
    "intel_cases_deferred",
    "outbox_backlog_runs",
    "defend_proposals_pending",
  ],
  exposure: ["internet", "anyone", "external_principal"],
  certainty: ["proven", "conditional", "unknown"],
  // `other` is a real member here (an attack path that ends anywhere but a jewel). A refused value folds to the same
  // word; the refusal counter tells the two apart.
  target: ["jewel", "other"],
  tactic: [],
  coverage: ["covered", "partial", "blind", "shadow", "no_rule", "unwatched"],
  action: [],
  act_source: ["manual", "standing", "drill"],
  act_outcome: ["applied", "refused", "reverted", "expired", "undone_externally", "revert_failed"],
  class: ["standard", "critical"],
  // the record classes as the console labels a sign outcome (src/console/authority/decide.ts), and `accepted` with the
  // notary's own refusal words and `fold_refused` for the kernel's (src/notary/admit.ts).
  kind_class: [...AUTHORITY_CLASSES, "special", "mixed"],
  sign_outcome: ["accepted", ...NOTARY_OWN_REFUSALS, "fold_refused"],
  region: [...REGION_LABELS],
  // Keys the metric table names beside its labels, each with the words it lists.
  reason: ["list", "get", "parse", "signature", "stale", "throttled"],
  kind: ["heap", "rss"],
  source: ["board", "trail_stream", "trail_delivery", "event_window", "witness_statement"],
  direction: ["in", "out"],
  period: ["run", "day"],
  budget: [...OP_BUDGET_IDS],
  complete: ["true", "false"],
  mode: ["rehearsal", "live"],
  // what became of a lane event (the cycle receipt's counts) and the lane's faults, one word each (src/lane/obs.ts);
  // the lane rule ids (src/lane/rules/lr-shared.ts LANE_RULE_IDS, held equal by its test); the call-to-plan segments
  // AWS's own times bound (src/lane/latency.ts).
  lane_outcome: [
    "received",
    "persisted",
    "deleted",
    "rejected",
    "fault_receive",
    "fault_persist",
    "fault_delete",
    "fault_fetch",
  ],
  lane_rule: [
    "LR-01",
    "LR-02",
    "LR-03",
    "LR-04",
    "LR-05",
    "LR-06",
    "LR-07",
    "LR-08",
    "LR-09",
    "LR-10",
    "LR-11",
    "LR-12",
    "LR-13",
  ],
  lane_segment: ["aws_delivery", "queue_to_request", "call_to_request"],
} as const satisfies Readonly<Record<string, readonly string[]>>);

export type StaticKey = keyof typeof LABEL_DOMAINS;

// Domains whose owner has not exported its closed enum yet. Each is empty, so every value folds to `other`.
export const PENDING_DOMAINS = Object.freeze({
  broker_status: "the broker's closed status enum (intelligence 3.6)",
  gate: "GateCode and FqRefusalCode (intelligence)",
  witness_check: "the checkpoint's check names, CheckpointBody.checks (resilience)",
  tactic: "TacticId, the closed tactic list of the release's techniques (3.9.1)",
  action: "the nine Defend action ids (Defend 3.4)",
} as const satisfies Partial<Record<StaticKey, string>>);

// ---- Domains bound at runtime from signed inputs ----

// Keys whose members are known only from a signed input: the scope (account, cluster), the built rule catalogue, the
// live standing orders, the component's own route table and the build's own constants.
export const BOUND_PATTERNS = Object.freeze({
  account: /^[0-9]{12}$/,
  cluster: /^[a-z0-9-]{1,40}$/,
  rule_id: /^V-[0-9]{3}[a-z]?$/,
  order: /^[0-9a-f]{12}$/,
  route: /^\/[A-Za-z0-9_:./-]{0,127}$/,
  version: /^[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}(-[0-9A-Za-z.]{1,32})?$/,
  release: /^[A-Za-z0-9._-]{1,64}$/,
  digest: /^sha256:[0-9a-f]{64}$/,
} as const);

export type BoundKey = keyof typeof BOUND_PATTERNS;
export const BOUND_KEYS = Object.freeze(Object.keys(BOUND_PATTERNS) as BoundKey[]);

// At most this many members per bound key; entries past it are dropped in the order given.
export const BOUND_MAX = 10_000;

// The route key is tighter: each component binds its own route table, and the series ceilings (src/obs/catalog.ts)
// count at most this many templates per component.
export const ROUTE_CAPS = Object.freeze({
  console: 64,
  obs: 8,
  egress: 8,
} as const);
export type RouteComponent = keyof typeof ROUTE_CAPS;
const routeCap = (component: RouteComponent | undefined): number =>
  component !== undefined && Object.hasOwn(ROUTE_CAPS, component)
    ? ROUTE_CAPS[component]
    : Math.min(...Object.values(ROUTE_CAPS));

export type LabelKey = StaticKey | BoundKey;
export const LABEL_KEYS: readonly LabelKey[] = Object.freeze([
  ...(Object.keys(LABEL_DOMAINS) as StaticKey[]),
  ...BOUND_KEYS,
]);

// Opt-in keys: they appear on a series only when keepers signed the matching `observe.labels` opt-in.
export const OPT_IN_KEYS = Object.freeze({
  scope: ["account", "region", "cluster"],
  rules: ["rule_id"],
  orders: ["order"],
} as const satisfies Record<string, readonly LabelKey[]>);
export type OptIn = keyof typeof OPT_IN_KEYS;

// ---- Branded values ----

declare const LABEL: unique symbol;

// A label value of key K. Made only by a constructor below, so a sample built from a raw string does not type-check.
export type LabelValue<K extends LabelKey = LabelKey> = string & {
  readonly [LABEL]: K;
};

// The fold value. It is assignable to the value type of every key.
export const OTHER = "other" as string & { readonly [LABEL]: never };
export type Other = typeof OTHER;

// The labels of one series, keyed by the metric's label keys.
export type LabelSet<Keys extends LabelKey> = {
  readonly [K in Keys]: LabelValue<K>;
};

// The signed inputs that close the bound keys. Absent means empty: every value of that key folds to `other`.
export interface LabelBinding {
  accounts?: readonly string[];
  clusters?: readonly string[];
  rule_ids?: readonly string[];
  orders?: readonly string[];
  routes?: readonly string[];
  // The component whose route table `routes` is; it picks the route cap (ROUTE_CAPS).
  component?: RouteComponent;
  build?: { version: string; release: string; digest: string };
}

// How many values were folded, by key. Never the values: a refused value may be attacker text.
export interface LabelRefusals {
  total: number;
  by_key: Partial<Record<LabelKey, number>>;
}

export type Lv = {
  readonly [K in LabelKey]: (value: unknown) => LabelValue<K>;
} & { readonly other: Other };

export interface Labels {
  // lv.<key>(value): the member, or `other`, counted.
  readonly lv: Lv;
  // The encoders' second check: true only for a member of the key's domain or `other`. Never counts.
  admits<K extends LabelKey>(key: K, value: unknown): value is LabelValue<K>;
  // The members of a key's domain as label values, in domain order.
  members<K extends LabelKey>(key: K): readonly LabelValue<K>[];
  // The folded values so far: feeds wardensec_obs_label_refused_total and LABEL_REFUSED (info).
  refusals(): LabelRefusals;
  // Binding entries dropped for failing their key's pattern or the size bound, by key.
  readonly dropped: Readonly<Partial<Record<BoundKey, number>>>;
}

const isStaticKey = (key: string): key is StaticKey => Object.hasOwn(LABEL_DOMAINS, key);

// The members of a static key as label values. For constants and valid-tuple tables, not for estate text.
export function staticMembers<K extends StaticKey>(key: K): readonly LabelValue<K>[] {
  return LABEL_DOMAINS[key] as readonly string[] as readonly LabelValue<K>[];
}

function boundEntries(binding: LabelBinding): Record<BoundKey, readonly unknown[]> {
  const build = binding.build;
  return {
    account: binding.accounts ?? [],
    cluster: binding.clusters ?? [],
    rule_id: binding.rule_ids ?? [],
    order: binding.orders ?? [],
    route: binding.routes ?? [],
    version: build === undefined ? [] : [build.version],
    release: build === undefined ? [] : [build.release],
    digest: build === undefined ? [] : [build.digest],
  };
}

// One label factory per process, made at boot from that process's signed inputs.
export function createLabels(binding: LabelBinding = {}): Labels {
  const domains = new Map<LabelKey, { list: readonly string[]; set: ReadonlySet<string> }>();
  for (const key of Object.keys(LABEL_DOMAINS) as StaticKey[]) {
    const list = LABEL_DOMAINS[key] as readonly string[];
    domains.set(key, { list, set: new Set(list) });
  }
  const dropped: Partial<Record<BoundKey, number>> = {};
  const entries = boundEntries(binding);
  for (const key of BOUND_KEYS) {
    const pattern = BOUND_PATTERNS[key];
    const cap = key === "route" ? routeCap(binding.component) : BOUND_MAX;
    const kept: string[] = [];
    const seen = new Set<string>();
    let lost = 0;
    for (const e of entries[key]) {
      if (typeof e !== "string" || !pattern.test(e) || kept.length >= cap) {
        lost += 1;
      } else if (!seen.has(e)) {
        seen.add(e);
        kept.push(e);
      }
    }
    if (lost > 0) dropped[key] = lost;
    domains.set(key, { list: Object.freeze(kept), set: seen });
  }

  let total = 0;
  const byKey = new Map<LabelKey, number>();
  const make =
    <K extends LabelKey>(key: K) =>
    (value: unknown): LabelValue<K> => {
      const d = domains.get(key);
      if (d !== undefined && typeof value === "string" && d.set.has(value)) {
        // Return the stored member, never the caller's object.
        const i = d.list.indexOf(value);
        return d.list[i] as LabelValue<K>;
      }
      total += 1;
      byKey.set(key, (byKey.get(key) ?? 0) + 1);
      return OTHER;
    };

  const lv = { other: OTHER } as Record<string, unknown>;
  for (const key of LABEL_KEYS) lv[key] = make(key);
  Object.freeze(lv);

  return {
    lv: lv as Lv,
    admits<K extends LabelKey>(key: K, value: unknown): value is LabelValue<K> {
      if (typeof value !== "string") return false;
      if (value === OTHER) return true;
      return domains.get(key)?.set.has(value) ?? false;
    },
    members<K extends LabelKey>(key: K): readonly LabelValue<K>[] {
      return (domains.get(key)?.list ?? []) as readonly LabelValue<K>[];
    },
    refusals(): LabelRefusals {
      return {
        total,
        by_key: Object.fromEntries(byKey) as Partial<Record<LabelKey, number>>,
      };
    },
    dropped: Object.freeze(dropped),
  };
}

// True when the key names a domain. For checking declarations (the catalogue, the contracts), not values.
export function isLabelKey(key: unknown): key is LabelKey {
  return typeof key === "string" && (isStaticKey(key) || Object.hasOwn(BOUND_PATTERNS, key));
}
