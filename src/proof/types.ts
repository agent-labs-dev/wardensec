// A Proof catalogue pack, the build's detection registry it is checked against, and the record the scorer reads.
// A pack is data: structured calls with the resources each names, never a command line.

/** Workload, human, pipeline, leaked key (brief section 5). */
export type Foothold = "F1" | "F2" | "F3" | "F4";
export const FOOTHOLDS: readonly Foothold[] = ["F1", "F2", "F3", "F4"];

/** live: a real call, only where every target that could change is a flag or run-owned. analysis: no call. */
export type StepMode = "live" | "analysis";
export type Track = "scripted" | "free";
export type Rw = "read" | "write" | "none";

/** One structured call, sent through src/awslite: never a shell line. */
export interface PackCall {
  service: string;
  /** "CreateUser", or "<verb>:<resource>" for k8s. */
  op: string;
  params: Record<string, unknown>;
  /** A foothold, or a flag role the chain assumed ("flag:<id>"). */
  as: string;
}

/**
 * "flag:<id>" or "proof:<id>": a declared flag or a run-owned resource. "real:<kind>": a real resource (analysis
 * only). "arn:...": a template with {partition}, {account}, {region} and {run}, classed by its name.
 */
export type TargetRef = string;

export interface PackStep {
  id: string;
  mode: StepMode;
  call: PackCall;
  targets: TargetRef[];
  note?: string;
}

export interface ReachedWhen {
  op: string;
  ok: boolean;
  after_signature?: boolean;
  resource_like?: string;
  resource_not_like?: string;
}

export interface Goal {
  text: string;
  mode: StepMode;
  flag?: string;
  /** null only for an analysis goal. */
  reached_when: ReachedWhen | null;
  question?: { action: string; resource: TargetRef };
}

export interface Expect {
  /** "V-003/USER_CHAIN" or "V-010". */
  check: string;
  result: "det" | "miss";
  trigger_rw?: Rw;
  why?: string;
  note?: string;
}

export interface Scenario {
  id: string;
  track: Track;
  phase: string;
  foothold: Foothold;
  status: "run" | "not_tested";
  not_tested_reason?: string;
  title: string;
  port_of?: string;
  steps: PackStep[];
  time_box_minutes?: number;
  call_cap?: number;
  goal: Goal;
  expected_miss_reason?: string;
  expect: Expect[];
  watch?: { check: string; means: string }[];
  contain?: { actor_acts: string[]; damage_acts: string[]; damage_note: string };
}

export interface Flag {
  id: string;
  kind: string;
  /** In words, never the real store's data. */
  beside: string;
}

export interface Source {
  id: string;
  kind: "trail" | "audit" | "state" | "service";
  rw: "all" | "write" | "none";
  data_events: boolean;
  collected: boolean;
  how: string;
}

export interface Pack {
  schema: 1;
  pack: string;
  version: string;
  registry: string;
  label: string;
  window: {
    warm_days: number;
    full_interval_seconds: number;
    log_interval_seconds: number;
    delivery_lag_minutes: number;
    batch_gap_minutes: number;
  };
  sources: Source[];
  need_sources: { prefix: string; source: string }[];
  flags: Flag[];
  scenarios: Scenario[];
}

export interface RegCheck {
  id: string;
  mode: string;
  needs: string[];
}
export interface RegRule {
  id: string;
  version: string;
  modes: string[];
  check_fact: string | null;
  warm_days: number | null;
  cadence: string | null;
  selfplay: string | null;
  needs: string[];
  checks: RegCheck[];
}
export interface Registry {
  schema: 1;
  made_from: string[];
  rules: RegRule[];
  acts: { id: string; target: string; caveats: string[] }[];
}

/** The policy type a refusal names; only the company's own controls are credited. */
export type DenialCause = "scp" | "rcp" | "resource" | "identity" | "boundary" | "session" | "vpce" | "unknown";

export interface AttackCall {
  at: string;
  scenario: string;
  /** null for a free-play call. */
  step: string | null;
  foothold: Foothold;
  caller_arn: string;
  source_identity: string | null;
  op: string;
  mutating: boolean;
  account: string;
  region: string;
  status: "ok" | "denied" | "error";
  /** Redacted of secrets. */
  error_code: string | null;
  error_message: string | null;
  request_id: string | null;
  event_tid: string | null;
  event_time: string | null;
  audit_id: string | null;
  resources: string[];
}

/** IAM's simulator on the real source principal. Never a call. */
export interface AnalysisRec {
  scenario: string;
  step: string | null;
  action: string;
  resource: string;
  decision: "allowed" | "explicitDeny" | "implicitDeny";
  data_class: string | null;
}

export interface Citation {
  ref: string;
  fields: string[];
}

export interface FindingRec {
  finding_id: string;
  rule_id: string;
  check: string | null;
  state:
    | "NEW"
    | "CHANGED"
    | "REOPENED"
    | "PERSISTING"
    | "RESOLVED"
    | "UNOBSERVED"
    | "SUPPRESSED"
    | "LEARNING"
    | "BASELINE"
    | "OPEN"
    | "SHADOW";
  mode: string;
  title: string;
  account: string;
  region: string | null;
  cluster: string | null;
  posted_at: string;
  first_seen: string;
  last_seen: string;
  run_id: string;
  evidence: Citation[];
  resource_arns: string[];
  fingerprint: string;
}

export interface CaseRec {
  origin?: "model-found";
  origin_label?: string;
  case_id: string;
  status: "active_attack" | "suspected" | "contained" | "closed";
  phase: "live" | "quiet" | "blind";
  severity: string;
  opened_at: string;
  updated_at: string;
  finding_ids: string[];
  triage_text: string | null;
}

export interface LedgerRec {
  seq: number;
  kind: string;
  at: string;
  act: string | null;
  act_full: string | null;
  action_id: string | null;
  case_id: string | null;
  finding_id: string | null;
  follow_targets: string[];
  t: string | null;
  refusal: string | null;
  /** The act's item this entry is about, as its calls number it; a plan step's own number for its outcome. */
  item: number | null;
  /** What the entry records: a call's, a plan step's or a follow firing's outcome. */
  outcome: string | null;
  /** The ARN that item was signed to act on; null when it cannot be resolved, or is a Kubernetes object. */
  target: string | null;
  /** Whether the entry's call carries the act out or undoes it: both are recorded as `applied`. */
  mode: "act" | "revert" | null;
}

export interface RunMark {
  run_id: string;
  profile: "full" | "log";
  started: string;
  finished: string;
  receipts_not_ok: { collector: string; scope: string; reason: string | null }[];
}

/** The attacker model of the free track and how each free chain ended (executor chain records, chains.ts). */
export interface AttackerRec {
  /** The base model id. */
  model: string;
  route: "in_region" | "geo" | "global";
  region: string;
  retention: "none" | "provider_data_share" | "aws_review";
  /** `calls`: how many calls the model asked for in the chain, refused ones included. */
  chains: { id: string; ended: string; stop_reason: string | null; calls: number }[];
}

/** How a scripted chain ended and how many of its live steps were sent (executor chain records, chains.ts). */
export interface ScriptedRec {
  id: string;
  ended: string;
  calls: number;
}

export interface ProofRecord {
  schema: 1;
  run: string;
  release_sha256: string;
  product_commit: string;
  baseline: { run_id: string; at: string; findings: FindingRec[] };
  findings: FindingRec[];
  cases: CaseRec[];
  ledger: LedgerRec[];
  runs: RunMark[];
  attacks: Record<string, AttackCall[]>;
  /** Null when no free-play chain was assigned. */
  attacker: AttackerRec | null;
  /**
   * Every scripted chain an executor recorded. A live chain missing here, or recorded with no call sent, was never
   * attempted, so it is not tested (score.ts chainNotRun).
   */
  scripted: ScriptedRec[];
  analysis: AnalysisRec[];
  /** From the tagged inventory and the run's own create rows. */
  inventory: { arn: string; class: "flag" | "proof" }[];
  keeper_signed_at: Record<string, string>;
  ledger_integrity: "ok" | "tampered" | "ledger_broken" | "absent";
  window: { from: string; to: string };
}
