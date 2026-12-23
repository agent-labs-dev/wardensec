import type { DecisionView, FoldState } from "../../../authority/kernel/fold.js";
import { POLICY_DEFAULTS, type PolicyRow } from "../../../authority/kernel/policykeys.js";
import type { Json } from "../../../authority/kernel/strictjson.js";
import readersFile from "../../data/readers.json" with { type: "json" };

// What one Settings row may say, worked out from the fold and nothing else.

/** The seven sections, in page order. */
export const SECTIONS = Object.freeze([
  "watching",
  "agents",
  "defend",
  "people",
  "alerts",
  "exceptions",
  "licence",
] as const);
export type SectionId = (typeof SECTIONS)[number];

const AREA_SECTION: Readonly<Record<PolicyRow["area"], SectionId>> = {
  watch: "watching",
  detection: "watching",
  assets: "watching",
  intel: "agents",
  defend: "defend",
  assurance: "people",
  notify: "alerts",
  observe: "alerts",
  export: "alerts",
};
// Lists that let something through are exceptions wherever their area file keeps them (5.2, 6.
const EXCEPTION_KEYS: ReadonlySet<string> = new Set([
  "assets.public_by_design",
  "network.org_egress_cidrs",
  "cognito.pools",
]);

// the agents' standing instructions sit with the agents, whatever area file keeps them.
const MOVED_KEYS: Readonly<Record<string, SectionId>> = {
  "agent.standing_rules": "agents",
  "intel.advisories.fetch": "watching",
  "intel.advisories.sbom_export": "watching",
  "intel.advisories.sbom_admin_account": "watching",
};

export function sectionOf(row: Pick<PolicyRow, "key" | "area">): SectionId {
  if (row.key.startsWith("allowlists.") || EXCEPTION_KEYS.has(row.key)) return "exceptions";
  const moved = MOVED_KEYS[row.key];
  if (moved !== undefined) return moved;
  return AREA_SECTION[row.area];
}

/** Each section's rows a customer sets, in page order. */
export const SECTION_ROWS: Readonly<Partial<Record<SectionId, readonly string[]>>> = Object.freeze({
  // in the order of Settings › Watching's groups (pages/settings/watching.ts WATCHING_GROUPS, held equal there).
  watching: [
    "scope.accounts",
    "scope.regions",
    "scope.clusters",
    "sensors.eks_audit_gb_per_run",
    "sensors.flowlogs",
    "scan.interval_seconds",
    "scan.manual_min_gap_seconds",
    "scan.manual_max_per_day",
    "budget.insights_gb_per_run",
    "budget.api_calls_per_account",
    "budget.region_concurrency",
    "budget.bytes_per_collector",
    "rules.packs",
    "detectors.packs",
    "rules.status",
    "rules.shadow_days",
    "rules.precision_bar",
    "rules.min_reviews",
    "vulns.ami_max_age_days",
    "vulns.image_max_age_days",
    "intel.advisories.fetch",
    "intel.advisories.sbom_export",
    "intel.advisories.sbom_admin_account",
    "assets.classes",
    "assets.sensitive_buckets",
    "assets.signing_apis",
    "assets.embers",
    "kubernetes.configmap_values",
    "guardduty.optional_protections",
    "guardduty.empty_region_exceptions",
    "revocations",
  ],
  agents: [
    "agents.model_target",
    "llm.enabled",
    "agents.models",
    "agents.budget.day_usd",
    "agents.proposals",
    "agent.standing_rules",
  ],
  people: ["assurance.key_floor.authority", "assurance.away_until"],
  // The digest's floor and shape; Exports and Metrics fold under "More settings".
  alerts: [
    "digest.min_severity",
    "digest.timezone",
    "digest.board_weekday",
    "digest.max_items",
    "digest.critical_reminder_days",
    "digest.high_reminder_days",
    "digest.quiet_posts",
    "digest.dashboard",
  ],
});

/** The readers the running release ships, each with the keys it reads at use. */
export type Readers = Readonly<Record<string, readonly string[]>>;
export const RELEASE_READERS: Readers = Object.freeze((readersFile as { readers: Readers }).readers);

/** The reader a row names, or its area's: the kernel for assurance rows, the scheduled run for the rest. */
export function readerOf(row: Pick<PolicyRow, "area" | "reader">): string {
  return row.reader ?? (row.area === "assurance" ? "kernel" : "scan");
}

/** Whether a signed value takes effect: through the install gate, or because its reader lists the key. */
export function readInRelease(
  row: Pick<PolicyRow, "key" | "area" | "reader" | "applies">,
  readers: Readers = RELEASE_READERS,
): boolean {
  return row.applies === "gate" || readers[readerOf(row)]?.includes(row.key) === true;
}

/** One reconcile journal entry, as the gate writes it: the record it consumed and what came of it. */
export interface JournalEntry {
  readonly published_at_ms?: number;
  /** Time of the reconcile run reporting the refusal. */
  readonly observed_at_ms?: number;
  readonly record_sha256: string;
  readonly outcome: "applied" | "refused" | "pending" | "recorded";
  /** The gate's refusal word, for `refused`. */
  readonly refusal?: string;
  readonly retry_nonce?: string;
}

export type Provenance =
  | { readonly kind: "default" }
  | {
      readonly kind: "signed";
      readonly by: string;
      readonly on_ms: number | null;
      readonly body_sha256: string | null;
    };

export type RowStatus =
  | { readonly kind: "none" }
  | { readonly kind: "in_effect" }
  | { readonly kind: "waits_gate" }
  | { readonly kind: "attempt_unknown" }
  | { readonly kind: "applying" }
  | { readonly kind: "applied" }
  | { readonly kind: "could_not_apply"; readonly refusal: string };

export type Pending =
  | { readonly kind: "waiting"; readonly until_ms: number; readonly body_sha256: string }
  | { readonly kind: "approvals"; readonly more: number; readonly body_sha256: string };

export interface RowState {
  readonly key: string;
  readonly value: Json;
  readonly provenance: Provenance;
  readonly status: RowStatus;
  readonly pending: readonly Pending[];
  /** When the signed value drops out, for a change that ends. */
  readonly expires_ms: number | null;
  /** The ledger cannot be read in full: the value is the last folded one and nothing may be changed. */
  readonly degraded: boolean;
}

export interface StateInput {
  readonly state: FoldState;
  /** The body hash of each waiting `policy.change`, by the key it changes (from its body). */
  readonly pendingKeys: ReadonlyMap<string, string>;
  /** The reconcile journal, or null while the install gate is not built or not read. */
  readonly journal: readonly JournalEntry[] | null;
  readonly readers?: Readers;
  readonly now_ms: number;
}

const WAITING: ReadonlySet<string> = new Set(["pending", "locked"]);

function displayOf(state: FoldState, keeper: string): string {
  return state.roster.keepers.find((k) => k.keeper_id === keeper)?.display ?? keeper;
}

/** The decision behind the signed value now: the newest change for the key that has not dropped out. */
function signedBy(state: FoldState, key: string, nowMs: number): { prov: Provenance; expires: number | null } | null {
  const changes = state.policy_changes[key] ?? [];
  const by = state.policy_by[key] ?? [];
  for (let i = changes.length - 1; i >= 0; i -= 1) {
    const c = changes[i];
    if (c === undefined || (c.expires_ms !== undefined && c.expires_ms <= nowMs)) continue;
    const sha = by[i] ?? null;
    // A null origin is a change the first signature carried.
    const d: DecisionView | undefined = state.decisions.find((x) =>
      sha === null ? x.kind === "genesis" : x.kind === "policy.change" && x.body_sha256 === sha,
    );
    // A value the first signature carried is bound to that signature's own record: its founder, time and body.
    const first = sha === null && d === undefined ? (state.install ?? null) : null;
    const founder = state.roster.keepers.find((k) => k.confirmed_seq === 0 && k.accept === null);
    const signer =
      d !== undefined ? displayOf(state, d.author) : first?.genesis_lm === undefined ? "" : (founder?.display ?? "");
    const on = d?.lm ?? first?.genesis_lm ?? null;
    return {
      prov: {
        kind: "signed",
        by: signer,
        on_ms: on,
        body_sha256: sha ?? d?.body_sha256 ?? first?.genesis_body_sha256 ?? null,
      },
      expires: c.expires_ms ?? null,
    };
  }
  return null;
}

function statusOf(row: PolicyRow, prov: Provenance, input: StateInput): RowStatus {
  if (prov.kind === "default") return { kind: "none" };
  if (row.applies === "gate") {
    if (input.journal === null) return { kind: "waits_gate" };
    // A value genesis carried is applied under genesis's record (the gate's effective.ts names it the same way).
    const record = prov.body_sha256 ?? input.state.decisions.find((d) => d.kind === "genesis")?.body_sha256;
    const entry = input.journal.find((e) => e.record_sha256 === record);
    if (entry?.outcome === "pending") return { kind: "attempt_unknown" };
    if (entry === undefined || entry.outcome === "recorded") return { kind: "applying" };
    return entry.outcome === "applied"
      ? { kind: "applied" }
      : { kind: "could_not_apply", refusal: entry.refusal ?? "refused" };
  }
  return readInRelease(row, input.readers) ? { kind: "in_effect" } : { kind: "none" };
}

/** What one row says. */
export function rowState(row: PolicyRow, input: StateInput): RowState {
  const { state } = input;
  const value: Json = Object.hasOwn(state.policy, row.key)
    ? (state.policy[row.key] as Json)
    : (POLICY_DEFAULTS[row.key] ?? null);
  const signed = signedBy(state, row.key, input.now_ms);
  const provenance: Provenance = signed?.prov ?? { kind: "default" };
  const pending: Pending[] = [];
  for (const d of state.decisions) {
    if (d.kind !== "policy.change" || !WAITING.has(d.status)) continue;
    if (input.pendingKeys.get(d.body_sha256) !== row.key) continue;
    const more = d.need - d.counted.length;
    if (more > 0) pending.push({ kind: "approvals", more, body_sha256: d.body_sha256 });
    else pending.push({ kind: "waiting", until_ms: d.effective_at ?? d.apply_at ?? d.lm, body_sha256: d.body_sha256 });
  }
  return Object.freeze({
    key: row.key,
    value,
    provenance,
    status: statusOf(row, provenance, input),
    pending: Object.freeze(pending),
    expires_ms: signed?.expires ?? null,
    degraded: state.degraded !== null,
  });
}
