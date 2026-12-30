import { findingKeys, isMint, type LineageIndex, lineageKeyId } from "../correlate/lineage.js";
import { isExpectedEmberTouch } from "../embers/controls.js";
import type { EventRecord } from "../model/event.js";
import type { Finding } from "../model/finding.js";
import { OPEN_STATES } from "../model/finding-counts.js";
import type { CandidateGroup } from "../model/group.js";
import { INTENT_ID_RULE, INTENT_ID_WINDOW_MS, intentPrincipal } from "../model/intent-id.js";
import type {
  AccountId,
  Eid,
  FindingId,
  Handle,
  IsoDateTime,
  KeyedHash,
  Sev,
  Sha256Hex,
  Tid,
} from "../model/primitives.js";
import type { SelfSignal } from "../rules/types.js";
import { type EvidenceStore, judgedCall, judgedRef, type LineageKeyString, ReadonlyMapView } from "./store.js";

// Case seeds.

export type CaseId = Sha256Hex;
// `hunt`, a lead HUNT confirmed past the lead bar (src/intel/leads.ts leadSeed), seeded by the next tick. `lane`, a
// lane hit at high or above (step 4, A1.7), seeded inside the lane's cycle by src/lane/seeds.ts, never by
// buildCaseSeeds (no finding names it).
export const CASE_TRIGGERS = [
  "new_finding",
  "ember",
  "anomaly",
  "path",
  "guardduty",
  "tamper",
  "bait",
  "hunt",
  "lane",
] as const;
export type CaseTrigger = (typeof CASE_TRIGGERS)[number];

// Where a finding's rule came from.
export type FindingProvenance = "code" | "custom" | "pack";

const CUSTOM_RULE = /^CR-[0-9]{3}$/;
const PACK_RULE = /^P-[0-9]{3}$/;

/** A rule's provenance by its id. A graduated pack rule counts as code: its precision was measured here. */
export function provenanceOfRule(rule_id: string, graduated: readonly string[] = []): FindingProvenance {
  if (CUSTOM_RULE.test(rule_id)) return "custom";
  if (PACK_RULE.test(rule_id)) return graduated.includes(rule_id) ? "code" : "pack";
  return "code";
}

/** Whether every finding of a case is a customer or an ungraduated pack finding (and there is at least one). */
export function customOnly(ruleIds: readonly string[], graduated: readonly string[] = []): boolean {
  return ruleIds.length > 0 && ruleIds.every((r) => provenanceOfRule(r, graduated) !== "code");
}

export const CASE_INVESTIGATE_MIN = 200;
export const CASE_QUIET_DAYS = 7;
export const CASE_SEED_FINDINGS_MAX = 24;
export const CASE_SEED_REFS_MAX = 60;
const LINEAGE_DEPTH_MAX = 3;

// The ranking tuple, compared field by field, larger first.
export interface AttackShape {
  readonly ember: boolean;
  readonly lineage_depth: number;
  readonly mint_events: number;
  readonly jewel_reach: number;
  readonly max_severity: Sev;
  readonly has_new: boolean;
  readonly lineage_keys: number;
  readonly intent_weight?: number;
}

export interface CaseSeed {
  readonly case_id: CaseId;
  // Every seed, earliest first; past CASE_SEED_FINDINGS_MAX the rest are counted in seeds_elided.
  readonly seed_findings: readonly FindingId[];
  readonly seeds_elided: number;
  readonly seed_refs: readonly (Eid | Tid)[];
  readonly seed_handles: readonly Handle[];
  readonly lineage_keys: readonly LineageKeyString[];
  readonly trigger: CaseTrigger;
  // A case about Warden's own alarm path.
  readonly self: boolean;
  // Phase B may look at it: never an ember, tamper, alert-cut, bait or self case.
  readonly planner_eligible: boolean;
  readonly shape: AttackShape;
  readonly last_seed_at: IsoDateTime;
  // every seed is a customer or ungraduated pack finding (customOnly); absent otherwise.
  readonly custom_only?: true;
}

export interface CaseSeeds {
  // Ranked; at most `limit`.
  readonly cases: readonly CaseSeed[];
  // Ranked ids of the cases past the limit, not investigated.
  readonly skipped: readonly CaseId[];
}

const SEV_RANK: Readonly<Record<Sev, number>> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
const FRESH: ReadonlySet<string> = new Set(["NEW", "CHANGED", "REOPENED"]);
const CLOSED: ReadonlySet<string> = new Set(["RESOLVED", "SUPPRESSED", "SHADOW"]);
// Trigger precedence when seeds merge: the first one any seed carries names the case.
const TRIGGER_ORDER: readonly CaseTrigger[] = [
  "ember",
  "tamper",
  "bait",
  "path",
  "guardduty",
  "anomaly",
  "hunt",
  "new_finding",
];
const NOT_PLANNER: ReadonlySet<CaseTrigger> = new Set<CaseTrigger>(["ember", "tamper", "bait"]);
export const ALERT_CUT_CHECKS: ReadonlySet<string> = new Set([
  "ALERT_CUT_EVENT",
  "SUPPRESSION_RULE_ADDED",
  "ALERT_CUT_FLOOD",
]);
export const SELF_CHECKS: ReadonlySet<string> = new Set(["SELF_ALARM_PATH_CUT"]);
const ANOMALY_CHECKS: ReadonlySet<string> = new Set(["COMPOSITE", "FIRST_PRIVILEGED_USE"]);
const GUARDDUTY_SEVERE = 7;

function checkOf(f: Finding): string | undefined {
  const c = f.facts.check ?? f.facts.code;
  return typeof c === "string" ? c : undefined;
}

function fresh(f: Finding): boolean {
  return FRESH.has(f.state) && SEV_RANK[f.severity.assigned] >= SEV_RANK.medium;
}

// What a finding seeds, if anything.
function triggerOf(f: Finding): CaseTrigger | undefined {
  if (f.mode === "meta") return undefined;
  const check = checkOf(f);
  switch (f.rule_id) {
    case INTENT_ID_RULE:
      return undefined;
    case "V-045":
      return CLOSED.has(f.state) || isExpectedEmberTouch(f.facts.ember_label) ? undefined : "ember";
    case "V-043":
      return FRESH.has(f.state) && check !== undefined && ANOMALY_CHECKS.has(check) ? "anomaly" : undefined;
    // feed facts alone seed no case.
    case "V-046":
      return undefined;
    case "V-047":
      if (CLOSED.has(f.state)) return undefined;
      if (check === "MALICIOUS_PACKAGE") return f.facts.case_seed === true ? "new_finding" : undefined;
      return check === "EXPLOITATION_HERE" && fresh(f) ? "new_finding" : undefined;
    // every open severe GuardDuty finding V-019 triages seeds a case; its archive rows are tamper-shaped and fall
    // through to a new finding.
    case "V-019":
      if (check === "GD_SEVERE") return CLOSED.has(f.state) ? undefined : "guardduty";
      return fresh(f) ? "new_finding" : undefined;
    case "V-019a": {
      const sev = f.facts.gd_severity;
      const onPrincipal = f.resources.some((r) => r.handle.startsWith("user-"));
      return !CLOSED.has(f.state) && typeof sev === "number" && sev >= GUARDDUTY_SEVERE && onPrincipal
        ? "guardduty"
        : undefined;
    }
  }
  if (!fresh(f) || f.facts.condition === true) return undefined;
  if (f.rule_id === "V-044") return "bait";
  if (f.rule_id === "V-002") return "tamper";
  if (f.rule_id === "V-024" && check !== undefined && (ALERT_CUT_CHECKS.has(check) || SELF_CHECKS.has(check))) {
    return "tamper";
  }
  return restsOnAct(f) ? "new_finding" : undefined;
}

/**
 * Whether a finding is about an act or an observation of activity: every log or behavioural finding (a call, a flow, a
 * Kubernetes request, GuardDuty), every diff finding (something changed between two reads), a finding that cites a call
 * or states the time of the calls it groups (facts.last_call_at), and one of a check its rule declares an act
 * (Rule.acts, facts.acted). A condition of the estate that is simply so names nobody who acted, even read as a change
 * (Rule.conditions, facts.condition): it is shown on Findings and Risks, and seeds no case of its own.
 */
export function restsOnAct(f: Finding): boolean {
  if (f.facts.condition === true) return false;
  return (
    f.mode === "log" ||
    f.mode === "behavioral" ||
    f.mode === "diff" ||
    f.facts.acted === true ||
    typeof f.facts.last_call_at === "string" ||
    f.evidence.some((c) => c.ref.startsWith("t/"))
  );
}

/** The trigger a finding seeds, for the rules whose tests pin it. */
export const triggerOfForTest = triggerOf;

// Every citation of `f` is an event in the store that `test` holds for, and they are every call it groups: its own
// count of calls (`calls`, or `events` for V-043) is its citations'. A finding that cannot show it is whole is judged.
function citesOnly(f: Finding, store: EvidenceStore, test: (e: EventRecord) => boolean): boolean {
  const n = f.rule_id === "V-043" ? f.facts.events : f.facts.calls;
  return (
    f.evidence.length > 0 &&
    n === f.evidence.length &&
    f.evidence.every((c) => {
      const e = c.ref.startsWith("t/") ? store.events.get(c.ref as Tid) : undefined;
      return e !== undefined && test(e);
    })
  );
}

/**
 * Whether a finding is history: every call it groups was made before the install's watch start. Decided once, by time,
 * as the finding left its rule (rules/engine.ts historyOf), for every rule; never from what a finding happens to cite.
 */
export function beforeWatch(f: Finding): boolean {
  return f.facts.before_install === true;
}

// Signal triggers keep their case whoever acted: a silencing by the install's own deployment still raises.
const SIGNAL_TRIGGERS: ReadonlySet<CaseTrigger> = new Set<CaseTrigger>(["ember", "tamper"]);

export type GuardDutyCaseHold = "before_install" | "activity_unknown" | null;

/**
 * Why an open severe GuardDuty finding (V-019 GD_SEVERE) is held out of cases, or null when case seeding admits it.
 * Used by both case seeding and the finding page so they never disagree.
 */
export function guardDutyHeldOutOfCases(facts: {
  readonly check?: unknown;
  readonly before_install?: unknown;
  readonly native_activity_unknown?: unknown;
}): GuardDutyCaseHold {
  if (facts.before_install === true) return "before_install";
  if ((facts.check === undefined || facts.check === "GD_SEVERE") && facts.native_activity_unknown === true)
    return "activity_unknown";
  return null;
}

// What seeds no case: history, the install's own work in its namespace (V-029 facts.install_own), or a finding about
// nothing but the install's own deployment that is not a signal.
export function heldBack(f: Finding, store: EvidenceStore): boolean {
  if (f.rule_id === "V-019" && guardDutyHeldOutOfCases(f.facts) !== null) return true;
  if (beforeWatch(f)) return true;
  const t = triggerOf(f);
  return (
    f.facts.install_own === true ||
    ((t === undefined || !SIGNAL_TRIGGERS.has(t)) && citesOnly(f, store, (e) => store.deployment.has(e.tid)))
  );
}

// V-003 records the creation and cleanup of service roles for review. Sharing an operator with a judged
// finding is insufficient to turn these context rows into evidence of that attack.
function serviceRoleContextOnly(f: Finding): boolean {
  return f.rule_id === "V-003" && f.facts.role_service_trust_at_creation === true && f.facts.condition === true;
}

function isSelf(f: Finding): boolean {
  const check = checkOf(f);
  return f.rule_id === "V-024" && check !== undefined && SELF_CHECKS.has(check);
}

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

// Union-find over finding ids.
class Joiner {
  readonly #parent = new Map<FindingId, FindingId>();
  find(x: FindingId): FindingId {
    let r = x;
    for (let p = this.#parent.get(r); p !== undefined && p !== r; p = this.#parent.get(r)) r = p;
    this.#parent.set(x, r);
    return r;
  }
  join(a: FindingId, b: FindingId): void {
    const ra = this.find(a);
    const rb = this.find(b);
    if (ra !== rb) this.#parent.set(cmp(ra, rb) <= 0 ? rb : ra, cmp(ra, rb) <= 0 ? ra : rb);
  }
}

function earliest(a: Finding, b: Finding): number {
  return Date.parse(a.first_seen) - Date.parse(b.first_seen) || cmp(a.fingerprint, b.fingerprint);
}

// The longest mint chain inside the case's credential keys: a key that minted a key that minted a key, up to 3.
function lineageDepth(keys: ReadonlySet<KeyedHash>, mints: readonly EventRecord[]): number {
  const children = new Map<KeyedHash, KeyedHash[]>();
  for (const e of mints) {
    const by = e.principal.access_key_h;
    const child = e.response_ref?.access_key_h;
    if (by === undefined || child === undefined || !keys.has(by) || !keys.has(child) || by === child) continue;
    children.set(by, [...(children.get(by) ?? []), child]);
  }
  const depth = (k: KeyedHash, d: number): number =>
    d >= LINEAGE_DEPTH_MAX ? d : Math.max(d, ...(children.get(k) ?? []).map((c) => depth(c, d + 1)));
  return Math.max(0, ...[...keys].map((k) => depth(k, 0)));
}

export function compareShape(a: CaseSeed, b: CaseSeed): number {
  const x = a.shape;
  const y = b.shape;
  return (
    Number(y.ember) - Number(x.ember) ||
    y.lineage_depth - x.lineage_depth ||
    y.mint_events - x.mint_events ||
    y.jewel_reach - x.jewel_reach ||
    SEV_RANK[y.max_severity] - SEV_RANK[x.max_severity] ||
    Number(y.has_new) - Number(x.has_new) ||
    (y.intent_weight ?? 0) - (x.intent_weight ?? 0) ||
    y.lineage_keys - x.lineage_keys ||
    cmp(a.case_id, b.case_id)
  );
}

/**
 * When a finding last rested on something that happened: the later of its newest judged call, cited or only counted,
 * and the run that first saw it, as a signal is dated (status.ts signalsOf). One that names no call is dated to this run
 * when the run saw it appear or change. Never by last_seen alone: every run that reads the same records again moves
 * that, and a signed close would not outlast the next run.
 */
function lastActivity(f: Finding, store: EvidenceStore): IsoDateTime {
  const calls = f.evidence.flatMap((c) => {
    const e = c.ref.startsWith("t/") ? store.events.get(c.ref as Tid) : undefined;
    return e !== undefined && judgedCall(store, e) ? [Date.parse(e.time)] : [];
  });
  const counted = typeof f.facts.last_call_at === "string" ? Date.parse(f.facts.last_call_at) : Number.NaN;
  if (Number.isFinite(counted)) calls.push(counted);
  if (calls.length > 0) return new Date(Math.max(Date.parse(f.first_seen), ...calls)).toISOString();
  return FRESH.has(f.state) ? f.last_seen : f.first_seen;
}

function seedOf(
  members: readonly Finding[],
  store: EvidenceStore,
  idx: LineageIndex,
  graduated: readonly string[],
): CaseSeed {
  const sorted = [...members].sort(earliest);
  const first = sorted[0] as Finding;
  const keys = new Set<LineageKeyString>();
  const creds = new Set<KeyedHash>();
  for (const f of sorted) {
    for (const k of findingKeys(f, idx)) {
      if (k.kind !== "credential_lineage" && k.kind !== "session_lineage") continue;
      keys.add(lineageKeyId(k));
      if (k.kind === "credential_lineage") creds.add(k.h);
    }
  }
  // A case is made of judged records: history and the install's own deployment may be cited by its findings, and
  // never become its refs, its actors or its mints.
  const refs = [...new Set(sorted.flatMap((f) => f.evidence.map((c) => c.ref)))]
    .filter((r) => judgedRef(store, r))
    .sort(cmp);
  const handles = new Set<Handle>(sorted.flatMap((f) => f.resources.map((r) => r.handle)));
  for (const r of refs) {
    const e = r.startsWith("t/") ? store.events.get(r as Tid) : undefined;
    if (e !== undefined) handles.add(e.principal.handle);
  }
  const mints = [...creds]
    .flatMap((k) => store.lineage.get(`credential_lineage:${k}`) ?? [])
    .map((t) => store.events.get(t))
    .filter((e): e is EventRecord => e !== undefined && e.error_code === undefined && isMint(e) && judgedCall(store, e))
    .filter((e) => e.principal.access_key_h !== undefined && creds.has(e.principal.access_key_h));
  const uniqueMints = [...new Map(mints.map((e) => [e.tid, e])).values()];
  const triggers = new Set(sorted.map((f) => triggerOf(f)).filter((t) => t !== undefined));
  const trigger = TRIGGER_ORDER.find((t) => triggers.has(t)) ?? "new_finding";
  const self = sorted.some(isSelf);
  const max = sorted.reduce<Sev>(
    (m, f) => (SEV_RANK[f.severity.assigned] > SEV_RANK[m] ? f.severity.assigned : m),
    "info",
  );
  const last = sorted.map((f) => lastActivity(f, store)).reduce((m, at) => (Date.parse(at) > Date.parse(m) ? at : m));
  return {
    case_id: first.fingerprint,
    seed_findings: sorted.slice(0, CASE_SEED_FINDINGS_MAX).map((f) => f.finding_id),
    seeds_elided: Math.max(0, sorted.length - CASE_SEED_FINDINGS_MAX),
    seed_refs: refs.slice(0, CASE_SEED_REFS_MAX),
    seed_handles: [...handles].sort(cmp),
    lineage_keys: [...keys].sort(cmp),
    trigger,
    self,
    planner_eligible: !self && !NOT_PLANNER.has(trigger),
    shape: {
      ember: triggers.has("ember"),
      lineage_depth: lineageDepth(creds, uniqueMints),
      mint_events: uniqueMints.length,
      jewel_reach: 0,
      max_severity: max,
      has_new: sorted.some((f) => f.state === "NEW"),
      lineage_keys: keys.size,
    },
    last_seed_at: last,
    ...(customOnly(
      members.map((f) => f.rule_id),
      graduated,
    )
      ? { custom_only: true as const }
      : {}),
  };
}

// The records seeds join and take their lineage keys by: judged calls only, and every inventory record.
function judgedIndex(store: EvidenceStore): LineageIndex {
  return {
    events: new Map([...store.events.entries()].filter(([, e]) => judgedCall(store, e))),
    evidence: new Map(store.evidence.entries()),
    revocations: [],
  };
}

/**
 * Builds the run's case seeds from its findings and candidate groups, grouped by actor, ranked by attack shape, and
 * bounded at `limit` (at least 200).
 */
export function buildCaseSeeds(
  store: EvidenceStore,
  groups: readonly CandidateGroup[],
  // Pack rules that graduated with measured precision count as code.
  opts: { readonly limit?: number; readonly graduated?: readonly string[] } = {},
): CaseSeeds {
  const limit = opts.limit ?? CASE_INVESTIGATE_MIN;
  if (!Number.isInteger(limit) || limit < CASE_INVESTIGATE_MIN) throw new RangeError("case limit below 200");
  const findings = [...store.findings.values()].filter((f) => !serviceRoleContextOnly(f));
  const byId = new Map(findings.map((f) => [f.finding_id, f]));
  const idx = judgedIndex(store);

  // Candidates: a qualifying lone finding, or every member of a group with a qualifying member.
  const held = new Set(findings.filter((f) => heldBack(f, store)).map((f) => f.finding_id));
  const seeds = new Set<FindingId>(
    findings.filter((f) => triggerOf(f) !== undefined && !held.has(f.finding_id)).map((f) => f.finding_id),
  );
  const j = new Joiner();
  for (const g of [...groups].sort((a, b) => cmp(a.gid, b.gid))) {
    const members = g.fids.filter((id) => byId.has(id) && !held.has(id)).sort(cmp);
    if (!members.some((id) => seeds.has(id))) continue;
    for (const id of members) {
      seeds.add(id);
      j.join(members[0] as FindingId, id);
    }
  }
  // Actor first: seeds sharing a credential or session lineage key are one case.
  const byKey = new Map<string, FindingId>();
  for (const id of [...seeds].sort(cmp)) {
    for (const k of findingKeys(byId.get(id) as Finding, idx)) {
      if (k.kind !== "credential_lineage" && k.kind !== "session_lineage") continue;
      const kid = lineageKeyId(k);
      const prev = byKey.get(kid);
      if (prev === undefined) byKey.set(kid, id);
      else j.join(prev, id);
    }
  }
  const parts = new Map<FindingId, Finding[]>();
  for (const id of seeds) {
    const root = j.find(id);
    parts.set(root, [...(parts.get(root) ?? []), byId.get(id) as Finding]);
  }
  const graduated = opts.graduated ?? [];
  const markers = intentWeightsByPrincipal(findings, idx.events);
  const ranked = [...parts.values()]
    .map((members) => {
      const seed = seedOf(members, store, idx, graduated);
      const intent_weight = members.reduce(
        (max, finding) => Math.max(max, intentWeight(finding, idx.events, markers)),
        0,
      );
      return intent_weight === 0 ? seed : { ...seed, shape: { ...seed.shape, intent_weight } };
    })
    .sort(compareShape);
  return { cases: ranked.slice(0, limit), skipped: ranked.slice(limit).map((c) => c.case_id) };
}

const credentialsOf = (f: Finding, idx: LineageIndex): KeyedHash[] =>
  findingKeys(f, idx).flatMap((k) => (k.kind === "credential_lineage" ? [k.h] : []));

/**
 * Index one board for all its prior cases. A case keeps its own non-closed findings, but only open findings
 * can join it. Fresh seeds and prior cases outside this batch keep their findings too.
 */
export function reseedCases(
  store: EvidenceStore,
  pending: readonly (readonly string[])[],
  opts: {
    readonly elsewhere: readonly string[];
    readonly freshCaseIds: readonly CaseId[];
    readonly graduated?: readonly string[];
  },
): CaseSeed[] {
  if (pending.length === 0) return [];
  const held = new Set([...opts.elsewhere, ...pending.flat()]);
  const graduated = opts.graduated ?? [];
  const idx = judgedIndex(store);
  const byFingerprint = new Map<string, Finding>();
  const byCredential = new Map<KeyedHash, Finding[]>();
  for (const f of store.findings.values()) {
    if (f.mode === "meta" || CLOSED.has(f.state) || serviceRoleContextOnly(f) || heldBack(f, store)) continue;
    if (held.has(f.fingerprint)) {
      byFingerprint.set(f.fingerprint, f);
      continue;
    }
    if (!OPEN_STATES.has(f.state)) continue;
    for (const key of credentialsOf(f, idx)) {
      const matches = byCredential.get(key);
      if (matches === undefined) byCredential.set(key, [f]);
      else matches.push(f);
    }
  }
  for (const matches of byCredential.values()) matches.sort(earliest);

  const reseed = (fingerprints: readonly string[]): CaseSeed | null => {
    const members: Finding[] = [];
    for (const fp of new Set(fingerprints)) {
      const f = byFingerprint.get(fp);
      if (f !== undefined) members.push(f);
    }
    if (members.length === 0) return null;
    const room = CASE_SEED_FINDINGS_MAX - members.length;
    if (room <= 0) return seedOf(members, store, idx, graduated);

    // Only the earliest free findings per key can fit. A finding reached by several keys counts once.
    const candidates = new Set<Finding>();
    for (const key of new Set(members.flatMap((f) => credentialsOf(f, idx)))) {
      let remaining = room;
      for (const f of byCredential.get(key) ?? []) {
        if (held.has(f.fingerprint)) continue;
        candidates.add(f);
        if (--remaining === 0) break;
      }
    }
    const joined = [...candidates].sort(earliest).slice(0, room);
    return seedOf([...members, ...joined], store, idx, graduated);
  };

  // Reserve new members only after accepting the case, so a match can join at most one case.
  const have = new Set(opts.freshCaseIds);
  const out: CaseSeed[] = [];
  for (const fps of pending) {
    const seed = reseed(fps);
    if (seed === null || have.has(seed.case_id)) continue;
    have.add(seed.case_id);
    for (const id of seed.seed_findings) {
      const f = store.findings.get(id);
      if (f !== undefined) held.add(f.fingerprint);
    }
    out.push(seed);
  }
  return out;
}

/**
 * A case an earlier run decided, seeded again by the same rules from its findings on this run's board: every one of its
 * seed fingerprints the board holds open, less history and what is only the install's own deployment, and the open
 * findings no other case holds (`elsewhere`) that share a credential with one of them, up to the seed cap. Never by a
 * resource or a network key. Null when the board holds none of its own: nothing judged is left to make the case of.
 */
export function reseedOf(
  fingerprints: readonly string[],
  store: EvidenceStore,
  graduated: readonly string[] = [],
  elsewhere: readonly string[] = [],
): CaseSeed | null {
  return reseedCases(store, [fingerprints], { elsewhere, freshCaseIds: [], graduated })[0] ?? null;
}

/**
 * The cases an earlier run would have seeded from its fresh findings (`was`, by fingerprint) and never published, when
 * nothing records what it decided: those findings still open on this board and in no case (`taken`), grouped and judged
 * by buildCaseSeeds as if they were fresh now.
 */
export function missedSeeds(
  store: EvidenceStore,
  groups: readonly CandidateGroup[],
  was: readonly string[],
  taken: readonly string[],
): CaseSeed[] {
  const left = new Set(was);
  for (const fingerprint of taken) left.delete(fingerprint);
  const missed = (f: Finding): boolean => left.has(f.fingerprint) && !CLOSED.has(f.state);
  const findings = new ReadonlyMapView(
    [...store.findings.entries()].map(([id, f]) => [id, missed(f) ? { ...f, state: "NEW" as const } : f] as const),
  );
  const pending = buildCaseSeeds({ ...store, findings }, groups).cases.map((s) =>
    s.seed_findings.flatMap((id) => {
      const f = store.findings.get(id);
      return f !== undefined && missed(f) ? [f.fingerprint] : [];
    }),
  );
  // A credential match must respect the same ownership as the original seed.
  return reseedCases(store, pending, { elsewhere: taken, freshCaseIds: [] });
}

/** Whether a finding's state is one that seeds a case: new, changed or back since the run before. */
export function freshState({ state }: { readonly state: Finding["state"] }): boolean {
  return FRESH.has(state);
}

/**
 * seeds ranked again with the proven jewel reach of each case, which the attack graph decides (run/steps/graph.ts
 * jewelReachOf) and L1 only receives as data.
 */
export function applyJewelReach(
  seeds: CaseSeeds,
  reach: readonly { readonly case_id: CaseId; readonly reach: number }[],
  limit: number = CASE_INVESTIGATE_MIN,
): CaseSeeds {
  const by = new Map(reach.map((r) => [r.case_id, r.reach]));
  const ranked = seeds.cases
    .map((c) => ({ ...c, shape: { ...c.shape, jewel_reach: by.get(c.case_id) ?? 0 } }))
    .sort(compareShape);
  return { cases: ranked.slice(0, limit), skipped: [...ranked.slice(limit).map((c) => c.case_id), ...seeds.skipped] };
}

/** Whether a case has had no new seed for CASE_QUIET_DAYS by the run's AWS clock. */
export function caseClosed(c: Pick<CaseSeed, "last_seed_at">, aws_now: IsoDateTime): boolean {
  return Date.parse(aws_now) - Date.parse(c.last_seed_at) >= CASE_QUIET_DAYS * 24 * 3_600_000;
}

/** The INTEL_CASES_SKIPPED signal for cases not investigated (V-025, late meta), or null when none were skipped. */
export function casesSkippedSignal(skipped: readonly CaseId[], account: AccountId): SelfSignal | null {
  if (skipped.length === 0) return null;
  return { code: "INTEL_CASES_SKIPPED", account, facts: { cases_skipped: skipped.length } };
}

function hasNear(times: readonly number[], at: number): boolean {
  let left = 0;
  let right = times.length;
  while (left < right) {
    const middle = Math.floor((left + right) / 2);
    if ((times[middle] as number) < at - INTENT_ID_WINDOW_MS) left = middle + 1;
    else right = middle;
  }
  return (times[left] ?? Number.POSITIVE_INFINITY) <= at + INTENT_ID_WINDOW_MS;
}

type IntentWeights = Readonly<Record<string, readonly [readonly number[], readonly number[]]>>;
type MarkerEvents = Pick<EvidenceStore["events"], "get">;

export function intentWeightsByPrincipal(findings: readonly Finding[], events: MarkerEvents): IntentWeights {
  const byPrincipal = new Map<string, [number[], number[]]>();
  for (const finding of findings) {
    if (finding.rule_id !== INTENT_ID_RULE || finding.severity.assigned !== "low") continue;
    if (["SUPPRESSED", "RESOLVED", "UNOBSERVED", "SHADOW"].includes(finding.state)) continue;
    const band = finding.facts.rising_intent_ids === true ? 1 : 0;
    for (const cite of finding.evidence) {
      const event = events.get(cite.ref as Tid);
      if (
        event === undefined ||
        event.account !== finding.account ||
        event.principal.arn_h !== finding.facts.principal_h
      )
        continue;
      const key = intentPrincipal(event);
      const times = byPrincipal.get(key) ?? [[], []];
      times[band].push(Date.parse(event.time));
      byPrincipal.set(key, times);
    }
  }
  for (const [single, rising] of byPrincipal.values()) {
    single.sort((a, b) => a - b);
    rising.sort((a, b) => a - b);
  }
  return Object.fromEntries(byPrincipal);
}

export function intentWeight(finding: Finding, events: MarkerEvents, byPrincipal: IntentWeights): number {
  if (finding.rule_id === INTENT_ID_RULE) return 0;
  let weight = 0;
  for (const cite of finding.evidence) {
    const event = events.get(cite.ref as Tid);
    if (event === undefined || event.account !== finding.account) continue;
    const times = byPrincipal[intentPrincipal(event)];
    if (times === undefined) continue;
    const at = Date.parse(event.time);
    if (hasNear(times[1], at)) return 2;
    if (hasNear(times[0], at)) weight = 1;
  }
  return weight;
}
