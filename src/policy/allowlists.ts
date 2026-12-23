import type {
  AccountId,
  Allowlists,
  ClusterAdminKeyed,
  DormantByDesignKeyed,
  DormantByDesignKind,
  EventRecord,
  Facts,
  Finding,
  FindingId,
  IsoDate,
  IsoDateTime,
  KeyedHash,
  PolicyFile,
  RuleId,
  Tid,
} from "../model/index.js";
import { REVIEW_DAY_AHEAD_MS } from "../model/index.js";

// I7: the deployer allowlist lowers by one, never exempts, and only on IaC-shaped changes:
// principal ∈ deployer_principals ∧ type == AssumedRole ∧ (invoked_by == cloudformation ∨ session issuer ∈
// deployer_principals). The normaliser computes that whole conjunction once, before hashing, into
// principal.is_deployer (normalise/events.isDeployer); nothing here reads a name, user agent, tag or session name.
export { CLOUDFORMATION_PRINCIPAL } from "../normalise/events.js";

// Never lowered: tamper/logging (V-002), revocation (V-016), persistence and alert-cut (V-024).
export const I7_NEVER_RULES: ReadonlySet<string> = new Set(["V-002", "V-016", "V-024"]);
// Key-lifecycle rules: only V-004's rotation-shaped sub-finding may be lowered.
export const I7_KEY_LIFECYCLE_RULES: ReadonlySet<string> = new Set(["V-004", "V-006"]);

export function deployerModifierAllowed(ruleId: RuleId, facts: Facts): boolean {
  if (I7_NEVER_RULES.has(ruleId)) return false;
  if (I7_KEY_LIFECYCLE_RULES.has(ruleId)) return ruleId === "V-004" && facts.rotation_shaped === true;
  return true;
}

export function iacShaped(e: EventRecord): boolean {
  return e.principal.is_deployer && e.principal.type === "AssumedRole";
}

export interface AllowlistDecision {
  finding_id: FindingId;
  deployer: boolean;
  public_by_design: boolean;
}

export interface AllowlistReport {
  decisions: Map<FindingId, AllowlistDecision>;
  // Always equals the input count: an allowlist never drops (I7).
  considered: number;
}

// Decides the -1 inputs for calibration. A finding is deployer-lowered only when every event it cites is
// IaC-shaped; a finding citing no event is never lowered by this path.
export function decideAllowlists(
  findings: readonly Finding[],
  events: readonly EventRecord[],
  policy: { policy: PolicyFile; allowlists: Allowlists },
): AllowlistReport {
  const byTid = new Map<Tid, EventRecord>(events.map((e) => [e.tid, e]));
  const decisions = new Map<FindingId, AllowlistDecision>();
  for (const f of findings) {
    const cited = f.evidence.filter((c) => c.ref.startsWith("t/")).map((c) => byTid.get(c.ref as Tid));
    const allIac = cited.length > 0 && cited.every((e) => e !== undefined && iacShaped(e));
    const deployer =
      allIac && policy.allowlists.deployer_principals.length > 0 && deployerModifierAllowed(f.rule_id, f.facts);
    const publicByDesign = policy.policy.assets.public_by_design.length > 0 && f.facts.public_by_design === true;
    decisions.set(f.finding_id, { finding_id: f.finding_id, deployer, public_by_design: publicByDesign });
  }
  return { decisions, considered: findings.length };
}

export interface KnownExternal {
  known: boolean;
  expired: boolean;
  expires?: string;
}

// V-009: an entry posts as NEW once and again at `expires`; it stays on the board either way.
export function knownExternalAccount(allowlists: Allowlists, id: AccountId, now: IsoDateTime): KnownExternal {
  const entry = allowlists.known_external_accounts.find((k) => k.id === id);
  if (entry === undefined) return { known: false, expired: false };
  const expired = Date.parse(entry.expires) <= Date.parse(now);
  return { known: !expired, expired, expires: entry.expires };
}

export interface DormantByDesign {
  // A live entry names the identity: the rule lowers its floor by one, and any use after `reviewed` is an alert.
  listed: boolean;
  // Every entry naming it has lapsed: nothing is lowered, and the finding says the entry lapsed.
  expired: boolean;
  // No entry is live, and one not yet lapsed is reviewed after `now`: a review nobody has given yet. It lowers nothing,
  // and V-041 counts a use against it from the earliest review a live entry could carry.
  misdated: boolean;
  kind?: DormantByDesignKind;
  reviewed?: IsoDate;
  expires?: IsoDate;
}

// V-041: the allowlists.dormant_by_design entry for an identity's ARN hash. One identity can carry two entries:
// the live entry reviewed last stands, because that review is the owner's latest word that the identity sits idle. An entry is live from its review until it lapses on
// its `expires` date, as a known external account does. One reviewed after `now` is not live however far off it lapses:
// a date nobody has reached would otherwise lower the finding, and silence the use alert, for as long as it lies. With
// none live, an entry dated after `now` is named before one that lapsed, and of the lapsed the last to lapse.
export function dormantByDesign(
  entries: readonly DormantByDesignKeyed[],
  h: KeyedHash,
  now: IsoDateTime,
): DormantByDesign {
  const { entry, ...standing } = reviewedEntry(entries, h, now);
  return entry === undefined ? standing : { ...standing, kind: entry.kind };
}

interface Reviewed {
  h: KeyedHash;
  reviewed: IsoDate;
  expires: IsoDate;
}

interface ReviewedStanding<T extends Reviewed> {
  listed: boolean;
  expired: boolean;
  misdated: boolean;
  reviewed?: IsoDate;
  expires?: IsoDate;
  entry?: T;
}

// The standing of a reviewed, dated entry for an identity's ARN hash: shared by dormant_by_design and cluster_admins,
// whose entries carry the same review and expiry and mean the same thing by them.
function reviewedEntry<T extends Reviewed>(entries: readonly T[], h: KeyedHash, now: IsoDateTime): ReviewedStanding<T> {
  const nowMs = Date.parse(now);
  const named = entries.filter((e) => e.h === h);
  const unexpired = named.filter((e) => Date.parse(e.expires) > nowMs);
  // A review day is reached once it has begun anywhere (REVIEW_DAY_AHEAD_MS), as the loader has it.
  const reached = (e: T): boolean => Date.parse(e.reviewed) <= nowMs + REVIEW_DAY_AHEAD_MS;
  const live = unexpired.filter(reached);
  const early = unexpired.filter((e) => !reached(e));
  const latest = (list: readonly T[], by: "reviewed" | "expires") =>
    [...list].sort((a, b) => (a[by] < b[by] ? 1 : a[by] > b[by] ? -1 : 0))[0];
  const entry =
    live.length > 0
      ? latest(live, "reviewed")
      : early.length > 0
        ? latest(early, "reviewed")
        : latest(named, "expires");
  if (entry === undefined) return { listed: false, expired: false, misdated: false };
  return {
    listed: live.length > 0,
    expired: unexpired.length === 0,
    misdated: live.length === 0 && early.length > 0,
    reviewed: entry.reviewed,
    expires: entry.expires,
    entry,
  };
}

export interface ClusterAdmin {
  listed: boolean;
  expired: boolean;
  misdated: boolean;
  reviewed?: IsoDate;
  expires?: IsoDate;
}

// V-012: the allowlists.cluster_admins entry for a principal's ARN hash, standing as a dormant_by_design entry does.
export function clusterAdmin(entries: readonly ClusterAdminKeyed[], h: KeyedHash, now: IsoDateTime): ClusterAdmin {
  const { entry: _entry, ...standing } = reviewedEntry(entries, h, now);
  return standing;
}

export function isIntentionallyPublicBucket(allowlists: Allowlists, bucket: string): boolean {
  return allowlists.intentionally_public_buckets.includes(bucket);
}

// V-013a: the allowance for an ASG/launch-template tag; undefined when the tag is not allowlisted.
export function weakImdsAllowance(allowlists: Allowlists, tag: string): number | undefined {
  return allowlists.weak_imds_asgs.find((w) => w.asg_or_lt_tag === tag)?.max_count;
}
