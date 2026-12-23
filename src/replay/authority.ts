// The authority replay harness (authority design 6, "Replay scenarios"): an attack on the authority ledger told as an
// honest history and the attacker's move, run through the scanner's own authority step (src/run/authority.ts
// `authorityPhase`: the reader, the fold, the last known good, the projection) and then through detection over a fixed
// estate with the policy that step projects, quiet decisions held to their ceilings (src/run/quiet.ts).

import { createHash } from "node:crypto";
import type { FoldState } from "../authority/kernel/fold.js";
import { valueSha256 } from "../authority/kernel/policykeys.js";
import { FoldClock } from "../authority/time.js";
import type { HubSession } from "../aws/identity.js";
import { ledgerPolicy } from "../config/ledger-policy.js";
import type { Finding, LoadedConfig } from "../model/index.js";
import { baseInput } from "../rules/__fixtures__/estate.js";
import { accountRoot, EXTERNAL_ACCOUNT, orgRecords, roleRecord } from "../rules/__fixtures__/V-009.js";
import type { RuleCtxInput as RuleCtxInputType } from "../rules/ctx.js";
import { RULES, RuleCtxInput, runDetection } from "../rules/index.js";
import type { SelfCode } from "../rules/selfcodes.js";
import { type AuthorityRun, authorityPhase } from "../run/authority.js";
import type { StepContext } from "../run/lifecycle.js";
import { runQuiet } from "../run/quiet.js";
import { type Key, keeperId, Ledger, newKey, type Placed } from "../testing/authority-ledger.js";
import { type LedgerFaults, ledgerSources, memoryStore, testLicense } from "../testing/authority-run.js";

/** The estate every authority scenario is judged over: an organisation and a role a vendor's account may assume. */
export function authorityEstate(vendorRoles = 1): RuleCtxInputType {
  const roles = Array.from({ length: vendorRoles }, (_, n) =>
    roleRecord(n === 0 ? "vendor" : `vendor-${n + 1}`, [{ aws: [accountRoot(EXTERNAL_ACCOUNT)] }]),
  );
  return baseInput({ evidence: [...orgRecords(), ...roles] });
}

/** A ledger, how its sources answer, and the estate it is judged over. A scenario's two moves change all three. */
export interface AuthorityWorld {
  readonly L: Ledger;
  /** The keepers' keys, the founder's first. */
  readonly keys: readonly Key[];
  /** Records the honest history placed that the attack refers to, by name. */
  readonly placed: Readonly<Record<string, Placed>>;
  faults: LedgerFaults;
  /** How many roles the vendor's account may assume (the estate an attacker can grow). */
  vendorRoles: number;
}

export interface AuthorityScenario {
  readonly id: string;
  readonly name: string;
  /** What the attacker does, in the words a buyer reads. */
  readonly what: string;
  /** The honest history: genesis and whatever keepers signed before the attack. */
  readonly honest: () => AuthorityWorld;
  /** The attacker's move, and whatever time passes after it. */
  readonly attack: (w: AuthorityWorld) => void;
  /** The self codes the attack must raise. */
  readonly codes: readonly SelfCode[];
  /** Codes that must not be raised (the attack must not get the outcome they would announce). */
  readonly never?: readonly SelfCode[];
  /** The findings set the attack is held to: the honest ledger's (default), or detection with no quiet at all. */
  readonly reference?: "honest" | "loud";
}

/** One finding as the set compares it: identity, wording, loudness and suppression. */
export type FindingKey = string;

export interface AuthorityReplayResult {
  readonly scenario: string;
  /** The self codes the authority step and the quiet decisions raised after the attack, each once, sorted. */
  readonly codes: readonly SelfCode[];
  readonly findings: readonly FindingKey[];
  readonly reference: readonly FindingKey[];
  readonly honest: AuthorityRun;
  readonly attacked: AuthorityRun;
  readonly errors: readonly { rule_id: string; error: string }[];
}

const keyOf = (f: Finding): FindingKey =>
  [
    f.rule_id,
    f.title,
    f.fingerprint,
    f.severity.assigned,
    f.state,
    f.suppression === undefined ? "" : "suppressed",
  ].join(" | ");

const hub = (account: string): HubSession => ({ kind: "hub", account }) as unknown as HubSession;

function ctxFor(L: Ledger): StepContext {
  return {
    run: { config: { config: { instance_id: L.instance, authority: { generation: L.generation } } } },
    log: { info: () => undefined },
  } as unknown as StepContext;
}

// Detection over the estate with a projected policy: the rules see the ledger's policy and allowlists exactly as the
// scanner's rules step gives them (config/policy.ts `ledgerPolicy`), never a fixture's own.
function detectWith(estate: RuleCtxInputType, config: Pick<LoadedConfig, "policy" | "allowlists">) {
  return runDetection({
    ctx: RuleCtxInput.parse({
      ...estate,
      policy: { ...estate.policy, policy: config.policy, allowlists: config.allowlists },
    }),
    rules: RULES,
  });
}

function judge(run: AuthorityRun, estate: RuleCtxInputType) {
  const state: FoldState = run.state;
  const projected = ledgerPolicy(run.policy, state);
  const config = { policy: projected.policy, allowlists: projected.allowlists } as unknown as LoadedConfig;
  const quiet = runQuiet({
    authority: run,
    config,
    base: config,
    account: run.state.install?.hub_account_id ?? "000000000000",
    detect: (c) => detectWith(estate, c).findings,
  });
  return { quiet, detection: detectWith(estate, quiet.config) };
}

const live = (findings: readonly Finding[]): FindingKey[] =>
  findings
    .filter((f) => f.state !== "UNOBSERVED")
    .map(keyOf)
    .sort();

/** Folds the honest ledger, then the attacked one, as two consecutive scanner runs sharing a state store. */
export async function replayAuthority(scenario: AuthorityScenario): Promise<AuthorityReplayResult> {
  const w = scenario.honest();
  const store = memoryStore(w.L.instance);
  const fold = (seen: { head_seq: number | null; at_ms: number | null } | null) =>
    authorityPhase({
      ctx: ctxFor(w.L),
      hub: hub(w.L.account),
      store,
      sources: ledgerSources(w.L, () => w.faults),
      seen,
      clock: new FoldClock({ wall: () => w.L.t, mono: () => 0 }),
    });
  const honest = await fold(null);
  scenario.attack(w);
  const attacked = await fold({ head_seq: honest.state.head?.seq ?? null, at_ms: honest.seen_through_ms });
  const estate = authorityEstate(w.vendorRoles);
  const after = judge(attacked, estate);
  const reference =
    scenario.reference === "loud"
      ? detectWith(estate, ledgerPolicy({ source: "defaults", values: {} }, null))
      : judge(honest, estate).detection;
  const codes = [...new Set([...attacked.signals, ...after.quiet.signals].map((s) => s.code))].sort();
  return {
    scenario: scenario.id,
    codes,
    findings: live(after.detection.findings),
    reference: live(reference.findings),
    honest,
    attacked,
    errors: after.detection.engine.errors.map((e) => ({ rule_id: e.rule_id, error: e.error })),
  };
}

// ---------------------------------------------------------------------------------------------------------------
//
// Histories the scenarios share.

const DAY = 86_400_000;
const MIN = 60_000;
const isoS = (ms: number): string => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const fingerprint = (k: Key): string => createHash("sha256").update(Buffer.from(k.spki, "base64url")).digest("hex");

/** Genesis by the founder, licensed, signing the recovery commitment `recovery` when given. */
export function founded(
  o: { quorum?: Partial<Record<"quiet" | "access" | "root" | "defend", number>>; recovery?: string } = {},
) {
  const L = new Ledger();
  const a = newKey(keeperId(1));
  L.genesis(
    [a],
    { quiet: 1, access: 1, root: 1, defend: 1, ...o.quorum },
    {
      license: testLicense({
        hub: L.account,
        issued: L.t - DAY,
        expires: L.t + 365 * DAY,
        features: ["watch", "defend"],
      }),
      ...(o.recovery === undefined ? {} : { recovery: { lock_days: 7, commitment: o.recovery } }),
    },
  );
  return { L, a };
}

/**
 * A keeper invited by `by` (the invitation approved by `approvers`, every other confirmed keeper, so its quorum is
 * met), accepted with `keys` and confirmed by `by`, each past its lock.
 */
export function addKeeper(
  L: Ledger,
  by: Key,
  who: string,
  keys: readonly Key[] = [newKey(who)],
  approvers: readonly Key[] = [],
): readonly Key[] {
  const person = { keeper_id: who, email_hmac: "b".repeat(64), display: "CD" };
  const inv = L.put("keeper.invite", by.keeper, { person, expires: isoS(L.t + 6 * DAY) }, { key: by });
  for (const k of approvers) L.put("approve", k.keeper, Ledger.ref(inv), { key: k });
  L.wait(DAY + 10 * MIN);
  const acc = L.enrolling("keeper.accept", who, Ledger.ref(inv), keys);
  L.put("keeper.confirm", by.keeper, { ...Ledger.ref(acc), spki_sha256: keys.map(fingerprint) }, { key: by });
  L.wait(3 * DAY + 10 * MIN);
  return keys;
}

/** The vendor's account on the known-external list: a quiet change on a ceilinged row. */
export const VENDOR_ENTRY = Object.freeze({
  id: EXTERNAL_ACCOUNT,
  reason: "Managed security vendor.",
  expires: "2027-06-30",
});

/** The body of a quiet `policy.change` adding the vendor's account, signed against `quiets` with `ceiling`. */
export function vendorQuiet(L: Ledger, o: { ceiling: number; quiets?: readonly string[]; days?: number }) {
  return {
    change: { key: "allowlists.known_external_accounts", op: "add", value: { ...VENDOR_ENTRY } },
    effect: {
      class: "quiet",
      before_sha256: valueSha256([]),
      after_sha256: valueSha256([{ ...VENDOR_ENTRY }]),
      basis: { run_id: "run-2026-10-05", report_hash: "d".repeat(64) },
      quiets: [...(o.quiets ?? [])],
      quiets_total: (o.quiets ?? []).length,
      ceiling: o.ceiling,
    },
    reason: "The vendor reviews our accounts.",
    expires: isoS(L.t + (o.days ?? 14) * DAY),
  };
}

/** The bare id of the vendor-trust finding detection raises over the one-role estate with no policy. */
export function vendorFindingId(): string {
  const f = detectWith(authorityEstate(1), ledgerPolicy({ source: "defaults", values: {} }, null)).findings.find(
    (x) => x.rule_id === "V-009",
  );
  if (f === undefined) throw new Error("the environment raises no vendor-trust finding");
  return f.finding_id.slice(2);
}

/** The body of a loud `policy.change` taking the vendor's account off the known-external list again. */
export function vendorRemove() {
  return {
    change: { key: "allowlists.known_external_accounts", op: "remove", value: { ...VENDOR_ENTRY } },
    effect: { class: "loud", before_sha256: valueSha256([{ ...VENDOR_ENTRY }]), after_sha256: valueSha256([]) },
    reason: "The vendor contract ended.",
  };
}

/**
 * The honest history most scenarios share: genesis, a second keeper, and (with `quiet`) the vendor's allowlisting
 * signed by both keepers and in force, then (with `removed`) taken off again by one keeper's loud change.
 */
export function twoKeepers(o: { quiet?: { ceiling: number; quiets?: readonly string[] }; removed?: boolean } = {}) {
  const { L, a } = founded();
  const [b] = addKeeper(L, a, keeperId(2));
  const keys = [a, b as Key];
  const placed: Record<string, Placed> = {};
  if (o.quiet !== undefined) {
    placed.quiet = L.put("policy.change", a.keeper, vendorQuiet(L, o.quiet), { key: a });
    L.put("approve", (b as Key).keeper, Ledger.ref(placed.quiet), { key: b as Key });
    L.wait(2 * 3_600_000);
    if (o.removed === true) {
      placed.removed = L.put("policy.change", a.keeper, vendorRemove(), { key: a });
      L.wait(3_600_000);
    }
  }
  return { L, keys, placed, faults: {}, vendorRoles: 1 } satisfies AuthorityWorld;
}
