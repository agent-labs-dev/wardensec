import { type AssuranceKeeper, censusAtFloor, effectiveFloor, floorRowFor, type PolicyReader } from "./assurance.js";
import type { AuthorityClass, AuthorityKind, KindClass } from "./body.js";
import {
  type BaselineRule,
  baselineLockSeconds,
  baselineWindow,
  capWindow,
  effectiveCaps,
  pastCap,
  type RunFacts,
  withinCap,
} from "./caps.js";
import { type AwsInstant, earlyOf, fromLastModified, type Now } from "./clock.js";
import { frozenMaySign } from "./freeze.js";
import type { LockFacts } from "./kinds/index.js";
import type { AssuranceFacts, PolicyClass } from "./policykeys.js";
import {
  type ConfiguredQuorums,
  census,
  countQuorum,
  type KeeperView,
  type QuorumCount,
  quorumNeed,
  type Signer,
  type SignerRefusal,
} from "./quorum.js";
import { censusDropUnavailableUntil, type SoloRefusal, soloUnavailable } from "./solo.js";
import { AWAY_KEY, awayHoldUntil, awayNow, mayLowerBelowFloor } from "./sologuards.js";
import type { Json } from "./strictjson.js";
import { KEY_CLASSES, type KeyClass } from "./webauthn.js";

export const CHANGE_WAIT_ROWS = Object.freeze([
  "restraint",
  "loud",
  "quiet",
  "access",
  "root",
  "root.long",
  "assurance.long",
  "assurance.away_end",
] as const);

export type ChangeWaitRowId = (typeof CHANGE_WAIT_ROWS)[number];

export type ChangeWaitRefusal = "no_keepers" | "below_floor" | "credential_frozen" | "census_drop_unavailable";

export interface ChangeWaitSigner {
  readonly keeper_id: string;
  readonly credential_ids: readonly string[];
}

export type ChangeWaitRow =
  | {
      readonly available: true;
      readonly keepers: number;
      readonly quorum: number;
      readonly solo: boolean;
      readonly lock_s: number;
      readonly floor: KeyClass;
      readonly signers: readonly ChangeWaitSigner[];
    }
  | {
      readonly available: false;
      readonly reason: ChangeWaitRefusal;
      readonly until_ms: number | null;
      readonly keepers: number;
      readonly floor: KeyClass;
      readonly signers: readonly [];
    };

export interface ChangeWaits {
  readonly at_ms: number;
  readonly rows: Readonly<Record<ChangeWaitRowId, ChangeWaitRow>>;
  readonly capped: readonly string[];
  readonly past_cap_s: number;
  readonly first_week: {
    readonly from_ms: number;
    readonly until_ms: number;
    readonly lock_s: number;
    readonly runs: readonly { readonly run_id: string; readonly at_ms: number }[];
  } | null;
  readonly solo_notice: boolean;
  readonly away_hold_until_ms: number | null;
  readonly away_now: boolean;
}

/** Each keeper's live and frozen key classes and the effective authority floor at `read`, as `fold()` reads them. */
export function assuranceFactsOf(views: readonly KeeperView[], read: PolicyReader): AssuranceFacts {
  const keepers: AssuranceKeeper[] = views.map((k) => ({
    confirmed: k.state === "confirmed",
    live: k.credentials.filter((c) => c.state === "live").map((c) => c.key_class ?? "synced"),
    frozen: k.credentials.filter((c) => c.state === "frozen").map((c) => c.key_class ?? "synced"),
  }));
  return { keepers, floor_authority: effectiveFloor("authority", read) };
}

/**
 * The key floor a record's signers must meet in `fold()`: a looser `assurance.*` row drops to `synced` only when no
 * confirmed keeper holds a live or frozen key at the floor (`mayLowerBelowFloor`).
 */
export function recordFloorOf(
  kind: AuthorityKind,
  cls: KindClass,
  read: PolicyReader,
  payload: { readonly kind: string; readonly key?: string },
  facts: LockFacts,
  keepers: readonly KeeperView[],
): KeyClass {
  const floor = effectiveFloor(floorRowFor(kind, cls), read);
  const looser = facts.long === true || facts.away_end === true;
  if (payload.kind !== "policy" || payload.key?.startsWith("assurance.") !== true || !looser) return floor;
  return mayLowerBelowFloor(censusAtFloor(assuranceFactsOf(keepers, read).keepers, floor)) ? KEY_CLASSES[0] : floor;
}

/** The exact signer, census and post-drop admission check `fold()` runs on every decision record. */
export function admitDecision(i: {
  readonly kind: AuthorityKind;
  readonly cls: AuthorityClass;
  readonly author: string;
  readonly subject: string | null;
  readonly signer: Signer;
  readonly target_quieting?: boolean;
  readonly own_credential?: boolean;
  readonly views: readonly KeeperView[];
  readonly quorums: ConfiguredQuorums;
  readonly floor: KeyClass;
  readonly at: AwsInstant;
  readonly censusDrops: readonly number[];
}):
  | { readonly ok: true; readonly count: QuorumCount; readonly frozen_may_sign: boolean }
  | { readonly ok: false; readonly reason: SignerRefusal | "no_keepers" | SoloRefusal } {
  const frozen_may_sign = frozenMaySign({
    kind: i.kind,
    target_quieting: i.target_quieting === true,
    ...(i.own_credential === undefined ? {} : { own_credential: i.own_credential }),
  });
  const count = countQuorum({
    kind: i.kind,
    cls: i.cls,
    author: i.author,
    subject: i.subject,
    signers: [i.signer],
    keepers: i.views,
    frozen_may_sign,
    configured: i.quorums,
    floor: i.floor,
  });
  if (count.refused[0] !== undefined) return { ok: false, reason: count.refused[0].reason };
  if (!count.need.available) return { ok: false, reason: "no_keepers" };
  const unavailable = soloUnavailable(i.cls, count.need.solo, i.at, i.censusDrops);
  if (unavailable !== null) return { ok: false, reason: unavailable };
  return { ok: true, count, frozen_may_sign };
}

/** When an active `census_drop_unavailable` window ends at `at`, or null when none covers `at`. */
export function censusDropUntil(at: AwsInstant, censusDrops: readonly number[]): number | null {
  let until: number | null = null;
  for (const t of censusDrops) {
    const end = censusDropUnavailableUntil(t);
    if (at >= t && at < end && (until === null || end > until)) until = end;
  }
  return until;
}

export interface ChangeWaitsInput {
  readonly lockFor: (cls: AuthorityClass, facts: LockFacts, solo: boolean) => number;
  readonly readPolicy: PolicyReader;
  readonly views: readonly KeeperView[];
  readonly quorums: ConfiguredQuorums;
  readonly censusDrops: readonly number[];
  readonly decisions: readonly {
    readonly author: string;
    readonly counted?: { readonly kind: string; readonly at_ms: number };
  }[];
  readonly unlockedCaps: Json;
  readonly baselineRule: BaselineRule;
  readonly runFacts: RunFacts | null;
  readonly soloLengthened: boolean;
  readonly hasWitness: boolean;
  readonly awayUntil: Json;
}

const ROW_SPECS: readonly (readonly [ChangeWaitRowId, PolicyClass, LockFacts, string])[] = [
  ["restraint", "restraint", {}, ""],
  ["loud", "loud", {}, ""],
  ["quiet", "quiet", {}, ""],
  ["access", "access", {}, ""],
  ["root", "root", {}, ""],
  ["root.long", "root", { long: true }, ""],
  ["assurance.long", "root", { long: true }, "assurance.key_floor.authority"],
  ["assurance.away_end", "root", { away_end: true }, AWAY_KEY],
];

/** The first-week window as FoldState shows it, or nothing when the facts prove none. */
export function baselineView(
  facts: RunFacts | null,
  rule: BaselineRule,
  now: Now,
  lengthened: boolean,
): {
  readonly baseline?: {
    readonly from_ms: number;
    readonly until_ms: number;
    readonly lock_s: number;
    readonly open: boolean;
  };
} {
  const w = baselineWindow(facts, rule);
  if (w === null) return {};
  return {
    baseline: Object.freeze({
      from_ms: w.from_ms,
      until_ms: w.until_ms,
      open: !lengthened && now.late >= w.from_ms && now.late < w.until_ms,
      lock_s: baselineLockSeconds(rule),
    }),
  };
}

function rowAdmission(
  input: ChangeWaitsInput,
  at: AwsInstant,
  cls: PolicyClass,
  facts: LockFacts,
  key: string,
): ChangeWaitRow {
  const kind = "policy.change";
  const floor = recordFloorOf(kind, cls, input.readPolicy, { kind: "policy", key }, facts, input.views);
  const keepers = census(input.views, null, floor);
  const need = quorumNeed(kind, cls, keepers, input.quorums);
  const signers: ChangeWaitSigner[] = [];
  const refusals: (SignerRefusal | "no_keepers" | SoloRefusal)[] = [];
  for (const kv of input.views) {
    if (kv.state !== "confirmed") continue;
    const credential_ids: string[] = [];
    for (const cv of kv.credentials) {
      if (cv.state !== "live" && cv.state !== "frozen") continue;
      const adm = admitDecision({
        kind,
        cls,
        author: kv.keeper_id,
        subject: null,
        signer: { keeper_id: kv.keeper_id, credential_id: cv.credential_id },
        views: input.views,
        quorums: input.quorums,
        floor,
        at,
        censusDrops: input.censusDrops,
      });
      if (adm.ok) credential_ids.push(cv.credential_id);
      else refusals.push(adm.reason);
    }
    if (credential_ids.length > 0) {
      signers.push(Object.freeze({ keeper_id: kv.keeper_id, credential_ids: Object.freeze(credential_ids) }));
    }
  }
  if (signers.length > 0 && need.available) {
    return Object.freeze({
      available: true,
      keepers: need.census,
      quorum: need.need,
      solo: need.solo,
      lock_s: input.lockFor(cls, facts, need.solo),
      floor,
      signers: Object.freeze(signers),
    });
  }
  const reason: ChangeWaitRefusal = refusals.includes("census_drop_unavailable")
    ? "census_drop_unavailable"
    : refusals.includes("below_floor")
      ? "below_floor"
      : refusals.includes("credential_frozen")
        ? "credential_frozen"
        : "no_keepers";
  return Object.freeze({
    available: false,
    reason,
    until_ms: reason === "census_drop_unavailable" ? censusDropUntil(at, input.censusDrops) : null,
    keepers,
    floor,
    signers: Object.freeze([] as const),
  });
}

/** Preview of every wait, admission rule and post-lock hold a `policy.change` signed now meets, from `fold()`. */
export function changeWaitsView(input: ChangeWaitsInput, now: Now): { readonly change_waits: ChangeWaits } {
  const at_ms = earlyOf(now);
  const at = fromLastModified(at_ms);
  const rows = {} as Record<ChangeWaitRowId, ChangeWaitRow>;
  for (const [id, cls, facts, key] of ROW_SPECS) {
    rows[id] = rowAdmission(input, at, cls, facts, key);
  }
  const day = capWindow(now.late);
  const used = new Map<string, number>();
  for (const x of input.decisions) {
    if (x.counted?.kind === "authority" && capWindow(x.counted.at_ms) === day) {
      used.set(x.author, (used.get(x.author) ?? 0) + 1);
    }
  }
  const cap = effectiveCaps(input.unlockedCaps).authority;
  const capped = [...used]
    .filter(([, n]) => !withinCap(n, cap))
    .map(([a]) => a)
    .sort();
  const w = baselineWindow(input.runFacts, input.baselineRule);
  const fwLock = baselineLockSeconds(input.baselineRule);
  const open =
    w !== null &&
    rows.quiet.available &&
    rows.quiet.solo &&
    fwLock < rows.quiet.lock_s &&
    !input.soloLengthened &&
    now.late >= w.from_ms &&
    now.late < w.until_ms;
  const runs = (input.runFacts?.runs ?? [])
    .filter((r) => !r.critical)
    .map((r) => Object.freeze({ run_id: r.run_id, at_ms: r.at_ms }));
  const first_week = open ? Object.freeze({ ...w, lock_s: fwLock, runs: Object.freeze(runs) }) : null;
  const past = pastCap("authority", false);
  const past_cap_s = past.kind === "lock" ? past.lock_s : 0;
  const soloLocked = Object.values(rows).some((r) => r.available && r.solo && r.lock_s > 0);
  const solo_notice = input.hasWitness && soloLocked;
  const away = awayHoldUntil(input.awayUntil);
  const away_hold_until_ms = soloLocked && away !== null && away > at_ms ? away : null;
  const away_now = awayNow(input.awayUntil, now);
  return {
    change_waits: Object.freeze({
      at_ms,
      rows: Object.freeze(rows),
      capped: Object.freeze(capped),
      past_cap_s,
      first_week,
      solo_notice,
      away_hold_until_ms,
      away_now,
    }),
  };
}
