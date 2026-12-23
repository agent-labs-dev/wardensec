import { type Advisory, type RecordLine, recordKey } from "./format.js";

// The diff guard (planned limits do not exist, so it is built here).

export const MAX_RECORDS = 500;
export const MAX_ESTATE_SHARE = 0.02;

/** One change a file makes to one (identity, advisory) record. `next` null: a snapshot left the record out. */
export type Change = { key: string; identity: string; prev: Advisory | undefined; next: Advisory | null };

export type HoldReason = "volume" | "exploited";
export type Held = { key: string; identity: string; next: Advisory | null; reason: HoldReason; since: string };
export type GuardState = { held: ReadonlyMap<string, Held> };
export const emptyGuard = (): GuardState => ({ held: new Map() });

export type GuardResult = {
  /** The changes that apply now, in input order. */
  apply: Change[];
  /** The changes held until a snapshot repeats them. */
  held: Held[];
  /** Held changes an incoming snapshot repeated: they apply now. */
  released: Held[];
  state: GuardState;
  /** ADVISORIES_DIFF_HELD with counts when anything new is held; null otherwise. Counts only, never record text. */
  notice: { code: "ADVISORIES_DIFF_HELD"; held: number; volume: boolean; exploited: number } | null;
};

/** KEV, curated or exploit facts: an advisory people are known to be exploiting, or a curator vouched for. */
export function exploited(a: Advisory | undefined): boolean {
  if (a === undefined) return false;
  const x = a.exploitation;
  return x.kev !== undefined || x.curated !== undefined || x.refs.length > 0 || a.curated !== undefined;
}

const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);
/** Every element of `prev` appears in `next`, compared by value. */
const covers = <T>(prev: readonly T[] | undefined, next: readonly T[] | undefined) =>
  (prev ?? []).every((p) => (next ?? []).some((n) => same(p, n)));
/** Distro statuses that say the target is not affected: moving away from one of these widens, never narrows. */
const UNAFFECTED = new Set(["fixed", "not_affected", "ignored"]);

/** Whether `next` still covers everything `prev` covered: every affect's target, range, version and artefact. */
export function affectsCovered(prev: Advisory, next: Advisory): boolean {
  if (prev.kind !== next.kind) return false;
  return prev.affects.every((p) =>
    next.affects.some(
      (n) =>
        same(p.target, n.target) &&
        covers(p.ranges, n.ranges) &&
        covers(p.versions, n.versions) &&
        covers(p.artefacts, n.artefacts) &&
        covers(p.squat_versions, n.squat_versions) &&
        (p.distro_status === n.distro_status ||
          (p.distro_status !== undefined && UNAFFECTED.has(p.distro_status)) ||
          (n.distro_status !== undefined && !UNAFFECTED.has(n.distro_status))),
    ),
  );
}

/** Whether `next` keeps every KEV, curated and exploitation fact `prev` carried. */
function exploitationKept(prev: Advisory, next: Advisory): boolean {
  const p = prev.exploitation;
  const n = next.exploitation;
  if (p.kev !== undefined && n.kev === undefined) return false;
  if (p.curated !== undefined && n.curated !== p.curated) return false;
  if (prev.curated !== undefined && next.curated === undefined) return false;
  return covers(p.refs, n.refs);
}

/** Whether a change withdraws (explicitly, or by a snapshot's omission) or narrows the record it replaces. */
export function removes(c: Change): boolean {
  if (c.prev === undefined) return false;
  if (c.next === null) return true;
  if (c.next.withdrawn !== undefined && c.prev.withdrawn === undefined) return true;
  const n = c.next.narrowed;
  const p = c.prev.narrowed;
  if (n !== undefined && (p === undefined || n.at !== p.at || n.by !== p.by)) return true;
  return !affectsCovered(c.prev, c.next) || !exploitationKept(c.prev, c.next);
}

/** What a held change's outcome is, for "repeats": gone, or the record's withdrawal, marker, coverage and facts. */
const outcome = (a: Advisory | null) =>
  a === null
    ? null
    : {
        withdrawn: a.withdrawn,
        narrowed: a.narrowed,
        kind: a.kind,
        affects: a.affects.map((f) => [f.target, f.ranges, f.versions, f.artefacts, f.squat_versions, f.distro_status]),
        exploitation: a.exploitation,
        curated: a.curated !== undefined,
      };

/** The same outcome for a record, so a snapshot "repeats" a held change: both gone, or the same removal. */
function repeats(h: Held, c: Change | undefined): boolean {
  if (c === undefined) return false;
  return same(outcome(h.next), outcome(c.next));
}

/** Guards one file's changes. */
export function guard(
  state: GuardState,
  changes: readonly Change[],
  opts: {
    kind: "delta" | "catchup" | "snapshot";
    estateIdentities: number;
    inEstate: (id: string) => boolean;
    label: string;
  },
): GuardResult {
  const held = new Map(state.held);
  const released: Held[] = [];
  const byKey = new Map(changes.map((c) => [c.key, c]));
  if (opts.kind === "snapshot") {
    for (const h of state.held.values()) {
      if (repeats(h, byKey.get(h.key))) {
        released.push(h);
        held.delete(h.key);
      }
    }
  }
  const releasedKeys = new Set(released.map((h) => h.key));
  const fresh = changes.filter((c) => !releasedKeys.has(c.key));
  const removing = fresh.filter(removes);
  const touched = new Set(removing.map((c) => c.identity).filter((id) => opts.inEstate(id)));
  const volume =
    removing.length > MAX_RECORDS ||
    (opts.estateIdentities > 0 && touched.size > opts.estateIdentities * MAX_ESTATE_SHARE);
  const nowHeld: Held[] = [];
  const apply: Change[] = [];
  for (const c of fresh) {
    const reason: HoldReason | null = !removes(c)
      ? null
      : exploited(c.prev) || exploited(c.next ?? undefined)
        ? "exploited"
        : volume
          ? "volume"
          : null;
    if (reason === null) {
      // A change that supersedes a held one (the source restored the record, say) clears that hold.
      held.delete(c.key);
      apply.push(c);
    } else {
      const h: Held = {
        key: c.key,
        identity: c.identity,
        next: c.next,
        reason,
        since: state.held.get(c.key)?.since ?? opts.label,
      };
      held.set(c.key, h);
      nowHeld.push(h);
    }
  }
  for (const h of released) apply.push(byKey.get(h.key) as Change);
  // The notice speaks once per hold: a change already held when this file arrived (a run rebuilding its view from the
  // same snapshot and deltas) is held again, silently.
  const newlyHeld = nowHeld.filter((h) => !state.held.has(h.key));
  const exploitedCount = newlyHeld.filter((h) => h.reason === "exploited").length;
  return {
    apply,
    held: nowHeld,
    released,
    state: { held },
    notice:
      newlyHeld.length > 0
        ? { code: "ADVISORIES_DIFF_HELD", held: newlyHeld.length, volume, exploited: exploitedCount }
        : null,
  };
}

/** The changes a delta or catch-up makes against what the install holds. `current` looks a record up by its key. */
export function changesOf(lines: readonly RecordLine[], current: (key: string) => Advisory | undefined): Change[] {
  return lines.map((l) => {
    const key = recordKey(l);
    return { key, identity: l.identity, prev: current(key), next: l.advisory };
  });
}

/** The changes a snapshot makes: every record it carries, and every record held now that it leaves out. */
export function snapshotChanges(
  lines: readonly RecordLine[],
  current: ReadonlyMap<string, { identity: string; advisory: Advisory }>,
): Change[] {
  const out = changesOf(lines, (k) => current.get(k)?.advisory);
  const carried = new Set(out.map((c) => c.key));
  for (const [key, r] of current) {
    if (!carried.has(key)) out.push({ key, identity: r.identity, prev: r.advisory, next: null });
  }
  return out;
}
