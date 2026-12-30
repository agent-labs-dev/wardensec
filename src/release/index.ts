import {
  countSignatures,
  type Fail,
  isIso,
  posInt,
  type RootRecord,
  type RootState,
  recordLines,
  sha256Hex,
  thresholdMet,
} from "./root.js";

// The release index: a hash chain of signed lists, append-only for `release` and `revoke` lines, with a `minimum` that
// never decreases and an expiry at most 92 days after issue.

export const INDEX_NAMESPACE = "wardensec-index-v1";
export const MAX_EXPIRY_DAYS = 92;
export const REVOKE_REASONS = ["cve", "broken", "withdrawn"] as const;

export type IndexCode =
  | "RECORD_FORMAT"
  | "INDEX_GRAMMAR"
  | "INDEX_EXPIRY_TOO_LONG"
  | "INDEX_ROOT_UNKNOWN"
  | "INDEX_ROOT_REGRESSED"
  | "INDEX_UNSIGNED"
  | "SIGNATURE_COUNTER_REGRESSED"
  | "SIGNATURE_SERIAL_REGRESSED"
  | "ROOT_CUSTODY_DUPLICATE"
  | "INDEX_GENESIS"
  | "INDEX_ROLLBACK"
  | "INDEX_GAP"
  | "INDEX_HISTORY_FORKED"
  | "INDEX_NOT_APPEND_ONLY"
  | "INDEX_MINIMUM_REGRESSED"
  | "INDEX_EXPIRED"
  | "INDEX_RESET_TARGET"
  | "INDEX_RESET_ROOT"
  | "INDEX_ISSUED_REGRESSED"
  | "INDEX_ISSUED_FUTURE"
  | "INDEX_RELEASE_PREDATED";

export const CHANNELS = ["stable", "candidate"] as const;
export type Channel = (typeof CHANNELS)[number];

export type IndexRelease = {
  name: string;
  seq: number;
  sha256: string;
  /** The date asserted by the index signer, which cannot precede the release record’s `created` date. */
  date: string;
  channel: Channel;
  line: string;
};
export type IndexRevoke = { name: string; reason: (typeof REVOKE_REASONS)[number]; line: string };
export type IndexWithdraw = { seq: number; line: string };
// 4.2: a signed rule pack's line, `rulepack <serial> <sha256> <issued>`, and the lines that take one back while pending
// (`rulepack-withdraw <serial>`) or revoke it (`rulepack-revoke <serial> <reason>`).
export type IndexRulePack = { serial: number; sha256: string; issued: string; line: string };
export type IndexPackRevoke = { serial: number; reason: (typeof REVOKE_REASONS)[number]; line: string };
export type IndexPackWithdraw = { serial: number; line: string };

export type IndexRecord = {
  serial: number;
  /** sha256 hex of the previous index's exact bytes, or null for serial 1 (`prev genesis`). */
  prev: string | null;
  root: number;
  issued: string;
  expires: string;
  releases: IndexRelease[];
  revokes: IndexRevoke[];
  /** Release seqs taken back while pending; append-only. */
  withdraws: IndexWithdraw[];
  /** The signed rule packs the index lists, in ascending serial order. */
  rulepacks: IndexRulePack[];
  packRevokes: IndexPackRevoke[];
  packWithdraws: IndexPackWithdraw[];
  minimum: number;
  installer: string;
  sha256: string;
  bytes: Buffer;
};

export type VerifiedIndex = IndexRecord & {
  /** The release-key kids counted for this index, with each one's signature counter (null for a test key). */
  counted: Map<string, number | null>;
  /** kid -> the newest index this verifier saw it count on: carried from the stored index, updated by this one. */
  seen: Map<string, { serial: number; sha256: string }>;
  /**
   * release seq -> when this verifier first saw that exact line: the `issued` of the first index carrying it, or for a
   * line new against a stored index, the later of that `issued` and the verifier's clock.
   */
  firstIssued: Map<number, string>;
  /** rule pack serial -> when this verifier first saw that exact line, as `firstIssued` is for releases. */
  packFirstIssued: Map<number, string>;
};

const HEX64 = /^[0-9a-f]{64}$/;
/** Unanchored release-name grammar shared by the release tools and verifier, valid in POSIX ERE and JavaScript. */
export const RELEASE_NAME_ERE =
  "v(0|[1-9][0-9]{0,5})\\.(0|[1-9][0-9]{0,5})\\.(0|[1-9][0-9]{0,5})(-(alpha|beta|rc)\\.[1-9][0-9]{0,3})?";
export const RELEASE_NAME = new RegExp(`^${RELEASE_NAME_ERE}$`);
const DAY_MS = 86_400_000;
/** How far an index's `issued` may run ahead of the verifier's clock. */
export const ISSUED_SKEW_MS = 5 * 60_000;

export function parseIndex(bytes: Uint8Array): { ok: true; index: IndexRecord } | Fail<IndexCode> {
  const lines = recordLines(bytes);
  if (lines === null) return { ok: false, code: "RECORD_FORMAT" };
  const bad = { ok: false, code: "INDEX_GRAMMAR" } as const;
  let i = 0;
  const field = (name: string): string | null => {
    const f = (lines[i] ?? "").split(" ");
    if (f.length !== 2 || f[0] !== name) return null;
    i++;
    return f[1] as string;
  };
  if (lines[i++] !== "wardensec-index 1") return bad;
  const serial = posInt(field("serial") ?? undefined);
  const prevRaw = field("prev");
  const root = posInt(field("root") ?? undefined);
  const issued = field("issued");
  const expires = field("expires");
  if (serial === null || prevRaw === null || root === null || issued === null || expires === null) return bad;
  if (!isIso(issued) || !isIso(expires)) return bad;
  const prev = prevRaw === "genesis" ? null : HEX64.test(prevRaw) ? prevRaw : undefined;
  if (prev === undefined) return bad;
  if ((serial === 1) !== (prev === null)) return { ok: false, code: "INDEX_GENESIS" };
  const span = Date.parse(expires) - Date.parse(issued);
  if (span <= 0) return bad;
  if (span > MAX_EXPIRY_DAYS * DAY_MS) return { ok: false, code: "INDEX_EXPIRY_TOO_LONG" };

  const releases: IndexRelease[] = [];
  const names = new Set<string>();
  while (lines[i]?.startsWith("release ")) {
    const line = lines[i++] as string;
    const f = line.split(" ");
    const seq = posInt(f[2]);
    const channel = CHANNELS.find((c) => c === f[5]);
    if (f.length !== 6 || !RELEASE_NAME.test(f[1] as string) || seq === null || channel === undefined) return bad;
    if (!HEX64.test(f[3] as string) || !isIso(f[4] as string)) return bad;
    const last = releases[releases.length - 1];
    if (names.has(f[1] as string) || (last !== undefined && seq <= last.seq)) return bad;
    names.add(f[1] as string);
    releases.push({ name: f[1] as string, seq, sha256: f[3] as string, date: f[4] as string, channel, line });
  }
  const revokes: IndexRevoke[] = [];
  const revoked = new Set<string>();
  while (lines[i]?.startsWith("revoke ")) {
    const line = lines[i++] as string;
    const f = line.split(" ");
    const reason = REVOKE_REASONS.find((r) => r === f[2]);
    if (f.length !== 3 || reason === undefined || !names.has(f[1] as string) || revoked.has(f[1] as string)) return bad;
    revoked.add(f[1] as string);
    revokes.push({ name: f[1] as string, reason, line });
  }
  const withdraws: IndexWithdraw[] = [];
  while ((lines[i] ?? "").split(" ")[0] === "withdraw") {
    const line = lines[i++] as string;
    const f = line.split(" ");
    const seq = posInt(f[1]);
    const last = withdraws[withdraws.length - 1];
    if (f.length !== 2 || seq === null || !releases.some((r) => r.seq === seq)) return bad;
    if (last !== undefined && seq <= last.seq) return bad;
    withdraws.push({ seq, line });
  }
  const rulepacks: IndexRulePack[] = [];
  while ((lines[i] ?? "").split(" ")[0] === "rulepack") {
    const line = lines[i++] as string;
    const f = line.split(" ");
    const serial = posInt(f[1]);
    const last = rulepacks[rulepacks.length - 1];
    if (f.length !== 4 || serial === null || !HEX64.test(f[2] as string) || !isIso(f[3] as string)) return bad;
    if (last !== undefined && serial <= last.serial) return bad;
    rulepacks.push({ serial, sha256: f[2] as string, issued: f[3] as string, line });
  }
  const packRevokes: IndexPackRevoke[] = [];
  while ((lines[i] ?? "").split(" ")[0] === "rulepack-revoke") {
    const line = lines[i++] as string;
    const f = line.split(" ");
    const serial = posInt(f[1]);
    const reason = REVOKE_REASONS.find((r) => r === f[2]);
    const last = packRevokes[packRevokes.length - 1];
    if (f.length !== 3 || serial === null || reason === undefined || !rulepacks.some((p) => p.serial === serial)) {
      return bad;
    }
    if (last !== undefined && serial <= last.serial) return bad;
    packRevokes.push({ serial, reason, line });
  }
  const packWithdraws: IndexPackWithdraw[] = [];
  while ((lines[i] ?? "").split(" ")[0] === "rulepack-withdraw") {
    const line = lines[i++] as string;
    const f = line.split(" ");
    const serial = posInt(f[1]);
    const last = packWithdraws[packWithdraws.length - 1];
    if (f.length !== 2 || serial === null || !rulepacks.some((p) => p.serial === serial)) return bad;
    if (last !== undefined && serial <= last.serial) return bad;
    packWithdraws.push({ serial, line });
  }
  const minRaw = field("minimum");
  const minimum = minRaw === "0" ? 0 : posInt(minRaw ?? undefined);
  const installer = field("installer");
  if (minimum === null || installer === null || !HEX64.test(installer)) return bad;
  if (lines[i++] !== "end" || i !== lines.length) return bad;
  const buf = Buffer.from(bytes);
  return {
    ok: true,
    index: {
      serial,
      prev,
      root,
      issued,
      expires,
      releases,
      revokes,
      withdraws,
      rulepacks,
      packRevokes,
      packWithdraws,
      minimum,
      installer,
      sha256: sha256Hex(buf),
      bytes: buf,
    },
  };
}

export type IndexFile = { bytes: Uint8Array; sigs: readonly (string | Uint8Array)[] };

type IndexOptions = { resetTarget?: Uint8Array | undefined; seenAt?: number | null };

/** Verifies `next` as the successor of `prev` (the newest index this verifier stored, or null for none). */
export function verifyIndex(
  prev: VerifiedIndex | null,
  next: IndexFile,
  roots: RootState,
  now: number | null,
  opts: IndexOptions = {},
): { ok: true; index: VerifiedIndex } | Fail<IndexCode> {
  const r = stepIndex(prev, next, roots, now, opts, "signed");
  return r.ok ? { ok: true, index: r.index } : r;
}

/** The reset that lets `index` extend an older index than the one before it: its own root's, when `prev` names it. */
export function resetOf(index: Pick<IndexRecord, "root" | "prev">, roots: RootState): RootRecord["reset"] {
  const reset = roots.roots.get(index.root)?.reset ?? null;
  return reset !== null && reset.sha256 === index.prev ? reset : null;
}

/**
 * How one index is held. `signed`: its own signatures meet the threshold. `linked`: too few may count now, which `short`
 * then says, because a newer index names it by hash. `stored`: `linked`, for an index this verifier already accepted.
 *
 * A later root carries no reset forward, so `linked` and `stored` read a reset from the root the index names. A reset is
 * spent once history has moved onto its root: after that, only an index already `stored` may set anything aside by it.
 */
type Hold = "signed" | "linked" | "stored";

function stepIndex(
  prev: VerifiedIndex | null,
  next: IndexFile,
  roots: RootState,
  now: number | null,
  opts: IndexOptions,
  hold: Hold,
): { ok: true; index: VerifiedIndex; short: IndexCode | null } | Fail<IndexCode> {
  const parsed = parseIndex(next.bytes);
  if (!parsed.ok) return parsed;
  const index = parsed.index;
  const clock = opts.seenAt ?? now;
  const issuedMs = Date.parse(index.issued);
  if (clock !== null && issuedMs > clock + ISSUED_SKEW_MS) return { ok: false, code: "INDEX_ISSUED_FUTURE" };

  if (prev !== null) {
    if (index.serial < prev.serial) return { ok: false, code: "INDEX_ROLLBACK" };
    if (index.serial === prev.serial) {
      if (index.sha256 !== prev.sha256) return { ok: false, code: "INDEX_HISTORY_FORKED" };
      // The same index again is the freeze case: a mirror replaying the last stored index must still be current.
      const same = fresh(prev, now);
      return same.ok ? { ...same, short: null } : same;
    }
    if (issuedMs < Date.parse(prev.issued)) return { ok: false, code: "INDEX_ISSUED_REGRESSED" };
    // The index the new one must extend: the stored one, or the newest root's reset target.
    let base: IndexRecord = prev;
    const resetting = hold === "signed" ? roots.current : roots.roots.get(index.root);
    const reset = resetting?.reset ?? null;
    if (index.serial === prev.serial + 1 && index.prev === prev.sha256) {
      base = prev;
    } else if (reset !== null && index.prev === reset.sha256) {
      // The stored index is the target only by serial and hash together: the root signed the pair.
      const held = prev.serial === reset.serial && prev.sha256 === reset.sha256;
      const spent = prev.root >= index.root && !held;
      if (index.root !== resetting?.serial || (hold !== "stored" && spent)) {
        return { ok: false, code: "INDEX_RESET_ROOT" };
      }
      if (prev.serial < reset.serial) return { ok: false, code: "INDEX_GAP" };
      if (!held) {
        const target = opts.resetTarget === undefined ? null : parseIndex(opts.resetTarget);
        if (
          target === null ||
          !target.ok ||
          target.index.sha256 !== reset.sha256 ||
          target.index.serial !== reset.serial
        ) {
          return { ok: false, code: "INDEX_RESET_TARGET" };
        }
        base = target.index;
      }
    } else if (index.serial > prev.serial + 1) {
      return { ok: false, code: "INDEX_GAP" };
    } else {
      return { ok: false, code: "INDEX_HISTORY_FORKED" };
    }
    if (index.root < prev.root) return { ok: false, code: "INDEX_ROOT_REGRESSED" };
    const kept = new Set(
      [
        ...index.releases,
        ...index.revokes,
        ...index.withdraws,
        ...index.rulepacks,
        ...index.packRevokes,
        ...index.packWithdraws,
      ].map((r) => r.line),
    );
    if (
      [
        ...base.releases,
        ...base.revokes,
        ...base.withdraws,
        ...base.rulepacks,
        ...base.packRevokes,
        ...base.packWithdraws,
      ].some((r) => !kept.has(r.line))
    ) {
      return { ok: false, code: "INDEX_NOT_APPEND_ONLY" };
    }
    if (index.minimum < base.minimum) return { ok: false, code: "INDEX_MINIMUM_REGRESSED" };
  }

  const record = roots.roots.get(index.root);
  if (record === undefined) return { ok: false, code: "INDEX_ROOT_UNKNOWN" };
  const counted = countSignatures({
    message: index.bytes,
    sigs: next.sigs,
    record,
    role: "release",
    namespace: INDEX_NAMESPACE,
    distrusted: roots.distrusted,
    retired: roots.retired,
    retiredSoftware: roots.retiredSoftware,
    at: { index_serial: index.serial },
  });
  const met = thresholdMet(counted, record, "release");
  const short = met === "met" ? null : met === "short" ? "INDEX_UNSIGNED" : "ROOT_CUSTODY_DUPLICATE";
  if (short !== null && hold === "signed") return { ok: false, code: short };
  if (prev !== null) {
    for (const c of counted) {
      const before = prev.counted.get(c.kid);
      if (c.counter !== null && before !== undefined && before !== null && c.counter <= before) {
        return { ok: false, code: "SIGNATURE_COUNTER_REGRESSED" };
      }
    }
    for (const c of counted) {
      const seen = prev.seen.get(c.kid);
      if (seen !== undefined && index.serial <= seen.serial && index.sha256 !== seen.sha256) {
        return { ok: false, code: "SIGNATURE_SERIAL_REGRESSED" };
      }
    }
  }
  const seen = new Map(prev?.seen ?? []);
  for (const c of counted) {
    const before = seen.get(c.kid);
    if (before === undefined || before.serial < index.serial)
      seen.set(c.kid, { serial: index.serial, sha256: index.sha256 });
  }
  // A line keeps the time this verifier first saw it. With no history that is the held index's `issued`; a line new
  // against the stored index cannot be older than the verifier's clock, whatever `issued` claims.
  const firstIssued = new Map<number, string>();
  const carried = new Set(prev?.releases.map((r) => r.line) ?? []);
  const firstSeen = prev !== null && clock !== null && clock > issuedMs ? new Date(clock).toISOString() : index.issued;
  for (const r of index.releases) {
    const from = carried.has(r.line) ? prev?.firstIssued.get(r.seq) : undefined;
    firstIssued.set(r.seq, from ?? firstSeen);
  }
  const packFirstIssued = new Map<number, string>();
  const carriedPacks = new Set(prev?.rulepacks.map((p) => p.line) ?? []);
  for (const p of index.rulepacks) {
    const from = carriedPacks.has(p.line) ? prev?.packFirstIssued.get(p.serial) : undefined;
    packFirstIssued.set(p.serial, from ?? firstSeen);
  }
  const held = fresh(
    { ...index, counted: new Map(counted.map((c) => [c.kid, c.counter])), seen, firstIssued, packFirstIssued },
    now,
  );
  return held.ok ? { ...held, short } : held;
}

/**
 * Whether a release line of a verified index may be adopted at `now`: only `delay` hours after this verifier first saw
 * it (`firstIssued`), where `delay` is the longer of the delays of the root the index names and the newest root.
 */
export function adoptable(
  index: VerifiedIndex,
  entry: IndexRelease,
  roots: RootState,
  now: number,
): { ok: true; at: number } | (Fail<"INDEX_NOT_YET_ADOPTABLE"> & { at: number }) {
  const hours = Math.max(roots.roots.get(index.root)?.delayHours ?? 0, roots.current.delayHours);
  const at = Date.parse(index.firstIssued.get(entry.seq) ?? index.issued) + hours * 3_600_000;
  return now >= at ? { ok: true, at } : { ok: false, code: "INDEX_NOT_YET_ADOPTABLE", at };
}

/**
 * Whether a rule pack's line may be adopted at `now`: after the same delay a release line waits, from when this
 * verifier first saw it (4.2: "counted under the same...
 */
export function packAdoptable(
  index: VerifiedIndex,
  entry: IndexRulePack,
  roots: RootState,
  now: number,
): { ok: true; at: number } | (Fail<"INDEX_NOT_YET_ADOPTABLE"> & { at: number }) {
  const hours = Math.max(roots.roots.get(index.root)?.delayHours ?? 0, roots.current.delayHours);
  const at = Date.parse(index.packFirstIssued.get(entry.serial) ?? index.issued) + hours * 3_600_000;
  return now >= at ? { ok: true, at } : { ok: false, code: "INDEX_NOT_YET_ADOPTABLE", at };
}

/** Every ok answer passes through here, so no path can hand back an expired index as current. */
function fresh(index: VerifiedIndex, now: number | null): { ok: true; index: VerifiedIndex } | Fail<IndexCode> {
  if (now !== null && now >= Date.parse(index.expires)) return { ok: false, code: "INDEX_EXPIRED" };
  return { ok: true, index };
}

/** Walks a run of indexes from `stored` forward, filling any gap: each must succeed its predecessor. */
export function verifyIndexChain(
  stored: VerifiedIndex | null,
  chain: readonly IndexFile[],
  roots: RootState,
  now: number | null,
  opts: { resetTarget?: Uint8Array } = {},
): { ok: true; index: VerifiedIndex } | Fail<IndexCode> {
  if (chain.length === 0) return stored === null ? { ok: false, code: "INDEX_GRAMMAR" } : fresh(stored, now);
  let at = stored;
  for (const [n, file] of chain.entries()) {
    // Freshness is the last index's question; first-seen and the future-issue check take the clock at every step.
    const r = verifyIndex(at, file, roots, n === chain.length - 1 ? now : null, { ...opts, seenAt: now });
    if (!r.ok) return r;
    at = r.index;
  }
  return { ok: true, index: at as VerifiedIndex };
}

/**
 * The newest index a verifier stored, at the end of its stored run. `short` says why its own signatures do not count
 * under the roots of today, or is null. While it is set, `link` proves nothing current: it is only what a newer signed
 * index must name by hash, and `extendStoredRun` is the one way to a verified index.
 */
export type StoredRun = {
  readonly link: VerifiedIndex;
  readonly short: IndexCode | null;
  /** The bytes a reset may point back to, by SHA-256: every index of the run, and the targets kept beside it. */
  readonly texts: ReadonlyMap<string, Uint8Array>;
};

/** The texts a walk starts with. A reset's target is found by the hash the signed root names, wherever it came from. */
const textsOf = (stored: StoredRun | null, targets: readonly Uint8Array[]): Map<string, Uint8Array> =>
  new Map([...(stored?.texts ?? []), ...targets.map((bytes) => [sha256Hex(bytes), bytes] as const)]);

/** One index onto a run, its bytes added to `texts`. */
function extendRun(
  run: StoredRun | null,
  file: IndexFile,
  roots: RootState,
  now: number | null,
  seenAt: number | null,
  hold: Hold,
  texts: Map<string, Uint8Array>,
): { ok: true; run: StoredRun } | Fail<IndexCode> {
  const parsed = parseIndex(file.bytes);
  const reset = parsed.ok ? resetOf(parsed.index, roots) : null;
  const resetTarget = reset === null ? undefined : texts.get(reset.sha256);
  const r = stepIndex(run?.link ?? null, file, roots, now, { resetTarget, seenAt }, hold);
  if (!r.ok) return r;
  // The stored index offered again adds nothing: whether it is signed stays the stored run's answer.
  if (run !== null && r.index === run.link) return { ok: true, run };
  texts.set(r.index.sha256, r.index.bytes);
  return { ok: true, run: { link: r.index, short: r.short, texts } };
}

/**
 * Walks the indexes this verifier stored, oldest first, by hash link and the append-only rules. A root that distrusts or
 * retires a key an older one was signed with does not unmake it: the index after it names its exact bytes. `targets` are
 * indexes a reset may point back to that the run itself does not hold.
 */
export function linkStoredIndexes(
  files: readonly IndexFile[],
  roots: RootState,
  targets: readonly Uint8Array[] = [],
): { ok: true; stored: StoredRun | null } | Fail<IndexCode> {
  let stored: StoredRun | null = null;
  const texts = textsOf(null, targets);
  for (const file of files) {
    const r = extendRun(stored, file, roots, null, null, "stored", texts);
    if (!r.ok) return r;
    stored = r.run;
  }
  return { ok: true, stored };
}

/**
 * `verifyIndexChain` on a stored run. Whatever the run holds, the newest index of all must be signed to the threshold
 * under these roots; one between is held by the hash the next names, so nothing unsigned is ever the answer.
 */
export function extendStoredRun(
  stored: StoredRun | null,
  chain: readonly IndexFile[],
  roots: RootState,
  now: number | null,
  targets: readonly Uint8Array[] = [],
): { ok: true; index: VerifiedIndex } | Fail<IndexCode> {
  let at = stored;
  const texts = textsOf(stored, targets);
  for (const [n, file] of chain.entries()) {
    const last = n === chain.length - 1;
    const r = extendRun(at, file, roots, last ? now : null, now, last ? "signed" : "linked", texts);
    if (!r.ok) return r;
    at = r.run;
  }
  if (at === null) return { ok: false, code: "INDEX_GRAMMAR" };
  return at.short === null ? fresh(at.link, now) : { ok: false, code: at.short };
}

/**
 * The verified index's entry for a verified release: named by its hash, with the same name, `seq` and channel as the
 * release's own `release.txt`, dated no earlier than its `created`, and its revocation if it has one. A candidate
 * cannot pass as stable, or the reverse.
 */
export function releaseInIndex(
  index: VerifiedIndex,
  release: { release_sha256: string; text: { release: string; seq: number; channel: Channel; created: string } },
):
  | { ok: true; entry: IndexRelease; revoked: IndexRevoke["reason"] | null }
  | Fail<"INDEX_RELEASE_ABSENT" | "INDEX_RELEASE_MISMATCH" | "INDEX_RELEASE_PREDATED"> {
  const entry = index.releases.find((r) => r.sha256 === release.release_sha256);
  if (entry === undefined) return { ok: false, code: "INDEX_RELEASE_ABSENT" };
  const t = release.text;
  if (entry.name !== t.release || entry.seq !== t.seq || entry.channel !== t.channel) {
    return { ok: false, code: "INDEX_RELEASE_MISMATCH" };
  }
  if (Date.parse(entry.date) < Date.parse(t.created)) return { ok: false, code: "INDEX_RELEASE_PREDATED" };
  return { ok: true, entry, revoked: revocationOf(index, entry) };
}

export const PUBLICATION_HEADER = "Warden-Published-At";
export const PUBLICATION_HOLD_MS = 72 * 3_600_000;

/** Evaluate a receipt read as one response from the authenticated release origin. */
export function publicationAge(
  entry: Pick<IndexRelease, "sha256">,
  receipt: { bytes: Uint8Array; publishedAt: string | null } | null,
  now: number,
):
  | { ok: true; at: number }
  | Fail<"RELEASE_PUBLICATION_UNPROVEN" | "RELEASE_HASH">
  | (Fail<"RELEASE_TOO_YOUNG"> & { at: number }) {
  if (receipt === null) return { ok: false, code: "RELEASE_PUBLICATION_UNPROVEN" };
  if (sha256Hex(receipt.bytes) !== entry.sha256) return { ok: false, code: "RELEASE_HASH" };
  const { publishedAt } = receipt;
  if (publishedAt === null || !isIso(publishedAt)) return { ok: false, code: "RELEASE_PUBLICATION_UNPROVEN" };
  const published = Date.parse(publishedAt);
  if (!Number.isFinite(now) || published > now || published < 0)
    return { ok: false, code: "RELEASE_PUBLICATION_UNPROVEN" };
  const at = published + PUBLICATION_HOLD_MS;
  return now >= at ? { ok: true, at } : { ok: false, code: "RELEASE_TOO_YOUNG", at };
}

/**
 * A release's revocation reason. A `withdraw` of its seq comes first: a release takes one `revoke` line only, so a
 * withdrawal is the only stronger word that the index can still add to it. The launcher reads the two in this order.
 */
export function revocationOf(index: IndexRecord, entry: IndexRelease): IndexRevoke["reason"] | null {
  if (index.withdraws.some((w) => w.seq === entry.seq)) return "withdrawn";
  return index.revokes.find((r) => r.name === entry.name)?.reason ?? null;
}

/** Where the index stands on a rule pack: carried, taken back while pending, or revoked (`revoke` wins over `withdraw`). */
export function packStanding(index: IndexRecord, entry: IndexRulePack): "listed" | "withdrawn" | "revoked" {
  if (index.packRevokes.some((r) => r.serial === entry.serial)) return "revoked";
  return index.packWithdraws.some((w) => w.serial === entry.serial) ? "withdrawn" : "listed";
}

/**
 * The verified index's line for a pack, named by serial and hash together: the line must carry exactly the hash the
 * pack's bytes have, or the pack is not the one the release keys signed for that serial.
 */
export function rulePackInIndex(
  index: VerifiedIndex,
  pack: { serial: number; sha256: string },
):
  | { ok: true; entry: IndexRulePack; standing: "listed" | "withdrawn" | "revoked" }
  | Fail<"INDEX_PACK_ABSENT" | "INDEX_PACK_MISMATCH"> {
  const entry = index.rulepacks.find((p) => p.serial === pack.serial);
  if (entry === undefined) return { ok: false, code: "INDEX_PACK_ABSENT" };
  if (entry.sha256 !== pack.sha256) return { ok: false, code: "INDEX_PACK_MISMATCH" };
  return { ok: true, entry, standing: packStanding(index, entry) };
}
