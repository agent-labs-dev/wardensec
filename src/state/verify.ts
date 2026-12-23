import { createHash } from "node:crypto";
import { parseUnknown } from "../json/parse.js";
import { type RunLedgerRecord, type RunObjectEntry, RunObjectsList } from "../model/ledger.js";
import { GENESIS_CHAIN_HASH } from "../model/manifest.js";
import type { RunId, Sha256Hex } from "../model/primitives.js";
import type { RunProfile } from "../model/profile.js";
import { type ChainLink, type ChainVerdict, verifyChain } from "./chain.js";
import { type LedgerIssue, type LedgerRunListing, type LedgerStreamRead, ulidTimeMs } from "./ledger.js";
import { type RcVerdict, verifyRc } from "./rc.js";
import type { ObjectVersionCount, RunListing, StateStore } from "./s3.js";

// Two callers: every run walks a bounded window of the newest manifests; `warden verify` walks the whole chain to
// genesis. Each link comes from `getManifest`; a manifest that will not parse is unreadable, never a verified link.

// How many of the newest runs a run verifies. Bounded on purpose: a walk to genesis is one GetObject per run ever, and
// the run has a step wall. The verdict carries the number, so nothing claims more than it read.
export const RUN_CHAIN_WINDOW = 30;

export interface ChainWalk {
  verdict: ChainVerdict;
  // Links read, oldest first.
  links: readonly ChainLink[];
  // Runs the listing named, within the window — with or without a manifest. A run whose manifest.json is gone from
  // the listing is exactly what an S3 delete marker leaves, so it is counted here and reported as a hole; dropping it
  // silently made its two neighbours adjacent and reported `prev_link` against an innocent run.
  listed: number;
  // Listed runs whose manifest would not list, would not read or would not parse: the walk saw a hole and says so
  // rather than joining across it, because two links either side of a missing one do not chain and that is not a break.
  unreadable: readonly RunId[];
  // Runs the ledger records that the listing does not name AT ALL. `unreadable` cannot carry them: those were listed.
  // A delete marker over every `runs/` object of a run removes it from `ListObjectsV2` entirely, and a manifest-only
  // run has exactly one object to hide — `persistRun` writes `manifest.json` before `post.json` and the post record
  // fails on its own, so a run with a manifest and nothing else is an ordinary outcome, not a rare one. Hidden below
  // the top, the chain breaks on `prev_link` and the walk says so; hidden AT the top, what is left verifies and the
  // walk reported `verified` over a history with its newest runs cut off. That is the one reading this module exists
  // to refuse, so the newest end is anchored on a record outside `runs/` (see WalkOptions.newest_recorded).
  missing: readonly RunId[];
  // Runs a newer link named in its manifest's `set_aside`: each wrote a manifest and stopped before the ledger
  // recorded it, and the run after it chained from the ledger head instead (state/manifest.ts). They are stepped
  // over rather than linked — the fork they leave is a crash the successor declared, not an edit — and they are
  // counted here, newest first, so the walk never claims more links than it read.
  set_aside: readonly RunId[];
  // True when the walk started at the oldest run the bucket lists, so the first link had to be genesis.
  from_genesis: boolean;
}

// What a walk actually established, in one word, shared by every surface that reports it: the run (run/steps/scope.ts), the
// sentence below and `warden verify`. A `hole` is not a `break` and neither is a pass — the operator's next step
// differs (a hole is `list-object-versions`; a break is the ledger record for the run it names), and a walk that read
// nothing must say so rather than say nothing.
export type ChainWalkOutcome = "verified" | "break" | "hole" | "empty";

export function chainWalkOutcome(walk: ChainWalk): ChainWalkOutcome {
  if (!walk.verdict.ok) return "break";
  if (walk.unreadable.length > 0 || walk.missing.length > 0) return "hole";
  // Defensive: with the walk above, zero links over a non-empty listing already implies an unreadable one. Stated
  // anyway, because "verified" is the claim that must never be manufactured from an absence.
  if (walk.links.length === 0) return walk.listed === 0 ? "empty" : "hole";
  return "verified";
}

export interface WalkOptions {
  // 0 or undefined = every run listed (the auditor's walk).
  max?: number;
  // The newest run a record OUTSIDE `runs/` attests to: the ledger head's run id. The listing is derived from the
  // objects `ListObjectsV2` returns, so it cannot see a run every one of whose keys carries a delete marker — and a
  // walk that cannot see a run cannot report it unreadable. The ledger is the append-only index that still can: the CWL
  // record is written after the manifest (e) and is not an S3 object to delete-marker, and the run reads both heads at
  // step 2 already. Null or absent = no anchor was supplied and the newest end is unchecked; this never invents a hole,
  // because a head BEHIND the listing is the ordinary partial-write window and is ignored.
  newest_recorded?: RunId | null;
}

// Reads manifests newest-first up to `max`, then verifies oldest-first. A hole inside the window truncates the walk at
// the hole rather than linking across it: what sits above a hole still chains, and that is all this can honestly say.
export async function walkChain(
  store: Pick<StateStore, "getManifest">,
  listing: readonly RunListing[],
  opts: WalkOptions = {},
): Promise<ChainWalk> {
  // The listing itself, not the manifests in it: a run listed WITHOUT a manifest is a hole (a delete marker hides the
  // object and leaves the run's other keys). The exception is a run that left only its start marker (src/run/gate.ts):
  // the current run, or one that stopped before step 10; no manifest was ever written for either.
  const chained = listing.filter((r) => r.manifest || r.post);
  const max = opts.max === undefined || opts.max <= 0 ? chained.length : opts.max;
  const window = chained.slice(0, max);
  const newestFirst: ChainLink[] = [];
  const unreadable: RunId[] = [];
  // The anchor, before anything is read: a run the ledger names and the listing does not name at all is gone from
  // `runs/` entirely, and nothing inside `runs/` can see that. Only a record NEWER than the newest listed run counts
  // — a head one run behind the listing is step 10's ordinary window between the manifest write and the ledger write,
  // and calling that a hole would file a CRITICAL against every run whose ledger write failed.
  const missing: RunId[] = [];
  const newestListed = chained[0]?.run_id;
  const recorded = opts.newest_recorded ?? null;
  if (recorded !== null && (newestListed === undefined || recorded > newestListed)) missing.push(recorded);
  // A manifest whose payload names a different run than the key it was read from. `putManifest` derives the key from
  // `manifest.run_id`, so Warden cannot write one: it is an object copied, restored or planted under another run's
  // key. `getManifest` validates the payload alone, the schema recomputes `chain_hash` over the payload's OWN run id,
  // and `verifyChain` only ever sees payloads — so the object self-verifies and would otherwise be appended as if it were the
  // manifest of the run whose place it occupies. It is a break and not a hole: the object is there, it reads, and it
  // is the wrong one, which is a different next step from one that is missing.
  let misplaced: RunListing | null = null;
  // A claim is honoured from any manifest the walk has linked, and only for a run older than the claimant: ULIDs
  // order by time, so the claim is always read before the run it names. Two crashes in a row leave two unrecorded
  // manifests whose newer one names the older, and the run after both names both.
  const claimed = new Set<RunId>();
  const setAside: RunId[] = [];
  for (const run of window) {
    if (claimed.has(run.run_id)) {
      setAside.push(run.run_id);
      continue;
    }
    const manifest = run.manifest ? await store.getManifest(run.run_id).catch(() => null) : null;
    if (manifest === null) {
      unreadable.push(run.run_id);
      break;
    }
    if (manifest.run_id !== run.run_id) {
      misplaced = run;
      break;
    }
    for (const id of manifest.set_aside ?? []) claimed.add(id);
    newestFirst.push({
      run_id: manifest.run_id,
      prev_chain_hash: manifest.prev_chain_hash,
      report_hash: manifest.report_hash,
      chain_hash: manifest.chain_hash,
    });
  }
  const links = [...newestFirst].reverse();
  // Genesis is asserted only when the walk reached the oldest run the bucket lists and read every one of them.
  const from_genesis =
    unreadable.length === 0 && misplaced === null && window.length === chained.length && links.length > 0;
  return {
    // The identity break wins over whatever the links below it do: they may chain perfectly and still be a history
    // with a foreign object in it, and "verifies" over that is the claim that must never be manufactured.
    verdict:
      misplaced === null
        ? verifyChain(links, { expect_genesis: from_genesis })
        : { ok: false, run_id: misplaced.run_id, reason: "key_identity" },
    links,
    listed: window.length,
    unreadable,
    missing,
    set_aside: setAside,
    from_genesis,
  };
}

// One line for a person: what the walk proved, over how much, and where it stopped if it stopped.
export function chainWalkSentence(walk: ChainWalk): string {
  const scope = walk.from_genesis ? "from the first run in this bucket" : `over the newest ${walk.links.length} runs`;
  // Said whatever else is true, and never instead of the rest: a history missing its newest runs may verify perfectly
  // over what remains, and reporting only that is the absence read as health.
  const gone =
    walk.missing[0] === undefined
      ? ""
      : ` The ledger records run ${walk.missing[0]}, which this bucket does not list at all: every one of its objects is gone from the listing, so the newest end of this history was not checked.`;
  if (!walk.verdict.ok) {
    if (walk.verdict.reason === "key_identity") {
      return `The run chain does not verify: the manifest stored under ${walk.verdict.run_id} names a different run, so it is not that run's manifest.${gone}`;
    }
    return `The run chain does not verify ${scope}: ${walk.verdict.run_id} breaks it (${walk.verdict.reason}).${gone}`;
  }
  if (walk.links.length === 0) {
    const stopped = walk.unreadable[0];
    if (stopped === undefined) {
      return gone === ""
        ? "There is no run chain to verify yet: this bucket holds no readable manifest."
        : `This bucket holds no readable manifest.${gone}`;
    }
    return `The run chain was not verified at all: the newest manifest, ${stopped}, would not read, so nothing below it was checked — ${walk.listed} ${walk.listed === 1 ? "run is" : "runs are"} listed.${gone}`;
  }
  const hole =
    walk.unreadable.length === 0 ? "" : ` The walk stopped at ${walk.unreadable[0]}, whose manifest would not read.`;
  const n = walk.set_aside.length;
  const aside =
    n === 0
      ? ""
      : ` ${n} ${n === 1 ? "run that" : "runs that"} stopped before the ledger recorded ${n === 1 ? "it was" : "them were"} stepped over, as the run after ${n === 1 ? "it" : "them"} declared.`;
  return `The run chain verifies ${scope} (${walk.links.length} links).${aside}${hole}${gone}`;
}

// ---------------------------------------------------------------------------------------------------------------
// The ledger walk: `warden verify --ledger` and `--expect-seal`.
//
// This walk reads what AWS recorded: every run stream of the ledger group in ingestion order, both chains over that
// order, each sealed objects list and every object it names (single version, SHA-256, size). A seal copied from a daily
// letter can be held against it. Every word printed is an id, a hash, a count or a closed word.

// The walk's answer, one word. The first four are the manifest walk's, unchanged. `differs_from_letter`: the seal a
// person copied from a letter names a head this ledger does not hold.
export const LEDGER_WALK_OUTCOMES = ["verified", "break", "hole", "empty", "differs_from_letter"] as const;
export type LedgerWalkOutcome = (typeof LEDGER_WALK_OUTCOMES)[number];

// What one object an objects list names was found to be. `expired`: a spool object that is gone and past its retention,
// which is what the spool's lifecycle does: never a hole. `missing`: no object and no delete marker. `hidden`: a delete
// marker over it. `versions`: more than one version, so something wrote it twice. `checksum` and `size`: the stored
// object is not the one listed. `unread`: the check could not be made.
export const LEDGER_OBJECT_STATES = [
  "ok",
  "expired",
  "missing",
  "hidden",
  "versions",
  "checksum",
  "size",
  "unread",
] as const;
export type LedgerObjectState = (typeof LEDGER_OBJECT_STATES)[number];

// Problems with a run's objects list itself. `list_missing`: the record is sealed over a non-empty list and none is
// stored. `list_invalid`: the stored list hashes to the seal and does not parse. `list_unread`: it could not be read.
// A list that does not hash to the seal is the record chain's `objects` break.
export type ObjectsListProblem = "list_missing" | "list_invalid" | "list_unread";

// The ledger group's retention, in days. Held equal to `LedgerLogGroup.RetentionInDays` in the hub template by
// src/cli/verify.test.ts. Events older than this are gone by design, so a walk of an older install starts mid-chain.
export const LEDGER_RETENTION_DAYS = 400;
// How much younger than the retention the oldest record still held may be, for the walk to read the missing records
// before it as trimmed by retention. Runs are hours apart; a week covers a paused install. A younger first record whose
// predecessor is gone is a hole.
export const LEDGER_TRIM_SLACK_DAYS = 7;

// The spool's retention defaults, in days, by the first segment of a spool key (SpoolTailDays, SpoolOutboxDays,
// SpoolExportDays). A key under any other segment has no known retention, so its absence is a hole.
export type SpoolArea = "tails" | "outbox" | "exports";
export const SPOOL_RETENTION_DEFAULT_DAYS: Readonly<Record<SpoolArea, number>> = { tails: 30, outbox: 14, exports: 90 };

const DAY_MS = 24 * 60 * 60 * 1000;
const EMPTY_LIST_SHA256 = createHash("sha256").update("[]").digest("hex");
// How many problem lines a walk keeps per profile. The counts are always whole.
const MAX_NAMED = 8;

// A lower and an upper bound on true time, epoch milliseconds (src/time/trusted.ts `Now`). Ages use `early`, so a
// clock set forward cannot make an object look old enough to have expired.
export interface WalkNow {
  early: number;
  late: number;
}

// What a stored object is, as HEAD with the checksum mode says it.
export interface StoredObjectStat {
  bytes: number;
  sha256: Sha256Hex | null;
}

// Where the walk reads one profile's ledger: src/state/ledger.ts `Ledger`.
export interface LedgerSource {
  listRuns(): Promise<LedgerRunListing>;
  readStream(runId: RunId): Promise<LedgerStreamRead>;
}

// Where the walk reads the objects a run listed. Each method throws when its read could not be made.
export interface RunObjectsSource {
  // The bytes of runs/<run_id>.objects.json in this profile's scope; null when none is stored.
  objectsList(runId: RunId): Promise<Uint8Array | null>;
  // A state object's size and stored SHA-256; null when the key holds no current object.
  stateObject(key: string): Promise<StoredObjectStat | null>;
  // Versions and delete markers of a state key, from one version listing; null when that listing did not reach it.
  stateVersions(key: string): ObjectVersionCount | null;
  // A spool object's size and stored SHA-256; null when the key holds nothing. Absent when this install names no spool
  // bucket, and every spool object still inside its retention is then unread.
  spoolObject?: (key: string) => Promise<StoredObjectStat | null>;
}

// What the state bucket lists for one profile, held against the ledger. A ledger read alone cannot tell an empty or
// replaced group from a new install: the bucket's own listing can.
export interface ListedRuns {
  // Every run the bucket lists with a manifest or a post record, in this profile's scope.
  run_ids: readonly RunId[];
  // Runs a later run named in its manifest's set_aside: each stopped before the ledger recorded it, so no record is
  // owed. Read only when some listed run has no record, since it reads manifests.
  set_aside: () => Promise<ReadonlySet<RunId>>;
}

export interface LedgerProfileSource {
  profile: RunProfile;
  ledger: LedgerSource;
  objects: RunObjectsSource;
  // Absent: the walk has no listing to hold the ledger against, and says nothing about runs it does not hold.
  listed?: ListedRuns;
}

// One record the walk holds, in ingestion order. `position` is its place in the profile's chain counted from the first
// record ever, 1-based, when the walk reached genesis; null when the ledger does not hold the start.
export interface HeldRecord {
  run_id: RunId;
  ingested_at: number;
  position: number | null;
  chain_hash: Sha256Hex;
  rc_hash: Sha256Hex | null;
  record_sha256: Sha256Hex | null;
}

// Where the walk began. `genesis`: the first record held chains from genesis. `trimmed`: it does not, and it is old
// enough that the records before it left with the group's retention. `cut`: it does not, and it is too young for
// that: a hole.
export type LedgerStart = "genesis" | "trimmed" | "cut";

export interface NamedProblem {
  run_id: RunId;
  problem: LedgerObjectState | ObjectsListProblem;
  key?: string;
}

export interface ObjectsTally {
  listed: number;
  checked: number;
  expired: number;
  unread: number;
  problems: Partial<Record<LedgerObjectState | ObjectsListProblem, number>>;
  named: NamedProblem[];
}

export interface LedgerProfileWalk {
  profile: RunProfile;
  outcome: ChainWalkOutcome;
  streams: number;
  listing_complete: boolean;
  records: HeldRecord[];
  sealed: number;
  start: LedgerStart | null;
  chain: ChainVerdict;
  rc: RcVerdict;
  // Streams the read refused or found rewritten: each is a break.
  issues: LedgerIssue[];
  objects: ObjectsTally;
  // Runs the bucket lists inside the ledger's retention that this profile's ledger holds no record of, oldest first.
  // Each is a hole: a deleted stream, a replaced group, or a group that is not this install's.
  unrecorded: RunId[];
}

// The letter's line: `Chain: full #412 kindle quiet basalt lantern spark morrow`, copied as `412:"kindle quiet …"`.
export interface ExpectedSeal {
  count: number;
  words: readonly string[];
}

// The seal words of a hash: the authority kernel's `seal()`, six words of 60 bits. Injected, so this module carries
// no word list of its own.
export type SealWords = (hash: Sha256Hex) => readonly string[];

export interface LetterCheck {
  expected: ExpectedSeal;
  // The record that carries the words, or null.
  matched: { profile: RunProfile; run_id: RunId; position: number | null } | null;
  // True when the match is at the letter's count; false when the walk does not hold the start and could match the
  // words only.
  count_checked: boolean;
}

export interface LedgerVerification {
  outcome: LedgerWalkOutcome;
  profiles: LedgerProfileWalk[];
  letter: LetterCheck | null;
}

export interface LedgerWalkOptions {
  // Read once per profile, after its streams are read, so the bounds can take in the AWS answers those reads brought.
  now: () => WalkNow;
  spool_retention_days?: Readonly<Record<SpoolArea, number>>;
  ledger_retention_days?: number;
  // Reads in flight at once.
  concurrency?: number;
}

async function pool<T>(items: readonly T[], width: number, fn: (item: T) => Promise<void>): Promise<void> {
  const queue = [...items];
  const worker = async (): Promise<void> => {
    for (let item = queue.shift(); item !== undefined; item = queue.shift()) await fn(item);
  };
  await Promise.all(Array.from({ length: Math.max(1, Math.min(width, queue.length)) }, worker));
}

function sha256Of(bytes: Uint8Array): Sha256Hex {
  return createHash("sha256").update(bytes).digest("hex");
}

function spoolArea(key: string): SpoolArea | null {
  const first = key.split("/")[0];
  return first === "tails" || first === "outbox" || first === "exports" ? first : null;
}

// One listed object, judged. A spool object that is gone counts as expired only when the time AWS set on its run's
// record proves it is older than its retention; the objects of a run were all written before that record landed.
async function judgeObject(
  entry: RunObjectEntry,
  ingestedAt: number,
  source: RunObjectsSource,
  opts: { now: WalkNow; spool_retention_days: Readonly<Record<SpoolArea, number>> },
): Promise<LedgerObjectState> {
  if (entry.bucket === "spool") {
    const area = spoolArea(entry.key);
    const days = area === null ? null : opts.spool_retention_days[area];
    const pastRetention = days !== null && opts.now.early - ingestedAt >= days * DAY_MS;
    if (source.spoolObject === undefined) return pastRetention ? "expired" : "unread";
    let stored: StoredObjectStat | null;
    try {
      stored = await source.spoolObject(entry.key);
    } catch {
      return pastRetention ? "expired" : "unread";
    }
    if (stored === null) return pastRetention ? "expired" : "missing";
    return statOf(stored, entry);
  }
  const versions = source.stateVersions(entry.key);
  let stored: StoredObjectStat | null;
  try {
    stored = await source.stateObject(entry.key);
  } catch {
    return "unread";
  }
  if (versions === null) return "unread";
  if (stored === null) return versions.delete_markers > 0 ? "hidden" : "missing";
  // A current object the listing never saw is one written after it: the listing is stale, not the object.
  if (versions.versions === 0) return "unread";
  if (versions.versions > 1 || versions.delete_markers > 0) return "versions";
  return statOf(stored, entry);
}

function statOf(stored: StoredObjectStat, entry: RunObjectEntry): LedgerObjectState {
  if (stored.sha256 !== entry.sha256) return "checksum";
  if (stored.bytes !== entry.bytes) return "size";
  return "ok";
}

const OBJECT_BREAKS: ReadonlySet<string> = new Set(["versions", "checksum", "size", "list_invalid"]);
const OBJECT_HOLES: ReadonlySet<string> = new Set(["missing", "hidden", "unread", "list_missing", "list_unread"]);

// Walks one profile of the ledger to its start.
export async function walkLedgerProfile(
  source: LedgerProfileSource,
  options: LedgerWalkOptions,
): Promise<LedgerProfileWalk> {
  const width = options.concurrency ?? 8;
  const retentionDays = options.ledger_retention_days ?? LEDGER_RETENTION_DAYS;

  const listing = await source.ledger.listRuns();
  const read: { record: RunLedgerRecord; at: number; sha: Sha256Hex | null }[] = [];
  const issues: LedgerIssue[] = [];
  await pool(listing.run_ids, Math.min(width, 4), async (runId) => {
    const stream = await source.ledger.readStream(runId);
    if (stream.refused === "flooded") issues.push({ code: "LEDGER_STREAM_FLOODED", reason: "flooded", run_id: runId });
    if (stream.refused === "future_run_id" || stream.refused === "future_finished") {
      issues.push({ code: "RUN_RECORD_INVALID", reason: stream.refused, run_id: runId });
    }
    if (stream.rewritten) issues.push({ code: "LEDGER_REWRITE", reason: "rewritten", run_id: runId });
    if (stream.record !== null && stream.ingested_at !== null) {
      read.push({ record: stream.record, at: stream.ingested_at, sha: stream.record_sha256 ?? null });
    }
  });
  issues.sort((a, b) => (a.run_id < b.run_id ? -1 : a.run_id > b.run_id ? 1 : a.code < b.code ? -1 : 1));
  // Ingestion order: AWS's, never the writer's. A record whose run id sorts first but landed last is out of order.
  read.sort((a, b) => a.at - b.at || (a.record.run_id < b.record.run_id ? -1 : 1));
  const now = options.now();
  const opts = { now, spool_retention_days: options.spool_retention_days ?? SPOOL_RETENTION_DEFAULT_DAYS };

  const first = read[0];
  let start: LedgerStart | null = null;
  if (first !== undefined) {
    if (first.record.prev_chain_hash === GENESIS_CHAIN_HASH) start = "genesis";
    else if (now.early - first.at >= (retentionDays - LEDGER_TRIM_SLACK_DAYS) * DAY_MS) start = "trimmed";
    else start = "cut";
  }

  const objects: ObjectsTally = { listed: 0, checked: 0, expired: 0, unread: 0, problems: {}, named: [] };
  const found = (run_id: RunId, problem: LedgerObjectState | ObjectsListProblem, key?: string): void => {
    objects.problems[problem] = (objects.problems[problem] ?? 0) + 1;
    if (objects.named.length < MAX_NAMED)
      objects.named.push(key === undefined ? { run_id, problem } : { run_id, problem, key });
  };

  // Each sealed record's objects list, read once: its bytes go to verifyRc, which names a list that does not hash to
  // the seal as the `objects` break, and its entries are checked one by one.
  const lists = new Map<string, Uint8Array>();
  const entries: { run_id: RunId; at: number; entry: RunObjectEntry }[] = [];
  const sealed = read.filter((r) => r.record.rc !== undefined);
  await pool(sealed, width, async ({ record, at }) => {
    const rc = record.rc;
    if (rc === undefined) return;
    let bytes: Uint8Array | null;
    try {
      bytes = await source.objects.objectsList(record.run_id);
    } catch {
      found(record.run_id, "list_unread");
      return;
    }
    if (bytes === null) {
      if (rc.objects_sha256 !== EMPTY_LIST_SHA256) found(record.run_id, "list_missing");
      return;
    }
    lists.set(record.run_id, bytes);
    if (sha256Of(bytes) !== rc.objects_sha256) return;
    let list: RunObjectsList;
    try {
      list = RunObjectsList.parse(parseUnknown(Buffer.from(bytes).toString("utf8")));
    } catch {
      found(record.run_id, "list_invalid");
      return;
    }
    for (const entry of list) entries.push({ run_id: record.run_id, at, entry });
  });
  entries.sort((a, b) =>
    a.run_id !== b.run_id
      ? a.run_id < b.run_id
        ? -1
        : 1
      : a.entry.key < b.entry.key
        ? -1
        : a.entry.key > b.entry.key
          ? 1
          : 0,
  );
  objects.listed = entries.length;
  const judged = new Array<LedgerObjectState>(entries.length);
  await pool(
    entries.map((_, i) => i),
    width,
    async (i) => {
      const e = entries[i];
      if (e !== undefined) judged[i] = await judgeObject(e.entry, e.at, source.objects, opts);
    },
  );
  // Tallied in key order, so the problems named are the same on every run of the walk.
  entries.forEach((e, i) => {
    const state = judged[i] ?? "unread";
    if (state === "expired") objects.expired += 1;
    else if (state === "unread") objects.unread += 1;
    else objects.checked += 1;
    if (state !== "ok" && state !== "expired") found(e.run_id, state, e.entry.key);
  });

  const unrecorded = await unrecordedRuns(source.listed, read, now, retentionDays);

  const records = read.map((r) => r.record);
  const fromGenesis = start === "genesis";
  const chain = verifyChain(records, { expect_genesis: fromGenesis });
  const rc = verifyRc(records, { objects: lists, expect_genesis: fromGenesis });
  const held: HeldRecord[] = read.map((r, i) => ({
    run_id: r.record.run_id,
    ingested_at: r.at,
    position: fromGenesis ? i + 1 : null,
    chain_hash: r.record.chain_hash,
    rc_hash: r.record.rc?.hash ?? null,
    record_sha256: r.sha,
  }));

  const problemNames = Object.keys(objects.problems);
  let outcome: ChainWalkOutcome;
  if (!chain.ok || !rc.ok || issues.length > 0 || problemNames.some((p) => OBJECT_BREAKS.has(p))) outcome = "break";
  else if (
    start === "cut" ||
    !listing.complete ||
    unrecorded.length > 0 ||
    problemNames.some((p) => OBJECT_HOLES.has(p))
  )
    outcome = "hole";
  else if (read.length === 0) outcome = "empty";
  else outcome = "verified";

  return {
    profile: source.profile,
    outcome,
    streams: listing.run_ids.length,
    listing_complete: listing.complete,
    records: held,
    sealed: sealed.length,
    start,
    chain,
    rc,
    issues,
    objects,
    unrecorded,
  };
}

// The listed runs the ledger owes a record and does not hold. A run is owed one while it is younger than the age at
// which the walk reads a missing start as trimmed (the retention less its slack), so the two rules agree. The age is
// the run id's own time; one that does not read as a time is owed a record, so a bad id never passes.
async function unrecordedRuns(
  listed: ListedRuns | undefined,
  read: readonly { record: RunLedgerRecord }[],
  now: WalkNow,
  retentionDays: number,
): Promise<RunId[]> {
  if (listed === undefined) return [];
  const held = new Set(read.map((r) => r.record.run_id));
  const cutoff = (retentionDays - LEDGER_TRIM_SLACK_DAYS) * DAY_MS;
  const owed = listed.run_ids.filter((id) => !held.has(id) && !(now.early - ulidTimeMs(id) >= cutoff));
  if (owed.length === 0) return [];
  const setAside = await listed.set_aside();
  return owed.filter((id) => !setAside.has(id)).sort();
}

// Matches the seal a person copied from a letter. Where the walk reached genesis, the record at the letter's count
// must carry the words; where it did not, the count cannot be placed and any held record carrying them matches.
export function checkLetter(walks: readonly LedgerProfileWalk[], expected: ExpectedSeal, seal: SealWords): LetterCheck {
  const want = expected.words.map((w) => w.toLowerCase()).join(" ");
  const carries = (r: HeldRecord): boolean => r.rc_hash !== null && seal(r.rc_hash).join(" ") === want;
  for (const walk of walks) {
    if (walk.start !== "genesis") continue;
    const r = walk.records[expected.count - 1];
    if (r !== undefined && carries(r)) {
      return {
        expected,
        matched: { profile: walk.profile, run_id: r.run_id, position: r.position },
        count_checked: true,
      };
    }
  }
  for (const walk of walks) {
    if (walk.start === "genesis") continue;
    const r = walk.records.find(carries);
    if (r !== undefined) {
      return { expected, matched: { profile: walk.profile, run_id: r.run_id, position: null }, count_checked: false };
    }
  }
  return { expected, matched: null, count_checked: walks.some((w) => w.start === "genesis") };
}

// The one word for the whole verification, worst first: a difference from an outside copy, then a break, then a hole.
// `empty` only when every profile is empty and nothing outside contradicts it.
export function ledgerOutcome(walks: readonly LedgerProfileWalk[], letter: LetterCheck | null): LedgerWalkOutcome {
  if (letter !== null && letter.matched === null) return "differs_from_letter";
  if (walks.some((w) => w.outcome === "break")) return "break";
  if (walks.some((w) => w.outcome === "hole")) return "hole";
  if (walks.some((w) => w.outcome === "verified")) return "verified";
  return "empty";
}

export async function verifyLedger(
  sources: readonly LedgerProfileSource[],
  options: LedgerWalkOptions & { expect_seal?: { expected: ExpectedSeal; seal: SealWords } },
): Promise<LedgerVerification> {
  const profiles: LedgerProfileWalk[] = [];
  for (const source of sources) profiles.push(await walkLedgerProfile(source, options));
  const letter =
    options.expect_seal === undefined
      ? null
      : checkLetter(profiles, options.expect_seal.expected, options.expect_seal.seal);
  return { outcome: ledgerOutcome(profiles, letter), profiles, letter };
}
