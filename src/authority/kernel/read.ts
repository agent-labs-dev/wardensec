import type { RunFacts } from "./caps.js";
import { type EvidenceGap, retryEvidence } from "./evidence-read.js";
import type { FoldInput, FoldTrust } from "./fold.js";
import type { BucketFacts, Commitments } from "./genesis.js";
import { A17_READBACK_TAG } from "./genesiscarry.js";
import { MAX_GENESIS_RECORD_BYTES, seqOfKey } from "./record.js";
import {
  byLmThenId,
  type HubVersion,
  listingStray,
  MAX_HUB_VERSIONS,
  MAX_MAILBOX_OBJECTS,
  type MailboxObject,
} from "./walk.js";
import type { SignedCheckpoint } from "./witness.js";

// The reader. Plumbing: it lists, fetches and hands the kernel what it found. It never judges a record, and it can only
// fail to read, which is loud: a listing it cannot take is null (the fold is degraded `unread`), never an empty ledger.
//
//   - Tags: the hub role's two commitment tags and the A17 readback record. Absent or empty is null; a failed call is
//     "unread" for all three.
//   - List: every version of the authority bucket, paginated, and every object in the mailbox. Past 100,000 versions
//     or 2,000 mailbox objects the reader stops and says `capped`: the fold is a flood and nothing is fetched.
//   - Fetch: only what a fold can read, the oldest object version of each conforming key whose listing is not already
//     a stray, and each mailbox object whose listing is not a stray. Never a later version or a key outside
//     `r/<12 digits>.json`. 128 MiB in all, else `capped` again before any fetch. Sixteen at a time. An object that
//     fails, or whose bytes are not the size listed, is left unfetched: the fold says `unfetchable`.
//   - Retention: where a fetch shows it, a record kept for less than ten years COMPLIANCE is named by position.
//
// Every key, version id and ETag is attacker-controlled text. It is carried as data to the kernel; the report holds
// counts, fixed words, positions and a failed read's checked AWS error code only, and no AWS error text is kept.

export const GENESIS_TAG = "wardensec:genesis-commitment";
export const RECOVERY_TAG = "wardensec:recovery-commitment";
/** The A17 readback record (kernel/genesiscarry.ts). */
export { A17_READBACK_TAG };

export const MAX_FETCH_BYTES = 128 * 1024 * 1024;
export const FETCH_PARALLEL = 16;
const RETENTION_MIN_MS = 3_650 * 86_400_000;
const PAGE_GUARD = 1_000;

/** One listed object version or delete marker, as S3 lists it. */
export interface ListedObject {
  readonly key: string;
  readonly version_id: string;
  /** LastModified, epoch milliseconds. */
  readonly lm: number;
  readonly size: number;
  readonly etag: string;
  readonly storage_class: string;
  readonly delete_marker: boolean;
}

export interface ListPage {
  readonly objects: readonly ListedObject[];
  /** An opaque marker for the next page, or null at the end. */
  readonly next: string | null;
}

export interface Fetched {
  readonly bytes: Uint8Array;
  /** The object's lock, when the response showed it. */
  readonly retention?: { readonly mode: string | null; readonly retain_until_ms: number | null };
}

/** The authority bucket. */
export interface HubSource {
  listVersions(after: string | null): Promise<ListPage>;
  getObject(key: string, version_id: string, maxBytes: number): Promise<Fetched>;
}

/** The Witness account's mailbox. */
export interface MailboxSource {
  list(after: string | null): Promise<ListPage>;
  getObject(key: string, version_id: string, maxBytes: number): Promise<Fetched>;
}

export interface TagSource {
  roleTags(): Promise<Readonly<Record<string, string>>>;
}

export interface CheckpointSource {
  newest(): Promise<SignedCheckpoint | null>;
}

export interface ReadLimits {
  readonly max_versions?: number;
  readonly max_mailbox?: number;
  readonly max_bytes?: number;
  readonly parallel?: number;
}

export interface ReadOptions {
  readonly hub: HubSource;
  /** null where no mailbox is configured yet: an empty mailbox, not an unread one. */
  readonly mailbox: MailboxSource | null;
  readonly tags: TagSource;
  /** null where no Witness checkpoint is read. */
  readonly checkpoint: CheckpointSource | null;
  readonly bucket: BucketFacts;
  readonly sts_account_id: string | null;
  readonly trust: FoldTrust;
  readonly limits?: ReadLimits;
  /**
   * Reads the run facts (run-facts.ts `readRunFactsOrNone`): null when they could not be read. Absent or null when
   * this folder reads no run ledger. Read beside the authority bucket; it never fails or holds up the read.
   */
  readonly runLogGroup?: string;
  readonly runs?: (() => Promise<RunFacts | null>) | null;
}

export type ReadPart = "hub" | "mailbox" | "tags" | "checkpoint";

export interface ReadReport {
  readonly versions: number;
  readonly mailbox: number;
  readonly fetched: number;
  readonly bytes: number;
  readonly capped: "versions" | "mailbox" | "bytes" | null;
  /** What could not be read at all, in this order. */
  readonly unread: readonly ReadPart[];
  /** Each unread part's AWS error code, or `other`, `malformed` or `looped`; absent when all was read. */
  readonly unread_codes?: readonly { readonly part: ReadPart; readonly code: string }[];
  /** Objects selected for a fetch that did not come back whole. */
  readonly unfetched: number;
  /** Positions whose visible retention is short of ten years COMPLIANCE. */
  readonly retention_short: readonly number[];
  /** Whether the run facts were read (`read`) or not (`unread`); absent when this folder reads none. */
  readonly run_facts?: "read" | "unread";
  readonly evidence_gaps?: readonly EvidenceGap[];
}

export interface AuthorityRead {
  readonly observedHub?: readonly HubVersion[] | null;
  readonly input: FoldInput;
  readonly report: ReadReport;
}

function ms(v: unknown): number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : -1;
}

function text(v: unknown): string {
  return typeof v === "string" ? v : "";
}

function clean(o: ListedObject): ListedObject {
  return {
    key: text(o?.key),
    version_id: text(o?.version_id),
    lm: ms(o?.lm),
    size: ms(o?.size),
    etag: text(o?.etag),
    storage_class: text(o?.storage_class),
    delete_marker: o?.delete_marker === true,
  };
}

// Every page, or `cap + 1` objects; null, with `failed` told why, when a page fails or the marker repeats.
async function listAll(
  page: (after: string | null) => Promise<ListPage>,
  cap: number,
  failed: (code: string) => void,
): Promise<{ objects: ListedObject[]; over: boolean } | null> {
  const objects: ListedObject[] = [];
  const seen = new Set<string>();
  let after: string | null = null;
  for (let n = 0; n < PAGE_GUARD + Math.ceil(cap / 1000); n += 1) {
    let p: ListPage;
    try {
      p = await retryEvidence(
        () => page(after),
        (result) => result === null || !Array.isArray(result.objects) || result.objects.some((row) => ms(row?.lm) < 0),
      );
    } catch (e) {
      failed(readErrorCode(e));
      return null;
    }
    if (p === null || typeof p !== "object" || !Array.isArray(p.objects)) {
      failed("malformed");
      return null;
    }
    for (const o of p.objects) {
      objects.push(clean(o));
      if (objects.length > cap) return { objects, over: true };
    }
    if (p.next === null || p.next === undefined) return { objects, over: false };
    if (typeof p.next !== "string" || seen.has(p.next)) {
      failed("looped");
      return null;
    }
    seen.add(p.next);
    after = p.next;
  }
  failed("looped");
  return null;
}

const ERROR_CODE = /^[A-Za-z][A-Za-z0-9.]{0,63}$/;

/** The AWS error code a failed call carries (its shape checked), or `other`. Never its message. */
export function readErrorCode(e: unknown): string {
  if (typeof e !== "object" || e === null) return "other";
  const o = e as {
    readonly code?: unknown;
    readonly Code?: unknown;
    readonly name?: unknown;
    readonly $metadata?: unknown;
  };
  for (const v of [o.code, o.Code]) if (typeof v === "string" && ERROR_CODE.test(v)) return v;
  if (o.$metadata !== undefined && typeof o.name === "string" && ERROR_CODE.test(o.name)) return o.name;
  return "other";
}

// The hub versions a fold will read: per conforming key, the oldest object version, unless its listing is a stray.
function hubToFetch(listed: readonly ListedObject[]): ListedObject[] {
  const oldest = new Map<string, ListedObject>();
  for (const o of listed) {
    if (o.lm < 0 || o.delete_marker || seqOfKey(o.key) === null) continue;
    const prior = oldest.get(o.key);
    if (prior === undefined || byLmThenId(o, prior) < 0) oldest.set(o.key, o);
  }
  return [...oldest.values()].filter((o) => listingStray(o) === null);
}

async function pool<T>(items: readonly T[], n: number, work: (item: T) => Promise<void>): Promise<void> {
  let next = 0;
  const lanes = Array.from({ length: Math.max(1, Math.min(n, items.length)) }, async () => {
    while (next < items.length) {
      const i = next;
      next += 1;
      await work(items[i] as T);
    }
  });
  await Promise.all(lanes);
}

function commitmentOf(tags: Readonly<Record<string, string>>, name: string): string | null {
  const v = Object.hasOwn(tags, name) ? tags[name] : undefined;
  return typeof v === "string" && v !== "" ? v : null;
}

/** Lists, fetches and reads what one fold needs. Never throws for anything a source does. */
export async function readAuthority(o: ReadOptions): Promise<AuthorityRead> {
  const maxVersions = o.limits?.max_versions ?? MAX_HUB_VERSIONS;
  const maxMailbox = o.limits?.max_mailbox ?? MAX_MAILBOX_OBJECTS;
  const maxBytes = o.limits?.max_bytes ?? MAX_FETCH_BYTES;
  const parallel = o.limits?.parallel ?? FETCH_PARALLEL;
  const unread: ReadPart[] = [];
  const codes: { readonly part: ReadPart; readonly code: string }[] = [];
  const failed = (part: ReadPart) => (code: string) => {
    codes.push(Object.freeze({ part, code }));
  };
  // The run facts are read beside everything else and never fail the read.
  const runsRead = o.runs === undefined || o.runs === null ? null : o.runs().catch(() => null);

  // Tags and the checkpoint.
  let commitments: Commitments;
  let tagsRead = true;
  try {
    const tags = await retryEvidence(() => o.tags.roleTags());
    if (tags === null || typeof tags !== "object") throw new TypeError("tags");
    commitments = {
      genesis: commitmentOf(tags, GENESIS_TAG),
      recovery: commitmentOf(tags, RECOVERY_TAG),
      a17_readback: commitmentOf(tags, A17_READBACK_TAG),
    };
  } catch (e) {
    commitments = { genesis: "unread", recovery: "unread", a17_readback: "unread" };
    tagsRead = false;
    failed("tags")(readErrorCode(e));
  }
  let checkpoint: SignedCheckpoint | null = null;
  let checkpointRead = true;
  if (o.checkpoint !== null) {
    try {
      const source = o.checkpoint;
      checkpoint = await retryEvidence(() => source.newest());
    } catch (e) {
      checkpoint = null;
      checkpointRead = false;
      failed("checkpoint")(readErrorCode(e));
    }
  }

  // Lists.
  const hubList = await listAll((after) => o.hub.listVersions(after), maxVersions, failed("hub"));
  const mailboxSource = o.mailbox;
  const mailboxList =
    mailboxSource === null
      ? { objects: [], over: false }
      : await listAll((a) => mailboxSource.list(a), maxMailbox, failed("mailbox"));
  if (hubList === null) unread.push("hub");
  if (mailboxList === null) unread.push("mailbox");
  if (!tagsRead) unread.push("tags");
  if (!checkpointRead) unread.push("checkpoint");

  const runFacts = runsRead === null ? undefined : await runsRead;
  const base = {
    trust: o.trust,
    sts_account_id: o.sts_account_id,
    commitments,
    bucket: o.bucket,
    checkpoint,
    ...(runFacts === undefined || runFacts === null ? {} : { run_facts: runFacts }),
  };
  const listedHub = hubList?.objects ?? [];
  const listedMailbox = (mailboxList?.objects ?? []).filter((m) => !m.delete_marker);
  const evidence: EvidenceGap[] = [];
  if (!checkpointRead) evidence.push({ kind: "checkpoint", key: o.bucket.name });
  if (runFacts === null) evidence.push({ kind: "run history", key: o.runLogGroup ?? o.bucket.name });
  for (const row of [...listedHub, ...listedMailbox]) {
    if (!Number.isSafeInteger(row.lm) || row.lm < 0) {
      evidence.push({ kind: "record listing", key: row.key.replace(/[^A-Za-z0-9/_:.=+-]/g, "?").slice(0, 256) });
      break;
    }
  }
  const report = (extra: Partial<ReadReport>): ReadReport =>
    Object.freeze({
      versions: listedHub.length,
      mailbox: listedMailbox.length,
      fetched: 0,
      bytes: 0,
      capped: null,
      unread: Object.freeze([...unread]),
      ...(codes.length === 0 ? {} : { unread_codes: Object.freeze([...codes]) }),
      unfetched: 0,
      retention_short: Object.freeze([]),
      ...(evidence.length ? { evidence_gaps: Object.freeze(evidence) } : {}),
      ...(runFacts === undefined ? {} : { run_facts: runFacts === null ? ("unread" as const) : ("read" as const) }),
      ...extra,
    });
  const asHub = (l: ListedObject, bytes: Uint8Array | null): HubVersion => ({ ...l, bytes });
  const asMailbox = ({ delete_marker: _marker, ...listed }: ListedObject, bytes: Uint8Array | null): MailboxObject => ({
    ...listed,
    bytes,
  });

  const capped = hubList?.over === true ? "versions" : mailboxList?.over === true ? "mailbox" : null;
  if (capped !== null) {
    return {
      input: {
        ...base,
        hub: hubList === null || evidence.length ? null : listedHub.map((l) => asHub(l, null)),
        mailbox: mailboxList === null ? null : listedMailbox.map((l) => asMailbox(l, null)),
        capped: true,
      },
      report: report({ capped }),
    };
  }

  // What to fetch, and the byte cap.
  const hubWanted = hubToFetch(listedHub);
  const mailboxWanted = listedMailbox.filter((m) => m.lm >= 0 && listingStray(m) === null);
  let total = 0;
  for (const l of [...hubWanted, ...mailboxWanted]) total += l.size;
  if (total > maxBytes) {
    return {
      input: {
        ...base,
        hub: hubList === null || evidence.length ? null : listedHub.map((l) => asHub(l, null)),
        mailbox: mailboxList === null ? null : listedMailbox.map((l) => asMailbox(l, null)),
        capped: true,
      },
      report: report({ capped: "bytes" }),
    };
  }

  // Fetch.
  const got = new Map<ListedObject, Uint8Array>();
  const short: number[] = [];
  let unfetched = 0;
  let bytes = 0;
  const jobs: { l: ListedObject; src: HubSource | MailboxSource; hub: boolean }[] = [
    ...(hubList === null ? [] : hubWanted.map((l) => ({ l, src: o.hub as HubSource | MailboxSource, hub: true }))),
    ...(mailboxSource === null || mailboxList === null
      ? []
      : mailboxWanted.map((l) => ({ l, src: mailboxSource as HubSource | MailboxSource, hub: false }))),
  ];
  await pool(jobs, parallel, async ({ l, src, hub }) => {
    let f: Fetched;
    try {
      f = await retryEvidence(
        () => src.getObject(l.key, l.version_id, MAX_GENESIS_RECORD_BYTES),
        (read) => !(read?.bytes instanceof Uint8Array) || read.bytes.length !== l.size,
      );
    } catch {
      unfetched += 1;
      return;
    }
    if (!(f?.bytes instanceof Uint8Array) || f.bytes.length !== l.size) {
      unfetched += 1;
      return;
    }
    got.set(l, f.bytes);
    bytes += f.bytes.length;
    const r = f.retention;
    if (hub && r !== undefined && r !== null) {
      const until = r.retain_until_ms;
      if (r.mode !== "COMPLIANCE" || typeof until !== "number" || until < l.lm + RETENTION_MIN_MS) {
        const seq = seqOfKey(l.key);
        if (seq !== null) short.push(seq);
      }
    }
  });
  short.sort((a, b) => a - b);

  const observedHub = hubList === null ? null : listedHub.map((l) => asHub(l, got.get(l) ?? null));
  return {
    ...(evidence.length ? { observedHub } : {}),
    input: {
      ...base,
      hub: evidence.length ? null : observedHub,
      mailbox: mailboxList === null ? null : listedMailbox.map((l) => asMailbox(l, got.get(l) ?? null)),
    },
    report: report({ fetched: got.size, bytes, unfetched, retention_short: Object.freeze(short) }),
  };
}
