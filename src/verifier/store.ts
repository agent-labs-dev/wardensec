// The verifier's view of the state bucket's Defend prefixes.
//
// Every read is version-aware. Object Lock protects versions, not keys: a plain delete on a locked, versioned bucket
// still places a delete marker, which would hide a verdict, a slot or a ledger entry; and every Defend key but the head
// is written once (`If-None-Match: *`), so a second version means someone wrote around the bucket policy. Either one
// in the verifier's own records stops new acts while reverts continue. Console requests are checked separately
// at intake so an unread request cannot block recovery. The head is the one key written by swap (`If-Match`).
//
// A read is pinned to the version the listing showed, so what was checked is what is read. Writes are conditional:
// a write-once key answers `exists` when the slot is taken, and the head swap answers `lost` when another writer moved
// it first; either way the caller stops. Keys are data: a tamper finding carries the key for the record, never as a
// label or a log format.
//
// The verifier is layer 0 (tools/layers.json): it imports nothing from the network client. The calls it needs are
// restated here; src/awslite/s3.ts's S3Client is assignable to StoreS3, and the sweep passes one in.

export interface ListBounds {
  readonly maxPages: number;
  readonly maxEntries: number;
}
export interface ObjectVersion {
  readonly kind: "version";
  readonly key: string;
  readonly versionId: string;
  readonly isLatest: boolean;
  readonly size?: number;
  readonly etag: string;
  /** S3 LastModified, which AWS set (src/awslite/s3.ts always lists it). */
  readonly lastModified?: Date;
}
export interface DeleteMarker {
  readonly kind: "delete_marker";
  readonly key: string;
  readonly versionId: string;
  readonly isLatest: boolean;
}
type Version = ObjectVersion | DeleteMarker;
type Conditional =
  | { readonly ok: true; readonly etag: string | null }
  | { readonly ok: false; readonly reason: "exists" | "conflict" | "changed" | "absent" };
type PutOpts = { readonly contentType?: "application/json" | undefined };

export interface StoreS3 {
  listObjectVersions(
    bucket: string,
    opts?: { readonly prefix?: string | undefined; readonly maxKeys?: number | undefined },
  ): Promise<{ readonly entries: readonly Version[] }>;
  listAllVersions(bucket: string, prefix: string | null, bounds: ListBounds): Promise<readonly Version[]>;
  versionsOfKey(bucket: string, key: string, bounds?: ListBounds): Promise<readonly Version[]>;
  getObject(
    bucket: string,
    key: string,
    opts?: { readonly versionId?: string | undefined; readonly maxBytes?: number | undefined },
  ): Promise<{ readonly body: Uint8Array; readonly etag: string | null }>;
  putObjectIfAbsent(bucket: string, key: string, body: Uint8Array, opts?: PutOpts): Promise<Conditional>;
  putObjectIfMatch(bucket: string, key: string, body: Uint8Array, etag: string, opts?: PutOpts): Promise<Conditional>;
}

export const DEFEND_PREFIX = "defend/";
export const CONSOLE_DEFEND_PREFIX = "console/defend/";
export const LEDGER_PREFIX = "defend/ledger/";
export const VERDICT_PREFIX = "defend/verdicts/";
export const HEAD_KEY = "defend/head.json";

/** Active request directories, oldest hour first. */
export function hours(prefix: string, ms: number): string[] {
  return [2, 1, 0].map(
    (n) => `${prefix}${new Date(ms - n * 3_600_000).toISOString().slice(0, 13).replace(/[-T]/g, "")}/`,
  );
}

/** A listing past either bound is refused whole by the client, never returned cut short. */
export const SCAN_BOUNDS: ListBounds = Object.freeze({ maxPages: 100, maxEntries: 100_000 });
// Console listings are scoped to a single hour or request. They never draw on the ledger walk.
const CONSOLE_BOUNDS: ListBounds = Object.freeze({ maxPages: 20, maxEntries: 20_000 });
const KEY_BOUNDS: ListBounds = Object.freeze({ maxPages: 2, maxEntries: 1_000 });
/** The head gains a version on every swap, so its whole history is walked under the scan bounds. */
const HEAD_BOUNDS: ListBounds = SCAN_BOUNDS;
/** A Defend record is small; the largest is an `accepted` entry carrying its request (≤ 32 KiB body). */
const MAX_RECORD_BYTES = 256 * 1024;

export interface StoreOptions {
  readonly s3: StoreS3;
  readonly bucket: string;
  /** The install's name: every key lives under `wardensec/{name}/`. */
  readonly instance: string;
}

export type TamperReason = "delete_marker" | "extra_version";
export interface Tamper {
  readonly reason: TamperReason;
  /** The key relative to the install's root. Data, never a label. */
  readonly key: string;
}

export interface Scan {
  readonly tampered: readonly Tamper[];
  /** Every live key under the prefixes, relative to the root, sorted. */
  readonly keys: readonly string[];
}

export type Read =
  | { readonly state: "absent" }
  | {
      readonly state: "present";
      readonly text: string;
      readonly versionId: string;
      readonly etag: string;
      /** The live version's S3 LastModified, epoch ms, when the listing showed it (the judge's instant). */
      readonly lm?: number;
    }
  | { readonly state: "tampered"; readonly tamper: Tamper };

export function ledgerKey(seq: number): string {
  if (!Number.isSafeInteger(seq) || seq < 0 || seq > 999_999_999_999) throw new RangeError("seq out of range");
  return `${LEDGER_PREFIX}${String(seq).padStart(12, "0")}.json`;
}

/** The sequence number a ledger key names, or null when the key is not one the ledger writes. */
export function seqOfKey(key: string): number | null {
  const m = /^defend\/ledger\/([0-9]{12})\.json$/.exec(key);
  return m === null ? null : Number(m[1]);
}

export function verdictKey(actHash: string): string {
  if (!/^[0-9a-f]{64}$/.test(actHash)) throw new RangeError("not an action hash");
  return `${VERDICT_PREFIX}${actHash}.json`;
}

function isDefendKey(rel: string): boolean {
  return rel.startsWith(DEFEND_PREFIX) || rel.startsWith(CONSOLE_DEFEND_PREFIX);
}

/** The tamper rule over one key's versions (newest first, as S3 lists them). */
export function tamperOf(rel: string, versions: readonly Version[]): Tamper | null {
  if (!isDefendKey(rel)) return null;
  if (versions.some((v) => v.kind === "delete_marker")) return { reason: "delete_marker", key: rel };
  if (rel !== HEAD_KEY && versions.length > 1) return { reason: "extra_version", key: rel };
  return null;
}

const UTF8 = new TextDecoder("utf-8", { fatal: true });

export class DefendStore {
  readonly #s3: StoreS3;
  readonly #bucket: string;
  readonly root: string;

  constructor(opts: StoreOptions) {
    if (!/^[a-z0-9-]{1,16}$/.test(opts.instance)) throw new RangeError("instance name is not one we address");
    this.#s3 = opts.s3;
    this.#bucket = opts.bucket;
    this.root = `wardensec/${opts.instance}/`;
  }

  #abs(rel: string): string {
    if (!isDefendKey(rel)) throw new RangeError("not a Defend key");
    return `${this.root}${rel}`;
  }

  /**
   * Lists each prefix by version (sweep step 3). Every delete marker and every extra version is a tamper finding;
   * the live keys come back sorted. A listing that fails or passes its bounds throws: the step fails, loudly.
   */
  async scan(prefixes: readonly string[], signedFiling = false): Promise<Scan> {
    const byKey = new Map<string, Version[]>();
    for (const prefix of prefixes) {
      const abs = this.#abs(prefix);
      const bounds = prefix.startsWith(CONSOLE_DEFEND_PREFIX) ? CONSOLE_BOUNDS : SCAN_BOUNDS;
      for (const v of await this.#s3.listAllVersions(this.#bucket, abs, bounds)) {
        if (!v.key.startsWith(abs)) continue;
        const rel = v.key.slice(this.root.length);
        const list = byKey.get(rel) ?? [];
        list.push(v);
        byKey.set(rel, list);
      }
    }
    const tampered: Tamper[] = [];
    const keys: string[] = [];
    for (const [rel, versions] of byKey) {
      const t = tamperOf(rel, versions);
      if (t !== null) tampered.push(t);
      else {
        // Check versions even for junk. A signed filing cannot fit in 128 bytes or exceed the canonical reader's limit.
        const v = versions[0];
        const size = v?.kind === "version" ? v.size : undefined;
        if (!signedFiling || size === undefined || (size >= 128 && size <= 64 * 1024)) keys.push(rel);
      }
    }
    const order = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
    tampered.sort((a, b) => order(a.key, b.key));
    return Object.freeze({ tampered: Object.freeze(tampered), keys: Object.freeze(keys.sort(order)) });
  }

  /** Reads one key: its versions first, then the one live version by id. */
  async read(rel: string, maxBytes = MAX_RECORD_BYTES): Promise<Read> {
    if (rel === HEAD_KEY) return this.readHead();
    return this.#readVersions(rel, await this.#s3.versionsOfKey(this.#bucket, this.#abs(rel), KEY_BOUNDS), maxBytes);
  }

  /**
   * Reads the head. It gains a version on every swap, so every version of the key is walked under a bounded
   * page walk: a delete marker at any depth is tamper. A walk past its bounds is refused whole by the client
   * and throws, so a head too deep to check never reads as present.
   */
  async readHead(): Promise<Read> {
    const abs = this.#abs(HEAD_KEY);
    const versions = await this.#s3.versionsOfKey(this.#bucket, abs, HEAD_BOUNDS);
    return this.#readVersions(HEAD_KEY, versions);
  }

  async #readVersions(rel: string, versions: readonly Version[], maxBytes = MAX_RECORD_BYTES): Promise<Read> {
    const tamper = tamperOf(rel, versions);
    if (tamper !== null) return { state: "tampered", tamper };
    const live = versions.find((v): v is ObjectVersion => v.kind === "version" && v.isLatest);
    if (live === undefined) return { state: "absent" };
    const obj = await this.#s3.getObject(this.#bucket, this.#abs(rel), {
      versionId: live.versionId,
      maxBytes,
    });
    const lm = live.lastModified?.getTime();
    return {
      state: "present",
      text: UTF8.decode(obj.body),
      versionId: live.versionId,
      etag: obj.etag ?? live.etag,
      ...(lm === undefined || !Number.isSafeInteger(lm) ? {} : { lm }),
    };
  }

  /**
   * S3's LastModified (epoch ms) of each of a rewritten key's newest versions, newest first: one page of its versions,
   * its recent history and never all of it. A listing that fails throws.
   */
  async newestWrites(rel: string): Promise<readonly number[]> {
    const abs = this.#abs(rel);
    const page = await this.#s3.listObjectVersions(this.#bucket, { prefix: abs, maxKeys: 1000 });
    const out: number[] = [];
    for (const v of page.entries) {
      const lm = v.kind === "version" && v.key === abs ? v.lastModified?.getTime() : undefined;
      if (lm !== undefined && Number.isSafeInteger(lm)) out.push(lm);
    }
    return out;
  }

  /** Writes a write-once key. `exists`: the slot is taken, by an earlier write or a concurrent writer. */
  async putOnce(rel: string, text: string): Promise<"written" | "exists"> {
    if (rel === HEAD_KEY) throw new RangeError("the head is written by swap");
    const r = await this.#s3.putObjectIfAbsent(this.#bucket, this.#abs(rel), Buffer.from(text, "utf8"), {
      contentType: "application/json",
    });
    return r.ok ? "written" : "exists";
  }

  /** Swaps the head from the ETag last read (null: its first write). `lost`: someone else moved it. */
  async swapHead(text: string, etag: string | null): Promise<{ readonly ok: true; readonly etag: string } | "lost"> {
    const body = Buffer.from(text, "utf8");
    const opts = { contentType: "application/json" } as const;
    const r =
      etag === null
        ? await this.#s3.putObjectIfAbsent(this.#bucket, this.#abs(HEAD_KEY), body, opts)
        : await this.#s3.putObjectIfMatch(this.#bucket, this.#abs(HEAD_KEY), body, etag, opts);
    if (!r.ok || r.etag === null) return "lost";
    return { ok: true, etag: r.etag };
  }
}

/**
 * The replay guard, double: the verdict key must not exist, and the act hash must not be in the decided index folded
 * from the ledger. Hiding the verdict (never written, or a delete marker) does not free the hash; a delete marker on
 * the verdict is `tampered`.
 */
export async function replayCheck(
  store: DefendStore,
  decided: ReadonlySet<string>,
  actHash: string,
): Promise<"fresh" | "replay" | "tampered"> {
  const verdict = await store.read(verdictKey(actHash));
  if (verdict.state === "tampered") return "tampered";
  if (verdict.state === "present" || decided.has(actHash)) return "replay";
  return "fresh";
}
