import { createHash } from "node:crypto";
import { RULEPACK_FILE } from "../release/files.js";
import { EMPTY_SHA256, formsAgree, GUARD_FILES, type ManifestFacts } from "../release/manifest-text.js";
import { parseStock } from "../release/stock.js";
import { readStockedFacts } from "../release/text.js";
import { type EvidenceClass, type EvidenceGap, evidenceGap, retryEvidence } from "./evidence.js";
import { readBody } from "./kernel/body.js";
import { HISTORY_RELEASES } from "./kernel/data/history/index.js";
import type { FoldInput, FoldTrust } from "./kernel/fold.js";
import { readGenesis } from "./kernel/genesis.js";
import { readParamsManifest } from "./kernel/kinds/install-params.js";
import { isObject } from "./kernel/kinds/read.js";
import { readDerived } from "./kernel/kinds/release-adopt.js";
import { readPack } from "./kernel/packdelta.js";
import { parseStrict } from "./kernel/strictjson.js";
import { type GuardHashes, readGuards } from "./kernel/trust.js";
import { walkObjects } from "./kernel/walk.js";

// The release trust facts every folder hands the fold. Nothing is a default: a release.txt, params.json or derivation
// that is absent, unreadable or does not hash is left out, and the fold says `params_unknown` or waits the
// `root.long` lock (24 hours with one approver, 1 hour with two) of a release it cannot compare.

/** The read half of the release bucket, as each folder reaches it with its own session. */
export interface ReleaseObjects {
  /** The object's bytes; null when the key holds none. Throws when it cannot read. */
  get(key: string): Promise<Uint8Array | null>;
  /**
   * Every key under `prefix` with its LastModified (epoch ms). Throws when it cannot list. Absent for a folder that may
   * not list the bucket (setup's door at A17, where the ledger holds only genesis and the release it adopted): then
   * only the running release's derivation is read.
   */
  list?(prefix: string): Promise<readonly { readonly key: string; readonly lm: number }[]>;
}

/** The release a folder runs, as it was told: by its environment, its stack or its launcher. */
export interface RunningRelease {
  readonly release_sha256: string;
  readonly kernel_sha256: string;
}

/** The gate's prefix for derivations (src/gate/apply/derive.ts DERIVED_PREFIX; a test holds the two equal). */
export const DERIVED_PREFIX = "gate/derived/";
/** Derivations read per fold beside the running release's. */
export const MAX_DERIVED = 24;
/** No release object a folder reads here is larger (release-load's MAX_OBJECT_BYTES, the kernel's manifest cap). */
export const MAX_OBJECT_BYTES = 1_048_576;

const HEX64 = /^[0-9a-f]{64}$/;
const DERIVED_KEY = /^gate\/derived\/([0-9a-f]{64})\.json$/;
const sha256 = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");

export type FactWord = "read" | "absent" | "unread";

/** What the reader found, in closed words and counts only: never a key, a value or anything the bucket said. */
export interface TrustFactsReport {
  /** No running release named: the folder folds as one that does not know its release. */
  readonly release: "known" | "unknown";
  readonly release_txt: FactWord;
  readonly params: FactWord;
  readonly guards: FactWord;
  /** Derivations supplied (each hashed and parsed as the kernel's derived manifest for its release). */
  readonly derived: number;
  /** More derivations were listed than MAX_DERIVED; the oldest were left out. */
  readonly capped: boolean;
  /** Reads that failed (an error, or bytes that did not hash to their name). */
  readonly unread: number;
  readonly gaps?: readonly EvidenceGap[];
}

export interface TrustFacts {
  readonly trust: FoldTrust;
  readonly report: TrustFactsReport;
}

/** Bytes already read, by key. Only keys whose content never changes are kept. */
export type TrustFactsCache = Map<string, Uint8Array>;
const CACHE_MAX = 4 * (MAX_DERIVED + 1) + 8;

/** Release files an export carries, at most: every one `readTrustFacts` asks for, with room for more archived releases. */
export const MAX_RECORDED = 128;
/** The keys `readTrustFacts` asks for: by content address, a release's stock manifest, and the gate's derivation. */
export const RELEASE_OBJECT_KEY =
  /^(?:sha256\/[0-9a-f]{64}|stock\/[0-9a-f]{64}\.txt|gate\/derived\/[0-9a-f]{64}\.json)$/;

/** `objects`, with every file it returned kept in `held`. */
export function recordReleaseObjects(objects: ReleaseObjects): {
  readonly objects: ReleaseObjects;
  readonly held: ReadonlyMap<string, Uint8Array>;
} {
  const held = new Map<string, Uint8Array>();
  const list = objects.list?.bind(objects);
  return {
    held,
    objects: {
      async get(key) {
        const bytes = await objects.get(key);
        if (bytes !== null && bytes.length <= MAX_OBJECT_BYTES && (held.has(key) || held.size < MAX_RECORDED))
          held.set(key, bytes);
        return bytes;
      },
      ...(list === undefined ? {} : { list }),
    },
  };
}

/** Recorded files as a release bucket. Nothing in them is trusted for being here: `readTrustFacts` checks each one. */
export function replayReleaseObjects(held: ReadonlyMap<string, Uint8Array>): ReleaseObjects {
  return {
    get: (key) => Promise.resolve(held.get(key) ?? null),
    list: (prefix) =>
      Promise.resolve([...held.keys()].filter((key) => key.startsWith(prefix)).map((key) => ({ key, lm: 0 }))),
  };
}

/** Whether the running release's own `release.txt` names another kernel, or none. False when that file is not held whole. */
export function recordedKernelDiffers(held: ReadonlyMap<string, Uint8Array>, running: RunningRelease): boolean {
  const text = held.get(`sha256/${running.release_sha256}`);
  const read = text === undefined ? null : readStockedFacts(text, running.release_sha256);
  return read?.ok === true && read.facts.files.get("authority-kernel.js") !== running.kernel_sha256;
}

/** The trust a folder that holds no release bucket passes: its release, as it knows it, and nothing read. */
export function baseTrust(running: RunningRelease | undefined): FoldTrust {
  return running === undefined ? { models: [] } : { models: [], release: { ...running } };
}

const UNKNOWN: TrustFactsReport = Object.freeze({
  release: "unknown",
  release_txt: "absent",
  params: "absent",
  guards: "absent",
  derived: 0,
  capped: false,
  unread: 0,
});

/** Releases read beside the running one, at most. */
const MAX_EARLIER = 256;

/**
 * The releases the signed records name: genesis's first, then each `release.adopt`'s. Read from the records and not
 * from a fold: a fold without the releases' facts refuses the first setting it cannot judge and every record linked
 * after it, later adoptions included.
 */
export function releasesNamed(ledger: Pick<FoldInput, "hub" | "mailbox" | "capped">): readonly string[] {
  const named = new Set<string>();
  for (const entry of walkObjects(ledger.hub, ledger.mailbox, ledger.capped).hub) {
    if (entry.seq === 0) {
      const genesis = readGenesis(entry.record.body_c14n);
      if (genesis.ok) named.add(genesis.facts.release.release_sha256);
      continue;
    }
    const body = readBody(entry.record.body_c14n);
    if (!body.ok || body.header.kind !== "release.adopt") continue;
    if (typeof body.body.release_sha256 === "string") named.add(body.body.release_sha256);
  }
  return [...named];
}

/**
 * Whether any record in the hub is judged by release files. Without one an unread release bucket changes nothing, so a
 * reader who may not read that bucket still has the whole ledger.
 */
export function needsReleaseFacts(ledger: Pick<FoldInput, "hub" | "mailbox" | "capped">): boolean {
  return walkObjects(ledger.hub, ledger.mailbox, ledger.capped).hub.some((entry) => {
    const read = readBody(entry.record.body_c14n);
    if (!read.ok) return false;
    const { kind } = read.header;
    if (kind === "release.adopt" || kind === "install.params") return true;
    const { change } = read.body;
    return kind === "policy.change" && isObject(change) && change.key === "rules.vendor_pack";
  });
}

/** The earlier releases this build's archive names: what a folder that has not read the ledger looks for. */
const ARCHIVED_RELEASES: readonly string[] = Object.freeze(Object.keys(HISTORY_RELEASES));

/**
 * The trust facts for `running`, read through `objects`. Never throws. `earlier` names the releases the ledger's
 * settings may have been signed on, the founding one included: a folder that has read the ledger passes
 * `releasesNamed`. One that cannot be read is left out and is no gap here: the fold refuses the setting that needs it.
 */
export async function readTrustFacts(
  objects: ReleaseObjects | null,
  running: RunningRelease | undefined,
  cache?: TrustFactsCache,
  earlier: readonly string[] = ARCHIVED_RELEASES,
): Promise<TrustFacts> {
  if (running === undefined || !HEX64.test(running.release_sha256) || !HEX64.test(running.kernel_sha256)) {
    return { trust: { models: [] }, report: UNKNOWN };
  }
  if (objects === null) {
    return {
      trust: baseTrust(running),
      report: { ...UNKNOWN, release: "known", release_txt: "unread", params: "unread", guards: "unread" },
    };
  }
  let unread = 0;
  const gaps: EvidenceGap[] = [];
  const gap = (kind: EvidenceClass, key: string) => gaps.push(evidenceGap(kind, key));
  const manifests = new Map<string, Uint8Array>();
  const releaseParams = new Map<string, string>();

  // One immutable object: from the cache, or read, size-capped, and (for a content address) hashed.
  const fetch = async (
    key: string,
    hash: string | null,
    required = hash !== null,
    valid?: (body: Uint8Array) => boolean,
    counted = true,
  ): Promise<Uint8Array | null | "unread"> => {
    const held = hash === null ? undefined : cache?.get(key);
    if (held !== undefined) return held;
    let bytes: Uint8Array | null;
    try {
      bytes = await retryEvidence(
        async () => {
          const body = await objects.get(key);
          if (
            body !== null &&
            (!(body instanceof Uint8Array) ||
              body.length > MAX_OBJECT_BYTES ||
              (hash !== null && sha256(body) !== hash) ||
              (valid !== undefined && !valid(body)))
          )
            throw new Error("unread evidence");
          return body;
        },
        (result) => required && result === null,
      );
    } catch {
      if (counted) unread++;
      return "unread";
    }
    if (bytes === null) return null;
    if (cache !== undefined && hash !== null) {
      if (cache.size >= CACHE_MAX) cache.clear();
      cache.set(key, bytes);
    }
    return bytes;
  };
  const byHash = (hex: string) => fetch(`sha256/${hex}`, hex);

  const documentOf = (bytes: Uint8Array) => {
    try {
      const parsed = parseStrict(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
      return parsed.ok && isObject(parsed.value) ? parsed.value : null;
    } catch {
      return null;
    }
  };

  // params.json's hash from a release's release.txt, and the file itself into the manifests. An `earlier` release's
  // misses are neither counted nor gaps.
  const paramsOf = async (
    release: string,
    needed = true,
  ): Promise<{ txt: FactWord; params: FactWord; sha?: string; text?: Uint8Array }> => {
    const object = needed ? byHash : (hex: string) => fetch(`sha256/${hex}`, hex, false, undefined, false);
    const miss = needed ? gap : () => undefined;
    const text = await object(release);
    if (text === "unread" || text === null) {
      miss("release text", `sha256/${release}`);
      return text === null ? { txt: "absent", params: "absent" } : { txt: "unread", params: "unread" };
    }
    const parsed = readStockedFacts(text, release);
    // the release's vendor rule pack, by its hash, so an adoption of `rules.vendor_pack` is classed from the two
    // bodies.
    const packSha = parsed.ok ? parsed.facts.files.get(RULEPACK_FILE) : undefined;
    if (packSha !== undefined && HEX64.test(packSha)) {
      const pack = await object(packSha);
      if (pack !== null && pack !== "unread") {
        manifests.set(packSha, pack);
        const serial = documentOf(pack)?.serial;
        if (
          typeof serial !== "number" ||
          !Number.isSafeInteger(serial) ||
          serial < 1 ||
          !readPack({ serial, sha256: packSha }, pack)
        )
          miss("rule pack", `sha256/${packSha}`);
      } else miss("rule pack", `sha256/${packSha}`);
    }
    const sha = parsed.ok ? parsed.facts.files.get("params.json") : undefined;
    if (sha === undefined || !HEX64.test(sha)) {
      if (needed) unread++;
      miss("release text", `sha256/${release}`);
      return { txt: "unread", params: "unread" };
    }
    releaseParams.set(release, sha);
    const params = await object(sha);
    if (params === null || params === "unread") miss("parameters", `sha256/${sha}`);
    if (params === "unread") return { txt: "read", params: "unread", sha, text };
    if (params === null) return { txt: "read", params: "absent", sha, text };
    if (!readParamsManifest(documentOf(params))) miss("parameters", `sha256/${sha}`);
    manifests.set(sha, params);
    return { txt: "read", params: "read", sha, text };
  };

  // A derivation for `release`: kept only when it parses as the kernel's derived manifest for that release.
  const derivedOf = async (release: string, listed: boolean): Promise<boolean> => {
    const bytes = await fetch(
      `${DERIVED_PREFIX}${release}.json`,
      null,
      listed,
      (body) => readDerived(body)?.release_sha256 === release,
    );
    if (bytes === null || bytes === "unread") {
      if (listed || bytes === "unread") gap("derived release", `${DERIVED_PREFIX}${release}.json`);
      return false;
    }
    manifests.set(sha256(bytes), bytes);
    return true;
  };

  const own = running.release_sha256;
  const mine = await paramsOf(own);
  let guards: FactWord = "unread";
  let guardHashes: GuardHashes | undefined;
  if (mine.text !== undefined) {
    const g = await guardsOf(mine.text, own, fetch, byHash, gap);
    guards = g.word;
    guardHashes = g.guards;
  } else if (mine.txt === "absent") {
    guards = "absent";
  }

  let listed: readonly { readonly key: string; readonly lm: number }[] = [];
  try {
    const list = objects.list?.bind(objects);
    listed = list ? await retryEvidence(() => list(DERIVED_PREFIX)) : [];
  } catch {
    unread++;
    gap("derived release", DERIVED_PREFIX);
  }
  let listedOwn = false;
  const others = new Map<string, number>();
  for (const o of listed) {
    const m = DERIVED_KEY.exec(typeof o?.key === "string" ? o.key : "");
    if (m?.[1] === undefined) continue;
    if (m[1] === own) {
      listedOwn = true;
      continue;
    }
    const lm = typeof o.lm === "number" && Number.isFinite(o.lm) ? o.lm : 0;
    others.set(m[1], Math.max(others.get(m[1]) ?? Number.NEGATIVE_INFINITY, lm));
  }
  const newest = [...others].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).map(([r]) => r);
  const capped = newest.length > MAX_DERIVED;
  if (capped) gap("derived release", DERIVED_PREFIX);
  let derived = (await derivedOf(own, listedOwn)) ? 1 : 0;
  for (const r of newest.slice(0, MAX_DERIVED)) {
    if (await derivedOf(r, true)) derived++;
    await paramsOf(r);
  }
  const unseen = [...new Set(earlier)]
    .filter((r) => HEX64.test(r) && r !== own && !releaseParams.has(r))
    .slice(0, MAX_EARLIER);
  await Promise.all(unseen.map((r) => paramsOf(r, false)));

  const release: NonNullable<FoldTrust["release"]> = {
    release_sha256: own,
    kernel_sha256: running.kernel_sha256,
    ...(mine.sha === undefined ? {} : { params_sha256: mine.sha }),
    ...(guardHashes === undefined ? {} : { guards: guardHashes }),
  };
  return {
    trust: {
      models: [],
      release,
      ...(manifests.size === 0 ? {} : { manifests }),
      ...(releaseParams.size === 0 ? {} : { release_params: releaseParams }),
    },
    report: {
      release: "known",
      release_txt: mine.txt,
      params: mine.params,
      guards,
      derived,
      capped,
      unread,
      ...(gaps.length ? { gaps } : {}),
    },
  };
}

// release.json's `guards`, found through the stock manifest and bound to release.txt: its facts must render release.txt
// byte for byte (`formsAgree`, the check release verification makes), and `guards` must be exactly the three guarded
// hashes by the kernel's own reader.
async function guardsOf(
  text: Uint8Array,
  release: string,
  fetch: (
    key: string,
    hash: string | null,
    required?: boolean,
    valid?: (body: Uint8Array) => boolean,
  ) => Promise<Uint8Array | null | "unread">,
  byHash: (hex: string) => Promise<Uint8Array | null | "unread">,
  gap: (kind: EvidenceClass, key: string) => void,
): Promise<{ word: FactWord; guards?: GuardHashes }> {
  const stockKey = `stock/${release}.txt`;
  const stockBytes = await fetch(stockKey, null, true, (bytes) => parseStock(bytes) !== null);
  const stock = stockBytes === null || stockBytes === "unread" ? null : parseStock(stockBytes);
  if (stock === null) {
    gap("release stock", stockKey);
    return { word: stockBytes === null ? "absent" : "unread" };
  }
  const guardKey = `sha256/${stock.json}`;
  const badGuard = () => {
    gap("guard manifest", guardKey);
    return { word: "unread" as const };
  };
  const json = await byHash(stock.json);
  if (json === null) {
    gap("guard manifest", guardKey);
    return { word: "absent" };
  }
  if (json === "unread") return badGuard();
  let raw: unknown;
  try {
    raw = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(json));
  } catch {
    return badGuard();
  }
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return badGuard();
  if (!formsAgree(raw as ManifestFacts, text)) return badGuard();
  const named = (raw as Record<string, unknown>).guards;
  if (named === undefined) return { word: "absent" };
  const guards = readGuards(named as Parameters<typeof readGuards>[0]);
  if (guards === null) return badGuard();
  // Each guard must be its guarded file's hash as release.txt's own file lines name it (formsAgree proved `files`
  // renders release.txt byte for byte), and the empty hash for a component the launch release does not ship: the
  // binding ReleaseManifestV2 makes.
  const files = (raw as { files?: Record<string, { sha256?: unknown } | undefined> }).files ?? {};
  for (const [guard, file] of Object.entries(GUARD_FILES)) {
    const want = file === null ? EMPTY_SHA256 : files[file]?.sha256;
    if (typeof want !== "string" || guards[guard as keyof GuardHashes] !== want) return badGuard();
  }
  return { word: "read", guards };
}

const BUCKET_NAME = /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/;

/**
 * The running release and the release bucket from a folder's environment: WARDEN_RELEASE_SHA256 with
 * WARDEN_KERNEL_SHA256 (set from the verified release, never typed), and WARDEN_RELEASE_BUCKET.
 */
export function releaseFromEnv(env: Readonly<Record<string, string | undefined>>): {
  readonly release?: RunningRelease;
  readonly bucket: string | null;
} {
  const release_sha256 = env.WARDEN_RELEASE_SHA256 ?? "";
  const kernel_sha256 = env.WARDEN_KERNEL_SHA256 ?? "";
  const bucket = env.WARDEN_RELEASE_BUCKET ?? "";
  const known = HEX64.test(release_sha256) && HEX64.test(kernel_sha256);
  return {
    ...(known ? { release: { release_sha256, kernel_sha256 } } : {}),
    bucket: known && BUCKET_NAME.test(bucket) ? bucket : null,
  };
}
