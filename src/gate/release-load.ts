import { createHash } from "node:crypto";
import { releaseObjectKey } from "../install/contract.js";
import { releaseCommand } from "../release/command.js";
import {
  INDEX_NAMESPACE,
  type IndexCode,
  type IndexFile,
  type IndexRecord,
  type IndexRelease,
  parseIndex,
  releaseInIndex,
  type VerifiedIndex,
  verifyIndex,
  verifyIndexChain,
} from "../release/index.js";
import { pqSigner, RELEASE_APPLICATION, type RootFile, type RootState, verifyRootChain } from "../release/root.js";
import { verifySshsig } from "../release/sshsig.js";
import { parseStock, type Stock, stockKey } from "../release/stock.js";
import { type SigFile, type VerifiedRelease, verifyRelease } from "../release/verify.js";
import type { GateCode } from "./api.js";

// Release loading. From `release_sha256` alone the gate finds everything it verifies, through the stocked manifest:
// release.txt by its own hash, then release.json, the signatures, the root files and the index files by the content
// addresses the manifest lists. The manifest is unsigned and carries no authority: every object it names is read by its
// `sha256/<hex>` key and hashed on read, and every one is verified on use. The root chain is verified from the root
// built into the gate's own code; the release by `verifyRelease`; the caller's index chain (the stocked index files, by
// hash) on top of the newest index the gate itself stored under `index/`. Each newer index is stored write-once, with
// the bytes of its counted signatures beside it, before the release is judged against it, so a later call cannot be
// handed an older one (GATE_INDEX_ROLLBACK).
//
// What is refused, by code: a root chain that does not verify from the built-in root (GATE_ROOT_CHAIN, with the root's own
// code in the detail: a root without two root keys of the root before it from distinct custodies, a skipped serial, a
// root its own keys did not sign), so no key of a root nobody proved is ever counted for a release, an index or a
// delegation; a release or object that does not verify (GATE_RELEASE_UNSIGNED); a release
// the verified index does not name, or names differently (GATE_RELEASE_UNSIGNED: an adoption of it would be void,
// 3.16.1); a revoked release (GATE_RELEASE_REVOKED); a release below the index `minimum` or an index older than the one
// stored (GATE_INDEX_ROLLBACK); an expired index when the caller asks freshness (GATE_INDEX_EXPIRED); any other index
// that does not verify (GATE_INDEX_UNWITNESSED); a candidate without AllowCandidate (GATE_RELEASE_CANDIDATE).
//
// Every detail is built from values this file derived and validated itself; nothing a stocked object says is echoed.

/** The release bucket as the gate sees it. `get` answers null for an absent key and throws when it cannot read. */
export interface ReleaseStore {
  get(key: string): Promise<Uint8Array | null>;
  /** A write-once put (`IfNoneMatch: "*"`): `exists` when the key already holds an object. */
  putIfAbsent(key: string, bytes: Uint8Array): Promise<"put" | "exists">;
  /** Every key under `prefix`, all pages. */
  list(prefix: string): Promise<readonly string[]>;
}

export interface LoadInput {
  readonly release_sha256: string;
  /** The stocked index files, by content address, oldest first. */
  readonly index_chain: readonly string[];
  /** `root-1.txt` as built into the gate zip. */
  readonly builtInRoot: Uint8Array;
  /** Only the suites and the pre-ceremony build accept a test root. */
  readonly allowTestRoots?: boolean;
  /** The gate's clock (epoch ms) when the plan changes the running release; null when no freshness is asked. */
  readonly now: number | null;
  readonly allowCandidate: boolean;
}

export type LoadResult =
  | {
      readonly ok: true;
      readonly release: VerifiedRelease;
      readonly roots: RootState;
      readonly index: VerifiedIndex;
      readonly entry: IndexRelease;
      /** The index serials this call stored. */
      readonly stored: readonly number[];
    }
  | { readonly ok: false; readonly code: GateCode; readonly detail: string };

const HEX64 = /^[0-9a-f]{64}$/;
const MAX_OBJECT_BYTES = 1024 * 1024;
const STORED_INDEX = /^index\/(\d{8})\.txt$/;
const INDEX_OFFER = /^stock\/index\/([0-9a-f]{64})\.txt$/;
const STOCK_MANIFEST = /^stock\/[0-9a-f]{64}\.txt$/;

/** Where setup stocks a release's manifest of signatures, roots and indexes: one builder, src/release/stock.ts. */
export { stockKey };

const storedKey = (serial: number, ext: "txt" | "sigs") => `index/${String(serial).padStart(8, "0")}.${ext}`;
const sha256Hex = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");

type Held = { readonly bytes: Uint8Array; readonly sigs: Uint8Array[] };
type Fail = { readonly ok: false; readonly code: GateCode; readonly detail: string };
const fail = (code: GateCode, detail: string): Fail => ({ ok: false, code, detail });

class Refused extends Error {
  constructor(readonly refusal: Fail) {
    super(refusal.detail);
  }
}

/** One object by its content address, hashed on read. */
async function byHash(store: Pick<ReleaseStore, "get">, hex: string, what: string): Promise<Uint8Array> {
  if (!HEX64.test(hex)) throw new Refused(fail("GATE_RELEASE_UNSIGNED", `${what}: not a content address`));
  const bytes = await store.get(releaseObjectKey(hex));
  if (bytes === null) throw new Refused(fail("GATE_RELEASE_UNSIGNED", `${what}: sha256/${hex} is not loaded`));
  if (bytes.length > MAX_OBJECT_BYTES || sha256Hex(bytes) !== hex) {
    throw new Refused(fail("GATE_RELEASE_UNSIGNED", `${what}: sha256/${hex} does not hash to its name`));
  }
  return bytes;
}

const ROLLBACK_CODES: ReadonlySet<IndexCode> = new Set([
  "INDEX_ROLLBACK",
  "INDEX_HISTORY_FORKED",
  "INDEX_MINIMUM_REGRESSED",
  "INDEX_ISSUED_REGRESSED",
  "INDEX_NOT_APPEND_ONLY",
  "SIGNATURE_COUNTER_REGRESSED",
  "SIGNATURE_SERIAL_REGRESSED",
]);

function indexRefusal(code: IndexCode, what: string): Fail {
  if (code === "INDEX_EXPIRED") return fail("GATE_INDEX_EXPIRED", `${what}: INDEX_EXPIRED`);
  if (ROLLBACK_CODES.has(code)) return fail("GATE_INDEX_ROLLBACK", `${what}: ${code}`);
  return fail("GATE_INDEX_UNWITNESSED", `${what}: ${code}`);
}

/**
 * The newest index the gate stored, re-verified from its stored bytes and signatures under the verified roots. Null
 * when it has stored none. Only the gate writes `index/` (bucket policy GatePrefixByGate), so one that does not
 * verify is a fault or tampering, and is refused.
 */
export async function loadStoredIndex(
  store: Pick<ReleaseStore, "get" | "list">,
  roots: RootState,
): Promise<VerifiedIndex | null> {
  const serials: number[] = [];
  for (const key of await store.list("index/")) {
    const m = STORED_INDEX.exec(key);
    if (m !== null) serials.push(Number(m[1]));
  }
  serials.sort((a, b) => a - b);
  if (serials.length === 0) return null;
  const files: IndexFile[] = [];
  for (const serial of serials) {
    const bytes = await store.get(storedKey(serial, "txt"));
    const sigList = await store.get(storedKey(serial, "sigs"));
    const sigs = sigList === null ? null : storedSigs(sigList);
    if (bytes === null || sigs === null) {
      throw new Refused(fail("GATE_INDEX_UNWITNESSED", `stored index ${serial}: incomplete`));
    }
    files.push({ bytes, sigs });
  }
  const r = verifyIndexChain(null, files, roots, null);
  if (!r.ok) throw new Refused(indexRefusal(r.code, "stored index"));
  return r.index;
}

const MAX_STORED_SIGS = 64;
const MAX_SIG_BYTES = 64 * 1024;
const B64 = /^[A-Za-z0-9+/]+={0,2}$/;

/** The signatures stored beside an index: their own bytes, base64, under the gate's prefix. They never depend on the
 *  installer-stocked `sha256/` objects, which can be removed or replaced after the index was stored. */
function storedSigs(bytes: Uint8Array): Uint8Array[] | null {
  try {
    const v: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    if (!Array.isArray(v) || v.length > MAX_STORED_SIGS) return null;
    const out: Uint8Array[] = [];
    for (const s of v) {
      if (typeof s !== "string" || !B64.test(s) || s.length % 4 !== 0) return null;
      const b = new Uint8Array(Buffer.from(s, "base64"));
      if (b.length === 0 || b.length > MAX_SIG_BYTES || Buffer.from(b).toString("base64") !== s) return null;
      out.push(b);
    }
    return out;
  } catch {
    return null;
  }
}

const encodeSigs = (sigs: readonly Uint8Array[]) =>
  new TextEncoder().encode(JSON.stringify(sigs.map((b) => Buffer.from(b).toString("base64"))));

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

/**
 * The read-only half of loadRelease: the stocked release's root chain from the built-in root and its signatures by
 * `verifyRelease`, with no index and no write. Setup uses it before it signs a release zip with the install's own
 * profile: only a release whose signatures verify gets its code signed.
 */
export async function verifyStocked(
  store: Pick<ReleaseStore, "get">,
  release_sha256: string,
  builtInRoot: Uint8Array,
  allowTestRoots = false,
): Promise<{ ok: true; release: VerifiedRelease; roots: RootState } | Fail> {
  if (!HEX64.test(release_sha256)) return fail("GATE_RELEASE_UNSIGNED", "release_sha256 is not a hash");
  try {
    const r = await verifyStockedIn(store, release_sha256, builtInRoot, allowTestRoots);
    return r.ok ? { ok: true, release: r.release, roots: r.roots } : r;
  } catch (e) {
    if (e instanceof Refused) return e.refusal;
    throw e;
  }
}

async function verifyStockedIn(
  store: Pick<ReleaseStore, "get">,
  sha: string,
  builtInRoot: Uint8Array,
  allowTestRoots: boolean,
): Promise<
  { ok: true; stock: Stock; release: VerifiedRelease; roots: RootState; files: ReadonlyMap<string, Uint8Array> } | Fail
> {
  const stockBytes = await store.get(stockKey(sha));
  if (stockBytes === null) return fail("GATE_RELEASE_UNSIGNED", `release ${sha} is not loaded`);
  const stock = parseStock(stockBytes);
  if (stock === null) return fail("GATE_RELEASE_UNSIGNED", `release ${sha}: the load manifest is malformed`);

  const text = await byHash(store, sha, "release.txt");
  const json = await byHash(store, stock.json, "release.json");

  // The root chain from the root built into this code; newer roots in serial order, every root signature offered.
  const rootSigs: Uint8Array[] = [];
  for (const h of stock.sigs.root) rootSigs.push(await byHash(store, h, "root signature"));
  const rootFiles: RootFile[] = [];
  for (const serial of [...stock.roots.keys()].sort((a, b) => a - b)) {
    if (serial === 1) continue;
    const bytes = await byHash(store, stock.roots.get(serial) as string, `root ${serial}`);
    rootFiles.push({ bytes, sigs: rootSigs });
  }
  const chain = verifyRootChain(builtInRoot, rootFiles, { allowTestRoots });
  if (!chain.ok) return fail("GATE_ROOT_CHAIN", `root chain: ${chain.code}`);
  const roots = chain.state;

  const releaseSigs: SigFile[] = [];
  for (const h of stock.sigs["release.txt"]) {
    releaseSigs.push({ name: h, bytes: await byHash(store, h, "release signature") });
  }
  const verified = verifyRelease(text, releaseSigs, roots, json);
  if (!verified.ok) return fail("GATE_RELEASE_UNSIGNED", `release ${sha}: ${verified.code}`);
  const files = new Map<string, Uint8Array>([
    ["release.txt", text],
    ["release.json", json],
  ]);
  for (const [i, sig] of releaseSigs.entries())
    files.set(
      `release.txt.sig-${i + 1}`,
      typeof sig.bytes === "string" ? new TextEncoder().encode(sig.bytes) : sig.bytes,
    );
  for (const serial of [...stock.roots.keys()].sort((a, b) => a - b)) {
    if (serial !== 1) files.set(`root-${serial}.txt`, await byHash(store, stock.roots.get(serial) as string, "root"));
  }
  for (const [i, sig] of rootSigs.entries()) files.set(`root.sig-${i + 1}`, sig);
  return { ok: true, stock, release: verified.release, roots, files };
}

/**
 * the release ConfigMap's files (release.txt, release.json, the root files and the signatures), exactly the bytes this
 * verification accepted, as text; null when the stocked release does not verify or a file is not printable ASCII (the
 * chart's ConfigMap holds text only).
 */
export async function releaseBundle(
  store: Pick<ReleaseStore, "get">,
  release_sha256: string,
  builtInRoot: Uint8Array,
  allowTestRoots = false,
): Promise<Record<string, string> | null> {
  if (!HEX64.test(release_sha256)) return null;
  try {
    const r = await verifyStockedIn(store, release_sha256, builtInRoot, allowTestRoots);
    if (!r.ok) return null;
    const out: Record<string, string> = {};
    for (const [name, bytes] of r.files) {
      if (!bytes.every((b) => b === 9 || b === 10 || (b >= 32 && b <= 126))) return null;
      out[name] = Buffer.from(bytes).toString("latin1");
    }
    return out;
  } catch (e) {
    if (e instanceof Refused) return null;
    throw e;
  }
}

/**
 * The chain a caller naming none is held to, oldest first: the verified index texts the bucket holds, followed back
 * by `prev` from the newest serial to the newest stored. Two texts at one serial, or a chain not joined, is refused.
 */
async function stockedChain(
  store: Pick<ReleaseStore, "get" | "list">,
  roots: RootState,
  stored: VerifiedIndex | null,
): Promise<Held[] | Fail> {
  const held = new Map<number, Map<string, Held & { prev: string | null }>>();
  const keysOf = new Map<string, Set<string>>();
  const hold = (index: IndexRecord, file: Held, key: string) => {
    const at = held.get(index.serial) ?? new Map<string, Held & { prev: string | null }>();
    if (!at.has(index.sha256)) at.set(index.sha256, { ...file, prev: index.prev });
    held.set(index.serial, at);
    keysOf.set(index.sha256, (keysOf.get(index.sha256) ?? new Set<string>()).add(key));
  };
  for (const key of await store.list("index/")) {
    const bytes = STORED_INDEX.test(key) ? await store.get(key) : null;
    const parsed = bytes === null ? null : parseIndex(bytes);
    if (bytes !== null && parsed?.ok === true) hold(parsed.index, { bytes, sigs: [] }, key);
  }
  const read = async (hex: string) => {
    const bytes = await store.get(releaseObjectKey(hex));
    return bytes !== null && bytes.length <= MAX_OBJECT_BYTES && sha256Hex(bytes) === hex ? bytes : null;
  };
  for (const key of await store.list("stock/")) {
    const offered = INDEX_OFFER.exec(key);
    const bytes = offered !== null || STOCK_MANIFEST.test(key) ? await store.get(key) : null;
    const stock = bytes === null || (offered !== null && sha256Hex(bytes) !== offered[1]) ? null : parseStock(bytes);
    if (stock === null) continue;
    const sigs: Uint8Array[] = [];
    for (const h of stock.sigs["index.txt"]) {
      const sig = await read(h);
      if (sig !== null) sigs.push(sig);
    }
    for (const h of stock.indexes.values()) {
      const text = await read(h);
      const v = text === null ? null : verifyIndex(null, { bytes: text, sigs }, roots, null);
      if (text !== null && v?.ok === true)
        hold(v.index, { bytes: text, sigs: indexSigsFor({ bytes: text, sigs }, sigs, roots) }, key);
    }
  }
  const serials = [...held.keys()].sort((a, b) => a - b);
  for (const serial of serials) {
    const texts = [...(held.get(serial)?.keys() ?? [])].sort();
    if (texts.length > 1) {
      const where = (t: string) => [...(keysOf.get(t) ?? [])].sort().slice(0, 3).join(" and ");
      return fail(
        "GATE_INDEX_FORKED",
        `index chain: the release bucket holds two different index ${serial} texts (${texts.map((t) => `${t.slice(0, 12)} in ${where(t)}`).join("; ")}); a signed index history has one text per serial, so the install service follows neither until the object holding the one outside it is removed`,
      );
    }
  }
  const one = (serial: number) => [...(held.get(serial)?.entries() ?? [])][0];
  const chain: Held[] = [];
  for (let serial = serials.at(-1) ?? 0; serial > (stored?.serial ?? 0); serial--) {
    const at = one(serial)?.[1];
    if (at === undefined) break;
    chain.unshift({ bytes: at.bytes, sigs: at.sigs });
    const below = one(serial - 1);
    if (at.prev === null || (below === undefined && stored === null)) break;
    if (below?.[0] !== at.prev && at.prev === roots.current.reset?.sha256) break;
    if (below === undefined) {
      return fail(
        "GATE_INDEX_FORKED",
        `index chain: the release bucket holds index ${serial} and the stored index ${stored?.serial}, but not the index ${serial - 1} between them; its indexes do not form one chain. A loaded manifest cannot change, so fetch a newer release with the current launcher (\`${releaseCommand("setup", undefined, [], "<release>")}\`, or \`${releaseCommand("bundle", "fetch", [], "<release>")}\` for the whole log) and run A03 for it: it stocks index ${serial - 1} onward`,
      );
    }
    if (below[0] !== at.prev) {
      return fail(
        "GATE_INDEX_FORKED",
        `index chain: the release bucket's index ${serial} follows an index ${serial - 1} (${at.prev.slice(0, 12)}) other than the one it holds (${below[0].slice(0, 12)}); its indexes do not form one chain`,
      );
    }
  }
  return chain;
}

/** Loads and verifies one release for a plan. Never throws for anything a stocked object says. */
export async function loadRelease(store: ReleaseStore, input: LoadInput): Promise<LoadResult> {
  try {
    return await load(store, input, (key, bytes) => store.putIfAbsent(key, bytes));
  } catch (e) {
    if (e instanceof Refused) return e.refusal;
    throw e;
  }
}

/** Review uses the newest stocked signed chain without writing to the EKS gate's index journal. */
export async function loadReviewRelease(
  store: Pick<ReleaseStore, "get" | "list">,
  input: LoadInput,
): Promise<LoadResult> {
  try {
    // Validate an offered proof, then independently check the newest stocked chain for revocation and freshness.
    if (input.index_chain.length > 0) {
      const offered = await load(store, input, null);
      if (!offered.ok) return offered;
    }
    return await load(store, { ...input, index_chain: [] }, null);
  } catch (e) {
    if (e instanceof Refused) return e.refusal;
    throw e;
  }
}

/** A stocked release refused as revoked or below the index minimum, still placed by its verified index entry. */
export type StockedCheck =
  | LoadResult
  | (Fail & { readonly placed?: { readonly release: VerifiedRelease; readonly entry: IndexRelease } });

/** loadRelease's checks with nothing written (the console's Install › Version); a candidate's channel is in `entry`. */
export async function checkStocked(
  store: Pick<ReleaseStore, "get" | "list">,
  input: Omit<LoadInput, "now" | "allowCandidate"> &
    Partial<Pick<LoadInput, "now">> & { readonly storedIndexOnly?: true },
): Promise<StockedCheck> {
  try {
    return await load(store, { ...input, now: input.now ?? null, allowCandidate: true }, null, input.storedIndexOnly);
  } catch (e) {
    if (e instanceof Refused) return e.refusal;
    throw e;
  }
}

async function load(
  store: Pick<ReleaseStore, "get" | "list">,
  input: LoadInput,
  put: ReleaseStore["putIfAbsent"] | null,
  storedIndexOnly = false,
): Promise<StockedCheck> {
  const sha = input.release_sha256;
  if (!HEX64.test(sha)) return fail("GATE_RELEASE_UNSIGNED", "release_sha256 is not a hash");
  if (input.index_chain.some((h) => !HEX64.test(h))) return fail("GATE_INDEX_UNWITNESSED", "index_chain: not hashes");

  const head = await verifyStockedIn(store, sha, input.builtInRoot, input.allowTestRoots === true);
  if (!head.ok) return head;
  const { stock, roots, release } = head;
  const verified = { release };

  // The caller's index chain on top of the newest stored index.
  const stored = await loadStoredIndex(store, roots);
  if (storedIndexOnly && (stored === null || input.index_chain.length !== 0)) {
    return fail("GATE_INDEX_UNWITNESSED", "the installation's stored release index is required");
  }
  const files: IndexFile[] = [];
  if (!storedIndexOnly && input.index_chain.length === 0) {
    const picked = await stockedChain(store, roots, stored);
    if (!Array.isArray(picked)) return picked;
    files.push(...picked);
  }
  if (stored === null && files.length === 0 && input.index_chain.length === 0) {
    return fail(
      "GATE_INDEX_UNWITNESSED",
      stock.indexes.size === 0
        ? `index chain: no index was loaded with this release, and its load manifest is written once. Store a release this install has not loaded with the current launcher (\`${releaseCommand("setup", undefined, [], "<release>")}\`), which keeps its signed index beside it, then A03`
        : "index chain: the index loaded with this release could not be read as an index",
    );
  }
  const indexSigs: Uint8Array[] = [];
  // Read only when there is an index to verify: a stored index carries its own signatures.
  if (input.index_chain.length > 0) {
    for (const h of stock.sigs["index.txt"]) indexSigs.push(await byHash(store, h, "index signature"));
  }
  for (const h of input.index_chain) files.push({ bytes: await byHash(store, h, "index"), sigs: indexSigs });
  const idx = verifyIndexChain(stored, files, roots, input.now);
  if (!idx.ok) return indexRefusal(idx.code, "index chain");
  const index = idx.index;

  // Store each newer index write-once, with only the signatures that counted for it.
  const written: number[] = [];
  for (const file of put === null ? [] : files) {
    const parsed = parseIndex(file.bytes);
    if (!parsed.ok) continue;
    const serial = parsed.index.serial;
    if (stored !== null && serial <= stored.serial) continue;
    // The signatures first, then the index: `index/<serial>.txt` is what marks an index stored, so an interrupted
    // store leaves at most an unlisted `.sigs`, and the retry completes it. An existing `.sigs` is an earlier attempt's,
    // written after the same verification; it is used only if its signatures verify over this file.
    const counted = indexSigsFor(file, file.sigs, roots);
    const sigsKey = storedKey(serial, "sigs");
    if ((await put?.(sigsKey, encodeSigs(counted))) === "exists") {
      const there = await store.get(sigsKey);
      const held = there === null ? null : storedSigs(there);
      if (
        held === null ||
        held.length === 0 ||
        indexSigsFor(file, held, roots).length !== held.length ||
        !verifyIndex(null, { bytes: file.bytes, sigs: held }, roots, null).ok
      ) {
        return fail("GATE_INDEX_ROLLBACK", `index ${serial}: the stored signatures are for another index`);
      }
    }
    if ((await put?.(storedKey(serial, "txt"), file.bytes)) === "exists") {
      const there = await store.get(storedKey(serial, "txt"));
      if (there === null || !sameBytes(there, file.bytes)) {
        return fail("GATE_INDEX_ROLLBACK", `index ${serial}: another index is stored at this serial`);
      }
      continue;
    }
    written.push(serial);
  }

  const inIndex = releaseInIndex(index, verified.release);
  if (!inIndex.ok) return fail("GATE_RELEASE_UNSIGNED", `release ${sha}: ${inIndex.code} in index ${index.serial}`);
  const placed = (f: Fail): StockedCheck =>
    put === null ? { ...f, placed: { release: verified.release, entry: inIndex.entry } } : f;
  if (inIndex.revoked !== null) {
    return placed(
      fail("GATE_RELEASE_REVOKED", `${inIndex.entry.name} revoked (${inIndex.revoked}) in index ${index.serial}`),
    );
  }
  if (inIndex.entry.seq < index.minimum) {
    return placed(fail("GATE_INDEX_ROLLBACK", `seq ${inIndex.entry.seq} below minimum ${index.minimum}`));
  }
  if (inIndex.entry.channel !== "stable" && !input.allowCandidate) {
    return fail("GATE_RELEASE_CANDIDATE", `${inIndex.entry.name} is ${inIndex.entry.channel}, AllowCandidate is off`);
  }
  return { ok: true, release: verified.release, roots, index, entry: inIndex.entry, stored: written };
}

/** The offered index signatures that verify over this file. Counting (threshold, distrust, retirement) is redone in
 * full whenever the stored index is read back. */
function indexSigsFor(file: IndexFile, sigs: IndexFile["sigs"], roots: RootState): Uint8Array[] {
  const parsed = parseIndex(file.bytes);
  if (!parsed.ok) return [];
  const keys = roots.roots.get(parsed.index.root)?.pqSigning?.filter((k) => k.role === "release") ?? [];
  return sigs.filter(
    (sig): sig is Uint8Array =>
      typeof sig !== "string" &&
      (verifySshsig({ message: file.bytes, sig, namespace: INDEX_NAMESPACE, application: RELEASE_APPLICATION }).ok ||
        pqSigner(keys, INDEX_NAMESPACE, file.bytes, sig) !== null),
  );
}
