import { canon } from "../authority/kernel/canon.js";
import type { FoldState } from "../authority/kernel/fold.js";
import {
  type DeltaItem,
  droppedFoldRules,
  GUARDED_CODE,
  type GuardHashes,
  OWN_FOLD_RULES,
  type ReleaseRef,
} from "../authority/kernel/trust.js";
import type { ReleaseObjects } from "../authority/trust-facts.js";
import type { GateCode } from "../gate/api.js";
import { checkStocked, type ReleaseStore } from "../gate/release-load.js";
import { TRUST_PATH_FILES } from "../release/files.js";
import { STORES } from "../release/text.js";
import type { VerifiedRelease } from "../release/verify.js";

// Install › Version's Available block: the releases A03 loaded, each verified as the install service verifies
// one it plans (gate/release-load.ts checkStocked). One that does not verify is named, never offered. Only a stable
// release is offered: the install service loads the adopted release with candidates off, so an adopted candidate would
// stop every plan until another adoption took effect.

export const MAX_STOCKED = 16;
const STOCK_KEY = /^stock\/([0-9a-f]{64})\.txt$/;
const HEX64 = /^[0-9a-f]{64}$/;

export interface StockedRelease extends ReleaseRef {
  readonly seq: number;
  readonly channel: "stable" | "candidate";
  readonly sourceCommit?: string;
  readonly scannerDigests?: readonly string[];
  /** Every `file` line, by name, to its SHA-256 (release.txt, verified). */
  readonly files: ReadonlyMap<string, string>;
  /** Each store's schema `writes`. */
  readonly schema: Readonly<Record<(typeof STORES)[number], number>>;
}

export interface StockedRefused {
  readonly release_sha256: string;
  readonly code: GateCode | "NO_KERNEL_LINE";
}

export interface StockedRead {
  /** When this read of the release bucket was made (ms since the epoch); absent on a read kept from before it was said. */
  readonly read_at_ms?: number;
  /** The chart's release, when it verifies from the stock with the same kernel line. */
  readonly running: ReleaseRef | null;
  readonly releases: readonly StockedRelease[];
  readonly refused: readonly StockedRefused[];
  /** The adopted release when the newest index revokes it or puts it below the minimum: placed, never offered. */
  readonly adoptedRefused?: { readonly release: StockedRelease; readonly code: GateCode };
}

export interface StockedSource {
  readonly objects: (() => ReleaseObjects) | null;
  readonly builtInRoot: Uint8Array | null;
  readonly allowTestRoots?: boolean;
  /** WARDEN_RELEASE_SHA256 and WARDEN_KERNEL_SHA256, unverified. */
  readonly running?: { readonly release_sha256: string; readonly kernel_sha256: string };
  readonly nowMs: () => number;
  readonly ttlMs: number;
}

/** Each key read once and each prefix listed once per read; each read gets its own deadline from `objects`. */
function memoStore(objects: () => ReleaseObjects): Pick<ReleaseStore, "get" | "list"> & {
  listed(prefix: string): Promise<readonly { key: string; lm: number }[]>;
} {
  const gets = new Map<string, Promise<Uint8Array | null>>();
  const lists = new Map<string, Promise<readonly { key: string; lm: number }[]>>();
  const listed = (prefix: string) => {
    let l = lists.get(prefix);
    if (l === undefined) {
      const o = objects();
      if (o.list === undefined) throw new Error("this console may not list the release bucket");
      l = o.list(prefix);
      lists.set(prefix, l);
    }
    return l;
  };
  return {
    get(key) {
      let g = gets.get(key);
      if (g === undefined) {
        g = objects().get(key);
        gets.set(key, g);
      }
      return g;
    },
    list: async (prefix) => (await listed(prefix)).map((o) => o.key),
    listed,
  };
}

/** The stocked releases, verified, kept for `ttlMs`; null when the bucket cannot be read, which is not kept. */
export function stockedReader(src: StockedSource): (adopted: string | null) => Promise<StockedRead | null> {
  let kept: { at: number; adopted: string | null; read: Promise<StockedRead | null> } | null = null;
  return (adopted) => {
    const now = src.nowMs();
    if (kept !== null && kept.adopted === adopted && now >= kept.at && now - kept.at < src.ttlMs) return kept.read;
    const read = readStocked(src, adopted).catch(() => null);
    const mine = { at: now, adopted, read };
    kept = mine;
    void read.then((r) => {
      if (r === null && kept === mine) kept = null;
    });
    return read;
  };
}

/** The source of the verified release this console runs. */
export function runningSourceCommit(stock: StockedRead | null | undefined): string | null {
  const sha = stock?.running?.release_sha256;
  if (sha === undefined) return null;
  return stock?.releases.find((r) => r.release_sha256 === sha)?.sourceCommit?.slice(0, 12) ?? null;
}

/** Names the verified release associated with the scanner image in a particular run. */
export function releaseOfScanner(stock: StockedRead | null, digest: string): string | null {
  const versions = new Set(
    stock?.releases.filter((r) => r.scannerDigests?.includes(digest) === true).map((r) => r.version),
  );
  return versions.size === 1 ? (versions.values().next().value ?? null) : null;
}

function stockedOf(sha: string, release: VerifiedRelease, entry: { seq: number; channel: "stable" | "candidate" }) {
  const t = release.text;
  const kernel = t.files.find((f) => f.name === "authority-kernel.js")?.sha256;
  if (kernel === undefined) return null;
  const guards: GuardHashes | undefined = release.manifest.guards;
  const out: StockedRelease = {
    // release.txt's name (releaseInIndex holds the entry to it), without the "v", as install/values.ts
    version: t.release.replace(/^v/, ""),
    release_sha256: sha,
    kernel_sha256: kernel,
    seq: entry.seq,
    channel: entry.channel,
    sourceCommit: t.commit,
    scannerDigests: [
      t.image.index,
      ...Object.values(t.image.platforms).flatMap(({ manifest, config }) => [manifest, config]),
    ],
    files: new Map(t.files.map((f) => [f.name, f.sha256])),
    schema: Object.fromEntries(STORES.map((s) => [s, t.schema[s].writes])) as StockedRelease["schema"],
    ...(guards === undefined ? {} : { guards: { ...guards } }),
    // The release's declared fold rules, from its verified manifest; absent declares none.
    ...(release.manifest.fold_rules === undefined ? {} : { fold_rules: [...release.manifest.fold_rules] }),
  };
  return out;
}

async function readStocked(src: StockedSource, adopted: string | null): Promise<StockedRead | null> {
  const objects = src.objects;
  const root = src.builtInRoot;
  if (objects === null || root === null) return null;
  const store = memoStore(objects);
  const newest = [...(await store.listed("stock/"))]
    .flatMap((o) => {
      const m = STOCK_KEY.exec(o.key);
      return m?.[1] === undefined ? [] : [{ sha: m[1], lm: o.lm }];
    })
    .sort((a, b) => b.lm - a.lm || a.sha.localeCompare(b.sha))
    .slice(0, MAX_STOCKED)
    .map((o) => o.sha);
  const wanted = new Set(newest);
  for (const extra of [adopted, src.running?.release_sha256]) {
    if (extra !== null && extra !== undefined && HEX64.test(extra)) wanted.add(extra);
  }
  const releases: StockedRelease[] = [];
  const refused: StockedRefused[] = [];
  let adoptedRefused: StockedRead["adoptedRefused"];
  for (const sha of [...wanted].sort()) {
    const r = await checkStocked(store, {
      release_sha256: sha,
      index_chain: [],
      builtInRoot: root,
      ...(src.allowTestRoots === true ? { allowTestRoots: true } : {}),
    });
    if (!r.ok) {
      refused.push({ release_sha256: sha, code: r.code });
      const placed = "placed" in r && r.placed !== undefined ? stockedOf(sha, r.placed.release, r.placed.entry) : null;
      if (sha === adopted && placed !== null) adoptedRefused = { release: placed, code: r.code };
      continue;
    }
    const one = stockedOf(sha, r.release, r.entry);
    if (one === null) refused.push({ release_sha256: sha, code: "NO_KERNEL_LINE" });
    else releases.push(one);
  }
  releases.sort((a, b) => b.seq - a.seq);
  const mine = releases.find(
    (r) => r.release_sha256 === src.running?.release_sha256 && r.kernel_sha256 === src.running.kernel_sha256,
  );
  const running: ReleaseRef | null =
    mine === undefined
      ? null
      : {
          version: mine.version,
          release_sha256: mine.release_sha256,
          kernel_sha256: mine.kernel_sha256,
          ...(mine.guards === undefined ? {} : { guards: mine.guards }),
          ...(mine.fold_rules === undefined ? {} : { fold_rules: mine.fold_rules }),
        };
  return {
    read_at_ms: src.nowMs(),
    running,
    releases,
    refused,
    ...(adoptedRefused === undefined ? {} : { adoptedRefused }),
  };
}

/** What the install service itself would list between the adopted release and the offered one (release.txt lines). */
export type VersionChange =
  | { readonly kind: "trust_path"; readonly file: string }
  | { readonly kind: "catalogue"; readonly file: string }
  | { readonly kind: "params" }
  | { readonly kind: "schema"; readonly store: string; readonly from: number; readonly to: number };

const CATALOGUES = ["capabilities.json", "capabilities-defend.json", "detection.json"] as const;

function changesOf(from: StockedRelease, to: StockedRelease): VersionChange[] {
  const out: VersionChange[] = [];
  for (const f of CATALOGUES) if (from.files.get(f) !== to.files.get(f)) out.push({ kind: "catalogue", file: f });
  if (from.files.get("params.json") !== to.files.get("params.json")) out.push({ kind: "params" });
  for (const f of TRUST_PATH_FILES)
    if (from.files.get(f) !== to.files.get(f)) out.push({ kind: "trust_path", file: f });
  for (const st of STORES) {
    if (to.schema[st] > from.schema[st])
      out.push({ kind: "schema", store: st, from: from.schema[st], to: to.schema[st] });
  }
  return out;
}

export interface StockedOffer {
  readonly offer: {
    readonly release: StockedRelease;
    readonly fields: string;
    readonly delta: DeltaItem[];
    readonly changes: readonly VersionChange[];
  } | null;
  readonly skipped: readonly StockedRelease[];
  /** Newer candidate releases: never offered here. */
  readonly candidates: readonly StockedRelease[];
  readonly older: readonly StockedRelease[];
  readonly blocked: "adopted_unknown" | "trust_unknown" | null;
  /** Why the adopted release itself is refused now (revoked, below the minimum), or null. */
  readonly adoptedRefused: GateCode | null;
}

/** The newest verified stable release above the adopted one, named with the adopted trust files: the ones a kernel on
 * the adopted release resolves. Other trust files are offered by the new release's own console once it runs. */
export function stockedOffer(state: FoldState, read: StockedRead): StockedOffer {
  const adopted = state.trust.adopted;
  const placed =
    adopted !== null && read.adoptedRefused?.release.release_sha256 === adopted.release_sha256
      ? read.adoptedRefused
      : undefined;
  const at =
    adopted === null
      ? undefined
      : (read.releases.find((r) => r.release_sha256 === adopted.release_sha256) ?? placed?.release);
  const adoptedRefused = placed?.code ?? null;
  if (adopted === null || at === undefined) {
    return {
      offer: null,
      skipped: [],
      candidates: [],
      older: [],
      blocked: read.releases.length === 0 ? null : "adopted_unknown",
      adoptedRefused,
    };
  }
  const newer = read.releases.filter((r) => r.seq > at.seq);
  const stable = newer.filter((r) => r.channel === "stable");
  const candidates = newer.filter((r) => r.channel !== "stable");
  const older = read.releases.filter((r) => r.seq <= at.seq && r.release_sha256 !== adopted.release_sha256);
  const next = stable[0];
  const rest = { skipped: stable.slice(1), candidates, older, adoptedRefused };
  if (next === undefined) return { offer: null, ...rest, blocked: null };
  const trust = adopted.trust ?? state.trust.own;
  if (trust === null) return { offer: null, ...rest, blocked: "trust_unknown" };
  // The running kernel must accept this first adoption. The upgraded console offers its remaining rules later.
  const declared = next.fold_rules;
  const fields = adoptFields(
    declared === undefined ? next : { ...next, fold_rules: OWN_FOLD_RULES.filter((rule) => declared.includes(rule)) },
    trust,
  );
  const delta: DeltaItem[] = [];
  if (adopted.kernel_sha256 !== next.kernel_sha256) {
    delta.push({ file: "kernel", change: "kernel_changed", subject: "kernel" });
  }
  if (adopted.guards === null || next.guards === undefined) {
    delta.push({ file: "guard", change: "guard_unknown", subject: adopted.guards === null ? "adopted" : "next" });
  } else {
    for (const c of GUARDED_CODE) {
      if (adopted.guards[c] !== next.guards[c]) delta.push({ file: "guard", change: "guard_changed", subject: c });
    }
  }
  return { offer: { release: next, fields, delta, changes: changesOf(at, next) }, ...rest, blocked: null };
}

export function adoptFields(release: ReleaseRef, trust: NonNullable<FoldState["trust"]["own"]>): string {
  return canon({
    version: release.version,
    release_sha256: release.release_sha256,
    kernel_sha256: release.kernel_sha256,
    ...(release.guards === undefined ? {} : { guards: { ...release.guards } }),
    ...(release.fold_rules === undefined ? {} : { fold_rules: [...release.fold_rules] }),
    trust: { ...trust },
  });
}

/** The already-adopted verified release whose deployment may be repaired under a fresh review. */
export function repairAdoptFields(state: FoldState, read: StockedRead | null | undefined): string | null {
  const adopted = state.trust.adopted;
  if (adopted === null || !state.trust.current) return null;
  const verified = read?.releases.find((release) => release.release_sha256 === adopted.release_sha256);
  const trust = state.trust.own;
  return verified === undefined || trust === null ? null : adoptFields(verified, trust);
}

/** The running kernel's own fold rules the adopted release's position does not yet carry. */
export function missingFoldRules(state: FoldState): readonly string[] {
  const adopted = state.trust.adopted;
  if (adopted === null) return [];
  return OWN_FOLD_RULES.filter((r) => !adopted.fold_rules.includes(r));
}

/**
 * The fields of the one record that turns the running kernel's rules on after an upgrade that left them off: an
 * adoption of the release already adopted, same version, kernel, guards and trust, whose only change is the added
 * rules. The list is this kernel's own, read here at draft time, never from a posted field. Null when there is
 * nothing to turn on, or the running release is not the adopted one yet.
 */
export function foldRulesTurnOn(
  state: FoldState,
): { readonly missing: readonly string[]; readonly fields: string } | null {
  const adopted = state.trust.adopted;
  if (adopted === null || !state.trust.current) return null;
  const missing = missingFoldRules(state);
  if (missing.length === 0) return null;
  const trust = adopted.trust ?? state.trust.own;
  if (trust === null) return null;
  const ref: ReleaseRef = {
    version: adopted.version,
    release_sha256: adopted.release_sha256,
    kernel_sha256: adopted.kernel_sha256,
    ...(adopted.guards === null ? {} : { guards: adopted.guards }),
    fold_rules: [...new Set([...adopted.fold_rules, ...OWN_FOLD_RULES])].sort(),
  };
  return { missing, fields: adoptFields(ref, trust) };
}

/**
 * Whether adopting `ref` would turn off a ledger rule in force, which the kernel refuses (`rules_dropped`): such an
 * adoption is never offered, and the page says so in plain words before anyone can sign it.
 */
export function adoptionDropsRules(state: FoldState, ref: ReleaseRef): boolean {
  const adopted = state.trust.adopted;
  return adopted !== null && droppedFoldRules(adopted.fold_rules, ref.fold_rules ?? []).length > 0;
}

/** Every `release.adopt` field set Install › Version offers now; a draft naming anything else is refused. */
export function offeredAdoptFields(state: FoldState, running: ReleaseRef | null, read: StockedRead | null): string[] {
  const out: string[] = [];
  const own = state.trust.own;
  if (running !== null && own !== null && !state.trust.current && !adoptionDropsRules(state, running)) {
    out.push(adoptFields(running, own));
  }
  const offer = read === null ? null : stockedOffer(state, read).offer;
  if (offer !== null && !adoptionDropsRules(state, offer.release)) out.push(offer.fields);
  const turnOn = foldRulesTurnOn(state);
  if (turnOn !== null) out.push(turnOn.fields);
  return out;
}

/** The newest signed release the install holds, whatever its channel, verified: the one Install › Version names. */
export function latestSigned(read: StockedRead): StockedRelease | null {
  return read.releases[0] ?? null;
}
