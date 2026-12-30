import { readBody } from "../authority/kernel/body.js";
import { canon } from "../authority/kernel/canon.js";
import type { DecisionView, FoldState } from "../authority/kernel/fold.js";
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
import { releaseFacts } from "../gate/apply/consent.js";
import { bindingAdoption, type FloorFacts, judgeRollback } from "../gate/apply/rollback.js";
import type { InstallStackObservation } from "../gate/journal.js";
import { checkStocked, type ReleaseStore, verifyStocked } from "../gate/release-load.js";
import {
  type ConsoleStack,
  consoleStackOf,
  effectiveAdoptions,
  forwardUnread,
  type NamedRelease,
  settingsUnreadableAt,
} from "../gate/release-return.js";
import { TRUST_PATH_FILES } from "../release/files.js";
import { STORES } from "../release/text.js";
import type { VerifiedRelease } from "../release/verify.js";
import type { ConsoleDeps } from "./types.js";

// Install › Version's Available block: the releases A03 loaded, each verified as the install service verifies
// one it plans (gate/release-load.ts checkStocked). One that does not verify is named, never offered. Only a stable
// release is offered: the install service loads the adopted release with candidates off, so an adopted candidate would
// stop every plan until another adoption took effect. An older release is offered only as a return to one this install has
// adopted before, judged by the install service's own rollback rules and refused once a later setting is signed.

export type { ConsoleStack };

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
  /** Each store's schema `reads_min`; absent, no return is judged from or to this release. */
  readonly reads_min?: Readonly<Record<(typeof STORES)[number], number>>;
  /** The oldest sequence this release may be returned from; absent as above. */
  readonly rollback_floor?: number;
}

export interface StockedRefused {
  readonly release_sha256: string;
  readonly code: GateCode | "NO_KERNEL_LINE";
}

/** A release the ledger adopted that the listing leaves out, because it is past the limit or refused. */
export interface AdoptedBefore {
  /** What the walk over the adoptions needs, held to the release's signatures alone, as the install service holds it. */
  readonly facts: FloorFacts;
  /** The release, only while the newest index allows it: a return may still name it. */
  readonly release?: StockedRelease;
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
  /** The other releases the ledger adopted, by hash: read to judge a return, never listed. One not read is absent. */
  readonly history?: ReadonlyMap<string, AdoptedBefore>;
  /** The highest `minimum` of the verified indexes this read used; absent, no return is offered. */
  readonly index_minimum?: number;
  /** When the newest signed index this install holds ends (ISO); absent when no release verified against it. */
  readonly index_expires?: string;
}

/** Whether the newest signed index had ended at `now`. An install moves to no release after that date. */
export function indexEnded(read: StockedRead, now: number): boolean {
  return read.index_expires !== undefined && now >= Date.parse(read.index_expires);
}

/** Why a release cannot be adopted now. */
export type AdoptionHold = "unread" | "no_index" | "ended" | "not_listed";

/**
 * Every adoption needs a read of the release bucket, a signed index that has not ended at `now`, and a release that
 * the index still lists and does not withdraw. What this console was started with says none of that.
 */
export function adoptionHold(
  read: StockedRead | null | undefined,
  release_sha256: string,
  now: number,
): AdoptionHold | null {
  if (read === null || read === undefined) return "unread";
  if (read.index_expires === undefined || !Number.isFinite(Date.parse(read.index_expires))) return "no_index";
  if (indexEnded(read, now)) return "ended";
  return allowedRelease(read, release_sha256) === undefined ? "not_listed" : null;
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

/** `history` names every release the ledger adopted; without it no return past the listing can be judged. */
export type StockedReader = (
  adopted: string | null,
  use?: "fresh",
  history?: readonly string[],
) => Promise<StockedRead | null>;

/**
 * The stocked releases, verified, kept for `ttlMs`; null when the bucket cannot be read, which is not kept. The kept read
 * is for display. What a person signs is decided on a `fresh` one, which later pages then show.
 */
export function stockedReader(src: StockedSource): StockedReader {
  let kept: { at: number; names: string; read: Promise<StockedRead | null> } | null = null;
  return (adopted, use, history = []) => {
    const now = src.nowMs();
    const names = [adopted, ...history].join();
    if (use !== "fresh" && kept !== null && kept.names === names && now >= kept.at && now - kept.at < src.ttlMs)
      return kept.read;
    const read = readStocked(src, adopted, history).catch(() => null);
    const mine = { at: now, names, read };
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
    reads_min: Object.fromEntries(STORES.map((s) => [s, t.schema[s].reads_min])) as StockedRelease["schema"],
    rollback_floor: t.rollback_floor,
    ...(guards === undefined ? {} : { guards: { ...guards } }),
    // The release's declared fold rules, from its verified manifest; absent declares none.
    ...(release.manifest.fold_rules === undefined ? {} : { fold_rules: [...release.manifest.fold_rules] }),
  };
  return out;
}

async function readStocked(
  src: StockedSource,
  adopted: string | null,
  history: readonly string[],
): Promise<StockedRead | null> {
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
  const indexes: { readonly serial: number; readonly expires: string; readonly minimum: number }[] = [];
  const check = async (release_sha256: string) => {
    const r = await checkStocked(store, {
      release_sha256,
      index_chain: [],
      builtInRoot: root,
      ...(src.allowTestRoots === true ? { allowTestRoots: true } : {}),
    });
    if (r.ok) indexes.push(r.index);
    return r;
  };
  for (const sha of [...wanted].sort()) {
    const r = await check(sha);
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
  const before = new Map<string, AdoptedBefore>();
  for (const sha of new Set(history)) {
    if (releases.some((r) => r.release_sha256 === sha)) continue;
    try {
      const signed = await verifyStocked(store, sha, root, src.allowTestRoots === true);
      if (!signed.ok) continue;
      const now = await check(sha);
      const release = now.ok ? stockedOf(sha, now.release, now.entry) : null;
      before.set(sha, { facts: releaseFacts(signed.release), ...(release === null ? {} : { release }) });
    } catch {
      // Absent, it blocks a return as unread. The releases that were read are still listed and offered.
    }
  }
  const index = indexes.sort((a, b) => b.serial - a.serial)[0];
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
    ...(before.size === 0 ? {} : { history: before }),
    ...(index === undefined
      ? {}
      : { index_minimum: Math.max(...indexes.map((i) => i.minimum)), index_expires: index.expires }),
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

/**
 * The already-adopted verified release whose deployment may be repaired under a fresh review. This console is in the
 * last stack of an upgrade. While a stopped upgrade waits for its repair, the console still runs the earlier release,
 * so the running code may differ from the adopted release. The form names the trust files the adoption named and the
 * fold rules this kernel knows, as the first adoption did.
 */
export function repairAdoptFields(state: FoldState, read: StockedRead | null | undefined): string | null {
  const adopted = state.trust.adopted;
  if (adopted === null) return null;
  const verified = read?.releases.find((release) => release.release_sha256 === adopted.release_sha256);
  const trust = state.trust.current ? state.trust.own : (adopted.trust ?? state.trust.own);
  if (verified === undefined || trust === null) return null;
  const declared = verified.fold_rules;
  return adoptFields(
    declared === undefined
      ? verified
      : { ...verified, fold_rules: OWN_FOLD_RULES.filter((rule) => declared.includes(rule)) },
    trust,
  );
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

/** Why a loaded older release may not be returned to. */
export type ReturnBlock =
  | "console_rolled_back"
  | "console_failed"
  | "console_updating"
  | "floor"
  | "schema"
  | "rules"
  | "settings"
  | "unread"
  | "console_unread";

export type ReturnOffer =
  | { readonly release: StockedRelease; readonly fields: string; readonly blocked: null }
  | { readonly release: StockedRelease; readonly fields: null; readonly blocked: ReturnBlock };

/**
 * The oldest stack report a return is judged from: one 15-minute run of the install service and the time it takes. The
 * install service reads the stack itself before it hands over, so an older report could only offer what it then holds.
 */
export const RETURN_STACK_MAX_AGE_MS = 20 * 60_000;

type StackDeps = Pick<ConsoleDeps, "config" | "ecsTask">;

/** How the console stack stands for a return, from the install service's stack report. */
export function consoleStack(
  { config, ecsTask }: StackDeps,
  seen: InstallStackObservation | null | undefined,
  now_ms: number,
): ConsoleStack {
  // An ECS task whose config does not say so has a console stack that nothing here reports on.
  if (config.hosting !== "ecs") return ecsTask === true ? "unread" : "usable";
  if (seen == null || now_ms - seen.at_ms > RETURN_STACK_MAX_AGE_MS) return "unread";
  return consoleStackOf(seen.states.runtime);
}

/** The same, from the install service's newest stack report. */
export async function consoleStackNow(
  deps: StackDeps & Pick<ConsoleDeps, "installStackObservation">,
  now_ms: number,
): Promise<ConsoleStack> {
  const seen = deps.config.hosting === "ecs" ? await deps.installStackObservation?.().catch(() => null) : null;
  return consoleStack(deps, seen, now_ms);
}

function floorFacts(r: StockedRelease | undefined): FloorFacts | null {
  if (r?.rollback_floor === undefined || r.reads_min === undefined) return null;
  const { release_sha256, version, seq, rollback_floor, schema, reads_min } = r;
  return { release_sha256, version, seq, rollback_floor, schema, reads_min };
}

/** A loaded release by its hash, while the newest index allows it: a listed one, or one adopted before. */
export const allowedRelease = (read: StockedRead | null, sha: string): StockedRelease | undefined =>
  read?.releases.find((r) => r.release_sha256 === sha) ?? read?.history?.get(sha)?.release;

/** A loaded release by its hash, the adopted one included when the newest index refuses it. */
const placedRelease = (read: StockedRead | null, sha: string): StockedRelease | undefined =>
  allowedRelease(read, sha) ??
  (read?.adoptedRefused?.release.release_sha256 === sha ? read.adoptedRefused.release : undefined);

/** A release's sequence, also when it is only history now. */
const seqIn = (read: StockedRead | null, sha: string): number | undefined =>
  placedRelease(read, sha)?.seq ?? read?.history?.get(sha)?.facts.seq;

/**
 * Whether adopting `to` moves this install back, by the two sequences in the bucket. Without both, only a newer version
 * this install never adopted is known to go forward; for any other the answer is that it could not be read.
 */
export function goesBack(state: FoldState, read: StockedRead | null, to: NamedRelease): boolean | "unread" {
  const adopted = state.trust.adopted;
  if (adopted === null || adopted.release_sha256 === to.release_sha256) return false;
  const from = seqIn(read, adopted.release_sha256);
  const seq = seqIn(read, to.release_sha256);
  if (from !== undefined && seq !== undefined) return seq < from;
  return forwardUnread(effectiveAdoptions(state), adopted, to) ? false : "unread";
}

/**
 * The newest older stable release this install has already adopted, judged by the install service's own rules, or null
 * when there is none. A return below the adopted release's floor is never offered. The adopted release may itself be
 * refused by the newest index: the return is then a way off it.
 */
export function returnOffer(state: FoldState, read: StockedRead, stack: ConsoleStack): ReturnOffer | null {
  const adopted = state.trust.adopted;
  const at = adopted === null ? undefined : placedRelease(read, adopted.release_sha256);
  if (adopted === null || at === undefined) return null;
  const history = effectiveAdoptions(state);
  const release = history
    .flatMap((a) => allowedRelease(read, a.release_sha256) ?? [])
    .filter((r) => r.channel === "stable" && r.seq < at.seq)
    .sort((a, b) => b.seq - a.seq)[0];
  if (release === undefined) return null;
  const no = (blocked: ReturnBlock): ReturnOffer => ({ release, fields: null, blocked });
  if (stack === "rolled_back" || stack === "failed") return no(`console_${stack}`);

  const factsOf = (sha: string) => read.history?.get(sha)?.facts ?? floorFacts(placedRelease(read, sha));
  const bound = bindingAdoption(history, (sha) => factsOf(sha) !== null, factsOf);
  const binding = bound.ok ? bound.binding : null;
  const target = floorFacts(release);
  const trust = adopted.trust ?? state.trust.own;
  if (
    binding?.adoption.release_sha256 !== adopted.release_sha256 ||
    target === null ||
    read.index_minimum === undefined ||
    trust === null
  )
    return no("unread");
  const issue = judgeRollback({
    target,
    binding: binding.facts,
    index_minimum: read.index_minimum,
    below_floor: false,
  }).issues[0];
  if (issue !== undefined) return no(issue.code === "ROLLBACK_SCHEMA" ? "schema" : "floor");
  if (adoptionDropsRules(state, release)) return no("rules");
  // The walk above loaded every adopted release, so a sequence is always known here.
  if (settingsUnreadableAt(state, release.seq, (sha) => seqIn(read, sha) ?? Number.POSITIVE_INFINITY))
    return no("settings");
  if (stack !== "usable") return no(`console_${stack}`);
  return { release, fields: adoptFields(release, trust), blocked: null };
}

/** The console's reads a waiting return is judged from. */
export interface ReturnReads {
  body?(body_sha256: string): Promise<string | null>;
  stocked?: StockedReader;
}

/** The loaded releases with every release this ledger adopted. A page takes a kept read, a signature a fresh one. */
export const stockedFor = (stocked: StockedReader, state: FoldState, use?: "fresh"): Promise<StockedRead | null> =>
  stocked(state.trust.adopted?.release_sha256 ?? null, use, [
    ...new Set(effectiveAdoptions(state).map((a) => a.release_sha256)),
  ]);

/** The same, read now for a signature; null without a reader, or when the bucket could not be read. */
export async function stockedNow(reads: ReturnReads, state: FoldState): Promise<StockedRead | null> {
  try {
    return reads.stocked === undefined ? null : await stockedFor(reads.stocked, state, "fresh");
  } catch {
    return null;
  }
}

export interface WaitingAdoption {
  readonly decision: DecisionView;
  /** The release it names; null when its body could not be read. */
  readonly release: NamedRelease | null;
}

/** The release an adoption's fields name, or null. A version that is not text says nothing about its direction. */
export function namedRelease(fields: { readonly [field: string]: unknown }): NamedRelease | null {
  const { release_sha256, version } = fields;
  return typeof release_sha256 === "string"
    ? { release_sha256, version: typeof version === "string" ? version : "" }
    : null;
}

/** Every signed adoption that has yet to take effect. */
export async function waitingAdoptions(reads: ReturnReads, state: FoldState): Promise<WaitingAdoption[]> {
  const out: WaitingAdoption[] = [];
  for (const decision of state.decisions) {
    if (decision.kind !== "release.adopt") continue;
    if (decision.status !== "pending" && decision.status !== "locked" && decision.notice_held !== true) continue;
    const text = (await reads.body?.(decision.body_sha256).catch(() => null)) ?? null;
    const body = text === null ? null : readBody(text);
    out.push({ decision, release: body?.ok === true ? namedRelease(body.body) : null });
  }
  return out;
}

/**
 * Whether a signed return to an older release has yet to take effect. A setting recorded now would name the newer
 * release, and the older install service could not read the ledger after the return. An adoption whose body cannot be
 * read counts as one.
 */
export async function returnWaits(reads: ReturnReads, state: FoldState): Promise<boolean | "unread"> {
  const waiting = await waitingAdoptions(reads, state);
  if (waiting.length === 0) return false;
  const read = await stockedNow(reads, state);
  const back = waiting.map(({ release }) => release === null || goesBack(state, read, release));
  return back.includes(true) || (back.includes("unread") && "unread");
}

/** Every `release.adopt` field set Install › Version offers now; a draft naming anything else is refused. */
export function offeredAdoptFields(
  state: FoldState,
  running: ReleaseRef | null,
  read: StockedRead | null,
  stack: ConsoleStack,
): string[] {
  const out: string[] = [];
  const own = state.trust.own;
  // A console still running the older release offers it only as a judged return, below.
  if (
    running !== null &&
    own !== null &&
    !state.trust.current &&
    !adoptionDropsRules(state, running) &&
    goesBack(state, read, running) === false
  ) {
    out.push(adoptFields(running, own));
  }
  const offer = read === null ? null : stockedOffer(state, read).offer;
  if (offer !== null && !adoptionDropsRules(state, offer.release)) out.push(offer.fields);
  const turnOn = foldRulesTurnOn(state);
  if (turnOn !== null) out.push(turnOn.fields);
  const back = read === null ? null : returnOffer(state, read, stack);
  if (back !== null && back.fields !== null) out.push(back.fields);
  return out;
}

/** The newest signed release the install holds, whatever its channel, verified: the one Install › Version names. */
export function latestSigned(read: StockedRead): StockedRelease | null {
  return read.releases[0] ?? null;
}
