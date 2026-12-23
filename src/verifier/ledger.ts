// The undo ledger: a hash chain of `DefendEntry` objects under `defend/ledger/`, its head, and its echo.
//
// - **Chain.** `hash = sha256(canonical(entry without hash))`, `prev_hash` links, `seq` ascends from 0, the key is
//   the 12-digit `seq`, and `If-None-Match` makes each slot single-use. A second concurrent writer loses its write and
//   this ledger stops: it appends nothing more in this sweep.
// - **Write-ahead.** An append that is not known to be stored answers not ok, and the caller makes no call.
// - **Every entry** keeps `verifier_build` and says whether it belongs to a drill; `t` rides only on `accepted`,
//   `applied`, `read_back_ok` and `reverted`. Each entry is checked by the strict reader before
//   it is written, so the verifier never writes what it would refuse to read.
// - **Head.** Written after each append (every append is a state change; nothing is written per sweep): the tip, the
//   live items (≤ 50), the pause, and the digest of the decided index. The index itself is folded from the chain;
//   the replay guard reads it (store.ts `replayCheck`).
// - **Echo.** Every entry is also one line, its canonical JSON, on stream `defend` of `/wardensec/ledger-defend`.
//   The line is the entry's own bytes: attacker-influenced strings in it (names inside ARNs) have passed the strict
//   parser and are JSON data, never a format. A failed echo does not undo the stored entry; the scanner reconciles
//   the chain with the echo and the Witness compares both with its copy.

import { createHash } from "node:crypto";
import { canon, parseCanonical } from "../authority/kernel/canon.js";
import type { Json } from "../authority/kernel/strictjson.js";
import type { DefendEntryKind, RefusalCode } from "./actions/table.js";
import { actHash } from "./challenge.js";
import { DECIDING_KINDS, type DefendClass, type HOLD_REASONS, MAX_ACTIVE, type PAUSED_BY, readHead } from "./parse.js";
import { readEntry } from "./signed-request.js";
import { type DefendStore, LEDGER_PREFIX, ledgerKey, seqOfKey } from "./store.js";

export type Tranche = "now" | "held";

/** The tranches taken and not yet done, oldest first: what recovery continues. */
export function openTranches(entries: readonly DefendEntry[]): { plan_hash: string; tranche: Tranche }[] {
  const open = new Map<string, { plan_hash: string; tranche: Tranche }>();
  for (const e of entries) {
    if (e.kind !== "plan_accepted" && e.kind !== "plan_done") continue;
    const plan_hash = e.act_hash as string;
    const tranche = ((e.kind === "plan_accepted" ? e.plan : e.done) as Obj).tranche as Tranche;
    const k = `${plan_hash}/${tranche}`;
    if (e.kind === "plan_accepted" && !open.has(k)) open.set(k, { plan_hash, tranche });
    if (e.kind === "plan_done") open.delete(k);
  }
  return [...open.values()];
}

export const planUndoAccepted = (entries: readonly DefendEntry[], hash: string): boolean =>
  entries.some((e) => e.kind === "revert_accepted" && e.act_hash === hash);

export const ECHO_GROUP = "/wardensec/ledger-defend";
export const ECHO_STREAM = "defend";
/** `prev_hash` of entry 0. */
export const GENESIS_PREV = "0".repeat(64);

type Obj = { readonly [key: string]: Json };
export type PausedBy = (typeof PAUSED_BY)[number];
export interface Pause {
  readonly by: PausedBy;
  readonly until?: string;
}
export interface AuthorityAnchor {
  readonly head: string;
  readonly hash: string;
  readonly count: number;
  readonly seq: number;
}
export interface Timings {
  readonly judge_ms: number;
  readonly hands_ms: number;
  readonly read_back_ms: number | null;
}

/** What a caller asks to append; the ledger adds the chain fields, the build, the time and the anchor. */
export interface EntryDraft {
  readonly kind: DefendEntryKind;
  /** Whether the entry belongs to a drill. Defaults to false; on `accepted` it must equal the body's. */
  readonly drill?: boolean;
  readonly act_hash?: string;
  readonly request?: Obj;
  /** The verifier's own `matches_suggestion`; required on `accepted`, refused elsewhere. */
  readonly matches_suggestion?: boolean;
  readonly order?: string;
  readonly delivery?: "eventbridge" | "lookup" | "proposal";
  readonly event?: Obj;
  /** Why a `held_firing` was held (parse.ts HOLD_REASONS). */
  readonly hold?: (typeof HOLD_REASONS)[number];
  readonly call?: Obj;
  readonly expires_at?: string;
  readonly bridge?: true;
  readonly request_hash?: string;
  readonly refusal?: RefusalCode;
  /** The plan kinds' own fields (parse.ts `readPlanFields`). */
  readonly plan?: Obj;
  readonly cursor?: Obj;
  readonly step?: Obj;
  readonly done?: Obj;
  /** A night watch firing's act body, on its `standing_fired` entry (parse.ts `readFiringBody`). */
  readonly firing?: Obj;
  /** A follow firing's record (parse.ts `readFollowFired`), and a keeper task (`readKeeperTask`). */
  readonly follow?: Obj;
  readonly task?: Obj;
  readonly pause?: Pause;
  readonly t?: Timings;
}

export type DefendEntry = Obj & {
  readonly v: 1;
  readonly seq: number;
  readonly prev_hash: string;
  readonly kind: DefendEntryKind;
  readonly hash: string;
};

export interface SealContext {
  readonly verifier_build: string;
  /** UTC seconds, `YYYY-MM-DDTHH:MM:SSZ`. */
  readonly at: string;
  readonly authority_anchor: AuthorityAnchor;
}

function sha256hex(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

export function liveTargetHash(target: Json): string {
  const resource = target as Obj | null;
  // Concurrent configurations of one listener contend for the same live slot.
  return sha256hex(canon(resource?.type === "elbv2.listener" ? (resource.arn ?? null) : target));
}

/** SHA-256 of the canonical entry without its `hash`. */
export function entryHash(entry: Obj): string {
  const { hash: _hash, ...rest } = entry;
  return sha256hex(canon(rest));
}

export class EntryError extends Error {
  constructor(readonly path: string) {
    super(`entry refused at ${path}`);
    this.name = "EntryError";
  }
}

/** Seals a draft onto the tip: the chain fields, the build, the time, the anchor and the hash. Throws EntryError. */
export function sealEntry(draft: EntryDraft, tip: Tip | null, ctx: SealContext): DefendEntry {
  const { drill, act_hash, ...rest } = draft;
  const body: Record<string, Json> = {
    v: 1,
    seq: tip === null ? 0 : tip.seq + 1,
    prev_hash: tip === null ? GENESIS_PREV : tip.hash,
    at: ctx.at,
    verifier_build: ctx.verifier_build,
    drill: drill ?? false,
    authority_anchor: { ...ctx.authority_anchor },
    ...(act_hash === undefined ? {} : { act: act_hash.slice(0, 12), act_hash }),
  };
  for (const [k, v] of Object.entries(rest)) if (v !== undefined) body[k] = v as Json;
  const entry = { ...body, hash: entryHash(body) } as DefendEntry;
  const fault = checkEntry(entry);
  if (fault !== null) throw new EntryError(fault);
  return entry;
}

/**
 * The checks beyond the strict shape: the hash, and that an `accepted` entry's request is the act it names. Null when
 * the entry holds; else the path of the first fault.
 */
export function checkEntry(entry: Json): string | null {
  let o: Obj;
  try {
    o = readEntry(entry);
  } catch (e) {
    if (e !== null && typeof e === "object" && "path" in e) return String((e as { path: unknown }).path);
    throw e;
  }
  if (entryHash(o) !== o.hash) return "entry.hash";
  const body = actBodyOf(o);
  if (body !== null && actHash(canon(body)) !== o.act_hash) return "entry.act_hash";
  // (4): a refusal's embedded request is the act it refused.
  if (o.kind === "refused" && o.request !== undefined && actHash(canon((o.request as Obj).body)) !== o.act_hash) {
    return "entry.act_hash";
  }
  // A follow firing's record carries the SHA-256 of itself without that field; its sessions bind to those bytes.
  if (o.kind === "follow_fired" && followDecisionSha256(o.follow as Obj) !== (o.follow as Obj).decision_sha256) {
    return "entry.follow.decision_sha256";
  }
  return null;
}

/** The hash a follow firing's record names itself by: SHA-256 of its canonical form without `decision_sha256`. */
export function followDecisionSha256(follow: Obj): string {
  const { decision_sha256: _d, ...rest } = follow;
  return sha256hex(canon(rest));
}

/**
 * The body of the act an entry starts: a keeper's signed body on `accepted`, and ((2)) the body a night watch firing
 * derived from its signed order on `standing_fired`. Null on every other entry. Everything that binds a session, folds
 * live items or reverts reads an act's body through this one function.
 */
export function actBodyOf(entry: Obj): Obj | null {
  if (entry.kind === "accepted") {
    const r = entry.request as Obj | undefined;
    const b = typeof r === "object" && r !== null && !Array.isArray(r) ? r.body : undefined;
    return typeof b === "object" && b !== null && !Array.isArray(b) ? (b as Obj) : null;
  }
  const f = entry.kind === "standing_fired" ? entry.firing : undefined;
  return typeof f === "object" && f !== null && !Array.isArray(f) ? (f as Obj) : null;
}

/** The act of every standing order's firing, by act12: its live items are the orders' pool, never the people's. */
export function orderActs(entries: readonly Obj[]): ReadonlySet<string> {
  return new Set(entries.flatMap((e) => (e.kind === "standing_fired" ? [String(e.act_hash).slice(0, 12)] : [])));
}

/** The entry as its echo line: the canonical JSON, one line. */
export function echoLine(entry: DefendEntry): string {
  return canon(entry);
}

// ---- The fold: chain state, live items, pause, decided index.

export interface Tip {
  readonly seq: number;
  readonly hash: string;
}

export interface ActiveItem {
  readonly act12: string;
  readonly item: number;
  readonly action: string;
  readonly target_sha256: string;
  readonly class: DefendClass;
  readonly expires_at: string;
}

export interface LedgerState {
  readonly tip: Tip | null;
  /** Live items by `act12.n`, in the order they were accepted. */
  readonly active: ReadonlyMap<string, ActiveItem>;
  readonly paused: Pause | null;
  /** Every act hash with a final ledger verdict (`accepted`, `refused`, `drill_passed`). */
  readonly decided: ReadonlySet<string>;
}

export const EMPTY_STATE: LedgerState = Object.freeze({
  tip: null,
  active: new Map(),
  paused: null,
  decided: new Set<string>(),
});

export class ChainError extends Error {
  constructor(
    readonly seq: number,
    readonly fault: string,
  ) {
    super(`ledger broken at ${seq}: ${fault}`);
    this.name = "ChainError";
  }
}

const ENDS: readonly string[] = ["reverted", "moot", "undone_externally", "compensated"];

/** Folds one entry onto the state. Pure; throws ChainError when the entry does not extend the chain or breaks a cap. */
export function fold(state: LedgerState, entry: DefendEntry): LedgerState {
  const seq = state.tip === null ? 0 : state.tip.seq + 1;
  const fault = checkEntry(entry);
  if (fault !== null) throw new ChainError(seq, fault);
  if (entry.seq !== seq) throw new ChainError(seq, "entry.seq");
  if (entry.prev_hash !== (state.tip?.hash ?? GENESIS_PREV)) throw new ChainError(seq, "entry.prev_hash");
  const active = new Map(state.active);
  let paused = state.paused;
  const decided = new Set(state.decided);
  const h = entry.act_hash as string | undefined;
  const act12 = h?.slice(0, 12);
  const body = actBodyOf(entry);
  // A firing's act is decided where it is written: its `standing_fired` entry is its verdict.
  if (h !== undefined && ((DECIDING_KINDS as readonly string[]).includes(entry.kind) || body !== null)) decided.add(h);
  if (typeof entry.request_hash === "string") decided.add(entry.request_hash);
  if (body !== null) {
    if (body.intent === "apply" && body.drill === false) {
      if (typeof entry.expires_at !== "string") throw new ChainError(seq, "entry.expires_at");
      const items = (body.plan as Obj).items as readonly Obj[];
      for (const [n, item] of items.entries()) {
        active.set(`${act12}.${n}`, {
          act12: act12 as string,
          item: n,
          action: item.action as string,
          target_sha256: liveTargetHash(item.target ?? null),
          class: body.class as DefendClass,
          expires_at: entry.expires_at,
        });
      }
    }
  } else if (entry.kind === "plan_cursor" && entry.drill === false) {
    // A plan step is live from the moment it starts (write-ahead), as an act's items are from `accepted`; it is item
    // `plan12.n`, ended like any item by `compensated`, `reverted`, `moot` or `undone_externally`.
    const c = entry.cursor as Obj;
    active.set(`${act12}.${String(c.n)}`, {
      act12: act12 as string,
      item: c.n as number,
      action: c.act as string,
      target_sha256: c.target_sha256 as string,
      class: c.class as DefendClass,
      expires_at: entry.expires_at as string,
    });
  } else if (entry.kind === "renewed" && typeof entry.expires_at === "string") {
    for (const [k, a] of active) if (a.act12 === act12) active.set(k, { ...a, expires_at: entry.expires_at });
  } else if (ENDS.includes(entry.kind) && act12 !== undefined) {
    const call = entry.call as Obj | undefined;
    for (const [k, a] of active) {
      if (a.act12 === act12 && (call === undefined || a.item === call.item)) active.delete(k);
    }
  } else if (entry.kind === "paused") {
    paused = entry.pause as unknown as Pause;
  } else if (entry.kind === "resumed") {
    paused = null;
  }
  if (active.size > MAX_ACTIVE) throw new ChainError(seq, "head.active");
  return Object.freeze({ tip: { seq: entry.seq, hash: entry.hash }, active, paused, decided });
}

/** SHA-256 of the canonical, sorted list of decided act hashes. */
export function decidedIndexSha256(decided: ReadonlySet<string>): string {
  return sha256hex(canon([...decided].sort()));
}

/** The head for a state; null for an empty ledger (nothing to point at). */
export function headOf(state: LedgerState): Obj | null {
  if (state.tip === null) return null;
  return {
    v: 1,
    seq: state.tip.seq,
    hash: state.tip.hash,
    active: [...state.active.values()].map((a) => ({ ...a })),
    paused: state.paused === null ? null : { ...state.paused },
    decided_index_sha256: decidedIndexSha256(state.decided),
  };
}

// ---- Loading from the bucket.

export type LoadResult =
  | {
      readonly ok: true;
      readonly state: LedgerState;
      /** The head's ETag for the next swap; null when no head is stored yet. */
      readonly headEtag: string | null;
      /** The head trails the chain (a sweep ended between an append and its head swap); the next append repairs it. */
      readonly headLags: boolean;
    }
  | { readonly ok: false; readonly reason: "ledger_broken" | "tampered" };

export function parseStoredEntry(text: string, seq: number): DefendEntry {
  const parsed = parseCanonical(text);
  if (!parsed.ok) throw new ChainError(seq, "entry");
  return parsed.value as DefendEntry;
}

/**
 * Loads the ledger: reads the head, lists `defend/ledger/` by version, reads every entry from `from` on (a state
 * this process folded earlier, re-anchored on the stored entry at its tip), folds them, and holds the head to the
 * fold at the head's own `seq`. A gap, a stray key, a bad hash or a head the chain does not reach is `ledger_broken`;
 * a delete marker or extra version is `tampered`.
 */
export async function loadLedger(store: DefendStore, from: LedgerState = EMPTY_STATE): Promise<LoadResult> {
  const head = await store.readHead();
  if (head.state === "tampered") return { ok: false, reason: "tampered" };
  const scan = await store.scan([LEDGER_PREFIX]);
  if (scan.tampered.length > 0) return { ok: false, reason: "tampered" };
  try {
    const seqs = scan.keys.map((k, i) => {
      if (seqOfKey(k) !== i) throw new ChainError(i, "entry.seq");
      return i;
    });
    let state = from;
    if (state.tip !== null) {
      const tip = state.tip;
      if (tip.seq >= seqs.length) throw new ChainError(tip.seq, "entry.seq");
      const stored = await store.read(ledgerKey(tip.seq));
      if (stored.state === "tampered") return { ok: false, reason: "tampered" };
      if (stored.state !== "present" || parseStoredEntry(stored.text, tip.seq).hash !== tip.hash) {
        throw new ChainError(tip.seq, "entry.hash");
      }
    }
    let storedHead: Obj | null = null;
    if (head.state === "present") {
      const parsed = parseCanonical(head.text);
      if (!parsed.ok) throw new ChainError(-1, "head");
      storedHead = readHead(parsed.value);
    }
    const headSeq = storedHead === null ? -1 : (storedHead.seq as number);
    if (headSeq >= seqs.length) throw new ChainError(headSeq, "head.seq");
    // A head behind the resumed fold is a normal state (an append whose head swap failed); refold from the start
    // so the head is still held to the fold at its own seq.
    if (storedHead !== null && state.tip !== null && headSeq < state.tip.seq) state = EMPTY_STATE;
    let atHead: LedgerState | null = state.tip?.seq === headSeq ? state : null;
    for (let seq = (state.tip?.seq ?? -1) + 1; seq < seqs.length; seq++) {
      const stored = await store.read(ledgerKey(seq));
      if (stored.state === "tampered") return { ok: false, reason: "tampered" };
      if (stored.state !== "present") throw new ChainError(seq, "entry");
      state = fold(state, parseStoredEntry(stored.text, seq));
      if (seq === headSeq) atHead = state;
    }
    if (storedHead !== null && (atHead === null || canon(headOf(atHead)) !== canon(storedHead))) {
      throw new ChainError(headSeq, "head");
    }
    const tipSeq = state.tip?.seq ?? -1;
    return {
      ok: true,
      state,
      headEtag: head.state === "present" ? head.etag : null,
      headLags: headSeq !== tipSeq,
    };
  } catch (e) {
    if (e instanceof ChainError) return { ok: false, reason: "ledger_broken" };
    throw e;
  }
}

// ---- Appending.

/** Where the echo goes: CloudWatch Logs' PutLogEvents, or a test's sink. */
export interface EchoLogs {
  putLogEvents(
    group: string,
    stream: string,
    events: readonly { readonly timestamp: number; readonly message: string }[],
  ): Promise<unknown>;
}

export type AppendResult =
  | {
      readonly ok: true;
      readonly entry: DefendEntry;
      readonly echo: "ok" | "failed";
      readonly head: "written" | "lost" | "failed";
    }
  /**
   * `stopped`: this ledger lost a race earlier and appends nothing more. `lost_race`: another writer holds the slot.
   * `unwritten`: the write failed or its answer was lost; nothing may act on it. `invalid`: the draft is not an entry.
   */
  | { readonly ok: false; readonly reason: "stopped" | "lost_race" | "unwritten" | "invalid"; readonly path?: string };

export interface LedgerOptions {
  readonly store: DefendStore;
  readonly loaded: Extract<LoadResult, { ok: true }>;
  readonly echo: EchoLogs;
  readonly verifier_build: string;
  readonly authority_anchor: AuthorityAnchor;
  /** Epoch milliseconds. */
  readonly now: () => number;
  /** Told every entry once it is stored, so a sweep's later steps see what its earlier steps wrote. */
  readonly onAppend?: (entry: DefendEntry) => void;
}

function utcSeconds(ms: number): string {
  return `${new Date(Math.floor(ms / 1000) * 1000).toISOString().slice(0, 19)}Z`;
}

/**
 * One sweep's writer. Appends are serialised ("the verifier serialises appends"): a plan runs up to four steps at
 * once, and each append waits for the one before it, so the chain stays one chain and every entry is sealed on the tip
 * the previous append left.
 */
export class Ledger {
  #state: LedgerState;
  #headEtag: string | null;
  #headLags: boolean;
  #stopped = false;
  #tail: Promise<unknown> = Promise.resolve();
  readonly #o: LedgerOptions;

  constructor(opts: LedgerOptions) {
    this.#o = opts;
    this.#state = opts.loaded.state;
    this.#headEtag = opts.loaded.headEtag;
    this.#headLags = opts.loaded.headLags;
  }

  get state(): LedgerState {
    return this.#state;
  }

  get stopped(): boolean {
    return this.#stopped;
  }

  append(draft: EntryDraft): Promise<AppendResult> {
    const run = this.#tail.then(() => this.#append(draft));
    this.#tail = run.catch(() => undefined);
    return run;
  }

  async #append(draft: EntryDraft): Promise<AppendResult> {
    if (this.#stopped) return { ok: false, reason: "stopped" };
    const nowMs = this.#o.now();
    let entry: DefendEntry;
    let next: LedgerState;
    try {
      entry = sealEntry(draft, this.#state.tip, {
        verifier_build: this.#o.verifier_build,
        at: utcSeconds(nowMs),
        authority_anchor: this.#o.authority_anchor,
      });
      next = fold(this.#state, entry);
    } catch (e) {
      if (e instanceof EntryError) return { ok: false, reason: "invalid", path: e.path };
      if (e instanceof ChainError) return { ok: false, reason: "invalid", path: e.fault };
      throw e;
    }
    let put: "written" | "exists";
    try {
      put = await this.#o.store.putOnce(ledgerKey(entry.seq), canon(entry));
    } catch {
      // The answer is lost: the entry may or may not be stored. Stop; the next sweep's load decides.
      this.#stopped = true;
      return { ok: false, reason: "unwritten" };
    }
    if (put === "exists") {
      this.#stopped = true;
      return { ok: false, reason: "lost_race" };
    }
    this.#state = next;
    this.#o.onAppend?.(entry);
    let echo: "ok" | "failed" = "ok";
    try {
      await this.#o.echo.putLogEvents(ECHO_GROUP, ECHO_STREAM, [{ timestamp: nowMs, message: echoLine(entry) }]);
    } catch {
      echo = "failed";
    }
    return { ok: true, entry, echo, head: await this.#writeHead() };
  }

  /** Writes the head for the current state if it trails; the load reports whether it does. */
  repairHead(): Promise<"written" | "lost" | "failed" | "current"> {
    if (!this.#headLags || this.#state.tip === null) return Promise.resolve("current");
    return this.#writeHead();
  }

  async #writeHead(): Promise<"written" | "lost" | "failed"> {
    this.#headLags = true;
    try {
      const r = await this.#o.store.swapHead(canon(headOf(this.#state)), this.#headEtag);
      if (r === "lost") {
        this.#stopped = true;
        return "lost";
      }
      this.#headEtag = r.etag;
      this.#headLags = false;
      return "written";
    } catch {
      return "failed";
    }
  }
}
