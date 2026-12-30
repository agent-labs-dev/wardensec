import { createHash } from "node:crypto";
import { linkKindOf, MAX_GENERATION, readBody } from "./kernel/body.js";
import { canon, parseCanonical } from "./kernel/canon.js";
import { isNow, type Now } from "./kernel/clock.js";
import { type FoldInput, type FoldState, fold, previousGenesis, stateText } from "./kernel/fold.js";
import { type GenerationCarry, truncateToHead } from "./kernel/generation.js";
import { GENESIS_CLAIM_KEY } from "./kernel/genesis-claim.js";
import { parseEnvelope, seqOfKey } from "./kernel/record.js";
import type { Json } from "./kernel/strictjson.js";
import { type HubVersion, listingStray, type MailboxObject } from "./kernel/walk.js";

// The last known good (3.9 "Degraded folds hold the last known good"; D36). Strays and tampering are left out on
// purpose: their LastModified times are interference that delays locks, and an LKG must reproduce exactly.

export const LKG_VERSION = 1;

export interface LkgObject {
  readonly key: string;
  readonly version_id: string;
  readonly lm: number;
  readonly size: number;
  readonly etag: string;
  readonly storage_class: string;
  /** base64 */
  readonly bytes: string;
}

// Newest first, flat so the generation limit is independent of the canonical JSON depth limit.
// Keep metadata for previous versions and strays even when they had no fetched bytes.
type KeptVersion = Omit<LkgObject, "bytes"> & { readonly delete_marker: boolean; readonly bytes: string | null };
type KeptGeneration = {
  readonly generation: number;
  readonly bucket: string;
  readonly commitments: { readonly genesis: string; readonly recovery: null };
  readonly hub: readonly KeptVersion[];
  readonly mailbox: readonly LkgObject[];
};

export interface Lkg {
  readonly previous?: readonly KeptGeneration[];
  readonly v: 1;
  readonly instance_id: string;
  readonly generation: number;
  readonly bucket: string;
  readonly genesis_hash: string;
  readonly epoch: number;
  readonly head: { readonly seq: number; readonly hash: string };
  readonly state_sha256: string;
  readonly folded_at: Now;
  /** The hub role's commitments the clean fold read. */
  readonly commitments: {
    readonly genesis: string | null;
    readonly recovery: string | null;
    readonly a17_readback: string | null;
  };
  readonly hub: readonly LkgObject[];
  readonly mailbox: readonly LkgObject[];
}

/** What a folder expects its own LKG to be bound to. */
export interface LkgBinding {
  readonly instance_id: string;
  readonly generation: number;
  readonly bucket: string;
}

const SHA256_HEX = /^[0-9a-f]{64}$/;
const BASE64 = /^[A-Za-z0-9+/]*={0,2}$/;

function sha256Hex(text: string | Uint8Array): string {
  return createHash("sha256").update(text).digest("hex");
}

/** The state hash two folders compare (`state_sha256`). */
export function stateSha256(state: FoldState): string {
  return sha256Hex(stateText(state));
}

function defendText(state: FoldState): string {
  return canon({
    a17_readback: state.a17_readback,
    genesis_defend: state.genesis_defend,
    defend: state.defend,
  } as unknown as Json);
}

/** A clean fold: the only kind kept as last known good. */
export function isClean(state: FoldState): boolean {
  return (
    state.status === "folded" &&
    state.degraded === null &&
    state.install !== null &&
    state.head !== null &&
    state.strays.length === 0 &&
    state.tampered.length === 0
  );
}

function keep(o: HubVersion | MailboxObject): LkgObject | null {
  if (!(o.bytes instanceof Uint8Array)) return null;
  return {
    key: o.key,
    version_id: o.version_id,
    lm: o.lm,
    size: o.size,
    etag: o.etag,
    storage_class: o.storage_class,
    bytes: Buffer.from(o.bytes).toString("base64"),
  };
}

function bytesOf(o: LkgObject): Uint8Array {
  return new Uint8Array(Buffer.from(o.bytes, "base64"));
}

function keepPrevious(input: FoldInput, head: string | null): KeptGeneration[] | null {
  const out: KeptGeneration[] = [];
  let previous = input.previous;
  let carry: GenerationCarry | null =
    head === null ? null : { generation: input.bucket.generation - 1, head_sha256: head };
  while (carry !== null) {
    if (!previous || previous.capped || previous.hold_at || out.length >= MAX_GENERATION - 1) return null;
    const facts = previousGenesis(previous);
    if (!facts) return null;
    const cut = truncateToHead(previous, carry, facts.commitment);
    if (!cut.ok || !cut.input.hub || !cut.input.mailbox) return null;
    const mailbox = cut.input.mailbox.map(keep).filter((m) => m !== null);
    if (mailbox.length !== cut.input.mailbox.length) return null;
    out.push({
      generation: carry.generation,
      bucket: previous.bucket.name,
      commitments: { genesis: facts.commitment, recovery: null },
      hub: cut.input.hub.map(({ key, version_id, lm, delete_marker, size, etag, storage_class, bytes }) => ({
        key,
        version_id,
        lm,
        delete_marker,
        size,
        etag,
        storage_class,
        bytes: bytes === null ? null : Buffer.from(bytes).toString("base64"),
      })),
      mailbox,
    });
    carry = facts.carry;
    previous = previous.previous;
  }
  return out;
}

// Trust, run facts and cross-ledger counter floors come from the reader.
function plainInput(lkg: Lkg, base: FoldInput): FoldInput {
  let previous: FoldInput | null = null;
  for (const g of [...(lkg.previous ?? [])].reverse()) {
    previous = {
      hub: g.hub.map((v) => ({
        ...v,
        bytes: v.bytes === null ? null : new Uint8Array(Buffer.from(v.bytes, "base64")),
      })),
      mailbox: g.mailbox.map((o) => ({ ...o, bytes: bytesOf(o) })),
      trust: base.trust,
      sts_account_id: base.sts_account_id,
      commitments: g.commitments,
      bucket: { name: g.bucket, generation: g.generation },
      checkpoint: null,
      previous,
    };
  }
  return {
    previous,
    ...(base.counter_floors === undefined ? {} : { counter_floors: base.counter_floors }),
    ...(base.run_facts === undefined || base.run_facts === null ? {} : { run_facts: base.run_facts }),
    hub: lkg.hub.map((o) => ({ ...o, delete_marker: false, bytes: bytesOf(o) })),
    mailbox: lkg.mailbox.map((o) => ({ ...o, bytes: bytesOf(o) })),
    trust: base.trust,
    sts_account_id: base.sts_account_id,
    commitments: lkg.commitments,
    bucket: { name: lkg.bucket, generation: lkg.generation },
    checkpoint: base.checkpoint,
  };
}

/**
 * The LKG a clean fold offers, or null. `input` and `now` are exactly what `state` was folded from. The kept input is
 * refolded at `now` and must give the same state hash.
 */
export function lkgOf(input: FoldInput, state: FoldState, now: Now): Lkg | null {
  if (!isClean(state) || state.install === null || state.head === null || input.hub === null) return null;
  if (input.mailbox === null || input.capped === true || input.hold_at !== undefined) return null;
  const { genesis, recovery } = input.commitments;
  const a17_readback = input.commitments.a17_readback ?? null;
  if (genesis === "unread" || recovery === "unread" || a17_readback === "unread") return null;
  const hub: LkgObject[] = [];
  for (const v of input.hub) {
    // Readers list this key and never fetch it. A clean fold holds only a valid one, which adds nothing to the state.
    if (v.key === GENESIS_CLAIM_KEY) continue;
    const k = keep(v);
    if (k === null || v.delete_marker) return null;
    hub.push(k);
  }
  const mailbox: LkgObject[] = [];
  for (const m of input.mailbox) {
    const k = keep(m);
    if (k !== null) mailbox.push(k);
  }
  const previous = keepPrevious(input, state.carried_head);
  if (previous === null) return null;
  const lkg: Lkg = {
    ...(previous.length ? { previous } : {}),
    v: LKG_VERSION,
    instance_id: state.install.instance_id,
    generation: state.install.generation,
    bucket: input.bucket.name,
    genesis_hash: state.install.genesis_hash,
    epoch: state.epoch,
    head: { seq: state.head.seq, hash: state.head.hash },
    state_sha256: stateSha256(state),
    folded_at: { early: now.early, late: now.late },
    commitments: { genesis, recovery, a17_readback },
    hub,
    mailbox,
  };
  const again = fold(plainInput(lkg, input), lkg.folded_at);
  if (stateSha256(again) !== lkg.state_sha256) return null;
  // The state hash does not cover Defend (folders compare it with readers that see no hub tags); an LKG must still
  // refold to the same Defend reading, or a degraded fold would turn Defend off with no signature.
  return defendText(again) === defendText(state) ? lkg : null;
}

/** Whether `candidate` should replace the stored LKG. Never backwards: a lower epoch or head never replaces. */
export function replacesLkg(stored: Lkg | null, candidate: Lkg): boolean {
  if (stored === null) return true;
  if (candidate.epoch !== stored.epoch) return candidate.epoch > stored.epoch;
  if (candidate.head.seq !== stored.head.seq) return candidate.head.seq > stored.head.seq;
  if (candidate.head.hash !== stored.head.hash) return false;
  return candidate.state_sha256 !== stored.state_sha256 && candidate.folded_at.early > stored.folded_at.early;
}

function body(lkg: Lkg): Record<string, Json> {
  return {
    ...(lkg.previous
      ? { previous: lkg.previous.map((g) => ({ ...g, mailbox: g.mailbox.map((o) => ({ ...o })) })) }
      : {}),
    v: lkg.v,
    instance_id: lkg.instance_id,
    generation: lkg.generation,
    bucket: lkg.bucket,
    genesis_hash: lkg.genesis_hash,
    epoch: lkg.epoch,
    head: { seq: lkg.head.seq, hash: lkg.head.hash },
    state_sha256: lkg.state_sha256,
    folded_at: { early: lkg.folded_at.early, late: lkg.folded_at.late },
    commitments: {
      genesis: lkg.commitments.genesis,
      recovery: lkg.commitments.recovery,
      a17_readback: lkg.commitments.a17_readback,
    },
    hub: lkg.hub.map((o) => ({ ...o })),
    mailbox: lkg.mailbox.map((o) => ({ ...o })),
  };
}

export function encodeLkg(lkg: Lkg): Uint8Array {
  const b = body(lkg);
  return new Uint8Array(Buffer.from(canon({ ...b, sha256: sha256Hex(canon(b)) }), "utf8"));
}

type Obj = { readonly [k: string]: Json };
const isObj = (v: Json | undefined): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const isInt = (v: Json | undefined): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
const isStr = (v: Json | undefined): v is string => typeof v === "string";
const exactKeys = (o: Obj, keys: readonly string[]): boolean =>
  Object.keys(o).length === keys.length && keys.every((k) => Object.hasOwn(o, k));

const OBJECT_KEYS = ["key", "version_id", "lm", "size", "etag", "storage_class", "bytes"] as const;
const LKG_KEYS = [
  "v",
  "instance_id",
  "generation",
  "bucket",
  "genesis_hash",
  "epoch",
  "head",
  "state_sha256",
  "folded_at",
  "commitments",
  "hub",
  "mailbox",
  "sha256",
] as const;

function readVersion(v: Json | undefined, historical: boolean): KeptVersion | null {
  if (!isObj(v) || !exactKeys(v, historical ? [...OBJECT_KEYS, "delete_marker"] : OBJECT_KEYS)) return null;
  const { key, version_id, lm, size, etag, storage_class, bytes } = v;
  if (!isStr(key) || !isStr(version_id) || !isInt(lm) || !isInt(size) || !isStr(etag) || !isStr(storage_class)) {
    return null;
  }
  const delete_marker = historical ? v.delete_marker : false;
  if (typeof delete_marker !== "boolean") return null;
  if (bytes !== null && (!isStr(bytes) || !BASE64.test(bytes) || Buffer.from(bytes, "base64").length !== size))
    return null;
  return { key, version_id, lm, size, etag, storage_class, bytes, delete_marker };
}

function readObjects(v: Json | undefined): LkgObject[] | null {
  if (!Array.isArray(v)) return null;
  const out: LkgObject[] = [];
  for (const x of v) {
    const o = readVersion(x, false);
    if (o === null || o.bytes === null) return null;
    const { delete_marker: _, ...item } = o;
    out.push({ ...item, bytes: o.bytes });
  }
  return out;
}

function readPrevious(v: Json | undefined, generation: number): KeptGeneration[] | null {
  if (v === undefined) return [];
  if (!Array.isArray(v) || v.length === 0 || v.length >= generation || generation > MAX_GENERATION) return null;
  const previous: KeptGeneration[] = [];
  for (const g of v) {
    if (!isObj(g) || !exactKeys(g, ["generation", "bucket", "commitments", "hub", "mailbox"])) return null;
    if (g.generation !== generation - previous.length - 1 || !isStr(g.bucket) || !Array.isArray(g.hub)) return null;
    const c = g.commitments;
    if (
      !isObj(c) ||
      !exactKeys(c, ["genesis", "recovery"]) ||
      !isStr(c.genesis) ||
      !SHA256_HEX.test(c.genesis) ||
      c.recovery !== null
    )
      return null;
    const mailbox = readObjects(g.mailbox);
    if (mailbox === null) return null;
    const hub: KeptVersion[] = [];
    for (const item of g.hub) {
      const o = readVersion(item, true);
      if (!o) return null;
      hub.push(o);
    }
    previous.push({
      generation: g.generation,
      bucket: g.bucket,
      commitments: { genesis: c.genesis, recovery: null },
      hub,
      mailbox,
    });
  }
  return previous;
}

const commitment = (v: Json | undefined): v is string | null => v === null || (isStr(v) && v !== "unread");

/** The stored LKG, or null when it is absent, malformed, corrupted, or bound to another install, generation or bucket. */
export function decodeLkg(bytes: Uint8Array | null, expect: LkgBinding): Lkg | null {
  if (!(bytes instanceof Uint8Array)) return null;
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
  const parsed = parseCanonical(text);
  if (!parsed.ok || !isObj(parsed.value)) return null;
  if (!exactKeys(parsed.value, Object.hasOwn(parsed.value, "previous") ? [...LKG_KEYS, "previous"] : LKG_KEYS))
    return null;
  const { sha256, ...rest } = parsed.value;
  if (!isStr(sha256) || sha256 !== sha256Hex(canon(rest))) return null;
  const v = rest as Obj;
  const { head, folded_at, commitments } = v;
  if (v.v !== LKG_VERSION || !isStr(v.instance_id) || !isInt(v.generation) || !isStr(v.bucket)) return null;
  if (v.instance_id !== expect.instance_id || v.generation !== expect.generation || v.bucket !== expect.bucket) {
    return null;
  }
  if (!isStr(v.genesis_hash) || !SHA256_HEX.test(v.genesis_hash) || !isInt(v.epoch)) return null;
  if (!isStr(v.state_sha256) || !SHA256_HEX.test(v.state_sha256)) return null;
  if (!isObj(head) || !exactKeys(head, ["seq", "hash"]) || !isInt(head.seq) || !isStr(head.hash)) return null;
  if (!isObj(folded_at) || !exactKeys(folded_at, ["early", "late"])) return null;
  const at = { early: folded_at.early, late: folded_at.late };
  if (!isNow(at)) return null;
  if (!isObj(commitments) || !exactKeys(commitments, ["genesis", "recovery", "a17_readback"])) return null;
  if (!commitment(commitments.genesis) || !commitment(commitments.recovery)) return null;
  if (!commitment(commitments.a17_readback)) return null;
  const hub = readObjects(v.hub);
  const mailbox = readObjects(v.mailbox);
  const previous = readPrevious(v.previous, v.generation);
  if (hub === null || mailbox === null || previous === null) return null;
  return {
    ...(previous.length ? { previous } : {}),
    v: LKG_VERSION,
    instance_id: v.instance_id,
    generation: v.generation,
    bucket: v.bucket,
    genesis_hash: v.genesis_hash,
    epoch: v.epoch,
    head: { seq: head.seq, hash: head.hash },
    state_sha256: v.state_sha256,
    folded_at: at as Now,
    commitments: {
      genesis: commitments.genesis,
      recovery: commitments.recovery,
      a17_readback: commitments.a17_readback,
    },
    hub,
    mailbox,
  };
}

/** A saved fold can supply Watch coverage only if the same evidence still reproduces its verified state. */
export function verifiedLkg(lkg: Lkg, current: FoldInput): FoldState | null {
  const state = fold(plainInput(lkg, current), lkg.folded_at);
  return isClean(state) && stateSha256(state) === lkg.state_sha256 ? state : null;
}

// A hub record past the kept head that floats (its link is an anchor), read only from its own single version.
function floatingPastHead(current: readonly HubVersion[], headSeq: number): HubVersion[] {
  const count = new Map<string, number>();
  for (const v of current) count.set(v.key, (count.get(v.key) ?? 0) + 1);
  const out: HubVersion[] = [];
  for (const v of current) {
    const seq = seqOfKey(v.key);
    if (seq === null || seq <= headSeq || count.get(v.key) !== 1 || v.delete_marker) continue;
    if (!(v.bytes instanceof Uint8Array) || listingStray(v) !== null) continue;
    const env = parseEnvelope(v.bytes, { source: "hub", key: v.key });
    if (!env.ok) continue;
    const b = readBody(env.record.body_c14n);
    if (b.ok && linkKindOf(b.header) === "anchor") out.push(v);
  }
  return out;
}

/** The input a degraded fold refolds: the kept objects, restraint still readable on top, held at the kept instant. */
export function lkgInput(lkg: Lkg, current: FoldInput): FoldInput {
  const plain = plainInput(lkg, current);
  const hub = [...(plain.hub ?? []), ...floatingPastHead(current.hub ?? [], lkg.head.seq)];
  const seen = new Set((plain.mailbox ?? []).map((m) => `${m.key}\n${m.version_id}`));
  const mailbox = [...(plain.mailbox ?? [])];
  for (const m of current.mailbox ?? []) {
    const id = `${m.key}\n${m.version_id}`;
    if (seen.has(id) || !(m.bytes instanceof Uint8Array)) continue;
    seen.add(id);
    mailbox.push(m);
  }
  return { ...plain, hub, mailbox, hold_at: lkg.folded_at };
}

/** The state Defend and the license use while the fold is degraded. */
export function foldLkg(lkg: Lkg, current: FoldInput, now: Now): FoldState {
  return fold(lkgInput(lkg, current), now);
}
