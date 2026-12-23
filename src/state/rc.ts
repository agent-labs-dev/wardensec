import { createHash } from "node:crypto";
import type { RunChainBlock, RunLedgerRecord } from "../model/ledger.js";
import type { RunId, Sha256Hex } from "../model/primitives.js";

// The record chain `rc`. It sits beside today's `chain_hash`, which covers only the findings and is left exactly as it
// was. `rc` covers the whole run record and the list of objects the run wrote:
//
//   rc.body_sha256    = sha256(RFC 8785(the record with `rc` left out)), every field, `schema` included
//   rc.objects_sha256 = sha256(the bytes of runs/<run_id>.objects.json)
//   rc.prev           = the previous record's rc.hash, in the same profile
//   rc.hash           = sha256("wardensec.rc.v1\0" ‖ prev ‖ "\0" ‖ body_sha256 ‖ "\0" ‖ objects_sha256)
//
// The first sealed record of a profile follows a record that has no `rc`, or none at all. Its `prev` is the
// hand-over: sha256("wardensec.rc.handover.v1\0" ‖ prev_chain_hash). That ties the new chain to the last link of the
// old one, so a reader can walk from any old history into the new one without a gap. Every hash input is text:
// lower-case hex joined by NUL bytes, encoded as UTF-8.
//
// The hand-over runs one way. Once a profile has a sealed record, every later record must be sealed too. A later
// record without `rc` is a downgrade, and verifyRc names it.
//
// This file is pure and imports nothing at run time but node:crypto, because the Witness carries it in a zip that
// may reach no third-party code. So it holds its own RFC 8785 writer, held equal to the `canonicalize` package by a
// differential test (rc.property.test.ts).

export const RC_SCHEMA = 2;
export const RC_VERSION = 1;
const RC_TAG = "wardensec.rc.v1\0";
const HANDOVER_TAG = "wardensec.rc.handover.v1\0";

// Why verifyRc stopped. `body`: the record does not hash to its own seal. `link`: `prev` is not the previous sealed
// record's hash. `handover`: the first sealed record does not hand over from the record before it, or a record after a
// sealed one carries no seal. `order`: run ids do not ascend, or a record of another profile sits in the chain.
// `objects`: the objects list given for a run does not hash to its `objects_sha256`.
export type RcBreak = "body" | "link" | "handover" | "order" | "objects";

export type RcVerdict = { ok: true; length: number; sealed: number } | { ok: false; run_id: RunId; reason: RcBreak };

export interface VerifyRcOptions {
  // The bytes of runs/<run_id>.objects.json per run, where the caller read them. A run with no entry is not checked
  // here: whether a missing list is a hole is the caller's question, not this function's.
  objects?: ReadonlyMap<string, Uint8Array>;
  // The first record given is the first record ever written in this profile, so it must chain from genesis.
  expect_genesis?: boolean;
}

// One entry of a run's objects list: a write-once object the run wrote, its SHA-256 and its size in bytes. `bucket` is
// absent for the state bucket and "spool" for the spool bucket (src/model/ledger.ts RunObjectEntry).
export interface RunObjectEntry {
  key: string;
  sha256: Sha256Hex;
  bytes: number;
  bucket?: "state" | "spool";
}

// A record as sealRun returns it.
export type SealedRecord<T> = Omit<T, "rc" | "schema"> & { schema: typeof RC_SCHEMA; rc: RunChainBlock };

function sha256Hex(data: string | Uint8Array): Sha256Hex {
  return createHash("sha256").update(data).digest("hex");
}

// RFC 8785 (JSON Canonicalization Scheme): no whitespace, object keys sorted by UTF-16 code units, numbers and strings
// as ECMAScript writes them. An object member whose value is undefined is left out, as JSON.stringify does. Anything
// that has no JSON form is refused: undefined anywhere else, a non-finite number, a lone surrogate, a bigint, a
// function, a symbol, an object that is not plain.
export function rcCanon(value: unknown): string {
  return write(value, 0);
}

const MAX_CANON_DEPTH = 64;

function write(value: unknown, depth: number): string {
  if (value === null) return "null";
  switch (typeof value) {
    case "boolean":
      return value ? "true" : "false";
    case "string":
      return quote(value);
    case "number":
      if (!Number.isFinite(value)) throw new TypeError("a number with no JSON form");
      // ECMAScript Number-to-String is the form RFC 8785 names; JSON.stringify writes -0 as 0.
      return JSON.stringify(value);
    case "object":
      break;
    default:
      throw new TypeError(`a ${typeof value} has no JSON form`);
  }
  if (depth >= MAX_CANON_DEPTH) throw new TypeError("value nests too deeply");
  if (Array.isArray(value)) {
    const parts: string[] = [];
    for (let i = 0; i < value.length; i += 1) {
      if (!(i in value)) throw new TypeError("a sparse array has no JSON form");
      const item: unknown = value[i];
      if (item === undefined) throw new TypeError("undefined in an array has no JSON form");
      parts.push(write(item, depth + 1));
    }
    return `[${parts.join(",")}]`;
  }
  const proto: unknown = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) throw new TypeError("only plain objects have a JSON form here");
  const record = value as Record<string, unknown>;
  const parts: string[] = [];
  for (const key of Object.keys(record).sort()) {
    const item = record[key];
    if (item === undefined) continue;
    parts.push(`${quote(key)}:${write(item, depth + 1)}`);
  }
  return `{${parts.join(",")}}`;
}

// A string as RFC 8785 writes it, which is how ECMAScript's JSON.stringify writes a well-formed one. A lone surrogate
// has no form in UTF-8 and is refused, as the ledger's writer refuses it, so the seal can never cover bytes the ledger
// would not write.
function quote(s: string): string {
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    if (c < 0xd800 || c > 0xdfff) continue;
    const next = s.charCodeAt(i + 1);
    if (c >= 0xdc00 || !(next >= 0xdc00 && next <= 0xdfff)) throw new TypeError("a lone surrogate has no JSON form");
    i += 1;
  }
  return JSON.stringify(s);
}

// The record as `body_sha256` covers it: every field but `rc`.
function bodyOf(record: object): Record<string, unknown> {
  const { rc: _rc, ...body } = record as Record<string, unknown>;
  return body;
}

export function bodySha256(record: object): Sha256Hex {
  return sha256Hex(rcCanon(bodyOf(record)));
}

export function handoverPrev(prevChainHash: Sha256Hex): Sha256Hex {
  return sha256Hex(`${HANDOVER_TAG}${prevChainHash}`);
}

export function rcHash(prev: Sha256Hex, body: Sha256Hex, objects: Sha256Hex): Sha256Hex {
  return sha256Hex(`${RC_TAG}${prev}\0${body}\0${objects}`);
}

// The bytes of runs/<run_id>.objects.json: the RFC 8785 list of entries sorted by key, then by bucket. A state object
// is written without `bucket`, which is its default, so a list of state objects alone keeps the plain
// `[{key, sha256, bytes}]` form; a spool object carries `"bucket":"spool"`. One key in one bucket names one write-once
// object, so a pair listed twice is refused.
export function objectsListBytes(entries: readonly RunObjectEntry[]): Uint8Array {
  const sorted = [...entries]
    .map((e) => ({
      key: e.key,
      sha256: e.sha256,
      bytes: e.bytes,
      ...(e.bucket === "spool" ? { bucket: "spool" as const } : {}),
    }))
    .sort((a, b) => compareEntries(a, b));
  for (let i = 1; i < sorted.length; i += 1) {
    const a = sorted[i - 1];
    const b = sorted[i];
    if (a !== undefined && b !== undefined && compareEntries(a, b) === 0) {
      throw new TypeError("an objects list names one key twice");
    }
  }
  return new TextEncoder().encode(rcCanon(sorted));
}

function compareEntries(a: RunObjectEntry, b: RunObjectEntry): number {
  if (a.key !== b.key) return a.key < b.key ? -1 : 1;
  const x = a.bucket ?? "state";
  const y = b.bucket ?? "state";
  return x === y ? 0 : x < y ? -1 : 1;
}

// Seals a finished record. It is called last in the record builder, after every other field is set, so nothing about
// the record is decided after its seal. `prevRc` is the previous record's `rc` in this profile, or null when that
// record has none (or there is no previous record): the seal then hands over from the record's own prev_chain_hash.
export function sealRun<T extends { prev_chain_hash: Sha256Hex }>(
  record: T,
  objectsList: Uint8Array,
  prevRc: RunChainBlock | null,
): SealedRecord<T> {
  const fields = record as Record<string, unknown>;
  if (fields.rc !== undefined || fields.schema !== undefined) throw new TypeError("the record is already sealed");
  const body = { ...record, schema: RC_SCHEMA } as Omit<T, "rc" | "schema"> & { schema: typeof RC_SCHEMA };
  const prev = prevRc === null ? handoverPrev(record.prev_chain_hash) : prevRc.hash;
  const body_sha256 = bodySha256(body);
  const objects_sha256 = sha256Hex(objectsList);
  return {
    ...body,
    rc: { v: RC_VERSION, prev, body_sha256, objects_sha256, hash: rcHash(prev, body_sha256, objects_sha256) },
  };
}

// The record's own seal holds: the right schema, a body that hashes to `body_sha256`, and a hash over its parts.
function sealHolds(record: RunLedgerRecord): boolean {
  const rc = record.rc;
  if (rc === undefined) return record.schema === undefined;
  if (record.schema !== RC_SCHEMA || rc.v !== RC_VERSION) return false;
  if (rc.body_sha256 !== bodySha256(record)) return false;
  return rc.hash === rcHash(rc.prev, rc.body_sha256, rc.objects_sha256);
}

// Walks one profile's records oldest to newest and names the first break. Records without `rc` are the old chain:
// `chain_hash` covers them and verifyChain checks it. Here they matter only as the place a hand-over starts from.
export function verifyRc(records: readonly RunLedgerRecord[], options: VerifyRcOptions = {}): RcVerdict {
  let prev: RunLedgerRecord | undefined;
  let sealed = 0;
  for (const record of records) {
    const fail = (reason: RcBreak): RcVerdict => ({ ok: false, run_id: record.run_id, reason });
    if (prev !== undefined && (record.run_id <= prev.run_id || record.profile !== prev.profile)) return fail("order");
    if (!sealHolds(record)) return fail("body");
    const rc = record.rc;
    if (rc === undefined) {
      if (prev?.rc !== undefined) return fail("handover");
      prev = record;
      continue;
    }
    const listed = options.objects?.get(record.run_id);
    if (listed !== undefined && sha256Hex(listed) !== rc.objects_sha256) return fail("objects");
    const handover = handoverPrev(record.prev_chain_hash);
    if (prev === undefined) {
      // The first record given. Without its predecessor only a hand-over can be checked; a window that starts
      // mid-chain has a `prev` this walk cannot see.
      if (options.expect_genesis === true && !(rc.prev === handover && isGenesis(record.prev_chain_hash))) {
        return fail("handover");
      }
    } else if (prev.rc === undefined) {
      if (rc.prev !== handover || record.prev_chain_hash !== prev.chain_hash) return fail("handover");
    } else if (rc.prev !== prev.rc.hash) {
      return fail("link");
    }
    sealed += 1;
    prev = record;
  }
  return { ok: true, length: records.length, sealed };
}

function isGenesis(hash: Sha256Hex): boolean {
  return /^0{64}$/.test(hash);
}
