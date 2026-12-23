// The class of moving from one vendor rule pack to another.
//
// Adopting a pack is a `policy.change` on `rules.vendor_pack = {serial, sha256}`. The value names the pack by hash;
// the kernel cannot read WDC1, but it can compare two packs rule by rule. The folder supplies the pack bodies by the
// sha256 of their exact bytes (as it supplies `params.json` for `install.params`, DI 3.9.6), and this file is a pure
// function over them:
//
//   - only additions, or a severity raised, is loud: detection can only grow;
//   - any retirement, any rule changed in anything but its severity, a severity lowered, or a move to an older
//     serial is quiet: something a keeper relied on may stop posting.
//
// A pack that does not verify, does not parse, names a serial other than the value's, repeats a rule id, or names a
// rule outside the `P-nnn` alphabet (so never a vendor code rule, a self code or `rules.status`) is unknown, and the
// change is refused: the kernel never classes a change it cannot see.
//
// This file imports only sibling kernel files.

import { canon } from "./canon.js";
import { sha256, utf8Strict } from "./intrinsics.js";
import { type Json, parseStrict } from "./strictjson.js";

/** The severities a pack rule may carry, quietest first. Vendor pack rules may be critical; customer rules may not. */
export const PACK_SEVERITIES = Object.freeze(["info", "low", "medium", "high", "critical"] as const);
export type PackSeverity = (typeof PACK_SEVERITIES)[number];

/** At most this many rules in one pack. */
export const MAX_PACK_RULES = 200;
/** A pack body larger than this is not read. */
export const MAX_PACK_BYTES = 1_048_576;

const PACK_RULE_ID = /^P-[0-9]{3}$/;
const HEX64 = /^[0-9a-f]{64}$/;

/** What the kernel reads of one pack rule: its id, its severity, and everything else as one canonical text. */
export interface PackRuleFacts {
  readonly id: string;
  readonly severity: PackSeverity;
  /** The canonical text of the rule without its severity: equal texts are the same predicate, title and tests. */
  readonly rest: string;
}

export interface PackFacts {
  readonly serial: number;
  readonly rules: ReadonlyMap<string, PackRuleFacts>;
}

/** The pack nothing has been adopted over: serial 0, no rules. */
export const EMPTY_PACK: PackFacts = Object.freeze({ serial: 0, rules: new Map<string, PackRuleFacts>() });

/** What `rules.vendor_pack` holds. */
export interface PackRef {
  readonly serial: number;
  readonly sha256: string;
}

/** The bodies the folder supplies, by the sha256 of their bytes; null when it has none. */
export type BodySupply = (sha256: string) => Uint8Array | null;

function hex(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out;
}

function isObject(v: unknown): v is Readonly<Record<string, Json>> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/**
 * Reads a pack body named by `ref`, or null: the bytes must hash to `ref.sha256`, parse as strict JSON, be a
 * `wardensec.rulepack.v1` with `ref.serial`, and hold at most 200 rules with distinct `P-nnn` ids and known
 * severities.
 */
export function readPack(ref: PackRef, bytes: Uint8Array | null): PackFacts | null {
  if (bytes === null || bytes.length > MAX_PACK_BYTES || !HEX64.test(ref.sha256)) return null;
  if (hex(sha256(bytes)) !== ref.sha256) return null;
  let text: string;
  try {
    text = utf8Strict(bytes);
  } catch {
    return null;
  }
  const parsed = parseStrict(text);
  if (!parsed.ok) return null;
  const doc = parsed.value;
  if (!isObject(doc) || doc.v !== 1 || doc.ctx !== "wardensec.rulepack.v1" || doc.serial !== ref.serial) return null;
  const list = doc.rules;
  if (!Array.isArray(list) || list.length > MAX_PACK_RULES) return null;
  const rules = new Map<string, PackRuleFacts>();
  for (const r of list) {
    if (!isObject(r)) return null;
    const id = r.id;
    const severity = r.severity;
    if (typeof id !== "string" || !PACK_RULE_ID.test(id) || rules.has(id)) return null;
    if (typeof severity !== "string" || !(PACK_SEVERITIES as readonly string[]).includes(severity)) return null;
    const rest: Record<string, Json> = {};
    for (const [k, v] of Object.entries(r)) if (k !== "severity") rest[k] = v;
    rules.set(id, Object.freeze({ id, severity: severity as PackSeverity, rest: canon(rest) }));
  }
  return Object.freeze({ serial: ref.serial, rules });
}

/** What changes between two packs, rule by rule. */
export interface PackDelta {
  readonly added: readonly string[];
  readonly retired: readonly string[];
  readonly changed: readonly string[];
  readonly raised: readonly string[];
  readonly lowered: readonly string[];
  readonly older: boolean;
}

/** The rule-by-rule difference from `before` to `after`. Pure: the same two packs give the same delta. */
export function packDelta(before: PackFacts, after: PackFacts): PackDelta {
  const added: string[] = [];
  const retired: string[] = [];
  const changed: string[] = [];
  const raised: string[] = [];
  const lowered: string[] = [];
  for (const [id, a] of after.rules) {
    const b = before.rules.get(id);
    if (b === undefined) {
      added.push(id);
      continue;
    }
    if (a.rest !== b.rest) changed.push(id);
    const d = PACK_SEVERITIES.indexOf(a.severity) - PACK_SEVERITIES.indexOf(b.severity);
    if (d > 0) raised.push(id);
    if (d < 0) lowered.push(id);
  }
  for (const id of before.rules.keys()) if (!after.rules.has(id)) retired.push(id);
  const sorted = (xs: string[]) => Object.freeze(xs.sort());
  return Object.freeze({
    added: sorted(added),
    retired: sorted(retired),
    changed: sorted(changed),
    raised: sorted(raised),
    lowered: sorted(lowered),
    older: after.serial < before.serial,
  });
}

/** Loud when detection can only grow; quiet when anything may stop posting. */
export function packDeltaClass(d: PackDelta): "loud" | "quiet" {
  return d.retired.length > 0 || d.changed.length > 0 || d.lowered.length > 0 || d.older ? "quiet" : "loud";
}
