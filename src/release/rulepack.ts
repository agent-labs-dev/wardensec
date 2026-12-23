import { createHash } from "node:crypto";
import { z } from "zod";
import { canon } from "../authority/kernel/canon.js";
import { MAX_PACK_BYTES, MAX_PACK_RULES } from "../authority/kernel/packdelta.js";
import { AttckId } from "../model/finding.js";
import { PackRule } from "../rules/custom/types.js";
import { SEMVER } from "./text.js";

// The signed rule pack: data, not code.

export const RULEPACK_CTX = "wardensec.rulepack.v1" as const;
export const RULEPACK_MAX_RULES = MAX_PACK_RULES;
export const RULEPACK_MAX_CHANGES = 400;

const HEX64 = /^[0-9a-f]{64}$/;
const ISO_SECONDS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const PackRuleId = z.string().regex(/^P-[0-9]{3}$/);
const Words = z
  .string()
  .min(1)
  .max(280)
  .regex(/^[\x20-\x7e]+$/);

export const PACK_CHANGE_KINDS = ["added", "changed", "retired"] as const;

export const PackChange = z.strictObject({
  id: PackRuleId,
  change: z.enum(PACK_CHANGE_KINDS),
  words: Words,
  why: Words,
  techniques: z.array(AttckId).max(8),
});
export type PackChange = z.infer<typeof PackChange>;

export const RulePack = z.strictObject({
  v: z.literal(1),
  ctx: z.literal(RULEPACK_CTX),
  serial: z.number().int().min(1).max(1_000_000),
  issued: z.string().regex(ISO_SECONDS),
  min_release: z.string().regex(SEMVER),
  fields_sha256: z.string().regex(HEX64),
  rules: z.array(PackRule).max(RULEPACK_MAX_RULES),
  changes: z.array(PackChange).max(RULEPACK_MAX_CHANGES),
});
export type RulePack = z.infer<typeof RulePack>;

/** The pack's exact bytes: its canonical text. The hash on the index line is the hash of these bytes. */
export function rulePackBytes(pack: RulePack): Uint8Array {
  return new TextEncoder().encode(canon(pack));
}

export function rulePackSha256(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

/** The line the index carries for a pack. */
export function rulePackLine(pack: RulePack, bytes: Uint8Array = rulePackBytes(pack)): string {
  return `rulepack ${pack.serial} ${rulePackSha256(bytes)} ${pack.issued}`;
}

export const RULEPACK_CODES = [
  "RULEPACK_SIZE",
  "RULEPACK_HASH",
  "RULEPACK_FORMAT",
  "RULEPACK_NOT_CANONICAL",
  "RULEPACK_SERIAL",
  "RULEPACK_ISSUED",
  "RULEPACK_DUPLICATE",
  "RULEPACK_CHANGES",
  "RULEPACK_TOO_NEW",
] as const;
export type RulePackCode = (typeof RULEPACK_CODES)[number];

export type PackRead =
  | { readonly ok: true; readonly pack: RulePack }
  | { readonly ok: false; readonly code: RulePackCode };

/** Where the verified index stands on a pack: carried, taken back while pending, or revoked. */
export type LineStanding = "listed" | "withdrawn" | "revoked";

/** What the index line says about the pack the bytes must be. */
export interface PackLine {
  readonly serial: number;
  readonly sha256: string;
  readonly issued: string;
}

/** Compares the numeric triples of two versions; a pre-release is below its release. */
export function compareRelease(a: string, b: string): number {
  const parts = (v: string): [number[], boolean] => {
    const m = /^v?(\d+)\.(\d+)\.(\d+)(-.+)?$/.exec(v);
    return m === null ? [[Number.NaN, 0, 0], false] : [[Number(m[1]), Number(m[2]), Number(m[3])], m[4] !== undefined];
  };
  const [x, xp] = parts(a);
  const [y, yp] = parts(b);
  for (let i = 0; i < 3; i += 1) {
    const d = (x[i] as number) - (y[i] as number);
    if (d !== 0) return d;
  }
  return xp === yp ? 0 : xp ? -1 : 1;
}

/** A pack's bytes read against the index line that names it and the release that would run it. */
export function readRulePack(bytes: Uint8Array, line: PackLine, release: string): PackRead {
  if (bytes.length > MAX_PACK_BYTES) return { ok: false, code: "RULEPACK_SIZE" };
  if (rulePackSha256(bytes) !== line.sha256) return { ok: false, code: "RULEPACK_HASH" };
  let doc: unknown;
  try {
    doc = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    return { ok: false, code: "RULEPACK_FORMAT" };
  }
  const parsed = RulePack.safeParse(doc);
  if (!parsed.success) return { ok: false, code: "RULEPACK_FORMAT" };
  const pack = parsed.data;
  let again: Uint8Array;
  try {
    again = rulePackBytes(pack);
  } catch {
    return { ok: false, code: "RULEPACK_FORMAT" };
  }
  if (rulePackSha256(again) !== line.sha256) return { ok: false, code: "RULEPACK_NOT_CANONICAL" };
  if (pack.serial !== line.serial) return { ok: false, code: "RULEPACK_SERIAL" };
  if (pack.issued !== line.issued) return { ok: false, code: "RULEPACK_ISSUED" };
  const ids = new Set<string>();
  for (const r of pack.rules) {
    if (ids.has(r.id)) return { ok: false, code: "RULEPACK_DUPLICATE" };
    ids.add(r.id);
  }
  for (const c of pack.changes) {
    if (c.change !== "retired" && !ids.has(c.id)) return { ok: false, code: "RULEPACK_CHANGES" };
    if (c.change === "retired" && ids.has(c.id)) return { ok: false, code: "RULEPACK_CHANGES" };
  }
  if (compareRelease(pack.min_release, release) > 0) return { ok: false, code: "RULEPACK_TOO_NEW" };
  return { ok: true, pack };
}
