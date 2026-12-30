import { createHash } from "node:crypto";
import type { PackRef } from "../authority/kernel/packdelta.js";
import type { PackOffer, PackUpdatesRead } from "../console/pages/rules-updates.js";
import { verifyStocked } from "../gate/release-load.js";
import { RULEPACK_FILE } from "../release/files.js";
import {
  extendStoredRun,
  type IndexFile,
  type IndexRulePack,
  packAdoptable,
  packStanding,
  type VerifiedIndex,
} from "../release/index.js";
import type { RootState } from "../release/root.js";
import { RULEPACK_CODES, type RulePack, readRulePack } from "../release/rulepack.js";
import { parseStock, stockKey } from "../release/stock.js";
import { loadPack, type PackEvidence, type PackLoad, type PackReader } from "../rules/custom/pack-load.js";

// the vendor rule pack as a stocked release delivers it. A pack rides the release as the optional flat file
// `rulepack.json`; the release keys' signature over release.txt proves the release, never the pack.

/** The effective `rules.vendor_pack` in a fold, or null for none (a value of any other shape is none). */
export function vendorPackOf(fold: { readonly policy: Readonly<Record<string, unknown>> } | null): PackRef | null {
  const v = fold?.policy["rules.vendor_pack"] as { serial?: unknown; sha256?: unknown } | null | undefined;
  if (v == null || typeof v !== "object") return null;
  const { serial, sha256 } = v;
  if (typeof serial !== "number" || !Number.isInteger(serial) || serial < 1) return null;
  if (typeof sha256 !== "string" || !HEX64.test(sha256)) return null;
  return { serial, sha256 };
}

/** One stocked object by its key (`stock/<sha>.txt`, `sha256/<hex>`); null when absent. Throws when it cannot read. */
export type StockedObject = (key: string) => Promise<Uint8Array | null>;

/** What a verified stocked release says about vendor packs. */
export interface StockedPacks {
  /** The release's version as release.txt names it: a pack whose `min_release` is newer is never evaluated. */
  readonly release: string;
  readonly roots: RootState;
  /** The index chain stocked with the release, verified; null when the release was stocked with none. */
  readonly index: VerifiedIndex | null;
  /** The release's `rulepack.json`, hashed against its release.txt line; null when the release carries none. */
  readonly body: { readonly sha256: string; readonly bytes: Uint8Array } | null;
}

const HEX64 = /^[0-9a-f]{64}$/;
const sha256 = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");

/** An object by content address, only when it hashes to its name. */
async function byHash(get: StockedObject, hex: string): Promise<Uint8Array | null> {
  if (!HEX64.test(hex)) return null;
  const bytes = await get(`sha256/${hex}`);
  return bytes !== null && sha256(bytes) === hex ? bytes : null;
}

/**
 * The stocked release's packs, verified from `builtInRoot`. Null when the release does not verify, its stock manifest
 * does not read, or a stocked index does not verify under the release's roots: no pack is ever taken on less.
 */
export async function readStockedPacks(i: {
  readonly release_sha256: string;
  readonly builtInRoot: Uint8Array;
  readonly get: StockedObject;
  readonly allowTestRoots?: boolean;
}): Promise<StockedPacks | null> {
  const v = await verifyStocked({ get: i.get }, i.release_sha256, i.builtInRoot, i.allowTestRoots === true);
  if (!v.ok) return null;
  const stockBytes = await i.get(stockKey(i.release_sha256));
  const stock = stockBytes === null ? null : parseStock(stockBytes);
  if (stock === null) return null;
  let index: VerifiedIndex | null = null;
  if (stock.indexes.size > 0) {
    const sigs: Uint8Array[] = [];
    for (const h of stock.sigs["index.txt"]) {
      const b = await byHash(i.get, h);
      if (b === null) return null;
      sigs.push(b);
    }
    const files: IndexFile[] = [];
    for (const serial of [...stock.indexes.keys()].sort((a, b) => a - b)) {
      const b = await byHash(i.get, stock.indexes.get(serial) as string);
      if (b === null) return null;
      files.push({ bytes: b, sigs });
    }
    // No clock: the newest index stocked with the release is judged by its signatures, not its freshness. An older one
    // is held by the hash the next names, as the gate holds it.
    const r = extendStoredRun(null, files, v.roots, null);
    if (!r.ok) return null;
    index = r.index;
  }
  let body: StockedPacks["body"] = null;
  const line = v.release.text.files.find((f) => f.name === RULEPACK_FILE);
  if (line !== undefined) {
    const bytes = await byHash(i.get, line.sha256);
    if (bytes !== null && bytes.length === line.bytes) body = { sha256: line.sha256, bytes };
  }
  return { release: v.release.text.release, roots: v.roots, index, body };
}

function lineOf(index: VerifiedIndex, entry: IndexRulePack) {
  return { serial: entry.serial, sha256: entry.sha256, issued: entry.issued, standing: packStanding(index, entry) };
}

/** What loadPack is handed: the effective pack, the verified index's line for its serial, and the matching bytes. */
/** A pack body by its sha256 from elsewhere than the stocked release (the trust facts' manifests); null: none. */
export type PackBodies = (sha256: string) => Uint8Array | null | undefined;

/** What loadPack is handed: the effective pack, the verified index's line for its serial, and the matching bytes. */
export function packEvidence(s: StockedPacks | null, effective: PackRef | null, bodies?: PackBodies): PackEvidence {
  const entry = effective === null ? undefined : s?.index?.rulepacks.find((p) => p.serial === effective.serial);
  const line = entry === undefined || s?.index == null ? null : lineOf(s.index, entry);
  if (effective === null || line === null) return { effective, line, bytes: null };
  if (s?.body != null && s.body.sha256 === line.sha256) return { effective, line, bytes: s.body.bytes };
  const held = bodies?.(line.sha256) ?? null;
  return { effective, line, bytes: held !== null && sha256(held) === line.sha256 ? held : null };
}

/** The strict reader (release/rulepack.ts) in the shape the rules layer takes. */
export const readPackBytes: PackReader = (bytes, line, release) => {
  const r = readRulePack(bytes, line, release);
  return r.ok ? { ok: true, pack: r.pack } : { ok: false, code: r.code };
};

/** Every word a refused pack is named by: the loader's own and the strict reader's. */
// PACK_UNREAD: the adopted release's stocked packs could not be read or did not verify, so nothing says whether the
// index signs the pack (never reported as unsigned).
export const PACK_REFUSALS = [
  "PACK_UNREAD",
  "PACK_UNSIGNED",
  "PACK_LINE_MISMATCH",
  "PACK_NOT_STOCKED",
  ...RULEPACK_CODES,
] as const;
export type PackRefusal = (typeof PACK_REFUSALS)[number] | "PACK_REFUSED";

/** A refusal code as a closed word; one this list does not know is `PACK_REFUSED`, never the text itself. */
export function packRefusal(code: string): PackRefusal {
  return (PACK_REFUSALS as readonly string[]).includes(code) ? (code as PackRefusal) : "PACK_REFUSED";
}

/** The effective pack loaded from a stocked release: none, refused with a closed code, or loaded. */
export function loadVendorPack(s: StockedPacks | null, effective: PackRef | null, bodies?: PackBodies): PackLoad {
  return loadPack(packEvidence(s, effective, bodies), s?.release ?? "", readPackBytes);
}

/** A pack's bytes by sha256, from what was read: the stocked release's pack when it is that pack. */
export function packBody(s: StockedPacks | null, sha: string): Uint8Array | null {
  return s?.body != null && s.body.sha256 === sha ? s.body.bytes : null;
}

/**
 * Rules › Updates from a stocked release: every pack the verified index lists, with the bytes the release carries for
 * it (only one release file, so at most one pack has bytes), its publication delay, and no back-test (none has run).
 */
export function packUpdatesOf(s: StockedPacks, adopted: PackRef | null, now_ms: number): PackUpdatesRead {
  const index = s.index;
  const offers: PackOffer[] = (index?.rulepacks ?? []).map((entry) => {
    const l = lineOf(index as VerifiedIndex, entry);
    const at = packAdoptable(index as VerifiedIndex, entry, s.roots, now_ms);
    return {
      line: { serial: l.serial, sha256: l.sha256, issued: l.issued },
      standing: l.standing,
      bytes: packBody(s, entry.sha256),
      adoptable_at_ms: at.ok ? null : at.at,
      backtest: null,
    };
  });
  return {
    release: s.release,
    adopted,
    adopted_bytes: adopted === null ? null : packBody(s, adopted.sha256),
    offers,
  };
}

/** The pack the stocked release carries, read strictly against its own line, or null: for the Rules page's list. */
export function stockedPackRead(s: StockedPacks): { readonly pack: RulePack; readonly line: IndexRulePack } | null {
  const entry = s.index?.rulepacks.find((p) => p.sha256 === s.body?.sha256);
  if (entry === undefined || s.body === null) return null;
  const r = readRulePack(s.body.bytes, entry, s.release);
  return r.ok ? { pack: r.pack, line: entry } : null;
}
