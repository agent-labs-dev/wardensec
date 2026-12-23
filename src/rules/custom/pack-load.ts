import type { PackRef } from "../../authority/kernel/packdelta.js";
import type { Sev } from "../../model/primitives.js";
import type { CustomEntry, CustomFinding } from "./engine.js";
import type { PackRule } from "./types.js";

// What the scanner runs from a vendor rule pack. A pack is evaluated only when all of this holds, and never
// otherwise:

/** What the index line says about the pack the bytes must be (release/rulepack.ts `PackLine`). */
export interface PackLine {
  readonly serial: number;
  readonly sha256: string;
  readonly issued: string;
}

/** Where the verified index stands on a pack: carried, taken back while pending, or revoked. */
export type LineStanding = "listed" | "withdrawn" | "revoked";

/** The pack as the loader needs it: its rules. The release layer's strict reader gives more. */
export interface LoadedPackBody {
  readonly rules: readonly PackRule[];
}

/**
 * The strict reader of a pack's bytes against its index line and the running release (release/rulepack.ts
 * `readRulePack`).
 */
export type PackReader = (
  bytes: Uint8Array,
  line: PackLine,
  release: string,
) => { readonly ok: true; readonly pack: LoadedPackBody } | { readonly ok: false; readonly code: string };

/** Where the index stands on the pack the policy names. `absent`: no line for that serial. */
export interface PackEvidence {
  /** `rules.vendor_pack` as the fold holds it, or null for none. */
  readonly effective: PackRef | null;
  /** The verified index's line for `effective.serial`, with its standing; null when the index carries none. */
  readonly line: (PackLine & { readonly standing: LineStanding }) | null;
  /** The stocked pack bytes, or null when the gate has not stocked them. */
  readonly bytes: Uint8Array | null;
}

export type PackLoadCode = string;

export type PackLoad =
  | { readonly kind: "none" }
  | { readonly kind: "refused"; readonly code: PackLoadCode }
  | {
      readonly kind: "loaded";
      readonly pack: LoadedPackBody;
      readonly sha256: string;
      /** The index took the pack back (withdrawn or revoked); it runs on until a signed change is effective. */
      readonly withdrawn: boolean;
      readonly entries: readonly CustomEntry[];
    };

/** The entries the rules step evaluates for a pack, in the pack's order, one per rule. */
export function packEntries(pack: LoadedPackBody, sha256: string): CustomEntry[] {
  return pack.rules.map((r) => ({ body: r, provenance: "pack", enabled_by: sha256, severity: r.severity as Sev }));
}

export function loadPack(ev: PackEvidence, release: string, read: PackReader): PackLoad {
  if (ev.effective === null) return { kind: "none" };
  const line = ev.line;
  if (line === null) return { kind: "refused", code: "PACK_UNSIGNED" };
  if (line.serial !== ev.effective.serial || line.sha256 !== ev.effective.sha256) {
    return { kind: "refused", code: "PACK_LINE_MISMATCH" };
  }
  if (ev.bytes === null) return { kind: "refused", code: "PACK_NOT_STOCKED" };
  const got = read(ev.bytes, line, release);
  if (!got.ok) return { kind: "refused", code: got.code };
  return {
    kind: "loaded",
    pack: got.pack,
    sha256: line.sha256,
    withdrawn: line.standing !== "listed",
    entries: packEntries(got.pack, line.sha256),
  };
}

/** A pack rule that graduated into code runs in both places until a pack that retires it is adopted. */
export function foldByFingerprint(
  code: Iterable<string>,
  pack: readonly CustomFinding[],
): { readonly kept: readonly CustomFinding[]; readonly folded: number } {
  const have = new Set(code);
  const kept = pack.filter((f) => !have.has(f.fingerprint));
  return { kept, folded: pack.length - kept.length };
}
