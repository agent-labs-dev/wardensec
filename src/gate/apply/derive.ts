import { createHash } from "node:crypto";
import { type DerivedManifest, deltaLines, readDerived } from "../../authority/kernel/kinds/release-adopt.js";
import { type Derivation, type DeriveInput, deriveRelease, wideningOf } from "../../release/derive/index.js";
import type { ReleaseStore } from "../release-load.js";
import type { DerivedDelta } from "./consent.js";
import type { GateIssue } from "./params.js";

// Gate-side delta derivation. The gate computes both deltas with its
// own code (src/release/derive/, carried in its zip, which after genesis is always effectively adopted code): over the
// target's templates and the chart's reference render, and over the same inputs of the binding adopted release, cached
// as `gate/derived/<release_sha256>.json`. It never takes a delta from a ConfigMap, a request, the console or the
// target's word. Each disagreement between the derivation and the target's own capabilities.json,
// capabilities-defend.json or detection.json is GATE_MANIFEST_DISAGREES with both values, and makes the plan need
// effective adoption (consent's `declared_agrees`). An `unmodelled:` line counts as widening.
//
// The cache. Only the gate writes `gate/` (wardensec-base.yaml bucket policy GatePrefixByGate); every write is
// write-once. The cache is never trusted on the bucket policy alone. The adopted release's cached derivation is used
// only when the adoption signed a `derived_sha256` and the bytes hash to it and parse as the kernel's derived manifest
// for that release. With nothing signed (genesis, and every adoption until AdoptionView carries derived_sha256) the
// gate derives again every time and uses the cache never; a cached file whose bytes differ from that derivation is
// GATE_FOLD_DEGRADED. A derivation that does not hash to the signed value is refused (the gate cannot judge a delta
// against a base the keepers did not sign). The target is always derived afresh; its bytes are stored so the folders
// that cannot derive (the Defend verifier, the scanner, the console) can check an adoption's `derived_sha256` against
// them. Every write-once put that finds other bytes already there is GATE_FOLD_DEGRADED: someone wrote under `gate/`
// before the gate did.

export const DERIVED_PREFIX = "gate/derived/";

/** Where the gate keeps a release's derivation. */
export function derivedKey(release_sha256: string): string {
  return `${DERIVED_PREFIX}${release_sha256}.json`;
}

const sha256 = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");

export type AdoptedDerivation =
  | {
      readonly ok: true;
      readonly derived: DerivedManifest;
      readonly sha256: string;
      /** Read from `gate/derived/` rather than derived again. */
      readonly cached: boolean;
    }
  | { readonly ok: false; readonly refusals: readonly GateIssue[] };

/**
 * The binding adopted release's derivation. `signed` is the adoption's `derived_sha256`, or null when its record
 * carries none (genesis adopts its own release). `input` is called only when the cache cannot be used.
 */
export async function adoptedDerivation(
  store: Pick<ReleaseStore, "get" | "putIfAbsent">,
  release_sha256: string,
  signed: string | null,
  input: () => DeriveInput | Promise<DeriveInput>,
): Promise<AdoptedDerivation> {
  if (signed !== null) {
    const held = await store.get(derivedKey(release_sha256));
    if (held !== null && sha256(held) === signed) {
      const parsed = readDerived(held);
      if (parsed !== null && parsed.release_sha256 === release_sha256) {
        return { ok: true, derived: parsed, sha256: signed, cached: true };
      }
    }
  }
  const d = deriveRelease(await input());
  if (d.derived.release_sha256 !== release_sha256) {
    return {
      ok: false,
      refusals: [
        {
          code: "GATE_FOLD_DEGRADED",
          detail: `the install service derived ${d.derived.release_sha256}, not ${release_sha256}`,
        },
      ],
    };
  }
  if (signed !== null && d.sha256 !== signed) {
    return {
      ok: false,
      refusals: [
        {
          code: "GATE_MANIFEST_DISAGREES",
          detail: `adopted ${release_sha256}: the install service derives ${d.sha256}, the adoption signed ${signed}`,
        },
      ],
    };
  }
  const stored = await storeOnce(store, derivedKey(release_sha256), d.bytes);
  if (stored !== null) return { ok: false, refusals: [stored] };
  const parsed = readDerived(d.bytes);
  if (parsed === null) {
    return {
      ok: false,
      refusals: [{ code: "GATE_FOLD_DEGRADED", detail: "the install service's derivation is not well formed" }],
    };
  }
  return { ok: true, derived: parsed, sha256: d.sha256, cached: false };
}

// A write-once put of the gate's own bytes. Bytes already there that are not these are GATE_FOLD_DEGRADED: never
// silently carried on from, since a folder that cannot derive would read the planted file as the gate's.
async function storeOnce(
  store: Pick<ReleaseStore, "get" | "putIfAbsent">,
  key: string,
  bytes: Uint8Array,
): Promise<GateIssue | null> {
  if ((await store.putIfAbsent(key, bytes)) === "put") return null;
  const there = await store.get(key);
  if (there !== null && Buffer.from(there).equals(Buffer.from(bytes))) return null;
  return { code: "GATE_FOLD_DEGRADED", detail: `${key} holds bytes the install service did not derive` };
}

export type TargetDerivation =
  | { readonly ok: true; readonly derivation: Derivation }
  | { readonly ok: false; readonly refusals: readonly GateIssue[] };

/** The target's derivation, always afresh, stored write-once for the folders that cannot derive. */
export async function targetDerivation(
  store: Pick<ReleaseStore, "get" | "putIfAbsent">,
  input: DeriveInput,
): Promise<TargetDerivation> {
  const d = deriveRelease(input);
  const stored = await storeOnce(store, derivedKey(d.derived.release_sha256), d.bytes);
  return stored === null ? { ok: true, derivation: d } : { ok: false, refusals: [stored] };
}

export interface GateDelta {
  /** What consent reads (consent.ts `DerivedDelta`). */
  readonly delta: DerivedDelta;
  /** The warrant's lines, in the kernel's form (`deltaLines`), from the adopted derivation to the target's. */
  readonly capability_delta: readonly string[];
  readonly detection_delta: readonly string[];
  /** GATE_MANIFEST_DISAGREES, one per disagreement, with both values. */
  readonly disagreements: readonly GateIssue[];
  /** The target's `derived_sha256`, for the adoption body. */
  readonly derived_sha256: string;
}

/** The delta consent judges: widening when a write, dial, egress, secret or unmodelled line is added, or any
 *  detection line removed; the declared manifests agree only when the derivation found no disagreement. */
export function gateDelta(adopted: Pick<DerivedManifest, "capabilities" | "detection">, target: Derivation): GateDelta {
  const w = wideningOf(adopted, target.derived);
  return Object.freeze({
    delta: Object.freeze({
      widens: w.added.length > 0 || w.removed.length > 0,
      declared_agrees: target.derived.declared_agrees,
    }),
    capability_delta: deltaLines(adopted.capabilities, target.derived.capabilities),
    detection_delta: deltaLines(adopted.detection, target.derived.detection),
    disagreements: Object.freeze(
      target.disagreements.map((detail) => ({ code: "GATE_MANIFEST_DISAGREES" as const, detail })),
    ),
    derived_sha256: target.sha256,
  });
}
