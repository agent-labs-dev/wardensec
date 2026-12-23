// CPE products: a runtime or server no distro package owns, matched by `vendor:product` against NVD's ranges with the
// CPE comparator (src/vulns/versions/cpe.ts).

import type { PlatformRaw } from "../inventory.js";
import { cpeVersion } from "../versions/cpe.js";
import { ownerIdentity, upstreamBasis } from "./distro.js";
import type { BinaryComponent, Ctx } from "./index.js";
import { evaluateAll, type Order } from "./osv.js";

export const CPE_ORDER: Order = {
  canonical(s) {
    const p = cpeVersion.parse(s);
    return p === null ? null : cpeVersion.print(p);
  },
  compare: (a, b) => cpeVersion.compare(a, b),
};

// The leading numeric parts of a version ("7.1" from "7.1", "16" from "16.4" is two parts).
function numericParts(s: string): string[] {
  const out: string[] = [];
  let cur = "";
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0x30 && c <= 0x39) cur += s[i];
    else if (c === 0x2e && cur !== "") {
      out.push(cur);
      cur = "";
    } else break;
  }
  if (cur !== "") out.push(cur);
  return out;
}

/**
 * Too coarse: the installed version names fewer parts than the bound and agrees with it on every part it names, so
 * "7.1" cannot say whether it is below "7.1.4" (a major.minor engine or runtime cannot decide a patch-level range).
 */
export function tooCoarse(installed: string, bound: string): boolean {
  const a = numericParts(installed);
  const b = numericParts(bound);
  if (a.length === 0 || a.length >= b.length) return false;
  for (let i = 0; i < a.length; i++) if (Number(a[i]) !== Number(b[i])) return false;
  return true;
}

/** An order that answers "unknown" where the installed version is too coarse for the bound. */
export function coarseAware(base: Order): Order {
  return {
    canonical: base.canonical,
    compare: (a, b) => (tooCoarse(a, b) ? "unknown" : base.compare(a, b)),
    coarse: tooCoarse,
  };
}

export const ENGINE_ORDER = coarseAware(CPE_ORDER);

export function matchBinary(ctx: Ctx, b: BinaryComponent): void {
  const identity = `cpe:${b.cpe}`;
  const owner = ownerIdentity(ctx, b.file_owner);
  const installed = CPE_ORDER.canonical(b.version);
  for (const record of ctx.index.records(identity)) {
    if (record.advisory.kind !== "vuln") continue;
    const verdict = evaluateAll(CPE_ORDER, b.version, record.advisory.affects);
    if (verdict.verdict === "unaffected") continue;
    const basis = upstreamBasis(ctx, owner, b.path, record.advisory, "cpe_unowned");
    if (basis === null) continue;
    ctx.hit({
      record,
      identity,
      target: "binary",
      basis,
      verdict,
      installed,
      printFixed: basis === "cpe_unowned",
      reported_by: b.reported_by,
      source: b.source,
    });
  }
}

/** A platform row named by CPE product (a Bottlerocket variant's container runtime as its advisories name it). */
export function matchCpePlatform(ctx: Ctx, p: PlatformRaw): void {
  const version = p.version ?? p.version_reported;
  if (version === undefined) return;
  const identity = `cpe:${p.name}`;
  for (const record of ctx.index.records(identity)) {
    if (record.advisory.kind !== "vuln") continue;
    ctx.hit({
      record,
      identity,
      target: "binary",
      basis: "cpe_unowned",
      verdict: evaluateAll(ENGINE_ORDER, version, record.advisory.affects),
      installed: CPE_ORDER.canonical(version),
      reported_by: p.reported_by,
      source: "platform",
    });
  }
}
