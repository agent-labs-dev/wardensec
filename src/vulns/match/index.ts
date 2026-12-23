// The matcher (to 4.6, 4.8). Package names, versions and paths are untrusted: they are compared by byte equality after
// the fixed normalisation, parsed by the comparators within their caps, and never become a label, a log line or a
// query.

import { canonicalJson } from "../../normalise/canonical.js";
import type { DeclaredVersion } from "../images.js";
import type { PackageSource, PlatformRaw, Reporter } from "../inventory.js";
import type { PurlIdentity } from "../purl.js";
import { type Basis, CONFIDENCE_OF, type MatchStatus, type Target, type UnknownReason } from "./confidence.js";
import { matchBinary, matchCpePlatform } from "./cpe.js";
import { matchPackage, ownerMap, packageWants } from "./distro.js";
import { engineWants, k8sWants, matchDeclared, matchEngine, matchK8s } from "./engines.js";
import { kernelWants, matchKernel } from "./kernel.js";
import { matchMalicious } from "./malicious.js";
import type { FeedIndex, FeedRecord, Verdict } from "./osv.js";
import type { VulnMatch } from "./shape.js";

export * from "./confidence.js";
export { type Citation, evaluate, FeedIndex, type FeedRecord, indexFeed, matchKey, type Order } from "./osv.js";

// ---------------------------------------------------------------------------------------------------------- input

/** A package from a package list, an SBOM or a scanner, with what an SBOM adds: install path and artefact hash. */
export interface PackageComponent {
  kind: "package";
  purl: PurlIdentity;
  path?: string;
  /** "sha256:<hex>": the component artefact's hash, from an SBOM export or Inspector. */
  hash?: string;
  source: PackageSource;
  reported_by: Reporter;
}

/** A binary an SBOM names by CPE product ("vendor:product"), with its owning distro package where the SBOM says. */
export interface BinaryComponent {
  kind: "binary";
  cpe: string;
  version: string;
  path?: string;
  file_owner?: string;
  source: PackageSource;
  reported_by: Reporter;
}

export type Component = PackageComponent | BinaryComponent;

/** One running resource's inventory: its package list, its platform rows and any declared image versions. */
export interface ResourceInventory {
  resource: string;
  digest?: string;
  /** The inventory receipt the rows stand on (the package list's content hash, contentHash). */
  receipt: string;
  packages: readonly Component[];
  platforms: readonly PlatformRaw[];
  declared?: readonly DeclaredVersion[];
}

// --------------------------------------------------------------------------------------------------------- output

export { VulnMatch } from "./shape.js";

// ------------------------------------------------------------------------------------------------------- the run

/** What a door hands back for one record: the verdict decides the status, the basis decides the confidence. */
export interface Hit {
  record: FeedRecord;
  identity: string;
  target: Target;
  basis: Basis;
  verdict: Verdict;
  status?: Exclude<MatchStatus, "could_not_tell">;
  installed?: string | null;
  /** False where an upstream fix must not be presented as fixing a distribution build. */
  printFixed?: boolean;
  reported_by: VulnMatch["reported_by"];
  source: VulnMatch["source"];
}

export interface Ctx {
  index: FeedIndex;
  res: ResourceInventory;
  owners: ReadonlyMap<string, PurlIdentity>;
  hit(h: Hit): void;
}

function toMatch(res: ResourceInventory, h: Hit): VulnMatch | null {
  if (h.verdict.verdict === "unaffected") return null;
  const unknown: UnknownReason | undefined = h.verdict.verdict === "unknown" ? h.verdict.reason : undefined;
  const status: MatchStatus = unknown !== undefined ? "could_not_tell" : (h.status ?? "affected");
  const fixed = h.verdict.verdict === "affected" && h.printFixed !== false ? h.verdict.fixed : undefined;
  return {
    kind: "vuln.match",
    resource: res.resource,
    ...(res.digest === undefined ? {} : { digest: res.digest }),
    advisory: h.record.advisory.id,
    identity: h.identity,
    target: h.target,
    status,
    ...(unknown === undefined ? {} : { reason: unknown }),
    confidence: CONFIDENCE_OF[h.basis],
    basis: h.basis,
    reported_by: h.reported_by,
    source: h.source,
    ...(h.installed === undefined || h.installed === null ? {} : { installed: h.installed }),
    ...(fixed === undefined ? {} : { fixed }),
    citations: [{ file_sha256: h.record.cite.file_sha256, index: h.record.cite.index }],
    receipt: res.receipt,
  };
}

/** One resource's matches, unsorted. */
export function matchResource(res: ResourceInventory, index: FeedIndex, out: (m: VulnMatch) => void): void {
  const ctx: Ctx = {
    index,
    res,
    owners: ownerMap(res.packages),
    hit(h) {
      const m = toMatch(res, h);
      if (m !== null) out(m);
    },
  };
  for (const c of res.packages) {
    if (c.kind === "package") {
      matchPackage(ctx, c);
      matchMalicious(ctx, c);
    } else matchBinary(ctx, c);
  }
  for (const p of res.platforms) {
    switch (p.identity_class) {
      case "distro_kernel":
        matchKernel(ctx, p);
        break;
      case "aws_engine":
        matchEngine(ctx, p);
        break;
      case "k8s":
        matchK8s(ctx, p);
        break;
      case "cpe":
        matchCpePlatform(ctx, p);
        break;
      // `os` and `ami` are lifecycle identities, not matched here.
    }
  }
  // A declared image version only where nothing better is known for that digest.
  if (res.packages.length === 0) for (const d of res.declared ?? []) matchDeclared(ctx, d);
}

/** Every resource's matches, deduplicated and sorted by canonical bytes. */
export function matchAll(inventory: Iterable<ResourceInventory>, index: FeedIndex): VulnMatch[] {
  const keyed = new Map<string, VulnMatch>();
  for (const res of inventory) {
    matchResource(res, index, (m) => {
      const k = canonicalJson(m as unknown as Parameters<typeof canonicalJson>[0]);
      if (!keyed.has(k)) keyed.set(k, m);
    });
  }
  return [...keyed.keys()].sort().map((k) => keyed.get(k) as VulnMatch);
}

/** The matches as NDJSON in their sorted order: the bytes the determinism property compares. */
export function matchesBytes(matches: readonly VulnMatch[]): string {
  let s = "";
  for (const m of matches) s += `${canonicalJson(m as unknown as Parameters<typeof canonicalJson>[0])}\n`;
  return s;
}

/** The feed identities the store must keep for this inventory (its `inventory` input), the side doors included. */
export function wantedIdentities(inventory: Iterable<ResourceInventory>): Set<string> {
  const out = new Set<string>();
  for (const res of inventory) {
    for (const c of res.packages) packageWants(c, out);
    for (const p of res.platforms) {
      if (p.identity_class === "distro_kernel") kernelWants(p, out);
      else if (p.identity_class === "aws_engine") engineWants(p, out);
      else if (p.identity_class === "k8s") k8sWants(p, out);
      else if (p.identity_class === "cpe") out.add(`cpe:${p.name}`);
    }
    if (res.packages.length === 0) for (const d of res.declared ?? []) out.add(`cpe:${d.cpe}`);
  }
  return out;
}
