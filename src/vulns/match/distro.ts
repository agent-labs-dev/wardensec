// Distro first.

import { isOsEcosystem, normaliseName, type PurlIdentity } from "../purl.js";
import { versionsFor } from "../versions/index.js";
import type { Basis } from "./confidence.js";
import { underDistroPath } from "./distro-paths.js";
import { builtForExtended, type FeedDistro, feedDistroOf } from "./distro-release.js";
import type { Component, Ctx, Hit, PackageComponent } from "./index.js";
import { evaluateAll, type FeedRecord, matchKey, type Order, type Verdict } from "./osv.js";
import { feedNameOf } from "./source-names.js";

// purl name encoding, the feed builder's (infra/vendor/feed/sources/osv.ts `encode`): what the purl grammar takes
// stays, every other UTF-8 byte is %XX in upper-case hex.
function keep(b: number): boolean {
  return (
    (b >= 0x30 && b <= 0x39) ||
    (b >= 0x41 && b <= 0x5a) ||
    (b >= 0x61 && b <= 0x7a) ||
    b === 0x2e ||
    b === 0x5f ||
    b === 0x7e ||
    b === 0x2b ||
    b === 0x2d
  );
}
const HEX = "0123456789ABCDEF";
export function encodePart(s: string): string {
  let out = "";
  for (const b of Buffer.from(s, "utf8")) {
    out += keep(b) ? String.fromCharCode(b) : `%${HEX[b >> 4]}${HEX[b & 15]}`;
  }
  return out;
}

function splitAll(s: string, sep: string): string[] | null {
  const parts = s.split(sep);
  return parts.some((p) => p.length === 0) ? null : parts;
}

/** The feed identity of a package, or null where the feed has none (a Windows program, an OS package with no distro). */
export function packageIdentity(p: Pick<PurlIdentity, "ecosystem" | "distro" | "name">): string | null {
  let path: string[] | null;
  switch (p.ecosystem) {
    case "windows":
      return null;
    case "deb":
    case "rpm":
    case "apk": {
      if (p.distro === undefined) return null;
      const { ns, release } = feedDistroOf(p.distro);
      // The feed names Debian, Ubuntu and Alpine packages by source, and rpm packages as they install.
      const name = p.ecosystem === "rpm" ? p.name : feedNameOf(release, p.name);
      // The builder's distro sources escape a plus sign (infra/vendor/feed/sources/common.ts `distroPurl`).
      const part = encodePart(name).replaceAll("+", "%2B");
      return matchKey(`purl:pkg:${p.ecosystem}/${ns}/${part}?distro=${release}`);
    }
    case "npm": {
      const slash = p.name.indexOf("/");
      path = p.name.startsWith("@") && slash > 1 ? [p.name.slice(0, slash), p.name.slice(slash + 1)] : [p.name];
      break;
    }
    case "maven":
      path = splitAll(p.name, ":");
      if (path !== null && path.length !== 2) path = null;
      break;
    case "golang":
    case "composer":
      path = splitAll(p.name, "/");
      break;
    default:
      path = [p.name];
  }
  if (path === null || path.some((x) => x.length === 0)) return null;
  return matchKey(`purl:pkg:${p.ecosystem}/${path.map(encodePart).join("/")}`);
}

/** The OS packages on a resource by normalised name: the owners a component's `file_owner` names. */
export function ownerMap(packages: readonly Component[]): Map<string, PurlIdentity> {
  const out = new Map<string, PurlIdentity>();
  for (const c of packages) {
    if (c.kind !== "package" || !isOsEcosystem(c.purl.ecosystem) || c.purl.ecosystem === "windows") continue;
    if (c.purl.distro === undefined) continue;
    const prev = out.get(c.purl.name);
    // Two OS packages of one name (two releases' lists on one resource): the lower identity, so the choice is fixed.
    const id = packageIdentity(c.purl) as string;
    if (prev === undefined || id < (packageIdentity(prev) as string)) out.set(c.purl.name, c.purl);
  }
  return out;
}

/** The owning distro package's identity for a component or binary, or null when no listed package owns it. */
export function ownerIdentity(ctx: Ctx, fileOwner: string | undefined): string | null | undefined {
  if (fileOwner === undefined) return undefined;
  const name = normaliseName("deb", fileOwner);
  const owner = name === null ? undefined : ctx.owners.get(name);
  return owner === undefined ? null : packageIdentity(owner);
}

/**
 * The basis for an upstream (ecosystem or CPE) advisory on a component: its own ecosystem's when nothing ties it to a
 * distro, `owned_upstream_only` or `distro_path_upstream_only` when something does, or null when the owning distro
 * package has published for this flaw (the owner's own match then decides, distro first).
 */
export function upstreamBasis(
  ctx: Ctx,
  owner: string | null | undefined,
  path: string | undefined,
  record: Parameters<Ctx["index"]["publishes"]>[1],
  unowned: Basis,
): Basis | null {
  if (owner !== undefined) {
    if (owner !== null && ctx.index.publishes(owner, record)) return null;
    return "owned_upstream_only";
  }
  return path !== undefined && underDistroPath(path) ? "distro_path_upstream_only" : unowned;
}

type Affects = FeedRecord["advisory"]["affects"];

/** A distro record's verdict, with the distro's own word where it gives one. */
function distroVerdict(
  order: Order,
  version: string,
  affects: Affects,
): { verdict: Verdict; status?: "not_affected" | "will_not_fix" } {
  for (const a of affects) {
    if (a.distro_status === "not_affected") return { verdict: { verdict: "affected" }, status: "not_affected" };
  }
  const v = evaluateAll(order, version, affects);
  const wontFix = affects.some((a) => a.distro_status === "will_not_fix" || a.distro_status === "ignored");
  if (wontFix) {
    const all = affects.every((a) => a.ranges.length === 0 && (a.versions ?? []).length === 0);
    if (v.verdict === "affected" || all) return { verdict: { verdict: "affected" }, status: "will_not_fix" };
  }
  return { verdict: v };
}

/** The ids an identity's records carry a fixed version for, each with its aliases. */
function fixedIds(records: readonly FeedRecord[]): Set<string> {
  const out = new Set<string>();
  for (const { advisory } of records) {
    if (!advisory.affects.some((a) => a.ranges.some((r) => r.fixed !== undefined))) continue;
    out.add(advisory.id);
    for (const x of advisory.aliases) out.add(x.id);
  }
  return out;
}

const isBottlerocketKernel = (name: string): boolean =>
  name.startsWith("bottlerocket-kernel-") || name.startsWith("kmod-");

/**
 * The records of one distro package that can be compared with it, each with the affects that still speak:
 * - Bottlerocket: only its own advisories, since the others state the version of the whole OS as the fix, and no kernel,
 *   which is not matched as a package.
 * - Red Hat: "pending" is dropped once a record of the same flaw carries the fix, since the feed keeps the older word.
 * - A rebuild: Red Hat's "not affected" is about Red Hat's own build.
 */
function* comparable(
  records: readonly FeedRecord[],
  distro: FeedDistro,
  name: string,
): Generator<{ record: FeedRecord; affects: Affects }> {
  if (distro.ns === "bottlerocket" && isBottlerocketKernel(name)) return;
  const fixed = distro.ns === "redhat" ? fixedIds(records) : null;
  for (const record of records) {
    const { advisory } = record;
    if (advisory.kind !== "vuln") continue;
    if (distro.ns === "bottlerocket" && !advisory.id.startsWith("BRSA-")) continue;
    const retired = fixed !== null && (fixed.has(advisory.id) || advisory.aliases.some((x) => fixed.has(x.id)));
    const affects = advisory.affects.filter(
      (a) => !(retired && a.distro_status === "pending") && !(distro.rebuild && a.distro_status === "not_affected"),
    );
    if (affects.length > 0) yield { record, affects };
  }
}

/** Matches a distro package against its distro's advisories: that distro's own word, or evidence where it is not. */
function matchDistroPackage(
  ctx: Ctx,
  p: PurlIdentity & { distro: string },
  order: Order,
  common: Omit<Hit, "record" | "basis" | "verdict">,
): void {
  const distro = feedDistroOf(p.distro);
  // An extended-support build carries its fix at a lower version than the main stream the feed describes.
  const otherStream = distro.extended !== undefined && builtForExtended(p.version, distro.extended);
  for (const { record, affects } of comparable(ctx.index.records(common.identity), distro, p.name)) {
    const { verdict, status } = distroVerdict(order, p.version, affects);
    if (status !== undefined && !distro.rebuild) {
      ctx.hit({ ...common, record, basis: "distro_advisory", verdict, status });
      continue;
    }
    const pending = distro.ns === "redhat" && affects.some((a) => a.distro_status === "pending");
    const own = !(distro.rebuild || otherStream || pending);
    ctx.hit({ ...common, record, basis: own ? "distro_advisory" : "owned_upstream_only", verdict, printFixed: own });
  }
}

export function matchPackage(ctx: Ctx, c: PackageComponent): void {
  const p = c.purl;
  const identity = packageIdentity(p);
  if (identity === null) return;
  const order = versionsFor(p.ecosystem);
  const installed = order.canonical(p.version);
  const common = { identity, target: "package" as const, installed, reported_by: c.reported_by, source: c.source };
  if (isOsEcosystem(p.ecosystem)) {
    if (p.distro !== undefined) matchDistroPackage(ctx, { ...p, distro: p.distro }, order, common);
    return;
  }
  const owner = ownerIdentity(ctx, p.file_owner);
  for (const record of ctx.index.records(identity)) {
    if (record.advisory.kind !== "vuln") continue;
    const verdict = evaluateAll(order, p.version, record.advisory.affects);
    if (verdict.verdict === "unaffected") continue;
    const basis = upstreamBasis(ctx, owner, c.path, record.advisory, "ecosystem_advisory");
    if (basis === null) continue;
    ctx.hit({ ...common, record, basis, verdict, printFixed: basis === "ecosystem_advisory" });
  }
}

export function packageWants(c: Component, out: Set<string>): void {
  if (c.kind === "binary") {
    out.add(`cpe:${c.cpe}`);
    return;
  }
  const id = packageIdentity(c.purl);
  if (id !== null) out.add(id);
}
