// Malicious packages.

import type { REGISTRY_IDS } from "../../advisories/format.js";
import { type Ecosystem, isOsEcosystem } from "../purl.js";
import { versionsFor } from "../versions/index.js";
import type { Basis } from "./confidence.js";
import { packageIdentity } from "./distro.js";
import type { Ctx, PackageComponent } from "./index.js";
import { evaluateAll, type Verdict } from "./osv.js";

type Registry = (typeof REGISTRY_IDS)[number];

/** The ecosystem's own public registry: the one an OSV malicious record for that ecosystem names. */
export const ECOSYSTEM_REGISTRY: Readonly<Partial<Record<Ecosystem, Registry>>> = {
  npm: "npm",
  pypi: "pypi",
  maven: "maven",
  golang: "go",
  cargo: "crates",
  gem: "rubygems",
  nuget: "nuget",
  composer: "packagist",
};

/** The public registries' repository URLs, normalised, with and without a scheme (purl writes them bare). */
const REGISTRY_HOSTS: Readonly<Partial<Record<Registry, readonly string[]>>> = {
  npm: ["registry.npmjs.org"],
  pypi: ["pypi.org", "pypi.org/simple", "files.pythonhosted.org"],
  maven: ["repo.maven.apache.org/maven2", "repo1.maven.org/maven2"],
  go: ["proxy.golang.org"],
  crates: ["crates.io", "index.crates.io", "static.crates.io"],
  rubygems: ["rubygems.org"],
  nuget: ["api.nuget.org/v3/index.json", "api.nuget.org/v3-flatcontainer", "www.nuget.org/api/v2"],
  packagist: ["repo.packagist.org", "packagist.org"],
  hex: ["repo.hex.pm"],
};
export const REGISTRY_URLS: ReadonlyMap<string, Registry> = new Map(
  Object.entries(REGISTRY_HOSTS).flatMap(([r, hosts]) =>
    (hosts as readonly string[]).flatMap((h) => [
      [h, r as Registry] as const,
      [`https://${h}`, r as Registry] as const,
    ]),
  ),
);

function asciiLower(s: string): string {
  let out = "";
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    out += c >= 0x41 && c <= 0x5a ? String.fromCharCode(c + 0x20) : (s[i] as string);
  }
  return out;
}

export function normaliseRepositoryUrl(u: string): string {
  const l = asciiLower(u);
  return l.length > 1 && l.charCodeAt(l.length - 1) === 0x2f ? l.slice(0, -1) : l;
}

export function matchMalicious(ctx: Ctx, c: PackageComponent): void {
  const p = c.purl;
  if (isOsEcosystem(p.ecosystem)) return;
  const identity = packageIdentity(p);
  if (identity === null) return;
  const order = versionsFor(p.ecosystem);
  const installed = order.canonical(p.version);
  const hash = c.hash === undefined ? undefined : asciiLower(c.hash);
  const fromRegistry =
    p.repository_url === undefined ? undefined : REGISTRY_URLS.get(normaliseRepositoryUrl(p.repository_url));
  for (const record of ctx.index.records(identity)) {
    const a = record.advisory;
    if (a.kind !== "malicious") continue;
    let basis: Basis | null = null;
    let verdict: Verdict = { verdict: "affected" };
    if (hash !== undefined && a.affects.some((f) => (f.artefacts ?? []).some((x) => x.digest === hash))) {
      basis = "malicious_artefact_hash";
    } else if (
      installed !== null &&
      a.affects.some((f) => (f.squat_versions ?? []).some((s) => order.compare(p.version, s) === 0))
    ) {
      basis = "malicious_squat_version";
    } else {
      verdict = evaluateAll(order, p.version, a.affects);
      if (verdict.verdict === "unaffected") continue;
      const named = new Set<Registry>(a.affects.flatMap((f) => (f.artefacts ?? []).map((x) => x.registry)));
      const own = ECOSYSTEM_REGISTRY[p.ecosystem];
      if (own !== undefined) named.add(own);
      basis =
        verdict.verdict === "affected" && fromRegistry !== undefined && named.has(fromRegistry)
          ? "malicious_registry"
          : "malicious_name_only";
    }
    // A malicious record's ranges are never a fix: "versions not listed as malicious" is wording.
    ctx.hit({
      record,
      identity,
      target: "package",
      basis,
      verdict,
      installed,
      printFixed: false,
      reported_by: c.reported_by,
      source: c.source,
    });
  }
}
