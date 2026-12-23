import { createHash } from "node:crypto";
import type { Advisory } from "../advisories/format.js";
import type { AccountId } from "../model/index.js";
import type { SelfSignal } from "../rules/types.js";
import { factsOf } from "./facts.js";
import { packageIdentity } from "./match/distro.js";
import {
  type Component,
  type FeedRecord,
  indexFeed,
  matchAll,
  type ResourceInventory,
  type VulnMatch,
} from "./match/index.js";
import { type Ecosystem, isEcosystem, purlIdentity } from "./purl.js";
import { BANDS, type Band, rank, type Severity } from "./rank.js";

// Warden's own vulnerabilities (7).

/** The named workloads of src/footprint/where.ts WORKLOAD_ROWS, with the exposure and power they have in every install. */
export interface SelfWorkload {
  readonly name: string;
  /** The image digest the release names for it ("sha256:…"). */
  readonly digest: string;
  readonly exposure: "internet" | "inside";
  readonly admin_paths: number;
  readonly jewels: number;
  readonly data_stores: number;
  readonly privileged: boolean;
}

/** What each of Warden's own workloads is, to a flaw in its software (the footprint rows say what each does). */
export const SELF_PROFILES: Readonly<Record<string, Omit<SelfWorkload, "name" | "digest">>> = Object.freeze({
  // Reachable only through the front door (a load balancer with sign-in); it reads Warden's records and the ledger.
  "wardensec-console": { exposure: "internet", admin_paths: 0, jewels: 0, data_stores: 1, privileged: false },
  // The scanner holds the read-only identity of the whole install and no inbound path.
  wardensec: { exposure: "inside", admin_paths: 0, jewels: 0, data_stores: 1, privileged: false },
  // The egress proxy holds no identity, no secret and no store; it carries the other pods' TLS, which it cannot read.
  "wardensec-egress": { exposure: "inside", admin_paths: 0, jewels: 0, data_stores: 0, privileged: false },
  "wardensec-lane": { exposure: "inside", admin_paths: 0, jewels: 0, data_stores: 1, privileged: false },
  "wardensec-preview": { exposure: "inside", admin_paths: 0, jewels: 0, data_stores: 0, privileged: false },
});

/** A workload of the release by name and digest, with its profile; null for a name the release does not know. */
export function selfWorkload(name: string, digest: string): SelfWorkload | null {
  const p = Object.hasOwn(SELF_PROFILES, name) ? SELF_PROFILES[name] : undefined;
  return p === undefined ? null : { name, digest, ...p };
}

export interface SelfRelease {
  readonly version: string;
  /** The release's software list (SPDX JSON), as the release file holds it. */
  readonly sbom: unknown;
  readonly workloads: readonly SelfWorkload[];
}

export interface NewerRelease {
  readonly version: string;
  readonly sbom: unknown;
  /** The caller checked this release's signatures. Only a verified release can be said to fix anything. */
  readonly verified: boolean;
}

export interface SelfInput {
  readonly release: SelfRelease;
  /** The feed records the matcher reads (the verified feed, or the release baseline). */
  readonly records: readonly FeedRecord[];
  /** Releases newer than the adopted one, in any order. */
  readonly newer: readonly NewerRelease[];
  /** When the adopted release first ran, ISO; the "version started running" instant of the evidence rules. */
  readonly first_seen_running: string;
}

export interface SelfVuln {
  readonly advisory: string;
  /** The dependency's name, from the release's own list (Warden's code, not an estate's). */
  readonly component: string;
  readonly installed: string;
  readonly fixed: string | null;
  readonly band: Band;
  readonly severity: Severity;
  /** The workloads that run it, by their footprint names. */
  readonly workloads: readonly string[];
  /** The first newer verified release that does not match, or null. */
  readonly fixed_in_release: string | null;
}

export interface SelfResult {
  readonly release: string;
  /** Every match, any band, worst first. */
  readonly vulns: readonly SelfVuln[];
  /** The ones That raise SELF_VULNERABLE: This week and above. */
  readonly raise: readonly SelfVuln[];
  /** Components of the list that could not be read as a package (counted, never silently dropped). */
  readonly unread_components: number;
}

// ---- reading the release's list ----

const TYPE_ECOSYSTEM: Readonly<Record<string, Ecosystem>> = {
  npm: "npm",
  pypi: "pypi",
  maven: "maven",
  golang: "golang",
  cargo: "cargo",
  gem: "gem",
  composer: "composer",
  nuget: "nuget",
  deb: "deb",
  rpm: "rpm",
  apk: "apk",
};

const dec = (s: string): string | null => {
  try {
    return decodeURIComponent(s);
  } catch {
    return null;
  }
};

/** A package URL as the matcher's component, or null for a type it does not know or a string that is not a package URL. */
export function componentOfPurl(purl: string): Component | null {
  if (!purl.startsWith("pkg:") || purl.length > 1024) return null;
  const hash = purl.indexOf("#");
  const noSub = hash === -1 ? purl : purl.slice(0, hash);
  const q = noSub.indexOf("?");
  const path = q === -1 ? noSub.slice(4) : noSub.slice(4, q);
  const query = q === -1 ? "" : noSub.slice(q + 1);
  const slash = path.indexOf("/");
  const at = path.lastIndexOf("@");
  if (slash <= 0 || at <= slash) return null;
  const type = path.slice(0, slash).toLowerCase();
  const eco = Object.hasOwn(TYPE_ECOSYSTEM, type) ? TYPE_ECOSYSTEM[type] : undefined;
  if (eco === undefined || !isEcosystem(eco)) return null;
  const parts = path
    .slice(slash + 1, at)
    .split("/")
    .map(dec);
  const version = dec(path.slice(at + 1));
  if (version === null || parts.some((p) => p === null || p === "")) return null;
  const segs = parts as string[];
  const name = segs.at(-1) as string;
  const ns = segs.slice(0, -1);
  let full: string;
  if (eco === "maven") full = ns.length === 1 ? `${ns[0]}:${name}` : "";
  else if (eco === "npm" || eco === "golang" || eco === "composer") full = [...ns, name].join("/");
  else full = name;
  if (full === "") return null;
  const distro = new URLSearchParams(query).get("distro") ?? undefined;
  if ((eco === "deb" || eco === "rpm" || eco === "apk") && distro === undefined) return null;
  const purlId = purlIdentity({ ecosystem: eco, name: full, version, ...(distro === undefined ? {} : { distro }) });
  if (purlId === null || packageIdentity(purlId) === null) return null;
  return { kind: "package", purl: purlId, source: "sbom", reported_by: "scanner" };
}

/** The components an SPDX JSON list names by package URL, and how many entries could not be read. */
export function componentsOfSbom(sbom: unknown): { components: Component[]; unread: number } {
  const out: Component[] = [];
  let unread = 0;
  const packages = (sbom as { packages?: unknown } | null)?.packages;
  if (!Array.isArray(packages)) return { components: out, unread: 1 };
  const seen = new Set<string>();
  for (const p of packages) {
    const refs = (p as { externalRefs?: unknown } | null)?.externalRefs;
    const locator = Array.isArray(refs)
      ? refs.find(
          (r): r is { referenceType: string; referenceLocator: string } =>
            (r as { referenceType?: unknown } | null)?.referenceType === "purl" &&
            typeof (r as { referenceLocator?: unknown }).referenceLocator === "string",
        )?.referenceLocator
      : undefined;
    if (locator === undefined) {
      unread += 1;
      continue;
    }
    const c = componentOfPurl(locator);
    if (c === null) {
      unread += 1;
      continue;
    }
    if (!seen.has(locator)) {
      seen.add(locator);
      out.push(c);
    }
  }
  return { components: out, unread };
}

const receiptOf = (sbom: unknown): string =>
  createHash("sha256")
    .update(JSON.stringify(sbom) ?? "")
    .digest("hex");

function inventoryOf(release: Pick<SelfRelease, "sbom" | "workloads">): { inv: ResourceInventory[]; unread: number } {
  const { components, unread } = componentsOfSbom(release.sbom);
  const receipt = receiptOf(release.sbom);
  // The list is the release's, not one image's: every workload that runs the release runs from it.
  return {
    inv: release.workloads.map((w) => ({
      resource: w.name,
      digest: w.digest,
      receipt,
      packages: components,
      platforms: [],
    })),
    unread,
  };
}

// ---- ranking ----

const readable = (s: string): string => dec(s) ?? s;

/** The path of a feed identity after its type ("purl:pkg:maven/" is dropped), and before any qualifier. */
function componentName(identity: string): string {
  const head = "purl:pkg:";
  const slash = identity.startsWith(head) ? identity.indexOf("/", head.length) : -1;
  const path = slash === -1 ? identity : identity.slice(slash + 1);
  const q = path.indexOf("?");
  return q === -1 ? path : path.slice(0, q);
}

const key = (m: Pick<VulnMatch, "advisory" | "identity">): string => `${m.advisory}\u0000${m.identity}`;

function versionKey(v: string): number[] {
  // Split on ".", "+" and "-"; a part that is all digits counts as its number, any other as zero.
  const parts: string[] = [];
  let cur = "";
  for (const ch of v) {
    if (ch === "." || ch === "+" || ch === "-") {
      parts.push(cur);
      cur = "";
    } else cur += ch;
  }
  parts.push(cur);
  return parts.map((p) => (p.length > 0 && [...p].every((c) => c >= "0" && c <= "9") ? Number(p) : 0));
}
function compareVersions(a: string, b: string): number {
  const x = versionKey(a);
  const y = versionKey(b);
  for (let i = 0; i < Math.max(x.length, y.length); i += 1) {
    const d = (x[i] ?? 0) - (y[i] ?? 0);
    if (d !== 0) return d;
  }
  return 0;
}

const SEV_ORDER: readonly Severity[] = ["critical", "high", "medium", "low", "info"];

/** Warden's own known vulnerabilities for the adopted release, ranked, with the release that fixes each. */
export function selfVulnerabilities(i: SelfInput): SelfResult {
  const byId = new Map<string, Advisory>();
  for (const r of i.records) if (r.advisory.kind === "vuln") byId.set(r.advisory.id, r.advisory);
  const index = indexFeed(i.records);
  const { inv, unread } = inventoryOf(i.release);
  const byWorkload = new Map(i.release.workloads.map((w) => [w.name, w]));
  const matches = matchAll(inv, index).filter((m) => m.status === "affected");
  const merged = new Map<string, { vuln: Omit<SelfVuln, "fixed_in_release">; workloads: Set<string> }>();
  for (const m of matches) {
    const adv = byId.get(m.advisory);
    const w = byWorkload.get(m.resource);
    if (adv === undefined || w === undefined) continue;
    const f = factsOf({
      match: m,
      advisory: adv,
      running: "running",
      evidence: [],
      first_seen_running: i.first_seen_running,
      graph: { complete: true, internet: w.exposure === "internet" ? ["load_balancer"] : [] },
      power: {
        admin_paths: w.admin_paths,
        jewels: w.jewels,
        data_stores: w.data_stores,
        privileged_workload: w.privileged,
      },
    });
    const ranked = rank(
      {
        exploited: f.exploited,
        exposure: f.exposure,
        ...(f.exposure_reason === undefined ? {} : { exposure_reason: f.exposure_reason }),
        power: f.power,
        impact: f.impact,
        running: f.running,
        malicious: f.malicious,
      },
      { confidence: m.confidence, basis: m.basis },
    );
    const k = key(m);
    const had = merged.get(k);
    const component = readable(componentName(m.identity));
    if (had === undefined) {
      merged.set(k, {
        vuln: {
          advisory: m.advisory,
          component,
          installed: m.installed ?? "unknown",
          fixed: m.fixed ?? null,
          band: ranked.band,
          severity: ranked.severity,
          workloads: [],
        },
        workloads: new Set([m.resource]),
      });
    } else {
      had.workloads.add(m.resource);
      if (BANDS.indexOf(ranked.band) < BANDS.indexOf(had.vuln.band)) {
        merged.set(k, {
          vuln: { ...had.vuln, band: ranked.band, severity: ranked.severity },
          workloads: had.workloads,
        });
      }
    }
  }
  const newer = i.newer
    .filter((r) => r.verified && compareVersions(r.version, i.release.version) > 0)
    .sort((a, b) => compareVersions(a.version, b.version))
    .map((r) => {
      const { inv: ninv } = inventoryOf({ sbom: r.sbom, workloads: i.release.workloads });
      return {
        version: r.version,
        still: new Set(
          matchAll(ninv, index)
            .filter((m) => m.status === "affected")
            .map(key),
        ),
      };
    });
  const vulns: SelfVuln[] = [...merged.entries()].map(([k, v]) => ({
    ...v.vuln,
    workloads: [...v.workloads].sort(),
    fixed_in_release: newer.find((n) => !n.still.has(k))?.version ?? null,
  }));
  vulns.sort(
    (a, b) =>
      BANDS.indexOf(a.band) - BANDS.indexOf(b.band) ||
      SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity) ||
      (a.advisory < b.advisory ? -1 : a.advisory > b.advisory ? 1 : 0) ||
      (a.component < b.component ? -1 : a.component > b.component ? 1 : 0),
  );
  return {
    release: i.release.version,
    vulns,
    raise: vulns.filter((v) => v.band === "fix_now" || v.band === "this_week"),
    unread_components: unread,
  };
}

// ---- the code ----

/** A release name that is a plain version token: 1 to 32 of letters, digits, ".", "+", "-", starting with a letter or digit. */
function isReleaseToken(s: string): boolean {
  if (s.length < 1 || s.length > 32) return false;
  const alnum = (c: string): boolean => (c >= "0" && c <= "9") || (c >= "A" && c <= "Z") || (c >= "a" && c <= "z");
  return alnum(s.charAt(0)) && [...s].every((c) => alnum(c) || c === "." || c === "+" || c === "-");
}

/**
 * The SELF_VULNERABLE signal for a result, or null when nothing is This week or above. Facts are the release, counts
 * and the worst severity; never a package or an advisory, and the release only if it is the grammar of a version.
 */
export function selfVulnerableSignal(r: SelfResult, hub: AccountId): SelfSignal | null {
  if (r.raise.length === 0) return null;
  const worst = [...r.raise].sort(
    (a, b) => SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity),
  )[0] as SelfVuln;
  const fixedIn = r.raise.map((v) => v.fixed_in_release).filter((v): v is string => v !== null);
  const allFixed = fixedIn.length === r.raise.length;
  const newest = allFixed ? [...fixedIn].sort(compareVersions).at(-1) : undefined;
  return {
    code: "SELF_VULNERABLE",
    account: hub,
    subject: `release:${isReleaseToken(r.release) ? r.release : "unknown"}`,
    facts: {
      release: isReleaseToken(r.release) ? r.release : "unknown",
      vulnerabilities: r.raise.length,
      fix_now: r.raise.filter((v) => v.band === "fix_now").length,
      severity: worst.severity,
      fixed_in_release: newest !== undefined && isReleaseToken(newest) ? newest : "none",
    },
  };
}

/** What the Install page draws (Install › Version): every match with its band, whatever its band. */
export interface SelfVulnView {
  readonly release: string;
  readonly vulns: readonly SelfVuln[];
  readonly unread_components: number;
}

export function viewOf(r: SelfResult): SelfVulnView {
  return { release: r.release, vulns: r.vulns, unread_components: r.unread_components };
}
