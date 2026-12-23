// Fix units.

import type { Facts } from "./facts.js";
import type { VulnMatch } from "./match/index.js";
import { BANDS, type Band, type Ranked, type Severity } from "./rank.js";

export interface UnitMatch {
  match: VulnMatch;
  facts: Facts;
  ranked: Ranked;
  /** The AMI family an instance runs, where known (ec2.ts). */
  ami_family?: string;
  /** When the match was first seen. */
  first_seen: string;
  /** How many places run it (pods, tasks, instances). */
  running_count?: number;
}

export const UNIT_KINDS = ["image", "ami_package", "package", "kernel", "engine", "cluster"] as const;
export type UnitKind = (typeof UNIT_KINDS)[number];

export interface FixUnit {
  key: string;
  kind: UnitKind;
  band: Band;
  severity: Severity;
  matches: UnitMatch[];
  /** Distinct advisory ids the change fixes, and how many of them are exploited (here or wild). */
  fixes: number;
  exploited: number;
  running: number;
  /** The fixed version, when every match in the unit names the same one (the comparator's re-printing). */
  to_version?: string;
}

function unitOf(u: UnitMatch): { key: string; kind: UnitKind } {
  const m = u.match;
  if (m.target === "engine") return { key: `engine\u0000${m.resource}`, kind: "engine" };
  if (m.target === "k8s") return { key: `cluster\u0000${m.resource}`, kind: "cluster" };
  if (m.target === "kernel") return { key: `kernel\u0000${u.ami_family ?? m.resource}`, kind: "kernel" };
  if (m.digest !== undefined) return { key: `image\u0000${m.digest}`, kind: "image" };
  if (m.target === "image") return { key: `image\u0000${m.resource}`, kind: "image" };
  if (u.ami_family !== undefined) return { key: `ami\u0000${u.ami_family}\u0000${m.identity}`, kind: "ami_package" };
  return { key: `package\u0000${m.resource}\u0000${m.identity}`, kind: "package" };
}

const EXPOSURE_ORDER = { internet: 0, unknown: 1, inside: 2, not_running: 3 } as const;
const STRENGTH_ORDER = { here: 0, kev: 1, curated: 2, public: 3, epss: 4, none: 5 } as const;
const SEVERITY_ORDER: readonly Severity[] = ["critical", "high", "medium", "low", "info"];

// The sort vector of one match: smaller sorts first.
function vec(u: UnitMatch): (number | string)[] {
  const f = u.facts;
  return [
    BANDS.indexOf(u.ranked.band),
    -f.power_reach,
    EXPOSURE_ORDER[f.exposure],
    STRENGTH_ORDER[f.strength],
    -f.epss,
    -f.cvss,
    u.match.fixed === undefined ? 1 : 0,
    u.first_seen,
  ];
}

function cmpVec(a: (number | string)[], b: (number | string)[]): number {
  for (let i = 0; i < a.length; i++) {
    const x = a[i] as number | string;
    const y = b[i] as number | string;
    if (x < y) return -1;
    if (x > y) return 1;
  }
  return 0;
}

function matchKeyOf(u: UnitMatch): string {
  return `${u.match.resource}\u0000${u.match.advisory}\u0000${u.match.identity}\u0000${u.match.basis}`;
}

export function fixUnits(matches: readonly UnitMatch[]): FixUnit[] {
  const groups = new Map<string, { kind: UnitKind; ms: UnitMatch[] }>();
  for (const u of matches) {
    const { key, kind } = unitOf(u);
    const g = groups.get(key);
    if (g === undefined) groups.set(key, { kind, ms: [u] });
    else g.ms.push(u);
  }
  const units: FixUnit[] = [];
  for (const [key, g] of groups) {
    const ms = [...g.ms].sort((a, b) => cmpVec(vec(a), vec(b)) || (matchKeyOf(a) < matchKeyOf(b) ? -1 : 1));
    const head = ms[0] as UnitMatch;
    const ids = new Set(ms.map((x) => x.match.advisory));
    const exploited = new Set(
      ms.filter((x) => x.facts.exploited === "here" || x.facts.exploited === "wild").map((x) => x.match.advisory),
    );
    const fixed = new Set(ms.map((x) => x.match.fixed));
    const to = fixed.size === 1 ? [...fixed][0] : undefined;
    const severity = ms
      .map((x) => x.ranked.severity)
      .sort((a, b) => SEVERITY_ORDER.indexOf(a) - SEVERITY_ORDER.indexOf(b))[0] as Severity;
    units.push({
      key,
      kind: g.kind,
      band: head.ranked.band,
      severity,
      matches: ms,
      fixes: ids.size,
      exploited: exploited.size,
      running: Math.max(...ms.map((x) => x.running_count ?? (x.facts.running === "running" ? 1 : 0))),
      ...(to === undefined ? {} : { to_version: to }),
    });
  }
  return units.sort((a, b) => {
    const c = cmpVec(vec(a.matches[0] as UnitMatch), vec(b.matches[0] as UnitMatch));
    return c !== 0 ? c : a.key < b.key ? -1 : a.key > b.key ? 1 : 0;
  });
}

export const FIX_NOW_CARDS = 10;

/** The Fix-now cards: the first ten Fix-now units, and how many more there are. */
export function fixNowCards(units: readonly FixUnit[]): { cards: FixUnit[]; more: number } {
  const now = units.filter((u) => u.band === "fix_now");
  return { cards: now.slice(0, FIX_NOW_CARDS), more: Math.max(0, now.length - FIX_NOW_CARDS) };
}

const VERB: Readonly<Record<UnitKind, string>> = {
  image: "Move",
  ami_package: "Update the package on",
  package: "Update the package on",
  kernel: "Move to a fixed kernel or AMI on",
  engine: "Upgrade",
  cluster: "Upgrade",
};

/** The unit's headline, by code. */
export function headline(u: FixUnit, subject: string): string {
  const where = u.running > 1 ? ` (${u.running} running)` : "";
  const to = u.to_version === undefined ? "" : ` to ${u.to_version} or later`;
  const vulns = `${u.fixes} ${u.fixes === 1 ? "vulnerability" : "vulnerabilities"}`;
  const ex = u.exploited > 0 ? `, ${u.exploited} exploited` : "";
  return `${VERB[u.kind]} ${subject}${where}${to}: fixes ${vulns}${ex}`;
}
