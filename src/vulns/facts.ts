// Facts per match. Each fact comes from a named source, by code, from closed values: Agent statements ride along as
// card context and are never read by any fact.

import type { Advisory } from "../advisories/format.js";
import { type AttackVector, type HereEvidence, hereEvidence } from "./here.js";
import { MALICIOUS_BASES, type VulnMatch } from "./match/index.js";

export const INTERNET_PATHS = [
  "load_balancer",
  "public_address_open_sg",
  "lambda_url_auth_none",
  "public_api_stage",
  "inspector_reachability",
] as const;
export type InternetPath = (typeof INTERNET_PATHS)[number];

/** In the order one is told when several hold: the widest gap first. */
export const EXPOSURE_UNKNOWN_REASONS = ["graph_incomplete", "network_unread", "targets_unread"] as const;
export type ExposureUnknownReason = (typeof EXPOSURE_UNKNOWN_REASONS)[number];

export type Exploited = "here" | "wild" | "public" | "none";
export type Exposure = "internet" | "inside" | "unknown" | "not_running";
export type Power = "admin_or_jewel" | "data" | "little";
export type Running = "running" | "stopped" | "registry_only";
/** here > KEV > curated > public > EPSS > none: the 5.3 order of exploitation strength. */
export type Strength = "here" | "kev" | "curated" | "public" | "epss" | "none";

export interface FactInput {
  match: VulnMatch;
  advisory: Advisory;
  running: Running;
  inspector?: { exploit_available: "YES" | "NO" | "UNKNOWN"; network_reachable: boolean };
  /** Evidence on this resource (GuardDuty findings by resource and type, V-029 exec and attach with the principal). */
  evidence: readonly HereEvidence[];
  /** When the vulnerable version was first seen running on this resource. */
  first_seen_running?: string;
  graph:
    | {
        complete: true;
        internet: readonly InternetPath[];
        /** The internet reaches the function, perhaps in a version whose packages the match says nothing of. */
        version_unread?: true;
      }
    | { complete: false; reason: ExposureUnknownReason };
  power: {
    admin_paths: number;
    jewels: number;
    data_stores: number;
    /** A privileged, hostNetwork or hostPID pod, a node component, or a cluster-wide controller reading every Secret. */
    privileged_workload: boolean;
  };
  /** Card context only: never a fact. */
  context?: { agent?: readonly { confirmed: boolean; case?: string }[] };
}

export interface Facts {
  exploited: Exploited;
  strength: Strength;
  exposure: Exposure;
  /** Why exposure is unknown. Beside internet, targets_unread: the path may run a version the match was not checked in. */
  exposure_reason?: ExposureUnknownReason;
  power: Power;
  /** Admin paths plus jewels reached: the first key of the 5.3 order. */
  power_reach: number;
  impact: Advisory["impact"];
  running: Running;
  av: AttackVector | null;
  /** network-vector: AV:N, or no vector with impact takeover. */
  network_vector: boolean;
  epss: number;
  cvss: number;
  malicious: "artefact" | "name_only" | null;
  here: HereEvidence[];
}

/** The attack vector of the record's base vector (v3 first, then v4); the vectors passed the feed grammar. */
export function attackVector(a: Advisory): AttackVector | null {
  const v = a.cvss?.v3 ?? a.cvss?.v4;
  if (v === undefined) return null;
  const i = v.indexOf("/AV:");
  const c = i === -1 ? "" : v.charAt(i + 4);
  return c === "N" || c === "A" || c === "L" || c === "P" ? c : null;
}

// CVSS v3.x base score (FIRST specification 3.1), from a validated vector.
const W = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
} as const;
function roundUp(x: number): number {
  const i = Math.round(x * 100000);
  return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10;
}
export function cvss3Score(vector: string | undefined): number {
  if (vector === undefined) return 0;
  const m = new Map<string, string>();
  for (const part of vector.split("/").slice(1))
    m.set(part.slice(0, part.indexOf(":")), part.slice(part.indexOf(":") + 1));
  const g = (k: string) => m.get(k) as string;
  const scope = g("S") === "C";
  const pr = g("PR") === "N" ? 0.85 : g("PR") === "L" ? (scope ? 0.68 : 0.62) : scope ? 0.5 : 0.27;
  const cia = (k: string) => W.CIA[g(k) as keyof typeof W.CIA];
  const iss = 1 - (1 - cia("C")) * (1 - cia("I")) * (1 - cia("A"));
  const impact = scope ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss;
  const expl =
    8.22 *
    W.AV[g("AV") as keyof typeof W.AV] *
    W.AC[g("AC") as keyof typeof W.AC] *
    pr *
    W.UI[g("UI") as keyof typeof W.UI];
  if (impact <= 0) return 0;
  return scope ? roundUp(Math.min(1.08 * (impact + expl), 10)) : roundUp(Math.min(impact + expl, 10));
}

const EPSS_PUBLIC = 100; // 0.10 in thousandths

/** How exploited the feed alone says an advisory is, without any evidence on the estate. */
export function exploitedByFeed(a: Advisory, inspector?: FactInput["inspector"]): Exclude<Exploited, "here"> {
  const kev = a.exploitation.kev !== undefined;
  // A curated fact exists only on a curator-signed record (the feed schema and the store's signature check).
  const curatedActive = a.exploitation.curated === "active" && a.curated !== undefined;
  const epss = a.epss?.score ?? 0;
  const publicRef = a.exploitation.refs.length > 0 || inspector?.exploit_available === "YES";
  return kev || curatedActive ? "wild" : publicRef || epss >= EPSS_PUBLIC ? "public" : "none";
}

export function factsOf(input: FactInput): Facts {
  const a = input.advisory;
  const vector = attackVector(a);
  const networkVector = vector === "N" || (vector === null && a.impact === "takeover");
  const fitAv: AttackVector | null = vector ?? (a.impact === "takeover" ? "N" : null);
  const here = hereEvidence(input.evidence, input.first_seen_running, fitAv);
  const kev = a.exploitation.kev !== undefined;
  // A curated fact exists only on a curator-signed record (the feed schema and the store's signature check).
  const curatedActive = a.exploitation.curated === "active" && a.curated !== undefined;
  const epss = a.epss?.score ?? 0;
  const publicRef = a.exploitation.refs.length > 0 || input.inspector?.exploit_available === "YES";
  const exploited: Exploited = here.length > 0 ? "here" : exploitedByFeed(a, input.inspector);
  const strength: Strength =
    here.length > 0
      ? "here"
      : kev
        ? "kev"
        : curatedActive
          ? "curated"
          : publicRef
            ? "public"
            : epss >= EPSS_PUBLIC
              ? "epss"
              : "none";

  let exposure: Exposure;
  let reason: ExposureUnknownReason | undefined;
  if (input.running !== "running") exposure = "not_running";
  else if (input.inspector?.network_reachable === true && networkVector) exposure = "internet";
  else if (!input.graph.complete) {
    exposure = networkVector ? "unknown" : "inside";
    if (networkVector) reason = input.graph.reason;
  } else {
    exposure = networkVector && input.graph.internet.length > 0 ? "internet" : "inside";
    if (exposure === "internet" && input.graph.version_unread === true) reason = "targets_unread";
  }

  const p = input.power;
  const power: Power =
    p.admin_paths > 0 || p.jewels > 0 || p.privileged_workload
      ? "admin_or_jewel"
      : p.data_stores > 0
        ? "data"
        : "little";
  const malicious = MALICIOUS_BASES.has(input.match.basis)
    ? input.match.basis === "malicious_name_only"
      ? "name_only"
      : "artefact"
    : null;
  return {
    exploited,
    strength,
    exposure,
    ...(reason === undefined ? {} : { exposure_reason: reason }),
    power,
    power_reach: p.admin_paths + p.jewels,
    impact: a.impact,
    running: input.running,
    av: vector,
    network_vector: networkVector,
    epss,
    cvss: cvss3Score(a.cvss?.v3),
    malicious,
    here,
  };
}
