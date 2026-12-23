// The decision table. The first row that holds wins; it is written once, here.

import { type Basis, type Confidence, KERNEL_BASES } from "./match/confidence.js";

/** The facts the table reads. */
export interface RankFacts {
  exploited: "here" | "wild" | "public" | "none";
  exposure: "internet" | "inside" | "unknown" | "not_running";
  exposure_reason?: "graph_incomplete" | "network_unread" | "targets_unread";
  power: "admin_or_jewel" | "data" | "little";
  impact: "takeover" | "partial" | "unknown";
  running: "running" | "stopped" | "registry_only";
  malicious: "artefact" | "name_only" | null;
}

/** What the confidence rule reads of a match. */
export type RankMatch = { confidence: Confidence; basis: Basis };

export const BANDS = ["fix_now", "this_week", "plan", "long_tail"] as const;
export type Band = (typeof BANDS)[number];
export type Severity = "critical" | "high" | "medium" | "low" | "info";

/** Lifecycle and AWS-update facts a match may carry from its resource (V-049, V-050). */
export interface Lifecycle {
  /** Past end of support with no security fixes at all. */
  eos_no_fixes?: boolean;
  /** End of support within 90 days, or already past. */
  eos_soon_or_past?: boolean;
  /** An AWS security update is waiting on the resource. */
  aws_update_waiting?: boolean;
}

export const ROWS = [
  "F1_here",
  "F2_wild_reach",
  "F3_public_takeover_internet_admin",
  "F4_malicious_artefact",
  "W1_wild",
  "W2_public_takeover_reach",
  "W3_eos_internet",
  "W4_malicious_name_only",
  "P1_public_or_takeover_internet",
  "P2_eos",
  "P3_aws_update",
  "P4_not_running_wild_or_malicious",
  "L_rest",
] as const;
export type Row = (typeof ROWS)[number];

export interface Ranked {
  band: Band;
  /** The band the table gave before the confidence rule. */
  table_band: Band;
  row: Row;
  severity: Severity;
  confidence: Confidence;
  /** Set when exposure could not be told; the card says so. */
  exposure_unknown?: RankFacts["exposure_reason"];
}

const lower = (b: Band): Band => BANDS[Math.min(BANDS.indexOf(b) + 1, BANDS.length - 1)] as Band;
const atMost = (b: Band, cap: Band): Band => (BANDS.indexOf(b) < BANDS.indexOf(cap) ? cap : b);

export function tableRow(f: RankFacts, life: Lifecycle = {}): { band: Band; row: Row } {
  const running = f.running === "running";
  const wild = f.exploited === "wild";
  const pub = f.exploited === "public";
  const takeover = f.impact === "takeover";
  const internet = f.exposure === "internet" || (f.exposure === "unknown" && wild);
  const admin = f.power === "admin_or_jewel";
  if (f.exploited === "here") return { band: "fix_now", row: "F1_here" };
  if (running && wild && (internet || admin)) return { band: "fix_now", row: "F2_wild_reach" };
  if (running && pub && takeover && internet && admin)
    return { band: "fix_now", row: "F3_public_takeover_internet_admin" };
  if (f.malicious === "artefact" && running) return { band: "fix_now", row: "F4_malicious_artefact" };
  if (running && wild) return { band: "this_week", row: "W1_wild" };
  if (running && pub && takeover && (internet || admin)) return { band: "this_week", row: "W2_public_takeover_reach" };
  if (life.eos_no_fixes === true && internet) return { band: "this_week", row: "W3_eos_internet" };
  if (f.malicious === "name_only") return { band: "this_week", row: "W4_malicious_name_only" };
  if (running && (pub || (takeover && internet))) return { band: "plan", row: "P1_public_or_takeover_internet" };
  if (life.eos_soon_or_past === true || life.eos_no_fixes === true) return { band: "plan", row: "P2_eos" };
  if (life.aws_update_waiting === true) return { band: "plan", row: "P3_aws_update" };
  if (!running && (wild || f.malicious !== null)) return { band: "plan", row: "P4_not_running_wild_or_malicious" };
  return { band: "long_tail", row: "L_rest" };
}

/** The one confidence rule of 4.5, applied once after the table. */
export function applyConfidence(band: Band, f: RankFacts, m: RankMatch): Band {
  const wildOrHere = f.exploited === "wild" || f.exploited === "here";
  let out = band;
  switch (m.confidence) {
    case "confirmed":
      break;
    case "likely":
      if (!wildOrHere) out = lower(band);
      break;
    case "unconfirmed": {
      const internet = f.exposure === "internet" || (f.exposure === "unknown" && f.exploited === "wild");
      out = f.exploited === "wild" && internet ? lower(band) : atMost(band, "plan");
      break;
    }
    case "name_only":
      out = "this_week";
      break;
  }
  // Distro kernels stay at most Plan in every case.
  if (KERNEL_BASES.has(m.basis) && m.confidence !== "confirmed") out = atMost(out, "plan");
  return out;
}

function severityOf(band: Band, f: RankFacts): Severity {
  switch (band) {
    case "fix_now":
      return f.power === "admin_or_jewel" || f.malicious !== null ? "critical" : "high";
    case "this_week":
      return "high";
    case "plan":
      return "medium";
    case "long_tail":
      return f.running === "running" ? "low" : "info";
  }
}

export function rank(f: RankFacts, m: RankMatch, life: Lifecycle = {}): Ranked {
  const t = tableRow(f, life);
  const band = applyConfidence(t.band, f, m);
  return {
    band,
    table_band: t.band,
    row: t.row,
    severity: severityOf(band, f),
    confidence: m.confidence,
    ...(f.exposure === "unknown" && f.exposure_reason !== undefined ? { exposure_unknown: f.exposure_reason } : {}),
  };
}
