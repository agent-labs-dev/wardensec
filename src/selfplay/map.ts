// The technique map: what the build-time self-play corpus shows each technique's rules detect, as recall bands over a
// fixed synthetic corpus.
import { parseUnknown } from "../json/parse.js";

/** A technique's build-time status over the corpus. */
export const MAP_STATUSES = ["detected", "partial", "not_detected", "out_of_scope"] as const;
export type MapStatus = (typeof MAP_STATUSES)[number];

/** Recall, in bands: a map states the band, never a figure a corpus change would move by a point. */
export const RECALL_BANDS = ["0%", "1-49%", "50-89%", "90-99%", "100%"] as const;
export type RecallBand = (typeof RECALL_BANDS)[number];

/**
 * How a technique stands in one estate (.1): `covered` when every rule mapped to it is live with every per-check need
 * met in every scope, `partial` when some scopes were met, `blind` when none, `shadow` when its rules are all in
 * shadow, `no_rule` when the catalogue has none, `unwatched` when a known place outside the scope exists where it
 * applies.
 */
export const TECHNIQUE_COVERAGE = ["covered", "partial", "blind", "shadow", "no_rule", "unwatched"] as const;
export type TechniqueCoverage = (typeof TECHNIQUE_COVERAGE)[number];

export const CADENCES = ["hourly", "daily"] as const;
export type Cadence = (typeof CADENCES)[number];

export const MAP_SCHEMA = 1;
export const MIN_BAND_VARIANTS = 3;
export const BAND_DEFINITION = "Share of synthetic variants detected, grouped into percentage ranges.";

export interface MapRow {
  // The self-play technique: the rule family it exercises, by id.
  technique: string;
  // The ATT&CK technique ids its catalogue entry cites.
  attck: string[];
  status: MapStatus;
  rules: string[];
  // The (rule, title) checks that detected a variant.
  checks: string[];
  // How soon the rule reads it: in the hourly log run, or the daily full run. Null when out of scope.
  cadence: Cadence | null;
  variants: number;
  detected: number;
  band: RecallBand | null;
  n?: number;
  replay?: { covered: number; total: number };
  // Why a variant is missed or the technique is out of scope; empty when every variant is detected.
  gaps: string[];
}

export interface TechniqueMap {
  schema: typeof MAP_SCHEMA;
  generator: string;
  label: string;
  corpus: { attack: number; benign: number };
  benign_false_positives: number;
  techniques: MapRow[];
  band_definition?: typeof BAND_DEFINITION;
  band_min_n?: typeof MIN_BAND_VARIANTS;
}

export interface PublicRow {
  technique: string;
  attck: string[];
  status: MapStatus;
  band: RecallBand | null;
  n?: number;
}

export interface PublicMap {
  schema: typeof MAP_SCHEMA;
  generator: string;
  label: string;
  techniques: PublicRow[];
}

export function recallBand(detected: number, variants: number): RecallBand {
  if (variants <= 0 || detected <= 0) return "0%";
  if (detected >= variants) return "100%";
  const r = detected / variants;
  if (r < 0.5) return "1-49%";
  if (r < 0.9) return "50-89%";
  return "90-99%";
}

export function reportedBand(detected: number, variants: number): RecallBand | null {
  return variants < MIN_BAND_VARIANTS ? null : recallBand(detected, variants);
}

export function statusOf(detected: number, variants: number): MapStatus {
  if (variants <= 0 || detected <= 0) return "not_detected";
  return detected >= variants ? "detected" : "partial";
}

/** The public form: status and band per technique, nothing about how a gap arises or when a rule reads. */
export function publicMap(m: TechniqueMap): PublicMap {
  return {
    schema: m.schema,
    generator: m.generator,
    label: m.label,
    techniques: m.techniques.map((r) => ({
      technique: r.technique,
      attck: r.attck,
      status: r.status,
      band: r.band,
      n: r.variants,
    })),
  };
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const isStrs = (v: unknown): v is string[] => Array.isArray(v) && v.every((x) => typeof x === "string");
const isCount = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
const exactKeys = (o: Record<string, unknown>, keys: readonly string[]): boolean =>
  Object.keys(o).length === keys.length && keys.every((k) => Object.hasOwn(o, k));
const oneOf = <T extends string>(set: readonly T[], v: unknown): v is T =>
  typeof v === "string" && (set as readonly string[]).includes(v);

const ROW_KEYS = ["technique", "attck", "status", "rules", "checks", "cadence", "variants", "detected", "band", "gaps"];
const MAP_KEYS = ["schema", "generator", "label", "corpus", "benign_false_positives", "techniques"];

function row(v: unknown, samples: boolean): MapRow | null {
  if (!isObj(v) || !exactKeys(v, samples ? [...ROW_KEYS, "n", "replay"] : ROW_KEYS)) return null;
  const { technique, attck, status, rules, checks, cadence, variants, detected, band, gaps } = v;
  if (typeof technique !== "string" || !/^[A-Z]{1,3}-[0-9]{2,4}[a-z]?$/.test(technique)) return null;
  if (!isStrs(attck) || !isStrs(rules) || !isStrs(checks) || !isStrs(gaps)) return null;
  if (!oneOf(MAP_STATUSES, status) || !isCount(variants) || !isCount(detected) || detected > variants) return null;
  const { n, replay } = v;
  if (
    samples &&
    (n !== variants ||
      !isObj(replay) ||
      !exactKeys(replay, ["covered", "total"]) ||
      !isCount(replay.covered) ||
      !isCount(replay.total) ||
      replay.covered > replay.total)
  )
    return null;
  if (cadence !== null && !oneOf(CADENCES, cadence)) return null;
  if (band !== null && !oneOf(RECALL_BANDS, band)) return null;
  // The parts must agree with each other: a band and a status are what the counts say, or the row is not a map row.
  if (status === "out_of_scope") {
    if (band !== null || variants !== 0) return null;
  } else if (
    variants > 0 &&
    (band !== (samples ? reportedBand(detected, variants) : recallBand(detected, variants)) ||
      status !== statusOf(detected, variants))
  ) {
    return null;
  }
  if (variants === 0 && band !== null) return null;
  return {
    technique,
    attck,
    status,
    rules,
    checks,
    cadence,
    variants,
    detected,
    band,
    gaps,
    ...(samples ? { n: variants, replay: replay as { covered: number; total: number } } : {}),
  };
}

/** The release map from its bytes, or null when they are not exactly one. */
export function parseTechniqueMap(text: string): TechniqueMap | null {
  let v: unknown;
  try {
    v = parseUnknown(text);
  } catch {
    return null;
  }
  if (!isObj(v) || v.schema !== MAP_SCHEMA) return null;
  const samples = Object.hasOwn(v, "band_min_n");
  if (!exactKeys(v, samples ? [...MAP_KEYS, "band_definition", "band_min_n"] : MAP_KEYS)) return null;
  if (samples && (v.band_definition !== BAND_DEFINITION || v.band_min_n !== MIN_BAND_VARIANTS)) return null;
  const { generator, label, corpus, benign_false_positives, techniques } = v;
  if (typeof generator !== "string" || typeof label !== "string" || !label.startsWith("Synthetic and offline")) {
    return null;
  }
  if (!isObj(corpus) || !exactKeys(corpus, ["attack", "benign"]) || !isCount(corpus.attack)) return null;
  if (!isCount(corpus.benign) || !isCount(benign_false_positives) || !Array.isArray(techniques)) return null;
  const rows: MapRow[] = [];
  for (const t of techniques) {
    const r = row(t, samples);
    if (r === null) return null;
    rows.push(r);
  }
  if (new Set(rows.map((r) => r.technique)).size !== rows.length) return null;
  return {
    schema: MAP_SCHEMA,
    generator,
    label,
    corpus: { attack: corpus.attack, benign: corpus.benign },
    benign_false_positives,
    techniques: rows,
    ...(samples ? { band_definition: BAND_DEFINITION, band_min_n: MIN_BAND_VARIANTS } : {}),
  };
}

/** One technique as a replay measured it. */
export interface Measured {
  technique: string;
  variants: number;
  detected: number;
}

/** Where a replay disagrees with the signed map, one line each; empty when it agrees. */
export function compareWithMap(
  map: TechniqueMap,
  replay: { generator: string; corpus: { attack: number; benign: number }; benign_false_positives: number },
  measured: readonly Measured[],
): string[] {
  const out: string[] = [];
  if (replay.generator !== map.generator) out.push(`generator: map ${map.generator}, image ${replay.generator}`);
  if (replay.corpus.attack !== map.corpus.attack || replay.corpus.benign !== map.corpus.benign) {
    out.push(
      `corpus: map ${map.corpus.attack} attack ${map.corpus.benign} benign, image ${replay.corpus.attack} attack ${replay.corpus.benign} benign`,
    );
  }
  if (replay.benign_false_positives !== map.benign_false_positives) {
    out.push(`benign false positives: map ${map.benign_false_positives}, image ${replay.benign_false_positives}`);
  }
  const scored = new Map(measured.map((m) => [m.technique, m]));
  for (const r of map.techniques) {
    if (r.status === "out_of_scope" || r.variants === 0) continue;
    const m = scored.get(r.technique);
    if (m === undefined) {
      out.push(`${r.technique}: in the map, not in the image's corpus`);
      continue;
    }
    scored.delete(r.technique);
    const band = r.n === undefined ? recallBand(m.detected, m.variants) : reportedBand(m.detected, m.variants);
    if (band !== r.band) out.push(`${r.technique}: map ${r.band}, image ${band}`);
    else if (r.n !== undefined && (r.n !== m.variants || r.detected !== m.detected))
      out.push(`${r.technique}: map ${r.detected}/${r.n} variants, image ${m.detected}/${m.variants}`);
  }
  for (const t of [...scored.keys()].sort()) out.push(`${t}: in the image's corpus, not in the map`);
  return out;
}
