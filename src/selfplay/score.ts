// The self-play score: the corpus of src/selfplay/corpus.ts replayed through the full pipeline and scored.
import type { FullPipeRun } from "../replay/fullpipe.js";
import { type CorpusScore, runCorpus } from "../replay/vulns.bench.js";
import { BENIGN, TECHNIQUES } from "./corpus.js";
import {
  type BenignGenerator,
  type BenignResult,
  controlDay,
  playBenign,
  playVariant,
  type Technique,
  type VariantFinding,
  type VariantResult,
} from "./play.js";

// Bumped whenever the harness, the estate or the scoring changes what a number means.
export const GENERATOR = "wardensec-selfplay 2";
export const LABEL =
  "Synthetic and offline: the build-time adversary and benign corpus replayed through the full pipeline over a synthetic estate. Not a measurement of any real estate.";

export interface RatchetEntry {
  // The technique (rule id), benign generator id, or "control-day" whose number is allowed to fall.
  technique: string;
  reason: string;
  reviewer: string;
}

export interface Score {
  schema: 1;
  generator: string;
  label: string;
  corpus: { attack: number; benign: number };
  techniques: Record<string, { variants: number; detected: number; recall: number }>;
  // Every attack variant, with the (rule, title) findings that met one of its expectations on its own records.
  variants: Record<string, string[]>;
  // The same findings with the state and severity each was filed at. Absent in a score older than severity scoring.
  variant_findings?: Record<string, VariantFinding[]>;
  variant_check_codes?: Record<string, string[]>;
  // Every benign variant, with its false positives (rule, severity, title); empty = quiet.
  benign: Record<string, string[]>;
  benign_false_positives: number;
  control_day_open: string[];
  // recall and precision of the vulnerability scanner's answers on the precision corpus (src/selfplay/vuln-corpus.ts),
  // held to the same ratchet. Absent in a score older than the scanner.
  vulns?: CorpusScore;
  ratchet: RatchetEntry[];
}

export interface Played {
  techniques: readonly Technique[];
  benign: readonly BenignGenerator[];
  control: FullPipeRun;
  attack: Map<string, VariantResult>;
  quiet: Map<string, BenignResult>;
  score: Score;
}

const recall = (detected: number, variants: number): number =>
  variants === 0 ? 0 : Math.round((detected / variants) * 10_000) / 10_000;

/** Replay the whole corpus and score it. The ratchet entries are not computed: they come from the file. */
export async function play(ratchet: RatchetEntry[] = []): Promise<Played> {
  const techniques = TECHNIQUES;
  const benign = BENIGN;
  const control = await controlDay();
  const attack = new Map<string, VariantResult>();
  const quiet = new Map<string, BenignResult>();
  for (const t of techniques) for (const v of t.variants) attack.set(v.id, await playVariant(v, control));
  for (const g of benign) for (const v of g.variants) quiet.set(v.id, await playBenign(v, control));
  const per: Score["techniques"] = {};
  for (const value of [...techniques].sort((a, b) => (a.rule < b.rule ? -1 : 1))) {
    const detected = value.variants.filter((v) => attack.get(v.id)?.detected === true).length;
    per[value.rule] = { variants: value.variants.length, detected, recall: recall(detected, value.variants.length) };
  }
  const sorted = <T, R>(m: Map<string, T>, f: (t: T) => R[]): Record<string, R[]> =>
    Object.fromEntries([...m.keys()].sort().map((k) => [k, f(m.get(k) as T)]));
  const fps = sorted(quiet, (r) => r.false_positives);
  const score: Score = {
    schema: 1,
    generator: GENERATOR,
    label: LABEL,
    corpus: { attack: attack.size, benign: quiet.size },
    techniques: per,
    variants: sorted(attack, (r) => r.hits),
    variant_findings: sorted(attack, (r) => r.findings),
    variant_check_codes: sorted(attack, (r) => r.check_codes),
    benign: fps,
    benign_false_positives: Object.values(fps).reduce((n, l) => n + l.length, 0),
    control_day_open: control.findings
      .filter((f) => f.state !== "UNOBSERVED")
      .map((f) => `${f.rule_id} ${f.title}`)
      .sort(),
    vulns: runCorpus().score,
    ratchet,
  };
  return { techniques, benign, control, attack, quiet, score };
}

export function renderScore(s: Score): string {
  return `${JSON.stringify(s, null, 2)}\n`;
}

export function readScore(text: string): Score {
  const s = JSON.parse(text) as Score;
  if (s.schema !== 1 || typeof s.generator !== "string" || !Array.isArray(s.ratchet)) {
    throw new Error("not a self-play score");
  }
  return s;
}
