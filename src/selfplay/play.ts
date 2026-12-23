// Self-play: every technique's variants replayed through the full pipeline over the self-play estate, and scored the
// strict way — a variant is detected only when a finding that is not UNOBSERVED, of a (rule, check) the variant
// expects, cites one of the variant's own records.
import { type Finding, type RuleId, sevRank } from "../model/index.js";
import { type FullPipeRun, memoryStore, runFullPipeline } from "../replay/fullpipe.js";
import { RULES } from "../rules/index.js";
import { Rand, seededRng } from "../testing/rng.js";
import { baseEstate, DAY_MS, ESTATE, type RawEstate, render } from "./estate.js";

export interface Expectation {
  rule: RuleId;
  title: string;
  // Scored on the finding's appearance rather than on the variant's records: a self finding cites receipts.
  self?: true;
}

export interface Variant {
  id: string;
  // What the adversary did, in a reader's words.
  what: string;
  attck: readonly string[];
  // Acts on the attack day's raw estate. `at` is that day's clock; `rand` draws the variant's own ids.
  act(estate: RawEstate, at: number, rand: Rand): void;
  expect: readonly Expectation[];
}

export interface Technique {
  rule: RuleId;
  // The ATT&CK technique ids of the rule's catalog sources this technique exercises.
  attck: readonly string[];
  variants: readonly Variant[];
}

export const T0 = Date.parse("2026-04-06T07:00:00Z");
const RUN = ["01JSE1F0000000000000000000", "01JSE1F0000000000000000001"] as const;

export interface VariantResult {
  id: string;
  detected: boolean;
  // Findings of an expected (rule, check) that cite the variant's own records.
  hits: string[];
  check_codes: string[];
  // Every finding on the attack day that the control day does not carry, by rule and title, for the record.
  fresh: string[];
}

async function twoDays(act?: (e: RawEstate, at: number) => void): Promise<FullPipeRun> {
  const store = memoryStore();
  const rng = seededRng(29);
  await runFullPipeline({
    estate: ESTATE,
    clock: { now: () => T0 },
    store,
    rng,
    day: render(baseEstate(T0), RUN[0], T0),
  });
  const at = T0 + DAY_MS;
  const raw = baseEstate(at);
  act?.(raw, at);
  return runFullPipeline({ estate: ESTATE, clock: { now: () => at }, store, rng, day: render(raw, RUN[1], at) });
}

// The quiet day after the bootstrap: what the base estate alone produces, against which a variant's records and
// findings are told apart.
export function controlDay(): Promise<FullPipeRun> {
  return twoDays();
}

const live = (f: Finding): boolean => f.state !== "UNOBSERVED";
const label = (f: Finding): string => `${f.rule_id} ${f.title}`;

// The records the control day already holds: a finding citing only these stands on the base estate, not on what a
// variant or a benign generator did.
function ownOf(control: FullPipeRun): (f: Finding) => boolean {
  const known = new Set([...control.evidence.map((r) => `${r.eid}|${r.ahash}`), ...control.events.map((e) => e.tid)]);
  return (f) =>
    f.evidence.some((c) => (c.ref.startsWith("t/") ? !known.has(c.ref) : !known.has(`${c.ref}|${c.ahash_at_eval}`)));
}

const checkFacts = new Map<string, string | undefined>(RULES.map((rule) => [rule.id, rule.checkFact]));

function checkCode(finding: Finding): string {
  const key = checkFacts.get(finding.rule_id);
  const code = key === undefined ? finding.rule_id : finding.facts[key];
  if (typeof code !== "string") throw new Error(`${finding.rule_id}: a scored finding has no check code`);
  return `${finding.rule_id} ${code}`;
}

export async function playVariant(v: Variant, control: FullPipeRun, seed = 1): Promise<VariantResult> {
  const rand = new Rand(seed);
  const run = await twoDays((e, at) => v.act(e, at, rand));
  const own = ownOf(control);
  const before = new Set(control.findings.filter(live).map((f) => f.fingerprint));
  const hits = run.findings.filter(
    (f) =>
      live(f) &&
      v.expect.some(
        (x) => x.rule === f.rule_id && x.title === f.title && (x.self === true ? !before.has(f.fingerprint) : own(f)),
      ),
  );
  return {
    id: v.id,
    detected: hits.length > 0,
    hits: hits.map(label).sort(),
    check_codes: [...new Set(hits.map(checkCode))].sort(),
    fresh: run.findings
      .filter((f) => live(f) && !before.has(f.fingerprint))
      .map(label)
      .sort(),
  };
}

// benign generators.
export interface BenignVariant {
  id: string;
  what: string;
  act(estate: RawEstate, at: number, rand: Rand): void;
}

export interface BenignGenerator {
  id: string;
  // The src/rules/benign/catalog.ts mechanic ids this generator exercises; empty for everyday activity no mechanic
  // names (the deployer at work, a standard being enabled).
  mechanics: readonly string[];
  variants: readonly BenignVariant[];
}

export interface BenignResult {
  id: string;
  // Live findings above info that cite one of the generator's own records and were not already open on the quiet day,
  // by rule, severity and title: each one is a false positive.
  false_positives: string[];
}

export async function playBenign(v: BenignVariant, control: FullPipeRun, seed = 1): Promise<BenignResult> {
  const rand = new Rand(seed);
  const run = await twoDays((e, at) => v.act(e, at, rand));
  const own = ownOf(control);
  const before = new Set(control.findings.filter(live).map((f) => f.fingerprint));
  return {
    id: v.id,
    false_positives: run.findings
      .filter((f) => live(f) && sevRank(f.severity.assigned) > sevRank("info") && own(f) && !before.has(f.fingerprint))
      .map((f) => `${f.rule_id} ${f.severity.assigned} ${f.title}`)
      .sort(),
  };
}
