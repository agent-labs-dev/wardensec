// Self-play: every technique's variants replayed through the full pipeline over the self-play estate, and scored the
// strict way — a variant is detected only when every (rule, check) it expects is met by a finding a customer is told
// about, at or above the expected severity, that cites one of the variant's own records.
import { type Finding, type FindingState, type RuleId, type Sev, sevRank } from "../model/index.js";
import { type FullPipeRun, memoryStore, runFullPipeline } from "../replay/fullpipe.js";
import { RULES } from "../rules/index.js";
import { Rand, seededRng } from "../testing/rng.js";
import { baseEstate, DAY_MS, ESTATE, type RawEstate, render } from "./estate.js";

export interface Expectation {
  rule: RuleId;
  title: string;
  // The least severity that counts: a finding filed below it is a miss. Never info, which alerts nobody.
  min: Exclude<Sev, "info">;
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
  // Every one of these must be met.
  expect: readonly Expectation[];
  // Quiet days before the attack day; absent, one. A check that compares against history needs MATURE_DAYS.
  prior_days?: number;
}

export interface Technique {
  rule: RuleId;
  // The ATT&CK technique ids of the rule's catalog sources this technique exercises.
  attck: readonly string[];
  variants: readonly Variant[];
}

export const T0 = Date.parse("2026-04-06T07:00:00Z");
// A base estate watched for longer than the week a behavioural check learns for.
export const MATURE_DAYS = 8;
const runId = (n: number): string => `01JSE1F00000000000000000${String(n).padStart(2, "0")}`;

export interface VariantFinding {
  check: string;
  state: FindingState;
  severity: Sev;
}

export interface VariantResult {
  id: string;
  // Whether every expectation was met.
  detected: boolean;
  // The findings that met an expectation, by rule and title.
  hits: string[];
  // The same findings, with the state and severity each was filed at.
  findings: VariantFinding[];
  check_codes: string[];
  // Every finding on the attack day that the control day does not carry, by rule and title, for the record.
  fresh: string[];
}

async function replay(act?: (e: RawEstate, at: number) => void, priorDays = 1): Promise<FullPipeRun> {
  const store = memoryStore();
  const rng = seededRng(29);
  for (let day = 0; day < priorDays; day++) {
    const at = T0 - (priorDays - 1 - day) * DAY_MS;
    await runFullPipeline({
      estate: ESTATE,
      clock: { now: () => at },
      store,
      rng,
      day: render(baseEstate(at), runId(day), at),
    });
  }
  const at = T0 + DAY_MS;
  const raw = baseEstate(at);
  act?.(raw, at);
  return runFullPipeline({
    estate: ESTATE,
    clock: { now: () => at },
    store,
    rng,
    day: render(raw, runId(priorDays), at),
  });
}

// The quiet day after the bootstrap: what the base estate alone produces, against which a variant's records and
// findings are told apart.
export function controlDay(): Promise<FullPipeRun> {
  return replay();
}

const live = (f: Finding): boolean => f.state !== "UNOBSERVED";
// The states a customer is told about. LEARNING is not one: a check still learning its baseline tells nobody.
const TOLD: ReadonlySet<FindingState> = new Set<FindingState>(["NEW", "CHANGED", "REOPENED", "BASELINE"]);
const label = (f: Finding): string => `${f.rule_id} ${f.title}`;
const byText = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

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
  const run = await replay((e, at) => v.act(e, at, rand), v.prior_days);
  return scoreVariant(v, run, control);
}

/** A variant's result from its attack day, told apart from the quiet day. */
export function scoreVariant(v: Variant, run: FullPipeRun, control: FullPipeRun): VariantResult {
  const own = ownOf(control);
  const before = new Set(control.findings.filter(live).map((f) => f.fingerprint));
  const meets = (x: Expectation, f: Finding): boolean =>
    TOLD.has(f.state) &&
    x.rule === f.rule_id &&
    x.title === f.title &&
    sevRank(f.severity.assigned) >= sevRank(x.min) &&
    (x.self === true ? !before.has(f.fingerprint) : own(f));
  const hits = run.findings.filter((f) => v.expect.some((x) => meets(x, f)));
  return {
    id: v.id,
    detected: v.expect.length > 0 && v.expect.every((x) => hits.some((f) => meets(x, f))),
    hits: hits.map(label).sort(),
    findings: hits
      .map((f) => ({ check: label(f), state: f.state, severity: f.severity.assigned }))
      .sort((a, b) => byText(`${a.check} ${a.severity} ${a.state}`, `${b.check} ${b.severity} ${b.state}`)),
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
  const run = await replay((e, at) => v.act(e, at, rand));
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
