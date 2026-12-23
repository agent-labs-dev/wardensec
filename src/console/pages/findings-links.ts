import { createHash } from "node:crypto";
import { type HistoryFact, historyFactWords } from "../../agent/jobs/triage.js";
import type { AgentLine, Case, LiveSnapshot, PostureStory, TriageRow } from "../model/cases.js";
import { POSTURE_THEMES } from "../model/cases.js";
import { caseHeadline } from "../words/contain.js";
import { CASE_ID } from "./case-words.js";

const FINDING_ID_SHAPE = /^f\/[1-9A-HJ-NP-Za-km-z]{10}$/;

/** Stable 12-hex problem key for exact drill-down from Overview's "worst 10" cards to Findings. */
export function problemKeyOf(ruleId: string, title: string): string {
  return createHash("sha256").update(`${ruleId}\u0000${title}`).digest("hex").slice(0, 12);
}

export interface ProblemLinkInput {
  readonly rule: string;
  readonly title: string;
  readonly rows: number;
  readonly first: { readonly fid: string; readonly account: { readonly id: string } };
  readonly regional?: boolean;
}

/**
 * Generate the exact drill-down href for an Overview problem card so clicking a card labelled
 * "3 findings" always lands on a Findings list containing those exact 3 findings.
 */
export function problemFindingsHref(problem: ProblemLinkInput, exactRuleMatch = false): string {
  if (problem.rows === 1 && FINDING_ID_SHAPE.test(problem.first.fid)) {
    return `/${problem.first.fid}`;
  }
  const q = new URLSearchParams();
  q.set("state", "open");
  q.set("rule", problem.rule);
  if (problem.regional === true) q.set("acct", problem.first.account.id);
  if (!exactRuleMatch) {
    q.set("handled", "no");
    q.set("problem", problemKeyOf(problem.rule, problem.title));
  }
  return `/findings?${q.toString()}`;
}

// the links the findings drill-down groups rows by, and the triage words a row may
// carry.

type Finding = { readonly fid: string; readonly severity: string; readonly state: string };

/** What the drill-down reads from the live snapshot. A narrow shape, so a test can hand it exactly what it means. */
export interface LinkSource {
  readonly cases: readonly Pick<Case, "case_id" | "status" | "phase" | "severity" | "headline" | "findings">[];
  readonly posture: readonly Pick<PostureStory, "story_id" | "rank" | "theme" | "finding_ids">[];
  readonly triage: readonly TriageRow[];
  readonly agent: AgentLine["state"] | null;
}

export function linkSourceOf(s: LiveSnapshot): LinkSource {
  const cases = s.cases.map((c) => ({
    case_id: c.case_id,
    status: c.status,
    phase: c.phase,
    severity: c.severity,
    headline: caseHeadline(c),
    findings: c.findings,
  }));
  return { cases, posture: s.posture, triage: s.triage ?? [], agent: s.agent.state };
}

// ---- the arrangement: how the rows are laid out, and which link is open ----

/** linked: rows under code-confirmed links, the rest worst first. rule: grouped by rule. all: every row, flat. */
export const VIEWS = ["linked", "rule", "all"] as const;
export type FindingsView = (typeof VIEWS)[number];
export const LINK_KINDS = ["case", "lineage", "theme", "story"] as const;
export type LinkKind = (typeof LINK_KINDS)[number];
export interface OpenLink {
  readonly kind: LinkKind;
  readonly key: string;
}
export interface Arrange {
  readonly view: FindingsView;
  readonly link: OpenLink | null;
}
export type ArrangeName = "view" | LinkKind;
export const DEFAULT_ARRANGE: Arrange = Object.freeze({ view: "linked", link: null });

const LINEAGE_KEY = /^(?:credential_lineage|session_lineage):[0-9a-f]{32}$/;
const STORY_ID = /^p\/[A-Za-z0-9_-]{1,64}$/;
const LINK_VALID: Readonly<Record<LinkKind, (v: string) => boolean>> = {
  case: (v) => CASE_ID.test(v),
  lineage: (v) => LINEAGE_KEY.test(v),
  theme: (v) => (POSTURE_THEMES as readonly string[]).includes(v),
  story: (v) => STORY_ID.test(v),
};

/**
 * The view and the open link, each checked against a closed list or a strict pattern. A bad value is named, never
 * echoed; two links at once is not one this screen drew, so neither is opened.
 */
export function parseArrange(query: URLSearchParams): Arrange & { ignored: ArrangeName[] } {
  const ignored: ArrangeName[] = [];
  const one = (name: ArrangeName, valid: (v: string) => boolean): string | null => {
    const all = query.getAll(name).filter((v) => v !== "");
    if (all.length === 0) return null;
    const v = all.length === 1 ? (all[0] ?? "") : "";
    if (valid(v)) return v;
    ignored.push(name);
    return null;
  };
  const view = (one("view", (v) => (VIEWS as readonly string[]).includes(v)) ?? "linked") as FindingsView;
  const links = LINK_KINDS.flatMap((kind) => {
    const key = one(kind, LINK_VALID[kind]);
    return key === null ? [] : [{ kind, key }];
  });
  return { view, link: links.length === 1 ? (links[0] ?? null) : null, ignored };
}

/** The query parameters of an arrangement, in one order; the default says nothing. */
export function arrangeParams(a: Arrange): [string, string][] {
  const out: [string, string][] = [];
  if (a.view !== "linked") out.push(["view", a.view]);
  if (a.link !== null) out.push([a.link.kind, a.link.key]);
  return out;
}

// ---- the theme of a rule ----

type Theme = PostureStory["theme"];
const FAMILIES: Readonly<Record<Theme, readonly string[]>> = {
  identity: [
    "V-001",
    "V-003",
    "V-004",
    "V-009",
    "V-010",
    "V-016",
    "V-017",
    "V-020",
    "V-022",
    "V-028",
    "V-033",
    "V-035",
    "V-040",
    "V-041",
    "V-043",
    "V-052",
  ],
  exposure: [
    "V-011",
    "V-013",
    "V-014",
    "V-015",
    "V-021",
    "V-026",
    "V-034",
    "V-037",
    "V-046",
    "V-047",
    "V-048",
    "V-049",
    "V-051",
    "V-100",
  ],
  logging: ["V-002", "V-019", "V-024", "V-025", "V-029", "V-044", "V-045", "V-050"],
  clusters: ["V-012", "V-014a", "V-023", "V-030", "V-031", "V-032"],
  data: ["V-005", "V-006", "V-007", "V-008", "V-018", "V-027", "V-036", "V-038"],
};
const FAMILY_THEME: ReadonlyMap<string, Theme> = new Map(
  (Object.entries(FAMILIES) as [Theme, readonly string[]][]).flatMap(([t, ids]) => ids.map((id) => [id, t] as const)),
);

/**
 * The risk theme a rule's findings count under: the rule family's own, so the Risks page's tally and the theme's
 * findings list are one count. A slice (V-0nna) takes its family's theme unless it has one of its own.
 */
export function themeOfRule(ruleId: string): Theme | null {
  return FAMILY_THEME.get(ruleId) ?? FAMILY_THEME.get(ruleId.replace(/[a-z]$/, "")) ?? null;
}

// ---- the links of each finding ----

const CASE_ORDER: Readonly<Record<Case["status"], number>> = {
  active_attack: 0,
  suspected: 1,
  contained: 2,
  closed: 3,
};

export interface FindingLinks {
  readonly case: LinkSource["cases"][number] | null;
  readonly lineage: string | null;
  readonly theme: PostureStory["theme"] | null;
  readonly stories: readonly string[];
  readonly triage: TriageRow | null;
}

/**
 * Every finding's code-confirmed links: worst case, lineage unit, theme, risks, triage unit. The theme is its rule's
 * (themeOfRule), as the tally counts it; a finding of no known rule takes its best-ranked story's theme.
 */
export function linksOf(
  src: LinkSource,
  ruleOf: (fid: string) => string | undefined = () => undefined,
): (fid: string) => FindingLinks {
  const cases = new Map<string, LinkSource["cases"][number]>();
  for (const c of [...src.cases].sort((a, b) => CASE_ORDER[a.status] - CASE_ORDER[b.status])) {
    if (!CASE_ID.test(c.case_id)) continue;
    for (const f of c.findings) if (!cases.has(f)) cases.set(f, c);
  }
  const themes = new Map<string, PostureStory["theme"]>();
  const stories = new Map<string, string[]>();
  for (const p of [...src.posture].sort((a, b) => a.rank - b.rank)) {
    for (const f of p.finding_ids) {
      if (!themes.has(f)) themes.set(f, p.theme);
      const have = stories.get(f);
      if (have === undefined) stories.set(f, [p.story_id]);
      else if (!have.includes(p.story_id)) have.push(p.story_id);
    }
  }
  const triage = new Map<string, TriageRow>();
  for (const t of src.triage) for (const f of t.finding_ids) if (!triage.has(f)) triage.set(f, t);
  const lineage = new Map<string, string>();
  for (const t of src.triage) {
    if (!LINEAGE_KEY.test(t.unit_key)) continue;
    for (const f of t.finding_ids) if (!lineage.has(f)) lineage.set(f, t.unit_key);
  }
  return (fid) => {
    const rule = ruleOf(fid);
    const own = rule === undefined ? null : themeOfRule(rule);
    return {
      case: cases.get(fid) ?? null,
      lineage: lineage.get(fid) ?? null,
      theme: own ?? themes.get(fid) ?? null,
      stories: stories.get(fid) ?? [],
      triage: triage.get(fid) ?? null,
    };
  };
}

/** Whether a finding belongs to the open link. */
export function inLink(l: FindingLinks, link: OpenLink): boolean {
  if (link.kind === "case") return l.case?.case_id === link.key;
  if (link.kind === "lineage") return l.lineage === link.key;
  if (link.kind === "story") return l.stories.includes(link.key);
  return l.theme === link.key;
}

const LOUD = new Set(["critical", "high"]);

/** The one group a row folds under on the linked view, or null when it stays a row. */
export function foldOf(f: Finding, l: FindingLinks, open: boolean): OpenLink | null {
  if (!open) return null;
  if (l.case !== null) return { kind: "case", key: l.case.case_id };
  if (LOUD.has(f.severity)) return null;
  if (l.lineage !== null) return { kind: "lineage", key: l.lineage };
  if (l.theme !== null) return { kind: "theme", key: l.theme };
  return null;
}

// ---- triage words ----

/** Agent states under which no triage call is shown (A3.4): there is none to show. */
const NO_TRIAGE: ReadonlySet<string> = new Set(["rules_only", "tripped"]);

export function triageShown(agent: LinkSource["agent"]): boolean {
  return agent !== null && !NO_TRIAGE.has(agent);
}

/** The short words for a row, from code's counts; never "expected", never "safe". */
function shortFact(fact: HistoryFact): string {
  switch (fact.kind) {
    case "seen_before":
      return `seen on ${fact.network_days} of ${fact.of_days} days`;
    case "deployer_iac":
      return "a recorded stack operation";
    case "keeper_disposition":
      return "signed for before";
  }
}

export const NEEDS_LOOK = "needs a look";

/**
 * A row's triage words: the counted fact of a matches_history call, or "needs a look". A fact is never shown on a
 * critical or high finding or on a case member: there the row says it needs a look, whatever the call was.
 */
export function triageWords(f: Finding, l: FindingLinks): { short: string; full: string } | null {
  const t = l.triage;
  if (t === null) return null;
  const contested = t.contested ? " · contested" : "";
  if (t.call !== "matches_history" || t.fact === null || LOUD.has(f.severity) || l.case !== null) {
    return { short: NEEDS_LOOK, full: "Triage found nothing in the history that accounts for this." };
  }
  return { short: `${shortFact(t.fact)}${contested}`, full: historyFactWords(t.fact) };
}
