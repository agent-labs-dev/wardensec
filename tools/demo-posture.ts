import type { PostureStory } from "../src/console/model/cases.js";

// The demo's ranked risks against its board, apart from the demo export's private-name guards.

/** An open board row, as the posture stories read it. */
export interface DemoBoardRow {
  readonly fid: string;
  readonly rule_id: string;
  readonly severity: string;
  readonly state: string;
}

const OPEN_ROW_STATES: ReadonlySet<string> = new Set(["NEW", "CHANGED", "REOPENED", "PERSISTING", "OPEN"]);
const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];

/** The demo's ranked risks against its board: what they close, and every open critical row behind one. */
export function demoPostureFacts(board: readonly DemoBoardRow[], posture: readonly PostureStory[]) {
  const open = board.filter((r) => OPEN_ROW_STATES.has(r.state));
  const ranked = [...posture].sort((a, b) => a.rank - b.rank);
  const behind = new Set(ranked.flatMap((p) => p.finding_ids as readonly string[]));
  return {
    open_findings: open.length,
    open_critical: open.filter((r) => r.severity === "critical").length,
    ranked: ranked.map((p) => ({ story: p.story_id, severity: p.severity.word, closes: p.finding_ids.length })),
    closed_by_ranked: open.filter((r) => behind.has(r.fid)).length,
    critical_not_ranked: open.filter((r) => r.severity === "critical" && !behind.has(r.fid)).map((r) => r.rule_id),
  };
}

/** What the demo's ranked risks get wrong about its board, or nothing. */
export function demoPostureViolations(board: readonly DemoBoardRow[], posture: readonly PostureStory[]): string[] {
  const out: string[] = [];
  const facts = demoPostureFacts(board, posture);
  for (const rule of new Set(facts.critical_not_ranked))
    out.push(`an open critical ${rule} finding is in no ranked risk`);
  const ids = new Set(board.filter((r) => OPEN_ROW_STATES.has(r.state)).map((r) => r.fid));
  const ranked = [...posture].sort((a, b) => a.rank - b.rank);
  for (const p of ranked) {
    for (const fid of p.finding_ids as readonly string[]) {
      if (!ids.has(fid)) out.push(`${p.story_id} closes ${fid}, which is not an open finding`);
    }
  }
  for (let i = 1; i < ranked.length; i++) {
    const a = SEVERITY_ORDER.indexOf((ranked[i - 1] as PostureStory).severity.word);
    const b = SEVERITY_ORDER.indexOf((ranked[i] as PostureStory).severity.word);
    if (b < a) out.push(`${(ranked[i] as PostureStory).story_id} ranks below a less severe risk`);
  }
  return out;
}
