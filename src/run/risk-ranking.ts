import { type LiveSnapshot, type PostureStory, RANKED_FINDING_IDS_MAX, sentenceParts } from "../console/model/cases.js";
import { themeOfRule } from "../console/pages/findings-links.js";
import { RANK_WORDS, rankEvidenceWords } from "../console/words/posture.js";
import { isAlertRecord, rowWhat } from "../console/words/row.js";
import { unreadSentences } from "../console/words/unread.js";
import { CREDENTIAL_DETECTOR_IDS, detect } from "../fieldpolicy/detectors.js";
import { beforeWatch } from "../intel/cases.js";
import { compareRank, rankOf } from "../intel/harden-rank.js";
import type { CaseIndex } from "../model/case-index.js";
import type { EvidenceRecord } from "../model/evidence.js";
import type { Finding } from "../model/finding.js";
import { isOwnFinding } from "../model/own-finding.js";
import { sevRank } from "../model/primitives.js";
import { copyFor, observationTitle } from "../render/templates.js";
import { eventAhash } from "../rules/build.js";
import { passThroughOf } from "../rules/pass-through.js";
import { guardDutyTypeOf, isOpen } from "./digest.js";
import type { RunArtifacts } from "./lifecycle.js";
import type { CasesResult } from "./steps/common.js";

type Ranking = Pick<LiveSnapshot, "posture" | "risk_ranking">;
const RANKING = "watch.risk-ranking";

/** The value, or nothing when the secret check hides it. */
function safeValue(value: string): string | undefined {
  if (/^wd[-_]withheld[-_]/.test(value)) return undefined;
  const hit = detect(value, {});
  return hit && (CREDENTIAL_DETECTOR_IDS.has(hit.detector) || hit.detector === "instruction_bait") ? undefined : value;
}

/** What is wrong in plain words. The snapshot holds no names: the page takes them from the board. */
function plainWords(f: Finding, alert: string | null): string {
  const title = safeValue(observationTitle(f.rule_id, f.title));
  if (title === undefined) return RANK_WORDS.hidden;
  const what = rowWhat({ rule_id: f.rule_id, title: alert === null ? title : `${title} · ${alert}` });
  return `${what.charAt(0).toUpperCase()}${what.slice(1)}.`;
}

/** Call after the full run's findings and coverage have landed, before the agents stage. */
export function recordRiskRanking(
  a: RunArtifacts,
  cases: CasesResult,
  index: CaseIndex,
  evidence: readonly EvidenceRecord[],
): Ranking | undefined {
  const manifest = a.manifest;
  if (manifest === undefined || manifest.profile !== "full") return undefined;

  const savedEvidence = new Map(evidence.map((e) => [e.eid, e.ahash]));
  const citedEvents = new Set(
    a.findings.flatMap((f) => f.evidence.filter((e) => e.ref.startsWith("t/")).map((e) => e.ref)),
  );
  for (const event of a.events) {
    if (citedEvents.has(event.tid)) savedEvidence.set(event.tid, eventAhash(event));
  }
  const activeCase = new Map<string, string>();
  const activeHashes = new Set(index.cases.filter((c) => c.status === "active_attack").map((c) => c.case_sha256));
  for (const { case: c, case_sha256 } of cases.cases) {
    if (!activeHashes.has(case_sha256) || c.status !== "active_attack") continue;
    for (const id of c.findings) {
      const prior = activeCase.get(id);
      if (prior === undefined || c.case_id < prior) activeCase.set(id, c.case_id);
    }
  }
  let missingEvidence = 0;
  let missingTheme = 0;
  let historical = 0;
  const ranked = a.findings
    .flatMap((f) => {
      if (!isOpen(f) || isOwnFinding(f)) return [];
      if (beforeWatch(f) && !(f.rule_id === "V-019" && f.facts.native_open === true)) {
        historical++;
        return [];
      }
      const theme = themeOfRule(f.rule_id);
      if (theme === null) {
        missingTheme++;
        return [];
      }
      const citations = [...new Set(f.evidence.map((e) => e.ref))].sort();
      if (citations.length === 0 || f.evidence.some((e) => savedEvidence.get(e.ref) !== e.ahash_at_eval)) {
        missingEvidence++;
        return [];
      }
      return [
        {
          id: f.finding_id,
          rank: rankOf([f], { exploited: activeCase.has(f.finding_id) ? [f.finding_id] : [] }),
          f,
          alert: guardDutyTypeOf(f),
          citations,
          theme,
          fix: copyFor(f).fix,
        },
      ];
    })
    .sort(
      (a, b) =>
        sevRank(b.f.severity.assigned) - sevRank(a.f.severity.assigned) ||
        // In one severity, another service's alerts that Warden has not confirmed come last (rules/pass-through.ts).
        Number(passThroughOf(a.f) !== undefined) - Number(passThroughOf(b.f) !== undefined) ||
        compareRank(a.rank, b.rank, a.id, b.id),
    );

  type Group = [(typeof ranked)[number], ...(typeof ranked)[number][]];
  const groups: Group[] = [];
  const tailByRemedy = new Map<string, Group>();
  for (const row of ranked) {
    const key = JSON.stringify([row.f.rule_id, row.f.title, row.alert, row.fix]);
    const group = tailByRemedy.get(key);
    if (group === undefined || group.length === 200) {
      const next: Group = [row];
      tailByRemedy.set(key, next);
      groups.push(next);
    } else group.push(row);
  }
  const rankedGroups = [...groups.values()];
  const posture = rankedGroups.slice(0, 20).map((group, index): PostureStory => {
    const [first] = group;
    const { f, alert, theme, citations, fix } = first;
    // The lead is the worst member by severity; an attack case on any member still ranks and explains the group.
    const exploited = group.filter((row) => activeCase.has(row.id)).map((row) => row.id);
    const rank = rankOf(
      group.map((row) => row.f),
      { exploited },
    );
    const what = sentenceParts(plainWords(f, alert));
    const impact = new Set(
      group.flatMap(({ f: member }) =>
        member.resources
          .filter((r) => !isAlertRecord(r))
          .map(({ type, handle }) => JSON.stringify([member.account, member.region, member.cluster, type, handle])),
      ),
    );
    const why = rankEvidenceWords(
      rank,
      f.region,
      f.resources[0] === undefined ? undefined : safeValue(f.resources[0].handle),
      f.severity.assigned,
      passThroughOf(f)?.provider,
    );
    if (impact.size > 1) why.push(RANK_WORDS.applies(impact.size));
    return {
      story_id: `p/${f.finding_id.slice(2)}`,
      rank: index + 1,
      theme,
      severity: {
        word: f.severity.assigned,
        because: what,
        confidence: {
          level: "weak",
          basis: {
            statements_confirmed: 0,
            claim_kinds: 0,
            evidence_records: citations.length,
            independent_sources: 0,
            undecidable: 0,
          },
        },
      },
      sentence: what,
      why,
      fix: sentenceParts(fix),
      closes: { findings: group.length, paths: 0 },
      finding_ids: group.map((row) => row.id),
    };
  });
  const gaps = unreadSentences(manifest.coverage.receipts);
  const exclusions = [
    ...(missingEvidence === 0 ? [] : [RANK_WORDS.missing_evidence(missingEvidence)]),
    ...(missingTheme === 0 ? [] : [RANK_WORDS.missing_theme(missingTheme)]),
    ...(historical === 0 ? [] : [RANK_WORDS.historical(historical)]),
  ];
  if (exclusions.length > 0) {
    const note = exclusions.join(" ");
    const last = gaps.at(-1);
    if (last && gaps.length === 12) last.push(` ${note}`);
    else gaps.push([note]);
  }
  const ranking = {
    posture,
    risk_ranking: {
      started_at: manifest.started,
      count: rankedGroups.length,
      remaining: rankedGroups.slice(posture.length, posture.length + RANKED_FINDING_IDS_MAX).map(([first]) => first.id),
      gaps,
    },
  };
  a.extra.set(RANKING, ranking);
  return ranking;
}

export function recordedRiskRanking(a: RunArtifacts): Ranking | undefined {
  return a.extra.get(RANKING) as Ranking | undefined;
}
