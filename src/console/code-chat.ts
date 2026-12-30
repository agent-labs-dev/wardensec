import { installedAiWords, installedInvestigationLanes } from "../authority/scanner-ai.js";
import { RunId } from "../model/primitives.js";
import { SIGNED_LANE_SPEND_UNAVAILABLE } from "../model/scanner-words.js";
import { errorInfo } from "../obs/errors.js";
import { projectRefs } from "../rules/evidence-view.js";
import { readCallersOn } from "./decoy-callers.js";
import { findingRecord, sweptWholeBoard } from "./finding-record.js";
import { fixedWords, homeCosts, money, monthWords } from "./home/costs.js";
import { lastCaseList, readLive } from "./live-read.js";
import { runAccountReads, runRuleSummary } from "./model/account-reads.js";
import { readCaseLane } from "./model/case-freshness.js";
import { type ChatAnswer, type LiveSnapshot, quarantineShown, type Sentence } from "./model/cases.js";
import { completenessOf } from "./model/completeness.js";
import { suspectedHeadline } from "./now.js";
import { caseName, casePath, caseRef, caseTitle, laneCycleWords } from "./pages/case-words.js";
import { findingFix, trailBackOf } from "./pages/finding.js";
import { actorAnchor } from "./pages/swarm-svg.js";
import { advisoryChatAnswer, advisoryQuestionId, advisoryState } from "./pages/vuln-advisory.js";
import { readFootprint } from "./routes/footprint.js";
import type { ConsoleDeps } from "./types.js";
import { EXAMPLES, W } from "./words/code-chat.js";
import { caseHeadline } from "./words/contain.js";
import { HOURLY_WORDS } from "./words/hourly.js";
import { CASE_STATUS_WORDS } from "./words/status.js";
import { ADVISORY_WORDS } from "./words/vuln-detail.js";
import { VULN_PAGE_WORDS } from "./words/vulns.js";
import { isoSecondWords } from "./words/when.js";

const CASES = "/cases";
const COVERAGE = "/settings#watching";
const FINDINGS = "/findings";
const COSTS = "/install#footprint";
const MAX_RESULTS = 12;
type Kind = keyof typeof EXAMPLES;
const QUESTIONS: readonly [Kind, RegExp | typeof advisoryQuestionId, string][] = [
  ["attacks", /^is anything attacking us now$/i, CASES],
  ["case", /^(?:what happened in case |tell me about case |case )(.+)$/i, CASES],
  ["creator", /^who created (?:the )?(?:iam )?role (.+)$/i, CASES],
  [
    "identity",
    /^(?:(?:tell me about|show me|what is|who is) (?:the )?)?(?:identity |(?:iam user|role session|federated user) )(.+)$/i,
    CASES,
  ],
  ["role", /^(?:(?:tell me about|show me|what is) (?:the )?)?(?:iam )?role (.+)$/i, CASES],
  [
    "events",
    /^(?:what changed|what happened|show (?:me )?events)(?: in)? (?:the )?last (?:(\d{1,2}) )?hours?$/i,
    CASES,
  ],
  ["coverage", /^(?:coverage|what is (?:the )?coverage|what can warden see)$/i, COVERAGE],
  ["remediation", /^(?:how do i fix|remediation for) (?:finding )?((?:f\/)?[1-9A-HJ-NP-Za-km-z]{10})$/i, FINDINGS],
  ["costs", /^(?:costs?|what does warden cost(?: to run)?)$/i, COSTS],
  ["help", /^(?:help|what can i ask)$/i, "/chat"],
  ["advisory", advisoryQuestionId, "/vulnerabilities"],
];

function parse(question: string): { kind: Kind | "unknown"; name: string } {
  const q = question.trim().replace(/\?$/, "").trimEnd();
  for (const [kind, matcher] of QUESTIONS) {
    const match = typeof matcher === "function" ? matcher(q) : matcher.exec(q);
    if (match === null) continue;
    const name = typeof match === "string" ? match : (match[1] ?? "").trim().replace(/^"(.+)"$/, "$1");
    if (kind === "events" && name !== "" && !(Number(name) >= 1 && Number(name) <= 24)) break;
    return { kind, name };
  }
  return { kind: "unknown", name: q };
}

function line(words: string | Sentence, ...links: string[]) {
  return { sentence: typeof words === "string" ? (words.match(/[\s\S]{1,600}/g) ?? [""]) : words, links };
}
type Line = ReturnType<typeof line>;

function unsupported(question: string): Line {
  const caseId = /(?:^|\s)(?:k\/|case\s+)([0-9a-f]{64})(?![a-z0-9])/i.exec(question)?.[1];
  const findingId = /(?:^|\s)(?:f\/|finding\s+)([1-9A-HJ-NP-Za-km-z]{10})(?![a-z0-9])/i.exec(question)?.[1];
  if (caseId !== undefined)
    return line("Open the case timeline and its cited evidence.", `${casePath(caseId.toLowerCase())}#timeline`);
  if (findingId !== undefined)
    return line("Open the finding for its recorded evidence and fix instructions.", `/f/${findingId}`);
  if (/\b(?:findings?|remediat\w*|fix)\b/i.test(question))
    return line("Open Findings for recorded evidence and fix instructions.", FINDINGS);
  if (/\b(?:coverage|scop\w*|collect\w*|watches|watching)\b/i.test(question))
    return line("Open Watch settings for the recorded scope.", COVERAGE);
  if (/\b(?:costs?|charges?|billing|spend)\b/i.test(question))
    return line("Open the install footprint for its recorded cost estimates.", COSTS);
  return line("Open Cases for the timelines and cited evidence.", CASES);
}

function help(deps: ConsoleDeps, unknown?: string) {
  const examples = QUESTIONS.map(([kind, , source]) => line(EXAMPLES[kind], source));
  if (unknown !== undefined) return [line(W.unknown, "/chat"), unsupported(unknown), ...examples];
  const held = lastCaseList(deps);
  if (!held) return [...examples, line(W.casesLink, CASES)];
  const cases = [line(W.record(held.at), CASES)];
  for (let i = 0; i < held.ids.length; i += 5) {
    const ids = held.ids.slice(i, i + 5);
    cases.push(line(ids.map(caseRef).join(", "), ...ids.map(casePath)));
  }
  return [...examples, ...cases, line(W.casesLink, CASES)];
}

function namedCase(snapshot: LiveSnapshot, name: string) {
  const ref = name.toLowerCase().replace(/^k\//, "");
  const matchesId = (id: string): boolean => id === ref || (/^[a-f0-9]{8,12}$/.test(ref) && id.startsWith(ref));
  const matches = snapshot.cases.filter(
    (c) => matchesId(c.case_id) || caseTitle(c) === name || caseName(c) === name || c.merged_from.some(matchesId),
  );
  const c = matches[0];
  if (!c || matches.length > 1) return [line(c ? W.caseMany : W.caseMiss, CASES)];
  return [
    line(caseHeadline(c), casePath(c.case_id)),
    line(W.caseState(CASE_STATUS_WORDS[c.status], c.updated_at), casePath(c.case_id)),
  ];
}

function openCaseRecords(snapshot: LiveSnapshot) {
  const active = snapshot.cases.filter((c) => c.status === "active_attack");
  const suspected = snapshot.cases.filter((c) => c.status === "suspected");
  const cases = [...active, ...suspected];
  if (cases.length === 0) return [line(W.noOpenCases, CASES)];
  return [
    ...(suspected.length === 0 ? [] : [line(suspectedHeadline(suspected), CASES)]),
    ...cases.slice(0, MAX_RESULTS).map((c) => {
      const headline = caseHeadline(c);
      const status = `${CASE_STATUS_WORDS[c.status]}. `;
      return line(headline.length < 40 ? [status, ...headline] : headline, casePath(c.case_id));
    }),
    ...(cases.length > MAX_RESULTS ? [line(W.moreCases, CASES)] : []),
  ];
}

function matchesName(value: string, name: string) {
  const shown = quarantineShown(value);
  return value === name || shown === name || shown.slice(1, -1) === name;
}

function creations(snapshot: LiveSnapshot, name: string) {
  return snapshot.cases.flatMap((c) =>
    c.evidence.flatMap((e) => {
      if (
        e.name !== "CreateRole" ||
        e.source !== "cloudtrail" ||
        e.fields.some((f) => f.field === "outcome" && f.value.estate === "refused")
      )
        return [];
      const edge = c.swarm?.edges.find((x) => x.evidence === e.id && x.how === "created");
      const actor = c.actors.find((a) => a.actor_id === edge?.to && a.what === "IAM role");
      const role = e.fields.find((f) => f.field === "roleName")?.value ?? actor?.value;
      const caller =
        e.fields.find((f) => f.field === "userIdentity")?.value ??
        c.actors.find((a) => a.actor_id === edge?.from)?.value;
      if (!role || !caller || !matchesName(role.estate, name)) return [];
      return [
        {
          id: e.event_id ?? e.id,
          account: e.account,
          answer: line(W.created(caller, role, e.at), `${casePath(c.case_id)}#ev-${e.id.slice(3)}`),
        },
      ];
    }),
  );
}

function namedIdentity(snapshot: LiveSnapshot, name: string, kind: "role" | "identity" | "creator") {
  if (kind === "creator") {
    const hits = creations(snapshot, name);
    if (hits.length > 0) {
      const distinct = new Set(hits.map((x) => `${x.account}/${x.id}`));
      return [
        ...(distinct.size > 1 ? [line(W.creatorMany, CASES)] : []),
        ...hits.slice(0, MAX_RESULTS).map((x) => x.answer),
      ];
    }
    return [line(W.creatorMiss, CASES)];
  }
  const hits = snapshot.cases.flatMap((c) =>
    c.actors
      .filter((a) =>
        kind === "role"
          ? (a.what === "IAM role" && matchesName(a.value.estate, name)) ||
            ((a.kind === "session" || a.what === "Role session") &&
              a.value.estate.includes("/") &&
              matchesName(a.value.estate.split("/")[0] ?? "", name))
          : ["principal", "session", "access_key", "workload"].includes(a.kind) && matchesName(a.value.estate, name),
      )
      .map((a) => ({
        key: `${a.account}/${a.actor_id}`,
        answer: line(
          W.seen(a.what, a.value, a.last_seen),
          `${casePath(c.case_id)}#${actorAnchor(a.actor_id)}`,
          ...c.findings.slice(0, 3).map((id) => `/${id}`),
        ),
      })),
  );
  const timeline = snapshot.cases.flatMap((c) => {
    if (hits.some((hit) => hit.answer.links.some((href) => href.startsWith(`${casePath(c.case_id)}#`)))) return [];
    for (const row of c.timeline) {
      if (row.proposed_by === "agent") continue;
      const value = row.sentence.find((part, index, sentence) => {
        if (typeof part === "string") return false;
        const prefix = sentence[index - 1];
        if (typeof prefix !== "string") return false;
        if (kind !== "role") {
          return (
            /(?:role(?: session)?|IAM user|federated user|access key) $/i.test(prefix) && matchesName(part.estate, name)
          );
        }
        if (/role session $/i.test(prefix)) return matchesName(part.estate.split("/")[0] ?? "", name);
        return /role $/i.test(prefix) && matchesName(part.estate, name);
      });
      if (value === undefined || typeof value === "string") continue;
      return [
        line(W.seenInTimeline(value, row.at), casePath(c.case_id), ...c.findings.slice(0, 3).map((id) => `/${id}`)),
      ];
    }
    return [];
  });
  if (hits.length === 0 && timeline.length === 0) return [line(W.identityMiss, CASES)];
  return [
    ...(new Set(hits.map((x) => x.key)).size > 1 ? [line(W.identityMany, CASES)] : []),
    ...[...hits.map((x) => x.answer), ...timeline].slice(0, MAX_RESULTS),
  ];
}

function recentEvents(snapshot: LiveSnapshot, now: Date, hours: number) {
  const start = now.getTime() - hours * 3_600_000;
  const end = Math.min(now.getTime(), Date.parse(snapshot.at));
  const within = (at: string) => Date.parse(at) >= start && Date.parse(at) <= end;
  const hits = snapshot.cases
    .flatMap((c) => [
      ...(within(c.opened_at)
        ? [
            {
              opening: true,
              at: c.opened_at,
              answer: line(W.caseOpened(caseRef(c.case_id), c.opened_at), casePath(c.case_id)),
            },
          ]
        : []),
      ...c.timeline
        .filter((e) => e.proposed_by !== "agent" && within(e.at))
        .map((e) => ({
          opening: false,
          at: e.at,
          answer: line(
            e.sentence.length < 40 ? [`${isoSecondWords(e.at)}. `, ...e.sentence] : e.sentence,
            ...[...new Set(e.cites)].map((id) => `${casePath(c.case_id)}#ev-${id.slice(3)}`),
          ),
        })),
    ])
    .sort((a, b) => Number(b.opening) - Number(a.opening) || Date.parse(b.at) - Date.parse(a.at));
  const dated = hits
    .slice(0, MAX_RESULTS)
    .sort((a, b) => Date.parse(b.at) - Date.parse(a.at))
    .map((hit) => hit.answer);
  return [
    ...(hits.length > MAX_RESULTS ? [line(W.limitedEvents(MAX_RESULTS), CASES)] : []),
    ...(dated.length ? dated : [line(W.noEvents, CASES)]),
    ...(end < now.getTime() ? [line(W.afterRecord, "/install#health")] : []),
  ];
}

async function coverage(deps: ConsoleDeps) {
  const raw = await deps.store.dashboard();
  if (!raw) return [line(W.coverageNone, COVERAGE)];
  const run = RunId.safeParse(raw.run.run_id);
  const source = run.success ? `/runs/${run.data}` : COVERAGE;
  await readCallersOn(deps, raw);
  const board = sweptWholeBoard(raw);
  const [accountReads, rules] = await Promise.allSettled([
    runAccountReads({ deps }, raw),
    runRuleSummary({ deps }, raw),
  ]);
  const result = completenessOf(board, {
    accountReads: accountReads.status === "fulfilled" ? accountReads.value : null,
    rules: rules.status === "fulfilled" ? rules.value : null,
  });
  return [
    line(result.sentence, source),
    ...(accountReads.status === "rejected" ? [line(W.accountsUnread, source)] : []),
    ...(rules.status === "rejected" ? [line(W.rulesUnread, source)] : []),
    ...result.extra.slice(0, MAX_RESULTS).map((g) => line(g.what, source)),
    ...(raw.coverage.receipts.length === 0 ? [line(W.coverageNone, source)] : []),
  ];
}

async function remediation(deps: ConsoleDeps, id: string) {
  const full = await deps.store.dashboard();
  if (!full) return [line(W.noBoard, FINDINGS)];
  await readCallersOn(deps, full);
  const record = await findingRecord(deps, sweptWholeBoard(full), id);
  if (record === "unread") return [line(W.findingUnread, FINDINGS)];
  if (!record) return [line(W.findingNone, FINDINGS), line(W.record(full.run.finished), FINDINGS)];
  const href = `/f/${id.slice(2)}`;
  const read = projectRefs(record.finding).some((ref) => ref.startsWith("t/")) ? await readLive({ deps }) : null;
  const snap = read?.kind === "ok" ? read.snap : null;
  const fix = findingFix(record.finding, trailBackOf(snap, record.finding));
  return [
    ...(read?.kind === "unread" ? [line(W.findingSnapshotUnread, href)] : []),
    ...(record.older ? [line(HOURLY_WORDS.earlier_finding, href)] : []),
    ...(record.hourlyUnread ? [line(W.hourlyUnread, href)] : []),
    line(fix?.trim() || W.noFix, href),
    line(W.record(record.board.run.finished), href),
    ...(snap ? [line(W.record(snap.at), CASES)] : []),
  ];
}

async function costs(deps: ConsoleDeps) {
  const [read, inv] = await Promise.all([readLive({ deps }), readFootprint({ deps })]);
  const snap = read.kind === "ok" ? read.snap : null;
  const f = snap?.footprint ?? null;
  const inventory = inv.kind === "inventory" ? inv.inventory : null;
  const value = homeCosts({
    inventory: inventory?.totals ?? null,
    footprint: f,
    installed: deps.config.installedScanner ?? false,
  });
  const estimate =
    inventory !== null ||
    (f && (f.usd_month_fixed > 0 || f.lines.some((l) => l.place !== "bedrock" && l.usd_month !== null)));
  const lines: Line[] = [];
  if (inv.kind === "unread") lines.push(line(W.inventoryUnread, COSTS));
  if (value.fixed && estimate) {
    lines.push(line(fixedWords(value.fixed), COSTS));
    if (!deps.config.installedScanner && !inventory && f?.price_source) lines.push(line(f.price_source, COSTS));
    if (inventory) lines.push(line(W.record(inventory.at), COSTS));
  } else if (inv.kind !== "unread" && read.kind !== "unread") lines.push(line(W.costNone, COSTS));
  if (deps.config.installedScanner) {
    const fold = await deps.authority?.fold().catch(() => null);
    return [
      ...lines,
      line(installedInvestigationLanes(fold) ? SIGNED_LANE_SPEND_UNAVAILABLE : installedAiWords(fold), COSTS),
    ];
  }
  if (!snap || !f) return [...lines, line(read.kind === "unread" ? W.spendUnread : W.noSpend, COSTS)];
  if (value.total !== null && estimate) lines.push(line(W.total(money(value.total)), COSTS));
  if (value.month) lines.push(line(monthWords(value.month), COSTS));
  lines.push(line(W.spend(money(f.models.today_usd), money(f.models.ceiling_day_usd), snap.at), COSTS));
  return lines;
}

async function advisory(deps: ConsoleDeps, now: Date, id: string) {
  const state = await advisoryState({ deps, now }, id);
  const href = `/vulnerabilities/a/${id}`;
  if (state.kind === "unread")
    return [line(state.sentence ?? ADVISORY_WORDS.unread, href), ...(state.at ? [line(W.record(state.at), href)] : [])];
  if (state.kind === "first_run") return [line(VULN_PAGE_WORDS.first_run, href)];
  if (state.kind === "not_found")
    return [line(ADVISORY_WORDS.not_found, href), line(state.at ? W.record(state.at) : W.noDate, href)];
  const answer = advisoryChatAnswer(state.model);
  return [...answer.answer, ...answer.could_not_check]
    .map((s) => line(s, href))
    .concat(line(state.model.observed_at ? W.record(state.model.observed_at) : W.noDate, href));
}

async function answer(deps: ConsoleDeps, q: string, now: Date): Promise<Line[]> {
  const { kind, name } = parse(q);
  if (kind === "help" || kind === "unknown") return help(deps, kind === "unknown" ? name : undefined);
  if (kind === "costs") return costs(deps);
  if (kind === "advisory") return advisory(deps, now, name);
  if (kind === "coverage" || kind === "remediation") {
    try {
      return kind === "coverage" ? await coverage(deps) : await remediation(deps, `f/${name.replace(/^f\//i, "")}`);
    } catch (e) {
      deps.log.debug("console.read.failed", { read: "chat_records", error: errorInfo(e) });
      return [kind === "coverage" ? line(W.coverageUnread, COVERAGE) : line(W.findingUnread, FINDINGS)];
    }
  }
  const read = await readLive({ deps });
  if (read.kind !== "ok") return [line(read.kind === "unread" ? W.snapshotUnread : W.snapshotNone, CASES)];
  const s = read.snap;
  const lines =
    kind === "attacks"
      ? openCaseRecords(s)
      : kind === "case"
        ? namedCase(s, name)
        : kind === "events"
          ? recentEvents(s, now, Number(name || 1))
          : namedIdentity(s, name, kind);
  const behind = now.getTime() - Date.parse(s.at) >= 5 * 60_000;
  const creatorMiss = kind === "creator" && lines.some((row) => row.sentence[0] === W.creatorMiss);
  const lane = creatorMiss && deps.config.installedScanner ? await readCaseLane(deps, now.getTime()) : undefined;
  const misses = [W.caseMiss, W.creatorMiss, W.identityMiss];
  return [
    ...lines.map((row) =>
      behind && misses.some((words) => row.sentence[0] === words) ? line(W.behind, "/install#health") : row,
    ),
    ...(creatorMiss
      ? [
          line(
            "The available case records cannot establish whether this role's CreateRole call was covered. Check Watch scope and CloudTrail in the role's account.",
            COVERAGE,
          ),
        ]
      : []),
    ...(lane === undefined || lane.kind === "observed" ? [] : [line(laneCycleWords(lane), "/install#health")]),
    line(W.record(s.at), CASES),
  ];
}

export function recordsChat(deps: ConsoleDeps) {
  return async (q: string, now: Date): Promise<ChatAnswer> => {
    const lines = await answer(deps, q, now);
    return {
      answer: lines.map((l) => l.sentence),
      records: lines.map((l) => l.links),
      intent: "explain",
      plan_id: null,
      cited: [],
      could_not_check: [],
    };
  };
}
