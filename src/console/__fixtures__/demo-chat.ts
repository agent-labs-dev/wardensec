import {
  type Case,
  type ChatAnswer,
  ChatAnswer as ChatAnswerSchema,
  type ChatContext,
  type ChatIntent,
  type ChatResponder,
  CONFIDENCE_WORDS,
  type LiveSnapshot,
  type PlanView,
  type Sentence,
  say,
} from "../model/cases.js";
import { fixedWords, homeCosts, money, monthWords, spendWords } from "../pages/insights.js";
import { CONFIDENCE_PLAIN } from "../pages/severity.js";

// DEMO ONLY (tools/console-local.ts). A scripted chat responder that answers from the scenario's live records and
// nothing else: every sentence is a record's own sentence or a product template over the records' counts, and every
// answer cites the evidence it read. It stands where the lead model runs in production, and keeps the same rules: the
// keeper's words choose an intent and never become an instruction to anything; an intercept or a patch returns the plan
// the case already has, built by code; it never answers "safe".

// A buyer's three questions the recording answers from its own records: is it real, what does it cost, how does it
// install. They are told apart first, so "how do I know this is real" never reads as a status question.
const FALSE_POSITIVE =
  /\b(false (positive|alarm)|real|really|sure|certain|prove|proof|trust|right about|believe|know (it|this))\b/;
const COST = /\b(cost|costs|price|pricing|spend|bill|billing|expensive|cheap|how much|pay|money|budget)\b/;
const INSTALL = /\b(install|installs|installed|set ?up|deploy|get started|onboard|try it)\b/;
// Whether data left: "Is my customer data safe?", "Was anything stolen?".
const DATA = /\b(stolen|steal|stole|exfiltrat\w*|copied|taken|customer data|my data|our data|data (is |are )?safe)\b/;
const INTERCEPT = /\b(block|stop|contain|kill|cut (them|it) off|lock|quarantine|intercept|shut|isolate|halt|freeze)\b/;
const PATCH = /\b(fix|patch|close|secure|harden|rotate|prevent|hole|remediate)\b/;
const STATUS = /\b(status|contained|left|progress|done|where are we|remaining|update|so far)\b/;
const CHANGED = /\b(changed?|changes|last hour|happened since|new since|recent(ly)?)\b/;

/** the order answerFor tells questions apart in, and the words of each. The static demo carries these same expressions
 * to its client, so a typed question is answered with what this responder answered for its kind.
 */
export const DEMO_CHAT_KINDS = [
  ["false_positive", FALSE_POSITIVE],
  ["cost", COST],
  ["install", INSTALL],
  ["data", DATA],
  ["intercept", INTERCEPT],
  ["patch", PATCH],
  ["changed", CHANGED],
  ["status", STATUS],
] as const;
export type DemoChatKind = (typeof DEMO_CHAT_KINDS)[number][0] | "explain";

/** The question the static demo records for each kind, the same words its fallback offers as buttons. */
export const DEMO_CHAT_QUESTIONS: Readonly<Record<DemoChatKind, string>> = {
  explain: "What is happening?",
  intercept: "Block them",
  patch: "Patch the hole",
  changed: "What changed in the last hour?",
  status: "What is the status?",
  false_positive: "How do I know this is not a false positive?",
  cost: "What does Warden cost to run?",
  install: "How do I install it?",
  data: "Is my customer data safe?",
};

/** Which of answerFor's branches a question takes (the case and the plans aside). */
export function demoChatKind(question: string): DemoChatKind {
  const q = question.toLowerCase();
  for (const [kind, words] of DEMO_CHAT_KINDS) if (words.test(q)) return kind;
  return "explain";
}

export function intentOf(question: string): ChatIntent {
  const q = question.toLowerCase();
  if (INTERCEPT.test(q)) return "intercept";
  if (PATCH.test(q)) return "patch";
  if (STATUS.test(q)) return "status";
  return "explain";
}

function pickCase(s: LiveSnapshot, id: string | null): Case | null {
  if (id !== null) {
    const found = s.cases.find((c) => c.case_id === id);
    if (found !== undefined) return found;
  }
  const rank: Readonly<Record<Case["status"], number>> = { active_attack: 0, suspected: 1, contained: 2, closed: 3 };
  return [...s.cases].sort((a, b) => rank[a.status] - rank[b.status])[0] ?? null;
}

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;
const minutesAgo = (now: Date, iso: string) => Math.max(0, Math.round((now.getTime() - Date.parse(iso)) / 60_000));

function plan(s: LiveSnapshot, id: string | null): PlanView | null {
  return id === null ? null : (s.plans.find((p) => p.plan_id === id) ?? null);
}

function progress(p: PlanView): Sentence {
  const done = p.execution.steps.filter((x) => x.status === "done").length;
  const total = p.plan.steps.length;
  switch (p.execution.state) {
    case "drafted":
      return say`It is ready: ${plural(total, "step", "steps")}, each tested and undoable. Nothing changes until you sign with your passkey.`;
    case "signed":
    case "running":
      return say`Signed by ${p.execution.signed_by ?? "an approver"}: ${done} of ${total} steps done, the rest running one by one.`;
    case "done":
      return say`Done: all ${total} steps ran and AWS confirmed them.`;
    default:
      return say`It is ${p.execution.state.replace("_", " ")}.`;
  }
}

function explain(c: Case, now: Date): { answer: Sentence[]; cited: string[] } {
  const lineage = c.actors.filter((a) => a.role_in_case !== "infrastructure");
  const origin = c.timeline[0];
  const nets = c.actors.filter((a) => a.kind === "asn").length;
  const answer: Sentence[] = [
    c.headline,
    say`Since ${c.opened_at.slice(11, 16)} UTC, ${minutesAgo(now, c.opened_at)} min ago: the attacker has used ${plural(lineage.length, "identity, key or machine", "identities, keys and machines")}${nets > 0 ? `, from ${plural(nets, "network", "networks")}` : ""}.`,
  ];
  const cited: string[] = [];
  if (origin !== undefined) {
    answer.push(["How it started: ", ...origin.sentence]);
    cited.push(...origin.cites);
  }
  for (const j of c.blast_radius.jewels.slice(0, 2)) {
    answer.push(["What it can reach: ", ...j.how]);
    cited.push(...j.evidence);
  }
  answer.push(["How sure: ", CONFIDENCE_PLAIN[c.confidence.level], ` (${CONFIDENCE_WORDS[c.confidence.level]}).`]);
  return { answer, cited };
}

function agentDid(s: LiveSnapshot, c: Case): { answer: Sentence[]; cited: string[] } {
  // The last three acts on this case, told in the order they happened.
  const mine = s.activity
    .filter((a) => a.case_id === c.case_id)
    .sort((a, b) => Date.parse(b.at) - Date.parse(a.at))
    .slice(0, 3)
    .reverse();
  return {
    answer: mine.length === 0 ? [] : [say`What Warden did last:`, ...mine.map((a) => a.what)],
    cited: mine.flatMap((a) => a.evidence),
  };
}

/**
 * What it costs to run, from the one cost function Now and Install draw from (home/costs.ts), so the chat says the same
 * money in the same words: the install at list price from the inventory the demo's snapshot is priced from, the
 * AI month, today's spend against its caps, and the total.
 */
function costAnswer(s: LiveSnapshot): ChatAnswer {
  const f = s.footprint;
  const c = homeCosts({ inventory: { usd_month_fixed: f.usd_month_fixed }, footprint: f });
  return {
    intent: "explain",
    answer: [
      ...(c.fixed === null ? [] : [say`${fixedWords(c.fixed)}`]),
      ...(c.month === null ? [] : [say`Recorded AI use (preview, not in this release): ${monthWords(c.month)}`]),
      ...(c.total === null ? [] : [say`With that preview included, Warden costs about ${money(c.total)} a month.`]),
      say`${spendWords(f.models)}`,
      say`${f.usage_note}`,
    ],
    cited: [],
    plan_id: null,
    could_not_check: [],
  };
}

/** How it installs: the website's path, said as the product does it. */
function installAnswer(): ChatAnswer {
  return {
    intent: "explain",
    answer: [
      say`Watch installs from the website into your own AWS account and cluster: a coding agent runs the install's steps one at a time and shows what each one did.`,
      say`It stops for you at every passkey prompt and typed confirmation; nothing it installs can change your accounts until an approver signs.`,
      say`The website's install page walks through each step before you start.`,
    ],
    cited: [],
    plan_id: null,
    could_not_check: [],
  };
}

/**
 * Whether data left: what the records show was read, what can still be read, and what nothing records. It never says
 * "safe": a bucket without data events is named as unknown, not as untouched.
 */
function dataAnswer(s: LiveSnapshot, c: Case | null): ChatAnswer {
  if (c === null) {
    return {
      intent: "explain",
      answer: [say`No attack is open, so no record shows anyone reading your data now.`, s.now.headline],
      cited: [],
      plan_id: null,
      could_not_check: s.now.scope.not_visible.slice(0, 2),
    };
  }
  const data = c.blast_radius.jewels.filter((j) => j.class === "data" || j.class === "secret");
  const seen = data.filter((j) => j.certainty === "seen");
  const reachable = data.filter((j) => j.certainty !== "seen");
  const contain = plan(s, c.response.contain_plan_id);
  const answer: Sentence[] = [
    seen.length > 0
      ? say`Data was read. Treat what was read as copied.`
      : say`No read of your data is recorded so far, but the attacker can still reach it.`,
    ...seen.map((j) => ["Read: ", ...j.how]),
    ...reachable.map(
      (j): Sentence => [
        "Can still be read: ",
        ...j.how,
        ...(c.object_reads_checked && j.class === "data" ? [" Data events are on for it; they show no read yet."] : []),
      ],
    ),
    ...(contain === null
      ? []
      : contain.execution.state === "drafted"
        ? [say`Signing the plan cuts off every identity and key that can read it.`]
        : [progress(contain)]),
  ];
  return {
    intent: "explain",
    answer,
    cited: [...new Set(data.flatMap((j) => j.evidence))].slice(0, 40),
    plan_id: contain?.execution.state === "drafted" ? contain.plan_id : null,
    could_not_check: c.could_not_check.slice(0, 2),
  };
}

/** Why the case is not a false positive: the facts and records behind it, the second opinion, the dropped claims. */
function proofAnswer(s: LiveSnapshot, c: Case): ChatAnswer {
  const b = c.confidence.basis;
  const dropped = (c.agent.dropped.unproven ?? 0) + (c.agent.dropped.out_of_scope ?? 0);
  const checked = s.activity.some((a) => a.case_id === c.case_id && a.role === "refuter");
  return {
    intent: "explain",
    answer: [
      say`Each fact in this case is confirmed in AWS records: ${plural(b.statements_confirmed, "fact", "facts")} from ${plural(b.evidence_records, "record", "records")}, read from ${plural(b.independent_sources, "independent source", "independent sources")}.`,
      checked
        ? say`The second opinion, a second model, read the explanation against the same records and disputed nothing.`
        : say`The second opinion reads the explanation against the same records before a plan is offered.`,
      say`${plural(dropped, "claim was", "claims were")} dropped because no record proved ${dropped === 1 ? "it" : "them"}; nothing unproven is in the case.`,
      say`The case page lists every record, line by line, beside the sentence it supports.`,
    ],
    cited: c.evidence.slice(0, 8).map((e) => e.id),
    plan_id: null,
    could_not_check: c.could_not_check.slice(0, 2),
  };
}

function answerFor(question: string, ctx: ChatContext): ChatAnswer {
  const s = ctx.snapshot;
  const kind = demoChatKind(question);
  if (kind === "cost") return costAnswer(s);
  if (kind === "install") return installAnswer();
  const intent = intentOf(question);
  const c = pickCase(s, ctx.case_id);
  if (kind === "data") return dataAnswer(s, c);
  if (c === null) {
    const top = s.posture.slice(0, 3);
    const answer: Sentence[] =
      intent === "intercept"
        ? [say`There is nothing to stop: no active or suspected case.`, s.now.headline]
        : [s.now.headline, ...top.map((p) => ["Risk ", String(p.rank), ": ", ...p.sentence, " Fix: ", ...p.fix])];
    return {
      answer,
      cited: [],
      intent,
      plan_id: null,
      could_not_check: s.now.scope.not_visible.slice(0, 2),
    };
  }
  if (kind === "false_positive") return proofAnswer(s, c);
  const contain = plan(s, c.response.contain_plan_id);
  const secure = plan(s, c.response.secure_plan_id);
  const gaps = c.could_not_check.slice(0, 2);
  const base = { intent, could_not_check: gaps };
  if (intent === "intercept") {
    if (contain === null) {
      return {
        ...base,
        answer: [
          say`Code is drafting the plan to stop the attack now: one step for each thing the attacker made. It appears on the case's response, ready to sign, as soon as it is drafted.`,
        ],
        cited: [],
        plan_id: null,
      };
    }
    const lineage = c.actors.filter((a) => a.role_in_case !== "infrastructure").length;
    return {
      ...base,
      answer: [
        contain.execution.state === "drafted"
          ? say`Here is the plan to stop the attack: it blocks ${plural(lineage, "identity, key or machine", "identities, keys and machines")} and anything new they create.`
          : say`Stopping the attack is already under way.`,
        progress(contain),
        ...(contain.execution.state === "drafted"
          ? [say`Plans come from the case, not from this chat: your words chose the plan, they did not write it.`]
          : []),
      ],
      cited: c.timeline.slice(0, 2).flatMap((t) => t.cites),
      plan_id: contain.plan_id,
    };
  }
  if (intent === "patch") {
    if (secure !== null) {
      return {
        ...base,
        answer: [
          say`Here is the fix: it closes the way this attack got in.`,
          progress(secure),
          ...secure.plan.keeper_tasks.map((t) => ["You do this yourself: ", t.words]),
        ],
        cited: c.evidence.slice(0, 2).map((e) => e.id),
        plan_id: secure.plan_id,
      };
    }
    return {
      ...base,
      answer: [
        say`Stop the attack first: the fix is drafted once everything the attacker made is blocked, so they cannot undo it mid-way.`,
        ...(contain === null ? [] : [progress(contain)]),
      ],
      cited: [],
      plan_id: contain?.plan_id ?? null,
    };
  }
  if (CHANGED.test(question.toLowerCase())) {
    // "What changed in the last hour?": the case's own timeline over the hour, newest last, each line cited.
    const hour = c.timeline.filter((t) => ctx.now.getTime() - Date.parse(t.at) <= 3_600_000);
    const shown = hour.slice(-8);
    const answer: Sentence[] = [
      say`In the last hour: ${plural(hour.length, "event", "events")} on this case${hour.length > shown.length ? `, the newest ${shown.length} here` : ""}.`,
      ...shown.map((t) => [`${t.at.slice(11, 19)} `, ...t.sentence]),
      ...(contain === null ? [] : [progress(contain)]),
    ];
    return {
      ...base,
      intent: "status",
      answer: answer.slice(0, 24),
      cited: [...new Set(shown.flatMap((t) => t.cites))].slice(0, 40),
      plan_id: null,
    };
  }
  if (intent === "status") {
    const lineage = c.actors.filter((a) => a.role_in_case !== "infrastructure");
    const held = lineage.filter((a) => a.state !== "active" && a.state !== "quiet").length;
    const answer: Sentence[] = [
      say`Status: ${c.status.replace("_", " ")}. ${held} of ${lineage.length} identities, keys and machines the attacker used are blocked.`,
      ...(contain === null ? [] : [progress(contain)]),
      ...(secure === null ? [] : [["The fix: ", ...progress(secure)]]),
      ...c.still_exposed.map((x) => ["Still exposed: ", ...x.what, " ", ...x.do]),
    ];
    const did = agentDid(s, c);
    return { ...base, answer: [...answer, ...did.answer].slice(0, 24), cited: did.cited, plan_id: null };
  }
  const why = explain(c, ctx.now);
  const did = agentDid(s, c);
  return {
    ...base,
    answer: [...why.answer, ...did.answer].slice(0, 24),
    cited: [...new Set([...why.cited, ...did.cited])].slice(0, 40),
    plan_id: null,
  };
}

/** The demo responder: answers only from ctx.snapshot, and validates its own answer like any responder's. */
export const demoChatResponder: ChatResponder = {
  ask(question, ctx) {
    return Promise.resolve(ChatAnswerSchema.parse(answerFor(question, ctx)));
  },
};
