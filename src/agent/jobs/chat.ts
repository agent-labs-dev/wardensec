import type { RankContext } from "../../intel/harden-rank.js";
import type { EvidenceStore } from "../../intel/store.js";
import type { ProjectionTable } from "../../llm/project.js";
import type { TripState } from "../../llm/trip.js";
import type { Finding } from "../../model/finding.js";
import type { AgentStop } from "../../model/ledger.js";
import type { FindingId } from "../../model/primitives.js";
import {
  CHAT_QUESTION_MAX,
  type ChatIntent,
  type ChatPart,
  type ChatSentence,
  chatIntentOf,
  composeChatAnswer,
  type ModelAbsence,
} from "../chat-answer.js";
import type { TurnMode } from "../credentials.js";
import { gateNarrative, type Lexicon, type NarrativeStatement } from "../narrative-gate.js";
import { buildPayload } from "../payload.js";
import { type RefuterInput, refuteNarrative } from "../refute.js";
import type { AgentRun, ItemResult } from "../runtime.js";
import { admitHarden, type FixCatalog, type HardenRow, hardenCandidates, type TightenCatalog } from "./harden.js";
import {
  type CasePortRouter,
  type CaseToolPorts,
  type ClaimChecker,
  INVESTIGATE_ENTITIES_MAX,
  type InvestigateCandidate,
  InvestigateChecks,
  payloadStatements,
  statementModel,
} from "./investigate.js";

// CHAT: a keeper asks, the lead model answers from proof, and plans come from code.

// The snapshot as much of it as the chat reads. The console's LiveSnapshot satisfies it.
export interface ChatCaseView {
  readonly case_id: string;
  readonly status: string;
  readonly headline: readonly ChatPart[];
  readonly findings: readonly string[];
  readonly evidence: readonly { readonly id: string; readonly event_id: string | null }[];
  readonly response: { readonly contain_plan_id: string | null; readonly secure_plan_id: string | null };
  readonly dark_sources?: number;
}
export interface ChatSnapshotView {
  readonly cases: readonly ChatCaseView[];
  readonly plans: readonly {
    readonly plan_id: string;
    readonly case_id: string;
    readonly stage: "contain" | "secure";
  }[];
}
export interface ChatAsk {
  readonly snapshot: ChatSnapshotView;
  readonly case_id: string | null;
  readonly keeper: string;
  readonly now: Date;
}

// What the responder answers: the console's ChatAnswer, written out.
export interface ChatAnswerOut {
  readonly answer: ChatSentence[];
  readonly cited: string[];
  readonly intent: ChatIntent;
  readonly plan_id: string | null;
  readonly could_not_check: ChatSentence[];
}

export interface ChatOutcome {
  readonly out: ChatAnswerOut;
  readonly harden: readonly HardenRow[];
  readonly model: { readonly stop: AgentStop; readonly turns: number; readonly transcript_sha256: string } | null;
  readonly dropped: Readonly<Record<string, number>>;
}

export interface ChatHardenDeps {
  readonly fixes: FixCatalog;
  readonly tighten: TightenCatalog;
  readonly rank: RankContext;
  // Where the drafted rows go to be offered for a signature (never applied here).
  readonly save: (rows: readonly HardenRow[]) => Promise<void> | void;
}

export interface ChatDeps {
  // A fresh run per question: its ceilings, trip and wall are the question's.
  readonly kit: () => { readonly run: AgentRun; readonly router: CasePortRouter };
  readonly store: EvidenceStore;
  readonly table: ProjectionTable;
  readonly principals: number;
  readonly rng: () => number;
  // The lead role's signed model and mode, or null.
  readonly model: { readonly model: string; readonly mode: TurnMode } | null;
  readonly tools: (caseId: string) => CaseToolPorts;
  readonly lexicon: Lexicon | null;
  readonly refuter: { converse(input: RefuterInput): Promise<unknown> } | null;
  // The case's evidence as the investigate look holds it, or null (a case with a code-only trigger, or unknown).
  readonly candidate: (caseId: string) => InvestigateCandidate | null;
  // The estate name of a reference the model used, or undefined.
  readonly resolve: (ref: string) => string | undefined;
  readonly harden?: ChatHardenDeps;
  readonly checker?: ClaimChecker;
  // Called when the run tripped on a canary or decoy, so the caller records it like the scheduled jobs do.
  readonly tripped?: (run: AgentRun) => void;
  // the derived trip (src/llm/trip.ts readTrip over the chained ledger, by AWS time), read before the lead model is
  // asked. Required, so a mount cannot leave it out: tripped, unknown or a read that throws means no model call.
  readonly trip: () => Promise<TripState>;
}

const plural = (n: number, one: string, many: string): string => `${n} ${n === 1 ? one : many}`;
const DRAFT_ROWS_MAX = 3;

function codeSentences(
  intent: ChatIntent,
  c: ChatCaseView | null,
  snap: ChatSnapshotView,
  plan: string | null,
): ChatSentence[] {
  const out: ChatSentence[] = [];
  if (c === null) {
    out.push([`Warden is holding ${plural(snap.cases.length, "case", "cases")}.`]);
    if (intent === "intercept" || intent === "patch") {
      out.push([
        "Open a case to act on it; a plan is built from that case's own actors, never from what is typed here.",
      ]);
    }
    return out;
  }
  out.push([...c.headline]);
  if (intent === "intercept") {
    out.push(
      plan === null
        ? [
            "No plan to contain this case is ready yet. It is built from the case's actors once there are some to act on.",
          ]
        : [
            "A plan to contain this case is below. Each step is tested and undoable, and nothing changes until you sign it with your passkey.",
          ],
    );
  } else if (intent === "patch") {
    out.push(
      plan === null
        ? ["No plan to secure this case is ready yet."]
        : ["A plan to secure this case is below. Nothing changes until you sign it with your passkey."],
    );
  }
  return out;
}

function coverage(c: ChatCaseView | null): ChatSentence[] {
  if (c === null) return [["No case is open, so nothing here covers any one account."]];
  const dark = c.dark_sources ?? 0;
  return dark > 0
    ? [
        [
          `${plural(dark, "source", "sources")} for this case could not be read, so what they hold is not part of this answer.`,
        ],
      ]
    : [];
}

function draftHarden(deps: ChatDeps, c: ChatCaseView): HardenRow[] {
  const h = deps.harden;
  if (h === undefined) return [];
  const mine = new Set<string>(c.findings);
  const candidates = hardenCandidates(deps.store, h.rank).filter((f) => mine.has(f.finding_id));
  const proposals = candidates.flatMap((f: Finding) => {
    const template = h.fixes.ids.find((t) => h.fixes.covers(t, f));
    return template === undefined
      ? []
      : [{ kind: "posture.fix" as const, template, findings: [f.finding_id as FindingId], because: ["s1"] }];
  });
  const admitted = admitHarden(proposals.slice(0, DRAFT_ROWS_MAX), candidates, h.fixes, h.tighten, h.rank);
  return admitted.rows.map((r) => ({ ...r, provenance: "chat" as const }));
}

/** The chat responder (mounted by the console as `deps.chat`). Never throws for a port's failure. */
export function createChatResponder(deps: ChatDeps): {
  ask(question: string, ctx: ChatAsk): Promise<ChatAnswerOut>;
  askFull(question: string, ctx: ChatAsk): Promise<ChatOutcome>;
} {
  async function askFull(raw: string, ctx: ChatAsk): Promise<ChatOutcome> {
    const question = raw.trim().slice(0, CHAT_QUESTION_MAX);
    const intent = chatIntentOf(question);
    const c = ctx.snapshot.cases.find((x) => x.case_id === ctx.case_id) ?? null;
    // Plans come from the case's own record, by stage; the model is not asked and cannot name one.
    const stage = intent === "intercept" ? "contain" : intent === "patch" ? "secure" : null;
    const planId =
      c === null || stage === null
        ? null
        : stage === "contain"
          ? c.response.contain_plan_id
          : c.response.secure_plan_id;
    const plan =
      planId !== null && ctx.snapshot.plans.some((p) => p.plan_id === planId && p.case_id === c?.case_id)
        ? planId
        : null;

    let harden: HardenRow[] = [];
    const code = codeSentences(intent, c, ctx.snapshot, plan);
    if (intent === "patch" && c !== null) {
      harden = draftHarden(deps, c);
      if (harden.length > 0) {
        try {
          await deps.harden?.save(harden);
          code.push([
            `${plural(harden.length, "fix is", "fixes are")} drafted from this case's open findings, for you to review and sign. Nothing is applied until you do.`,
          ]);
        } catch {
          harden = [];
          code.push(["A fix could not be drafted just now, so none is offered."]);
        }
      } else code.push(["No fix template covers this case's open findings, so none is drafted."]);
    }

    // The model explains or reports status for a case it can see; everything else is code's.
    let absence: ModelAbsence = "none";
    let shown: Parameters<typeof composeChatAnswer>[0]["shown"] = [];
    let statements: ReadonlyMap<string, NarrativeStatement> = new Map();
    let dropped: Record<string, number> = {};
    let model: ChatOutcome["model"] = null;
    if (intent === "explain" || intent === "status") {
      const cand = c === null ? null : deps.candidate(c.case_id);
      if (c === null) absence = "no_case";
      else if (cand === null || deps.model === null) absence = "no_model";
      else {
        const trip = await deps.trip().catch((): TripState => ({ kind: "unknown" }));
        if (trip.kind !== "clear") absence = trip.kind === "tripped" ? "trip_on" : "trip_unknown";
        else {
          const looked = await look(deps, question, ctx, c.case_id, cand, deps.model);
          absence = looked.absence;
          shown = looked.shown;
          statements = looked.statements;
          dropped = looked.dropped;
          model = looked.model;
        }
      }
    }
    const composed = composeChatAnswer({
      question,
      code,
      shown,
      statements,
      resolve: deps.resolve,
      evidence: c?.evidence ?? [],
      dropped,
      absence,
      coverage: coverage(c),
    });
    return {
      out: {
        answer: [...composed.answer],
        cited: [...composed.cited],
        intent,
        plan_id: plan,
        could_not_check: [...composed.could_not_check],
      },
      harden,
      model,
      dropped: composed.dropped,
    };
  }

  return {
    askFull,
    async ask(question, ctx) {
      return (await askFull(question, ctx)).out;
    },
  };
}

interface Looked {
  readonly absence: ModelAbsence;
  readonly shown: Parameters<typeof composeChatAnswer>[0]["shown"];
  readonly statements: ReadonlyMap<string, NarrativeStatement>;
  readonly dropped: Record<string, number>;
  readonly model: ChatOutcome["model"];
}

async function look(
  deps: ChatDeps,
  question: string,
  ctx: ChatAsk,
  caseId: string,
  c: InvestigateCandidate,
  chosen: { readonly model: string; readonly mode: TurnMode },
): Promise<Looked> {
  const none = (absence: ModelAbsence, model: ChatOutcome["model"] = null): Looked => ({
    absence,
    shown: [],
    statements: new Map(),
    dropped: {},
    model,
  });
  if (c.record.case.case_id !== caseId) return none("no_model");
  const { run, router } = deps.kit();
  const statements = payloadStatements(c);
  const findings = c.seed.seed_findings
    .map((id) => deps.store.findings.get(id))
    .filter((f): f is Finding => f !== undefined);
  const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
  const entities = [
    ...new Set([...c.record.case.actors.map((a) => a.value as string), ...c.seed.seed_handles, ...c.seed.seed_refs]),
  ]
    .sort(cmp)
    .slice(0, INVESTIGATE_ENTITIES_MAX);
  const payload = buildPayload({
    job: "chat",
    store: deps.store,
    table: deps.table,
    principals: deps.principals,
    findings,
    entities,
    statements: statements.map((s) => statementModel(s.claim, deps.table)),
    rng: deps.rng,
  });
  const checks = new InvestigateChecks(deps.store, deps.table, payload.closure, payload.statements.size, deps.checker);
  const tools = deps.tools(caseId);
  const release = router.use({
    query: async (q, closure) => checks.saw(await tools.query(q, closure).catch(() => ({ ok: false }) as const)),
    read: async (r, closure) => checks.saw(await tools.read(r, closure).catch(() => ({ ok: false }) as const)),
    check: async (claim) => checks.check(claim),
  });
  let result: ItemResult;
  try {
    result = await run.item({
      job: "chat",
      role: "lead",
      model: chosen.model,
      mode: chosen.mode,
      payload,
      case_id: caseId,
      ask: { keeper: ctx.keeper, question },
    });
  } finally {
    release();
  }
  if (run.tripped) deps.tripped?.(run);
  const model = { stop: result.stop, turns: result.turns, transcript_sha256: result.transcript_sha256 };
  if (result.stop === "canary") return none("tripped", model);
  if (result.stop === "ceiling") return none("ceiling", model);
  if (result.stop === "provider_error") return none("provider", model);

  const kept = new Set(result.output.statements.map((s) => s.id));
  const byId = new Map<string, NarrativeStatement>();
  for (const [i, s] of statements.entries()) byId.set(`s${i + 1}`, s);
  for (const r of checks.recorded().filter((x) => kept.has(x.id))) byId.set(r.id, r.statement);
  const gated = gateNarrative(result.output.narrative, {
    lexicon: deps.lexicon,
    closure: checks.closure,
    statements: byId,
    status: c.record.case.status,
  });
  const refuted = await refuteNarrative(
    gated.kept,
    { statements: byId, closure: checks.closure },
    deps.refuter === null
      ? null
      : {
          converse: (input) => deps.refuter?.converse(input) ?? Promise.resolve(null),
          query: async (q, closure) => await tools.query(q, closure).catch(() => ({ ok: false }) as const),
          check: async (claim) => checks.probe(claim),
        },
  );
  const dropped: Record<string, number> = {};
  for (const [k, n] of Object.entries(gated.dropped)) if (n > 0) dropped[k] = n;
  if (refuted.verdicts.not_entailed > 0) dropped.refuter_not_entailed = refuted.verdicts.not_entailed;
  if (refuted.verdicts.overclaims > 0) dropped.refuter_overclaims = refuted.verdicts.overclaims;
  const absence: ModelAbsence =
    refuted.off === null ? "none" : refuted.off.why === "no_refuter" ? "no_refuter" : "no_answer";
  return { absence, shown: refuted.shown, statements: byId, dropped, model };
}

/** the responder as the console mounts it, code-only (model null). */
export function createCodeOnlyChatResponder(trip: () => Promise<TripState>): ReturnType<typeof createChatResponder> {
  const unreachable = (): never => {
    throw new Error("CHAT_CODE_ONLY");
  };
  return createChatResponder({
    kit: unreachable,
    store: new Proxy({}, { get: unreachable }) as EvidenceStore,
    table: new Proxy({}, { get: unreachable }) as ProjectionTable,
    principals: 0,
    rng: unreachable,
    model: null,
    tools: unreachable,
    lexicon: null,
    refuter: null,
    candidate: () => null,
    resolve: () => undefined,
    trip,
  });
}
