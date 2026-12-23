import { firstScanWait, firstScanWaitWords } from "../first-scan.js";
import { messagePage, shell, standalonePage } from "../html.js";
import { html, redirect } from "../http.js";
import { snapOf } from "../live-read.js";
import { inertJson } from "../model/live.js";
import { headerLiveAudit } from "../model/live-audit.js";
import { CHAT_STATE_WORDS } from "../model/live-state.js";
import {
  ask,
  CHAT_FORM,
  CHAT_INTENT_TTL_MS,
  chatPageBody,
  chatTitle,
  MAX_QUESTION,
  planBlockHtml,
  readLive,
  recordsOnly,
  turnHtml,
} from "../pages/chat.js";
import { headClock, liveHead } from "../pages/now.js";
import { accountAliases } from "../pages/plan.js";
import type { ConsoleResponse, RequestContext, Route } from "../types.js";
import { ID_QUESTIONS } from "../words/code-chat.js";
import { defendIsOn } from "./now.js";
import { dashboardReadWarning, displayBoard } from "./read.js";

// The chat's routes.

function chatJson(status: number, value: unknown): ConsoleResponse {
  return { status, body: inertJson(value), contentType: "application/json" };
}

const page: Route = {
  method: "GET",
  pattern: /^\/chat$/,
  template: "/chat",
  role: "viewer",
  async handle(ctx) {
    const read = await readLive(ctx);
    const snapshot = snapOf(read);
    const asked = ctx.req.query.get("case");
    const active = snapshot?.cases.find(
      (c) => c.case_id === asked && (c.status === "active_attack" || c.status === "suspected"),
    );
    const nowMs = ctx.now.getTime();
    const board = read.kind === "none" ? await displayBoard(ctx) : null;
    const wait = board === null ? null : await firstScanWait(ctx.deps, nowMs, board);
    const recordQuestions = recordsOnly(ctx);
    const status =
      wait !== null
        ? firstScanWaitWords(wait, nowMs, recordQuestions)
        : board?.failed
          ? "The latest scan records are unknown."
          : recordQuestions && board?.board === null
            ? CHAT_STATE_WORDS.no_record
            : null;
    const warning = board?.failed === true ? dashboardReadWarning(ctx, "/chat", board.board) : "";
    const retry = wait?.waiting === "unknown" ? '<p><a href="/chat">Retry chat</a></p>' : "";
    const audit =
      snapshot === null
        ? undefined
        : await headerLiveAudit(ctx.deps, nowMs, { notWatching: snapshot.now.state === "not_watching" });
    return html(
      200,
      shell({
        title: chatTitle(ctx),
        nonce: ctx.nonce,
        instance: ctx.deps.config.config.instance_id,
        role: ctx.role,
        active: "chat",
        body:
          warning +
          chatPageBody(
            ctx,
            snapshot,
            read.kind === "unread",
            await accountAliases(ctx),
            await defendIsOn(ctx),
            status,
            active?.case_id ?? null,
          ) +
          retry,
        // The scenario label, once, in the page head.
        demoLabel: snapOf(read)?.label ?? null,
        headRight: snapshot === null ? headClock(nowMs) : liveHead(snapshot, nowMs, false, undefined, null, audit),
      }),
    );
  },
};

function renewed(ctx: RequestContext): string {
  return ctx.deps.intents.issue(ctx.identity.key, CHAT_FORM, ctx.now.getTime(), CHAT_INTENT_TTL_MS);
}

// One handler for both doors: the page's form post (`/chat`) and the JSON door (`/api/chat`), which always answers JSON
// and goes through the same gate, the same checks and the same responder.
function postRoute(pattern: RegExp, template: string, json: boolean): Route {
  return {
    method: "POST",
    pattern,
    template,
    role: "keeper",
    form: CHAT_FORM,
    handle: (ctx) => answer(ctx, json),
  };
}

async function answer(ctx: RequestContext, json: boolean): Promise<ConsoleResponse> {
  const form = ctx.req.form;
  const wantsJson = json || form?.get("as") === "json";
  const all = form?.getAll("q") ?? [];
  const ids = Object.entries(ID_QUESTIONS).flatMap(([key, spec]) =>
    (form?.getAll(key) ?? []).map((id) => (spec.pattern.test(id) ? spec.question(id) : "")),
  );
  const questions = ctx.deps.config.installedScanner ? [...all, ...ids] : all;
  const raw = questions.length === 1 ? (questions[0] ?? "") : "";
  const asked = form?.get("case") ?? null;
  const caseId = asked !== null && /^[0-9a-f]{64}$/.test(asked) ? asked : null;
  const back = caseId === null ? "/chat" : `/chat?case=${caseId}`;
  const result =
    raw.length > MAX_QUESTION * 4
      ? ({
          ok: false,
          status: 413,
          words: `That is longer than ${MAX_QUESTION} characters. Ask it in fewer words.`,
        } as const)
      : await ask(ctx, raw, caseId);
  if (!result.ok) {
    if (wantsJson) return chatJson(result.status, { ok: false, words: result.words, next: renewed(ctx) });
    const link = !ctx.deps.config.installedScanner
      ? { href: back, label: "Back to the chat" }
      : recordsOnly(ctx)
        ? { href: back, label: `Back to ${chatTitle(ctx)}` }
        : { href: "/", label: "Back to Home" };
    return messagePage({ ...ctx, standalone: recordsOnly(ctx) }, result.status, "Not answered", result.words, link);
  }
  if (!wantsJson && result.status !== null) return redirect(back);
  const body = turnHtml(ctx, result.turn, {
    snapshot: result.snapshot,
    status: result.status,
    plan: result.plan,
    fresh: true,
    ...(result.plan === null ? {} : { aliasOf: await accountAliases(ctx) }),
  });
  if (!wantsJson) {
    return standalonePage(
      ctx.nonce,
      200,
      chatTitle(ctx),
      `<div class="chat-page">${body}<p><a href="${back}">Back to ${chatTitle(ctx)}</a></p></div>`,
    );
  }
  return chatJson(200, {
    ok: true,
    html: body,
    intent: result.turn.answer.intent,
    plan_id: result.plan?.plan_id ?? null,
    next: renewed(ctx),
  });
}

const post = postRoute(/^\/chat$/, "/chat", false);
const postApi = postRoute(/^\/api\/chat$/, "/api/chat", true);

const plan: Route = {
  method: "GET",
  pattern: /^\/chat\/plan\/(?<caseId>[0-9a-f]{64})\/(?<stage>contain|secure)$/,
  template: "/chat/plan/:case/:stage",
  role: "viewer",
  async handle(ctx) {
    if (ctx.deps.config.installedScanner) return html(404, "");
    const s = snapOf(await readLive(ctx));
    const c = s?.cases.find((x) => x.case_id === ctx.params.caseId) ?? null;
    const id =
      c === null ? null : ctx.params.stage === "contain" ? c.response.contain_plan_id : c.response.secure_plan_id;
    const p = s === null || id === null ? null : (s.plans.find((x) => x.plan_id === id) ?? null);
    if (p === null) return { status: 404, body: "", contentType: "text/html" };
    return html(200, planBlockHtml(ctx, p, null, await accountAliases(ctx)));
  },
};

export const CHAT_ROUTES: Route[] = [plan, page, post, postApi];
