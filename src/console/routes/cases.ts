import { laneHourOf } from "../../lane/obs.js";
import { escHtml } from "../../render/escape.js";
import { currentCase } from "../authority/case-forms.js";
import { deploymentOf } from "../defend-deployment.js";
import { takeDisplayReadFailure } from "../display-reads.js";
import { firstScanWait, firstScanWaitWords } from "../first-scan.js";
import { messagePage, type ShellInput, shell } from "../html.js";
import { html, redirect } from "../http.js";
import { alertDeliveryLine, readAlertDelivery } from "../model/alert-delivery.js";
import { readCaseLane } from "../model/case-freshness.js";
import { type Case, caseIn, type LiveSnapshot } from "../model/cases.js";
import { inertJson } from "../model/live.js";
import { headerLiveAudit, readLiveAudit } from "../model/live-audit.js";
import { RECORD_WORDS, scanFinishedWords } from "../model/live-state.js";
import { atRequest } from "../model/record-time.js";
import { singlesFrom } from "../model/singles-held.js";
import { caseBody, caseCrumb, caseParts, caseTitle, containStrip, notRunningBody } from "../pages/case.js";
import { caseAlertGap, caseAlertsCard } from "../pages/case-alerts.js";
import { caseDecideForms, caseDecideUnavailable } from "../pages/case-decide.js";
import { CASE_ID, mergedInto, readLive } from "../pages/case-words.js";
import { casesBody, casesParts, singlesWeek } from "../pages/cases.js";
import { chatRunning, recordsOnly } from "../pages/chat.js";
import { readFold } from "../pages/ledger.js";
import { headClock, liveHead } from "../pages/now.js";
import { signingFor } from "../pages/pending.js";
import { planScript, responsePanel } from "../pages/plan.js";
import type { ConsoleResponse, RequestContext, Route } from "../types.js";
import { readContain } from "../words/contain.js";
import { singlesEnded, singlesInForce, singlesTaken } from "./defend.js";
import { defendIsOn } from "./now.js";
import { dashboardReadWarning, displayBoard, sweptBoard } from "./read.js";

// the Cases list and the case page, and the two fragments their client fetches when /live.json says the estate moved.
// No live source (production until the agents land) is the honest page of its own: the not-running words, never an
// empty list that reads as quiet.

// A page about one case names it, so the shell leaves out the attack strip that would only link back to it. The
// scenario label is drawn once, by the shell, in the page head. Both fields are the shell's; until the shell
// reads them, they are carried and ignored.
type CaseShellInput = ShellInput & { readonly attackCaseId?: string; readonly demoLabel?: string | null };

interface PageExtra {
  readonly crumb?: string;
  readonly attackCaseId?: string;
  readonly demoLabel?: string | null;
  readonly headRight?: string;
}

function page(
  ctx: RequestContext,
  status: number,
  title: string,
  body: string,
  extra: PageExtra = {},
): ConsoleResponse {
  const input: CaseShellInput = {
    title,
    nonce: ctx.nonce,
    instance: ctx.deps.config.config.instance_id,
    role: ctx.role,
    active: "cases",
    body,
    headRight: extra.headRight ?? headClock(ctx.now.getTime()),
    ...(extra.crumb === undefined ? {} : { crumb: extra.crumb }),
    ...(extra.attackCaseId === undefined ? {} : { attackCaseId: extra.attackCaseId }),
    ...(extra.demoLabel === undefined || extra.demoLabel === null ? {} : { demoLabel: extra.demoLabel }),
  };
  return html(status, shell(input));
}

async function caseReadAtRequest(ctx: RequestContext, snapshot: LiveSnapshot): Promise<LiveSnapshot> {
  const now = ctx.now.getTime();
  const lane = ctx.deps.config.installedScanner ? await readCaseLane(ctx.deps, now) : undefined;
  return atRequest(snapshot, now, lane);
}

const NOTHING: ConsoleResponse = { status: 503, body: "", contentType: "text/html" };

const readerAudit = (ctx: RequestContext, snap?: LiveSnapshot | null) =>
  headerLiveAudit(ctx.deps, ctx.now.getTime(), { notWatching: snap?.now.state === "not_watching" });

async function laneCandidatesInHour(ctx: RequestContext): Promise<number> {
  const audit = await readLiveAudit(ctx.deps, ctx.now);
  if (audit === null || !audit.hasLaneReceipts) return 0;
  const hour = laneHourOf(audit.receipts, audit.now_ms);
  return hour.receipts.reduce((sum, r) => sum + r.cases_seeded, 0);
}

const cases: Route = {
  method: "GET",
  pattern: /^\/cases$/,
  template: "/cases",
  role: "viewer",
  async handle(ctx) {
    const read = await readLive(ctx);
    const [delivery, deployment] = await Promise.all([readAlertDelivery(ctx), deploymentOf(ctx)]);
    const mail = alertDeliveryLine(delivery);
    if (read.kind !== "ok") {
      const board = read.kind === "none" ? await displayBoard(ctx) : null;
      const wait = board === null ? null : await firstScanWait(ctx.deps, ctx.now.getTime(), board);
      const finished = scanFinishedWords(board?.board ?? null);
      const warning = board?.failed === true ? dashboardReadWarning(ctx, "/cases", board.board) : "";
      const body =
        wait?.waiting === "unknown" || wait?.waiting === "recorded"
          ? `<div class="card empty"><p>${escHtml(firstScanWaitWords(wait, ctx.now.getTime()))} ${wait.waiting === "unknown" ? '<a href="/cases">Retry cases</a>' : '<a href="/runs">Open Runs</a>'}</p></div>`
          : board?.failed === true && wait === null && finished === null
            ? ""
            : null;
      const failure = read.kind === "unread" ? RECORD_WORDS.unread : null;
      return page(
        ctx,
        200,
        "Cases",
        `<div class="page-title"><h1>Cases</h1></div>${warning}${body ?? notRunningBody(failure, wait === null ? null : firstScanWaitWords(wait, ctx.now.getTime()), finished)}${mail}`,
      );
    }
    const [snap, audit, candidates] = await Promise.all([
      caseReadAtRequest(ctx, read.snap),
      readerAudit(ctx, read.snap),
      laneCandidatesInHour(ctx),
    ]);
    const at = Date.parse(snap.at);
    const body = casesBody(
      snap,
      await weekSingles(ctx),
      await heldNow(ctx),
      ctx.deps.config.installedScanner,
      audit,
      deployment,
      candidates,
    );
    return page(ctx, 200, "Cases", `${body}${mail}`, {
      demoLabel: read.snap.label,
      headRight: liveHead(snap, Number.isFinite(at) ? at : ctx.now.getTime(), false, undefined, null, audit),
    });
  },
};

/** The single actions in force, as the Defend page reads them; none when they cannot be read. */
async function heldNow(ctx: RequestContext) {
  return (await singlesInForce(ctx)) ?? [];
}

/** The week's single actions while Defend is on; null when it is off or its record cannot be read. */
async function weekSingles(ctx: RequestContext) {
  if (!(await defendIsOn(ctx))) return null;
  return singlesWeek(await singlesTaken(ctx), ctx.now.getTime());
}

const casesFragment: Route = {
  method: "GET",
  pattern: /^\/cases\/parts$/,
  template: "/cases/parts",
  role: "viewer",
  async handle(ctx) {
    const read = await readLive(ctx);
    if (read.kind !== "ok") return NOTHING;
    return {
      status: 200,
      body: casesParts(
        await caseReadAtRequest(ctx, read.snap),
        await weekSingles(ctx),
        await heldNow(ctx),
        ctx.deps.config.installedScanner,
        await readerAudit(ctx, read.snap),
        await deploymentOf(ctx),
        await laneCandidatesInHour(ctx),
      ),
      contentType: "text/html",
    };
  },
};

/** The crumb names the case by its headline, its short id after it; a case not found, by the id alone. */
const crumbFor = (id: string, c: Case | null = null) => caseCrumb(c, id);

// A3.2: the old incident address.
const incidentRedirect: Route = {
  method: "GET",
  pattern: /^\/i\/(?<id>[A-Za-z0-9]{1,64})$/,
  template: "/i/:id",
  role: "viewer",
  handle(ctx) {
    const id = ctx.params.id ?? "";
    return Promise.resolve(redirect(CASE_ID.test(id) ? `/c/${id}` : "/cases"));
  },
};

// The address a case mail names: the short reference leads to its case when exactly one case carries it, else to Cases.
const caseRefRedirect: Route = {
  method: "GET",
  pattern: /^\/c\/k-(?<ref>[0-9a-f]{8})$/,
  template: "/c/k-:ref",
  role: "viewer",
  async handle(ctx) {
    const ref = ctx.params.ref ?? "";
    const read = await readLive(ctx);
    if (read.kind !== "ok") return redirect("/cases");
    const hits = read.snap.cases.filter((c) => c.case_id.startsWith(ref));
    return redirect(hits.length === 1 && hits[0] !== undefined ? `/c/${hits[0].case_id}` : "/cases");
  },
};

const advisoryRefRedirect: Route = {
  method: "GET",
  pattern: /^\/c\/m-(?<ref>[0-9a-f]{8})$/,
  template: "/c/m-:ref",
  role: "viewer",
  async handle(ctx) {
    const ref = ctx.params.ref ?? "";
    const read = await readLive(ctx);
    if (read.kind !== "ok") return redirect("/cases");
    const hits = (read.snap.advisory_cases ?? []).filter((c) => c.case_id.startsWith(ref));
    return redirect(hits.length === 1 && hits[0] !== undefined ? `/c/${hits[0].case_id}` : "/cases");
  },
};

const casePage: Route = {
  method: "GET",
  pattern: /^\/c\/(?<id>[0-9a-f]{64})$/,
  template: "/c/:case_id",
  role: "viewer",
  async handle(ctx) {
    const id = ctx.params.id ?? "";
    const read = await readLive(ctx);
    if (read.kind !== "ok") {
      const board = read.kind === "none" ? await sweptBoard(ctx) : null;
      const failure = read.kind === "none" ? takeDisplayReadFailure("store.dashboard") : undefined;
      if (failure) return messagePage(ctx, 503, "Case", failure);
      const finished = read.kind === "none" ? scanFinishedWords(board) : null;
      return page(
        ctx,
        200,
        "Case",
        notRunningBody(read.kind === "unread" ? RECORD_WORDS.unread : null, null, finished),
        { crumb: crumbFor(id) },
      );
    }
    const c = CASE_ID.test(id) ? caseIn(read.snap, id) : null;
    // a case merged into another keeps its address; it leads to the case that absorbed it.
    const into = c === null ? mergedInto(read.snap, id) : null;
    if (into !== null) return redirect(`/c/${into}`);
    if (c === null) {
      return messagePage(
        ctx,
        404,
        `Case ${id} not found`,
        "No open or recent case has that id. It may have been merged into another case.",
        { href: "/cases", label: "All cases" },
      );
    }
    if (c.origin === "model-found") {
      if (ctx.req.query.get("format") === "json") {
        return { status: 200, body: inertJson(c), contentType: "application/json", download: "model-found-case.json" };
      }
      return page(ctx, 200, "Model-found case", caseBody(read.snap, c), { crumb: crumbFor(c.case_id) });
    }
    // the response panel with its one Sign action, and its live script once for the page.
    const [panel, records, held, ended, notices, forms, audit, snap] = await Promise.all([
      responsePanel(ctx, read.snap, c),
      readContain(ctx),
      heldNow(ctx),
      singlesEnded(ctx),
      ctx.deps.caseNotices?.().catch(() => "unread" as const),
      decideForms(ctx, read.snap, c),
      readerAudit(ctx, read.snap),
      caseReadAtRequest(ctx, read.snap),
    ]);
    const contain = containStrip(records, c);
    const singles = singlesFrom(held, c.findings);
    const past = singlesFrom(ended ?? [], c.findings);
    const alerts = caseAlertsCard(notices, c.case_id) || caseAlertGap(notices, c);
    const body = `${caseBody(snap, c, panel, contain, records, singles, past, ctx.deps.config.installedScanner, ctx.role !== "viewer" && (recordsOnly(ctx) || chatRunning(ctx)))}${alerts}${forms}${planScript(ctx.nonce)}`;
    const at = Date.parse(snap.at);
    return page(ctx, 200, caseTitle(c), body, {
      crumb: crumbFor(c.case_id, c),
      attackCaseId: c.case_id,
      demoLabel: read.snap.label,
      headRight: liveHead(snap, Number.isFinite(at) ? at : ctx.now.getTime(), false, undefined, null, audit),
    });
  },
};

/** Close and Downgrade for a keeper of this install, by what the case's status allows; "" for anyone else. */
async function decideForms(ctx: RequestContext, snap: LiveSnapshot, c: Case): Promise<string> {
  if (c.status === "closed") return "";
  const state = await readFold(ctx);
  const signing = state === null ? null : await signingFor(ctx, state, []);
  if (signing === null) return "";
  const current = await currentCase(ctx, c.case_id, snap);
  return current.ok ? caseDecideForms(c, signing.intent, current) : caseDecideUnavailable(current.refusal, c.findings);
}

const caseFragment: Route = {
  method: "GET",
  pattern: /^\/c\/(?<id>[0-9a-f]{64})\/parts$/,
  template: "/c/:case_id/parts",
  role: "viewer",
  async handle(ctx) {
    const read = await readLive(ctx);
    if (read.kind !== "ok") return NOTHING;
    const c = caseIn(read.snap, ctx.params.id ?? "");
    if (c === null) return { status: 404, body: "", contentType: "text/html" };
    if (c.origin === "model-found") {
      return { status: 200, body: caseParts(read.snap, c), contentType: "text/html" };
    }
    const panel = await responsePanel(ctx, read.snap, c);
    const records = await readContain(ctx);
    const contain = containStrip(records, c);
    const singles = singlesFrom(await heldNow(ctx), c.findings);
    const past = singlesFrom((await singlesEnded(ctx)) ?? [], c.findings);
    return {
      status: 200,
      body: caseParts(
        await caseReadAtRequest(ctx, read.snap),
        c,
        panel,
        contain,
        records,
        singles,
        past,
        ctx.deps.config.installedScanner,
        ctx.role !== "viewer" && (recordsOnly(ctx) || chatRunning(ctx)),
      ),
      contentType: "text/html",
    };
  },
};

export const CASE_ROUTES: Route[] = [
  cases,
  casesFragment,
  casePage,
  caseFragment,
  incidentRedirect,
  caseRefRedirect,
  advisoryRefRedirect,
];
