import { errorInfo } from "../../obs/errors.js";
import { escHtml } from "../../render/escape.js";
import { isFounder } from "../authority/routes.js";
import { noticeBox } from "../components.js";
import type { BoardFinding } from "../findings-query.js";
import { firstScanStage } from "../first-scan.js";
import { button, finishSetupBody, pageHeader } from "../html.js";
import { displayBoard } from "../model/board-read.js";
import { readInstallWindow } from "../model/install-window.js";
import { provenanceCounts } from "../model/provenance.js";
import { canonicalOpenFindings, scanCountsOf } from "../model/scan-counts.js";
import { clockOnWords } from "../now.js";
import type { RequestContext } from "../types.js";
import {
  type FoundCheck,
  GRADES,
  type Numbers,
  SETUP_WORDS_FILE,
  BEFORE_SIGNATURE_WORDS as W,
} from "../words/before-signature.js";
import { attackLicence } from "../words/plain.js";
import { namelessWhat } from "../words/row.js";

// What every address shows until the owner has signed once (server.ts). It says one step, why it matters, what to have
// ready and what the scan already found. Facts in, HTML out; only the read functions below touch the install.
//
// Until that signature nobody has proved to be the owner: a thief of the owner's mailbox can sign in too. So the facts
// hold numbers and Warden's own words for the checks. A name from the account has no way to this page.

export type BeforeSignature =
  | { readonly kind: "setup_running" }
  | { readonly kind: "not_owner"; readonly owner: string }
  | { readonly kind: "unread" }
  | { readonly kind: "not_scanned" }
  | { readonly kind: "scanning" }
  | {
      readonly kind: "scanned";
      readonly ended: number;
      readonly first: boolean;
      /** The board kept only its worst rows, so its count is a lower bound. */
      readonly atLeast: boolean;
      readonly gaps: boolean;
      /** Warden's own open findings, counted as Home and Findings count them. */
      readonly problems: Numbers;
      /** GuardDuty's alerts, never in the number of Warden's own. */
      readonly alerts: Numbers;
      /** The checks that found them, the worst first. */
      readonly checks: readonly FoundCheck[];
    };
type Waiting = Extract<BeforeSignature, { kind: "setup_running" | "not_owner" }>;

/** What the shell needs of this page. */
interface SetupBody {
  readonly body: string;
  readonly refreshSeconds?: number;
}

export interface BeforeSignatureView {
  readonly nowMs: number;
  readonly nonce: string;
  readonly openCases: number;
  /** Setup's own terminal is still open and can finish this step without the words. */
  readonly paired: boolean;
}

const SHOWN = 5;
export const WAIT_SECONDS = 20;

const para = (text: string): string => `<p>${escHtml(text)}</p>`;

function scanWords(f: Extract<BeforeSignature, { kind: "scanned" }>, nowMs: number): string {
  const n = f.problems.critical;
  const none = n === 0;
  const found = none && f.atLeast ? "" : ` and ${W.found(n, f.atLeast)}`;
  return [
    `${W.scan(f.first, clockOnWords(f.ended, nowMs))}${found}.`,
    ...(none && f.gaps ? [W.gaps] : []),
    ...(f.alerts.critical === 0 ? [] : [W.alerts(f.alerts.critical, !none)]),
  ].join(" ");
}

/** One row for each check, with its number. In each grade the checks without words of their own stand last. */
function foundChecks(open: readonly BoardFinding[]): FoundCheck[] {
  return GRADES.flatMap((grade) => {
    const times = new Map<string | null, number>();
    for (const f of open) {
      if (f.severity !== grade) continue;
      const says = namelessWhat(f);
      times.set(says, (times.get(says) ?? 0) + 1);
    }
    const checks = [...times].map(([says, n]) => ({ grade, says, times: n }));
    return [...checks.filter((c) => c.says !== null), ...checks.filter((c) => c.says === null)];
  });
}

/** The checks of the worst severity by their titles, and the number of problems of every other severity. */
function foundCard(f: Extract<BeforeSignature, { kind: "scanned" }>): string {
  const worst = f.checks[0]?.grade;
  if (worst === undefined) return "";
  const titled = f.checks.filter((c) => c.grade === worst);
  const rows = titled
    .slice(0, SHOWN)
    .map((c) => `<li class="need"><span class="need-text">${escHtml(W.check(c))}</span></li>`);
  const rest = [
    titled.length > SHOWN ? W.some(SHOWN, titled.length) : "",
    W.also({ ...f.problems, [worst]: 0 }, f.atLeast),
    W.also_alerts({ ...f.alerts, [worst]: 0 }),
  ].filter((words) => words !== "");
  const hint = rest.length === 0 ? "" : `<p class="hint">${escHtml(rest.join(" "))}</p>`;
  return `<section class="card"><h2>${escHtml(W.found_title(f.first))}</h2><ol class="needs items">${rows.join("")}</ol>${hint}</section>`;
}

/** The page's body. The one button is there exactly when this person can do the step now. */
export function beforeSignatureBody(facts: BeforeSignature, view: BeforeSignatureView): string {
  if (facts.kind === "setup_running") {
    // The page asks for itself again: a reload would offer to send a refused form twice.
    const again = `<script nonce="${escHtml(view.nonce)}">setTimeout(function(){location.replace(location.pathname+location.search)},${WAIT_SECONDS * 1000})</script>`;
    return `${pageHeader(escHtml(W.setup_title))}<section class="card">${para(W.setup_wait)}${para(W.setup_away)}${para(W.setup_next)}</section>${again}`;
  }
  if (facts.kind === "not_owner") {
    return `${pageHeader(escHtml(W.owner_title(facts.owner)))}${para(W.owner_only(facts.owner))}`;
  }
  const why = view.openCases > 0 ? W.judges : `${W.judges} ${W.no_case}`;
  const reason = `<p${attackLicence("blinded")}><b>${escHtml(why)}</b></p>`;
  const cases = view.openCases > 0 ? para(W.cases_wait(view.openCases)) : "";
  if (facts.kind === "unread") return `${finishSetupBody()}${reason}${cases}`;
  const lede =
    facts.kind === "scanned" ? scanWords(facts, view.nowMs) : facts.kind === "scanning" ? W.scanning : W.not_scanned;
  const first = view.paired
    ? escHtml(W.ready_terminal)
    : `${escHtml(W.ready_words)} <code class="mono">${escHtml(SETUP_WORDS_FILE)}...</code> ${escHtml(W.ready_words_where)}`;
  return [
    pageHeader(escHtml(W.title)),
    para(lede),
    reason,
    `<p class="lede">${button("/genesis", W.start, "primary")}</p>`,
    cases,
    `<section class="card"><h2>${escHtml(W.ready_title)}</h2><ol><li>${first}</li><li>${escHtml(W.ready_passkey)}</li></ol></section>`,
    facts.kind === "scanned" ? foundCard(facts) : "",
  ].join("");
}

/** Why this person cannot do the step now, or null. A window that cannot be read holds nobody back. */
export async function waitingBeforeSignature(ctx: RequestContext): Promise<Waiting | null> {
  if ((await readInstallWindow(ctx, null)).kind === "open") return { kind: "setup_running" };
  const authority = ctx.deps.authority;
  const owner = authority?.genesis?.founderEmail;
  return authority === undefined || !owner || isFounder(ctx, authority) ? null : { kind: "not_owner", owner };
}

/** A fault in any read still leaves the page with its one step. */
async function beforeSignatureFacts(ctx: RequestContext): Promise<BeforeSignature> {
  try {
    return await readFacts(ctx);
  } catch (e) {
    ctx.deps.log.error("console.read.failed", { read: "before_signature", error: errorInfo(e) });
    return { kind: "unread" };
  }
}

async function readFacts(ctx: RequestContext): Promise<BeforeSignature> {
  const waiting = await waitingBeforeSignature(ctx);
  if (waiting !== null) return waiting;
  const { board, failed } = await displayBoard(ctx);
  if (board === null) {
    const stage = failed ? null : (await firstScanStage(ctx.deps, ctx.now.getTime())).kind;
    return { kind: stage === "running" ? "scanning" : stage === "before" ? "not_scanned" : "unread" };
  }
  const ended = Date.parse(board.run.finished);
  if (failed || board.run.state === "FAILED" || !Number.isFinite(ended)) return { kind: "unread" };
  const open = canonicalOpenFindings(board).open.filter((f) => f.parked === undefined);
  const { wardenBy, providerBy } = provenanceCounts(open);
  const counts = scanCountsOf(board);
  return {
    kind: "scanned",
    ended,
    first: counts.first,
    atLeast: (board.findings_truncated ?? 0) > 0,
    gaps: counts.unchecked > 0,
    problems: wardenBy,
    alerts: providerBy,
    checks: foundChecks(open),
  };
}

/** Whether setup's terminal still offers to finish this step: it lives a few minutes, and only the owner can use it. */
async function pairingOpen(ctx: RequestContext): Promise<boolean> {
  const authority = ctx.deps.authority;
  const pairing = authority?.genesis?.pairing;
  if (authority === undefined || pairing === undefined || !isFounder(ctx, authority)) return false;
  const tag = await authority.genesisCommitment?.().catch(() => null);
  if (tag == null || tag === "unread") return false;
  return (await pairing.offer(tag, ctx.now.getTime()).catch(() => null)) !== null;
}

/** The page for a person who cannot do the step now, on the form's own address too: no form that can only say no. */
export async function waitingPage(ctx: RequestContext): Promise<SetupBody | null> {
  const waiting = await waitingBeforeSignature(ctx);
  return waiting === null
    ? null
    : drawn(waiting, { nowMs: ctx.now.getTime(), nonce: ctx.nonce, openCases: 0, paired: false });
}

const drawn = (facts: BeforeSignature, view: BeforeSignatureView): SetupBody => {
  const body = beforeSignatureBody(facts, view);
  return facts.kind === "setup_running" ? { body, refreshSeconds: WAIT_SECONDS } : { body };
};

/** Above Install, which opens before the first signature: the step that is left, with its button. */
export async function stepLeft(ctx: RequestContext): Promise<string> {
  if ((await waitingBeforeSignature(ctx)) !== null) return "";
  return noticeBox({
    tone: "warn",
    messageHtml: `<p>${escHtml(W.title)}. ${escHtml(W.judges)}</p><p>${button("/genesis", W.start, "primary")}</p>`,
  });
}

/** The shell's body for any address before the first signature. */
export async function beforeSignaturePage(ctx: RequestContext, openCases: number): Promise<SetupBody> {
  const [facts, paired] = await Promise.all([beforeSignatureFacts(ctx), pairingOpen(ctx)]);
  return drawn(facts, { nowMs: ctx.now.getTime(), nonce: ctx.nonce, openCases, paired });
}
