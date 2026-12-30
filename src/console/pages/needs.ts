import { authorityDraftForm } from "../authority/draft-form.js";
import { emptyState, noticeBox, supportFold } from "../components.js";
import { deploymentLine, deploymentOf } from "../defend-deployment.js";
import { readFailures } from "../words/read-failures.js";
// ("Needs you"): what a person has to do, and nothing else: what waits for an approver, then every critical problem. The
// number in the title, the rows below it, Home and the menu are one list (model/problems.ts). A ledger or a findings
// board the console could not read is said above the list, and the page never says "Nothing needs you" over a read it
// could not make (proof or silence).

import { fromLastModified } from "../../authority/kernel/clock.js";
import { basisId } from "../../authority/kernel/effect.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import type { HeldQuiet } from "../../model/board-quiet.js";
import type { Finding } from "../../model/index.js";
import { RunId } from "../../model/primitives.js";
import { carriedHeld, type PassOffer, passOffers } from "../../policy/effective.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { escHtml } from "../../render/escape.js";
import { readLive } from "../live-read.js";
import { type ApproverAlarm, type NeedsNow, needsNow, type OwnerTask } from "../model/problems.js";
import { readNeeds } from "../model/verdict-read.js";
import { dashboardReadWarning, displayBoard, skippedBoardRecords } from "../routes/read.js";
import { foldRulesTurnOn } from "../stocked-releases.js";
import type { ConsoleResponse, RequestContext, Route } from "../types.js";
import { PASS_EXTEND_WORDS } from "../words/exceptions.js";
import { kindLabel } from "../words/ledger.js";
import { PARAMS_WORDS } from "../words/params.js";
import { SHELL_EMPTY_WORDS } from "../words/rail.js";
import { SETTING_HEADLINES } from "../words/settings.js";
import { dateTimeWords } from "../words/when.js";
import { findingPath } from "./findings.js";
import { keeperName, page, readFold, whenInWords } from "./ledger.js";
import { fixRows, HOME_WORDS, liveNeedRows } from "./now.js";
import { countermandButton, type Signing, signingFor, waitingItem } from "./pending.js";
import { rowId } from "./settings/row.js";
import type { JournalEntry } from "./settings/state.js";

export const NOTHING_NEEDS_YOU = "Nothing needs you";
export const REVIEW_WINDOW_DAYS = 30;
export const ENDING_WINDOW_DAYS = 14;
const DAY_MS = 86_400_000;

/** In the order of the page. What could not be read, and what can wait, is listed and not counted. */
export const NEED_GROUPS = [
  "unread",
  "failure",
  "setup",
  "standdown",
  "decision",
  "keeper",
  "critical",
  "pass",
  "review",
  "ending",
] as const;
export type NeedGroup = (typeof NEED_GROUPS)[number];
const CAN_WAIT: ReadonlySet<NeedGroup> = new Set(["pass", "review", "ending"]);

export interface NeedRow {
  readonly group: NeedGroup;
  /** Markup; every interpolated string escaped. */
  readonly html: string;
}

interface Act {
  readonly href: string;
  readonly label: string;
}

/** One fixed sentence for each alarm of the record that an approver has to settle, and where. */
export const APPROVER_ALARM_ROWS: Readonly<Record<ApproverAlarm, { words: string; act: Act; also?: Act }>> = {
  AUTHORITY_RECOVERY_PENDING: {
    words: "Somebody asked to recover this install. If no approver did, stop it now.",
    act: { href: "/pending", label: "Review the claim" },
    also: { href: "/runbooks/R-regenesis", label: "How recovery works" },
  },
  AUTHORITY_RECOVERY_REFUSED: {
    words: "Somebody tried to recover this install and was refused. If no approver did, treat it as a break-in.",
    act: { href: "/runbooks/R-regenesis", label: "Check the recovery" },
  },
  AUTHORITY_RECOVERY_VETOED: {
    words: "An approver stopped a recovery of this install. Whoever asked for it had the recovery code.",
    act: { href: "/runbooks/R-regenesis", label: "See what to do" },
  },
  AUTHORITY_RECOVERED: {
    words:
      "This install was recovered: one new approver took over, and no earlier passkey works. Check that you know them.",
    act: { href: "/settings#people", label: "Review approvers" },
    also: { href: "/runbooks/R-regenesis", label: "How recovery works" },
  },
  KEEPER_KEY_CLONED: {
    words: "An approver's passkey looks copied: its counter went backward.",
    act: { href: "/settings#people", label: "Review approvers" },
    also: { href: "/runbooks/R-freeze", label: "Freeze a passkey" },
  },
  KEEPER_KEY_CLASS_CHANGED: {
    words: "An approver's passkey signed as another kind of key than the one that was enrolled.",
    act: { href: "/settings#people", label: "Review approvers" },
    also: { href: "/runbooks/R-freeze", label: "Freeze a passkey" },
  },
  KEEPER_SIGNING_BURST: {
    words: "An approver signed an unusual number of decisions in a short time.",
    act: { href: "/settings#people", label: "Review approvers" },
    also: { href: "/runbooks/R-freeze", label: "Freeze a passkey" },
  },
  AUTHORITY_NEW_GENERATION: {
    words: "Approvals were started again with a new first signature. Check that you know the approvers.",
    act: { href: "/settings#people", label: "Review approvers" },
    also: { href: "/runbooks/R-new-generation", label: "How a new record starts" },
  },
  AUTHORITY_BELOW_QUORUM: {
    words: "Fewer approvers can sign than a decision needs.",
    act: { href: "/settings#people", label: "Review approvers" },
  },
  CLOCK_SKEW_DECISIVE: {
    words: "Two clocks disagree so much that a signed decision would count by one and not by the other.",
    act: { href: "/runbooks/R-01", label: "Check the clock" },
  },
};

const TASK_WORDS = Object.freeze({
  first_signature: "Nobody can approve changes yet.",
  first_signature_act: "Make yourself the approver",
  setup: "Setup is not finished.",
  setup_act: "Continue setup",
  setup_access: "The access that setup used is still switched on.",
  setup_access_act: "See how to turn it off",
  licence: Object.freeze({
    expired: "The license expired, so Warden only watches.",
    invalid: "The license is not valid, so Warden only watches.",
  }),
  licence_act: "Open the license",
  licence_ends: (when: string): string => `The license expires on ${when}.`,
  parameters_act: "Open the settings of the install",
  record_rules: (n: number): string =>
    n === 1
      ? "1 new rule for the signed record came with this release. It is off until you turn it on."
      : `${n} new rules for the signed record came with this release. They are off until you turn them on.`,
  record_rules_act: "See the rules",
  approver: (name: string): string => `${name} accepted an invitation and waits to be confirmed.`,
  approver_act: "Open approvers",
  defend_act: "Open Defend",
  pending: (what: string, name: string): string => `Waits for approval: ${what}, by ${name}.`,
  locked: (what: string, name: string): string => `Takes effect soon: ${what}, by ${name}. It can still be stopped.`,
  review: "Review",
  no_scan: "Critical problems appear here when the first full scan has finished.",
  none: "Nothing needs you now.",
  waiting: "Waiting for you",
  can_wait: "Can wait",
});

export interface NeedsInput {
  /** The console's fold, or null when the ledger could not be read. */
  readonly state: FoldState | null;
  /**
   * The findings board. `null`: the read answered and no scan has written one yet. `undefined`: it could not be read
   * (S3 denied or throttled, a key refused), which is never the same as none.
   */
  readonly board: DashboardInput | null | undefined;
  readonly boardWarning?: string;
  readonly nowMs: number;
  /** The keeper's buttons, or null when the person signs nothing here. */
  readonly signing: Signing | null;
  /**
   * The newest run's own findings (its report-hash-checked board), for the passes they match; null when it could
   * not be read. Absent: no class pass is in force, so there is nothing to look for.
   */
  readonly findings?: readonly Finding[] | null;
  /** The quiet decisions that run held over their ceilings, with what each would have quieted (its board). */
  readonly held?: readonly HeldQuiet[];
  /** Signed wardensec-base records the gate's newest reconcile read as another value in the live base. */
  readonly baseUnapplied?: number;
  /** What waits now, as Home and the menu count it. Read from the record and the board where it is absent. */
  readonly needs?: NeedsNow;
  readonly defendHtml?: string;
}

/**
 * How many of the fold's signed wardensec-base records the gate's newest reconcile refused as an administrator's act:
 * the base holds another value. A record the journal does not name, or a base it could not read, is not counted here:
 * Install › Parameters says that it cannot tell.
 */
export function baseUnapplied(state: FoldState, journal: readonly JournalEntry[] | null): number {
  if (journal === null) return 0;
  const records = new Set(
    state.install_records.params.flatMap((p) => (p.stack === "base" && p.by !== null ? [p.by] : [])),
  );
  return journal.filter(
    (e) => records.has(e.record_sha256) && e.outcome === "refused" && e.refusal === "GATE_BASE_ADMIN_ACT",
  ).length;
}

// A class pass that matches a finding it never counted leaves that finding loud (policy/effective.ts passOffers): one
// row per finding, and for a keeper the one form that drafts `pass.extend` for it. The console proposes; the passkey
// decides, and the kernel re-checks the pass and the finding.
function passRows(state: FoldState, input: NeedsInput): NeedRow[] {
  if (input.findings === undefined) return [];
  if (input.findings === null) {
    return [
      li(
        "unread",
        "The console could not read the last run's findings, so it cannot say whether a new resource matches an existing pass. The findings request failed. Review Runs.",
      ),
    ];
  }
  const shown = new Map((input.board?.findings ?? []).map((f) => [f.fid, f.title]));
  const at = fromLastModified(input.nowMs);
  const held = input.held ?? [];
  return [
    ...passOffers(state, at, input.findings, held).map((o) => passRow(state, o, shown, input)),
    ...carriedHeld(state, at, input.findings, held).map((c) => carriedRow(c.key, c.finding_ids, shown)),
  ];
}

// An allowlist pass a genesis carried cannot be extended (a pass.extend names a record of this generation only), so
// the row says what is true and the way out: end it and sign it again from the latest run, on its Settings row.
function carriedRow(key: string, ids: readonly string[], shown: ReadonlyMap<string, string>): NeedRow {
  const label = SETTING_HEADLINES[key] ?? key;
  const links = ids
    .map((fid) => {
      const path = findingPath(fid);
      const title = escHtml(shown.get(fid) ?? fid);
      return path === null ? title : `<a href="${escHtml(path)}">${title}</a>`;
    })
    .join(", ");
  return {
    group: "pass",
    html: `<li class="need pass"><p>${escHtml(PASS_EXTEND_WORDS.carried_row)}: ${links}</p><p>${escHtml(PASS_EXTEND_WORDS.carried(label))}</p><p><a href="/settings#${escHtml(rowId(key))}">${escHtml(label)}</a></p></li>`,
  };
}

function passRow(state: FoldState, o: PassOffer, shown: ReadonlyMap<string, string>, input: NeedsInput): NeedRow {
  const fid = o.finding.finding_id;
  const path = findingPath(fid);
  const title = escHtml(shown.get(fid) ?? o.finding.title);
  const rule = state.exceptions.find((x) => x.seq === o.seq)?.accept?.rule_id ?? o.finding.rule_id;
  const detail =
    o.kind === "policy.change"
      ? PASS_EXTEND_WORDS.detail_allowlist(SETTING_HEADLINES[o.key ?? ""] ?? o.key ?? "", o.seq)
      : PASS_EXTEND_WORDS.detail(rule, o.seq);
  const what = `${escHtml(PASS_EXTEND_WORDS.row)}: ${path === null ? title : `<a href="${escHtml(path)}">${title}</a>`}`;
  const signing = input.signing;
  // A keeper signed it already and it waits out its lock: say so, and offer no second signature.
  const id = basisId(fid);
  const waiting = state.decisions.some(
    (d) =>
      (d.status === "pending" || d.status === "locked") &&
      d.extension?.pass === o.body_sha256 &&
      d.extension.finding_id === id,
  );
  if (waiting) {
    return {
      group: "pass",
      html: `<li class="need pass"><p>${what}</p><p>${escHtml(PASS_EXTEND_WORDS.waiting)}</p></li>`,
    };
  }
  const form =
    signing === null || path === null
      ? ""
      : authorityDraftForm(
          "pass.extend",
          `<input type="hidden" name="intent" value="${escHtml(signing.intent)}"><input type="hidden" name="finding" value="${escHtml(fid)}"><input type="hidden" name="pass" value="${o.seq}"><label for="pass-${o.seq}-${escHtml(fid.slice(2))}">${escHtml(PASS_EXTEND_WORDS.reason)}</label><input type="text" id="pass-${o.seq}-${escHtml(fid.slice(2))}" name="note" maxlength="200" required><button type="submit" class="primary">${escHtml(PASS_EXTEND_WORDS.let_through)}</button>`,
        );
  return {
    group: "pass",
    html: `<li class="need pass"><p>${what}</p><p>${escHtml(detail)}</p>${form}</li>`,
  };
}

function li(group: NeedGroup, text: string, extra = ""): NeedRow {
  return { group, html: `<li class="need ${group}"><p>${escHtml(text)}</p>${extra}</li>` };
}

/** A row with its one button: the sentence says what waits, the button does it or opens the page that does. */
function row(group: NeedGroup, whatHtml: string, act: Act): NeedRow {
  return {
    group,
    html: `<li class="item need"><div class="what">${whatHtml}</div><a class="act button" href="${escHtml(act.href)}">${escHtml(act.label)}</a></li>`,
  };
}

const said = (group: NeedGroup, words: string, act: Act, also?: Act): NeedRow =>
  row(
    group,
    `<p>${escHtml(words)}</p>${also === undefined ? "" : `<p class="muted"><a href="${escHtml(also.href)}">${escHtml(also.label)}</a></p>`}`,
    act,
  );

/** How a decision or a stand-down is shown: with its own form on Needs you, as a link to that form on Home. */
interface TaskView {
  readonly state: FoldState | null;
  readonly nowMs: number;
  readonly signing: Signing | null;
  readonly forms: boolean;
  readonly defendHtml?: string;
}

function taskRow(t: OwnerTask, view: TaskView): NeedRow {
  const { state } = view;
  const name = (id: string): string => (state === null ? id : keeperName(state, id));
  switch (t.kind) {
    case "first_signature":
      return said("setup", TASK_WORDS.first_signature, { href: "/genesis", label: TASK_WORDS.first_signature_act });
    case "setup":
      return said("setup", TASK_WORDS.setup, { href: "/install", label: TASK_WORDS.setup_act });
    case "setup_access":
      return said("setup", TASK_WORDS.setup_access, {
        href: "/install/reference/parameters#param-gate-GateBootstrap",
        label: TASK_WORDS.setup_access_act,
      });
    case "defend":
      return row("failure", view.defendHtml ?? "", { href: "/defend", label: TASK_WORDS.defend_act });
    case "licence":
      return said("failure", TASK_WORDS.licence[t.state], { href: "/settings#licence", label: TASK_WORDS.licence_act });
    case "approver":
      return said("keeper", TASK_WORDS.approver(t.name), { href: "/keepers", label: TASK_WORDS.approver_act });
    case "approvers": {
      const { words, act, also } = APPROVER_ALARM_ROWS[t.code];
      return said("failure", t.times > 1 ? `${words} (${t.times} times)` : words, act, also);
    }
    case "standdown": {
      const words = `${name(t.of.author)} stood Warden down (${t.of.kind}) on ${whenInWords(t.of.lm)}. It can still be countermanded.`;
      return view.forms && state !== null
        ? li("standdown", words, countermandButton(state, t.of, view.signing))
        : said("standdown", words, { href: "/pending", label: TASK_WORDS.review });
    }
    case "decision": {
      if (view.forms && state !== null)
        return { group: "decision", html: waitingItem(state, t.of, view.nowMs, view.signing) };
      const words = t.of.status === "pending" ? TASK_WORDS.pending : TASK_WORDS.locked;
      return said("decision", words(kindLabel(t.of.kind, true), name(t.of.author)), {
        href: "/pending",
        label: TASK_WORDS.review,
      });
    }
  }
}

const byGroup = (rows: readonly NeedRow[]): NeedRow[] =>
  NEED_GROUPS.flatMap((group) => rows.filter((r) => r.group === group));

/** The signed record's tasks for Home: the rows of Needs you, each with a link where that page has a form. */
export async function taskRows(ctx: RequestContext): Promise<string[]> {
  const { tasks } = await readNeeds(ctx);
  if (tasks.length === 0) return [];
  const state = await readFold(ctx);
  const defendHtml = deploymentLine(await deploymentOf(ctx, state));
  const view = { state, nowMs: ctx.now.getTime(), signing: null, forms: false, defendHtml };
  return byGroup(tasks.map((t) => taskRow(t, view))).map((r) => r.html);
}

/** Every row, in the order of the page. */
export function needsYou(input: NeedsInput): NeedRow[] {
  const rows: NeedRow[] = [];
  const { state, nowMs, signing } = input;
  const board = input.board ?? null;
  const needs = input.needs ?? needsNow({ state, board, approver: signing?.keeper ?? null, nowMs });
  if (state === null) {
    rows.push({
      group: "unread",
      html: `<li class="need">${noticeBox({
        tone: "bad",
        source: "Ledger",
        messageHtml: readFailures.needs("incomplete"),
      })}</li>`,
    });
  } else if (state.degraded !== null) {
    rows.push(
      li(
        "unread",
        readFailures.ledgerPartial("incomplete"),
        supportFold({ summary: "For support", code: state.degraded }),
      ),
    );
  }
  if (input.board === undefined) {
    rows.push({
      group: "unread",
      html: `<li class="need">${noticeBox({
        tone: "bad",
        source: "Findings",
        ...(input.boardWarning === undefined
          ? {
              time: dateTimeWords(nowMs),
              messageHtml: `The findings read failed at ${escHtml(dateTimeWords(nowMs))}. New critical findings are unknown.`,
              next: { href: "/needs", label: "Retry findings" },
            }
          : { messageHtml: input.boardWarning }),
      })}</li>`,
    });
  } else if (input.board === null) {
    rows.push(li("unread", TASK_WORDS.no_scan));
  }
  const view = {
    state,
    nowMs,
    signing,
    forms: true,
    ...(input.defendHtml === undefined ? {} : { defendHtml: input.defendHtml }),
  };
  rows.push(...byGroup(needs.tasks.map((t) => taskRow(t, view))));
  const accounts = Math.max(1, board?.coverage.accounts[1] ?? 1);
  for (const html of fixRows([...needs.critical.own, ...needs.critical.aws], accounts)) {
    rows.push({ group: "critical", html });
  }
  if (state !== null) rows.push(...passRows(state, input));
  if ((input.baseUnapplied ?? 0) > 0) {
    rows.push(
      said("review", PARAMS_WORDS.base_unapplied(input.baseUnapplied ?? 0), {
        href: "/install#parameters",
        label: TASK_WORDS.parameters_act,
      }),
    );
  }
  if (state !== null) {
    // One-time governance, not an incident: it sits with the review rows, after every critical and decision row.
    const turnOn = foldRulesTurnOn(state);
    if (turnOn !== null) {
      rows.push(
        said("review", TASK_WORDS.record_rules(turnOn.missing.length), {
          href: "/install/reference/version#ledger-rules",
          label: TASK_WORDS.record_rules_act,
        }),
      );
    }
    const expires = Date.parse(state.license.license?.expires_at ?? "");
    if (
      state.license.state !== "expired" &&
      Number.isFinite(expires) &&
      expires > nowMs &&
      expires - nowMs <= REVIEW_WINDOW_DAYS * DAY_MS
    ) {
      rows.push(
        said("review", TASK_WORDS.licence_ends(whenInWords(expires)), {
          href: "/settings#licence",
          label: TASK_WORDS.licence_act,
        }),
      );
    }
    for (const d of state.decisions) {
      if (d.status !== "applied" || (d.cls !== "quiet" && d.cls !== "quiet.narrow")) continue;
      if (d.expires_ms === undefined || d.expires_ms <= nowMs || d.expires_ms - nowMs > ENDING_WINDOW_DAYS * DAY_MS) {
        continue;
      }
      rows.push(
        li(
          "ending",
          `A quiet decision (${d.kind}) ends on ${whenInWords(d.expires_ms)}. After that Warden is loud about it again.`,
        ),
      );
    }
  }
  return rows;
}

/** The Needs you page's body. The number in the title is the number of the rows that ask for something. */
export function needsBody(rows: readonly NeedRow[], live: readonly string[] = []): string {
  const of = (keep: (group: NeedGroup) => boolean) => rows.filter((r) => keep(r.group)).map((r) => r.html);
  const unread = of((g) => g === "unread");
  const waiting = [...live, ...of((g) => g !== "unread" && g !== "critical" && !CAN_WAIT.has(g))];
  const critical = of((g) => g === "critical");
  const later = of((g) => CAN_WAIT.has(g));
  const count = waiting.length + critical.length;
  const heading = `<h1>Needs you <span class="cnt" data-count="needs_you">${count}</span></h1>`;
  if (count === 0 && unread.length === 0 && later.length === 0) {
    return `${heading}${emptyState({
      what: `${NOTHING_NEEDS_YOU}. ${SHELL_EMPTY_WORDS.needs_empty}`,
      next: { href: "/findings", label: "Review Findings" },
      secondary: { href: "/pending", label: "Open Pending" },
    })}`;
  }
  const section = (title: string, html: readonly string[], id: string) =>
    html.length === 0
      ? ""
      : `<section class="now-sect" id="${id}"><h2>${escHtml(title)}</h2><ol class="items todo">${html.join("")}</ol></section>`;
  const nothing = count === 0 && unread.length === 0 ? `<p>${escHtml(TASK_WORDS.none)}</p>` : "";
  const pendingLink = `<p class="muted">${escHtml(SHELL_EMPTY_WORDS.needs_pending_link)} <a href="/pending">Pending</a>.</p>`;
  return `<div class="needs-page">${heading}${unread.length === 0 ? "" : `<ul class="needs">${unread.join("")}</ul>`}${nothing}${section(TASK_WORDS.waiting, waiting, "waiting")}${section(HOME_WORDS.fix_first, critical, "fix-first")}${section(TASK_WORDS.can_wait, later, "can-wait")}${pendingLink}</div>`;
}

async function needsRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const [state, live, observed, needs] = await Promise.all([
    readFold(ctx),
    readLive(ctx),
    displayBoard(ctx),
    readNeeds(ctx),
  ]);
  const board = observed.failed ? undefined : observed.board;
  const targets = needs.tasks.flatMap((t) =>
    t.kind === "decision" || t.kind === "standdown" ? [t.of.body_sha256] : [],
  );
  const signing = state === null ? null : await signingFor(ctx, state, targets);
  const read = state === null ? undefined : await passFindings(ctx, state, observed.skipped === 0 ? board : undefined);
  const rows = needsYou({
    state,
    board,
    needs,
    ...(observed.failed ? { boardWarning: dashboardReadWarning(ctx, "/needs", observed.board) } : {}),
    nowMs: ctx.now.getTime(),
    signing,
    ...(read === undefined ? {} : { findings: read.findings, held: read.held }),
    baseUnapplied: state === null ? 0 : await unappliedBase(ctx, state),
    defendHtml: deploymentLine(await deploymentOf(ctx, state)),
  });
  if (live.kind === "unread") {
    rows.unshift({
      group: "unread",
      html: `<li class="need">${noticeBox({
        tone: "warn",
        messageHtml: escHtml(SHELL_EMPTY_WORDS.needs_live_unread),
        next: { href: "/install#health", label: "Check Health" },
      })}</li>`,
    });
  }
  if (observed.skipped > 0) {
    rows.unshift({ group: "unread", html: `<li class="need">${skippedBoardRecords(observed.skipped)}</li>` });
  }
  const snap = live.kind === "ok" ? { ...live.snap, needs_you: [...needs.live] } : null;
  return page(ctx, 200, "Needs you", needsBody(rows, liveNeedRows(snap, ctx.now.getTime())), "needs");
}

// The gate's journal is read only when a wardensec-base value is signed by a record; one it cannot read counts none.
async function unappliedBase(ctx: RequestContext, state: FoldState): Promise<number> {
  const read = ctx.deps.gateJournal;
  if (read === undefined || !state.install_records.params.some((p) => p.stack === "base" && p.by !== null)) return 0;
  try {
    return baseUnapplied(state, await read());
  } catch {
    return 0;
  }
}

// The newest run's own findings and what it held, read only when a pass is in force: a class pass, or a capped quiet
// change on an allowlist or asset row. Null when they could not be read.
async function passFindings(
  ctx: RequestContext,
  state: FoldState,
  board: DashboardInput | null | undefined,
): Promise<{ findings: readonly Finding[] | null; held: readonly HeldQuiet[] } | undefined> {
  const now = ctx.now.getTime();
  const classes = state.exceptions.some((x) => x.accept !== undefined && x.expires_ms > now);
  const allowlists = Object.values(state.policy_changes).some((list) =>
    list.some((c) => c.class === "quiet" && c.quiet !== undefined && (c.expires_ms ?? Infinity) > now),
  );
  if (!classes && !allowlists) return undefined;
  const runId = RunId.safeParse(board?.run.run_id);
  if (!runId.success) return { findings: null, held: [] };
  try {
    const read = await ctx.deps.store.state.getFindings(runId.data);
    return read === null ? { findings: null, held: [] } : { findings: read.findings, held: read.held ?? [] };
  } catch {
    return { findings: null, held: [] };
  }
}

export const NEEDS_ROUTES: Route[] = [
  { method: "GET", pattern: /^\/needs$/, template: "/needs", role: "viewer", handle: needsRoute },
];
