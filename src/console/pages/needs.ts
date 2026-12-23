import { authorityDraftForm } from "../authority/draft-form.js";
import { emptyState, noticeBox, supportFold } from "../components.js";
import { deploymentLine, deploymentNeedsAttention, deploymentOf } from "../defend-deployment.js";
import { installWindowCloseHtml, installWindowNeedsClose, readInstallWindow } from "../model/install-window.js";
import { readFailures } from "../words/read-failures.js";
// ("Needs you"): what needs a person, in the design's order. A ledger or a findings board the console could not read is
// a row of its own, first, and the page never says "Nothing needs you" over a read it could not make (proof or
// silence).

import { fromLastModified } from "../../authority/kernel/clock.js";
import { basisId } from "../../authority/kernel/effect.js";
import { FOLD_ALARMS, type FoldAlarmCode, type FoldState } from "../../authority/kernel/fold.js";
import type { AccountReads } from "../../model/account-reads.js";
import type { HeldQuiet } from "../../model/board-quiet.js";
import type { Finding } from "../../model/index.js";
import { RunId } from "../../model/primitives.js";
import { carriedHeld, type PassOffer, passOffers } from "../../policy/effective.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { escHtml } from "../../render/escape.js";
import { projectScope } from "../../rules/evidence-view.js";
import { readLive } from "../live-read.js";
import { accountReadsOf } from "../model/account-reads.js";
import { fetchTelling } from "../model/advisory-fetch.js";
import { pagerContext } from "../model/alert-delivery.js";
import { openProblems } from "../model/problems.js";
import { needsShown } from "../model/read-model.js";
import { dashboardReadWarning, displayBoard, skippedBoardRecords } from "../routes/read.js";
import { foldRulesTurnOn } from "../stocked-releases.js";
import type { ConsoleResponse, RequestContext, Route } from "../types.js";
import { PASS_EXTEND_WORDS } from "../words/exceptions.js";
import { PARAMS_WORDS } from "../words/params.js";
import { SHELL_EMPTY_WORDS } from "../words/rail.js";
import { NEEDS_NO_BOARD } from "../words/refusals.js";
import { SETTING_HEADLINES } from "../words/settings.js";
import { VERSION_WORDS } from "../words/version.js";
import { dateTimeWords } from "../words/when.js";
import { findingPath, isOpen } from "./findings.js";
import { currentChecks, HEALTH_NONE, pillState } from "./health.js";
import { keeperName, page, readFold, whenInWords } from "./ledger.js";
import { homeNotices, type NoticeFacts, renderGroupedNeeds } from "./now.js";
import { countermandButton, mayApprove, mayVeto, type Signing, signingFor, waitingItem } from "./pending.js";
import { rowId } from "./settings/row.js";
import type { JournalEntry } from "./settings/state.js";
import { readAdvisoryStatus } from "./vuln-read.js";

export const NOTHING_NEEDS_YOU = "Nothing needs you";
export const REVIEW_WINDOW_DAYS = 30;
export const ENDING_WINDOW_DAYS = 14;
const DAY_MS = 86_400_000;

export const NEED_GROUPS = [
  "failure",
  "standdown",
  "decision",
  "keeper",
  "critical",
  "pass",
  "review",
  "ending",
] as const;
export type NeedGroup = (typeof NEED_GROUPS)[number];

export interface NeedRow {
  readonly group: NeedGroup;
  /** Markup; every interpolated string escaped. */
  readonly html: string;
}

/** One fixed sentence per fold alarm. Only critical and high alarms are rows here; the rest are Health's. */
export const ALARM_WORDS: Readonly<Record<FoldAlarmCode, string>> = {
  AUTHORITY_UNREAD: readFailures.ledgerUnavailable("incomplete"),
  AUTHORITY_FLOOD: "The ledger holds more objects than a reader will fetch: someone flooded it.",
  AUTHORITY_UNFETCHABLE: readFailures.record("incomplete"),
  AUTHORITY_GENESIS_MISMATCH: "The ledger's first signature does not match this install's commitment.",
  AUTHORITY_TAMPERED: "A ledger record has an extra version or a delete marker: someone tampered with the ledger.",
  AUTHORITY_STRAY: "The ledger check found an unexpected object. See its key and reason on Ledger.",
  AUTHORITY_AWAITING_GENESIS: "Your first signature is pending.",
  KEEPER_KEY_CLASS_CHANGED: "An approver's passkey signed as a different class of key than it enrolled as.",
  KEEPER_KEY_CLONED: "An approver's passkey looks cloned: its signature counter went backward.",
  CLOCK_SKEW_DECISIVE: "The two clock readings disagree on something that decides an outcome, so it is held.",
  AUTHORITY_RECOVERY_PENDING: "A recovery claim is waiting. If no approver made it, veto it now.",
  AUTHORITY_RECOVERY_VETOED: "A recovery claim was vetoed.",
  AUTHORITY_RECOVERY_REFUSED: "A recovery claim was refused.",
  AUTHORITY_RECOVERED: "This install was recovered: a new epoch began.",
  RELEASE_NOT_ADOPTED: "Running release not yet approved in the ledger.",
  KEEPER_KEY_DISTRUST_PENDING: "A passkey model is waiting to be distrusted.",
  WITNESS_DISAGREES: "The Watchdog's checkpoint disagrees with this console's reading of the ledger.",
  WITNESS_SILENT: "The Watchdog has not published a checkpoint in time.",
  AUTHORITY_SOLO_PENDING: "A decision by a single approver is waiting out its lock.",
  AUTHORITY_BELOW_QUORUM: "Fewer approvers can sign than the quorum needs.",
  AUTHORITY_GENESIS: "The first signature is recorded.",
  AUTHORITY_NEW_GENERATION: "Approvals started over and carried the old policy.",
  KEEPER_SIGNING_BURST: "An approver signed an unusual number of decisions in a short time.",
  AUTHORITY_AWAY: "An approver is marked away.",
};

const LICENSE_FAILURE: Readonly<Record<string, string>> = {
  expired: "The license expired: Warden is watching only.",
  unlicensed: "No license is installed: Warden is watching only.",
  invalid: "The installed license is not valid: Warden is watching only.",
};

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
        "pass",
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

function alarmAction(code: FoldAlarmCode): string {
  switch (code) {
    case "RELEASE_NOT_ADOPTED":
      return '<p><a href="/install/reference/version">Review and adopt the release</a></p>';
    case "KEEPER_KEY_CLONED":
    case "KEEPER_KEY_CLASS_CHANGED":
    case "KEEPER_SIGNING_BURST":
      return '<p><a href="/settings#people">Review approvers</a> · <a href="/runbooks/R-freeze">Freeze a passkey</a></p>';
    case "AUTHORITY_BELOW_QUORUM":
      return '<p><a href="/settings#people">Review approvers and quorum</a></p>';
    case "AUTHORITY_RECOVERY_PENDING":
      return '<p><a href="/pending">Review or veto the claim</a> · <a href="/runbooks/R-regenesis">Check recovery</a></p>';
    case "AUTHORITY_RECOVERY_REFUSED":
    case "AUTHORITY_RECOVERY_VETOED":
    case "AUTHORITY_RECOVERED":
      return '<p><a href="/runbooks/R-regenesis">Check recovery</a></p>';
    case "AUTHORITY_NEW_GENERATION":
      return '<p><a href="/runbooks/R-new-generation">Check the new generation</a></p>';
    default:
      return '<p><a href="/ledger">Check the ledger</a> · <a href="/runbooks/R-01">Troubleshoot the alarm</a></p>';
  }
}

function failures(state: FoldState): NeedRow[] {
  const out: NeedRow[] = [];
  if (state.degraded !== null) {
    out.push(
      li(
        "failure",
        readFailures.ledgerPartial("incomplete"),
        supportFold({ summary: "For support", code: state.degraded }),
      ),
    );
  }
  const counts = new Map<FoldAlarmCode, number>();
  for (const a of state.alarms) {
    const severity = FOLD_ALARMS[a.code];
    if (severity !== "critical" && severity !== "high") continue;
    counts.set(a.code, (counts.get(a.code) ?? 0) + 1);
  }
  // Critical first, then high, each in the kernel's own order.
  for (const band of ["critical", "high"] as const) {
    for (const code of Object.keys(FOLD_ALARMS) as FoldAlarmCode[]) {
      const n = counts.get(code);
      if (n === undefined || FOLD_ALARMS[code] !== band) continue;
      out.push(li("failure", n > 1 ? `${ALARM_WORDS[code]} (${n} times)` : ALARM_WORDS[code], alarmAction(code)));
    }
  }
  const licenseState = state.status === "awaiting_genesis" ? undefined : state.license.state;
  const lic = licenseState === undefined ? undefined : LICENSE_FAILURE[licenseState];
  if (lic !== undefined) {
    // Keep the ledger's notice available if the shell could not read the license.
    const marker = licenseState === "unlicensed" ? " data-unlicensed" : "";
    out.push({
      group: "failure",
      html: `<li class="need failure"${marker}><p>${escHtml(lic)}</p><p><a href="/settings#licence">License</a></p></li>`,
    });
  }
  return out;
}

/** Every row, in the design's order. */
export function needsYou(input: NeedsInput): NeedRow[] {
  const rows: NeedRow[] = [];
  const { state, nowMs, signing } = input;
  if (state === null) {
    rows.push({
      group: "failure",
      html: `<li class="need failure">${noticeBox({
        tone: "bad",
        source: "Ledger",
        messageHtml: readFailures.needs("incomplete"),
      })}</li>`,
    });
  } else {
    rows.push(...failures(state));
    if (state.status === "awaiting_genesis" && state.degraded === null) {
      rows.push(li("review", ALARM_WORDS.AUTHORITY_AWAITING_GENESIS, '<p><a href="/genesis">Finish setup</a></p>'));
    }
    for (const s of state.standdowns) {
      if (!s.countermandable || s.countermanded_at !== null) continue;
      rows.push(
        li(
          "standdown",
          `${keeperName(state, s.author)} stood Warden down (${s.kind}) on ${whenInWords(s.lm)}. It can still be countermanded.`,
          countermandButton(state, s, signing),
        ),
      );
    }
    for (const d of state.decisions) {
      // A veto of one's own record is not asked of its author, except a viewer's invitation: Settings › People and the
      // owner's notice send its signer here to cancel it while the viewer hold runs.
      const forYou =
        signing === null
          ? d.status === "pending" || d.status === "locked"
          : mayApprove(d, signing.keeper) ||
            (mayVeto(d, nowMs) && (d.author !== signing.keeper || d.kind === "people.set"));
      if (!forYou) continue;
      rows.push({ group: "decision", html: waitingItem(state, d, nowMs, signing) });
    }
    for (const k of state.roster.keepers) {
      if (k.state !== "pending_confirm") continue;
      rows.push(
        li(
          "keeper",
          `${k.display} accepted an invitation and waits to be confirmed.`,
          '<p><a href="/keepers">Approvers</a></p>',
        ),
      );
    }
  }
  const displayedBoard = input.board ?? null;
  if (input.board === undefined) {
    rows.push(
      input.boardWarning === undefined
        ? {
            group: "critical",
            html: `<li class="need critical">${noticeBox({
              tone: "bad",
              source: "Findings",
              time: dateTimeWords(nowMs),
              messageHtml: `The findings read failed at ${escHtml(dateTimeWords(nowMs))}. New critical findings are unknown.`,
              next: { href: "/needs", label: "Retry findings" },
            })}</li>`,
          }
        : {
            group: "critical",
            html: `<li class="need critical">${noticeBox({
              tone: "bad",
              source: "Findings",
              messageHtml: input.boardWarning,
            })}</li>`,
          },
    );
  } else if (input.board === null) {
    rows.push(li("review", NEEDS_NO_BOARD));
  }
  if (displayedBoard !== null) {
    const critical = displayedBoard.findings.filter((f) => f.severity === "critical" && f.state === "NEW" && isOpen(f));
    for (const [f, ...repeats] of openProblems(critical)) {
      if (f === undefined) continue;
      const path = findingPath(f.fid);
      const title = escHtml(f.title);
      const links =
        repeats.length === 0
          ? ""
          : `<details><summary>${repeats.length + 1} regions</summary><ul>${[f, ...repeats]
              .map((row) => {
                const href = findingPath(row.fid);
                const region = escHtml(projectScope(row).region ?? "");
                return `<li>${href === null ? region : `<a href="${escHtml(href)}">${region}</a>`}</li>`;
              })
              .join("")}</ul></details>`;
      rows.push({
        group: "critical",
        html: `<li class="need critical"><p>New CRITICAL: ${path === null ? title : `<a href="${escHtml(path)}">${title}</a>`}</p>${links}</li>`,
      });
    }
    if (input.board?.setup_open_since != null) {
      rows.push(li("review", "Setup is still open.", '<p><a href="/install">Continue setup</a></p>'));
    }
  }
  if (state !== null) rows.push(...passRows(state, input));
  if ((input.baseUnapplied ?? 0) > 0) {
    rows.push(
      li(
        "review",
        PARAMS_WORDS.base_unapplied(input.baseUnapplied ?? 0),
        '<p><a href="/install#parameters">Install › Parameters</a></p>',
      ),
    );
  }
  if (state !== null) {
    // One-time governance, not an incident: it sits with the review rows, after every critical and decision row.
    const turnOn = foldRulesTurnOn(state);
    if (turnOn !== null) {
      rows.push(
        li(
          "review",
          `${VERSION_WORDS.rules_turn_on(turnOn.missing.length)}.`,
          '<p><a href="/install/reference/version#ledger-rules">Review ledger rules</a></p>',
        ),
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
        li(
          "review",
          `The license expires on ${whenInWords(expires)}. Review it before then.`,
          '<p><a href="/settings#licence">License</a></p>',
        ),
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

/** The Needs you page's body. */
export function needsBody(rows: readonly NeedRow[], live = "", totalCount?: number): string {
  const count = totalCount ?? rows.length;
  const hidden = count === 0 && rows.length > 0 ? " hidden" : "";
  const heading = `<h1>Needs you <span class="cnt"${hidden} data-count="needs_you">${count}</span></h1>`;
  const pendingLink = `<p class="muted">${escHtml(SHELL_EMPTY_WORDS.needs_pending_link)} <a href="/pending">Pending</a>.</p>`;
  if (rows.length === 0 && live === "") {
    return `${heading}${emptyState({
      what: `${NOTHING_NEEDS_YOU}. ${SHELL_EMPTY_WORDS.needs_empty}`,
      next: { href: "/findings", label: "Review Findings" },
      secondary: { href: "/pending", label: "Open Pending" },
    })}`;
  }
  const other = rows.length === 0 ? "" : `<ul class="needs">${rows.map((r) => r.html).join("")}</ul>`;
  return `${heading}${live}${other}${pendingLink}`;
}

/** Home's notices as Home reads them (routes/now.ts): Health, refused accounts, the Pager and the advisory list. */
export async function noticeFacts(ctx: RequestContext, accounts: AccountReads | null): Promise<NoticeFacts> {
  const [{ read: health, delivery, panel, grade, anchor: check }, advisory] = await Promise.all([
    currentChecks(ctx),
    readAdvisoryStatus(ctx),
  ]);
  const denied = accounts?.rows.filter((a) => a.assume_role_denied !== undefined).length ?? 0;
  const other = panel.rows.find((r) => r.kind !== "not_due" && !r.pagerNotice);
  return {
    checkGrade: grade,
    ...(panel.line ? { checkLine: panel.line, pagerOnly: other === undefined } : {}),
    ...(panel.grade === "Failing"
      ? { health: panel.grade }
      : health === HEALTH_NONE
        ? {}
        : { health: pillState(health) }),
    ...(check === undefined ? {} : { healthCheck: check }),
    ...(accounts === null || denied === 0 || accounts.rows.length !== accounts.total_accounts
      ? {}
      : { deniedAccounts: [denied, accounts.total_accounts] as const }),
    delivery,
    ...(fetchTelling(advisory, ctx.now.getTime())?.failing === true ? { feedFailing: true } : {}),
  };
}

async function needsRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const [state, live, observed] = await Promise.all([readFold(ctx), readLive(ctx), displayBoard(ctx)]);
  const board = observed.failed ? undefined : observed.board;
  const targets =
    state === null
      ? []
      : [
          ...state.decisions.filter((d) => d.status === "pending" || d.status === "locked").map((d) => d.body_sha256),
          ...state.standdowns.filter((s) => s.countermandable && s.countermanded_at === null).map((s) => s.body_sha256),
        ];
  const signing = state === null ? null : await signingFor(ctx, state, targets);
  const read = state === null ? undefined : await passFindings(ctx, state, observed.skipped === 0 ? board : undefined);
  const rows = needsYou({
    state,
    board,
    ...(observed.failed ? { boardWarning: dashboardReadWarning(ctx, "/needs", observed.board) } : {}),
    nowMs: ctx.now.getTime(),
    signing,
    ...(read === undefined ? {} : { findings: read.findings, held: read.held }),
    baseUnapplied: state === null ? 0 : await unappliedBase(ctx, state),
  });
  const [deployment, installWindow] = await Promise.all([deploymentOf(ctx, state), readInstallWindow(ctx, state)]);
  if (installWindowNeedsClose(installWindow)) {
    rows.unshift({
      group: "failure",
      html: `<li class="item need urgency-now" data-key="install-window"><span class="when cap">Now</span><div class="what">${escHtml(installWindow.line)} ${installWindowCloseHtml(installWindow)}</div><a class="act" href="/install/reference/parameters#param-gate-GateBootstrap">Review Parameters</a></li>`,
    });
  }
  if (deploymentNeedsAttention(deployment)) {
    rows.unshift({
      group: "failure",
      html: `<li class="item need urgency-now" data-key="defend-deployment"><span class="when cap">Now</span><div class="what">${deploymentLine(deployment)}</div><a class="act" href="/defend">Review Defend</a></li>`,
    });
  }
  const facts = await noticeFacts(ctx, await accountReadsOf(ctx, board ?? null));
  const notices = homeNotices(facts);
  const grouped = renderGroupedNeeds(
    live.kind === "ok" ? { ...live.snap, needs_you: needsShown(live.snap) } : null,
    ctx.now.getTime(),
    notices,
  );
  const unread =
    live.kind === "unread"
      ? noticeBox({
          tone: "warn",
          messageHtml: escHtml(SHELL_EMPTY_WORDS.needs_live_unread),
          next: { href: "/install#health", label: "Check Health" },
        })
      : "";
  const liveActions =
    grouped.html === "" ? unread : `<section class="card" aria-label="Actions">${grouped.html}${unread}</section>`;
  if (observed.skipped > 0) {
    rows.unshift({ group: "critical", html: `<li>${skippedBoardRecords(observed.skipped)}</li>` });
  }
  const liveCount = grouped.count;
  return page(ctx, 200, "Needs you", needsBody(rows, liveActions, liveCount) + pagerContext(facts), "needs");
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
