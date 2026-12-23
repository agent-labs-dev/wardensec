import type { AuthorityKind } from "../../../authority/kernel/body.js";
import type { Now } from "../../../authority/kernel/clock.js";
import { defendConfig, defendPending } from "../../../authority/kernel/defend-on.js";
import type { FoldState } from "../../../authority/kernel/fold.js";
import { readDeployAssumers } from "../../../authority/kernel/genesiscarry.js";
import { signedDeployAssumers } from "../../../authority/kernel/kinds/defend.js";
import { NIGHT_WATCH_BOUNDS } from "../../../authority/kernel/kinds/order.js";
import { entitlementsOf } from "../../../authority/kernel/licstate.js";
import { escHtml } from "../../../render/html-escape.js";
import { ordersInForce, pauseStands } from "../../../verifier/authority.js";
import { CAP_IDS, DEFAULT_LIMITS, DEFEND_HARD_LIMITS, effectiveLimits } from "../../../verifier/judge/limits.js";
import { removalInForce } from "../../../verifier/removal.js";
import { rehearsalEnd } from "../../../verifier/standing/night-watch.js";
import { DEFEND_CLASSES, DEFEND_FORM_FIELD } from "../../authority/defend-forms.js";
import { authorityDraftForm } from "../../authority/draft-form.js";
import { orderRegion } from "../../authority/managed-order-form.js";
import { deploymentLine, type ObservedDefend } from "../../defend-deployment.js";
import type { HistoryLine } from "../../model/creator-history.js";
import { defendCanonicalState } from "../../model/verdict.js";
import { OPERATOR_SESSION, terminalCommand } from "../../terminal-command.js";
import { MANAGED_ORDER_WORDS as M, sharedOrderLimit } from "../../words/orders.js";
import { CAP_WORDS, DEFEND_CONTROL_WORDS, DEFEND_WORDS, listWords } from "../../words/settings.js";
import { DEFEND_STATE_LABELS } from "../../words/verdict.js";
import { defendSetupIntro } from "../defend.js";
import { splitSentence } from "../why.js";
import { renderCreatorHistory } from "./creator-history.js";
import { orderName, reportOpened } from "./defend-rehearsal.js";
import { activityLine, type OrderActivity, templatesList } from "./defend-templates.js";
import { type RowAccess, timeWords } from "./row.js";

// Settings › Defend says what the ledger holds. What it holds is the fold's one Defend reading (kernel/defend-on.ts),
// the same the gate and the verifier's judge take. Only what the state allows is offered: a button the kernel would
// refuse is worse than none.

export interface DefendNow {
  readonly on: boolean;
  /** Chosen at setup, and waiting for its A17 terminal readback (the fold's `readback` path). */
  readonly starting: boolean;
  /** The kinds of action it may take (in effect, or chosen at setup while starting); null when neither. */
  readonly classes: readonly string[] | null;
  readonly paused: boolean;
  /** A change turning Defend on or off is waiting for approval or its waiting period. */
  readonly waiting: boolean;
  /**
   * A `defend.enable` waiting while Defend is off: when it takes effect (epoch ms), or null while it still waits for
   * approvals. Undefined when none waits.
   */
  readonly enable_at?: number | null;
  /** A signed removal is in force (verifier/removal.ts): when it runs out (epoch ms). Undefined when none is. */
  readonly removal_until?: number;
}

const ON_OFF: ReadonlySet<string> = new Set(["defend.enable", "defend.disable"]);
const WAITING: ReadonlySet<string> = new Set(["pending", "locked"]);

/** Chosen at setup and waiting for its A17 terminal readback; a genesis choice without a Defend licence never starts. */
export function defendChosenNotRun(state: FoldState): boolean {
  const pending = defendPending(state);
  return (
    defendConfig(state) === null &&
    pending.some((x) => x.path === "readback") &&
    !pending.some((x) => x.path === "licence")
  );
}

/**
 * Defend's state at this fold, from the fold's one Defend reading (kernel/defend-on.ts): on, its kinds of action and
 * which path is waiting come from `defendConfig` and `defendPending`, never from counting records here.
 */
export function defendNow(state: FoldState, nowMs: number): DefendNow {
  const cfg = defendConfig(state);
  const pending = defendPending(state);
  const on = cfg !== null;
  const starting = defendChosenNotRun(state);
  const enable = on ? undefined : pending.find((x) => x.path === "enable");
  const classes = on ? cfg.classes : starting ? (state.genesis_defend?.classes ?? null) : null;
  const waiting = state.decisions.some((d) => ON_OFF.has(d.kind) && WAITING.has(d.status));
  // A keeper's pause is read as the verifier honours it: the kernel's stand-down state, so a countermanded pause, an
  // uncosigned one past its hour and a solo author's withdrawal all end it, though the decision still reads "applied".
  const resumed = state.decisions.some((d) => d.kind === "defend.resume" && d.status === "applied");
  const byKeeper = state.standdowns.some((s) => s.kind === "defend.pause") && pauseStands(state, at(nowMs));
  const paused = byKeeper || (state.defend_paused_by_recovery && !resumed);
  // The verifier's own test: while a signed removal is in force, Defend takes no new action (verifier/authority.ts).
  const until = removalInForce(state)?.until_ms;
  return {
    on,
    starting,
    classes,
    paused: on && paused,
    waiting,
    ...(enable?.path === "enable" ? { enable_at: enable.apply_at_ms } : {}),
    ...(on && typeof until === "number" ? { removal_until: until } : {}),
  };
}

/** The console's one reading of the clock, as the kernel's early/late pair. */
const at = (ms: number): Now => ({ early: ms, late: ms });

const p = (text: string): string => `<p>${escHtml(text)}</p>`;
const W = DEFEND_CONTROL_WORDS;
/** An order the ledger shows nothing for did nothing. */
const NO_ACTIVITY: OrderActivity = Object.freeze({ acted: 0, held: 0, would: 0, complete: true });

/** One held item for Holding now: its act, the action in words, and when it ends by itself. */
export interface HeldRow {
  readonly act12: string;
  readonly action_words: string;
  readonly expires_ms: number;
  /** What it holds as a person names it ("role/ci-deployer"), from the action's own request; absent when not read. */
  readonly target?: string;
  /** A step of a signed response plan: its case, by id and headline (sentence HTML). */
  readonly plan?: { readonly case_id: string; readonly headline_html: string };
  /** An undo signed for it and not run yet, in words with when it takes effect; absent when none waits. */
  readonly undo?: string;
}

/** What a keeper's controls need beside the fold. A viewer gets none of them. */
export interface DefendControls {
  readonly homeRegion?: string | undefined;
  readonly retainedReview?: boolean;
  readonly access: RowAccess;
  /** What Defend holds now, from the verifier's head; null when it could not be read. */
  readonly holds: readonly HeldRow[] | null;
  readonly contested?: string;
  /** The intent for one of the Defend act forms (Undo, Undo all) by its form id, issued for this person. */
  readonly intentFor?: (formId: string) => string;
  /**
   * What each order in force did, by its hash, from the verifier's ledger: null when it could not be read. Absent, the
   * page says nothing of activity.
   */
  readonly activity?: ReadonlyMap<string, OrderActivity> | null;
  readonly history?: readonly HistoryLine[];
}

function why(id: string): string {
  return `<label for="${id}-note">${escHtml(W.why)}</label><input type="text" id="${id}-note" name="note" maxlength="200" required>`;
}

/** A form is already behind its own disclosure, so the reasons after its first sentence are a quieter paragraph. */
function formLede(lede: string, reasons: string): string {
  const { first, rest } = splitSentence(lede);
  const more = [rest, reasons].filter((x) => x !== "").join(" ");
  return `${p(first)}${more === "" ? "" : `<p class="muted">${escHtml(more)}</p>`}`;
}

/** One Settings › Defend form: the authority draft route, the kind, its own fields, a why and Review. */
function draftForm(
  kind: AuthorityKind,
  id: string,
  intent: string,
  label: string,
  lede: string,
  inner = "",
  reasons = "",
): string {
  return `<details class="setting-change" id="${id}"><summary class="button">${escHtml(label)}</summary>${authorityDraftForm(kind, `<input type="hidden" name="intent" value="${escHtml(intent)}"><input type="hidden" name="${DEFEND_FORM_FIELD}" value="1">${formLede(lede, reasons)}${inner}${why(id)}<button type="submit" class="primary">${escHtml(W.review)}</button>`, "policy-form")}</details>`;
}

function turnOnForm(state: FoldState, intent: string): string {
  // The kinds chosen last (genesis's choice or the last configuration) are ticked; identities otherwise.
  const before = state.genesis_defend?.classes ?? ["identity"];
  const boxes = DEFEND_CLASSES.map((c) => {
    const id = `defend-class-${c}`;
    const on = (before as readonly string[]).includes(c) ? " checked" : "";
    return `<label for="${id}"><input type="checkbox" id="${id}" name="defend_class" value="${c}"${on}> ${escHtml(W.class_lines[c] ?? c)}</label>`;
  }).join("");
  const signed = state.defend?.on ?? null;
  const carried = state.genesis?.defend?.settings.other.deploy_assumers;
  const list =
    signed !== null ? signedDeployAssumers(signed) : carried === undefined ? null : readDeployAssumers(carried);
  return draftForm("defend.enable", "defend-on", intent, W.turn_on, W.turn_on_lede, `${boxes}${assumersField(list)}`);
}

/** The deploy-assumer snapshot to sign, filled with the one in effect: only a signed snapshot protects. */
function assumersField(list: readonly { arn: string; unique_id: string }[] | null): string {
  const text = (list ?? []).map((a) => `${a.arn} ${a.unique_id}`).join("\n");
  return `<label for="defend-assumers">${escHtml(W.deploy_assumers_label)}</label><textarea id="defend-assumers" name="deploy_assumers" rows="3">${escHtml(text)}</textarea>`;
}

function limitsForm(state: FoldState, intent: string): string {
  const cfg = defendConfig(state);
  const lim = effectiveLimits(cfg?.settings.limits);
  const now = lim.ok ? lim.limits : DEFAULT_LIMITS;
  const caps = CAP_IDS.map((id) => {
    const c = DEFEND_HARD_LIMITS.caps[id];
    const fid = `defend-cap-${id}`;
    return `<label for="${fid}">${escHtml(CAP_WORDS[id] ?? id)} (${escHtml(W.cap_default(DEFAULT_LIMITS[id]))})</label><input type="number" id="${fid}" name="cap_${id}" min="${c.min}" max="${c.ceiling}" step="1" value="${now[id]}">`;
  }).join("");
  const protectedNow = cfg?.protected ?? [];
  const remove =
    protectedNow.length === 0
      ? ""
      : `<p>${escHtml(W.protected_now)}</p>${protectedNow
          .map((x, i) => {
            const fid = `defend-unprotect-${i}`;
            return `<label for="${fid}"><input type="checkbox" id="${fid}" name="protect_remove" value="${escHtml(x)}"> ${escHtml(W.stop_protecting)} <code>${escHtml(x)}</code></label>`;
          })
          .join("")}`;
  const bg = (cfg?.breakglass ?? []).map((b) => `${b.arn} ${b.unique_id}`).join("\n");
  const enabled = cfg?.settings.block_sets === true;
  const blockSets = `<label for="defend-blocks">${escHtml(W.block_sets_label)}</label><select id="defend-blocks" name="block_sets"><option value="off"${enabled ? "" : " selected"}>Off</option><option value="on"${enabled ? " selected" : ""}>On</option></select><p>${escHtml(W.block_sets_help)}</p>`;
  const inner = `${blockSets}<fieldset><legend>${escHtml(W.caps_label)}</legend><p>${escHtml(sharedOrderLimit(DEFAULT_LIMITS.all_firings_per_hour))}</p>${caps}</fieldset><label for="defend-protect">${escHtml(W.protect_label)}</label><textarea id="defend-protect" name="protect_add" rows="3"></textarea>${remove}<label for="defend-breakglass">${escHtml(W.breakglass_label)}</label><textarea id="defend-breakglass" name="breakglass" rows="3">${escHtml(bg)}</textarea>${cfg === null ? "" : assumersField(signedDeployAssumers(cfg))}`;
  return draftForm("defend.settings", "defend-limits", intent, W.limits, W.limits_lede, inner);
}

function holdingNow(holds: readonly HeldRow[] | null, controls: DefendControls | null): string {
  const head = `<h3>${escHtml(W.holding)}</h3>${controls?.contested ?? ""}`;
  if (holds === null) return `${head}${p(W.holding_unread)}`;
  if (holds.length === 0) return controls?.contested ? head : `${head}${p(W.holding_none)}`;
  const issue = controls?.access.kind === "keeper" ? controls.intentFor : undefined;
  const rows = holds
    .map((h) => {
      // An item whose undo is already signed says when it takes effect, and offers no second undo.
      const undo =
        h.undo !== undefined
          ? `<p class="muted">${escHtml(h.undo)}</p>`
          : issue === undefined
            ? ""
            : `<form method="post" action="/defend/a/${escHtml(h.act12)}/undo" class="policy-form inline"><input type="hidden" name="intent" value="${escHtml(issue(`defend:undo:${h.act12}`))}">${why(`defend-undo-${h.act12}`)}<button type="submit">${escHtml(W.undo)}</button></form>`;
      const what =
        h.target !== undefined
          ? ` <code>${escHtml(h.target)}</code>`
          : h.plan !== undefined
            ? ` <span class="muted">${escHtml(W.plan_step)}</span> <a href="/c/${escHtml(h.plan.case_id)}#response">${h.plan.headline_html}</a>`
            : "";
      return `<li><a href="/defend/a/${escHtml(h.act12)}"><b>${escHtml(h.action_words)}</b></a>${what} <span class="muted">${escHtml(W.ends_at(timeWords(h.expires_ms)))}</span>${undo}</li>`;
    })
    .join("");
  const all =
    issue === undefined || holds.every((h) => h.undo !== undefined)
      ? ""
      : `<form method="post" action="/defend/undo-all" class="policy-form"><input type="hidden" name="intent" value="${escHtml(issue("defend:undo-all"))}">${p(W.undo_lede)}${why("defend-undo-all")}<button type="submit">${escHtml(W.undo_all)}</button></form>`;
  return `${head}<ul class="list">${rows}</ul>${all}`;
}

/** Start night watch: the fields a person chooses; the accounts are Defend's, the times the console's clock. */
function issueForm(intent: string, region: string): string {
  const label = (id: string, text: string) => `<label for="${id}">${escHtml(text)}</label>`;
  const text = (id: string, name: string, words: string, value: string, max: number) =>
    `${label(id, words)}<input type="text" id="${id}" name="${name}" maxlength="${max}" value="${escHtml(value)}">`;
  const time = (id: string, name: string, words: string, value: string) =>
    `${label(id, words)}<input type="time" id="${id}" name="${name}" value="${value}">`;
  const num = (id: string, name: string, words: string, lo: number, hi: number, value: number) =>
    `${label(id, words)}<input type="number" id="${id}" name="${name}" min="${lo}" max="${hi}" step="1" value="${value}">`;
  const radio = (value: string, words: string, checked: boolean) =>
    `<label for="defend-order-${value}"><input type="radio" id="defend-order-${value}" name="order_window" value="${value}"${checked ? " checked" : ""}> ${escHtml(words)}</label>`;
  const area = (id: string, name: string, words: string, value = "") =>
    `${label(id, words)}<textarea id="${id}" name="${name}" rows="2">${escHtml(value)}</textarea>`;
  const B = NIGHT_WATCH_BOUNDS;
  const inner = [
    text("defend-order-name", "order_name", W.order_name, "night-watch", 40),
    `<fieldset><legend>${escHtml(W.order_when)}</legend>${radio("nightly", W.order_nightly, true)}${radio("always", W.order_always, false)}</fieldset>`,
    time("defend-order-start", "order_start", W.order_start, "22:00"),
    time("defend-order-end", "order_end_time", W.order_end_time, "07:00"),
    text("defend-order-zone", "order_zone", W.order_zone, "UTC", 64),
    area("defend-order-regions", "order_regions", W.order_regions, region),
    area("defend-order-automation", "order_automation", W.order_automation),
    num("defend-order-per-night", "order_per_night", W.order_per_night, 1, B.max_per_night, B.default_per_night),
    num("defend-order-targets", "order_targets", W.order_targets, 1, B.max_targets, B.max_targets),
    num("defend-order-days", "order_days", W.order_days, 8, 30, 30),
  ].join("");
  return draftForm(
    "defend.order",
    "defend-order-issue",
    intent,
    W.order_issue,
    W.order_issue_lede,
    inner,
    W.order_issue_why,
  );
}

/**
 * Standing orders: the orders in force, from the one reading the verifier shares (`ordersInForce`), each with when it
 * watches, whether it still rehearses and when it ends; a keeper gets End on each and Start night watch.
 */
function standingOrders(
  state: FoldState,
  nowMs: number,
  intent: string | null,
  activity: DefendControls["activity"] = undefined,
  history: readonly HistoryLine[] = [],
  homeRegion?: string,
): string {
  const live = ordersInForce(state, at(nowMs));
  const rows = live
    .map((o) => {
      // A managed order watches at any hour.
      const managed = o.order.subtype === "managed";
      const w = o.order.subtype === "managed" ? ({ mode: "always" } as const) : o.order.window;
      const when = w.mode === "always" ? W.order_window_always : W.order_window(w.start, w.end, w.time_zone);
      const rehearse = rehearsalEnd(o.order, o.effective_at);
      const ends = Math.min(o.order.expires_ms, o.effective_at + NIGHT_WATCH_BOUNDS.max_life_s * 1000);
      const limits =
        o.order.subtype === "managed"
          ? [M.limits(o.order.caps.per_hour, o.order.caps.per_activation, o.order.caps.live)]
          : [];
      const lines = [
        when,
        ...limits,
        ...(nowMs < rehearse ? [W.order_rehearsing(timeWords(rehearse))] : reportOpened(o) ? [] : [W.order_unopened]),
        W.order_ends(timeWords(ends)),
      ];
      const report = `<a href="/defend/orders/rehearsal/${escHtml(o.body_sha256)}">${escHtml(W.order_report)}</a>`;
      const id = `defend-order-end-${o.body_sha256.slice(0, 12)}`;
      const end =
        intent === null
          ? ""
          : draftForm(
              "defend.order_end",
              id,
              intent,
              managed ? M.cancel : W.order_end,
              managed ? M.cancel_lede : W.order_end_lede,
              `<input type="hidden" name="order" value="${escHtml(o.body_sha256)}">`,
            );
      const did =
        activity === undefined
          ? ""
          : `<p>${escHtml(activityLine(activity === null ? null : (activity.get(o.body_sha256) ?? NO_ACTIVITY)))}</p>`;
      return `<li><b>${escHtml(orderName(o))}</b> <span class="muted">${escHtml(lines.join(" "))}</span> ${report}${did}${end}</li>`;
    })
    .join("");
  const list = live.length === 0 ? p(W.orders_none) : `<ul class="list">${rows}</ul>`;
  const issue = intent === null ? "" : issueForm(intent, orderRegion(state, homeRegion));
  return `<h3>${escHtml(W.orders)}</h3>${list}${renderCreatorHistory(history)}${templatesList()}${issue}<p><a href="/defend/orders">${escHtml(W.orders_link)}</a></p>`;
}

/** The Defend section's content. */
export function orderAccess(state: FoldState, keeper: boolean, usable: boolean, licensed: boolean) {
  const reason =
    !licensed || !entitlementsOf(state.license).defend
      ? W.order_access.license
      : state.degraded !== null
        ? W.order_access.ledger
        : !usable
          ? W.order_access.deployment
          : !keeper
            ? W.order_access.keeper
            : null;
  return { can_issue: reason === null, issue_reason: reason };
}

export function defendSection(
  state: FoldState | null,
  nowMs: number,
  controls: DefendControls | null = null,
  deployment: ObservedDefend | null = null,
): string {
  const page = `<p><a href="/defend">${escHtml(DEFEND_WORDS.page_link)}</a></p>`;
  if (state === null) return deploymentLine(deployment) + page;
  const licensed = entitlementsOf(state.license).defend;
  const now = defendNow(state, nowMs);
  const lines: string[] = [];
  const activation = () =>
    `<p>${escHtml(DEFEND_WORDS.not_yet)}</p><p>${terminalCommand(["defend", "on"], OPERATOR_SESSION)}</p>`;
  const usable = deployment === null ? now.on : deployment.kind === "active";
  const canonical = defendCanonicalState({ licensed, deployment, defendOn: now.on });
  lines.push(`<p data-defend-canonical-state="${canonical}"><b>${escHtml(DEFEND_STATE_LABELS[canonical])}</b></p>`);
  if (deployment !== null) {
    // Keep the canonical state word alongside a failed deployment read so Settings › Defend never collapses to an error alone.
    if (deployment.kind === "read_failed") {
      lines.push(now.starting ? activation() : p(licensed ? DEFEND_WORDS.off : DEFEND_WORDS.locked));
    }
    lines.push(deploymentLine(deployment));
  } else if (now.starting) {
    lines.push(activation());
  } else {
    lines.push(p(now.on ? DEFEND_WORDS.on : licensed ? DEFEND_WORDS.off : DEFEND_WORDS.locked));
  }
  // Which path is waiting, and when it takes effect.
  if (now.enable_at !== undefined) {
    lines.push(
      p(now.enable_at === null ? DEFEND_WORDS.enable_approvals : DEFEND_WORDS.enable_at(timeWords(now.enable_at))),
    );
  }
  if (usable || now.starting) {
    lines.push(
      p(
        now.classes === null || now.classes.length === 0
          ? DEFEND_WORDS.classes_unread
          : (usable ? DEFEND_WORDS.classes : DEFEND_WORDS.chosen)(
              listWords(now.classes.map((c) => DEFEND_WORDS.class_words[c] ?? c)),
            ),
      ),
    );
  }
  if (now.removal_until !== undefined) lines.push(p(DEFEND_WORDS.removal(timeWords(now.removal_until))));
  if (usable && now.paused) lines.push(p(DEFEND_WORDS.paused));
  if (now.waiting) {
    lines.push(`<p>${escHtml(DEFEND_WORDS.waiting)} <a href="/pending">${escHtml(DEFEND_WORDS.waiting_link)}</a></p>`);
  }
  // With no Defend licence: one sentence and the plan link in place of the controls, none greyed out.
  if (!licensed) {
    lines.push(`<p>${escHtml(DEFEND_WORDS.no_licence)} <a href="#licence">${escHtml(DEFEND_WORDS.plan_link)}</a></p>`);
    lines.push(defendSetupIntro(false));
  }
  const intent = controls?.access.kind === "keeper" && licensed ? controls.access.intent : null;
  const forms: string[] = [];
  if (intent !== null && state.degraded === null) {
    if (
      !now.waiting &&
      (controls?.retainedReview ||
        (!now.on &&
          !now.starting &&
          now.enable_at === undefined &&
          (deployment === null || deployment.kind === "absent")))
    )
      forms.push(turnOnForm(state, intent));
    if (usable) {
      forms.push(
        now.paused
          ? draftForm("defend.resume", "defend-resume", intent, W.resume, W.resume_lede)
          : draftForm("defend.pause", "defend-pause", intent, W.pause, W.pause_lede),
      );
      forms.push(limitsForm(state, intent));
      forms.push(draftForm("defend.disable", "defend-off", intent, W.turn_off, W.turn_off_lede));
    }
  }
  // Without a Defend licence nothing new is held, so a Watch-only install says nothing about holding. A hold that is
  // still live outlives the licence (it ends when an approver undoes it), so the list and its Undo stay while one is.
  const live = controls?.holds !== null && controls?.holds !== undefined && controls.holds.length > 0;
  const held =
    controls === null ||
    (!licensed && !live && !controls.contested) ||
    (!usable && !live && controls.holds?.length === 0)
      ? ""
      : holdingNow(controls.holds, controls);
  const orders =
    usable && licensed
      ? standingOrders(
          state,
          nowMs,
          orderAccess(state, intent !== null, usable, licensed).can_issue ? intent : null,
          controls?.activity,
          controls?.history,
          controls?.homeRegion,
        )
      : "";
  const separate = `<p class="muted">${escHtml(W.detection_separate_prefix)} <a href="#w-budgets">${escHtml(W.detection_limits_link)}</a> ${escHtml(W.detection_separate_and)} <a href="#exceptions">${escHtml(W.detection_exceptions_link)}</a>.</p>`;
  return `<div class="setting" id="s-defend">${lines.join("")}${forms.join("")}${held}${orders}${separate}${page}</div>`;
}
