import { lockSeconds } from "../../../authority/kernel/classes.js";
import type { FoldState } from "../../../authority/kernel/fold.js";
import { lockRowFor } from "../../../authority/kernel/kinds/index.js";
import { EMPTY_VALUE_SHA256 } from "../../../authority/kernel/kinds/install-params.js";
import type { Channel } from "../../../authority/kernel/kinds/witness-channels.js";
import { ALERT_TEST_ROUTES, type AlertTestRoute } from "../../../authority/kernel/kinds/witness-test.js";
import { soloLockSeconds } from "../../../authority/kernel/solo.js";
import { CHECKS, type CheckAnswer, HUB_TOPICS } from "../../../checks/catalogue.js";
import { ALERT_DELIVERY_WORDS, type AlertDelivery } from "../../../notify/alert-delivery.js";
import { caseNoticeReference } from "../../../notify/case-outbox-shapes.js";
import type { CaseNoticeStatus, CaseNoticeView } from "../../../notify/case-outbox-status.js";
import { escHtml } from "../../../render/html-escape.js";
import { WEBHOOK_URL_MAX_CHARS } from "../../../witness/courier/webhook.js";
import {
  addressFormat,
  CHANNEL_FORM_FIELD,
  type ChannelFormRefusal,
  channelForm,
  fingerprintEnd,
  namesakes,
  ownerChannel,
  sendTestChannel,
} from "../../authority/channels.js";
import { authorityDraftForm, authorityDraftPath } from "../../authority/draft-form.js";
import { paramAnchor } from "../../authority/params-form.js";
import type { CheckFailure } from "../../checks.js";
import { discloseSentences } from "../../html.js";
import {
  type AlertPublish,
  alertDeliveryHtml,
  casePublications,
  emailCheckOutcome,
  type PublicationHistory,
  topicReadHtml,
} from "../../model/alert-delivery.js";
import { commandBlock } from "../../terminal-command.js";
import { addressMark, CHANNEL_FORM_WORDS, ALERTS_WORDS as W } from "../../words/alerts.js";
import { CASE_ALERT_WORDS, caseAlertClocks, caseAlertOpen, caseAlertOutcome } from "../../words/case-notices.js";
import { dateTimeWords, isoDateTimeWords } from "../../words/when.js";
import { keeperName } from "../ledger.js";
import type { RowAccess } from "./row.js";

// (and 5.2 section 5): Settings › Alerts, beyond its policy rows.

/** The form id the confirmation check posts under, and where. */
export const ALERTS_CHECK_FORM = "alerts-email-check";
export const ALERTS_CHECK_ACTION = "/settings/alerts/check";
export const ALERTS_TEST_ACTION = authorityDraftPath("witness.test");
const CHANNELS_KIND = "witness.channels";
const STAGE_KIND = "secret.stage";
const RUNS_ACTION = "/runs/request";
const TODO_HERE: Partial<Record<string, string>> = ALERT_DELIVERY_WORDS.todo_here;

export interface AlertTestView {
  readonly route: AlertTestRoute;
  readonly asked: number;
  readonly published: number | null;
}

export interface AlertsSectionInput {
  readonly pendingStages?: ReadonlyMap<string, "chat" | "json" | "key" | "address">;
  readonly publishes?: PublicationHistory | null;
  readonly emailTests?: readonly AlertTestView[];
  /** When each channel was added, by id. */
  readonly added?: ReadonlyMap<string, number>;
  readonly state: FoldState;
  readonly access: RowAccess;
  readonly now_ms: number;
  /** The intent a Send test form carries (the run request draft form), for a keeper; null for anyone else. */
  readonly runIntent: string | null;
  /** The intent the confirmation check carries, for a keeper; null for anyone else. */
  readonly checkIntent: string | null;
  /** The e-mail check's answer, when a keeper just ran it; null otherwise. */
  readonly check: CheckAnswer | null;
  /** The console can call the checks function. */
  readonly checkable: boolean;
  readonly checkFailed?: boolean;
  readonly checkFailure?: CheckFailure;
  readonly caseNotices?: CaseNoticeStatus | "unread";
  /** Whether alerts reach a person, as every page says it (model/alert-delivery.ts); absent: not confirmed. */
  readonly delivery?: AlertDelivery;
}

/** Text that names the token after "Token=": the marker set apart as code, so a reader sees where the token starts. */
export function tokenWordsHtml(text: string): string {
  return text
    .split("Token=")
    .map((part) => escHtml(part))
    .join("<code>Token=</code>");
}

const hidden = (name: string, value: string): string =>
  `<input type="hidden" name="${name}" value="${escHtml(value)}">`;

/** A Change form in place: the op's own inputs, the why, and the class sentence named before signing. */
function changeForm(
  id: string,
  kind: typeof CHANNELS_KIND | typeof STAGE_KIND,
  intent: string,
  label: string,
  inputs: string,
  classWords: string,
): string {
  const classLine = classWords === "" ? "" : `<p class="setting-class">${escHtml(classWords)}</p>`;
  return `<details class="setting-change" id="${id}"><summary class="button">${escHtml(label)}</summary>${authorityDraftForm(kind, `${hidden("intent", intent)}${hidden(CHANNEL_FORM_FIELD, "1")}${inputs}${classLine}<label for="${id}-note">${escHtml(W.why)}</label><input type="text" id="${id}-note" name="note" maxlength="200" placeholder="Why change delivery?" required><div class="button-row"><button type="submit" class="primary">${escHtml(W.review)}</button></div>`, "policy-form")}</details>`;
}

/** The field each refusal is about; any other stands first in its form. */
const ABOUT: Partial<Record<ChannelFormRefusal, string>> = {
  no_choice: "op",
  remove_or_replace: "op",
  confirm_or_replace: "op",
  bad_address: "address",
  in_use: "address",
  bad_role: "role",
  bad_keeper: "keeper",
  channels_unknown_keeper: "keeper",
  not_notice: "confirm",
  not_staged: "fp",
  bad_value: "value",
};

/** Where on this page a posted form stands, by the id `changeForm` drew it with, and which field its refusal is about. */
export function postedAlertForm(form: URLSearchParams, refusal: ChannelFormRefusal) {
  const op = form.get("op") ?? "";
  const channel = form.get("channel_id");
  const stage =
    form.get("secret") === "webhook_signing_key" ? "key" : form.get("format") === "chat" ? "slack" : "webhook";
  const id = channel !== null ? `s-ch-${channel}` : op === "stage" ? `s-stage-${stage}` : `s-${op.replace("_", "-")}`;
  return { id, field: ABOUT[refusal] ?? null };
}

function headline(state: FoldState, c: Channel): string {
  if (c.role === "notice") return `${W.role_notice} ${keeperName(state, c.keeper_id ?? "")}`;
  if (c.role === "alarm") return c.kind === "email" ? W.role_alarm_email : W.role_alarm;
  return W.role_report;
}

function alertWaits(state: FoldState) {
  const solo = state.roster.keepers.filter((k) => k.state === "confirmed").length <= 1;
  const signedLocks = state.policy["assurance.solo_locks"] ?? null;
  const forRow = (row: Parameters<typeof lockSeconds>[0]) =>
    solo ? soloLockSeconds(row, signedLocks) : lockSeconds(row, false);
  return {
    stageWaitS: forRow(lockRowFor("secret.stage", "access")),
    channelWaitS: forRow(lockRowFor("witness.channels", "root")),
    ownerWaitS: forRow("root.long"),
  };
}

function alertsWordsFor(state: FoldState) {
  const waits = alertWaits(state);
  return {
    ...W,
    owner_value: W.owner_value_for(waits.ownerWaitS),
    class_add: W.class_add_for(waits.channelWaitS),
    class_change: W.class_change_for(waits.channelWaitS),
    class_stage: W.class_stage_for(waits.stageWaitS),
    class_channel: W.class_channel_for(waits.channelWaitS),
  };
}

/** The masked address a check just read, when it can only be this channel's. */
function maskedAddress(input: AlertsSectionInput, c: Channel): string | undefined {
  const topic = c.role === "alarm" ? "wardensec-pager" : "wardensec-notice";
  const read = (input.check?.email_recipients?.[topic] ?? []).filter((r) => r.state !== "gone");
  const same = (input.state.witness_records.channels ?? []).filter((x) => x.kind === "email" && x.role === c.role);
  const alone = same.length === 1 && (c.role !== "alarm" || setupAlarms(input.state).length === 0);
  const one = c.kind === "email" && c.role !== "report" && read.length === 1 && alone;
  return one ? read[0]?.hint : undefined;
}

/** What is known of an address the ledger holds only as a fingerprint: the day it was added, and its mask after a check. */
function hiddenAddress(input: AlertsSectionInput, c: Channel): string {
  const alike = namesakes(input.state.witness_records.channels ?? [], c);
  const { id, day } = addressMark(c.channel_id, alike, input.added);
  const masked = maskedAddress(input, c);
  return [
    ...(id === "" ? [] : [`${id}.`]),
    ...(day === "" ? [] : [W.added_on(day)]),
    masked === undefined ? W.held_by_fingerprint : W.masked_as(masked),
  ].join(" ");
}

const alarmEmails = (state: FoldState): readonly Channel[] =>
  (state.witness_records.channels ?? []).filter((c) => c.kind === "email" && c.role === "alarm");

/** The alarm address given at setup is a parameter of the installation, never an entry of the signed list. */
const setupAlarms = (state: FoldState) =>
  state.install_records.params.filter(
    (p) =>
      p.value_sha256 !== EMPTY_VALUE_SHA256 &&
      ((p.stack === "gate" && p.name === "PagerEmail") || (p.stack === "hub" && p.name === "PagerEndpoint")),
  );

function setupAlarmRows(state: FoldState): string {
  return setupAlarms(state)
    .map(
      (p) =>
        `<div class="setting" id="s-setup-${paramAnchor(p.stack, p.name)}"><div class="setting-head"><h4>${escHtml(W.role_alarm_email)}</h4><span class="setting-provenance">${escHtml(W.from_setup)}</span></div><p class="setting-value"><a href="/install/reference/parameters#${paramAnchor(p.stack, p.name)}">${escHtml(W.setup_change)}</a></p></div>`,
    )
    .join("");
}

/**
 * What a person can do with one address, as one question. Nothing is chosen for them. What the ledger would refuse is
 * not offered: the reason stands there instead, with the step that comes first.
 */
function changeAddress(input: AlertsSectionInput, c: Channel, isConfirmation: boolean): string {
  if (input.access.kind !== "keeper") return "";
  const W = alertsWordsFor(input.state);
  const id = `s-ch-${c.channel_id}`;
  const alarmEmail = c.kind === "email" && c.role === "alarm";
  const pager = input.delivery?.topics?.pager;
  // Until another address works, the install service keeps the one alarm address that does.
  if (
    alarmEmail &&
    pager?.confirmed === 1 &&
    pager.pending === 0 &&
    alarmEmails(input.state).length + setupAlarms(input.state).length === 1
  ) {
    const steps = W.replace_steps.map((step) => `<li>${escHtml(step)}</li>`).join("");
    return `<details class="setting-change" id="${id}"><summary class="button">${escHtml(W.change)}</summary><div class="policy-form"><p>${escHtml(W.only_confirmed)}</p><ol>${steps}</ol><p><a class="button primary" href="#s-add-email-address">${escHtml(W.add_first)}</a></p></div></details>`;
  }
  const field =
    c.kind === "email"
      ? `<label for="${id}-address">${escHtml(W.new_address)}</label><input type="email" id="${id}-address" name="address" maxlength="254">`
      : stagedSelect(input, `${id}-fp`, c.format === "chat" ? "chat" : "json");
  const choice = (op: string, words: string) =>
    `<label><input type="radio" name="op" value="${op}" required> ${escHtml(words)}</label>`;
  const removal = channelForm(input.state, new URLSearchParams({ op: "remove", channel_id: c.channel_id }));
  const others = [
    ...(removal.ok ? [choice("remove", W.remove)] : []),
    ...(c.role === "notice" && !isConfirmation ? [choice("confirm", W.make_confirmation)] : []),
  ];
  const hints = [
    ...(removal.ok ? [] : [W.cannot_remove(CHANNEL_FORM_WORDS[removal.refusal])]),
    ...(field === "" ? [W.stage_first] : []),
    ...(alarmEmail && pager?.confirmed === 1 ? [`${W.one_confirmed} ${W.see_which}`] : []),
  ].map((words) => `<p class="hint">${escHtml(words)}</p>`);
  if (field === "" && others.length === 0) return hints.join("");
  const question =
    others.length === 0
      ? `${hidden("op", "restage")}${field.replace(' maxlength="254"', ' maxlength="254" required')}`
      : `<fieldset><legend><strong>${escHtml(W.question(maskedAddress(input, c) ?? W.this_address))}</strong></legend>${field === "" ? "" : choice("restage", W.restage) + field}${others.join("")}</fieldset>`;
  return changeForm(
    id,
    CHANNELS_KIND,
    input.access.intent,
    W.change,
    `${hidden("channel_id", c.channel_id)}${question}${hints.join("")}`,
    W.class_change,
  );
}

/** One e-mail channel in the row pattern: what it receives, why the address is not shown, one Change. */
function emailRow(
  input: AlertsSectionInput,
  c: Channel,
  owner: Channel | null,
  confirmIds: ReadonlySet<string>,
): string {
  const W = alertsWordsFor(input.state);
  const isOwner = c.channel_id === owner?.channel_id;
  const head = isOwner ? W.owner : headline(input.state, c);
  const value = isOwner ? W.owner_value : hiddenAddress(input, c);
  const confirm = confirmIds.has(c.channel_id) ? `<p class="setting-states">${escHtml(W.confirmation)}</p>` : "";
  const provenance = `<span class="setting-provenance">${escHtml(W.signed_email)}</span>`;
  const action = isOwner ? "" : changeAddress(input, c, confirmIds.has(c.channel_id));
  return `<div class="setting" id="s-ch-row-${c.channel_id}"><div class="setting-head"><h4>${escHtml(head)}</h4>${provenance}</div><p class="setting-value">${escHtml(value)}</p>${confirm}${action}</div>`;
}

const alertTests = ALERT_TEST_ROUTES.map((route) => ({
  route,
  id: `s-email-test-${route}`,
  name: W.test_route[route],
}));

/** Names and fragment targets shared by the Alerts tab and Settings search. */
export function alertControls(canChange: boolean) {
  return [
    { id: "s-alert-email", label: W.email },
    { id: "s-email-tests", label: W.email_test_title },
    ...alertTests.map(({ id, name }) => ({ id, label: canChange ? W.test_send(name) : name })),
    { id: "s-manage-email", label: W.manage_email },
    { id: "s-alert-slack", label: W.slack },
    { id: "s-alert-webhooks", label: W.webhooks },
  ];
}

function emailTests(input: AlertsSectionInput): string {
  const time = (ms: number) => {
    const at = new Date(ms).toISOString();
    return `<time datetime="${at}">${at}</time>`;
  };
  const routes = alertTests
    .map(({ route, id, name }) => {
      const form =
        input.access.kind === "keeper"
          ? authorityDraftForm(
              "witness.test",
              `${hidden("intent", input.access.intent)}<button type="submit" name="alert_test" value="${route}">${escHtml(W.test_send(name))}</button>`,
              "inline",
            )
          : "";
      const latest = input.emailTests?.find((row) => row.route === route);
      const result =
        latest === undefined
          ? ""
          : `<p>${escHtml(W.test_asked)} ${time(latest.asked)}.</p><p>${
              latest.published === null
                ? escHtml(W.test_pending)
                : `${escHtml(W.test_published)} ${time(latest.published)}.`
            }</p><p>${escHtml(W.test_receipt)}</p>`;
      return `<h5 id="${id}">${escHtml(name)}</h5>${form}${result}`;
    })
    .join("");
  return `<div class="setting" id="s-email-tests"><h4>${escHtml(W.email_test_title)}</h4><p>${escHtml(W.test_budget)}</p>${routes}</div>`;
}

function addEmailForm(input: AlertsSectionInput): string {
  if (input.access.kind !== "keeper") return "";
  const W = alertsWordsFor(input.state);
  const keepers = input.state.roster.keepers.filter((k) => k.state === "confirmed");
  const inputs = `${hidden("op", "add_email")}<label for="s-add-email-address">${escHtml(W.address)}</label><input type="email" id="s-add-email-address" name="address" maxlength="254" required><label for="s-add-email-role">${escHtml(W.receives)}</label><select id="s-add-email-role" name="role"><option value="alarm">${escHtml(W.role_alarm_email)}</option><option value="report">${escHtml(W.role_report)}</option><option value="notice">${escHtml(W.role_notice)}…</option></select><label for="s-add-email-keeper">${escHtml(W.whose)}</label><select id="s-add-email-keeper" name="keeper">${keepers
    .map((k) => `<option value="${escHtml(k.keeper_id)}">${escHtml(keeperName(input.state, k.keeper_id))}</option>`)
    .join("")}</select><label><input type="checkbox" name="confirm" value="on"> ${escHtml(W.confirm_box)}</label>`;
  return changeForm("s-add-email", CHANNELS_KIND, input.access.intent, W.add_email, inputs, W.class_add);
}

/** The guided step for SNS's own confirmation: where the mail is, how to ask for it again, where the token goes, Check. */
function confirmStep(input: AlertsSectionInput): string {
  const spec = CHECKS.email_confirmed;
  const region = input.state.genesis?.hub?.home_region ?? null;
  const link =
    region === null
      ? ""
      : `<p><a href="${escHtml(spec.console.replaceAll("{region}", region))}" rel="noopener" target="_blank">${escHtml(W.check_open)}</a></p>`;
  const c = input.check;
  const result = input.checkFailed === true || c !== null ? emailCheckOutcome(c, input.checkFailure) : "";
  const button = !input.checkable
    ? `<p>${escHtml(W.cannot_check)}</p>`
    : input.checkIntent === null
      ? ""
      : `<form method="post" action="${ALERTS_CHECK_ACTION}" class="inline">${hidden("intent", input.checkIntent)}<button type="submit">${escHtml(W.check)}</button></form>`;
  const defend = input.state.defend?.on == null ? "" : `<p class="setting-value">${tokenWordsHtml(W.defend_mails)}</p>`;
  const texts = [W.confirm_find, W.confirm_token, W.confirm_run, W.confirm_check];
  const steps = texts.map((t) => `<li>${escHtml(t)}</li>`).join("");
  const command = commandBlock(W.confirm_command, W.confirm_command_session);
  const handoff = `<p class="copyrow"><button type="button" class="secondary" data-copy="s-email-confirm-steps" data-copy-from="s-email-confirm-steps">${escHtml(W.confirm_handoff)}</button><span id="s-email-confirm-steps-status" role="status"></span></p><textarea id="s-email-confirm-steps" hidden readonly rows="7" aria-label="${escHtml(W.confirm_handoff)}">${escHtml([W.confirm_why, W.confirm_command_session, W.confirm_command, ...texts.map((t, i) => `${i + 1}. ${t}`)].join("\n"))}</textarea>`;
  return `<div class="setting guided-step" id="s-email-confirm"><div class="setting-head"><h4>${escHtml(spec.step)}</h4></div><p>${escHtml(W.confirm_cli)}</p>${c === null ? command : ""}<details class="fold"><summary>${W.how_confirm}</summary>${c === null ? "" : command}${defend}<p class="setting-value">${escHtml(W.confirm_why)}</p><ol class="confirm-steps">${steps}</ol>${handoff}<p class="quiet">${escHtml(W.recovery)}</p>${link}</details>${result}${button}</div>`;
}

/** A Slack or signed webhook channel: what it receives, Send test once it can, one Change. */
function webhookRow(input: AlertsSectionInput, c: Channel): string {
  const W = alertsWordsFor(input.state);
  let test = "";
  const eligibility = sendTestChannel(input.state, c.channel_id);
  if (eligibility?.ok === false && eligibility.refusal === "no_signing_key") {
    test = `<p class="quiet">${escHtml(W.send_test_needs_key)}</p>`;
  } else if (eligibility?.ok && input.runIntent !== null) {
    test = `<form method="post" action="${RUNS_ACTION}" class="inline">${hidden("intent", input.runIntent)}${hidden("send_test", c.channel_id)}<button type="submit">${escHtml(W.send_test)}</button></form><p class="quiet">${escHtml(W.send_test_note)}</p>`;
  }
  return `<div class="setting" id="s-ch-row-${c.channel_id}"><div class="setting-head"><h4>${escHtml(headline(input.state, c))}</h4><span class="setting-provenance">${escHtml(W.in_effect)}</span></div><p class="setting-value">${escHtml(hiddenAddress(input, c))}</p>${test}${changeAddress(input, c, false)}</div>`;
}

/** The applied address stages no channel uses yet, newest first, named by the end of their fingerprint only. */
function unusedStages(input: AlertsSectionInput, format: "chat" | "json") {
  const used = new Set((input.state.witness_records.channels ?? []).map((c) => c.fp));
  return input.state.secret_records.stages
    .filter(
      (s) =>
        s.secret === "notify_address" && !used.has(s.fingerprint) && (addressFormat(s.value_id) ?? format) === format,
    )
    .reverse();
}

function stagedSelect(input: AlertsSectionInput, id: string, format: "chat" | "json"): string {
  const free = unusedStages(input, format);
  if (free.length === 0) return "";
  return `<label for="${id}">${escHtml(W.staged)}</label><select id="${id}" name="fp">${free
    .map((s) => `<option value="${escHtml(s.fingerprint)}">${escHtml(fingerprintEnd(s.fingerprint))}</option>`)
    .join("")}</select>`;
}

function waitingFor(input: AlertsSectionInput, format: "chat" | "json" | "key" | "webhooks") {
  return input.state.decisions.filter(
    (d) =>
      d.kind === "secret.stage" &&
      (d.status === "locked" || d.status === "pending") &&
      (format === "webhooks"
        ? input.pendingStages?.get(d.body_sha256) !== "chat"
        : input.pendingStages?.get(d.body_sha256) === format),
  );
}

function waitingStages(input: AlertsSectionInput, format: "chat" | "json"): string {
  const waiting = waitingFor(input, format === "chat" ? "chat" : "webhooks");
  const ready = unusedStages(input, format);
  const lines = [
    ...waiting.map(
      (d) =>
        `<li>${escHtml(W.stage_kind[input.pendingStages?.get(d.body_sha256) ?? "unknown"])} · ${escHtml(W.staged_waiting)} ${
          d.apply_at === undefined
            ? "…"
            : `<time datetime="${new Date(d.apply_at).toISOString()}">${escHtml(dateTimeWords(d.apply_at))}</time>`
        }</li>`,
    ),
    ...ready.map((s) => `<li>${escHtml(W.staged_ready)}: ${escHtml(fingerprintEnd(s.fingerprint))}</li>`),
  ];
  return lines.length === 0 ? "" : `<ul class="setting-states">${lines.join("")}</ul>`;
}

function stageForm(
  input: AlertsSectionInput,
  id: string,
  label: string,
  secret: string,
  format: string | null,
  includeClassNote = true,
): string {
  if (input.access.kind !== "keeper") return "";
  const field =
    secret === "webhook_signing_key"
      ? `<label for="${id}-value">${escHtml(W.signing_key)}</label><input type="password" id="${id}-value" name="value" minlength="32" maxlength="256" autocomplete="off" required>`
      : `<label for="${id}-value">${escHtml(format === "chat" ? W.slack_url : W.webhook_url)}</label><input type="password" id="${id}-value" name="value" maxlength="${WEBHOOK_URL_MAX_CHARS}" autocomplete="off" required>`;
  const inputs = `${hidden("op", "stage")}${hidden("secret", secret)}${format === null ? "" : hidden("format", format)}${field}`;
  const waits = alertWaits(input.state);
  const words = includeClassNote
    ? format === "chat"
      ? `${W.class_stage_for(waits.stageWaitS)} ${W.egress_slack}`
      : W.class_stage_for(waits.stageWaitS)
    : "";
  return changeForm(id, STAGE_KIND, input.access.intent, label, inputs, words);
}

/** A signed channel selects the staged address and its host together. */
function slackPrerequisites(input: AlertsSectionInput): string {
  if (input.access.kind !== "keeper") return "";
  const ready = unusedStages(input, "chat").length > 0;
  const waitingDecision = waitingFor(input, "chat")[0];
  const waiting = waitingDecision !== undefined;
  const { stageWaitS } = alertWaits(input.state);
  const stageAtMs = ready
    ? input.now_ms
    : waiting && waitingDecision.apply_at !== undefined
      ? waitingDecision.apply_at
      : input.now_ms + stageWaitS * 1000;
  const earliestLine = ready ? W.slack_earliest_ready : W.slack_earliest_one(dateTimeWords(stageAtMs));
  const row = (met: boolean, bodyHtml: string) =>
    `<li data-met="${met ? "yes" : "no"}">${escHtml(met ? W.prereq_met : W.prereq_unmet)}: ${bodyHtml}</li>`;
  const stageHtml = ready
    ? escHtml(W.prereq_stage_ready_for(stageWaitS))
    : waiting
      ? `<a href="/pending">${escHtml(W.prereq_stage_waiting_for(stageWaitS))}</a>`
      : `<a href="#s-stage-slack">${escHtml(W.prereq_stage_none_for(stageWaitS))}</a>`;
  return `<details class="fold" data-slack-prereqs><summary>${escHtml(W.slack_prereq_summary(ready ? 1 : 0, 1))}</summary><p class="hint" data-slack-earliest>${escHtml(earliestLine)}</p><p>${escHtml(W.slack_prereq_title)}</p><ul class="setting-states">${row(ready, stageHtml)}</ul><p>${escHtml(W.egress_slack)}</p></details>`;
}

function keyReady(input: AlertsSectionInput): boolean {
  return input.state.secret_records.stages.some((s) => s.secret === "webhook_signing_key");
}

function webhookPrerequisites(input: AlertsSectionInput): string {
  if (input.access.kind !== "keeper") return "";
  const address = unusedStages(input, "json").length > 0;
  const key = keyReady(input);
  const row = (kind: "json" | "key", met: boolean, href: string) => {
    const waiting = waitingFor(input, kind).length > 0;
    const label = escHtml(W.stage_kind[kind]);
    return `<li data-met="${met ? "yes" : "no"}">${met ? `${escHtml(W.prereq_met)}: ${label}` : `<a href="${waiting ? "/pending" : href}">${escHtml(waiting ? W.stage_pending : W.prereq_unmet)}: ${label}</a>`}</li>`;
  };
  return `<details class="fold" data-webhook-prereqs${address && key ? "" : " open"}><summary>${escHtml(W.webhook_prereq_summary(Number(address) + Number(key)))}</summary><ul class="setting-states">${row("json", address, "#s-stage-webhook")}${row("key", key, "#s-stage-key")}</ul></details>`;
}

function addChannelForm(input: AlertsSectionInput, id: string, op: "add_slack" | "add_webhook"): string {
  const format = op === "add_slack" ? "chat" : "json";
  if (
    input.access.kind !== "keeper" ||
    unusedStages(input, format).length === 0 ||
    (format === "json" && !keyReady(input))
  )
    return "";
  const W = alertsWordsFor(input.state);
  const inputs = `${hidden("op", op)}${stagedSelect(input, `${id}-fp`, format)}<label for="${id}-role">${escHtml(W.receives)}</label><select id="${id}-role" name="role"><option value="alarm">${escHtml(W.role_alarm)}</option><option value="report">${escHtml(W.role_report)}</option></select>`;
  return changeForm(id, CHANNELS_KIND, input.access.intent, W.add_channel, inputs, W.class_channel);
}

/** The Alerts section's own content, before the digest rows. */
export function caseNoticeSection(status: CaseNoticeStatus | "unread"): string {
  const A = CASE_ALERT_WORDS;
  const title = `<h3>${escHtml(A.title)}</h3>`;
  if (status === "unread") return `${title}<p class="warn">${escHtml(A.unread)}</p>`;
  const lines = [
    ...(status.failed === 0 ? [] : [`<p class="warn">${escHtml(A.failed(status.failed))}</p>`]),
    discloseSentences(`${A.counts(status)} ${A.accepted_note} ${A.retry_note}`, "Delivery notes", { leadCount: 3 }),
    ...(status.writerHeld ? [`<p class="warn">${escHtml(A.writer_held)}</p>`] : []),
    ...(status.waitingForCommit === 0 ? [] : [`<p>${escHtml(A.waiting_commit(status.waitingForCommit))}</p>`]),
    ...(status.unreadProof === 0 ? [] : [`<p>${escHtml(A.proof_unread(status.unreadProof))}</p>`]),
    ...(status.compatibilityHeld === 0 ? [] : [`<p>${escHtml(A.bridge_held(status.compatibilityHeld))}</p>`]),
    ...(status.partial ? [`<p>${escHtml(A.partial)}</p>`] : []),
    ...(status.atCapacity ? [`<p>${escHtml(A.at_capacity)}</p>`] : []),
  ];
  // Every alert not accepted yet, then the newest of the rest: a failed or waiting alert is never pushed off the list.
  const open = status.notices.filter(caseAlertOpen);
  const shown = [...open, ...status.recent.filter((r) => !caseAlertOpen(r))];
  const recent = shown.map((r) => `<li>${caseAlertItem(r)}</li>`).join("");
  return `${title}${lines.join("")}${recent === "" ? "" : `<ul>${recent}</ul>`}`;
}

/** One alert in one line: what it was, where it went, what the provider answered, and its times. */
export function caseAlertItem(r: CaseNoticeView): string {
  const A = CASE_ALERT_WORDS;
  const head = `${A.kind(r.kind)} · ${A.destination(r)} · ${caseAlertOutcome(r)}`;
  const strong = caseAlertOpen(r)
    ? `<strong class="warn">${escHtml(head)}</strong>`
    : `<strong>${escHtml(head)}</strong>`;
  return `${strong} <span class="muted">${escHtml(A.notice_id)}</span> <code>${escHtml(caseNoticeReference(r.notice_id ?? r.id))}</code><br>${escHtml(caseAlertClocks(r))}`;
}

export function publishHistory(
  input: Pick<AlertsSectionInput, "caseNotices" | "publishes" | "now_ms" | "delivery">,
): string {
  const day = new Date(input.now_ms).toISOString().slice(0, 10);
  const events = new Map<string, AlertPublish>();
  const history = input.publishes;
  const report = history && "rows" in history ? history : null;
  const receipts = history && "rows" in history ? history.rows : (history ?? casePublications(input.caseNotices));
  if (!receipts)
    return input.publishes === undefined && input.caseNotices === undefined
      ? ""
      : `<p class="warn">${escHtml(W.publish_unread)}</p>`;
  for (const event of receipts) {
    if (!Number.isFinite(Date.parse(event.at)) || Date.parse(event.at) > input.now_ms) continue;
    events.set(`${event.route}/${event.id}`, event);
  }
  const counted = [...events.values()].filter((e) => new Date(e.at).toISOString().startsWith(day));
  const totals = (["pager", "notice"] as const)
    .map((route) => {
      const rows = counted.filter((r) => r.route === route);
      const groups = new Map<string, number>();
      for (const row of rows) groups.set(row.watcher, (groups.get(row.watcher) ?? 0) + 1);
      const items = [...groups]
        .map(([watcher, n]) => {
          const href = /^V-\d{3}[a-z]?$/.test(watcher) ? `/rules/${watcher}` : "/install/reference/health#alarms";
          return `<li><a href="${escHtml(href)}">${escHtml(watcher)}</a> · ${n}</li>`;
        })
        .join("");
      return `<p>${route === "pager" ? "Pages" : "Notices"} · ${rows.length} (${rows.filter((e) => e.alarmState).length} alarm messages)</p>${items ? `<ul>${items}</ul>` : ""}`;
    })
    .join("");
  const changes = [...events.values()]
    .filter((r) => r.pending && r.alarmState)
    .map((e) => {
      const topic = input.delivery?.topics;
      const confirmed = topic && Date.parse(topic.at) >= Date.parse(e.at) && (topic[e.route]?.confirmed ?? 0) > 0;
      return `<li>${escHtml(e.watcher)} · ${escHtml(e.alarmState ?? "")} · ${escHtml(e.at)}. A ${e.route === "pager" ? "Pager" : "Notice"} ${escHtml(W.missed)} ${confirmed ? "The topic now has a confirmed recipient." : "Check the email confirmation."} <a href="/install/reference/health#alarms">Review current alarms</a></li>`;
    })
    .join("");
  if (input.publishes == null) {
    const accepted = counted;
    const split = (["blinded", "under_attack"] as const)
      .map(
        (kind) =>
          `<li><a href="/cases">${escHtml(CASE_ALERT_WORDS.kind(kind))}</a> · ${accepted.filter((r) => r.watcher === kind).length}</li>`,
      )
      .join("");
    return `<p>${escHtml(W.accepted_today)} · ${accepted.length}</p><ul>${split}</ul><p>${escHtml(W.history)}</p>`;
  }
  const gaps = [report?.globalGap && W.global_gap, report?.truncated && W.truncated].filter(Boolean);
  const warning = gaps.length ? `<p class="warn">${escHtml([W.partial_history, ...gaps].join(" "))}</p>` : "";
  return `<h4>Published today (UTC)</h4>${warning}${totals}<p>${escHtml(W.publication)}</p>${changes ? `<h4>Earlier changes during confirmation</h4><ul>${changes}</ul>` : ""}`;
}

function emailRecipients(check: CheckAnswer | null): string {
  const routes = check?.email_recipients;
  if (routes === undefined || check?.at == null) return "";
  const names = { "wardensec-pager": "Pager", "wardensec-notice": "Notice" };
  const empty: string[] = [];
  const summary: string[] = [];
  const lists = HUB_TOPICS.map((topic) => {
    const rows = routes[topic];
    const name = names[topic];
    const confirmed = rows?.some((row) => row.state === "confirmed");
    const status = rows === undefined ? W.recipient_unread : confirmed ? W.recipient_ok : W.recipient_missing;
    summary.push(
      `<p>${escHtml(W.recipient_line(name, status))} · <a href="${confirmed ? "#s-email-tests" : "#s-email-confirm"}">${confirmed ? W.recipient_test : W.recipient_confirm}</a></p>`,
    );
    if (rows === undefined) return `<p>${name} email could not be checked.</p>`;
    if (!confirmed) empty.push(name);
    if (rows.length === 0) return "";
    return `<h4>${name} email</h4><ul>${rows
      .map(({ hint, state }) => `<li><code>${escHtml(hint)}</code> · ${W.recipient_state[state]}</li>`)
      .join("")}</ul>`;
  }).join("");
  const warning =
    empty.length === 0 ? "" : `<p class="warn">No confirmed email recipients on ${empty.join(" or ")}.</p>`;
  return `<div id="email-recipients">${summary.join("")}<details class="fold"><summary>${W.recipient_details}</summary>${warning}<p class="quiet">AWS checked at <time datetime="${escHtml(check.at)}">${escHtml(isoDateTimeWords(check.at))}</time>.</p>${lists}</details></div>`;
}

export function alertsSection(input: AlertsSectionInput): string {
  const set = input.state.witness_records.channels ?? [];
  const owner = ownerChannel(input.state);
  const confirmIds = new Set(
    input.state.roster.keepers.flatMap((k) => {
      const mine = set.filter((c) => c.role === "notice" && c.keeper_id === k.keeper_id);
      const id = (mine.find((c) => c.confirm === true) ?? mine[0])?.channel_id;
      return id === undefined ? [] : [id];
    }),
  );
  const emails = set.filter((c) => c.kind === "email");
  const others = emails.filter((c) => c.channel_id !== owner?.channel_id);
  const ownerRow = owner === null ? "" : emailRow(input, owner, owner, confirmIds);
  const recipients = emailRecipients(input.check);
  const delivery = input.delivery;
  const pagerRead = input.check?.email_recipients?.["wardensec-pager"] !== undefined;
  const recipientNoticeKinds = ["pending", "no_email", "unconfirmed", "none"];
  const showDelivery = delivery !== undefined && (!pagerRead || !recipientNoticeKinds.includes(delivery.kind));
  const topicRead = recipients === "" ? (delivery?.topics ?? null) : null;
  // This page holds the controls the delivery steps name, so it says them as below, never as Settings › Alerts.
  const here = delivery === undefined ? undefined : { ...delivery, todo: TODO_HERE[delivery.kind] ?? delivery.todo };
  const state =
    showDelivery && here !== undefined ? alertDeliveryHtml(here, null, recipients === "", true, topicRead) : "";
  const counts = state === "" && topicRead !== null ? topicReadHtml(topicRead) : "";
  // Each change and the add form is its own fold, so the address list itself stays open: never a fold in a fold.
  const rows = setupAlarmRows(input.state) + others.map((c) => emailRow(input, c, owner, confirmIds)).join("");
  const addresses = `<div id="s-manage-email"><h4>${escHtml(W.manage_email)}</h4>${ownerRow}${
    rows === "" ? `<p>${escHtml(W.none_email)}</p>` : rows
  }${addEmailForm(input)}</div>`;
  const email = `<h3 id="s-alert-email">${escHtml(W.email)}</h3>${recipients}${state}${counts}${publishHistory(input)}${emailTests(input)}${confirmStep(input)}${addresses}`;
  const viewer = input.access.kind === "keeper" ? "" : `<p class="lede">${escHtml(W.viewer)}</p>`;
  const caseStatus = input.caseNotices === undefined ? "" : caseNoticeSection(input.caseNotices);
  const start = `<div class="alerts">${viewer}${email}${caseStatus}`;
  const slacks = set.filter((c) => c.kind === "webhook" && c.format === "chat");
  const slack = `<h3 id="s-alert-slack">${escHtml(W.slack)}</h3>${
    slacks.length === 0 ? `<p>${escHtml(W.none_slack)}</p>` : slacks.map((c) => webhookRow(input, c)).join("")
  }${waitingStages(input, "chat")}${slackPrerequisites(input)}${stageForm(input, "s-stage-slack", W.stage_slack, "notify_address", "chat")}${addChannelForm(input, "s-add-slack", "add_slack")}`;
  const hooks = set.filter((c) => c.kind === "webhook" && c.format !== "chat");
  const webhooks = `<h3 id="s-alert-webhooks">${escHtml(W.webhooks)}</h3>${
    hooks.length === 0 ? `<p>${escHtml(W.none_webhooks)}</p>` : hooks.map((c) => webhookRow(input, c)).join("")
  }${waitingStages(input, "json")}${webhookPrerequisites(input)}${stageForm(input, "s-stage-webhook", W.stage_webhook, "notify_address", "json", true)}${stageForm(input, "s-stage-key", W.stage_key, "webhook_signing_key", null, false)}${addChannelForm(input, "s-add-webhook", "add_webhook")}`;
  return `${start}${slack}${webhooks}</div>`;
}
