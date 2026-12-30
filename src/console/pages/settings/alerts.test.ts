import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { type FoldState, fold } from "../../../authority/kernel/fold.js";
import type { Json } from "../../../authority/kernel/strictjson.js";
import { CHECKS, type CheckAnswer } from "../../../checks/catalogue.js";
import { alertDelivery, emailCheckFacts } from "../../../notify/alert-delivery.js";
import { escHtml } from "../../../render/html-escape.js";
import { DAY, keeperId, Ledger, MIN, newKey } from "../../../testing/authority-ledger.js";
import { WEBHOOK_URL_MAX_CHARS } from "../../../witness/courier/webhook.js";
import { ALICE, consoleHarness, VIEWER } from "../../__fixtures__/signing.js";
import { SignOutcomes } from "../../authority/decide.js";
import { AUTHORITY_DRAFT_FORM } from "../../authority/draft.js";
import { doorSealer } from "../../door-seal.js";
import { readPublishes } from "../../model/alert-delivery.js";
import { ALERTS_WORDS as W } from "../../words/alerts.js";
import { bodiesOf } from "../__fixtures__/authority.js";
import {
  ALERTS_CHECK_ACTION,
  ALERTS_CHECK_FORM,
  ALERTS_TEST_ACTION,
  type AlertsSectionInput,
  alertsSection,
  tokenWordsHtml,
} from "./alerts.js";

// acceptance (5.2 section 5): E-mail with roles and the confirmation guided step, the owner address fixed, Slack and
// signed webhooks with Send test once effective, the class of each change named on the form, and Digest.

const AT = "2026-10-22T10:00:00Z";
const K1 = keeperId(1);
const SLACK = "https://hooks.slack.com/services/T0ABC123/B0ABC123/abcdefghijklmnopqrstuvwx";
const fp = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");
const ALARM = { channel_id: "C-0000000a", role: "alarm", kind: "email", fp: "1".repeat(64) };
const OWNER = { channel_id: "C-0000000b", role: "notice", kind: "email", fp: "2".repeat(64), keeper_id: K1 };
const ROOM = { channel_id: "C-0000000c", role: "report", kind: "webhook", fp: fp(SLACK), format: "chat" };
const HOOK = { channel_id: "C-0000000d", role: "alarm", kind: "webhook", fp: "4".repeat(64), format: "json" };

function ledger(
  o: { staged?: boolean; signed?: boolean | "pending"; spare?: boolean; waiting?: boolean; hosts?: string[] } = {},
) {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a], undefined, {
    channels: [ALARM, OWNER, ROOM, HOOK] as unknown as Json,
    egress: { hosts: o.hosts ?? ["hooks.slack.com", "hooks.example.com"] },
  });
  if (o.waiting === true) {
    L.put(
      "secret.stage",
      K1,
      { secret: "notify_address", value_id: "v_wait", fingerprint: "8".repeat(64) },
      { key: a },
    );
  }
  if (o.staged === true) {
    L.put("secret.stage", K1, { secret: "notify_address", value_id: "v_room", fingerprint: fp(SLACK) }, { key: a });
    L.wait(DAY + 10 * MIN);
  }
  if (o.signed) {
    L.put("secret.stage", K1, { secret: "notify_address", value_id: "v_hook", fingerprint: HOOK.fp }, { key: a });
    L.wait(DAY + 10 * MIN);
    L.put(
      "secret.stage",
      K1,
      { secret: "webhook_signing_key", value_id: "v_key", fingerprint: "7".repeat(64) },
      { key: a },
    );
    if (o.signed === true) L.wait(DAY + 10 * MIN);
  }
  if (o.spare === true) {
    L.put(
      "secret.stage",
      K1,
      { secret: "notify_address", value_id: "v_spare", fingerprint: "9".repeat(64) },
      { key: a },
    );
    L.wait(DAY + 10 * MIN);
  }
  return L;
}
const stateOf = (L: Ledger): FoldState => fold(L.input(), L.now());

const input = (state: FoldState, over: Partial<AlertsSectionInput> = {}): AlertsSectionInput => ({
  state,
  access: { kind: "keeper", intent: "tok" },
  now_ms: 0,
  runIntent: "run-tok",
  checkIntent: "check-tok",
  check: null,
  checkable: true,
  ...over,
});

describe("Settings › Alerts", () => {
  it("reconciles accepted publications by route and watcher, including a repeated receipt", () => {
    const rows = Array.from({ length: 14 }, (_, i) => ({
      id: String(i),
      route: i < 12 ? ("pager" as const) : ("notice" as const),
      watcher: i < 9 ? "V-001" : "V-002",
      at: AT,
    }));
    const html = alertsSection(input(stateOf(ledger()), { now_ms: Date.parse(AT), publishes: [...rows, ...rows] }));
    expect(html).toContain("Pages · 12");
    expect(html).toContain("Notices · 2");
    expect(html).toContain('href="/rules/V-001">V-001</a> · 9');
    expect(html).toContain('href="/rules/V-002">V-002</a> · 3');
  });
  it("preserves a pending recipient's missed recovery after confirmation", () => {
    const t = Date.parse(AT) + 600000;
    const html = alertsSection(
      input(stateOf(ledger()), {
        now_ms: t,
        publishes: [{ at: AT, id: "notice-1", watcher: "health", alarmState: "OK", pending: true, route: "notice" }],
        delivery: {
          ...alertDelivery({ scan: null, defendWaiting: false }),
          topics: { at: new Date(t).toISOString(), pager: null, notice: { confirmed: 1, pending: 0 } },
        },
      }),
    );
    expect(html).toContain("health · OK");
    expect(html).toContain("missed this change");
    expect(html).toContain("now has a confirmed recipient");
  });

  it("names the Pager and does not expose email addresses", () => {
    const html = alertsSection(input(stateOf(ledger())));
    expect(html).toContain(W.owner);
    expect(html).toContain(W.owner_value);
    expect(html).toContain(W.role_alarm_email);
    expect(html).toContain('<option value="alarm">Pager (alarms)</option>');
    expect(html).toContain(escHtml(W.confirmation));
    // The owner row has no Change form; the alarm row has one.
    const ownerRow = html.slice(
      html.indexOf(`id="s-ch-row-${OWNER.channel_id}"`),
      html.indexOf(`id="s-ch-row-${ALARM.channel_id}"`),
    );
    expect(ownerRow).not.toContain('class="setting-change"');
    expect([...ownerRow.matchAll(/<form method="post" action="([^"]+)"/g)].map((m) => m[1])).toEqual([]);
    expect(html).toContain(`id="s-ch-${ALARM.channel_id}"`);
    expect(html).not.toContain("@");
    expect(html).not.toContain(OWNER.fp);
  });

  // with Defend on the first approver gets AWS mails beside the alert ones (the pager's only while no alert address is
  // proved); the step says how to confirm each.
  it("says, only with Defend on, which AWS mails come and that each is confirmed with the command, never the link", () => {
    const state = stateOf(ledger());
    expect(alertsSection(input(state))).not.toContain(tokenWordsHtml(W.defend_mails));
    const on = { ...state, defend: { ...state.defend, on: {} } } as unknown as FoldState;
    const html = alertsSection(input(on));
    expect(html).toContain(tokenWordsHtml(W.defend_mails));
    expect(W.defend_mails).toContain("unless an alert address was already confirmed");
    expect(W.defend_mails).toContain("protected command above");
    expect(html).toContain("warden alerts confirm");
    expect(W.defend_mails).not.toContain("defend confirm");
    expect(W.defend_mails).toContain("Do not open their links");
    // Why, in one sentence: a link confirms a subscription that anyone holding one of its mails can then cancel.
    expect(W.defend_mails).toContain(
      "A link would leave the alerts open to being switched off by anyone who holds one of those mails; the command confirms them so that only your AWS account can switch them off.",
    );
  });

  it("names each wait before review", () => {
    const html = alertsSection(input(stateOf(ledger())));
    for (const words of [W.class_add, W.class_change, W.class_stage]) {
      expect(html).toContain(escHtml(words));
    }
    const addEmail = html.slice(
      html.indexOf('id="s-add-email"'),
      html.indexOf('id="s-sub-confirm"') > 0 ? html.indexOf('id="s-sub-confirm"') : undefined,
    );
    expect(addEmail).toContain("AWS alarms include the alarm name, state and account ID");
    expect(html).toContain("hooks.slack.com only once");
    // Every form posts to the one draft route of its kind, or Send test's run request.
    const actions = [...html.matchAll(/<form method="post" action="([^"]+)"/g)].map((m) => m[1]);
    expect(new Set(actions)).toEqual(
      new Set([
        "/authority/witness.channels/draft",
        "/authority/secret.stage/draft",
        ALERTS_CHECK_ACTION,
        ALERTS_TEST_ACTION,
      ]),
    );
    // A staged value is typed into a password field and never echoed.
    // Both fields take as many characters as the address check does, so a browser never cuts a pasted one short.
    for (const id of ["s-stage-slack-value", "s-stage-webhook-value"])
      expect(html).toContain(
        `<input type="password" id="${id}" name="value" maxlength="${WEBHOOK_URL_MAX_CHARS}" autocomplete="off" required>`,
      );
  });

  it("adds a channel from an applied stage no channel uses, named by its fingerprint's end and its class", () => {
    const html = alertsSection(input(stateOf(ledger({ spare: true }))));
    expect(html).toContain(escHtml(W.class_channel));
    expect(html).toContain(`<option value="${"9".repeat(64)}">…99999999</option>`);
    expect(html).toContain(`${escHtml(W.staged_ready)}: …99999999`);
  });

  it("keeps JSON addresses and waiting signing keys under Webhooks until both prerequisites take effect", () => {
    for (const signed of [false, "pending", true] as const) {
      const s = stateOf(ledger({ spare: true }));
      const state = {
        ...s,
        secret_records: {
          ...s.secret_records,
          stages: [
            ...s.secret_records.stages.map((a) => ({ ...a, value_id: "json_v_address" })),
            ...stateOf(ledger({ signed })).secret_records.stages,
          ],
        },
        decisions: stateOf(ledger({ signed })).decisions,
      };
      const pendingStages = new Map(state.decisions.map((d) => [d.body_sha256, "key" as const]));
      const html = alertsSection(input(state, { pendingStages }));
      const slack = html.slice(html.indexOf('id="s-alert-slack"'), html.indexOf('id="s-alert-webhooks"'));
      const hooks = html.slice(html.indexOf('id="s-alert-webhooks"'));
      expect(slack).not.toContain("99999999");
      expect(slack).not.toContain(W.staged_waiting);
      expect(hooks).toContain(W.webhook_prereq_summary(signed === true ? 2 : 1));
      expect(hooks.includes("s-add-webhook")).toBe(signed === true);
      expect(hooks.includes(W.staged_waiting)).toBe(signed === "pending");
    }
  });

  it("explains a missing or pending signing key only on the signed webhook row", () => {
    for (const signed of [false, "pending"] as const) {
      const html = alertsSection(input(stateOf(ledger({ staged: true, signed }))));
      const start = html.indexOf(`id="s-ch-row-${HOOK.channel_id}"`);
      expect(start).toBeGreaterThan(0);
      expect(html.slice(0, start)).not.toContain(W.send_test_needs_key);
      expect(html.slice(start)).toContain(W.send_test_needs_key);
      expect(html).not.toContain(`name="send_test" value="${HOOK.channel_id}"`);
      expect(html).toContain(`name="send_test" value="${ROOM.channel_id}"`);
    }
    const ready = alertsSection(input(stateOf(ledger({ signed: true }))));
    expect(ready).not.toContain(W.send_test_needs_key);
    expect(ready).toContain(`name="send_test" value="${HOOK.channel_id}"`);
  });

  it("offers Send test only for ready Slack and signed webhook channels", () => {
    const sendsTo = (html: string) => [...html.matchAll(/name="send_test" value="([^"]+)"/g)].map((m) => m[1]);
    const before = alertsSection(input(stateOf(ledger())));
    expect(sendsTo(before)).not.toContain(ROOM.channel_id);
    expect(sendsTo(before)).not.toContain(HOOK.channel_id);
    const after = alertsSection(input(stateOf(ledger({ staged: true }))));
    expect(after).toContain(
      `<form method="post" action="/runs/request" class="inline"><input type="hidden" name="intent" value="run-tok"><input type="hidden" name="send_test" value="${ROOM.channel_id}">`,
    );
    expect(sendsTo(after).filter((id) => id === ROOM.channel_id)).toHaveLength(1);
    expect(sendsTo(after)).not.toContain(HOOK.channel_id);
    const state = stateOf(ledger({ staged: true, signed: true }));
    expect(sendsTo(alertsSection(input(state)))).toEqual([ROOM.channel_id, HOOK.channel_id]);
    expect(sendsTo(alertsSection(input(state, { runIntent: null })))).toEqual([]);
  });

  it("offers one signed control for each email route outside the scan budget", () => {
    const html = alertsSection(input(stateOf(ledger())));
    expect(html).toContain("Send Notice test");
    expect(html).toContain("Send Pager test");
    expect(html.match(/name="alert_test"/g)).toHaveLength(2);
    expect(html).not.toMatch(/name="send_test"|uses one of the day|Warden cannot record that test/);
    const viewer = alertsSection(input(stateOf(ledger()), { access: { kind: "read" }, runIntent: null }));
    expect(viewer).not.toContain('name="alert_test"');
  });

  it("reports asked and provider acceptance separately from inbox evidence", () => {
    const asked = Date.parse(AT);
    const html = alertsSection(
      input(stateOf(ledger()), {
        emailTests: [
          { route: "notice", asked, published: asked + 1_000 },
          { route: "pager", asked, published: null },
        ],
      }),
    );
    expect(html).toContain("Asked · signed record");
    expect(html).toContain("Published · AWS accepted");
    expect(html).toContain("2026-10-22T10:00:01.000Z");
    expect(html).toContain("Publish acceptance unverified");
    expect(html).toContain("check your inbox to confirm delivery");
    expect(html).not.toContain("Confirmed received");
  });

  it("shows a viewer every channel and no form", () => {
    const html = alertsSection(
      input(stateOf(ledger({ staged: true })), { access: { kind: "read" }, runIntent: null, checkIntent: null }),
    );
    expect(html).toContain(W.viewer);
    expect(html).not.toContain("<form");
    expect(html).toContain(W.role_report);
  });

  it("shows the confirmation step's counts, never who", () => {
    const check: CheckAnswer = {
      check: "email_confirmed",
      status: "needed",
      source: "aws",
      at: AT,
      items: [
        { subject: "wardensec-pager", status: "needed", reason: "sub_authenticated", detail: "2" },
        { subject: "wardensec-notice", status: "needed", reason: "sub_pending", detail: "1" },
      ],
    };
    const delivery = alertDelivery({
      scan: null,
      defendWaiting: false,
      check: { at: AT, facts: emailCheckFacts(check) },
    });
    const html = alertsSection(input(stateOf(ledger()), { check, delivery }));
    expect(html).toContain("Pager topic: 2 confirmed email subscriptions, 0 awaiting confirmation.");
    expect(html).toContain("2 were confirmed with an authenticated request. Unsubscribe protection is not verified.");
    expect(html).toContain("This check&#39;s reading");
    expect(html).toContain(`datetime="${AT}"`);
    expect(html).toContain("Notice topic: 0 confirmed email subscriptions, 1 awaiting confirmation.");
    expect(html).toContain(escHtml(CHECKS.email_confirmed.step));
  });

  it("shows consistent UTC time for the scan and the confirming check", () => {
    const instant = "2026-10-22T10:17:38Z";
    const check: CheckAnswer = {
      check: "email_confirmed",
      status: "needed",
      source: "aws",
      at: instant,
      items: [{ subject: "wardensec-pager", status: "needed", reason: "sub_pending", detail: "1" }],
    };
    const delivery = alertDelivery({
      scan: { at: instant, pager: "pending" },
      defendWaiting: false,
      check: { at: instant, facts: emailCheckFacts(check) },
    });
    const html = alertsSection(input(stateOf(ledger()), { delivery }));
    const displayed = [...html.matchAll(/<time datetime="2026-10-22T10:17:38Z">([^<]+)<\/time>/g)].map((m) => m[1]);
    expect(displayed).toEqual(["22 Oct 2026, 10:17 UTC", "22 Oct 2026, 10:17 UTC"]);
  });

  it("renders delivery and scan timestamps for the same non-midnight instant with shared visible UTC treatment", async () => {
    const { alertDeliveryHtml, alertDeliveryLine } = await import("../../model/alert-delivery.js");
    const { scanFinishedWords } = await import("../../model/live-state.js");
    const instant = "2026-10-22T14:37:52Z";
    const expected = scanFinishedWords({ run: { finished: instant, state: "SUCCEEDED" } });
    expect(expected).toBe("22 Oct 2026, 14:37 UTC");
    const delivery = alertDelivery({
      scan: { at: instant, pager: "pending" },
      change: { at: instant, pager: "pending" },
      defendWaiting: false,
    });
    // Settings lists both readings; Cases' one line names the one reading behind its status.
    for (const [rendered, times] of [
      [alertDeliveryHtml(delivery), [expected, expected]],
      [alertDeliveryLine(delivery), [expected]],
    ] as const) {
      const visible = [...rendered.matchAll(/<time datetime="2026-10-22T14:37:52Z">([^<]+)<\/time>/g)].map((m) => m[1]);
      expect(visible).toEqual(times);
      // Raw ISO appears only inside the datetime attribute, never in visible text.
      expect(rendered.replace(/datetime="[^"]*"/g, "")).not.toContain(instant);
    }
  });

  it("shows the last recipient gone, places route warnings before the signed settings, and leaves unread routes unknown", () => {
    const check: CheckAnswer = {
      check: "email_confirmed",
      status: "needed",
      source: "aws",
      at: AT,
      items: [],
      email_recipients: {
        "wardensec-pager": [
          { hint: "p***@e***", state: "gone" },
          { hint: "w***@e***", state: "pending" },
        ],
        "wardensec-notice": [{ hint: "n***@e***", state: "confirmed" }],
      },
    };
    const delivery = alertDelivery({ scan: { at: AT, pager: "unconfirmed" }, defendWaiting: false });
    const html = alertsSection(input(stateOf(ledger()), { check, delivery }));
    const visible = html
      .replace(/(<summary[^>]*>[\s\S]*?<\/summary>)[\s\S]*?<\/details>/g, "$1")
      .replace(/<[^>]+>/g, " ")
      .trim();
    expect(visible.split(/\s+/).length, visible.replace(/\s+/g, " ")).toBeLessThanOrEqual(150);
    expect(html).not.toContain("Pager subscription problem");
    expect(html).toContain('Pager: not confirmed · <a href="#s-email-confirm">Check or confirm</a>');
    expect(html).toContain('Notice: confirmed · <a href="#s-email-tests">Send a test</a>');
    expect(html).toContain("<code>p***@e***</code> · Gone");
    expect(html).toContain("<code>w***@e***</code> · Waiting for confirmation");
    expect(html).toContain("<code>n***@e***</code> · Confirmed");
    expect(html.match(/No confirmed email recipients on Pager\./g)).toHaveLength(1);
    expect(html.indexOf('id="email-recipients"')).toBeLessThan(html.indexOf(`id="s-ch-row-${OWNER.channel_id}"`));
    const partial = alertsSection(
      input(stateOf(ledger()), {
        check: {
          ...check,
          email_recipients: {
            "wardensec-notice": [],
          },
        },
      }),
    );
    expect(partial).toContain("Pager email could not be checked.");
    expect(partial).toContain("No confirmed email recipients on Notice.");
  });

  it.each([
    ["protection_unverified", "Unsubscribe protection not verified"],
    ["confirmed", "Send a Pager test below"],
  ] as const)("keeps the action for %s after reading the Pager recipients", (pager, words) => {
    const check: CheckAnswer = {
      check: "email_confirmed",
      status: "needed",
      source: "aws",
      at: AT,
      items: [],
      email_recipients: { "wardensec-pager": [{ hint: "p***@e***", state: "confirmed" }] },
    };
    const delivery = alertDelivery({ scan: { at: AT, pager }, defendWaiting: false });
    const html = alertsSection(input(stateOf(ledger()), { check, delivery }));
    expect(html).toContain(words);
    if (pager === "confirmed") expect(html).toContain('class="delivery-todo"><a href="/settings#s-email-tests">');
  });

  it("shows the dated topic counts when no recipient check is open, and the check's own rows when one is", () => {
    const topics = { at: AT, pager: { confirmed: 1, pending: 0 }, notice: { confirmed: 0, pending: 2 } };
    const delivery = { ...alertDelivery({ scan: null, defendWaiting: false }), topics };
    const html = alertsSection(input(stateOf(ledger()), { delivery }));
    expect(html).toContain("Pager has 1 confirmed and 0 pending. Notice has 0 confirmed and 2 pending.");
    expect(html).toContain(`<time datetime="${AT}">`);
    const check = {
      at: AT,
      email_recipients: { "wardensec-pager": [{ hint: "p***@e***", state: "confirmed" }], "wardensec-notice": [] },
    };
    const checked = alertsSection(input(stateOf(ledger()), { delivery, check: check as never }));
    expect(checked).not.toContain("Pager has 1 confirmed and 0 pending.");
  });

  it("keeps route tests ahead of address management and folds the address forms", () => {
    const html = alertsSection(input(stateOf(ledger())));
    const management = html.indexOf(`<h4>${W.manage_email}</h4>`);
    expect(management).toBeGreaterThan(html.indexOf('id="s-email-tests"'));
    expect(html.indexOf('id="s-add-email"')).toBeGreaterThan(management);
    expect(html).toMatch(/<details class="setting-change" id="s-add-email"><summary class="button">/);
  });

  // The flow ends: where the mail is, how to ask AWS to send it again, where the links go, then Check.
  it("keeps the command visible and folds the confirmation steps", () => {
    const html = alertsSection(input(stateOf(ledger())));
    const step = html.slice(html.indexOf('id="s-email-confirm"'));
    const before = step.slice(0, step.indexOf("<details"));
    expect(before).toContain(W.confirm_cli);
    expect(before.match(/warden alerts confirm/g)).toHaveLength(1);
    expect(step).toContain(W.confirm_command_session);
    const handoff = step.match(/<textarea id="s-email-confirm-steps"[^>]*>([\s\S]*?)<\/textarea>/)?.[1] ?? "";
    expect(handoff.split("\n").slice(1, 3)).toEqual([
      "Runs on the setup machine with this account’s AWS session and sns:ConfirmSubscription permission.",
      escHtml(W.confirm_command),
    ]);
    expect(handoff).not.toMatch(/read.only|read access|administrator/);
    const block = before.match(/<span class="terminal-command">[\s\S]*?<\/button><\/span>/g)?.[0] ?? "";
    expect(block).toContain("warden alerts confirm --url-file");
    expect(block).toContain(
      "Runs on the setup machine with this account’s AWS session and sns:ConfirmSubscription permission.",
    );
    expect(block).not.toMatch(/read.only|read access|administrator/);
    expect(before).not.toContain(escHtml(W.confirm_find));
    expect(step).toContain("<summary>How to confirm</summary>");
    let at = -1;
    for (const words of [W.confirm_find, W.confirm_token, W.confirm_run, W.confirm_check]) {
      const i = step.indexOf(escHtml(words));
      expect(i, words).toBeGreaterThan(at);
      at = i;
    }
    expect(W.confirm_find).toContain("Request confirmation");
    expect(W.confirm_command).toContain("warden alerts confirm");
    expect(W.confirm_run).not.toContain("defend confirm");
    expect(W.confirm_run).toContain("This console never takes the link");
    expect(step).toContain(`action="${ALERTS_CHECK_ACTION}"`);
    expect(step).toContain("Keep a separate, tested Notice inbox.");
    expect(step).toContain("Warden sends Pager subscription loss warnings to Notice.");
    // No sentence stops at the marker: the words never put the token's marker before the rest of a sentence.
    for (const words of [W.confirm_find, W.confirm_token, W.confirm_run, W.confirm_check]) {
      expect(words).not.toMatch(/Token\s*[:=]/i);
    }
  });

  it("sets the marker apart when a sentence names Token= so the rest of the sentence reads on", () => {
    expect(tokenWordsHtml("copy the token after Token= and run it")).toBe(
      "copy the token after <code>Token=</code> and run it",
    );
  });

  it("says the address is signed without claiming that the check confirmed this particular address", () => {
    const state = stateOf(ledger());
    const pending = alertDelivery({ scan: { at: AT, pager: "pending" }, defendWaiting: false });
    const unconfirmed = alertsSection(input(state, { delivery: pending }));
    const ownerRow = unconfirmed.slice(
      unconfirmed.indexOf(`id="s-ch-row-${OWNER.channel_id}"`),
      unconfirmed.indexOf(`id="s-ch-row-${ALARM.channel_id}"`),
    );
    expect(ownerRow).not.toContain(W.in_effect);
    expect(ownerRow).toContain(`<span class="setting-provenance">${escHtml(W.signed_email)}</span>`);
    expect(unconfirmed).toContain(escHtml(pending.sentence));
    expect(unconfirmed).toContain('class="delivery-state delivery-warn"');
    // With no delivery read at all, nothing says In effect either.
    expect(
      alertsSection(input(state)).match(
        new RegExp(`${W.in_effect}</span></div><p class="setting-value">${escHtml(W.owner_value)}`, "g"),
      ),
    ).toBeNull();
    const confirmed = alertsSection(
      input(state, { delivery: alertDelivery({ scan: { at: AT, pager: "confirmed" }, defendWaiting: false }) }),
    );
    const row = confirmed.slice(
      confirmed.indexOf(`id="s-ch-row-${OWNER.channel_id}"`),
      confirmed.indexOf(`id="s-ch-row-${ALARM.channel_id}"`),
    );
    expect(row).toContain(W.signed_email);
    expect(row).not.toContain(W.in_effect);
  });

  // A-ALERTS ruling A2: the mail's own link confirms delivery; the command is the protected form, needed for Defend.
  it("says the mail's link suffices and names the protected command form, never a terminal-only step", () => {
    const why = CHECKS.email_confirmed.why;
    expect(why).toContain("Confirming from the mail starts delivery.");
    expect(why).toContain("only an authenticated request can then unsubscribe");
    expect(why).toContain("warden alerts confirm --url-file <file>");
    const html = alertsSection(input(stateOf(ledger())));
    const step = html.slice(html.indexOf('id="s-email-confirm"'));
    expect(step).not.toContain("in your terminal");
    expect(step).not.toContain("It requests authenticated unsubscribe");
    expect(step).toContain("only an authenticated request can unsubscribe");
    expect(W.confirm_token).toContain(
      "For Pager and Notice mail, choosing Confirm subscription in the mail starts delivery",
    );
    expect(W.confirm_token).toContain(
      "always for Defend's confirmation address, copy the whole link instead of opening it",
    );
    // A copy control for the command and a hand-off of the steps.
    expect(step).toContain(
      `<code class="mono">warden alerts confirm --url-file &quot;\${WARDEN_FILE:?Set WARDEN_FILE}&quot;</code> <button type="button" data-copy>Copy</button>`,
    );
    expect(step).toContain(`data-copy-from="s-email-confirm-steps">${W.confirm_handoff}</button>`);
    const steps = step.slice(step.indexOf('id="s-email-confirm-steps"'), step.indexOf("</textarea>"));
    for (const words of [W.confirm_find, W.confirm_token, W.confirm_run, W.confirm_check])
      expect(steps).toContain(escHtml(words));
  });
});

describe("Settings › Alerts: one question for one address", () => {
  const NIGHT = { ...ALARM, channel_id: "C-0000000e", fp: "5".repeat(64) };
  const listed = (...channels: readonly object[]): FoldState => {
    const state = stateOf(ledger());
    const read = channels.map((c) => ({ format: null, events: null, keeper_id: null, ...c }));
    return { ...state, witness_records: { ...state.witness_records, channels: read } } as unknown as FoldState;
  };
  const pager = (confirmed: number, pending = 0): Partial<AlertsSectionInput> => ({
    delivery: {
      ...alertDelivery({ scan: null, defendWaiting: false }),
      topics: { at: AT, pager: { confirmed, pending }, notice: null },
    },
  });
  const part = (html: string, id: string) => {
    const at = html.indexOf(`<details class="setting-change" id="s-ch-${id}">`);
    return at < 0 ? "" : html.slice(at, html.indexOf("</details>", at));
  };
  const change = (state: FoldState, over: Partial<AlertsSectionInput> = {}, id = ALARM.channel_id) =>
    part(alertsSection(input(state, over)), id);

  it("asks what to do and ticks no answer", () => {
    const html = alertsSection(input(listed(ALARM, OWNER, NIGHT, ROOM, HOOK)));
    expect(html).not.toMatch(/<input type="radio"[^>]* checked/);
    for (const c of [ALARM, NIGHT, ROOM]) {
      const form = part(html, c.channel_id);
      expect(form).toContain("<legend><strong>What do you want to do with this address?</strong></legend>");
      expect(form).toContain('<input type="radio" name="op" value="remove" required> Remove it</label>');
    }
    const form = part(html, ALARM.channel_id);
    // The new address stands right under the choice that needs it.
    expect(form).toMatch(
      /value="restage" required> Replace it with another address<\/label><label for="([^"]+)">New address<\/label><input type="email" id="\1" name="address"/,
    );
    // The owner address is changed in Install, so it has no form here.
    expect(part(html, OWNER.channel_id)).toBe("");
    expect(alertsSection(input(listed(ALARM, OWNER, NIGHT), { access: { kind: "viewer" } as never }))).not.toMatch(
      /name="op"|name="address"/,
    );
  });

  it("does not offer to remove the last alarm address, and says why", () => {
    const form = change(listed(ALARM, OWNER));
    expect(form).not.toContain('value="remove"');
    expect(form).not.toContain('type="radio"');
    expect(form).toContain('<input type="hidden" name="op" value="restage">');
    expect(form).toMatch(/name="address" maxlength="254" required>/);
    expect(form).toContain(
      "You cannot remove this address yet. This list must keep one alarm address, or alerts could reach nobody. Add a new alarm address first.",
    );
  });

  it("gives the steps instead of a form while AWS confirmed only this alarm address", () => {
    const steps = change(listed(ALARM, OWNER), pager(1));
    expect(steps).not.toContain("<form");
    expect(steps).toContain(W.only_confirmed);
    expect(steps.match(/<li>/g)).toHaveLength(3);
    expect(steps).toContain('<a class="button primary" href="#s-add-email-address">Add the new address</a>');
    // The link lands on the field, which a browser opens its closed part for.
    expect(alertsSection(input(listed(ALARM, OWNER), pager(1)))).toContain('id="s-add-email-address"');
    const caution = `${W.one_confirmed} ${W.see_which}`;
    expect(change(listed(ALARM, OWNER, NIGHT), pager(1, 1))).toContain(caution);
    expect(change(listed(ALARM, OWNER, NIGHT), pager(1))).toContain(caution);
    expect(change(listed(ALARM, OWNER, NIGHT), pager(2))).not.toContain(caution);
    expect(change(listed(ALARM, OWNER, NIGHT), pager(2))).toContain('value="remove"');
  });

  it("names the masked address after a check, only when it can be no other", () => {
    const check = {
      check: "email_confirmed",
      status: "done",
      source: "aws",
      at: AT,
      items: [],
      email_recipients: { "wardensec-pager": [{ hint: "o***@e***", state: "confirmed" }] },
    } as CheckAnswer;
    const one = alertsSection(input(listed(ALARM, OWNER, HOOK), { check }));
    expect(part(one, ALARM.channel_id)).toContain("What do you want to do with o***@e***?");
    expect(one).toContain("AWS shows it as o***@e***.");
    const two = alertsSection(input(listed(ALARM, OWNER, NIGHT), { check }));
    expect(part(two, ALARM.channel_id)).toContain("What do you want to do with this address?");
    expect(two).not.toContain("AWS shows it as");
  });

  it("tells two alarm addresses apart by the day each was added", () => {
    const rows = (night: string) => {
      const added = new Map([
        [ALARM.channel_id, Date.parse("2026-10-03T09:00:00Z")],
        [NIGHT.channel_id, Date.parse(night)],
      ]);
      return alertsSection(input(listed(ALARM, OWNER, NIGHT), { added }));
    };
    const html = rows("2026-10-15T09:00:00Z");
    expect(html).toContain('<p class="setting-value">Added on 3 Oct 2026. The address itself is hidden.</p>');
    expect(html).toContain('<p class="setting-value">Added on 15 Oct 2026. The address itself is hidden.</p>');
    expect(html).not.toContain("fingerprint");
    // Two of one day are told apart by the id that the review page names too.
    const alike = rows("2026-10-03T21:00:00Z");
    for (const c of [ALARM, NIGHT])
      expect(alike).toContain(`>${c.channel_id}. Added on 3 Oct 2026. The address itself is hidden.</p>`);
  });

  it("shows the alarm address given at setup, and where it is changed", () => {
    const state = listed(OWNER);
    const param = (stack: string, name: string, value: string) => ({
      stack,
      name,
      value_sha256: fp(value),
      by: null,
      until_ms: null,
      shown: null,
    });
    const installed = (value: string, ...channels: readonly object[]) => {
      const params = [param("gate", "PagerEmail", value), param("hub", "PagerEndpoint", "")];
      return {
        ...listed(OWNER, ...channels),
        install_records: { ...state.install_records, params },
      } as FoldState;
    };
    expect(alertsSection(input(installed("")))).toContain(escHtml(W.none_email));
    const html = alertsSection(input(installed("pager@example.com")));
    expect(html).not.toContain(escHtml(W.none_email));
    expect(html.match(/<h4>Pager \(alarms\)<\/h4>/g)).toHaveLength(1);
    expect(html).toContain(
      'href="/install/reference/parameters#param-gate-PagerEmail">Change it in Install › Parameters',
    );
    // Two alarm addresses exist, so the one confirmed address may be either of them.
    expect(change(installed("pager@example.com", ALARM), pager(1))).toContain("<form");
  });
});

describe("the page and its routes", () => {
  const KEY = new Uint8Array(32).fill(9);

  async function harness(calls: string[], spare = false, L = ledger({ staged: true, spare, signed: spare })) {
    const h = await consoleHarness();
    h.clock.now = new Date(L.t);
    const sealer = doorSealer(KEY);
    h.deps.authority = {
      fold: () => Promise.resolve(stateOf(L)),
      body: bodiesOf(L),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
      outcomes: new SignOutcomes(),
      sealDoor: (v, sha) => sealer.seal(v, sha),
      openDoor: (t, sha) => sealer.open(t, sha),
    };
    h.deps.checks = (check) => {
      calls.push(check);
      return Promise.resolve({
        check: "email_confirmed",
        status: "needed",
        source: "aws",
        at: h.clock.now.toISOString(),
        items: [
          { subject: "wardensec-pager", status: "needed", reason: "sub_authenticated", detail: "1" },
          { subject: "wardensec-notice", status: "done", reason: "sub_confirmed", detail: "1" },
        ],
      });
    };
    return h;
  }

  it("offers the same channel controls and tests to keepers on ECS", async () => {
    const h = await harness([], true);
    h.deps.config.hosting = "ecs";
    for (const viewer of [ALICE, VIEWER]) {
      const page = await h.get(viewer, "/settings?tab=alerts");
      expect(page.status).toBe(200);
      expect(page.body).not.toContain("require EKS hosting");
      expect(page.body).toContain('id="s-alert-slack"');
      expect(page.body).toContain('id="s-alert-webhooks"');
      if (viewer === VIEWER) expect(page.body).not.toMatch(/name="send_test"|id="s-(?:stage-|add-slack|add-webhook)/);
      if (viewer === ALICE) {
        for (const id of ["add-email", "add-slack", "add-webhook", "stage-slack", "stage-webhook", "stage-key"])
          expect(page.body).toContain(`id="s-${id}"`);
        expect(page.body).toContain(`name="send_test" value="${ROOM.channel_id}"`);
        for (const channel of [ROOM, HOOK]) {
          const row = page.body.split(`id="s-ch-row-${channel.channel_id}"`)[1]?.split("</details>")[0];
          expect(row).toContain(W.in_effect);
          expect(row).toContain('name="op" value="remove"');
          expect(row).toContain('value="restage"');
        }
        expect(page.body.match(/name="alert_test"/g)).toHaveLength(2);
      }
    }
    for (const alert_test of ["pager", "notice"]) {
      expect((await h.post(ALICE, ALERTS_TEST_ACTION, { alert_test }, AUTHORITY_DRAFT_FORM)).status).toBe(200);
    }
    const add = await h.post(
      ALICE,
      "/authority/witness.channels/draft",
      { channel_form: "1", op: "add_email", address: "pager@example.com", role: "alarm", note: "Pager." },
      AUTHORITY_DRAFT_FORM,
    );
    expect(add.status).toBe(200);
  });

  it("places an actual pending key under Webhooks, without disclosing its fingerprint", async () => {
    const h = await harness([], false, ledger({ signed: "pending" }));
    const page = await h.get(ALICE, "/settings?tab=alerts");
    const start = page.body.indexOf('id="s-alert-webhooks"');
    expect(start).toBeGreaterThan(0);
    expect(page.body.slice(0, start)).not.toContain(W.staged_waiting);
    expect(page.body.slice(start)).toContain(`${W.stage_kind.key} · ${W.staged_waiting}`);
    expect(page.body.slice(start)).not.toContain("7".repeat(64));
  });

  it("prepares ECS Slack and webhook stages for signing and still refuses unproved destinations", async () => {
    const h = await harness([], true);
    h.deps.config.hosting = "ecs";
    for (const op of ["add_slack", "add_webhook"]) {
      const ready = await h.post(
        ALICE,
        "/authority/witness.channels/draft",
        {
          channel_form: "1",
          note: "New channel.",
          op,
          role: "alarm",
          fp: "9".repeat(64),
        },
        AUTHORITY_DRAFT_FORM,
      );
      expect(ready.status, op).toBe(200);
    }
    const forms: Record<string, string>[] = [
      { op: "stage", secret: "notify_address", format: "chat", value: `${SLACK}2` },
      { op: "stage", secret: "notify_address", format: "json", value: "https://hooks.example.com/in" },
      { op: "stage", secret: "webhook_signing_key", value: "a".repeat(32) },
      { op: "add_slack", fp: ROOM.fp, role: "report" },
      { op: "add_webhook", fp: HOOK.fp, role: "alarm" },
      { op: "restage", channel_id: ROOM.channel_id, fp: HOOK.fp },
    ];
    for (const form of forms) {
      const kind = form.op === "stage" ? "secret.stage" : "witness.channels";
      const res = await h.post(
        ALICE,
        `/authority/${kind}/draft`,
        { channel_form: "1", note: "Alerts.", ...form },
        AUTHORITY_DRAFT_FORM,
      );
      if (kind === "secret.stage") {
        expect(res.status, form.secret).toBe(200);
        expect(res.body).not.toContain(form.value);
      } else {
        expect(res.status, form.op).toBe(422);
        expect(res.body).not.toContain("/sign#");
      }
    }
  });

  it("shows digest and signed finding export controls while unused metrics settings stay hidden", async () => {
    const h = await harness([]);
    const page = await h.get(ALICE, "/settings?tab=alerts");
    expect(page.status).toBe(200);
    const alerts = page.body.slice(page.body.indexOf('id="alerts"'));
    expect(alerts).toContain(W.email);
    expect(alerts).toContain('name="alert_test"');
    expect(alerts).toContain('id="s-digest-min_severity"');
    expect(alerts).toContain('id="s-export-targets"');
    expect(alerts).toContain('name="key" value="export.targets"');
    expect(alerts).not.toMatch(/id="s-observe-/);
  });

  it("drafts only the two closed alert routes", async () => {
    const h = await harness([]);
    const draft = await h.post(ALICE, ALERTS_TEST_ACTION, { alert_test: "pager" }, AUTHORITY_DRAFT_FORM);
    expect(draft.status).toBe(200);
    expect(draft.body).toContain("Send one labelled test message");
    expect((await h.post(ALICE, ALERTS_TEST_ACTION, { alert_test: "other" }, AUTHORITY_DRAFT_FORM)).status).toBe(422);
  });

  it("runs the confirmation check once on an approver's ask, and lets no viewer run it", async () => {
    const calls: string[] = [];
    const h = await harness(calls);
    const checked = await h.post(ALICE, ALERTS_CHECK_ACTION, {}, ALERTS_CHECK_FORM);
    expect(checked.status).toBe(200);
    expect(checked.body).toContain("Unsubscribe protection not verified");
    expect(checked.body).toContain("Notice topic: 1 confirmed email subscription");
    expect(calls).toEqual(["email_confirmed"]);
    expect((await h.post(VIEWER, ALERTS_CHECK_ACTION, {}, ALERTS_CHECK_FORM)).status).not.toBe(200);
    expect(calls).toEqual(["email_confirmed"]);
  });

  it("describes evidence without promising alert delivery", async () => {
    const h = await harness([]);
    h.deps.checks = (check) =>
      Promise.resolve({
        check,
        status: "needed",
        source: "aws",
        at: h.clock.now.toISOString(),
        items: [
          { subject: "wardensec-pager", status: "needed", reason: "no_email_subscription" },
          { subject: "wardensec-notice", status: "needed", reason: "sub_pending", detail: "1" },
        ],
      });
    for (const path of ["/", "/settings", "/install"]) {
      const page = await h.get(ALICE, path);
      expect(page.status, path).toBe(200);
      expect(page.body, path).not.toMatch(/raises an alert|watches and alerts/i);
    }
  });

  it("keeps unread Pager evidence separate from a pending Notice", async () => {
    const h = await harness([]);
    h.deps.checks = (check) =>
      Promise.resolve({
        check,
        status: "unknown",
        source: "aws",
        at: h.clock.now.toISOString(),
        items: [
          { subject: "wardensec-pager", status: "unknown", reason: "topic_unread" },
          { subject: "wardensec-notice", status: "needed", reason: "sub_pending", detail: "2" },
        ],
      });
    const result = await h.post(ALICE, ALERTS_CHECK_ACTION, {}, ALERTS_CHECK_FORM);
    expect(result.status).toBe(200);
    expect(result.body).toContain("subscriptions could not be read");
    expect(result.body).toContain("Notice topic: 0 confirmed email subscriptions, 2 awaiting confirmation.");
    expect(result.body).not.toContain("Pager topic: 0 confirmed email subscriptions");
  });

  it("reports the rate limit without treating it as subscription evidence", async () => {
    const h = await harness([]);
    h.deps.checks = (check) => Promise.resolve({ check, status: "limited", source: null, at: null, items: [] });
    const checked = await h.post(ALICE, ALERTS_CHECK_ACTION, {}, ALERTS_CHECK_FORM);
    expect(checked.body).toContain("Asked too often");
    expect(checked.body).not.toContain("This check&#39;s reading");
  });

  it("a form as the page draws it drafts through the one route, with the kernel's class on the review", async () => {
    const h = await harness([]);
    const add = await h.post(
      ALICE,
      "/authority/witness.channels/draft",
      { channel_form: "1", op: "add_email", address: "pager@example.com", role: "alarm", keeper: K1, note: "Pager." },
      AUTHORITY_DRAFT_FORM,
    );
    expect(add.status).toBe(200);
    expect(add.body).toContain("Add pager@example.com. It gets alarms.");
    const rm = await h.post(
      ALICE,
      "/authority/witness.channels/draft",
      { channel_form: "1", op: "remove", channel_id: ROOM.channel_id, note: "Room closed." },
      AUTHORITY_DRAFT_FORM,
    );
    expect(rm.status).toBe(200);
    expect(rm.body).toContain("Remove the Slack report address. After this, nobody gets reports.");
    expect(rm.body).toContain(
      "Waits 1 hour with two approvers, 24 hours with one approver, and mails the old address and the owner address",
    );
  });
});

describe("Settings › Alerts: Slack prerequisites before the channel signature", () => {
  const prereqs = (html: string) => {
    const at = html.indexOf("data-slack-prereqs");
    return html.slice(at, html.indexOf("</ul>", at));
  };
  const met = (words: string) => `<li data-met="yes">${escHtml(W.prereq_met)}: ${escHtml(words)}</li>`;
  const unmet = (words: string, href: string) =>
    `<li data-met="no">${escHtml(W.prereq_unmet)}: <a href="${href}">${escHtml(words)}</a></li>`;

  it("names a missing staged address as the unmet prerequisite", () => {
    const list = prereqs(alertsSection(input(stateOf(ledger()))));
    expect(list).toContain(`<summary>${W.slack_prereq_summary(0, 1)}</summary>`);
    expect(list).toContain(unmet(W.prereq_stage_none, "#s-stage-slack"));
  });

  it("names a staged address still in its protected wait as unmet", () => {
    const state = stateOf(ledger({ waiting: true }));
    const pendingStages = new Map(state.decisions.map((d) => [d.body_sha256, "chat" as const]));
    const list = prereqs(alertsSection(input(state, { pendingStages })));
    expect(list).toContain(unmet(W.prereq_stage_waiting, "/pending"));
  });

  it("allows a staged address when the Slack host was absent at setup", () => {
    const list = prereqs(alertsSection(input(stateOf(ledger({ spare: true, hosts: ["hooks.example.com"] })))));
    expect(list).toContain(met(W.prereq_stage_ready));
    expect(list).not.toContain("/install/reference/parameters");
    expect(list).toContain(W.slack_prereq_summary(1, 1));
  });

  it("shows the completed address wait to a keeper and nothing to a viewer", () => {
    const list = prereqs(alertsSection(input(stateOf(ledger({ spare: true })))));
    expect(list).toContain(`<summary>${W.slack_prereq_summary(1, 1)}</summary>`);
    expect(list).toContain(met(W.prereq_stage_ready));
    expect(alertsSection(input(stateOf(ledger()), { access: { kind: "viewer" } as never }))).not.toContain(
      "data-slack-prereqs",
    );
  });

  it("renders pair waits for two confirmed keepers and solo waits for one keeper independently of word constants", () => {
    const soloHtml = alertsSection(
      input(stateOf(ledger({ hosts: ["hooks.example.com"] })), { now_ms: Date.parse("2026-09-12T10:00:00.000Z") }),
    );
    expect(soloHtml).toContain("Stage a Slack address (waits 1 hour)");
    expect(soloHtml).toContain(W.egress_slack);
    expect(soloHtml).toContain(
      "You can sign the channel change from 12 Sep 2026, 11:00 UTC if the address is approved now.",
    );
    expect(soloHtml).toContain("Staging waits 1 hour, adds no channel");
    expect(soloHtml).toContain("Report and approver notice addresses wait 24 hours.");
    expect(soloHtml).toContain("The change waits 24 hours. Warden mails the old address and the owner address");
    expect(soloHtml).toContain("root approval after 24 hours.");

    const pairState = stateOf(ledger({ hosts: ["hooks.example.com"] }));
    const firstKeeper = pairState.roster.keepers[0];
    if (!firstKeeper) throw new Error("expected first keeper");
    const twoKeepersState = {
      ...pairState,
      roster: {
        ...pairState.roster,
        keepers: [...pairState.roster.keepers, { ...firstKeeper, keeper_id: "keeper-2", state: "confirmed" as const }],
      },
    };
    const pairHtml = alertsSection(input(twoKeepersState, { now_ms: Date.parse("2026-09-12T10:00:00.000Z") }));
    expect(pairHtml).toContain("Stage a Slack address (takes effect at once after approval)");
    expect(pairHtml).toContain(W.egress_slack);
    expect(pairHtml).toContain(
      "You can sign the channel change from 12 Sep 2026, 10:00 UTC if the address is approved now.",
    );
    expect(pairHtml).toContain("Staging takes effect at once after approval, adds no channel");
    expect(pairHtml).toContain("Report and approver notice addresses wait 1 hour.");
    expect(pairHtml).toContain("The change waits 1 hour. Warden mails the old address and the owner address");
    expect(pairHtml).toContain("root approval after 1 hour.");
    expect(pairHtml).not.toContain("24 hours");
  });
});

it.each(["<script>unsafe</script>", '<img src=x onerror="unsafe">'])(
  "treats a malformed alarm state as text and rejects it at the read boundary (%s)",
  async (markup) => {
    const record = {
      id: "one",
      watcher: markup,
      alarmState: markup as "OK",
      route: "pager" as const,
      pending: true,
      at: AT,
    };
    const html = alertsSection(input(stateOf(ledger()), { now_ms: Date.parse(AT), publishes: [record] }));
    expect(html).not.toContain(markup);
    expect(html).toContain(escHtml(markup));
    const h = await consoleHarness();
    h.deps.alertPublishes = () => Promise.resolve([record]);
    expect(await readPublishes(h)).toBeNull();
  },
);
it("explains missing publish evidence when the installed case notice read fails", () => {
  const html = alertsSection(input(stateOf(ledger()), { caseNotices: "unread", publishes: null }));
  expect(html).toContain("Reload Alerts");
  expect(html).not.toContain("accepted today (UTC) · 0");
});
