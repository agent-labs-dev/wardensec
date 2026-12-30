import { createPublicKey, type KeyObject } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { fold } from "../authority/kernel/fold.js";
import { ALERTS_WORDS } from "../console/words/alerts.js";
import { createObsLogger } from "../log.js";
import { NOT_PUSHED } from "../model/ledger.js";
import type { AccountId } from "../model/primitives.js";
import { RunDeliveries } from "../model/run-delivery.js";
import { BOARD_URL, notification } from "../notify/__fixtures__/notification.js";
import { caseNoticeDraft } from "../notify/case-notice.js";
import { gateWebhook, withheldText } from "../notify/deliver.js";
import { type DeliveryBook, DeliveryRound, deliverySignals, freshBook } from "../notify/delivery.js";
import { WEBHOOK_TEXT_MAX_CHARS, WebhookBody } from "../notify/destination.js";
import type { PagerPublish } from "../notify/email.js";
import { NOTIFY_REFUSED } from "../notify/push.js";
import { genesisReadbackMail, readbackDrafts } from "../notify/readback.js";
import { slackWebhookFingerprint } from "../notify/slack-webhook.js";
import { SEND_TEST_WORDS } from "../notify/words.js";
import { BANNED_PAGE_WORDS } from "../obs/alert-budget.js";
import { NOTICE_CODES } from "../obs/thresholds.js";
import { selfCodeSpec } from "../rules/selfcodes/index.js";
import { ACCOUNT, HOUR, keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { defendTestLicense } from "../testing/license-keys.js";
import { courierMark } from "../witness/courier/mail.js";
import {
  type CourierSigner,
  courierPublicKeyPem,
  stagedCourierSigner,
  verifyWebhook,
} from "../witness/courier/webhook.js";
import {
  alarmWebhooks,
  caseWebhookBody,
  courierRound,
  defendEnablesSince,
  gateRunNotification,
  jsonChannelIds,
  jsonWebhookTargets,
  landedSince,
  mailRun,
  noticeTopicArn,
  type RunMailOptions,
  raisedAlarms,
  runWebhookBody,
  triggerFindings,
} from "./push.js";

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list.
vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

// The run's notification round. config.yaml configures no push destination: a leftover slack block is refused at load
// (src/config/load.ts), so the round is the never-post gate on the run's own notification, through the console
// destination that sends nothing. What these tests hold is the part a reader cannot check by looking: that the gate's
// verdict is the one measured thing the round records, that a pass is never a delivery, and that nothing is dialled.

const log = createObsLogger({ level: "silent" });

const GATE = {
  packs: ["core"] as const,
  canaries: ["wardensec-canary-7QmZ"],
  allowed_links: [BOARD_URL],
};

function options(over: Partial<Parameters<typeof gateRunNotification>[0]> = {}) {
  return { log, notification: notification(), gate: GATE, ...over };
}

describe("the run's notification round", () => {
  it("gates through the console alone, dials nothing, and records a pass as not pushed", async () => {
    const { post, outcomes } = await gateRunNotification(options());
    expect(outcomes.map((o) => o.id)).toEqual(["console"]);
    expect(outcomes.map((o) => o.status)).toEqual(["skipped"]);
    expect(post).toEqual({
      push_status: NOT_PUSHED,
      attempts: 1,
      payloads: 0,
      push: { configured: [], delivered: 0, refused: 0, failed: 0, skipped: 1 },
    });
  });

  it("never answers 200 and never names a configured destination", async () => {
    for (const n of [notification(), notification({ summary: "0 new, 0 changed, 0 resolved; 0 open critical." })]) {
      const { post } = await gateRunNotification(options({ notification: n }));
      expect(post.push_status).not.toBe(200);
      expect(post.push?.configured).toEqual([]);
    }
  });

  it("ignores a digest destination or a sink a caller still hands it", async () => {
    const postDigest = vi.fn(() => Promise.resolve({}));
    const legacy = {
      ...options(),
      digest: { configured: true, sink: { postDigest }, log },
    };
    const { post, outcomes } = await gateRunNotification(legacy as Parameters<typeof gateRunNotification>[0]);
    expect(postDigest).not.toHaveBeenCalled();
    expect(outcomes.map((o) => o.id)).toEqual(["console"]);
    expect(post.push?.configured).toEqual([]);
  });
});

describe("the gate is the interface's obligation here too", () => {
  it("refuses a notification carrying an evidence id: a measured NOTIFY_REFUSED", async () => {
    const { post, outcomes } = await gateRunNotification(
      options({ notification: notification({ summary: "see e/2mP7kQa1bXyz for the policy that allows it" }) }),
    );
    expect(outcomes[0]).toMatchObject({ status: "refused", id: "console" });
    expect(post.push_status).toBe(NOTIFY_REFUSED);
    expect(post.push).toEqual({ configured: [], delivered: 0, refused: 1, failed: 0, skipped: 0 });
  });

  it("refuses a link the install's own config did not yield", async () => {
    const { post, outcomes } = await gateRunNotification(
      options({ notification: notification({ links: [{ label: "board", url: "https://board.example.invalid/" }] }) }),
    );
    expect(outcomes[0]?.status).toBe("refused");
    if (outcomes[0]?.status === "refused") expect(outcomes[0].codes.join(" ")).toContain("FOREIGN_LINK");
    expect(post.push_status).toBe(NOTIFY_REFUSED);
  });
});

// (D13): the pager e-mail route is retired. No deployed principal may publish to the pager topic, so the route only
// ever skipped; the run's words reach people by the notice topic (mailRun and the daily letter).
describe("the pager e-mail route is retired", () => {
  it("is never a destination of the run's round, whatever the options carry", async () => {
    const publish = vi.fn<PagerPublish>(() => Promise.resolve({ MessageId: "m1" }));
    const legacy = {
      ...options(),
      email: { topicArn: "arn:aws:sns:us-west-2:111122223333:wardensec-pager", publish },
    };
    const { post, outcomes } = await gateRunNotification(legacy as Parameters<typeof gateRunNotification>[0]);
    expect(publish).not.toHaveBeenCalled();
    expect(outcomes.map((o) => o.id)).toEqual(["console"]);
    expect(post.push).toEqual({ configured: [], delivered: 0, refused: 0, failed: 0, skipped: 1 });
    expect(post.push_status).toBe(NOT_PUSHED);
  });
});

// ---- The push step is the launch mail sender, through the notice topic ----
describe("mailRun", () => {
  const counts = {
    new: 1,
    changed: 0,
    resolved: 0,
    reopened: 0,
    persisting: 0,
    unobserved: 0,
    suppressed: 0,
    learning: 0,
    shadow: 0,
    open_critical: 1,
    open_high: 0,
    by_severity: { info: 0, low: 0, medium: 0, high: 0, critical: 1 },
  };
  const finding = (state: string, assigned: string, code?: string) => ({
    rule_id: code === undefined ? "AWS-001" : "V-025",
    state,
    severity: { assigned },
    facts: code === undefined ? {} : { code },
  });
  const base = (over: Partial<Parameters<typeof mailRun>[0]> = {}) => {
    const sent: { arn: string; subject: string; message: string }[] = [];
    const o: Parameters<typeof mailRun>[0] = {
      profile: "full",
      state: "COMPLETE",
      finished: "2026-10-19T07:00:00Z",
      counts,
      findings: triggerFindings([finding("NEW", "critical")]),
      license: [],
      notices: [],
      defendEnables: [],
      frame: { install_seal: null },
      gate: { packs: ["core"], canaries: ["wardensec-canary-7QmZ"] },
      topic: {
        topicArn: noticeTopicArn("aws", "us-west-2", "111122223333"),
        publish: (arn, subject, message) => {
          sent.push({ arn, subject, message });
          return Promise.resolve();
        },
      },
      log,
      ...over,
    };
    return { o, sent };
  };

  it.each(NOTICE_CODES)("mails the meaning and action for %s and confirms resolution", async (code) => {
    for (const state of ["NEW", "BASELINE", "REOPENED", "RESOLVED"]) {
      const f = finding(state, "medium", code);
      const { o, sent } = base({ findings: triggerFindings([f, f]) });
      await mailRun(o);
      expect(sent).toHaveLength(1);
      expect(sent[0]?.subject).toMatch(state === "RESOLVED" ? /^OK/ : /Warden/);
      expect(sent[0]?.message.split(code)).toHaveLength(2);
      expect(sent[0]?.message).toMatch(/Health/);
      expect(sent[0]?.message).toMatch(/warden status/);
      expect(sent[0]?.message).toContain(code === "RUN_STOPPED" ? "A run stopped early" : selfCodeSpec(code).title);
    }
  });

  it("mails a self check or a finding whose severity rose, and not one that changed otherwise", async () => {
    const changed = (path: string, assigned: string, code?: string) => ({
      ...finding("CHANGED", assigned, code),
      change: [{ path }],
    });
    const rose = triggerFindings([changed("severity.assigned", "critical", "EVENT_READ_STARVED")]);
    expect(raisedAlarms(rose)).toMatchObject([{ code: "EVENT_READ_STARVED", band: "critical" }]);
    for (const f of [
      changed("severity.assigned", "critical", "EVENT_READ_STARVED"),
      changed("severity.assigned", "high"),
      changed("severity.assigned", "medium", "RUN_STOPPED"),
    ]) {
      const { o, sent } = base({ findings: triggerFindings([f]) });
      await mailRun(o);
      expect(sent, JSON.stringify(f)).toHaveLength(1);
    }
    for (const f of [
      changed("facts.last_burst_at", "critical", "EVENT_READ_STARVED"),
      changed("material.Policy", "critical"),
      changed("severity.assigned", "medium"),
    ]) {
      const { o, sent } = base({ findings: triggerFindings([f]) });
      await mailRun(o);
      expect(sent, JSON.stringify(f)).toEqual([]);
    }
  });

  it("batches all operations changes, leaving severe codes in the existing run report", async () => {
    const { o, sent } = base({
      findings: triggerFindings([
        ...NOTICE_CODES.map((code) => finding("NEW", "medium", code)),
        finding("NEW", "critical", "RUN_STOPPED"),
        finding("NEW", "medium", "NOT_A_CODE"),
      ]),
    });
    await mailRun(o);
    expect(sent).toHaveLength(2);
    const messages = sent.map(({ message }) => message).join("\n");
    for (const code of NOTICE_CODES) expect(messages.split(code), code).toHaveLength(2);
    expect(messages).not.toContain("NOT_A_CODE");
  });

  it("never clears a notice while a matching check remains open or unread", async () => {
    for (const state of ["PERSISTING", "UNOBSERVED", "CHANGED"]) {
      const { o, sent } = base({
        findings: triggerFindings([
          finding("RESOLVED", "medium", "RUN_STOPPED"),
          finding(state, "medium", "RUN_STOPPED"),
        ]),
      });
      await mailRun(o);
      expect(sent).toEqual([]);
    }
  });

  it("publishes run mail to the notice topic when a trigger holds, and nothing when none does", async () => {
    const { o, sent } = base();
    const st = await mailRun(o);
    expect(st.map((x) => [x.channel_kind, x.outcome, x.message])).toEqual([["email", "delivered", "run"]]);
    expect(sent[0]?.arn).toBe("arn:aws:sns:us-west-2:111122223333:wardensec-notice");
    expect(sent[0]?.subject).toBe("Full scan complete: 1 new finding, 1 critical open");
    const quiet = base({ findings: triggerFindings([finding("PERSISTING", "critical")]) });
    expect(await mailRun(quiet.o)).toEqual([]);
    expect(quiet.sent).toEqual([]);
  });

  // Hand-check step 16: Send test on the alert e-mail goes out as its fixed words, to the notice topic, once.
  it("mails the fixed test words once when a signed Send test named an e-mail channel, and never otherwise", async () => {
    const quiet = triggerFindings([finding("PERSISTING", "critical")]);
    const asked = base({ findings: quiet, sendTest: true });
    const st = await mailRun(asked.o);
    expect(st.map((x) => [x.channel_kind, x.outcome])).toEqual([["email", "delivered"]]);
    expect(asked.sent).toHaveLength(1);
    expect(asked.sent[0]?.arn).toBe("arn:aws:sns:us-west-2:111122223333:wardensec-notice");
    expect(asked.sent[0]?.subject).toContain(SEND_TEST_WORDS.subject);
    for (const line of SEND_TEST_WORDS.lines) expect(asked.sent[0]?.message).toContain(line);
    expect(asked.sent[0]?.message).not.toContain("Alarms and reports for this channel arrive here.");
    const none = base({ findings: quiet });
    expect(await mailRun(none.o)).toEqual([]);
  });

  it("describes an accepted Notice test without any inbox receipt", async () => {
    const seen: Record<string, unknown>[] = [];
    const { o, sent } = base({
      findings: triggerFindings([finding("PERSISTING", "critical")]),
      log: createObsLogger({ level: "info", destination: { write: (line) => seen.push(JSON.parse(line)) } }),
    });
    // The SNS stub accepts the publish and returns no evidence from any inbox.
    await mailRun({ ...o, sendTest: true });
    expect(sent).toHaveLength(1);
    expect(sent[0]?.arn).toBe("arn:aws:sns:us-west-2:111122223333:wardensec-notice");
    expect(seen[0]?.notice_test).toBe("accepted");
    expect(ALERTS_WORDS.test_receipt).toContain("Sent to SNS");
    expect(ALERTS_WORDS.test_receipt).toContain("check your inbox to confirm delivery");
  });

  it("reports Notice test acceptance separately from rejected and absent tests", async () => {
    const seen: Record<string, unknown>[] = [];
    const testLog = createObsLogger({
      level: "info",
      destination: { write: (line) => seen.push(JSON.parse(line)) },
    });
    const { o } = base({ log: testLog });
    await mailRun({ ...o, sendTest: true });
    await mailRun({
      ...o,
      sendTest: true,
      topic: { ...o.topic, publish: () => Promise.reject(new Error("Publish refused")) },
    });
    await mailRun(o);
    expect(seen.map((line) => line.notice_test)).toEqual(["accepted", "failed", undefined]);
  });

  it("mails an incomplete run even with nothing new, and names a new self code by its registry title", async () => {
    const { o, sent } = base({
      state: "PARTIAL",
      findings: triggerFindings([finding("NEW", "critical", "LEDGER_REWRITE")]),
    });
    await mailRun(o);
    expect(sent[0]?.message).toContain(
      "A run ledger stream holds a second, different record for its run.\nCode: critical, LEDGER_REWRITE",
    );
    expect(sent[0]?.message).toContain("In Runs, open this scan for the findings and the reads that did not finish.");
    expect(raisedAlarms(triggerFindings([finding("NEW", "critical", "NOT_A_CODE")]))).toEqual([]);
  });

  it("keeps alert tests out of the ordinary ledger notice", async () => {
    const decisions = [
      { seq: 4, kind: "witness.test", cls: "loud", counted: ["k1"], solo: true, status: "applied" },
      { seq: 3, kind: "suppress", cls: "loud", counted: ["k1"], solo: true, status: "locked" },
      { seq: 2, kind: "suppress", cls: "loud", counted: ["k1"], solo: false, status: "applied" },
      { seq: null, kind: "suppress", cls: "loud", counted: [], solo: false, status: "pending" },
    ];
    expect(landedSince(decisions, 2).map((r) => r.seq)).toEqual([3]);
    expect(landedSince(decisions, null).map((r) => r.seq)).toEqual([2, 3]);
    expect(landedSince(decisions, undefined)).toEqual([]);
    const { o, sent } = base({ findings: [], notices: landedSince(decisions, 2) });
    const st = await mailRun(o);
    expect(st.map((x) => x.message)).toEqual(["notice"]);
    expect(sent[0]?.message).toContain("Record #3, signed by 1 approver: locked.");
  });

  // the case notices and the hourly case digest ride the same sender, before the run mail, through the gate.
  it("sends the case notices first, each as a notice mail through the gate", async () => {
    const notice = { subject: "Warden: Under attack, case k-3f9a2c1b: 1 key", lines: ["Under attack since now."] };
    const digest = {
      subject: "Warden hourly: 1 finding",
      lines: ["High or critical findings outside any case: 1."],
    };
    const { o, sent } = base({ cases: [notice, digest] });
    const st = await mailRun(o);
    expect(st.map((x) => [x.message, x.outcome])).toEqual([
      ["notice", "delivered"],
      ["notice", "delivered"],
      ["run", "delivered"],
    ]);
    expect(sent.map((m) => m.subject)).toEqual([notice.subject, digest.subject, expect.stringContaining("Full scan")]);
    // A notice the gate refuses is replaced by the withheld mail, never dropped.
    const bad = base({ findings: [], cases: [{ subject: "x", lines: ["see https://example.invalid/now"] }] });
    expect((await mailRun(bad.o)).map((x) => [x.outcome, x.withheld])).toEqual([["refused", true]]);
    expect(bad.sent).toHaveLength(1);
  });

  it("records a skip when no topic is known, and a failure when the publish throws, never throwing itself", async () => {
    expect((await mailRun(base({ topic: { topicArn: null, publish: null } }).o))[0]).toMatchObject({
      outcome: "skipped",
    });
    const failing = base({
      topic: {
        topicArn: "arn:aws:sns:us-west-2:111122223333:wardensec-notice",
        publish: () => Promise.reject(new Error("AuthorizationError")),
      },
    });
    expect((await mailRun(failing.o))[0]).toMatchObject({ outcome: "failed", reason: "publish" });
  });
});

// v1-18kd review 4 (-8, 4.13 rule 4): a waiting defend.enable is noticed to the owner address with every Defend field
// it would turn on, through the notice topic, in words the mail gate carries.
describe("the defend.enable notice", () => {
  const K1 = keeperId(1);
  const enableBody = (breakglassArn: string) => ({
    classes: ["identity", "contain"],
    scope: { accounts: [ACCOUNT], clusters: [`arn:aws:eks:eu-west-1:${ACCOUNT}:cluster/prod-main`] },
    hold: [{ account_id: ACCOUNT, mode: "account" }],
    release_keyset_sha256: "9".repeat(64),
    settings: {
      breakglass: [{ arn: breakglassArn, unique_id: "AROAEXAMPLEEXAMPLE07" }],
      limits: { live_acts: 6 },
    },
  });
  const locked = (breakglassArn: string) => {
    const L = new Ledger();
    const a = newKey(K1);
    // a defend.enable needs a Defend licence in the ledger.
    L.genesis([a], undefined, { license: defendTestLicense(ACCOUNT, L.t - 86_400_000) });
    const rec = L.put("defend.enable", K1, enableBody(breakglassArn), { key: a });
    L.wait(HOUR);
    const state = fold(L.input(), L.now());
    return { state, rec };
  };
  const send = async (breakglassArn: string) => {
    const { state, rec } = locked(breakglassArn);
    const enables = defendEnablesSince(state.defend.pending, 0);
    const sent: string[] = [];
    const st = await mailRun({
      profile: "full",
      state: "COMPLETE",
      finished: "2026-10-19T07:00:00Z",
      counts: {
        new: 0,
        changed: 0,
        resolved: 0,
        reopened: 0,
        persisting: 0,
        unobserved: 0,
        suppressed: 0,
        learning: 0,
        shadow: 0,
        open_critical: 0,
        open_high: 0,
        by_severity: { info: 0, low: 0, medium: 0, high: 0, critical: 0 },
      },
      findings: [],
      license: [],
      notices: [],
      defendEnables: enables,
      frame: { install_seal: null },
      gate: { packs: ["core"], canaries: ["wardensec-canary-7QmZ"] },
      topic: {
        topicArn: noticeTopicArn("aws", "us-west-2", "111122223333"),
        publish: (_arn, _subject, message) => {
          sent.push(message);
          return Promise.resolve();
        },
      },
      log,
    });
    return { st, sent, enables, rec };
  };

  it("a locked defend.enable produces a delivered notice listing every Defend field", async () => {
    const { st, sent, enables, rec } = await send(`arn:aws:iam::999988887777:role/Thief`);
    expect(enables.map((e) => e.seq)).toEqual([rec.seq]);
    expect(st).toMatchObject([{ message: "notice", outcome: "delivered", withheld: false }]);
    const text = sent[0] ?? "";
    expect(text).toContain("authorize Defend deployment");
    expect(text).toContain("Kinds of action: identity, containment.");
    expect(text).toContain(`Accounts: the account ending ${ACCOUNT.slice(-4)}.`);
    expect(text).toContain(`prod-main in eu-west-1, the account ending ${ACCOUNT.slice(-4)}`);
    expect(text).toContain("Hold: the account ending");
    expect(text).toMatch(/Release keyset: /);
    expect(text).not.toMatch(BANNED_PAGE_WORDS);
    expect(text).toMatch(/Emergency access identities: role\/Thief in the account ending\s+7777\./);
    expect(text).toContain("Other settings signed: limits.");
  });

  it("is noticed once: a record at or before the previous run's head is not noticed again", () => {
    const { state, rec } = locked(`arn:aws:iam::${ACCOUNT}:role/Ops`);
    expect(defendEnablesSince(state.defend.pending, rec.seq)).toEqual([]);
    expect(defendEnablesSince(state.defend.pending, undefined)).toEqual([]);
  });

  it("sends the short form, not the bare withheld mail, when the gate would refuse the field listing", async () => {
    const { st, sent } = await send(`arn:aws:iam::${ACCOUNT}:role/ops+@here`);
    expect(st).toMatchObject([{ message: "notice", outcome: "delivered", withheld: false }]);
    expect(sent[0]).not.toMatch(BANNED_PAGE_WORDS);
    expect(sent[0]).toMatch(/1 emergency access identity/);
    expect(sent[0]).toContain("authorize Defend deployment");
  });
});

// The push step is the launch courier. One round sends the run's mail, the daily letter once per UTC day, and
// what earlier rounds could not land, and leaves each target's history in the book.
describe("the delivery round", () => {
  const HOUR_MS = 3_600_000;
  const DAY0 = Date.parse("2026-10-20T08:00:00Z");
  const ACCT = "111122223333" as AccountId;
  const ROOM_A = "https://hooks.slack.com/services/T0ABC123/B0ABC123/abcdefghijklmnopqrstuvwx";
  const ROOM_B = "https://hooks.slack.com/services/T0A1B2C3/B0A1B2C3/zyxwvutsrqponmlkjihgfedc";
  const targets = [
    { channel_id: "C-0000000a", url: ROOM_A },
    { channel_id: "C-0000000b", url: ROOM_B },
  ];
  const quietCounts = {
    new: 0,
    changed: 0,
    resolved: 0,
    reopened: 0,
    persisting: 0,
    unobserved: 0,
    suppressed: 0,
    learning: 0,
    shadow: 0,
    open_critical: 0,
    open_high: 0,
    by_severity: { info: 0, low: 0, medium: 0, high: 0, critical: 0 },
  };

  function harness(
    opts: {
      deadRoom?: string;
      mailFails?: () => boolean;
      unstaged?: readonly { channel_id: string; letter: boolean }[];
    } = {},
  ) {
    const mails: { subject: string; message: string }[] = [];
    const posts: { url: string; body: string }[] = [];
    const run = (at: number, book: DeliveryBook, over: Partial<RunMailOptions> = {}) => {
      const deliveries = new RunDeliveries();
      const round = new DeliveryRound(book, at, deliveries.record);
      return courierRound({
        round,
        tally: { profile: "log", state: "COMPLETE", counts: quietCounts, landed: [] },
        mail: {
          profile: "log",
          state: "COMPLETE",
          finished: new Date(at).toISOString(),
          counts: quietCounts,
          findings: [],
          license: [],
          notices: [],
          defendEnables: [],
          frame: { install_seal: null },
          gate: { packs: ["core"], canaries: ["wardensec-canary-7QmZ"] },
          topic: {
            topicArn: noticeTopicArn("aws", "us-west-2", "111122223333"),
            publish: (_arn, subject, message) => {
              if (opts.mailFails?.() === true) return Promise.reject(new Error("Throttled"));
              mails.push({ subject, message });
              return Promise.resolve();
            },
          },
          log,
          ...over,
        },
        slack: {
          targets,
          letterTargets: targets,
          ...(opts.unstaged === undefined ? {} : { unstaged: opts.unstaged }),
          deps: () => ({
            gate: { packs: ["core"], canaries: ["wardensec-canary-7QmZ"] },
            resolve: () => Promise.resolve([{ address: "34.0.0.10", family: 4 }]),
            transport: (r) => {
              if (r.url.toString() === opts.deadRoom) return Promise.reject(new Error("ECONNRESET"));
              posts.push({ url: r.url.toString(), body: r.body });
              return Promise.resolve({ status: 200 });
            },
            sleep: () => Promise.resolve(),
            release: "1.0.0",
          }),
        },
        log,
      }).then((result) => ({ result, round, receipt: deliveries.channels(new Date(at).toISOString()) }));
    };
    return { mails, posts, run };
  }

  // (wiring audit 2, D13): a signed pause is said in the run's own mail and the daily letter, by the notice topic, not
  // only on the console.
  it("counts every delivered notice, letter and retried letter in the round receipt", async () => {
    const first = await harness({ deadRoom: ROOM_B }).run(DAY0, freshBook(DAY0, null), {
      cases: [{ subject: "Case notice", lines: ["An attack is open."] }],
    });
    expect(first.receipt).toContainEqual(
      expect.objectContaining({ channel_id: "C-0000000a", counts: expect.objectContaining({ sent: 2 }) }),
    );
    const second = await harness().run(DAY0 + HOUR_MS, first.round.book);
    expect(second.receipt).toContainEqual(expect.objectContaining({ channel_id: "C-0000000b", outcome: "sent" }));
  });
  it("names a paused schedule in the run mail and the letter", async () => {
    const h = harness();
    const pause = "Watching was paused by AB until 20 Oct 2026, 02:00 UTC.";
    const at = DAY0 + 30 * HOUR_MS;
    await h.run(at, freshBook(at - 25 * HOUR_MS, null), {
      state: "PARTIAL",
      pause: [pause],
      letterPause: [pause],
    });
    const run = h.mails.find((m) => m.subject.startsWith("Change check"));
    const letter = h.mails.find((m) => m.subject.startsWith("Daily report"));
    expect(run?.message).toContain(pause);
    expect(letter?.message).toContain(pause);
  });

  it("raises REPORT_UNDELIVERED for a dead target after 24 hours while the letter still reaches the others", async () => {
    const h = harness({ deadRoom: ROOM_A });
    let book = freshBook(DAY0, null);
    const letters = () => h.mails.filter((m) => m.subject.startsWith("Daily report"));
    const letterPosts = () => h.posts.filter((p) => p.body.includes("Daily report"));
    for (let hour = 0; hour <= 25; hour++) {
      const at = DAY0 + hour * HOUR_MS;
      const raised = deliverySignals(book, at, ACCT).filter((s) => s.code === "REPORT_UNDELIVERED");
      // The book the previous round wrote is what this run's scope step raises from.
      expect(
        raised.map((s) => s.subject),
        `hour ${hour}`,
      ).toEqual(hour < 24 ? [] : ["C-0000000a"]);
      book = (await h.run(at, book)).round.book;
    }
    // Two UTC days after 07:00, two letters: by mail and to the room that answers, never to the dead one.
    expect(letters()).toHaveLength(2);
    expect(letterPosts().map((p) => p.url)).toEqual([ROOM_B, ROOM_B]);
    // The first letter's retries to the dead room ran for 24 hours and then were given up, and that is stated.
    expect(deliverySignals(book, DAY0 + 26 * HOUR_MS, ACCT).map((s) => [s.code, s.subject])).toEqual([
      ["REPORT_UNDELIVERED", "C-0000000a"],
      ["REPORT_WITHHELD", "letter.given_up"],
    ]);
  });

  // a signed Slack channel whose URL no proved stage put in the push step's Secret is owed what the others get, and the
  // book says it did not get it: a failed statement (`unstaged`, no attempt), and REPORT_UNDELIVERED after a day.
  it("records a signed channel with no staged URL as a failed delivery, and raises REPORT_UNDELIVERED for it", async () => {
    const h = harness({ unstaged: [{ channel_id: "C-0000000c", letter: true }] });
    let book = freshBook(DAY0, null);
    const first = await h.run(DAY0, book, { cases: [{ subject: "Warden: under attack", lines: ["case 1"] }] });
    const owed = first.result.statements.filter((s) => s.target_id === "C-0000000c");
    expect(owed.map((s) => [s.channel_kind, s.message, s.outcome, s.reason, s.attempts])).toEqual([
      ["webhook", "notice", "failed", "unstaged", 0],
      ["webhook", "letter", "failed", "unstaged", 0],
    ]);
    // Nothing was posted for it, and nothing is queued to retry: a run that holds the URL sends the next one.
    expect(h.posts).toHaveLength(4);
    expect(first.round.book.pending.filter((p) => p.target_id === "C-0000000c")).toEqual([]);
    book = first.round.book;
    for (let hour = 1; hour <= 24; hour++) book = (await h.run(DAY0 + hour * HOUR_MS, book)).round.book;
    expect(
      deliverySignals(book, DAY0 + 24 * HOUR_MS, ACCT)
        .filter((s) => s.code === "REPORT_UNDELIVERED")
        .map((s) => [s.subject, s.facts?.kind]),
    ).toEqual([["C-0000000c", "webhook"]]);
  });

  it("states a withheld report: the withheld mail goes in its place and the book raises REPORT_WITHHELD", async () => {
    const h = harness();
    const { result, round } = await h.run(DAY0 - 2 * HOUR_MS, freshBook(DAY0, null), {
      cases: [{ subject: "x", lines: ["see https://example.invalid/now"] }],
    });
    expect(result.letter).toBe(false);
    expect(result.statements.map((s) => [s.channel_kind, s.outcome, s.withheld])).toEqual([
      ["email", "refused", true],
      ["webhook", "refused", true],
      ["webhook", "refused", true],
    ]);
    expect(h.mails[0]?.subject).toBe("A notice mail was held back");
    expect(round.block()).toMatchObject({ withheld: 3, pending: 0 });
    expect(deliverySignals(round.book, DAY0, ACCT).map((s) => [s.code, s.subject, s.facts])).toEqual([
      ["REPORT_WITHHELD", "notice.gate", { message: "notice", why: "gate", count: 3 }],
    ]);
  });

  it("sends the letter once per UTC day, at the first run at or after 07:00", async () => {
    const h = harness();
    let book = freshBook(DAY0, null);
    const sent: boolean[] = [];
    for (const at of ["2026-10-20T06:30:00Z", "2026-10-20T07:05:00Z", "2026-10-20T23:55:00Z", "2026-10-21T07:00:00Z"]) {
      const { result, round } = await h.run(Date.parse(at), book);
      sent.push(result.letter);
      book = round.book;
    }
    expect(sent).toEqual([false, true, false, true]);
    expect(book.letter_at).toBe("2026-10-21T07:00:00.000Z");
  });

  it("sends a run mail again on the next run when the topic refused it, and once it lands, no more", async () => {
    let failing = true;
    const h = harness({ mailFails: () => failing });
    const severe = triggerFindings([
      { rule_id: "AWS-001", state: "NEW", severity: { assigned: "critical" }, facts: {} },
    ]);
    const first = await h.run(DAY0 - 5 * HOUR_MS, freshBook(DAY0, null), { findings: severe });
    expect(first.result.mailed.map((s) => s.outcome)).toEqual(["failed"]);
    expect(first.round.book.pending.map((p) => p.message)).toEqual(["run"]);
    failing = false;
    const second = await h.run(DAY0 - 4 * HOUR_MS, first.round.book);
    expect(h.mails.map((m) => m.subject)).toEqual([expect.stringContaining("Change check complete")]);
    expect(second.round.book.pending).toEqual([]);
    expect(second.round.book.targets.notice?.failing_since).toBeNull();
    await h.run(DAY0 - 3 * HOUR_MS, second.round.book);
    expect(h.mails).toHaveLength(1);
  });
});

// the push step signs in-process with the courier key derived from the staged webhook_signing_key. Every mail of the
// round carries the signature line, and each run sends one signed wardensec.run webhook to every signed json channel
// whose staged URL proves its fingerprint; a receiver verifies it with the published key.
describe("a case alert for a signed webhook", () => {
  const signer = stagedCourierSigner("Q7mZ-4kd_9TbRw2xQ7mZ-4kd_9TbRw2xQ7mZ") as CourierSigner;
  const entry = {
    id: "a".repeat(64),
    case_id: "3f9a2c1b".padEnd(64, "0"),
    kind: "under_attack",
    severity: "critical",
    since: "2026-10-20T04:00:00Z",
    detected_at: "2026-10-20T04:30:00Z",
  } as unknown as Parameters<typeof caseWebhookBody>[0]["entry"];
  // The most a case alert can say.
  const longest = caseNoticeDraft({
    kind: "under_attack",
    ref: "k-3f9a2c1b",
    path: "/c/k-3f9a2c1b",
    severity: "critical",
    since: "2026-10-20T04:00:00.000Z",
    witnessed: true,
    keys: 9_999,
    minted: 9_999,
    principals: 9_999,
    sessions: 9_999,
    workloads: 9_999,
    linked: 9_999,
    jewels: null,
    response: { mode: "defend", state: "preparing" },
    dark_sources: 9_999,
  });
  const gate = { packs: ["core"] as const, canaries: ["wardensec-canary-7QmZ"], allowed_links: [] };
  const body = (draft: { subject: string; lines: readonly string[] }) =>
    caseWebhookBody({ entry, draft, account: "111122223333", spki: signer.spki }, "C-0000000d", "d-1");

  it("says the subject and its account first, and fits the text's limit", () => {
    const sent = WebhookBody.parse(body({ subject: longest.subject, lines: [...longest.lines, "word ".repeat(200)] }));
    expect(sent.text.length).toBeLessThanOrEqual(WEBHOOK_TEXT_MAX_CHARS);
    expect(sent.text.startsWith(`${longest.subject} (account ending 3333).`)).toBe(true);
    expect(sent.text.endsWith("...")).toBe(true);
    expect(sent.wardensec).toMatchObject({
      type: "wardensec.case",
      case: { state: "under_attack", ref: "k-3f9a2c1b", path: "/c/k-3f9a2c1b" },
    });
  });

  it("never cuts off which install reported an attack in another account", () => {
    const long = [...longest.lines, "word ".repeat(200)];
    const other = "Reported by the Warden install in account ending 3333.";
    const twin = "Reported by the Warden install in another account that also ends 3333.";
    for (const [draft, line] of [
      [{ subject: "Under attack: case k-3f9a2c1b (account ending 7777)", lines: long }, other],
      [{ subject: "Under attack: case k-3f9a2c1b (account ending 3333)", lines: [twin, ...long] }, twin],
    ] as const) {
      const { text } = WebhookBody.parse(body(draft));
      expect(text.length).toBeLessThanOrEqual(WEBHOOK_TEXT_MAX_CHARS);
      expect(text.startsWith(`${draft.subject}.`)).toBe(true);
      expect(text.endsWith(`... ${line}`)).toBe(true);
      expect(text.split("Reported by")).toHaveLength(2);
    }
  });

  it("passes the webhook check, which still refuses a planted canary", () => {
    const passed = gateWebhook(body(longest), gate);
    expect(passed.ok, passed.ok ? "" : passed.codes.join(" ")).toBe(true);
    const planted = gateWebhook(body({ subject: longest.subject, lines: ["wardensec-canary-7QmZ"] }), gate);
    expect(planted.ok ? [] : planted.codes.join(" ")).toContain("CANARY_SURVIVED");
  });

  it("goes to a signed webhook set to Alarms, unless its events leave alarms out", () => {
    const base = { role: "alarm", kind: "webhook", format: "json", fp: "f".repeat(64), keeper_id: null };
    const channels = [
      { ...base, channel_id: "C-00000001", events: null },
      { ...base, channel_id: "C-00000002", events: ["alarm", "run"] },
      { ...base, channel_id: "C-00000003", events: ["run"] },
      { ...base, channel_id: "C-00000004", events: null, role: "report" },
      { ...base, channel_id: "C-00000005", events: null, format: "chat" },
      { ...base, channel_id: "C-00000006", events: null, kind: "email", format: null },
    ] as unknown as Parameters<typeof alarmWebhooks>[0];
    expect(alarmWebhooks(channels).map((c) => c.channel_id)).toEqual(["C-00000001", "C-00000002"]);
    expect(alarmWebhooks(null)).toEqual([]);
  });
});

describe("the push step signs its webhooks and mail", () => {
  const AT = Date.parse("2026-10-20T05:00:00Z");
  const STAGED_KEY = "Q7mZ-4kd_9TbRw2xQ7mZ-4kd_9TbRw2xQ7mZ";
  const HOOK = "https://hooks.example.com/wardensec/in";
  const signer = stagedCourierSigner(STAGED_KEY) as CourierSigner;
  const publicKey = createPublicKey(courierPublicKeyPem(signer.spki));
  const counts = {
    new: 2,
    changed: 0,
    resolved: 0,
    reopened: 0,
    persisting: 0,
    unobserved: 0,
    suppressed: 0,
    learning: 0,
    shadow: 0,
    open_critical: 0,
    open_high: 1,
    by_severity: { info: 0, low: 0, medium: 0, high: 1, critical: 0 },
  };
  const channels = [
    { channel_id: "C-0000000e", role: "report", kind: "webhook", fp: slackWebhookFingerprint(HOOK), format: "json" },
    { channel_id: "C-0000000f", role: "alarm", kind: "webhook", fp: "f".repeat(64), format: "json" },
  ] as unknown as Parameters<typeof jsonWebhookTargets>[0];

  async function round(withSigner: boolean) {
    const mails: { subject: string; message: string }[] = [];
    const posts: { headers: Record<string, string>; body: string }[] = [];
    const key = withSigner ? signer : null;
    const targets = key === null ? [] : jsonWebhookTargets(channels, [HOOK, "https://hooks.example.com/unsigned"]);
    const deliveries = new RunDeliveries();
    const r = new DeliveryRound(freshBook(AT, null), AT, deliveries.record);
    const result = await courierRound({
      round: r,
      tally: { profile: "log", state: "COMPLETE", counts, landed: [] },
      mail: {
        profile: "log",
        state: "PARTIAL",
        finished: new Date(AT).toISOString(),
        counts,
        findings: [],
        license: [],
        notices: [],
        defendEnables: [],
        frame: { install_seal: null },
        gate: { packs: ["core"], canaries: ["wardensec-canary-7QmZ"] },
        topic: {
          topicArn: noticeTopicArn("aws", "us-west-2", "111122223333"),
          publish: (_arn, subject, message) => {
            mails.push({ subject, message });
            return Promise.resolve();
          },
        },
        log,
      },
      slack: null,
      webhook: {
        targets,
        unstaged: jsonChannelIds(channels).filter((id) => !targets.some((t) => t.target_id === id)),
        body: (target_id, delivery_id) =>
          runWebhookBody(
            {
              run_id: "01J8Z5QK7N9M2P4R6T8V0X1Y3Z",
              profile: "log",
              state: "PARTIAL",
              finished: new Date(AT).toISOString(),
              counts,
              chain_hash: "a".repeat(64),
              license: "valid",
              open_alarms: 0,
              spki: signer.spki,
            },
            target_id,
            delivery_id,
          ),
        deps: () => ({
          signer,
          release: "1.0.0",
          now: () => AT,
          sleep: () => Promise.resolve(),
          resolve: () => Promise.resolve([{ address: "34.0.0.10", family: 4 }]),
          transport: (p) => {
            posts.push({ headers: { ...p.headers }, body: p.body });
            return Promise.resolve({ status: 200 });
          },
          gate: (body) =>
            gateWebhook(body, { packs: ["core"], canaries: ["wardensec-canary-7QmZ"], allowed_links: [] }),
          withheld: (codes) => withheldText("01J8Z5QK7N9M2P4R6T8V0X1Y3Z", codes),
        }),
      },
      log,
    });
    return { mails, posts, result, receipt: deliveries.channels(new Date(AT).toISOString()) };
  }

  it("sends the run mail as its framed lines, with no signature or Watchdog line, key staged or not", async () => {
    for (const staged of [true, false]) {
      const { mails } = await round(staged);
      expect(mails).toHaveLength(1);
      const text = mails[0]?.message ?? "";
      expect(text).not.toMatch(/Signature:|Watchdog/);
      expect(text.split("\n").slice(-2)).toEqual([
        "Paste unopened subscription links into warden alerts confirm",
        "in an AWS session. Ignore the unsubscribe link AWS adds below.",
      ]);
    }
  });

  it("sends one signed wardensec.run webhook to the signed json channel, which verifies with the published key", async () => {
    const { posts, result, receipt } = await round(true);
    expect(receipt).toContainEqual(
      expect.objectContaining({ kind: "json", channel_id: "C-0000000e", outcome: "sent" }),
    );
    expect(posts).toHaveLength(1);
    const p = posts[0] as { headers: Record<string, string>; body: string };
    const body = JSON.parse(p.body) as { wardensec: { type: string; target_id: string; install: { mark: string } } };
    expect(body.wardensec.type).toBe("wardensec.run");
    expect(body.wardensec.target_id).toBe("C-0000000e");
    expect(body.wardensec.install.mark).toBe(courierMark(signer.spki));
    const check = (key: KeyObject, expectTarget = "C-0000000e") =>
      verifyWebhook({
        headers: p.headers,
        body: p.body,
        publicKey: key,
        nowS: AT / 1000,
        recordFirst: () => true,
        expectTarget,
      });
    expect((await check(publicKey)).ok).toBe(true);
    // Another key's signature is refused: a receiver pinned to another staged key, or a stranger's.
    const other = stagedCourierSigner(`${STAGED_KEY}-other`) as CourierSigner;
    expect(await check(createPublicKey(courierPublicKeyPem(other.spki)))).toEqual({ ok: false, why: "key" });
    const webhook = result.statements.filter((s) => s.channel_kind === "webhook");
    expect(webhook.map((s) => [s.target_id, s.message, s.outcome, s.withheld])).toEqual([
      ["C-0000000e", "run", "delivered", false],
      // The alarm channel's URL is not staged: it is owed the run's webhook and says it did not get it.
      ["C-0000000f", "run", "failed", false],
    ]);
    expect(webhook[1]?.reason).toBe("unstaged");
  });

  it("sends no webhook without a staged signing key, and states every signed json channel unstaged", async () => {
    const { posts, result } = await round(false);
    expect(posts).toEqual([]);
    expect(
      result.statements.filter((s) => s.channel_kind === "webhook").map((s) => [s.target_id, s.outcome, s.reason]),
    ).toEqual([
      ["C-0000000e", "failed", "unstaged"],
      ["C-0000000f", "failed", "unstaged"],
    ]);
  });
});

// The push step sends the genesis readback once, on the notice topic, and names the owner as its reader. A put-if-absent
// marker keyed by the genesis hash makes it once; a failed send writes no marker, is stated, and goes again next run.
describe("the first signature readback, sent once by the push step", () => {
  const AT = Date.parse("2026-10-20T05:00:00Z");
  const counts = {
    new: 0,
    changed: 0,
    resolved: 0,
    reopened: 0,
    persisting: 0,
    unobserved: 0,
    suppressed: 0,
    learning: 0,
    shadow: 0,
    open_critical: 0,
    open_high: 0,
    by_severity: { info: 0, low: 0, medium: 0, high: 0, critical: 0 },
  };

  function install() {
    const L = new Ledger();
    const a = newKey(keeperId(1));
    L.genesis([a], undefined, { policy: [{ key: "digest.max_items", op: "set", value: 10 }] });
    return { L, a };
  }

  function harness(
    opts: {
      fails?: (subject: string) => boolean;
      parts?: (mail: NonNullable<ReturnType<typeof genesisReadbackMail>>) => ReturnType<typeof readbackDrafts>;
    } = {},
  ) {
    const markers = new Set<string>();
    const published: { subject: string; message: string; audience?: string }[] = [];
    let book = freshBook(AT, null);
    const run = async (state: ReturnType<typeof fold> | null) => {
      const r = new DeliveryRound(book, AT);
      const mail = state === null ? null : genesisReadbackMail(state);
      const hash = state?.install?.genesis_hash ?? null;
      const result = await courierRound({
        round: r,
        tally: { profile: "log", state: "COMPLETE", counts, landed: [] },
        mail: {
          profile: "log",
          state: "COMPLETE",
          finished: new Date(AT).toISOString(),
          counts,
          findings: [],
          license: [],
          notices: [],
          defendEnables: [],
          frame: { install_seal: null },
          gate: { packs: ["core"], canaries: ["wardensec-canary-7QmZ"] },
          topic: {
            topicArn: noticeTopicArn("aws", "us-west-2", "111122223333"),
            publish: (_arn, subject, message, audience) => {
              if (opts.fails?.(subject) === true) return Promise.reject(new Error("Throttled"));
              published.push({ subject, message, ...(audience === undefined ? {} : { audience }) });
              return Promise.resolve();
            },
          },
          log,
        },
        slack: null,
        readback:
          mail === null || hash == null
            ? null
            : {
                genesis_hash: hash,
                drafts: opts.parts === undefined ? readbackDrafts(mail) : opts.parts(mail),
                sent: () => Promise.resolve(markers.has(hash)),
                mark: () => {
                  markers.add(hash);
                  return Promise.resolve();
                },
              },
        log,
      });
      book = r.book;
      return result;
    };
    const readbacks = () => published.filter((p) => p.subject.startsWith("Warden: what was chosen at setup"));
    return { run, readbacks, markers };
  }

  it("sends one readback over two runs after the first signature, naming the owner as its reader, with no address in it", async () => {
    const { L } = install();
    const h = harness();
    const first = await h.run(fold(L.input(), L.now()));
    await h.run(fold(L.input(), L.now()));
    expect(h.readbacks()).toHaveLength(1);
    expect(h.readbacks()[0]?.audience).toBe("owner");
    expect(h.readbacks()[0]?.message).toContain("digest.max_items is 10");
    expect(first.readback?.outcome).toBe("delivered");
    expect(h.markers.size).toBe(1);
  });

  it("sends none before the first signature", async () => {
    const h = harness();
    const r = await h.run(null);
    expect(h.readbacks()).toEqual([]);
    expect(r.readback).toBeNull();
  });

  it("is not sent again, nor to anyone else, when a later record changes what the fold holds", async () => {
    const { L, a } = install();
    const h = harness();
    await h.run(fold(L.input(), L.now()));
    // A later signed change (here a policy value; the owner address is a hub parameter the push step never reads):
    // the marker is the genesis hash's, so nothing is re-sent and nothing is redirected.
    L.put("policy.set", keeperId(1), { key: "digest.max_items", op: "set", value: 12 }, { key: a });
    L.wait(25 * HOUR);
    await h.run(fold(L.input(), L.now()));
    expect(h.readbacks()).toHaveLength(1);
  });

  it("states a failed send, writes no marker, and sends it again on the next run", async () => {
    const { L } = install();
    let failing = true;
    const h = harness({ fails: () => failing });
    const failed = await h.run(fold(L.input(), L.now()));
    expect(failed.readback?.outcome).not.toBe("delivered");
    expect(failed.statements).toContainEqual(failed.readback);
    expect(h.markers.size).toBe(0);
    failing = false;
    const again = await h.run(fold(L.input(), L.now()));
    expect(again.readback?.outcome).toBe("delivered");
    expect(h.readbacks()).toHaveLength(1);
  });

  // A readback longer than one mail goes whole, as numbered parts; the marker waits for all of them.
  it("sends every part of a long readback, and writes the marker only once all were delivered", async () => {
    const { L } = install();
    let failPart2 = true;
    const long = (mail: NonNullable<ReturnType<typeof genesisReadbackMail>>) =>
      readbackDrafts({ ...mail, lines: [...mail.lines, ...Array.from({ length: 60 }, (_, i) => `  value ${i} line`)] });
    const h = harness({ parts: long, fails: (subject) => failPart2 && subject.includes("part 2 of") });
    const failed = await h.run(fold(L.input(), L.now()));
    expect(failed.readback?.outcome).not.toBe("delivered");
    expect(h.markers.size).toBe(0);
    expect(h.readbacks().map((p) => p.subject)).toEqual(["Warden: what was chosen at setup, part 1 of 3"]);
    failPart2 = false;
    const again = await h.run(fold(L.input(), L.now()));
    expect(again.readback?.outcome).toBe("delivered");
    expect(h.markers.size).toBe(1);
    expect(h.readbacks().map((p) => p.subject)).toEqual([
      "Warden: what was chosen at setup, part 1 of 3",
      "Warden: what was chosen at setup, part 1 of 3",
      "Warden: what was chosen at setup, part 2 of 3",
      "Warden: what was chosen at setup, part 3 of 3",
    ]);
    expect(h.readbacks().every((p) => p.audience === "owner")).toBe(true);
  });
});
