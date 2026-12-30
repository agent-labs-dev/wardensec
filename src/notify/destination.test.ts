import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { NotifyDestination } from "../model/config.js";
import type { HealthVerdict } from "../obs/telemetry.js";
import { NOTIFICATION, WEBHOOK_RUN } from "./__fixtures__/notification.js";
import { gateMail } from "./deliver.js";
import {
  CHANNEL_KINDS,
  ChannelKind,
  DESTINATION_IDS,
  destinationOfChannel,
  LINE_MAX_CHARS,
  LINES_MAX,
  MAX_LINKS,
  Notification,
  NotificationKind,
  notificationBytes,
  PUSH_DESTINATION_IDS,
  RunWebhookV2,
  SEND_TEST_DRAFT,
  SEND_TEST_KIND,
  SUMMARY_MAX_CHARS,
  WEBHOOK_COUNT_MAX,
  WEBHOOK_FORMATS,
  WebhookBody,
  webhookBytes,
  webhookHealth,
} from "./destination.js";
import { slackBody } from "./slack-webhook.js";

const VERDICT: HealthVerdict = {
  scope: "integrity",
  verdict: "attention",
  driver: "witness",
  as_of: "2026-10-09T07:00:00Z",
  headline: "attention",
  slots: {},
  checks: [],
};

describe("the notification carries a summary and a link, never evidence", () => {
  it("parses the shape a run produces", () => {
    const n = Notification.parse(NOTIFICATION);
    expect(n.summary).toBe(NOTIFICATION.summary);
    expect(n.links).toHaveLength(1);
  });

  // The structural half, and the stronger half: the gate in deliver.ts is a wall, and a field that does not exist is
  // better than a wall. `strictObject` is what makes this enforceable at runtime and not only in the type, because a
  // notification crossing a process boundary arrives as JSON.
  it("has no field an evidence body could travel in", () => {
    for (const extra of [
      { evidence: [{ ref: "e/2mP7kQa1bXyz", attrs: { arn: "arn:aws:iam::111122223333:user/root" } }] },
      { findings: ["f/2mP7kQa1bX"] },
      { detail: "a whole record" },
      { attrs: { key: "value" } },
    ]) {
      const r = Notification.safeParse({ ...NOTIFICATION, ...extra });
      expect(r.success, Object.keys(extra)[0]).toBe(false);
    }
  });

  // The cap is not decoration. The only free text a notification has is `summary`, and an uncapped summary is
  // where evidence arrives one sentence at a time.
  it("caps the one free-text field and the number of links", () => {
    expect(Notification.safeParse({ ...NOTIFICATION, summary: "x".repeat(SUMMARY_MAX_CHARS) }).success).toBe(true);
    expect(Notification.safeParse({ ...NOTIFICATION, summary: "x".repeat(SUMMARY_MAX_CHARS + 1) }).success).toBe(false);
    expect(Notification.safeParse({ ...NOTIFICATION, summary: "" }).success).toBe(false);
    const many = Array.from({ length: MAX_LINKS + 1 }, (_, i) => ({
      label: `L${i}`,
      url: `https://example.invalid/${i}`,
    }));
    expect(Notification.safeParse({ ...NOTIFICATION, links: many }).success).toBe(false);
  });

  it("refuses a link that is not https", () => {
    for (const url of ["http://example.invalid/x", "javascript:alert(1)", "file:///etc/passwd"]) {
      expect(Notification.safeParse({ ...NOTIFICATION, links: [{ label: "x", url }] }).success, url).toBe(false);
    }
  });

  it("serializes through one function, so the gate and the destination read the same bytes", () => {
    expect(notificationBytes(Notification.parse(NOTIFICATION))).toBe(JSON.stringify(Notification.parse(NOTIFICATION)));
  });
});

describe("the console is a destination but never a configured one", () => {
  it("holds the config's push list and the interface's ids to each other", () => {
    expect([...PUSH_DESTINATION_IDS]).toEqual(NotifyDestination.options);
    expect([...DESTINATION_IDS]).toEqual([...PUSH_DESTINATION_IDS, "console"]);
    expect(NotifyDestination.options).not.toContain("console");
  });
});

// ---- v2: the kinds the courier sends, fixed-word lines, and the webhook body ----

const SELF: Notification = {
  kind: "self",
  summary: "Witness alarm opened: the chain did not extend.",
  links: [{ label: "Console", url: "https://console.example.invalid/witness" }],
};

describe("v2 kinds: the alarm and the ember need no run", () => {
  it("is exactly the four kinds the courier sends", () => {
    expect(NotificationKind.options).toEqual(["digest", "heartbeat", "self", "ember"]);
  });

  it("lets self and ember omit run, state and counts", () => {
    expect(Notification.safeParse(SELF).success).toBe(true);
    expect(Notification.safeParse({ ...SELF, kind: "ember" }).success).toBe(true);
    // Carried when there is one: an alarm raised by a run may still name it.
    expect(Notification.safeParse({ ...SELF, run_id: NOTIFICATION.run_id }).success).toBe(true);
  });

  it("still requires them of a digest and a heartbeat", () => {
    for (const kind of ["digest", "heartbeat"] as const) {
      for (const drop of ["run_id", "state", "counts"] as const) {
        const { [drop]: _gone, ...rest } = { ...NOTIFICATION, kind };
        expect(Notification.safeParse(rest).success, `${kind} without ${drop}`).toBe(false);
      }
    }
  });
});

describe("v2 lines: fixed words, bounded", () => {
  const line = (s: string) => ({ ...SELF, lines: [s] });

  it("admits up to sixteen lines of up to eighty characters", () => {
    const full = Array.from({ length: LINES_MAX }, () => "x".repeat(LINE_MAX_CHARS));
    expect(Notification.safeParse({ ...SELF, lines: full }).success).toBe(true);
    expect(Notification.safeParse({ ...SELF, lines: [...full, "x"] }).success).toBe(false);
    expect(Notification.safeParse(line("x".repeat(LINE_MAX_CHARS + 1))).success).toBe(false);
    expect(Notification.safeParse(line("")).success).toBe(false);
  });

  // A line is built from fixed words. A newline would let one line forge the next (a fake "Signature:" or "Open:"),
  // and a character outside printable ASCII is not a fixed word: it is somebody else's text.
  it("refuses a line that could forge another or carry somebody else's text", () => {
    for (const s of ["one\nSignature: forged", "tab\there", 'quote"d', "back\\slash", "café", "‮evil"]) {
      expect(Notification.safeParse(line(s)).success, JSON.stringify(s)).toBe(false);
    }
  });
});

describe("v2 channels", () => {
  it("names the two kinds of channel the courier sends to, and nothing else", () => {
    expect([...CHANNEL_KINDS]).toEqual(["email", "webhook"]);
    expect(ChannelKind.safeParse("console").success).toBe(false);
  });
});

describe("the webhook body", () => {
  it("parses the run body", () => {
    expect(RunWebhookV2.safeParse(WEBHOOK_RUN).success).toBe(true);
  });

  it("is strict at both levels", () => {
    expect(RunWebhookV2.safeParse({ ...WEBHOOK_RUN, evidence: [] }).success).toBe(false);
    expect(
      RunWebhookV2.safeParse({ ...WEBHOOK_RUN, wardensec: { ...WEBHOOK_RUN.wardensec, detail: "x" } }).success,
    ).toBe(false);
  });

  it("carries a run only on a run message and an alarm only on an alarm message", () => {
    const wd = WEBHOOK_RUN.wardensec;
    const { run: _r, ...noRun } = wd;
    expect(RunWebhookV2.safeParse({ ...WEBHOOK_RUN, wardensec: noRun }).success).toBe(false);
    const alarm = {
      code: "RUN_RECORD_INVALID",
      band: "high",
      event: "opened",
      subject: "A run record failed to parse",
    };
    expect(RunWebhookV2.safeParse({ ...WEBHOOK_RUN, wardensec: { ...wd, alarm } }).success).toBe(false);
    expect(
      RunWebhookV2.safeParse({ ...WEBHOOK_RUN, wardensec: { ...noRun, type: "wardensec.alarm", alarm } }).success,
    ).toBe(true);
    expect(RunWebhookV2.safeParse({ ...WEBHOOK_RUN, wardensec: { ...noRun, type: "wardensec.alarm" } }).success).toBe(
      false,
    );
  });

  it("bounds the ids so a gate can never refuse the product's own id", () => {
    for (const id of ["111122223333", "9f3c1a2b4d5e6f708192a3b4c5d6e7f8", "", "a b", "x".repeat(65)]) {
      const wd = { ...WEBHOOK_RUN.wardensec, delivery_id: id };
      expect(RunWebhookV2.safeParse({ ...WEBHOOK_RUN, wardensec: wd }).success, id).toBe(false);
    }
  });

  it("bounds every number and time so the gate can never misread one", () => {
    const wd = WEBHOOK_RUN.wardensec;
    const counts = { ...NOTIFICATION.counts, new: WEBHOOK_COUNT_MAX + 1 };
    expect(RunWebhookV2.safeParse({ ...WEBHOOK_RUN, wardensec: { ...wd, counts } }).success).toBe(false);
    const by_severity = { ...NOTIFICATION.counts.by_severity, high: WEBHOOK_COUNT_MAX + 1 };
    const sev = { ...NOTIFICATION.counts, by_severity };
    expect(RunWebhookV2.safeParse({ ...WEBHOOK_RUN, wardensec: { ...wd, counts: sev } }).success).toBe(false);
    const run = { ...wd.run, finished: `2026-10-09T07:04:11.${"1".repeat(40)}Z` };
    expect(RunWebhookV2.safeParse({ ...WEBHOOK_RUN, wardensec: { ...wd, run } }).success).toBe(false);
  });

  // The field is reserved here and written by the courier only, with the integrity verdict
  // and its driver and nothing else from the verdict.
  describe("health: the integrity verdict only", () => {
    it("admits {verdict, driver} from the closed domains", () => {
      const wd = { ...WEBHOOK_RUN.wardensec, health: { verdict: "attention", driver: "witness" } };
      expect(RunWebhookV2.safeParse({ ...WEBHOOK_RUN, wardensec: wd }).success).toBe(true);
    });

    it("refuses an open word, and any more of the verdict than the two ids", () => {
      for (const health of [
        { verdict: "Watching", driver: "witness" },
        { verdict: "healthy", driver: "operator" },
        { verdict: "healthy", driver: "none", headline: "healthy" },
        { verdict: "healthy", driver: "none", checks: [] },
        { verdict: "healthy" },
      ]) {
        const wd = { ...WEBHOOK_RUN.wardensec, health };
        expect(RunWebhookV2.safeParse({ ...WEBHOOK_RUN, wardensec: wd }).success, JSON.stringify(health)).toBe(false);
      }
    });

    it("is built from an integrity verdict and refuses the full one", () => {
      expect(webhookHealth({ ...VERDICT, scope: "integrity" })).toEqual({ verdict: "attention", driver: "witness" });
      expect(() => webhookHealth({ ...VERDICT, scope: "full" })).toThrow(/integrity/);
    });
  });

  it("sends the text alone to a chat target and the whole body to a json target", () => {
    const body = RunWebhookV2.parse(WEBHOOK_RUN);
    expect(webhookBytes(body, "chat")).toBe(JSON.stringify({ text: body.text }));
    expect(webhookBytes(body, "json")).toBe(JSON.stringify(body));
    expect([...WEBHOOK_FORMATS]).toEqual(["chat", "json"]);
  });
});

// ----: mail and delivery statements ----
describe("the case alert's webhook body", () => {
  const CASE = {
    text: "Under attack: case k-3f9a2c1b (account ending 7777).",
    wardensec: {
      v: 2,
      type: "wardensec.case",
      delivery_id: "d-01J8Z5QK7N9M2P4R",
      target_id: "C-0000000d",
      install: { mark: "decoy ash vigil cinder" },
      case: {
        state: "under_attack",
        ref: "k-3f9a2c1b",
        path: "/c/k-3f9a2c1b",
        severity: "critical",
        since: "2026-10-09T07:04:11Z",
        detected_at: "2026-10-09T07:05:11Z",
        notice_id: "n-01234567-89abcdef-01234567-89abcdef",
      },
    },
  };
  const wd = CASE.wardensec;

  it("parses as a type of its own", () => {
    expect(WebhookBody.parse(CASE)).toEqual(CASE);
  });

  it("is what the operations guide shows, field for field", () => {
    const guide = readFileSync(new URL("../../docs/operations.md", import.meta.url), "utf8");
    const section = guide.split("\n## ").find((s) => s.startsWith("Signed webhook messages\n")) ?? "";
    const example: unknown = JSON.parse(/```json\n([\s\S]+?)```/.exec(section)?.[1] ?? "null");
    expect(WebhookBody.parse(example)).toEqual(example);
    expect(example).toMatchObject({ wardensec: { type: "wardensec.case" } });
  });

  it("is strict at every level, and carries no run and no alarm", () => {
    for (const body of [
      { ...CASE, evidence: [] },
      { ...CASE, wardensec: { ...wd, detail: "x" } },
      { ...CASE, wardensec: { ...wd, run: WEBHOOK_RUN.wardensec.run } },
      { ...CASE, wardensec: { ...wd, case: { ...wd.case, principal: "x" } } },
      { ...CASE, wardensec: { ...wd, case: { ...wd.case, state: "closed" } } },
      { ...CASE, wardensec: { ...wd, case: { ...wd.case, path: "https://evil.invalid/c" } } },
      { ...CASE, wardensec: { ...wd, case: { ...wd.case, notice_id: "a".repeat(64) } } },
      { ...CASE, text: "two\nlines" },
    ])
      expect(WebhookBody.safeParse(body).success, JSON.stringify(body)).toBe(false);
  });
});

describe("MailMessage and DeliveryStatement", () => {
  it("are strict and closed", async () => {
    const { MailMessage, DeliveryStatement, MessageKind } = await import("./destination.js");
    expect(MailMessage.safeParse({ subject: "s", lines: ["a", ""] }).success).toBe(true);
    expect(MailMessage.safeParse({ subject: "s", lines: [] }).success).toBe(false);
    expect(MailMessage.safeParse({ subject: "s".repeat(100), lines: ["a"] }).success).toBe(false);
    expect(MessageKind.options).toEqual(["run", "letter", "alarm", "notice", "confirm"]);
    const st = {
      v: 1,
      delivery_id: "d-1",
      channel_kind: "webhook",
      outcome: "skipped",
      message: "letter",
      attempts: 0,
      withheld: false,
    };
    expect(DeliveryStatement.safeParse(st).success).toBe(true);
    expect(DeliveryStatement.safeParse({ ...st, attempts: 4 }).success).toBe(false);
    expect(DeliveryStatement.safeParse({ ...st, reason: "because" }).success).toBe(false);
  });
});

// Slack is an incoming webhook, so a Slack destination is a signed chat webhook channel.
describe("destinationOfChannel", () => {
  it("maps an e-mail channel to email, a chat webhook to slack, and a json webhook to no destination", () => {
    expect(destinationOfChannel({ kind: "email", format: null })).toBe("email");
    expect(destinationOfChannel({ kind: "webhook", format: "chat" })).toBe("slack");
    expect(destinationOfChannel({ kind: "webhook", format: "json" })).toBeNull();
    expect(PUSH_DESTINATION_IDS).toEqual(["slack", "email"]);
  });
});

describe("Send test is fixed words", () => {
  const G = { packs: ["core"] as const, canaries: ["wardensec-canary-7QmZ"] };

  it("passes the mail gate as a notice, and carries no link, no ask and no place to fill", () => {
    expect(SEND_TEST_KIND).toBe("notice");
    expect(gateMail(SEND_TEST_DRAFT, SEND_TEST_KIND, G)).toMatchObject({ ok: true });
    const text = [SEND_TEST_DRAFT.subject, ...SEND_TEST_DRAFT.lines].join("\n");
    expect(text).toContain("TEST RUN");
    expect(text).not.toMatch(/https?:|\{|\}|<|>|drill/i);
  });

  it("is frozen, so no caller can put a word of its own in it", () => {
    expect(Object.isFrozen(SEND_TEST_DRAFT)).toBe(true);
    expect(Object.isFrozen(SEND_TEST_DRAFT.lines)).toBe(true);
    expect(JSON.parse(slackBody(SEND_TEST_DRAFT))).toEqual({
      text: [SEND_TEST_DRAFT.subject, ...SEND_TEST_DRAFT.lines].join("\n"),
      unfurl_links: false,
      unfurl_media: false,
    });
  });
});
