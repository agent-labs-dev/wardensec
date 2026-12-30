import { describe, expect, it } from "vitest";
import { SELF_CODE_LIST } from "../rules/selfcodes/index.js";
import { BOARD_URL, CONSOLE_URL, NOTIFICATION, notification, WEBHOOK_RUN } from "./__fixtures__/notification.js";
import { consoleDestination } from "./console.js";
import {
  deliver,
  deliverAll,
  deliverySummary,
  gateMail,
  gateWebhook,
  NOTIFICATION_MAX_BYTES,
  withheldText,
} from "./deliver.js";
import {
  type DeliveryResult,
  type Destination,
  LABEL_MAX_CHARS,
  type Notification,
  notificationBytes,
  RunWebhookV2,
  SUMMARY_MAX_CHARS,
  WEBHOOK_COUNT_MAX,
  WEBHOOK_MAX_LINKS,
  WEBHOOK_OPEN_ALARMS_MAX,
  WEBHOOK_SUBJECT_MAX_CHARS,
  WEBHOOK_TEXT_MAX_CHARS,
  WEBHOOK_URL_MAX_CHARS,
  webhookBytes,
} from "./destination.js";
import { emailBody, emailDestination, emailSubject, SUBJECT_MAX_CHARS } from "./email.js";

const BOARD = BOARD_URL;
const OPTIONS = {
  packs: ["core"] as const,
  canaries: ["wardensec-canary-7QmZ"],
  allowed_links: [BOARD, "https://runbooks.example.invalid/"],
};

// A destination that records what it was handed and can be asked whether it was reached at all. Every refusal
// test below asserts `seen` is empty: "refused" and "refused after sending it anyway" are the same word to a
// reader and a very different thing to an estate.
class Spy implements Destination {
  readonly seen: Notification[] = [];
  constructor(
    readonly id: Destination["id"],
    readonly configured = true,
  ) {}
  deliver(n: Notification): Promise<DeliveryResult> {
    this.seen.push(n);
    return Promise.resolve({ status: "delivered", id: this.id, detail: "spy" });
  }
}

describe("the gate is the interface's obligation, not one destination's", () => {
  // Every destination, including the one that sends nothing: a destination exempt from the wall because it "does
  // not really send" is the seam the first evidence body travels through.
  const every = (): Destination[] => [new Spy("slack"), new Spy("email"), consoleDestination()];

  it("refuses a planted AWS key in the summary and hands it to nobody", async () => {
    const n = notification({ summary: "role rotated; key AKIAIOSFODNN7EXAMPLE still active" });
    for (const dest of every()) {
      const out = await deliver(dest, n, OPTIONS);
      expect(out.status, dest.id).toBe("refused");
      if (out.status === "refused") expect(out.codes.join(" ")).toContain("SWEEP_HIT");
      if (dest instanceof Spy) expect(dest.seen, dest.id).toEqual([]);
    }
  });

  it("refuses an evidence id in the summary, which is the rule the interface exists to keep", async () => {
    const n = notification({ summary: "see e/2mP7kQa1bXyz for the policy document that allows it" });
    for (const dest of every()) {
      const out = await deliver(dest, n, OPTIONS);
      expect(out.status, dest.id).toBe("refused");
      if (out.status === "refused") expect(out.codes.join(" ")).toContain("EVIDENCE_REF");
      if (dest instanceof Spy) expect(dest.seen, dest.id).toEqual([]);
    }
  });

  it("refuses each of the planted shapes the digest gate already knows, one code each", async () => {
    const cases: [string, Partial<Notification>, string][] = [
      ["an account number", { summary: "account 111122223333 has 3 new" }, "ACCOUNT_NUMBER"],
      ["an address", { summary: "the node at 10.42.7.19 answered" }, "IP_ADDRESS"],
      ["a keyed hash", { summary: "fingerprint 9f3c1a2b4d5e6f708192a3b4c5d6e7f8 changed" }, "KEYED_HASH"],
      ["a mutating command", { summary: "run kubectl delete ns wardensec to clear it" }, "MUTATING_COMMAND"],
      ["model reasoning", { summary: "<think>the operator will not read this</think> 3 new" }, "MODEL_REASONING"],
      ["a truncated finding id", { summary: "finding f/2mP7kQa1 is open" }, "TRUNCATED_ID"],
      ["a broadcast", { summary: "@channel 3 new findings" }, "MENTION"],
      [
        "a link nobody allowed",
        { links: [{ label: "Board", url: "https://evil.invalid/board.html" }] },
        "FOREIGN_LINK",
      ],
      ["a canary", { summary: "token wardensec-canary-7QmZ survived the sweep" }, "CANARY_SURVIVED"],
    ];
    for (const [what, over, code] of cases) {
      const dest = new Spy("slack");
      const out = await deliver(dest, notification(over), OPTIONS);
      expect(out.status, what).toBe("refused");
      if (out.status === "refused") expect(out.codes.join(" "), what).toContain(code);
      expect(dest.seen, what).toEqual([]);
    }
  });

  it("refuses a notification that carries a field nobody declared, before any destination is built", async () => {
    const dest = new Spy("slack");
    const smuggled = { ...NOTIFICATION, evidence: [{ ref: "e/2mP7kQa1bXyz" }] } as unknown as Notification;
    const out = await deliver(dest, smuggled, OPTIONS);
    expect(out.status).toBe("refused");
    if (out.status === "refused") expect(out.codes.join(" ")).toContain("PAYLOAD_INVALID");
    expect(dest.seen).toEqual([]);
  });

  it("lets a clean notification through to a configured destination", async () => {
    const dest = new Spy("slack");
    const out = await deliver(dest, notification(), OPTIONS);
    expect(out).toEqual({ status: "delivered", id: "slack", detail: "spy" });
    expect(dest.seen).toHaveLength(1);
  });

  // The board link names the hub account and the state bucket. Judging the 12-digit run inside a link the gate
  // itself admitted as a leak would refuse every notification an install could ever send.
  it("does not read the account number inside an allowed link as a leak", async () => {
    const out = await deliver(new Spy("slack"), notification({ links: [{ label: "Board", url: BOARD }] }), OPTIONS);
    expect(out.status).toBe("delivered");
  });

  it("never lets a serialized notification contain an evidence body, over every field", async () => {
    const planted = "e/2mP7kQa1bXyz";
    const fields: Partial<Notification>[] = [
      { summary: `something ${planted}` },
      { links: [{ label: planted, url: BOARD }] },
      { links: [{ label: "Board", url: `${BOARD}?ref=${planted}` }] },
    ];
    for (const over of fields) {
      const n = notification(over);
      const dest = new Spy("email");
      const out = await deliver(dest, n, OPTIONS);
      expect(out.status).toBe("refused");
      expect(dest.seen).toEqual([]);
      // And the claim the property is about: nothing that got through carries one.
      for (const seen of dest.seen) expect(notificationBytes(seen)).not.toContain(planted);
    }
  });
});

describe("a run that lands in nobody's inbox", () => {
  it("skips an unconfigured destination without building a payload, and that is not a failure", async () => {
    const dest = new Spy("slack", false);
    const out = await deliver(dest, notification(), OPTIONS);
    expect(out).toEqual({ status: "skipped", id: "slack", reason: "slack is not configured" });
    expect(dest.seen).toEqual([]);
  });

  // "No destinations configured" is never a state: the console is always one, and it reports that the run is
  // already durable rather than that nothing happened.
  it("always has the console, which sends nothing and is always configured", async () => {
    const c = consoleDestination();
    expect(c.configured).toBe(true);
    const out = await deliver(c, notification(), OPTIONS);
    expect(out.status).toBe("skipped");
    if (out.status === "skipped") expect(out.reason).toContain("state bucket");
  });

  it("counts what happened, so the ledger can say whether anybody was told", async () => {
    const outcomes = await deliverAll(
      [new Spy("slack"), new Spy("email", false), consoleDestination()],
      notification(),
      OPTIONS,
    );
    expect(deliverySummary(outcomes)).toEqual({ delivered: 1, refused: 0, failed: 0, skipped: 2 });
  });

  it("keeps one destination's refusal off the others", async () => {
    const slack = new Spy("slack");
    const email = new Spy("email");
    const outcomes = await deliverAll([slack, email], notification(), OPTIONS);
    expect(outcomes.map((o) => o.status)).toEqual(["delivered", "delivered"]);
    expect(slack.seen).toHaveLength(1);
    expect(email.seen).toHaveLength(1);
  });

  it("records a destination that threw as failed, never as delivered", async () => {
    const throwing: Destination = {
      id: "email",
      configured: true,
      deliver: () => Promise.reject(new Error("sns refused")),
    };
    const out = await deliver(throwing, notification(), OPTIONS);
    expect(out).toEqual({ status: "failed", id: "email", reason: "sns refused" });
  });
});

describe("the destinations themselves", () => {
  it("e-mail is not configured without both a topic and a principal that may publish to it", () => {
    expect(emailDestination({}).configured).toBe(false);
    expect(emailDestination({ topicArn: "arn:aws:sns:us-west-2:111122223333:wardensec-pager" }).configured).toBe(false);
    expect(emailDestination({ publish: () => Promise.resolve({}) }).configured).toBe(false);
    expect(
      emailDestination({
        topicArn: "arn:aws:sns:us-west-2:111122223333:wardensec-pager",
        publish: () => Promise.resolve({}),
      }).configured,
    ).toBe(true);
  });

  it("publishes a subject SNS accepts and a body built from the three things the interface carries", async () => {
    const sent: { topicArn: string; subject: string; message: string }[] = [];
    const dest = emailDestination({
      topicArn: "arn:aws:sns:us-west-2:111122223333:wardensec-pager",
      publish: (i) => {
        sent.push(i);
        return Promise.resolve({ MessageId: "m1" });
      },
    });
    const out = await deliver(dest, notification(), OPTIONS);
    expect(out.status).toBe("delivered");
    const one = sent[0];
    expect(one).toBeDefined();
    expect(one?.subject.length).toBeLessThanOrEqual(SUBJECT_MAX_CHARS);
    expect(one?.subject).not.toMatch(/[\n\r]/);
    expect(one?.message).toContain(NOTIFICATION.summary);
    expect(one?.message).toContain(BOARD);
    expect(one?.message).toContain("Open Findings in your console for resource names and evidence.");
  });

  it("cuts a long subject rather than letting SNS refuse it hours later", () => {
    const long = emailSubject(notification({ summary: "x".repeat(280) }));
    expect(long.length).toBeLessThanOrEqual(SUBJECT_MAX_CHARS);
    expect(emailBody(notification())).toContain(`run ${NOTIFICATION.run_id}`);
  });

  // The output contract is ASCII printable and SNS's own bound is "less than 100 characters". The truncated branch
  // must break neither: it appends no U+2026 and never allows exactly 100.
  it("keeps a cut subject ASCII printable and under SNS's own bound", () => {
    expect(SUBJECT_MAX_CHARS).toBeLessThan(100);
    const cut = emailSubject(notification({ summary: "x".repeat(280) }));
    expect(cut.length).toBeLessThan(100);
    expect(cut).toMatch(/^[\x20-\x7E]+$/);
    expect(cut.endsWith("...")).toBe(true);
    // and the uncut branch is ASCII too, whatever the summary carried.
    const exotic = emailSubject(notification({ summary: "café — naïve résumé" }));
    expect(exotic).toMatch(/^[\x20-\x7E]+$/);
    expect(exotic.length).toBeLessThan(100);
  });
  // the Slack bot destination and its doorbell message are gone with the bot; Slack is an incoming webhook, tested in
  // src/notify/slack-webhook.test.ts.
});

// ---- v2: the gate every courier body passes ----

const CONSOLE_OPTIONS = { ...OPTIONS, allowed_links: [...OPTIONS.allowed_links, CONSOLE_URL] };

// The largest body the schema admits, at the worst bytes per character: three-byte characters in every field a
// person's text can reach, every bound at its cap, every number at its widest, and the health field present.
function largestBody(type: "wardensec.run" | "wardensec.alarm"): RunWebhookV2 {
  const wide = (n: number) => "€".repeat(n); // three UTF-8 bytes, no JSON escape, no detector's shape
  const big = WEBHOOK_COUNT_MAX;
  const url = `${CONSOLE_URL}${"r".repeat(WEBHOOK_URL_MAX_CHARS - CONSOLE_URL.length)}`;
  const longWord = "abcdefghijkl";
  const wd = WEBHOOK_RUN.wardensec;
  return {
    text: wide(WEBHOOK_TEXT_MAX_CHARS),
    wardensec: {
      ...wd,
      type,
      delivery_id: "x".repeat(40),
      target_id: "y".repeat(40),
      install: { mark: Array(4).fill(longWord).join(" ") },
      ...(type === "wardensec.run"
        ? {
            run: {
              run_id: NOTIFICATION.run_id,
              profile: "full" as const,
              state: "FAILED_POST" as const,
              finished: "2026-10-09T07:04:11.123456789Z",
              seal: Array(6).fill(longWord).join(" "),
            },
          }
        : { run: undefined }),
      ...(type === "wardensec.alarm"
        ? {
            alarm: {
              code: SELF_CODE_LIST.reduce((a, b) => (b.length > a.length ? b : a)),
              band: "critical" as const,
              event: "repeated" as const,
              subject: "s".repeat(WEBHOOK_SUBJECT_MAX_CHARS),
            },
          }
        : {}),
      counts: {
        ...Object.fromEntries(Object.keys(NOTIFICATION.counts).map((k) => [k, big])),
        by_severity: { info: big, low: big, medium: big, high: big, critical: big },
      } as RunWebhookV2["wardensec"]["counts"],
      summary: wide(SUMMARY_MAX_CHARS),
      license: "unlicensed",
      open_alarms: WEBHOOK_OPEN_ALARMS_MAX,
      links: Array.from({ length: WEBHOOK_MAX_LINKS }, () => ({ label: "L".repeat(LABEL_MAX_CHARS), url })),
      health: { verdict: "attention", driver: "scanner" },
    },
  };
}

describe("the webhook body at the gate", () => {
  // OBSERVABILITY-FIT: reserving `health` must not cost a report its delivery. The bound is proven on the largest body
  // the schema can admit, not on a typical one.
  for (const type of ["wardensec.run", "wardensec.alarm"] as const) {
    it(`fits the largest ${type} body, health and all, inside ${NOTIFICATION_MAX_BYTES} bytes`, () => {
      const body = largestBody(type);
      const parsed = RunWebhookV2.safeParse(body);
      expect(parsed.success, JSON.stringify(parsed.error?.issues.slice(0, 2))).toBe(true);
      const size = Buffer.byteLength(webhookBytes(RunWebhookV2.parse(body), "json"), "utf8");
      expect(size).toBeLessThanOrEqual(NOTIFICATION_MAX_BYTES);
      const out = gateWebhook(body, CONSOLE_OPTIONS);
      expect(out.ok, out.ok ? "" : out.codes.join(" ")).toBe(true);
    });
  }

  it("passes the run body and hands back the parsed value", () => {
    const out = gateWebhook(WEBHOOK_RUN, CONSOLE_OPTIONS);
    expect(out).toEqual({ ok: true, body: RunWebhookV2.parse(WEBHOOK_RUN) });
  });

  it("refuses a body that does not parse, naming only the path", () => {
    const out = gateWebhook({ ...WEBHOOK_RUN, extra: "AKIAIOSFODNN7EXAMPLE" }, CONSOLE_OPTIONS);
    expect(out.ok).toBe(false);
    if (!out.ok) {
      expect(out.codes[0]).toMatch(/^PAYLOAD_INVALID/);
      expect(out.codes.join(" ")).not.toContain("AKIA");
    }
  });

  it("refuses each planted shape in the text a person's words reach", () => {
    const cases: [string, string][] = [
      ["role rotated; key AKIAIOSFODNN7EXAMPLE still active", "SWEEP_HIT"],
      ["see e/2mP7kQa1bXyz", "EVIDENCE_REF"],
      ["account 111122223333 has 3 new", "ACCOUNT_NUMBER"],
      ["run kubectl delete ns wardensec", "MUTATING_COMMAND"],
      ["@channel 3 new", "MENTION"],
      ["open https://evil.invalid/x", "FOREIGN_LINK"],
      ["token wardensec-canary-7QmZ", "CANARY_SURVIVED"],
    ];
    for (const [summary, code] of cases) {
      for (const at of ["text", "summary"] as const) {
        const body =
          at === "text"
            ? { ...WEBHOOK_RUN, text: summary }
            : { ...WEBHOOK_RUN, wardensec: { ...WEBHOOK_RUN.wardensec, summary } };
        const out = gateWebhook(body, CONSOLE_OPTIONS);
        expect(out.ok, `${code} in ${at}`).toBe(false);
        if (!out.ok) expect(out.codes.join(" "), `${code} in ${at}`).toContain(code);
      }
    }
  });

  it("refuses a link nobody allowed", () => {
    const wd = { ...WEBHOOK_RUN.wardensec, links: [{ label: "Run", url: "https://evil.invalid/run" }] };
    const out = gateWebhook({ ...WEBHOOK_RUN, wardensec: wd }, CONSOLE_OPTIONS);
    expect(out.ok).toBe(false);
    if (!out.ok) expect(out.codes.join(" ")).toContain("FOREIGN_LINK");
  });

  it("holds the size on the same bytes", () => {
    const out = gateWebhook(WEBHOOK_RUN, { ...CONSOLE_OPTIONS, max_bytes: 64 });
    expect(out.ok).toBe(false);
  });
});

describe("v2 notifications at the gate", () => {
  const SELF: Notification = {
    kind: "self",
    summary: "Watchdog alarm opened.",
    links: [{ label: "Board", url: BOARD }],
    lines: ["Watchdog checks: chain FAIL, copy PASS.", "Open the console to see which check failed."],
  };

  it("delivers an alarm that names no run", async () => {
    const dest = new Spy("email");
    expect((await deliver(dest, SELF, OPTIONS)).status).toBe("delivered");
    expect(dest.seen).toEqual([SELF]);
  });

  it("judges the lines like the summary", async () => {
    const dest = new Spy("email");
    const out = await deliver(dest, { ...SELF, lines: ["then kubectl delete ns wardensec"] }, OPTIONS);
    expect(out.status).toBe("refused");
    expect(dest.seen).toEqual([]);
  });

  it("refuses a digest that lost its run, before any destination is reached", async () => {
    const { run_id: _gone, ...rest } = NOTIFICATION;
    const dest = new Spy("email");
    const out = await deliver(dest, { ...rest, kind: "digest" }, OPTIONS);
    expect(out.status).toBe("refused");
    expect(dest.seen).toEqual([]);
  });
});

// A refusal is never silence: the courier sends this fixed message in place of the report. It carries the run id and
// the bare code, never the detail: the detail is the text that tripped the gate, and the text that tripped the gate is
// exactly the text that may be the leak.
describe("the withheld message", () => {
  it("is the fixed sentence with the bare code", () => {
    expect(withheldText(NOTIFICATION.run_id, ["SWEEP_HIT aws_access_key ×1", "MENTION @"])).toBe(
      `Run ${NOTIFICATION.run_id} finished; the report was held back by Warden's safety check: SWEEP_HIT.`,
    );
    expect(withheldText(NOTIFICATION.run_id, ["G10:SIZE"])).toBe(
      `Run ${NOTIFICATION.run_id} finished; the report was held back by Warden's safety check: G10:SIZE.`,
    );
  });

  it("carries none of the text that tripped the gate", () => {
    for (const codes of [
      ["FOREIGN_LINK https://evil.invalid/x"],
      ["PAYLOAD_INVALID text: AKIAIOSFODNN7EXAMPLE"],
      ["https://evil.invalid/x"],
      ["<!channel>"],
      [],
    ]) {
      const s = withheldText(NOTIFICATION.run_id, codes);
      expect(s).not.toMatch(/evil|AKIA|channel/);
      expect(s).toMatch(
        /^Run [0-9A-Z]{26} finished; the report was held back by Warden's safety check: [A-Z0-9_:]+\.$/,
      );
    }
  });

  it("refuses to name a run that is not a run id", () => {
    expect(() => withheldText("01J8 @here", ["SWEEP_HIT"])).toThrow();
  });

  it("is itself a message the gate admits", async () => {
    const summary = withheldText(NOTIFICATION.run_id, ["SWEEP_HIT x"]);
    const dest = new Spy("email");
    expect((await deliver(dest, notification({ summary }), OPTIONS)).status).toBe("delivered");
  });
});

// ----: the mail gate (the narrowed mail rule) ----
describe("gateMail", () => {
  const G = { packs: ["core"] as const, canaries: ["wardensec-canary-7QmZ"] };
  const mail = (lines: string[], subject = "Warden test") => ({ subject, lines });
  const codes = (m: unknown, kind: Parameters<typeof gateMail>[1] = "run") => {
    const r = gateMail(m, kind, G);
    return r.ok ? [] : r.codes;
  };

  it("admits fixed words, and is strict about shape", () => {
    expect(gateMail(mail(["Run: full, COMPLETE.", "", "This mail carries no findings."]), "run", G).ok).toBe(true);
    expect(codes({ ...mail(["a"]), links: [] })[0]).toMatch(/^PAYLOAD_INVALID/);
    expect(codes(mail(["x".repeat(81)]))[0]).toMatch(/^PAYLOAD_INVALID/);
    expect(codes(mail(['a "quoted" line']))[0]).toMatch(/^PAYLOAD_INVALID/);
    expect(codes(mail(["a"], "Subject with \u00e9"))[0]).toMatch(/^PAYLOAD_INVALID/);
    expect(codes(mail(Array.from({ length: 48 }, () => "a")))[0]).toMatch(/^PAYLOAD_INVALID/);
  });

  it("refuses any link: Warden's own mail never contains one", () => {
    expect(codes(mail(["Open: https://console.example.invalid/"])).some((c) => c.startsWith("FOREIGN_LINK"))).toBe(
      true,
    );
  });

  it("refuses a mail that asks its reader to act", () => {
    for (const ask of [
      "Click here to keep watching.",
      "Reply with your code.",
      "Approve this now.",
      "Enter your password below.",
    ])
      expect(codes(mail([ask])), ask).toContain("MAIL_ASKS");
  });

  it("admits four words to type only in the confirmation mail, and an account only there", () => {
    const words = mail([
      "You signed: contain role x in account 111122223333.",
      "If that is the action you meant, type: decoy ash vigil cinder.",
    ]);
    expect(codes(words, "run")).toContain("MAIL_WORDS");
    expect(codes(words, "run").some((c) => c.startsWith("ACCOUNT_NUMBER"))).toBe(true);
    expect(codes(words, "confirm").filter((c) => c === "MAIL_WORDS" || c.startsWith("ACCOUNT_NUMBER"))).toEqual([]);
  });

  it("holds canaries and the detector sweep like every other outbound wall", () => {
    expect(codes(mail(["leak wardensec-canary-7QmZ here"])).length).toBeGreaterThan(0);
    expect(codes(mail(["AKIAIOSFODNN7EXAMPLE"])).length).toBeGreaterThan(0);
  });
});
