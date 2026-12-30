import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import type { Channel } from "../authority/kernel/kinds/witness-channels.js";
import { type PinnedRequest, WEBHOOK_URL_MAX_CHARS } from "../witness/courier/webhook.js";
import { caseNoticeDraft } from "./case-notice.js";
import {
  checkSlackWebhookUrl,
  SLACK_CONCURRENCY,
  SLACK_NOTICE_BUDGET_MS,
  SLACK_WEBHOOK_HOST,
  type SlackSendDeps,
  sendSlackNotices,
  sendSlackWebhook,
  slackBody,
  slackTargets,
  slackWebhookFingerprint,
} from "./slack-webhook.js";

// ("Slack"): Slack by incoming-webhook URL only. A channel is a signed webhook entry recorded by the URL's fingerprint;
// the URL is a staged secret; the text is the notice mail's own code words with the console page named, never linked.
// The bot app path is gone.

const URL_OK = `https://${SLACK_WEBHOOK_HOST}/services/T0ABC123/B0ABC123/abcdefghijklmnopqrstuvwx`;
const channel = (over: Partial<Channel> = {}): Channel => ({
  channel_id: "C-0a1b2c3d",
  role: "report",
  kind: "webhook",
  fp: slackWebhookFingerprint(URL_OK),
  format: "chat",
  events: null,
  keeper_id: null,
  ...over,
});
const draft = caseNoticeDraft({
  kind: "under_attack",
  ref: "k-3f9a2c1b",
  path: "/c/k-3f9a2c1b",
  severity: "critical",
  since: "2026-09-08T09:05:00.000Z",
  witnessed: true,
  keys: 3,
  minted: 2,
  principals: 2,
  sessions: 1,
  workloads: 0,
  linked: 1,
  jewels: null,
  response: { mode: "defend", state: "preparing" },
  dark_sources: 0,
});

function deps(status: number[] | Error, over: Partial<SlackSendDeps> = {}) {
  const sent: PinnedRequest[] = [];
  const answers = Array.isArray(status) ? [...status] : [];
  const transport = vi.fn((r: PinnedRequest) => {
    sent.push(r);
    if (status instanceof Error) return Promise.reject(status);
    return Promise.resolve({ status: answers.shift() ?? 500 });
  });
  const d: SlackSendDeps = {
    gate: { packs: [], canaries: [] },
    resolve: async () => [{ address: "18.205.93.2", family: 4 }],
    transport,
    sleep: async () => undefined,
    release: "1.0.0",
    newId: () => "d-test",
    ...over,
  };
  return { d, sent, transport };
}

describe("checkSlackWebhookUrl", () => {
  it("admits a Slack incoming-webhook URL and nothing else", () => {
    expect(checkSlackWebhookUrl(URL_OK).ok).toBe(true);
    for (const bad of [
      "http://hooks.slack.com/services/T0ABC123/B0ABC123/abcdefghijklmnopqrstuvwx",
      "https://hooks.slack.com.example.invalid/services/T0ABC123/B0ABC123/abcdefghijklmnopqrstuvwx",
      "https://slack.com/api/chat.postMessage",
      "https://hooks.slack.com:8443/services/T0ABC123/B0ABC123/abcdefghijklmnopqrstuvwx",
      `${URL_OK}?x=1`,
      `${URL_OK}#x`,
      "https://user@hooks.slack.com/services/T0ABC123/B0ABC123/abcdefghijklmnopqrstuvwx",
      "https://hooks.slack.com/workflows/T0ABC123/A0ABCDEF2/123/abc",
    ]) {
      expect(checkSlackWebhookUrl(bad).ok, bad).toBe(false);
    }
  });
});

describe("a Slack Workflow Builder address is told apart from a malformed one", () => {
  it.each([
    "https://hooks.slack.com/workflows/T0ABC123/A0ABCDEF2/123456789012345678/abcdefghijklmnopqrstuvwx",
    "https://hooks.slack.com/triggers/T0ABC123/1234567890123/abcdefghijklmnopqrstuvwxyz012345",
    `https://hooks.slack.com/workflows/T0ABC123/A0ABCDEF2/123456789012345678/${"a".repeat(120)}`,
  ])("names %s a workflow address", (url) => {
    expect(checkSlackWebhookUrl(url)).toEqual({ ok: false, why: "workflow" });
  });

  it("names a workflow address up to the length limit, and refuses a longer one as too long", () => {
    const start = "https://hooks.slack.com/workflows/T0ABC123/A0ABCDEF2/123456789012345678/";
    const at = (length: number) => checkSlackWebhookUrl(start.padEnd(length, "a"));
    for (const length of [161, WEBHOOK_URL_MAX_CHARS])
      expect(at(length), String(length)).toEqual({ ok: false, why: "workflow" });
    expect(at(WEBHOOK_URL_MAX_CHARS + 1)).toEqual({ ok: false, why: "too_long" });
  });

  it("keeps every other refusal as it was", () => {
    for (const [url, why] of [
      ["https://hooks.slack.com/services/T0ABC123", "path"],
      ["https://hooks.slack.com/workflowsX/T0ABC123", "path"],
      ["https://example.com/workflows/T0ABC123", "host"],
      ["http://hooks.slack.com/workflows/T0ABC123", "not_https"],
    ] as const)
      expect(checkSlackWebhookUrl(url), url).toEqual({ ok: false, why });
  });
});

describe("slackTargets: a URL is a target only when the signed set holds its fingerprint", () => {
  it("binds a staged URL to its chat webhook channel", () => {
    expect(slackTargets([channel()], [URL_OK])).toEqual([{ channel_id: "C-0a1b2c3d", url: URL_OK }]);
  });

  it("drops a URL nobody signed for, a json webhook, a notice channel and a URL that fails the rule", () => {
    const other = `https://${SLACK_WEBHOOK_HOST}/services/T0ABC123/B0ABC123/zzzzzzzzzzzzzzzzzzzzzzzz`;
    expect(slackTargets([channel()], [other])).toEqual([]);
    expect(slackTargets([channel({ format: "json" })], [URL_OK])).toEqual([]);
    expect(slackTargets([channel({ kind: "email", format: null })], [URL_OK])).toEqual([]);
    expect(slackTargets(null, [URL_OK])).toEqual([]);
    const bad = "https://evil.example.invalid/hook";
    expect(slackTargets([channel({ fp: slackWebhookFingerprint(bad) })], [bad])).toEqual([]);
  });
});

describe("sendSlackWebhook", () => {
  const target = { channel_id: "C-0a1b2c3d", url: URL_OK };

  it("posts the notice's own words as Slack text, previews off, to the checked address", async () => {
    const { d, sent } = deps([200]);
    const st = await sendSlackWebhook(target, draft, "notice", d);
    expect(st).toMatchObject({ channel_kind: "webhook", outcome: "delivered", attempts: 1, target_id: "C-0a1b2c3d" });
    expect(JSON.stringify(st)).not.toContain("hooks.slack.com");
    const r = sent[0] as PinnedRequest;
    expect(r.hostname).toBe(SLACK_WEBHOOK_HOST);
    expect(r.address).toBe("18.205.93.2");
    const body = JSON.parse(r.body);
    expect(body).toEqual({ text: expect.any(String), unfurl_links: false, unfurl_media: false });
    expect(body.text.split("\n")[0]).toBe(draft.subject);
    expect(body.text).toContain("Read case k-3f9a2c1b on the Cases page of your console.");
    expect(body.text).not.toMatch(/https?:/);
    expect(slackBody(draft)).toBe(r.body);
  });

  it("replaces a text the gate refuses with the withheld text, never silence", async () => {
    const { d, sent } = deps([200]);
    const st = await sendSlackWebhook(
      target,
      { subject: "x", lines: ["see https://example.invalid/now"] },
      "notice",
      d,
    );
    expect(st).toMatchObject({ outcome: "refused", withheld: true, reason: "withheld" });
    expect(JSON.parse((sent[0] as PinnedRequest).body).text).toContain("held back by Warden's safety check");
  });

  it("posts the withheld text exactly once when only one attempt is allowed", async () => {
    const refusedDraft = { subject: "x", lines: ["see https://example.invalid/now"] };
    const once = deps([200], { singleAttempt: true });
    expect(await sendSlackWebhook(target, refusedDraft, "notice", once.d)).toMatchObject({
      outcome: "refused",
      reason: "withheld",
      attempts: 1,
    });
    expect(once.sent).toHaveLength(1);
    // The caller may name what was withheld, and a post that failed is told apart from a text that was refused.
    const own = deps([503], { singleAttempt: true, withheldDraft: () => ({ subject: "own words", lines: ["y"] }) });
    expect(await sendSlackWebhook(target, refusedDraft, "notice", own.d)).toMatchObject({
      outcome: "failed",
      reason: "status",
      withheld: true,
    });
    expect(JSON.parse((own.sent[0] as PinnedRequest).body).text).toBe("own words\ny");
  });

  it("frames the notice and its substitute, and checks the text after the frame", async () => {
    const frame = (d: { subject: string; lines: readonly string[] }) => ({
      ...d,
      lines: [...d.lines, "Install ID: a."],
    });
    const ok = deps([200], { frame });
    await sendSlackWebhook(target, draft, "notice", ok.d);
    expect(
      JSON.parse((ok.sent[0] as PinnedRequest).body)
        .text.split("\n")
        .at(-1),
    ).toBe("Install ID: a.");
    // The link comes from the frame, so only a check after the frame can refuse it.
    const linked = (d: { subject: string; lines: readonly string[] }) => ({
      ...d,
      lines: [...d.lines, d.subject === draft.subject ? "see https://example.invalid/now" : "Install ID: a."],
    });
    const held = deps([200], { frame: linked });
    expect(await sendSlackWebhook(target, draft, "notice", held.d)).toMatchObject({
      outcome: "refused",
      withheld: true,
    });
    const text = JSON.parse((held.sent[0] as PinnedRequest).body).text as string;
    expect(text).toContain("held back by Warden's safety check");
    expect(text.split("\n").at(-1)).toBe("Install ID: a.");
  });

  it("escapes Slack markup so no text can page a room or carry a link, and the gate refuses a mention", async () => {
    const text = JSON.parse(slackBody({ subject: "a <x|y> b", lines: ["x & y"] })).text as string;
    expect(text).toBe("a &lt;x|y&gt; b\nx &amp; y");
    const { d, sent } = deps([200]);
    const st = await sendSlackWebhook(target, { subject: "a <!channel> b", lines: ["x"] }, "notice", d);
    expect(st).toMatchObject({ outcome: "refused", withheld: true });
    expect(JSON.parse((sent[0] as PinnedRequest).body).text).not.toContain("channel>");
  });

  it("refuses an inward address and a URL off the rule without posting", async () => {
    const inward = deps([200], { resolve: async () => [{ address: "10.0.0.5", family: 4 }] });
    expect(await sendSlackWebhook(target, draft, "notice", inward.d)).toMatchObject({
      outcome: "refused",
      reason: "address",
    });
    const off = deps([200]);
    expect(
      await sendSlackWebhook({ ...target, url: "https://slack.com/api/chat.postMessage" }, draft, "notice", off.d),
    ).toMatchObject({ outcome: "refused", reason: "url" });
    expect(inward.sent.length + off.sent.length).toBe(0);
  });

  it("retries a 5xx and a network error three times, and stops at a 4xx or a redirect", async () => {
    expect(await sendSlackWebhook(target, draft, "notice", deps([503, 502, 200]).d)).toMatchObject({
      outcome: "delivered",
      attempts: 3,
    });
    expect(await sendSlackWebhook(target, draft, "notice", deps(new Error("reset")).d)).toMatchObject({
      outcome: "failed",
      reason: "network",
      attempts: 3,
    });
    const gone = deps([404]);
    expect(await sendSlackWebhook(target, draft, "notice", gone.d)).toMatchObject({ outcome: "failed", attempts: 1 });
    expect(await sendSlackWebhook(target, draft, "notice", deps([302]).d)).toMatchObject({ reason: "redirect" });
  });

  // Slack is optional and never holds the post step past its share of the wall.
  it("starts no attempt and waits no retry past the deadline", async () => {
    let t = 0;
    const slow = deps([503, 503, 503], {
      now: () => t,
      deadline: 5_000,
      sleep: (ms) => {
        t += ms;
        return Promise.resolve();
      },
    });
    // First attempt at 0, a 2 s wait to 2 000, a second attempt; the 8 s wait would cross 5 000, so it stops.
    expect(await sendSlackWebhook(target, draft, "notice", slow.d)).toMatchObject({ outcome: "failed", attempts: 2 });
    expect(slow.sent).toHaveLength(2);
    expect(slow.sent.every((r) => r.timeoutMs <= 5_000)).toBe(true);
    const late = deps([200], { now: () => 9_000, deadline: 5_000 });
    expect(await sendSlackWebhook(target, draft, "notice", late.d)).toMatchObject({ outcome: "skipped", attempts: 0 });
    expect(late.sent).toHaveLength(0);
  });

  it("waits for no answer and starts no retry once its signal aborts", async () => {
    const during = new AbortController();
    const hangs = vi.fn((r: PinnedRequest) => {
      expect(r.signal).toBe(during.signal);
      setTimeout(() => during.abort(), 10);
      return new Promise<never>(() => undefined);
    });
    const target = { channel_id: "C-0a1b2c3d", url: URL_OK };
    const first = deps([], { transport: hangs, signal: during.signal });
    expect(await sendSlackWebhook(target, draft, "notice", first.d)).toMatchObject({ outcome: "failed", attempts: 1 });
    expect(hangs).toHaveBeenCalledTimes(1);

    const waiting = new AbortController();
    const sleep = () => {
      waiting.abort();
      return new Promise<never>(() => undefined);
    };
    const retry = deps([503, 200], { sleep, signal: waiting.signal });
    expect(await sendSlackWebhook(target, draft, "notice", retry.d)).toMatchObject({ outcome: "failed", attempts: 1 });
    expect(retry.sent).toHaveLength(1);
  });

  it("bounds a flood of notices to one deadline, posting targets concurrently", async () => {
    let t = 0;
    let inFlight = 0;
    let peak = 0;
    const d: SlackSendDeps = {
      ...deps([]).d,
      now: () => t,
      deadline: SLACK_NOTICE_BUDGET_MS,
      sleep: (ms) => {
        t += ms;
        return Promise.resolve();
      },
      transport: async () => {
        inFlight += 1;
        peak = Math.max(peak, inFlight);
        await new Promise((r) => setTimeout(r, 1));
        t += 1_000;
        inFlight -= 1;
        return { status: 200 };
      },
    };
    const drafts = Array.from({ length: 12 }, () => draft);
    const st = await sendSlackNotices([target], drafts, d);
    expect(st).toHaveLength(12);
    expect(peak).toBeLessThanOrEqual(SLACK_CONCURRENCY);
    expect(peak).toBeGreaterThan(1);
    expect(t).toBeLessThanOrEqual(SLACK_NOTICE_BUDGET_MS + 1_000 * SLACK_CONCURRENCY);
    expect(st.some((s) => s.outcome === "skipped")).toBe(true);
  });

  it("sends every notice to every target", async () => {
    const { d, sent } = deps([200, 200, 200, 200]);
    const st = await sendSlackNotices([target, { ...target, channel_id: "C-11111111" }], [draft, draft], d);
    expect(st.map((s) => s.outcome)).toEqual(["delivered", "delivered", "delivered", "delivered"]);
    expect(sent).toHaveLength(4);
  });
});

describe("the Slack bot app path is gone", () => {
  it("leaves no bot transport, no token reader and no connect tool", () => {
    // By module name, so this test names no deleted path (tools/dead-path-readers.test.ts).
    const modules = (dir: string): string[] =>
      readdirSync(new URL(`../../${dir}/`, import.meta.url)).map((n) => n.replace(/\.ts$/, ""));
    expect(modules("src/notify")).not.toContain("slack");
    expect(modules("src/sink")).not.toContain("slack");
    expect(modules("tools")).not.toContain("connect-slack");
    const pkg = readFileSync(new URL("../../package.json", import.meta.url), "utf8");
    expect(pkg).not.toContain("connect:slack");
  });
});
