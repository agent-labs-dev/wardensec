import { describe, expect, it } from "vitest";
import { type CallToPlanRecord, serialiseCallToPlan } from "../../lane/latency.js";
import { type LaneReceipt, ReceiptTally, serialiseReceipt } from "../../lane/receipt.js";
import { consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { LANE_NONE_WORDS, LANE_STALE_MS, type LaneHealthRead, laneBlock } from "./health.js";

// the Health lane block. It draws what the lane wrote in the last hour, from its own write-once receipts and
// call-to-plan records, each re-parsed by the lane's strict readers; the segments are AWS's times only, a missing mark
// is "no data", and nothing a record carries becomes markup.

const NOW = Date.parse("2026-10-22T12:00:00Z");
const MIN = 60_000;

function receipt(endedAgoMs: number, over: Partial<{ received: number; persisted: number; hit: string }> = {}) {
  const start = NOW - endedAgoMs - 270_000;
  const t = new ReceiptTally(
    `${new Date(start).toISOString().slice(0, 19).replace(/[-:]/g, "")}Z-${(endedAgoMs & 0xffffff).toString(16).padStart(8, "0")}`,
    start,
  );
  t.received(over.received ?? 10, 3_000);
  for (let i = 0; i < (over.persisted ?? 9); i++) t.accepted("111122223333", "us-east-1", "2026-10-22T11:00:00Z");
  t.persisted(over.persisted ?? 9);
  t.rejected(1);
  t.deleted(10);
  if (over.hit !== undefined) t.hit(over.hit);
  t.handedOff({ casesSeeded: 1, plansRequested: 1, budgetStops: 0 });
  return t.finish(NOW - endedAgoMs, { receive: 0, persist: 1, delete: 0, fetch: 0 });
}

const text = (r: LaneReceipt): string => serialiseReceipt(r);

function rec(callAgoS: number, sentAgoS: number | null): CallToPlanRecord {
  return {
    v: 1,
    case_id: "a".repeat(64),
    cycle_id: "20261022T115500Z-0000beef",
    event: {
      account: "111122223333",
      event_id: "00000000-0000-4000-8000-000000000001",
      event_time: new Date(NOW - callAgoS * 1000).toISOString().replace(/\.\d{3}Z$/, "Z"),
    },
    sent_ms: sentAgoS === null ? null : NOW - sentAgoS * 1000,
    events_key: null,
    request_key: "wardensec/wardensec/proposals/defend/2026102211/01JAAAAAAAAAAAAAAAAAAAAAAA.json",
  };
}

function read(over: Partial<LaneHealthRead> = {}): LaneHealthRead {
  return {
    now_ms: NOW,
    receipts: [text(receipt(2 * MIN, { hit: "LR-03" })), text(receipt(7 * MIN)), text(receipt(90 * MIN))],
    latency: [
      // Called 100 s before now, queued 40 s later, request written at now: delivery 40 s, Warden 60 s, total 100 s.
      { text: serialiseCallToPlan(rec(100, 60)), request_written_ms: NOW },
      { text: serialiseCallToPlan(rec(30, 25)), request_written_ms: NOW - 20_000 },
    ],
    ...over,
  };
}

const rowOf = (html: string, label: string): string => {
  const i = html.indexOf(`<th scope="row">${label}</th>`);
  return i < 0 ? "" : html.slice(i, html.indexOf("</tr>", i));
};

describe("the Health live-event reader block", () => {
  it("says no data without a read, or without a receipt that parses", () => {
    expect(laneBlock(null)).toContain("no data");
    const invalid = laneBlock(read({ receipts: ["{}", "not json"] }));
    expect(invalid).toContain("no data");
    expect(invalid).toContain("2 reader receipts refused");
    expect(invalid).toContain("failed validation");
    expect(invalid).not.toContain("Not yet");
  });

  it("counts the last hour and links its recorded hits by rule", () => {
    const html = laneBlock(read());
    expect(html).toContain('id="lane"');
    expect(rowOf(html, "Cycles")).toContain("<td>2</td>");
    expect(rowOf(html, "Received")).toContain("<td>20</td>");
    expect(rowOf(html, "Kept")).toContain("<td>18</td>");
    expect(rowOf(html, "Rejected")).toContain("<td>2</td>");
    expect(rowOf(html, "Rule hits")).toContain("<td>1</td>");
    expect(html).toContain("A hit is one recorded match by a live rule.");
    expect(html).toMatch(/<a href="\/rules\/LR-[0-9]{2}">LR-[0-9]{2}<\/a> 1/);
    expect(rowOf(html, "Plan requests")).toContain("<td>2</td>");
    expect(rowOf(html, "Faults")).toContain("2 write");
    expect(html).toContain("Its oldest message waited 3 s.");
    expect(html).not.toContain("stalled");
  });

  it("says an hour with no case and no plan in one sentence each, never a table of no data", () => {
    const html = laneBlock(read({ latency: [] }), { kind: "ok", now_ms: NOW, records: [], refused: 0 });
    expect(html).toContain(LANE_NONE_WORDS.latency);
    expect(html).toContain(LANE_NONE_WORDS.contain);
    expect(html).not.toContain('class="lane-latency"');
    expect(html).not.toContain('class="lane-contain"');
    expect(html).not.toContain("no data");
    // With a case in the hour, the table is drawn as before.
    expect(laneBlock(read())).toContain('class="lane-latency"');
  });

  it("says the live-event reader has stalled when its newest cycle ended 15 minutes ago or more", () => {
    const html = laneBlock(read({ receipts: [text(receipt(LANE_STALE_MS + MIN))] }));
    expect(html).toContain('class="warn"');
    expect(html).toContain("16 minutes ago: the live-event reader has stalled");
  });

  it("reports measured lag while cycles finish", () => {
    const html = laneBlock(read({ receipts: [text({ ...receipt(2 * MIN), oldest_age_s: 929 })] }));
    expect(html).toContain('class="warn"');
    expect(html).toContain("Its oldest message waited 929 s.");
    expect(html).toContain("The last measured delay was 15 minutes.");
    expect(html).toContain("Catching up. Waiting for the next reader report.");
    expect(html).not.toContain("stalled");
  });

  it("draws each call-to-plan segment from AWS's times, against the live-event reader's own budget", () => {
    const html = laneBlock(read());
    const seg = (s: string): string =>
      html.slice(html.indexOf(`data-segment="${s}"`), html.indexOf("</tr>", html.indexOf(`data-segment="${s}"`)));
    // Delivery: 40 s and 5 s. Warden's share: 60 s and 5 s. Call to request: 100 s and 10 s.
    expect(seg("aws_delivery")).toContain("p50 5.0 s");
    expect(seg("queue_to_request")).toContain("p95 60.0 s against 7 s and 50 s: over budget");
    expect(seg("call_to_request")).toContain("2 cases");
  });

  it("shows a segment whose mark is absent as no data, never a guess", () => {
    const html = laneBlock(read({ latency: [{ text: serialiseCallToPlan(rec(100, null)), request_written_ms: NOW }] }));
    const at = html.indexOf('data-segment="aws_delivery"');
    expect(html.slice(at, html.indexOf("</tr>", at))).toContain("no data");
    const total = html.indexOf('data-segment="call_to_request"');
    expect(html.slice(total, html.indexOf("</tr>", total))).toContain("p50 100.0 s");
  });

  it("draws nothing a hostile record carries, and counts what did not parse", () => {
    const hostile = text(receipt(2 * MIN)).replace('"received":10', '"received":"<script>x</script>"');
    const html = laneBlock(
      read({
        receipts: [hostile, text(receipt(3 * MIN))],
        latency: [{ text: '{"v":1,"case_id":"<img src=x>"}', request_written_ms: NOW }],
      }),
    );
    expect(html).not.toContain("<script>");
    expect(html).not.toContain("<img");
    expect(html).toContain("1 receipt did not parse and is not drawn.");
  });

  it("is served in Install's Health section from deps.laneHealth, and says no data when the read throws", async () => {
    const h = await consoleHarness();
    h.deps.laneHealth = async () => read();
    const res = await h.get(VIEWER, "/install");
    expect(res.status).toBe(200);
    expect(res.body).toContain('id="lane"');
    expect(res.body).toContain("Live-event reader, last hour");
    const h2 = await consoleHarness();
    h2.deps.laneHealth = () => Promise.reject(new Error("bucket gone"));
    const res2 = await h2.get(VIEWER, "/install");
    expect(res2.body).toContain('id="lane"');
    expect(res2.body).not.toContain("Plan requests");
  });

  it("shows restart count, last exit reason, warning banner, and non-none faults when the lane is restarting", () => {
    const clean = receipt(2 * MIN);
    const cleanZeroFaults = { ...clean, faults: { receive: 0, persist: 0, delete: 0, fetch: 0 } };
    const html = laneBlock(
      read({
        receipts: [text(cleanZeroFaults)],
        restarts: {
          count: 4,
          windowMinutes: 15,
          lastExitReason: "memory_ceiling <script>",
          logGroup: "/wardensec/ecs/lane",
        },
      }),
    );
    expect(html).toContain('class="warn"');
    expect(html).toContain("Live-event reader is restarting:");
    expect(html).toContain("4 in last 15 min");
    expect(html).toContain("memory_ceiling &lt;script&gt;");
    expect(html).not.toContain("<script>");
    expect(html).toContain("/wardensec/ecs/lane");
    expect(rowOf(html, "Restarts")).toContain("4 in last 15 min");
    expect(rowOf(html, "Faults")).not.toContain("<td>none</td>");
    expect(rowOf(html, "Faults")).toContain("4 restarts");
  });
});

describe("Install and Rules count a live rule's hits from the one lane read", () => {
  it("shows the newest measured delay even when the cycle persisted no events", async () => {
    const h = await consoleHarness();
    h.clock.now = new Date(NOW);
    const idle = { ...receipt(MIN, { persisted: 0 }), oldest_age_s: 672 };
    h.deps.laneHealth = async () => read({ receipts: [text(receipt(4 * MIN)), text(idle)] });
    const rule = await h.get(VIEWER, "/rules/LR-03");
    expect(rule.status).toBe(200);
    expect(rule.body).toContain("UTC waited 672 s.");
  });

  it("shows the same hour's count on both pages, and both move when the read changes", async () => {
    const h = await consoleHarness();
    const both = async (receipts: readonly string[]) => {
      h.deps.laneHealth = async () => read({ receipts: [...receipts] });
      const install = (await h.get(VIEWER, "/install")).body;
      const rule = (await h.get(VIEWER, "/rules/LR-03")).body;
      return { install, rule };
    };
    const one = await both(read().receipts);
    const said = (n: number) => `${n} ${n === 1 ? "hit" : "hits"} in the hour to 22 Oct 2026, 12:00:00 UTC.`;
    expect(one.install).toContain(said(1));
    expect(one.rule).toContain(said(1));
    const two = await both([...read().receipts, text(receipt(12 * MIN, { hit: "LR-03" }))]);
    expect(two.install).toContain(said(2));
    expect(two.rule).toContain(said(2));
    expect(two.rule).not.toContain(said(1));
  });
});

it("reports unread cycles without judging the reader from an old receipt", () => {
  const top = text(receipt(LANE_STALE_MS + MIN));
  for (const receipts of [[top], []]) {
    const html = laneBlock(
      read({
        receipts,
        latency: [],
        receiptsIncomplete: true,
        latencyIncomplete: true,
        warnings: ["Receipt page 2 could not be read.", "Latency page 1 could not be read."],
      }),
    );
    expect(html).toContain("Receipt page 2 could not be read.");
    expect(html).not.toContain("The newest cycle");
    expect(html).not.toContain("has stalled");
    expect(html).not.toContain(LANE_NONE_WORDS.latency);
  }
});
