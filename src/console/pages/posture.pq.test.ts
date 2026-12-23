import { expect, it } from "vitest";
import { readinessCopyViolations, renderStoredReadinessText } from "../../rules/posture/readiness.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { LiveSnapshot } from "../model/cases.js";
import { PQ_WORDS } from "../words/posture.js";
import { pqReadinessPanel } from "./posture.js";

const HASH = "a".repeat(32);
const report = {
  items: [
    {
      rule: "pq-key",
      resource: HASH,
      status: "observed" as const,
      algorithm: "RSA_2048",
      remedy: "Test a post-quantum signing key and migrate verifiers before changing signers.",
    },
    {
      rule: "pq-http",
      resource: "b".repeat(32),
      status: "provider-fixed" as const,
      algorithm: "TLS_1_2",
      remedy: "None yet. The provider sets this policy.",
      detail: "Expires 2030-01-01",
    },
  ],
  overflow: [
    {
      rule: "pq-domain",
      resource: "c".repeat(32),
      status: "unavailable" as const,
      algorithm: "unknown",
      remedy: "Complete the custom domain inventory.",
    },
  ],
  unread: [{ surface: "CloudFront", text: "Scheduled Watch does not collect viewer TLS policies." }],
  total: 3,
  more: 1,
};

it("counts one readiness item and multiple items", () => {
  for (const [total, label] of [
    [1, "1 item"],
    [2, "2 items"],
  ] as const) {
    const html = pqReadinessPanel({
      pq_readiness: { ...report, items: report.items.slice(0, total), total, more: 0, overflow: [] },
    });
    expect(html).toContain(`${label} · 1 observed`);
  }
});

it("draws the full readiness table, not only a count", () => {
  const html = pqReadinessPanel({ pq_readiness: report });
  expect(html).toContain("Post-quantum readiness");
  expect(html).toContain(HASH);
  expect(html).toContain("RSA_2048");
  expect(html).toContain("migrate verifiers");
  expect(html).toContain("None yet");
  expect(html).toContain("provider-fixed");
  expect(html).toContain("Expires 2030-01-01");
  expect(html).toContain("CloudFront");
  expect(html).toContain("1 more item is in the full readiness report");
  expect(html).toContain('href="/posture/readiness.txt"');
  expect(html).not.toContain("run bundle");
  expect(html).toContain("3 items");
});

it("serves every saved row at the text route and keeps the console headers", async () => {
  const scenario = new DemoScenario("quiet", { wall: () => Date.parse("2026-10-19T14:00:00Z") });
  const snap = structuredClone(await scenario.snapshot());
  snap.pq_readiness = report;
  const h = await consoleHarness();
  h.deps.live = { snapshot: () => Promise.resolve(snap), version: () => Promise.resolve(snap.version) };
  const res = await h.get(VIEWER, "/posture/readiness.txt");
  expect(res.status).toBe(200);
  expect(res.headers["content-type"]).toContain("text/plain");
  expect(res.headers["x-content-type-options"]).toBe("nosniff");
  expect(res.body).toBe(renderStoredReadinessText(report));
  expect(res.body).toContain("c".repeat(32));
  expect(res.body).toContain("Items 3");
});

it("shows pending and failed publication, and the scan a retained report came from", () => {
  const pending = pqReadinessPanel({
    pq_readiness: { items: [], unread: [], total: 0, more: 0, report_state: "pending" },
  });
  expect(pending).toContain("has not landed");
  const failed = pqReadinessPanel({
    pq_readiness: { items: [], unread: [], total: 0, more: 0, report_state: "failed" },
  });
  expect(failed).toContain("saving it failed");
  const retained = pqReadinessPanel({
    pq_readiness: { ...report, source_version: "01run", source_at: "2026-10-19T14:00:00.000Z" },
  });
  expect(retained).toContain("From the full scan of");
  expect(retained).toContain("recorded no new readiness report");
});

it("draws nothing before a run records the report, and says so when it recorded none", () => {
  expect(pqReadinessPanel({})).toBe("");
  expect(pqReadinessPanel({ pq_readiness: { items: [], unread: [], total: 0, more: 0 } })).toContain(
    "no post-quantum readiness items",
  );
});

it("folds empty coverage and retains the report without a wall of zero counts", () => {
  const html = pqReadinessPanel({ pq_readiness: { total: 0, more: 0, items: [], unread: report.unread } });
  expect(html).toMatch(
    /<details class="fold"><summary>Post-quantum readiness[^<]*<\/summary>[\s\S]*CloudFront[\s\S]*<\/details>/,
  );
  expect(html).not.toContain("0 observed");
  expect(html).toContain('href="/posture/readiness.txt"');
});

it("renders the persisted full-report counts, never the sliced preview's counts", () => {
  const html = pqReadinessPanel({
    pq_readiness: {
      items: report.items,
      unread: [],
      total: 1001,
      more: 999,
      counts: { observed: 1000, providerFixed: 0, offline: 0, unavailable: 1, notCollected: 0 },
    },
  });
  expect(html).toContain("1001 items · 1000 observed");
  expect(html).toContain("1 unavailable");
  expect(html).not.toContain("0 unavailable");
});

it("shows an explicit gap when the stored report could not be read back whole", () => {
  const html = pqReadinessPanel({
    pq_readiness: { items: [], unread: [], total: 0, more: 0, report_unread: true },
  });
  expect(html).toContain("could not be read back whole");
  expect(html).not.toContain("0 unavailable");
  expect(html).not.toContain("no post-quantum readiness items");
});

it("keeps every console readiness word inside the copy guard", () => {
  const prose = [
    PQ_WORDS.head,
    PQ_WORDS.lede,
    PQ_WORDS.resource,
    PQ_WORDS.setting,
    PQ_WORDS.status,
    PQ_WORDS.remedy,
    PQ_WORDS.caption,
    PQ_WORDS.unreadHead,
    PQ_WORDS.empty,
    PQ_WORDS.unreadReport,
    PQ_WORDS.pendingReport,
    PQ_WORDS.failedReport,
    PQ_WORDS.noReport,
    PQ_WORDS.fullReport,
    PQ_WORDS.fromScan("14:00 UTC"),
    PQ_WORDS.moreSaved(1),
    PQ_WORDS.moreSaved(2),
    PQ_WORDS.savedLine(10000, 10001, 1),
    PQ_WORDS.savedLine(9999, 10001, 2),
    PQ_WORDS.counts(3, 1, 1, 0, 1, 0),
    ...Object.values(PQ_WORDS.statusWords),
  ];
  expect(readinessCopyViolations(prose)).toEqual([]);
  expect(readinessCopyViolations([`${PQ_WORDS.counts(3, 1, 1, 0, 1, 0)} Complete before 2035`])).not.toEqual([]);
});

it("escapes report values and the snapshot schema accepts the recorded shape", () => {
  const html = pqReadinessPanel({
    pq_readiness: {
      ...report,
      items: [
        {
          rule: "pq-key",
          resource: HASH,
          status: "observed",
          algorithm: "RSA_2048",
          remedy: "<script>alert(1)</script>",
        },
      ],
    },
  });
  expect(html).not.toContain("<script>alert(1)</script>");
  expect(LiveSnapshot.shape.pq_readiness.safeParse(report).success).toBe(true);
  expect(LiveSnapshot.shape.pq_readiness.safeParse({ ...report, total: -1 }).success).toBe(false);
});
