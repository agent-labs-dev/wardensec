import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { pqReadinessPanel } from "../console/pages/posture.js";
import type { ReadinessItem } from "../rules/posture/readiness.js";
import type { RunArtifacts } from "./lifecycle.js";
import { buildLiveSnapshot, type LiveSnapshotInput } from "./live-snapshot.js";
import {
  fullPqReadinessItems,
  omittedPqReadinessItems,
  PQ_READINESS_ITEMS_MAX,
  PQ_READINESS_OVERFLOW_MAX,
  pqReadinessReportText,
  recordedPqReadiness,
  recordPqReadiness,
} from "./pq-readiness-record.js";

const item = (i: number): ReadinessItem => ({
  rule: "pq-key",
  resource: i.toString(16).padStart(32, "0"),
  status: "observed",
  algorithm: "RSA_2048",
  remedy: "Test a post-quantum signing key.",
});

const artifacts = () => ({ extra: new Map<string, unknown>() }) as unknown as RunArtifacts;

it("records the full report for the snapshot and reads it back", () => {
  const a = artifacts();
  expect(recordedPqReadiness(a)).toBeUndefined();
  const view = recordPqReadiness(a, [item(1), item(2)]);
  expect(view.total).toBe(2);
  expect(view.more).toBe(0);
  expect(view.items).toHaveLength(2);
  expect(view.unread.map((u) => u.surface)).toContain("CloudFront");
  expect(recordedPqReadiness(a)).toBe(view);
});

it("threads the recorded report through the live snapshot to the console panel", () => {
  const a = artifacts();
  const view = recordPqReadiness(a, [item(7)]);
  const input: LiveSnapshotInput = {
    run_id: "01JBQ0000000000000000000RN" as never,
    at: "2026-11-12T15:48:00.000Z" as never,
    cases: { cases: [], notices: [] } as never,
    store: { events: new Map(), evidence: new Map(), findings: new Map(), coverage: { receipts: [] } } as never,
    handles: { expand: () => undefined },
    fold: null,
    plans: new Map(),
    agents: {
      on: false,
      models: [],
      day_usd: 5,
      attack_reserve_usd: 5,
      spent_today_usd: 0,
      logging: "unknown",
    } as never,
    pqReadiness: recordedPqReadiness(a),
  };
  const read = buildLiveSnapshot(input);
  if (!read.ok) throw new Error(`refused at ${read.path}`);
  expect(read.value.pq_readiness).toEqual(view);
  expect(pqReadinessPanel(read.value)).toContain("RSA_2048");
  // The rules step is what records the report; its one call site is held here because the step's own harness is the
  // recorded-scan suite.
  expect(readFileSync(new URL("./analyse.ts", import.meta.url), "utf8")).toContain(
    "recordPqReadiness(a, detection.readiness)",
  );
});

it("caps the snapshot rows and counts the rest instead of dropping them silently", () => {
  const a = artifacts();
  const many = Array.from({ length: PQ_READINESS_ITEMS_MAX + 5 }, (_, i) => item(i + 1));
  const view = recordPqReadiness(a, many);
  expect(view.items).toHaveLength(PQ_READINESS_ITEMS_MAX);
  expect(view.total).toBe(PQ_READINESS_ITEMS_MAX + 5);
  expect(view.more).toBe(5);
});

it("counts a gap past the cap before slicing and keeps every row retrievable", () => {
  const a = artifacts();
  const gap: ReadinessItem = {
    rule: "pq-domain",
    resource: (1001).toString(16).padStart(32, "0"),
    status: "unavailable",
    algorithm: "unknown",
    remedy: "Complete the custom domain inventory before assessing the TLS policy of the names clients use.",
  };
  const offline: ReadinessItem = { ...item(1002), status: "offline" };
  const view = recordPqReadiness(a, [
    ...Array.from({ length: PQ_READINESS_ITEMS_MAX }, (_, i) => item(i + 1)),
    gap,
    offline,
  ]);
  expect(view.items).toHaveLength(PQ_READINESS_ITEMS_MAX);
  expect(view.counts).toEqual({
    observed: PQ_READINESS_ITEMS_MAX,
    providerFixed: 0,
    offline: 1,
    unavailable: 1,
    notCollected: 0,
  });
  const html = pqReadinessPanel({ pq_readiness: view });
  expect(html).toContain("1 unavailable");
  expect(html).toContain("1 offline evidence");
  expect(html).not.toContain("0 unavailable");
  expect(fullPqReadinessItems(view)).toHaveLength(PQ_READINESS_ITEMS_MAX + 2);
  const text = pqReadinessReportText(view);
  expect(text).toContain(gap.resource);
  expect(text).toContain("unavailable 1");
});

it("holds every one of 1001 rows for retrieval, including the unavailable row past the preview", () => {
  const a = artifacts();
  const gap: ReadinessItem = {
    rule: "pq-domain",
    resource: (1001).toString(16).padStart(32, "0"),
    status: "unavailable",
    algorithm: "unknown",
    remedy: "Complete the custom domain inventory before assessing the TLS policy of the names clients use.",
  };
  const view = recordPqReadiness(a, [...Array.from({ length: 1000 }, (_, i) => item(i + 1)), gap]);
  expect(fullPqReadinessItems(view)).toHaveLength(1001);
  expect(omittedPqReadinessItems(view)).toBe(0);
  const text = pqReadinessReportText(view);
  expect(text).toContain(gap.resource);
  expect(text).toContain("Items 1001");
  expect(text).toContain("unavailable 1");
  expect(text).not.toContain("past the saved limit");
  const html = pqReadinessPanel({ pq_readiness: view });
  expect(html).toContain("1 more item is in the full readiness report");
  expect(html).toContain('href="/posture/readiness.txt"');
  expect(html).not.toContain("run bundle");
});

it("counts a past-cap gap in the summary and names the exact saved and omitted counts at 10001 rows", () => {
  const a = artifacts();
  const gap: ReadinessItem = {
    rule: "pq-domain",
    resource: (10001).toString(16).padStart(32, "0"),
    status: "unavailable",
    algorithm: "unknown",
    remedy: "Complete the custom domain inventory before assessing the TLS policy of the names clients use.",
  };
  const view = recordPqReadiness(a, [...Array.from({ length: 10000 }, (_, i) => item(i + 1)), gap]);
  const savedMax = PQ_READINESS_ITEMS_MAX + PQ_READINESS_OVERFLOW_MAX;
  expect(view.total).toBe(10001);
  expect(view.counts?.unavailable).toBe(1);
  expect(fullPqReadinessItems(view)).toHaveLength(savedMax);
  expect(omittedPqReadinessItems(view)).toBe(1);
  const text = pqReadinessReportText(view);
  expect(text).toContain("Items 10001");
  expect(text).toContain("unavailable 1");
  expect(text).toContain(
    `Saved rows ${savedMax} of 10001. 1 row past the saved limit is counted above but not listed here.`,
  );
  expect(text).not.toContain(gap.resource);
  expect(text).not.toContain("run bundle");
  const html = pqReadinessPanel({ pq_readiness: view });
  expect(html).toContain("1 unavailable");
  expect(html).toContain(
    `holds ${savedMax} of 10001 items. 1 item past the saved limit is counted above but not listed.`,
  );
  expect(html).not.toContain("9001 more");
  expect(html).not.toContain("run bundle");
});
