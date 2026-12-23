import { describe, expect, it } from "vitest";
import { ACCOUNT, CLUSTER, REGION, RUN_ID, T0, T1 } from "../model/__fixtures__/samples.js";
import { keyedHasher } from "../normalise/__fixtures__/ctx.js";
import { CELL_STATUSES } from "../rules/coverage/cells.js";
import { planReads } from "./budget.js";
import { knowledgeStates } from "./knowledge.js";
import {
  buildReceipts,
  RECEIPT_SOURCES,
  RECEIPT_STATES,
  type ReceiptInput,
  receiptsBytes,
  receiptsKey,
  tally,
  VulnReceipts,
  vulnCells,
  writeReceipts,
} from "./receipts.js";

// Vulns/<run_id>/receipts.json, per source and scope, per ecosystem, and the vuln.* coverage cells in status classes.

const keyed = keyedHasher();
const WATERMARK = { feed_seq: null, head_sha256: null, delegation_serial: null, baseline_release: null };

const entry = (over: Partial<ReceiptInput> = {}): ReceiptInput => ({
  source: "ssm",
  scope: { account: ACCOUNT, region: REGION },
  state: "read",
  read_complete: true,
  resources_seen: 3,
  resources_with_list: { deb: 2 },
  gaps: [],
  ...over,
});

describe("receipts.json", () => {
  it("lives at vulns/<run_id>/receipts.json and refuses a run id that is not a ULID", () => {
    expect(receiptsKey(RUN_ID)).toBe(`vulns/${RUN_ID}/receipts.json`);
    expect(() => receiptsKey("../../etc" as never)).toThrow();
  });

  it("closes sources and states", () => {
    expect(RECEIPT_STATES).toEqual(["read", "not_enabled", "denied", "partial", "budget", "unread"]);
    expect(RECEIPT_SOURCES).toContain("inspector");
    expect(RECEIPT_SOURCES).toContain("ssm");
    expect(RECEIPT_SOURCES).toContain("sbom");
  });

  it("validates against its schema and carries the knowledge watermark", () => {
    const doc = buildReceipts({ run_id: RUN_ID, entries: [entry()], watermark: WATERMARK, keyed });
    expect(VulnReceipts.parse(doc)).toEqual(doc);
    expect(doc.watermark).toEqual(WATERMARK);
    expect(doc.receipts[0]).toMatchObject({
      source: "ssm",
      state: "read",
      read_complete: true,
      resources_with_list: { deb: 2 },
    });
  });

  it("is deterministic: one byte string for any entry order", () => {
    const es = [
      entry({ source: "inspector", resources_with_list: {} }),
      entry(),
      entry({ scope: { account: ACCOUNT, cluster: CLUSTER }, source: "images", resources_with_list: {} }),
      entry({ scope: { account: ACCOUNT, region: "eu-west-1" } }),
    ];
    const a = receiptsBytes(buildReceipts({ run_id: RUN_ID, entries: es, watermark: WATERMARK, keyed }));
    const b = receiptsBytes(buildReceipts({ run_id: RUN_ID, entries: [...es].reverse(), watermark: WATERMARK, keyed }));
    expect(a).toBe(b);
  });

  it("refuses two entries for one source and scope", () => {
    expect(() => buildReceipts({ run_id: RUN_ID, entries: [entry(), entry()], watermark: WATERMARK, keyed })).toThrow();
  });

  it("writes once under its key", async () => {
    const puts: [string, string][] = [];
    const doc = buildReceipts({ run_id: RUN_ID, entries: [entry()], watermark: WATERMARK, keyed });
    await writeReceipts((k, body) => {
      puts.push([k, body]);
      return Promise.resolve();
    }, doc);
    expect(puts).toEqual([[`vulns/${RUN_ID}/receipts.json`, receiptsBytes(doc)]]);
  });
});

describe("bounds produce partial", () => {
  it("a run over its bound is partial with counts, and its outliers are named by keyed hash", () => {
    const plan = planReads(
      [
        { resource: "i-a", reported: 30_000, family: "f" },
        { resource: "i-b", reported: 100, family: "f" },
        { resource: "i-c", reported: 120, family: "f" },
      ],
      { runMax: 10_000 },
    );
    const doc = buildReceipts({
      run_id: RUN_ID,
      entries: [entry({ rows: { admitted: plan.rows_admitted, excess: plan.rows_excess }, outliers: plan.outliers })],
      watermark: WATERMARK,
      keyed,
    });
    const r = doc.receipts[0];
    if (r === undefined) throw new Error("no receipt");
    expect(r.state).toBe("partial");
    expect(r.read_complete).toBe(false);
    expect(r.rows).toEqual({ admitted: 10_000, excess: 20_220 });
    expect(r.outliers).toEqual([keyed("i-a")]);
    expect(JSON.stringify(doc)).not.toContain("i-a");
  });
});

describe("tally", () => {
  it("counts resources with a list per ecosystem from authority only, and gaps by closed reason", () => {
    const ks = knowledgeStates([
      {
        resource: "i-a",
        kind: "instance",
        region_read: true,
        ssm: { read: "complete", ecosystem: "deb", captured_at: T0 },
      },
      {
        resource: "i-b",
        kind: "instance",
        region_read: true,
        ssm: { read: "complete", ecosystem: "rpm", windows: false, captured_at: T0 },
      },
      { resource: "i-c", kind: "instance", region_read: true, ssm: { read: "unmanaged" } },
      { resource: "i-d", kind: "instance", region_read: true, ssm: { read: "unmanaged" } },
      {
        resource: "img",
        kind: "image",
        region_read: true,
        scanners: [{ source: "ecr_basic", read: "complete", status: "ACTIVE", last_scanned_at: T1 }],
      },
    ]);
    const t = tally(ks);
    expect(t.resources_seen).toBe(5);
    expect(t.resources_with_list).toEqual({ deb: 1, rpm: 1 });
    expect(t.gaps).toEqual([{ reason: "ssm_unmanaged", count: 2 }]);
    expect(t.oldest_scan).toBe(T0);
  });
});

describe("vuln.* coverage cells", () => {
  it("maps each receipt state to one observability status class", () => {
    const states = [
      ["read", true, "OK"],
      ["read", false, "PARTIAL"],
      ["partial", false, "PARTIAL"],
      ["budget", false, "CAPPED"],
      ["denied", false, "DENIED"],
      ["not_enabled", false, "SKIPPED"],
      ["unread", false, "MISSING"],
    ] as const;
    for (const [state, complete, status] of states) {
      const doc = buildReceipts({
        run_id: RUN_ID,
        entries: [entry({ source: "inspector", state, read_complete: complete })],
        watermark: WATERMARK,
        keyed,
      });
      const cells = vulnCells(doc);
      expect(cells).toEqual([{ cell: "vuln.inspector", account: ACCOUNT, region: REGION, status }]);
      expect(CELL_STATUSES).toContain(cells[0]?.status);
    }
  });

  it("keeps a cluster scope as a cluster", () => {
    const doc = buildReceipts({
      run_id: RUN_ID,
      entries: [entry({ source: "images", scope: { account: ACCOUNT, cluster: CLUSTER } })],
      watermark: WATERMARK,
      keyed,
    });
    expect(vulnCells(doc)).toEqual([{ cell: "vuln.images", account: ACCOUNT, cluster: CLUSTER, status: "OK" }]);
  });

  it("a complete-looking read whose state is not read is never OK", () => {
    const doc = buildReceipts({
      run_id: RUN_ID,
      entries: [entry({ state: "denied", read_complete: true })],
      watermark: WATERMARK,
      keyed,
    });
    expect(doc.receipts[0]?.read_complete).toBe(false);
    expect(vulnCells(doc)[0]?.status).toBe("DENIED");
  });
});
