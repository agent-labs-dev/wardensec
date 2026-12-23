import { describe, expect, it, vi } from "vitest";
import { foldWith } from "../gate/__fixtures__/fold.js";
import { ACCOUNT, event, ledgerRecord, manifest, REGION, receipt, T0, T1 } from "../model/__fixtures__/samples.js";
import type { WardenConfig } from "../model/config.js";
import { EVENT_FAMILIES } from "../model/event.js";
import type { RunLedgerRecord } from "../model/ledger.js";
import { sha256Hex } from "../model/primitives.js";
import { baseInput } from "../rules/__fixtures__/estate.js";
import { RuleCtxInput } from "../rules/ctx.js";
import { entry } from "../rules/custom/__fixtures__/ctx.js";
import { keyed, rule } from "../rules/custom/__fixtures__/estate.js";
import { baselinesFromAggregates } from "../rules/custom/event-eval.js";
import { streamAnswers } from "../rules/custom/stream-events.js";
import { runDetection } from "../rules/index.js";
import { coverageHash } from "../state/chain.js";
import { readsOf, ruleReadCalls } from "./trail-source.js";

const list = "iam.amazonaws.com|ListUsers";
const sign = "kms.amazonaws.com|Sign";
const entries = [
  entry(rule({ over: "event", calls: [list], where: { eq: ["read_only", true] } })),
  entry(rule({ over: "event", calls: [sign, list], where: { eq: ["read_only", true] } }, { id: "CR-002" })),
];
const events = [
  { ...event(), event_name: "ListUsers", read_only: true },
  {
    ...event(),
    event_source: "kms.amazonaws.com",
    event_name: "Sign",
    read_only: true,
    tid: "t/00000000-0000-4000-8000-000000000002",
  },
];

function hourly() {
  const state = foldWith();
  const params = [
    {
      stack: "hub" as const,
      name: "ReconEnabled",
      shown: "yes",
      value_sha256: sha256Hex("yes"),
      by: null,
      until_ms: null,
    },
  ];
  const c: Parameters<typeof ruleReadCalls>[0] = {
    authority: {
      state: { ...state, install_records: { ...state.install_records, params } },
    },
    laneChecks: null,
    eventScopes: [
      {
        account: ACCOUNT,
        region: REGION,
        from: T0,
        to: T1,
        source: "mixed",
        families: [
          {
            family: "sign",
            status: "OK",
            names: EVENT_FAMILIES.sign.map((name) => ({ name, pages: 1, rows: 0, exhausted: true })),
          },
        ],
      },
    ],
  };
  const receipts = [{ ...receipt(), collector: "cloudtrail-events" as const, region: REGION }];
  const regions = { [ACCOUNT]: [REGION] };
  const m = manifest();
  m.coverage.regions_by_account = regions;
  m.coverage.receipts = receipts;
  m.coverage.event_reads = [
    { account: ACCOUNT, region: REGION, source: "cwlogs", from: T0, to: T1, verified: ["management", "object_data"] },
  ];
  m.coverage.families = [{ family: "object_data", outcome: "ok", names_not_drained: 0 }];
  const head = {
    ...ledgerRecord(),
    chain_hash: m.chain_hash,
    coverage_hash: coverageHash(m.coverage),
    authority: { generation: 1, degraded: null, head_hash: "a".repeat(64) },
  } as RunLedgerRecord;
  const full = { getLedgerHead: vi.fn(() => Promise.resolve(head)), getManifest: vi.fn(() => Promise.resolve(m)) };
  const config = {
    instance_id: m.instance_id,
    authority: { generation: 1 },
    cloudtrail: { source: "auto" },
    scan: { profile: "log" },
  } as WardenConfig;
  const read = (age = 0) => ruleReadCalls(c, { config, full, receipts, regions, now: Date.parse(T1) + age });
  const detect = async (age = 0) => {
    const read_calls_on = await read(age);
    const stream = streamAnswers({
      entries,
      events,
      evidence: [],
      keyed,
      baselines: baselinesFromAggregates(null),
      read_calls_on,
      cpu_us: () => 0,
    });
    const ctx = RuleCtxInput.parse(
      baseInput({ run: { ...baseInput().run, profile: "log" }, events, receipts, regions_by_account: regions }),
    );
    const out = runDetection({
      ctx,
      rules: [],
      custom: { custom: entries, pack: [], keyed, read_calls_on },
      customLane: {
        hits: [
          {
            rule_id: "CR-001",
            rule_version: 1,
            severity: "medium",
            enabled_by: "a".repeat(64),
            event_id: event().tid.slice(2),
            account: ACCOUNT,
            region: REGION,
          },
        ],
        unread: false,
        noisy: {},
        stream,
      },
    });
    return { read_calls_on, stream, out };
  };
  return { c, read, detect, full, head, config };
}

describe("hourly custom read rules", () => {
  it("uses current stream evidence and only the verified management route of the accepted full scan", async () => {
    const { c, detect } = hourly();
    const { read_calls_on, stream, out } = await detect();
    expect(read_calls_on).toEqual(["sign", "management"]);
    expect(readsOf(c)[0]?.verified).toEqual(["sign"]);
    expect(stream.unread.size).toBe(0);
    expect(out.engine.unobserved).toEqual([]);
    expect(out.engine.evaluated).toEqual(expect.arrayContaining(["CR-001", "CR-002"]));
    expect(out.findings.map((f) => [f.rule_id, f.facts.source])).toEqual(
      expect.arrayContaining([
        ["CR-001", "lane"],
        ["CR-002", "stream"],
      ]),
    );
  });
  it("does not promote retained management hits on stale or mismatched full proof", async () => {
    const { detect, head, read } = hourly();
    const { read_calls_on, out } = await detect(26 * 3600000);
    expect(read_calls_on).toEqual(["sign"]);
    expect(out.engine.evaluated).not.toContain("CR-001");
    expect(out.engine.unobserved).toContainEqual(expect.objectContaining({ rule_id: "CR-001", status: "ABSENT" }));
    expect(out.findings).toEqual([]);
    head.coverage_hash = "b".repeat(64);
    expect(await read()).toEqual(["sign"]);
  });
  it("never borrows a route for a full run or once the current authorization is absent", async () => {
    const { read, c, full, config } = hourly();
    config.scan.profile = "full";
    expect(await read()).toEqual(["sign"]);
    config.scan.profile = "log";
    c.authority = null;
    expect(await read()).toEqual(["sign"]);
    expect(full.getLedgerHead).not.toHaveBeenCalled();
  });
});
