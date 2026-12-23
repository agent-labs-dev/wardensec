import { expect, it } from "vitest";
import { ACCOUNT, ledgerRecord, manifest, REGION, receipt, T0, T1 } from "../model/__fixtures__/samples.js";
import type { WardenConfig } from "../model/config.js";
import type { RunLedgerRecord } from "../model/ledger.js";
import { coverageHash } from "./chain.js";
import { currentReadCalls } from "./read-calls.js";

it("requires a fresh accepted full scan with matching generation, digest, scope and family", async () => {
  const m = manifest();
  m.coverage.regions_by_account = { [ACCOUNT]: [REGION] };
  m.coverage.receipts = [{ ...receipt(), collector: "cloudtrail-events", region: REGION }];
  m.coverage.event_reads = [
    {
      account: ACCOUNT,
      region: REGION,
      from: new Date(Date.parse(T0) - 25 * 3600000).toISOString(),
      to: T0,
      source: "cwlogs",
      verified: ["sign"],
    },
  ];
  m.coverage.families = [{ family: "sign", outcome: "ok", names_not_drained: 0 }];
  const head = {
    ...ledgerRecord(),
    chain_hash: m.chain_hash,
    coverage_hash: coverageHash(m.coverage),
    authority: { generation: 1, degraded: null, head_hash: "a".repeat(64) },
  } as RunLedgerRecord;
  const config = {
    instance_id: m.instance_id,
    authority: { generation: 1 },
    cloudtrail: { source: "auto" },
  } as WardenConfig;
  const store = { getLedgerHead: () => Promise.resolve(head), getManifest: () => Promise.resolve(m) };
  const read = () => currentReadCalls(store, config, Date.parse(T1));
  expect(await read()).toEqual(["sign"]);
  expect(await currentReadCalls(store, config, Date.parse(T1) + 26 * 3600000)).toEqual([]);
  if (!head.authority || !m.coverage.event_reads[0]) throw new Error("missing fixture authority or read");
  head.authority.generation = 2;
  expect(await read()).toEqual([]);
  head.authority.generation = 1;
  m.coverage.event_reads[0].verified.push("object_data");
  expect(await read()).toEqual([]);
  head.coverage_hash = coverageHash(m.coverage);
  expect(await read()).toEqual(["sign"]);
  m.coverage.regions_by_account[ACCOUNT]?.push("eu-west-1");
  head.coverage_hash = coverageHash(m.coverage);
  expect(await read()).toEqual([]);
});
