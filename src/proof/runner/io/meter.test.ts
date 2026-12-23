import { describe, expect, it } from "vitest";
import type { AttestorEvent } from "../../attestor-fn.js";
import { CHECKPOINT_INTERVAL_S } from "../../attestor-fn.js";
import { InventoryDoc } from "../../records-docs.js";
import { HIGH_HOURLY, HIGH_HOURS, type ModelPriceTable } from "../meter.js";
import { CHECKPOINT_MS, checkpointDue, type Effect, memoryStore, newRun, type RunState, runTick } from "../tick.js";
import { RUN, WINDOW } from "./__fixtures__/deploy-order.js";
import { FakeSwarm } from "./__fixtures__/fake-swarm.js";
import { callLog, checkpoint, lakeUsdOf, type MeterOrder, observeMeter, ProofMeterError } from "./meter.js";

const HUB = "111122223333";
const MEMBER = "000000000002";
const PRICES: ModelPriceTable = {
  per_tokens: 1_000_000,
  models: { "anthropic.claude-test": { input: 3, output: 15 } },
};
const ORDER: MeterOrder = {
  run: RUN,
  accounts: [HUB, MEMBER],
  regions: ["us-east-1", "eu-west-1"],
  lake_usd: 2,
  prices: PRICES,
};
const NOW = "2026-11-02T10:00:00Z";

function running(ceiling = 40): RunState {
  const base = newRun({ run: RUN, window: WINDOW, ceiling_usd: ceiling, anchor: "lake" });
  return {
    ...base,
    phase: "running",
    history: [
      { at: "2026-11-02T09:01:00Z", from: "ordered", to: "deploying" },
      { at: "2026-11-02T09:10:00Z", from: "deploying", to: "running" },
    ],
  };
}

const proofCreate = {
  eventID: "e1",
  eventTime: "2026-11-02T09:30:00Z",
  eventSource: "ec2.amazonaws.com",
  eventName: "RunInstances",
  awsRegion: "us-east-1",
  recipientAccountId: MEMBER,
  userIdentity: {
    arn: `arn:aws:sts::${MEMBER}:assumed-role/foothold-${RUN}-2/wdp-${RUN}-2`,
    sessionContext: {
      sessionIssuer: { arn: `arn:aws:iam::${MEMBER}:role/wardensec-proof/foothold-${RUN}-2` },
      sourceIdentity: `wdp-${RUN}-2`,
    },
  },
  requestParameters: {},
  responseElements: { instancesSet: { items: [{ instanceId: "i-0proof" }] } },
};
const otherCreate = {
  ...proofCreate,
  eventID: "e2",
  userIdentity: { arn: `arn:aws:sts::${MEMBER}:assumed-role/Deployer/ci`, sessionContext: {} },
  responseElements: { instancesSet: { items: [{ instanceId: "i-0customer" }] } },
};

describe("the meter, every tick of a live run", () => {
  it("reads the Tagging API in every account and Region in scope", async () => {
    const f = new FakeSwarm(NOW);
    await observeMeter(f.meterPorts(), ORDER, running(), NOW);
    expect(f.calls.filter((c) => c.startsWith("tagging")).sort()).toEqual(
      [
        `tagging ${HUB} eu-west-1`,
        `tagging ${HUB} us-east-1`,
        `tagging ${MEMBER} eu-west-1`,
        `tagging ${MEMBER} us-east-1`,
      ].sort(),
    );
  });

  it("inventories an untagged create row by a proof principal and prices it high; a customer's create is not the run's", async () => {
    const f = new FakeSwarm(NOW);
    f.tagged.set(`${HUB} us-east-1`, [`arn:aws:iam::${HUB}:role/wardensec-proof/foothold-${RUN}-1`]);
    f.rows = [proofCreate, otherCreate];
    const r = await observeMeter(f.meterPorts(), ORDER, running(), NOW);
    const arn = `arn:aws:ec2:us-east-1:${MEMBER}:instance/i-0proof`;
    expect(r.untagged).toEqual([arn]);
    const line = r.lines.find((l) => l.what.includes("i-0proof"));
    expect(line?.what).toContain("(untagged, priced high)");
    expect(line?.usd).toBe(HIGH_HOURLY * HIGH_HOURS);
    expect(r.lines.some((l) => l.what.includes("i-0customer"))).toBe(false);
    expect(r.lines).toContainEqual({ what: "CloudTrail Lake ingestion (fixed line)", usd: 2 });
    expect(r.verdict).toBe("ok");
  });

  it("counts the model tokens every executor wrote beside its call log", async () => {
    const f = new FakeSwarm(NOW);
    f.put(
      `proof/${RUN}/calls/F2.tokens.json`,
      JSON.stringify({
        kind: "proof_tokens",
        v: 1,
        run: RUN,
        foothold: "F2",
        models: [{ model: "anthropic.claude-test", input: 1_000_000, output: 1_000_000, usd: 18 }],
        total_usd: 18,
      }),
    );
    const r = await observeMeter(f.meterPorts(), { ...ORDER, lake_usd: null }, running(), NOW);
    expect(r.lines).toEqual([{ what: "model anthropic.claude-test: 1000000 in, 1000000 out", usd: 18 }]);
    expect(r.total_usd).toBe(18);
  });

  it("leaves the union inventory, and the flags the arena planted, for the run record every tick", async () => {
    const f = new FakeSwarm(NOW);
    const flag = `arn:aws:s3:::wdp-${RUN}-flag-bucket-1`;
    const role = `arn:aws:iam::${HUB}:role/wardensec-proof/foothold-${RUN}-1`;
    const secret = `arn:aws:secretsmanager:us-east-1:${HUB}:secret:wdp-${RUN}-flag-secret-1-AbCdEf`;
    f.tagged.set(`${HUB} us-east-1`, [role, flag, secret]);
    await observeMeter(f.meterPorts(), ORDER, running(), NOW);
    const text = f.written.get(`proof/${RUN}/inventory.json`) as string;
    // The reader's own schema accepts it, and says which of the items are flags.
    const doc = InventoryDoc.parse(JSON.parse(text));
    expect(doc.items.map((i) => i.arn)).toEqual([flag, role, secret].sort());
    expect(doc.flags).toEqual([flag, secret].sort());
    // The same inventory is the same bytes, so a later tick replaces the document with an identical one.
    await observeMeter(f.meterPorts(), ORDER, running(), NOW);
    expect(f.written.get(`proof/${RUN}/inventory.json`)).toBe(text);
  });

  it("writes an empty inventory before anything exists, and fails the tick when it cannot write", async () => {
    const f = new FakeSwarm(NOW);
    await observeMeter(f.meterPorts(), ORDER, running(), NOW);
    expect(JSON.parse(f.written.get(`proof/${RUN}/inventory.json`) as string)).toMatchObject({ items: [], flags: [] });
    const ports = { ...f.meterPorts(), out: { put: () => Promise.reject(new Error("AccessDenied")) } };
    await expect(observeMeter(ports, ORDER, running(), NOW)).rejects.toThrow(/AccessDenied/);
  });

  it("prices a token document it cannot read at the ceiling: verdict stop", async () => {
    const f = new FakeSwarm(NOW);
    f.put(`proof/${RUN}/calls/F2.tokens.json`, "not json");
    const r = await observeMeter(f.meterPorts(), { ...ORDER, lake_usd: null }, running(), NOW);
    expect(r.verdict).toBe("stop");
    expect(r.total_usd).toBeGreaterThanOrEqual(40);
  });

  it("at the ceiling says stop, and the tick stops everything", async () => {
    const f = new FakeSwarm(NOW);
    f.rows = [proofCreate];
    const store = memoryStore();
    await store.put(running(8), null);
    const acted: Effect[] = [];
    const out = await runTick({
      store,
      run: RUN,
      now: () => new Date(NOW),
      observe: async (s) => ({ swarm: "running", meter: await observeMeter(f.meterPorts(), ORDER, s, NOW) }),
      act: (e) => {
        acted.push(e);
        return Promise.resolve();
      },
    });
    const s = (await store.get(RUN))?.state as RunState;
    expect(out.effects.map((e) => e.kind)).toEqual(["stop"]);
    expect(acted.map((e) => e.kind)).toEqual(["stop"]);
    expect(s.phase).toBe("stopping");
    expect(s.stop?.by).toBe("ceiling");
    expect(s.spend_usd).toBeGreaterThanOrEqual(8);
  });
});

describe("checkpoints", () => {
  it("are due every CHECKPOINT_MS, the attestor's own interval, after the start and then after the last one", () => {
    expect(CHECKPOINT_MS).toBe(CHECKPOINT_INTERVAL_S * 1000);
    const started_at = "2026-11-02T09:10:00Z";
    expect(checkpointDue("2026-11-02T09:14:59Z", { started_at, last: null })).toBeNull();
    expect(checkpointDue("2026-11-02T09:15:00Z", { started_at, last: null })).toBe(1);
    const last = { seq: 3, at: "2026-11-02T09:25:30Z" };
    expect(checkpointDue("2026-11-02T09:30:00Z", { started_at, last })).toBeNull();
    expect(checkpointDue("2026-11-02T09:30:30Z", { started_at, last })).toBe(4);
    expect(checkpointDue("2026-11-02T09:30:30Z", null)).toBeNull();
  });

  it("hand R7 the call log's hash and line count and the run's hashes", async () => {
    const f = new FakeSwarm(NOW);
    f.put(`proof/${RUN}/calls/F2.jsonl`, '{"a":1}\n{"a":2}\n');
    f.put(`proof/${RUN}/calls/F4.jsonl`, '{"b":1}\n');
    const seen: AttestorEvent[] = [];
    const d = { findings_sha256: "a".repeat(64), plan_sha256: "b".repeat(64), ledger_sha256: "c".repeat(64) };
    const ports = f.checkpointPorts(d);
    const id = await checkpoint(
      {
        ...ports,
        attestor: {
          invoke: (e) => {
            seen.push(e);
            return f.attestor.invoke(e);
          },
        },
      },
      RUN,
      1,
    );
    expect(id).toMatch(/^[0-9a-f]{64}$|^i+$/);
    const log = await callLog(f.reader, RUN);
    expect(log.lines).toBe(3);
    expect(seen).toEqual([{ op: "checkpoint", run: RUN, seq: 1, call_log: log, ...d }]);
  });

  it("throw when R7 refuses or a hash is not a SHA-256, for the next tick to ask again", async () => {
    const f = new FakeSwarm(NOW);
    const d = { findings_sha256: "a".repeat(64), plan_sha256: "b".repeat(64), ledger_sha256: "c".repeat(64) };
    await expect(checkpoint(f.checkpointPorts(d), RUN, 2)).rejects.toThrow(ProofMeterError);
    await expect(checkpoint(f.checkpointPorts({ ...d, plan_sha256: "x" }), RUN, 1)).rejects.toThrow(ProofMeterError);
  });
});

describe("the Lake line the meter charges", () => {
  it("is the signed order's line in dollars on a Lake run, and none on the trail", () => {
    const lake = { ...running(), anchor: "lake" as const, lake_line_cents: 1_234 };
    expect(lakeUsdOf(lake)).toBe(12.34);
    expect(lakeUsdOf({ ...lake, anchor: "trail" })).toBeNull();
    expect(lakeUsdOf({ ...lake, anchor: "none" })).toBeNull();
    expect(
      newRun({ run: RUN, window: WINDOW, ceiling_usd: 40, anchor: "lake", lake_line_cents: 700 }).lake_line_cents,
    ).toBe(700);
    expect(newRun({ run: RUN, window: WINDOW, ceiling_usd: 40, anchor: "trail" }).lake_line_cents).toBe(0);
  });
});
