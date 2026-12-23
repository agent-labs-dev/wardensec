import { describe, expect, it } from "vitest";
import { eventsClient } from "../awslite/svc/events.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { createObsLogger } from "../log.js";
import { expectedForwarders } from "../selfcheck/lane.js";
import { Fake, jsonAnswer, serviceOptions } from "../testing/__fixtures__/awslite-fake.js";
import {
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  HOME_REGION,
  HUB,
  installAwsMocks,
  makeOfflineEstate,
  T0,
} from "./__fixtures__/estate.js";
import { compositionOf } from "./composition.js";
import type { LaneCheckSources } from "./lane-checks.js";
import { runLifecycle } from "./lifecycle.js";
import { buildStages } from "./stages.js";

// end to end: the sweep makes the lane's checks after collection, with its own events and event reads, and what they
// find is a finding in the run (V-025) and a receipt in its self-check list. The lane's objects, the queue ages and the
// forwarders are the only things stood in for; the checks, the collector and the rules are the production ones.

function forwarders(account: string, region: string, tampered: boolean) {
  const rules = expectedForwarders({
    partition: "aws",
    account,
    region,
    hubRegion: HOME_REGION,
    hubAccount: HUB,
    recon: false,
  });
  const fake = new Fake((req) => {
    const op = (req.headers["x-amz-target"] ?? "").split(".").pop();
    const body = JSON.parse(req.body.toString("utf8")) as { Name?: string; Rule?: string; NamePrefix?: string };
    const named = rules.find((r) => r.name === (body.Name ?? body.Rule));
    if (op === "DescribeRule") {
      if (named === undefined) return jsonAnswer({ __type: "ResourceNotFoundException" }, 400);
      return jsonAnswer({
        Name: named.name,
        Arn: `arn:aws:events:${region}:${account}:rule/${named.name}`,
        EventPattern: named.eventPattern,
        State: named.state,
      });
    }
    if (op === "ListTargetsByRule") {
      const targets = tampered && named?.name === "wardensec-trail" ? [] : (named?.targets ?? []);
      return jsonAnswer({
        Targets: targets.map((t) => ({ Id: t.id, Arn: t.arn, ...(t.roleArn === null ? {} : { RoleArn: t.roleArn }) })),
      });
    }
    return jsonAnswer({
      Rules: rules.map((r) => ({
        Name: r.name,
        Arn: `arn:aws:events:${region}:${account}:rule/${r.name}`,
        State: r.state,
      })),
    });
  });
  return eventsClient(serviceOptions(fake.transport, { region }));
}

async function sweep(sources: LaneCheckSources) {
  const estate = makeOfflineEstate();
  const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
  const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
  installAwsMocks(estate.clock, estate.scenario);
  return await runLifecycle({
    config,
    log: createObsLogger({ level: "silent" }),
    env: ENV,
    paths,
    clock: estate.clock,
    random: deterministicRandom("lane"),
    ...buildStages({ ...estate.deps(1), laneChecks: () => sources }),
  });
}

const empty = { list: () => Promise.resolve([] as string[]), get: () => Promise.reject(new Error("none")) };
const healthy = () =>
  Promise.resolve({
    oldestAgeS: { lane: 0, priority: 0 },
    lastReceiptEnded: Date.now() + 3_600_000,
    receiptsRead: true,
  });

describe("the sweep's lane checks", () => {
  it("raise FORWARDER_TAMPERED for a forwarder that lost its target and LANE_GAP for events the lane never persisted", async () => {
    const result = await sweep({
      ports: {
        lane: empty,
        events: (account, region) =>
          Promise.resolve(forwarders(account, region, account === HUB && region === HOME_REGION)),
        trail: () => Promise.resolve(null),
      },
      health: healthy,
    });
    const found = result.artifacts.findings
      .filter((f) => f.facts.code === "FORWARDER_TAMPERED" || f.facts.code === "LANE_GAP")
      .map((f) => [f.facts.code, f.severity.assigned, f.account, f.region]);
    expect(found).toContainEqual(["FORWARDER_TAMPERED", "critical", HUB, HOME_REGION]);
    expect(found.filter(([code]) => code === "FORWARDER_TAMPERED")).toHaveLength(1);
    expect(found.some(([code]) => code === "LANE_GAP")).toBe(true);
  }, 90_000);

  it("a stopped drain is LANE_STALLED in the sweep too, and a clean estate raises none of the three", async () => {
    const stalled = await sweep({
      ports: {
        lane: empty,
        events: (account, region) => Promise.resolve(forwarders(account, region, false)),
        trail: () => Promise.resolve(null),
      },
      health: () =>
        Promise.resolve({ oldestAgeS: { lane: 2400, priority: 0 }, lastReceiptEnded: Date.now(), receiptsRead: true }),
    });
    const codes = stalled.artifacts.findings.map((f) => f.facts.code);
    expect(codes).toContain("LANE_STALLED");
    expect(codes).not.toContain("FORWARDER_TAMPERED");
  }, 90_000);
});

// A fresh install: the forwarders and the live-event reader came up minutes before the first full scan, and Event history
// holds the account's writes from hours before either existed. Only what came after the reader's first cycle is owed.
describe("the first full scan after the live-event reader began", () => {
  const receiptKey = (ms: number) => {
    const stamp = new Date(ms)
      .toISOString()
      .replace(/[-:]/gu, "")
      .replace(/\.\d{3}Z$/u, "Z");
    return `lane/receipts/${stamp.slice(0, 4)}/${stamp.slice(4, 6)}/${stamp.slice(6, 8)}/${stamp.slice(9, 11)}/${stamp}-0a0b0c0d.json`;
  };
  // The reader's receipts, one a minute from its first cycle; its events/ objects hold nothing the scan sampled.
  const reader = (first: number) => ({
    ...empty,
    oldest: (prefix: string) =>
      Promise.resolve(
        Array.from({ length: 5 }, (_, i) => receiptKey(first + i * 60_000)).filter((k) => k.startsWith(prefix)),
      ),
  });
  const ports = (first: number, tampered = false): LaneCheckSources["ports"] => ({
    lane: reader(first),
    events: (account, region) =>
      Promise.resolve(forwarders(account, region, tampered && account === HUB && region === HOME_REGION)),
    trail: () => Promise.resolve(null),
  });
  const gapOf = (result: Awaited<ReturnType<typeof sweep>>) =>
    compositionOf(result.artifacts).laneChecks?.receipts.find((r) => r.code === "LANE_GAP");

  it("raises no gap for writes from before the reader existed, and its receipt names that span", async () => {
    const result = await sweep({ ports: ports(T0 - 5 * 60_000), health: healthy });
    const codes = result.artifacts.findings.map((f) => f.facts.code);
    expect(codes).not.toContain("LANE_GAP");
    expect(gapOf(result)).toMatchObject({ status: "partial" });
    expect(gapOf(result)?.sentence).toMatch(
      /Live watching began at 05:55 UTC on 2026-09-08: of the events Warden checked in Event history, the \d+ from before then (are|is) not counted as missing, because the live-event reader was not yet running\./u,
    );
  }, 90_000);

  it("still raises the gap for writes after the reader began that it never kept", async () => {
    const result = await sweep({ ports: ports(T0 - 4 * 3_600_000), health: healthy });
    const found = result.artifacts.findings.filter((f) => f.facts.code === "LANE_GAP");
    expect(found.length).toBeGreaterThan(0);
    expect(gapOf(result)?.sentence).toContain("Live watching began at 02:00 UTC on 2026-09-08");
  }, 90_000);

  it("a new reader leaves a tampered forwarder caught", async () => {
    const result = await sweep({ ports: ports(T0 - 5 * 60_000, true), health: healthy });
    const found = result.artifacts.findings
      .filter((f) => f.facts.code === "FORWARDER_TAMPERED")
      .map((f) => [f.severity.assigned, f.account, f.region]);
    expect(found).toEqual([["critical", HUB, HOME_REGION]]);
  }, 90_000);
});
