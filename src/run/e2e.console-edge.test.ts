import type { NetworkInterface, NetworkInterfaceType } from "@aws-sdk/client-ec2";
import { describe, expect, it } from "vitest";
import { EDGE_SUBNET_B, edgeEni, guardDutyEndpointEni } from "../collectors/aws/__fixtures__/ec2.js";
import {
  consoleHeadline,
  healthChrome,
  needRows,
  needsPerson,
  validHealth,
  verdictLine,
} from "../console/pages/health.js";
import { consoleReaders } from "../console/readers.js";
import type { ConsoleHealthRead } from "../console/types.js";
import { createObsLogger } from "../log.js";
import type { InstanceId } from "../model/index.js";
import { accountFullyCovered } from "../rules/clauses/standing-inventory.js";
import { StateStore } from "../state/s3.js";
import { ESTATE_EDGE, type Estate, HOME_REGION, HUB, makeOfflineEstate } from "./__fixtures__/estate.js";
import { LIVE_INSTANCE, liveRun } from "./__fixtures__/live-runs.js";

// A healthy install whose console endpoint subnets hold the load balancer's two interfaces and, from a change check on,
// the interface of the endpoint GuardDuty makes by itself when its runtime monitoring is switched on. That interface
// answers connections and opens none, so the health verdict, Install and the rail say nothing of it. An interface that
// can open a connection to the console is the finding it always was, and every one of those surfaces names what it is.

const HOUR = 60 * 60 * 1000;
const TIMEOUT = 240_000;
const CODE = "CONSOLE_EDGE_SUBNET";
const quiet = createObsLogger({ level: "silent" });

const ALB = [
  edgeEni("alb", "eni-0a00000000000000a", { Description: ESTATE_EDGE.alb_eni_description }),
  edgeEni("alb", "eni-0a00000000000000b", { Description: ESTATE_EDGE.alb_eni_description, SubnetId: EDGE_SUBNET_B }),
];
const GUARDDUTY = guardDutyEndpointEni("eni-0d000000000000001");
const INSTANCE = "i-0e0e0e0e0e0e0e0e1";

function store(estate: Estate): StateStore {
  return new StateStore({
    s3: estate.bucket.client,
    bucket: "unused",
    instance_id: LIVE_INSTANCE as InstanceId,
    log: quiet,
  });
}

async function health(estate: Estate, state: StateStore = store(estate)): Promise<ConsoleHealthRead> {
  const readers = consoleReaders({
    state,
    defendOn: () => Promise.resolve(false),
    dashboard: () => Promise.resolve(null),
    nowMs: () => estate.clock.now(),
    ttlMs: 0,
  });
  const v = validHealth(await readers.health());
  if (v === null) throw new Error("the health read did not validate");
  return v;
}

// Everything a person reads of Warden's own health: the verdict's headline, Install's status line and Needs a person,
// and the rail on every page.
function said(v: ConsoleHealthRead): string {
  return [consoleHeadline(v), verdictLine(v), needsPerson(v), healthChrome(v).healthHeadline].join("\n");
}

const edgeFindings = (r: Awaited<ReturnType<typeof liveRun>>) =>
  r.artifacts.findings
    .filter((f) => f.rule_id === "V-025" && f.facts.code === CODE)
    .sort((a, b) => String(a.facts.subject).localeCompare(String(b.facts.subject)));

async function day(enis: readonly NetworkInterface[]) {
  const estate = makeOfflineEstate();
  estate.scenario.edgeEnis = [...ALB, ...enis];
  const run = await liveRun(estate, 1);
  return { estate, run };
}

describe("the console endpoint subnets on a healthy install", () => {
  it("keeps hub coverage when a closed setup secret follows the regional inventory on later scans", async () => {
    const estate = makeOfflineEstate();
    estate.scenario.edgeEnis = [...ALB];
    estate.scenario.identityPlants = true;
    for (let scan = 1; scan <= 3; scan++) {
      const result = await liveRun(estate, scan, { again: scan > 1 });
      const coverage = result.artifacts.manifest?.coverage;
      if (!coverage) throw new Error("Missing full scan coverage");
      const receipts = coverage.receipts.filter(
        (r) => r.collector === "secretsmanager" && r.account === HUB && r.region === HOME_REGION,
      );
      expect(receipts, `scan ${scan}`).toMatchObject([
        { status: "OK", items: expect.any(Number) },
        { status: "OK", items: 0 },
      ]);
      expect(receipts[0]?.items).toBeGreaterThan(0);
      expect(accountFullyCovered(coverage, HUB), `scan ${scan}`).toBe(true);
      estate.clock.advance(24 * HOUR);
    }
    // An actual regional drop to zero must still fail the primary receipt.
    estate.scenario.identityPlants = false;
    const dropped = (await liveRun(estate, 4, { again: true })).artifacts.manifest?.coverage;
    expect(
      dropped?.receipts.filter(
        (r) => r.collector === "secretsmanager" && r.account === HUB && r.region === HOME_REGION,
      ),
    ).toMatchObject([
      { status: "SUSPECT_ZERO", reason: "ControlFailed", items: 0 },
      { status: "OK", items: 0 },
    ]);
    expect(accountFullyCovered(dropped, HUB)).toBe(false);
  });

  it(
    "say nothing of GuardDuty's own endpoint interface when it appears before a change check",
    async () => {
      const estate = makeOfflineEstate();
      estate.scenario.edgeEnis = [...ALB];
      const first = await liveRun(estate, 1);
      expect(edgeFindings(first)).toEqual([]);
      // GuardDuty's runtime monitoring is switched on: its endpoint lands beside the load balancer.
      estate.scenario.edgeEnis = [...ALB, GUARDDUTY];
      estate.clock.advance(HOUR / 4);
      const hourly = await liveRun(estate, 2, { again: true, profile: "log" });
      expect(edgeFindings(hourly)).toEqual([]);
      const v = await health(estate);
      expect(needRows(v).filter((r) => r.code === CODE)).toEqual([]);
      expect(said(v)).not.toMatch(/console endpoint subnet/i);
      expect(said(v)).not.toMatch(/foreign/i);
    },
    TIMEOUT,
  );

  it(
    "name an instance's interface beside the load balancer on Needs a person",
    async () => {
      const { estate, run } = await day([
        GUARDDUTY,
        edgeEni("instance", "eni-0b000000000000001", {
          Attachment: { InstanceId: INSTANCE, DeviceIndex: 1, Status: "attached" },
        }),
      ]);
      expect(edgeFindings(run).map((f) => [f.facts.subject, f.facts.eni_kind, f.severity.assigned])).toEqual([
        ["eni-0b000000000000001", "instance", "high"],
      ]);
      const v = await health(estate);
      const sentence = `An EC2 instance's network interface (instance ${INSTANCE}) sits in a console endpoint subnet.`;
      expect(
        needRows(v)
          .filter((r) => r.code === CODE)
          .map((r) => [r.kind, r.text]),
      ).toEqual([["look", sentence]]);
      // Needs a person lists it in those words; the status line counts it (its first row is the verdict's driving check,
      // which on this estate is another one: health.edge.test.ts holds the status line and the rail led by this row).
      expect(needsPerson(v).replace(/&#39;/g, "'")).toContain(sentence);
      expect(verdictLine(v)).toMatch(/\d+ to look at/);
      expect(said(v)).not.toMatch(/foreign/i);
      // The run's record is read once, not on every refresh of the verdict.
      const state = store(estate);
      const get = state.getFindings.bind(state);
      let reads = 0;
      state.getFindings = (id) => {
        reads += 1;
        return get(id);
      };
      const readers = consoleReaders({
        state,
        defendOn: () => Promise.resolve(false),
        dashboard: () => Promise.resolve(null),
        nowMs: () => estate.clock.now(),
        ttlMs: 0,
      });
      for (let i = 0; i < 3; i++) expect(validHealth(await readers.health())?.edge_interfaces?.kind).toBe("instance");
      expect(reads).toBe(1);
    },
    TIMEOUT,
  );

  it(
    "name an interface a change check found from that check's own record",
    async () => {
      const estate = makeOfflineEstate();
      estate.scenario.edgeEnis = [...ALB];
      await liveRun(estate, 1);
      estate.scenario.edgeEnis = [...ALB, GUARDDUTY, edgeEni("lambda", "eni-0b000000000000003")];
      estate.clock.advance(HOUR / 4);
      const hourly = await liveRun(estate, 2, { again: true, profile: "log" });
      expect(edgeFindings(hourly).map((f) => f.facts.subject)).toEqual(["eni-0b000000000000003"]);
      expect(
        needRows(await health(estate))
          .filter((r) => r.code === CODE)
          .map((r) => r.text),
      ).toEqual(["A Lambda function's network interface sits in a console endpoint subnet."]);
    },
    TIMEOUT,
  );

  it(
    "name the interface a change check found, not the one the full scan held that is gone since",
    async () => {
      const estate = makeOfflineEstate();
      const A = edgeEni("instance", "eni-0b000000000000001", {
        Attachment: { InstanceId: INSTANCE, DeviceIndex: 1, Status: "attached" },
      });
      estate.scenario.edgeEnis = [...ALB, A];
      await liveRun(estate, 1);
      estate.scenario.edgeEnis = [...ALB, edgeEni("lambda", "eni-0b000000000000003")];
      estate.clock.advance(HOUR / 4);
      await liveRun(estate, 2, { again: true, profile: "log" });
      expect(
        needRows(await health(estate))
          .filter((r) => r.code === CODE)
          .map((r) => r.text),
      ).toEqual(["A Lambda function's network interface sits in a console endpoint subnet."]);
    },
    TIMEOUT,
  );

  it(
    "read no run record for the interfaces while nothing but an endpoint sits beside the load balancer",
    async () => {
      const { estate } = await day([GUARDDUTY]);
      const state = store(estate);
      const get = state.getFindings.bind(state);
      let reads = 0;
      state.getFindings = (id) => {
        reads += 1;
        return get(id);
      };
      const v = await health(estate, state);
      expect(needRows(v).filter((r) => r.code === CODE)).toEqual([]);
      expect(v.edge_interfaces).toBeUndefined();
      expect(reads).toBe(0);
    },
    TIMEOUT,
  );

  it(
    "keep every interface that can open a connection a finding: a Lambda function's, an unknown type, a forged endpoint",
    async () => {
      const { estate, run } = await day([
        GUARDDUTY,
        edgeEni("lambda", "eni-0b000000000000003"),
        edgeEni("instance", "eni-0b000000000000004", {
          InterfaceType: "example_new_type" as NetworkInterfaceType,
          Attachment: undefined,
        }),
        // An endpoint's description and GuardDuty's tag on an interface anyone could create: the tag proves nothing.
        guardDutyEndpointEni("eni-0b000000000000005", {
          InterfaceType: "interface",
          RequesterManaged: false,
          RequesterId: "AIDAEXAMPLE0000000009",
          Attachment: undefined,
        }),
      ]);
      expect(edgeFindings(run).map((f) => [f.facts.subject, f.facts.eni_kind, f.facts.interface_type])).toEqual([
        ["eni-0b000000000000003", "lambda", "lambda"],
        ["eni-0b000000000000004", "other", "example_new_type"],
        ["eni-0b000000000000005", "described_vpc_endpoint", "interface"],
      ]);
      const v = await health(estate);
      expect(
        needRows(v)
          .filter((r) => r.code === CODE)
          .map((r) => r.text),
      ).toEqual([
        "A network interface of a type Warden does not know (example_new_type) and 2 other interfaces sit in a console endpoint subnet.",
      ]);
      expect(said(v)).not.toMatch(/foreign/i);
    },
    TIMEOUT,
  );
});
