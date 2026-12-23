import { gunzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { bucket as feedBucket } from "../advisories/__fixtures__/bucket.js";
import { advisory } from "../advisories/__fixtures__/feed.js";
import { identityOf, type RecordLine } from "../advisories/format.js";
import { INSTANCE_ID, VPC_ID } from "../collectors/aws/__fixtures__/ec2.js";
import { readSnapshot } from "../console/model/cases.js";
import { parseCaseForDefend } from "../defend/case-input.js";
import { stateKeys } from "../model/manifest.js";
import type { RuleSummary } from "../model/rule-summary.js";
import { OpenState } from "../vulns/open.js";
import { vulnPageModel } from "../vulns/page-model.js";
import { VulnInventoryDoc, VulnViewDoc } from "../vulns/read.js";
import { T0 } from "./__fixtures__/estate.js";
import { EDGE_INSTANCE_ID } from "./__fixtures__/estate-collectors.js";
import { EXPOSURE_CVE, type ExposureEstate } from "./__fixtures__/estate-vulns.js";
import { runDays } from "./__fixtures__/run-days.js";

// The ranking reads the estate's real exposure and power on the production run path (the offline estate's SDK mocks,
// the real collect, vulns, graph, rules and persist steps). One flaw, listed by CISA as exploited, reaches the network,
// and Inspector reports it on two instances:
//   - the edge instance: a public address behind a world-open group, holding a role with AdministratorAccess;
//   - the batch job: no public address, a group that admits only its office and its own members, a role that grants
//     nothing.
// The first is Fix now by the table's own row (exploited in the wild, open to the internet, high-impact access); the second is
// This week at most. Nothing here sets a fact: the view's inputs are the records the collectors read.

const at = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const flaw: RecordLine = {
  identity: identityOf({ purl: "pkg:npm/left-pad" }),
  advisory: advisory({
    id: EXPOSURE_CVE,
    impact: "takeover",
    cvss: { v3: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" },
    exploitation: { kev: { added: "2026-10-01", ransomware: false }, refs: [] },
  }),
};
const feed = () => feedBucket({ shards: { "osv-npm": [flaw] }, issued: at(T0 - 600_000) });

type Bucket = Awaited<ReturnType<typeof runDays>>["bucket"];
const viewOf = (b: Bucket, instance: string, run: string) =>
  VulnViewDoc.parse(b.getJson(stateKeys.vulnsView(instance, run as never)));
const check = (rules: RuleSummary, rule: string, id: string) =>
  rules.rules.find((r) => r.rule === rule)?.checks.find((c) => c.id === id);

async function play(exposure: ExposureEstate) {
  const { out, bucket, instance } = await runDays(feed, undefined, 1, { scenario: { vulnExposure: exposure } });
  const day = out[0];
  if (day === undefined) throw new Error("one run");
  const doc = viewOf(bucket, instance, day.run_id);
  const model = vulnPageModel({
    view: doc,
    inventory: VulnInventoryDoc.parse(bucket.getJson(stateKeys.vulnsInventory(instance, day.run_id as never))),
    open: OpenState.parse(bucket.getJson(stateKeys.vulnsOpen(instance))),
    knowledge: undefined,
    mode: "live",
    now_ms: Date.parse(day.manifest.finished),
    checks: undefined,
  });
  const itemOf = (resource: string) => {
    const hit = doc.view.items.find((i) => i.match.resource === resource);
    if (hit === undefined) throw new Error(`no item on ${resource}`);
    return hit;
  };
  const bandOf = (resource: string) => model.units.find((u) => u.subject === resource)?.band;
  const bands = Object.fromEntries(
    ["fix_now", "this_week", "plan", "long_tail"].map((b) => [b, model.units.filter((u) => u.band === b).length]),
  );
  return { day, doc, itemOf, bandOf, bands };
}

describe("the ranking reads the estate's real exposure and power", () => {
  it("an exploited network flaw on the internet-facing instance with an admin role is Fix now; on the batch job it is lower", async () => {
    const { day, itemOf, bandOf, bands } = await play({});
    const edge = itemOf(EDGE_INSTANCE_ID);
    const batch = itemOf(INSTANCE_ID);
    // the facts are the collectors' records, not stand-ins.
    expect(edge.facts).toMatchObject({ exploited: "wild", exposure: "internet", power: "admin_or_jewel" });
    expect(edge.facts.exposure_reason).toBeUndefined();
    expect(batch.facts).toMatchObject({ exploited: "wild", exposure: "inside", power: "little" });
    expect(batch.facts.exposure_reason).toBeUndefined();
    // the records the facts stand on are cited: the instance, its open group, its role.
    expect(edge.facts.path).toHaveLength(3);
    expect(batch.facts.path).toHaveLength(2);
    expect(bandOf(EDGE_INSTANCE_ID)).toBe("fix_now");
    expect(bandOf(INSTANCE_ID)).toBe("this_week");
    expect(bands).toEqual({ fix_now: 1, this_week: 1, plan: 0, long_tail: 0 });
    // the run summary counts what the facts now say: one wild flaw open to the internet, and one with high-impact access.
    expect(check(day.rules, "V-047", "EXPLOITED_EXPOSED")?.findings_open).toBe(1);
    expect(check(day.rules, "V-047", "EXPLOITED_POWERFUL")?.findings_open).toBe(1);
  }, 240_000);

  it("Inspector's network-reachability finding makes the batch job internet-facing too", async () => {
    const { itemOf, bandOf, bands } = await play({ batchReachable: true });
    const batch = itemOf(INSTANCE_ID);
    expect(batch.facts).toMatchObject({ exploited: "wild", exposure: "internet", power: "little" });
    // exploited in the wild and open to the internet is Fix now whatever its power.
    expect(bandOf(INSTANCE_ID)).toBe("fix_now");
    expect(bandOf(EDGE_INSTANCE_ID)).toBe("fix_now");
    expect(bands).toEqual({ fix_now: 2, this_week: 0, plan: 0, long_tail: 0 });
  }, 240_000);

  it("a load balancer open to the world in front of the private batch job makes it internet-facing: Fix now", async () => {
    const { itemOf, bandOf, bands } = await play({ fronted: true });
    const batch = itemOf(INSTANCE_ID);
    // no public address, a closed group, a role that grants nothing: only the balancer in front reaches it.
    expect(batch.facts).toMatchObject({ exploited: "wild", exposure: "internet", power: "little" });
    expect(batch.facts.exposure_reason).toBeUndefined();
    // the instance, the balancer and the group that opens it, and the role.
    expect(batch.facts.path).toHaveLength(4);
    expect(bandOf(INSTANCE_ID)).toBe("fix_now");
    expect(bandOf(EDGE_INSTANCE_ID)).toBe("fix_now");
    expect(bands).toEqual({ fix_now: 2, this_week: 0, plan: 0, long_tail: 0 });
  }, 240_000);
});

describe("EC2 vulnerability + post-exploitation GuardDuty correlation", () => {
  it.each([
    [
      "joins same-host GuardDuty activity after baseline package read and drafts an exact held EC2 isolation proposal",
      EDGE_INSTANCE_ID,
    ],
    ["keeps a confirmed Runtime finding on an inside host out of isolation drafts", INSTANCE_ID],
  ] as const)(
    "%s",
    async (_description, instanceId) => {
      const { out, bucket, instance } = await runDays(feed, undefined, 2, {
        scenario: (day) => ({
          vulnExposure: {},
          ...(day === 1 ? { guardDutyInstanceActivity: { at: at(T0 + 3_600_000), instanceId } } : {}),
        }),
      });
      const day = out[1];
      if (day === undefined) throw new Error("two runs");
      const doc = viewOf(bucket, instance, day.run_id);
      const edge = doc.view.items.find((i) => i.match.resource === EDGE_INSTANCE_ID);
      const batch = doc.view.items.find((i) => i.match.resource === INSTANCE_ID);
      const exposed = instanceId === EDGE_INSTANCE_ID;
      expect(edge?.facts).toMatchObject({
        exploited: exposed ? "here" : "wild",
        exposure: "internet",
        power: "admin_or_jewel",
      });
      expect(batch?.facts).toMatchObject({ exploited: exposed ? "wild" : "here", exposure: "inside", power: "little" });
      expect(check(day.rules, "V-047", "EXPLOITATION_HERE")?.findings_open).toBe(1);

      const caseKeys = [...bucket.objects.keys()].filter((k) => k.startsWith(`wardensec/${instance}/proposals/cases/`));
      const parsedCases = caseKeys.map((key) => {
        const parsed = parseCaseForDefend(Buffer.from(bucket.objects.get(key) ?? []).toString("utf8"));
        if (!parsed.ok) throw new Error("invalid case proposal");
        return parsed.value;
      });
      const defendCase = parsedCases.find((c) => c.request?.items.some((i) => i.act === "aws.ec2.instance.isolate"));
      if (!exposed) {
        expect(defendCase).toBeUndefined();
        return;
      }
      expect(defendCase).toBeDefined();
      if (defendCase === undefined) return;
      expect(defendCase.request?.items.map((i) => i.act)).toEqual(["aws.ec2.instance.isolate"]);
      const hostActor = defendCase.actors.find((a) => a.exact?.kind === "ec2.instance");
      expect(defendCase.request?.items[0]?.actor_id).toBe(hostActor?.actor_id);
      expect(hostActor?.exact).toMatchObject({
        kind: "ec2.instance",
        vpc_id: VPC_ID,
        target: { type: "ec2.instance", instance_id: EDGE_INSTANCE_ID },
      });

      // Preview in live snapshot is non-signable and marked live_before_act.
      const snap = readSnapshot(bucket.getJson(stateKeys.liveSnapshot(instance)));
      expect(snap.ok).toBe(true);
      if (snap.ok) {
        const preview = (snap.value.previews ?? []).find((p) => p.case_id === defendCase.case_id);
        expect(preview?.signable).toBe(false);
        expect(preview?.steps).toEqual([
          expect.objectContaining({ act: "aws.ec2.instance.isolate", dry_run: "not_run", check: "live_before_act" }),
        ]);
      }
    },
    240_000,
  );

  it.each([
    [
      "activity predates the baseline vulnerable-package observation",
      { guardDutyInstanceActivity: { at: at(T0 - 3_600_000), instanceId: EDGE_INSTANCE_ID } },
    ],
    [
      "instance launch time is after the baseline package observation (recreated host)",
      {
        guardDutyInstanceActivity: { at: at(T0 + 3_600_000), instanceId: EDGE_INSTANCE_ID },
        edgeLaunchTime: at(T0 + 1_800_000),
      },
    ],
    [
      "activity names another AWS account",
      { guardDutyInstanceActivity: { at: at(T0 + 3_600_000), instanceId: EDGE_INSTANCE_ID, account: "999999999999" } },
    ],
    [
      "activity names a different EC2 instance",
      { guardDutyInstanceActivity: { at: at(T0 + 3_600_000), instanceId: "i-0ed9e0ed9e0ed9e99" } },
    ],
    [
      "activity names a different AWS Region",
      { guardDutyInstanceActivity: { at: at(T0 + 3_600_000), instanceId: EDGE_INSTANCE_ID, region: "us-west-2" } },
    ],
    [
      "GuardDuty finding is archived",
      { guardDutyInstanceActivity: { at: at(T0 + 3_600_000), instanceId: EDGE_INSTANCE_ID, archived: true } },
    ],
    [
      "activity timestamp is malformed",
      {
        guardDutyInstanceActivity: {
          at: at(T0 + 3_600_000),
          instanceId: EDGE_INSTANCE_ID,
          eventFirstSeen: "not-a-timestamp",
        },
      },
    ],
  ])(
    "refuses to elevate or draft EC2 isolation when %s",
    async (_why, day1Scenario) => {
      const { out, bucket, instance } = await runDays(feed, undefined, 2, {
        scenario: (day) => ({ vulnExposure: {}, ...(day === 1 ? day1Scenario : {}) }),
      });
      const day = out[1];
      if (day === undefined) throw new Error("two runs");
      const doc = viewOf(bucket, instance, day.run_id);
      const edge = doc.view.items.find((i) => i.match.resource === EDGE_INSTANCE_ID);
      expect(edge?.facts.exploited).toBe("wild");
      expect(check(day.rules, "V-047", "EXPLOITATION_HERE")?.findings_open ?? 0).toBe(0);
      const caseKeys = [...bucket.objects.keys()].filter((k) => k.startsWith(`wardensec/${instance}/proposals/cases/`));
      const parsedCases = caseKeys
        .map((k) => parseCaseForDefend(Buffer.from(bucket.objects.get(k) ?? []).toString("utf8")))
        .filter((r) => r.ok)
        .map((r) => r.value);
      expect(parsedCases.some((c) => c.request?.items.some((i) => i.act === "aws.ec2.instance.isolate"))).toBe(false);
    },
    240_000,
  );

  it("refuses to elevate or draft EC2 isolation when activity timestamp equals the baseline package observed_at", async () => {
    let priorObservedAt: string | undefined;
    const { out, bucket, instance } = await runDays(
      feed,
      (day, b, inst) => {
        if (day !== 1) return;
        const snapKey = [...b.objects.keys()].find(
          (k) => k.startsWith(`wardensec/${inst}/snapshots/`) && k.endsWith(".json.gz"),
        );
        const snapBuf = snapKey === undefined ? undefined : b.objects.get(snapKey);
        if (snapBuf === undefined) throw new Error("baseline snapshot missing");
        const snap = JSON.parse(gunzipSync(snapBuf).toString("utf8")) as {
          evidence?: { kind?: string; observed_at?: string }[];
        };
        const times = new Set(
          (snap.evidence ?? [])
            .filter((e) => e.kind === "sw.package" && typeof e.observed_at === "string")
            .map((e) => e.observed_at as string),
        );
        expect(times.size).toBe(1);
        priorObservedAt = [...times][0];
        expect(priorObservedAt).toBeDefined();
      },
      2,
      {
        scenario: (day) => ({
          vulnExposure: {},
          ...(day === 1 && priorObservedAt !== undefined
            ? { guardDutyInstanceActivity: { at: priorObservedAt, instanceId: EDGE_INSTANCE_ID } }
            : {}),
        }),
      },
    );
    expect(priorObservedAt).toBeDefined();
    const day = out[1];
    if (day === undefined) throw new Error("two runs");
    const doc = viewOf(bucket, instance, day.run_id);
    const edge = doc.view.items.find((i) => i.match.resource === EDGE_INSTANCE_ID);
    expect(edge?.facts.exploited).toBe("wild");
    expect(check(day.rules, "V-047", "EXPLOITATION_HERE")?.findings_open ?? 0).toBe(0);
    const caseKeys = [...bucket.objects.keys()].filter((k) => k.startsWith(`wardensec/${instance}/proposals/cases/`));
    const parsedCases = caseKeys
      .map((k) => parseCaseForDefend(Buffer.from(bucket.objects.get(k) ?? []).toString("utf8")))
      .filter((r) => r.ok)
      .map((r) => r.value);
    expect(parsedCases.some((c) => c.request?.items.some((i) => i.act === "aws.ec2.instance.isolate"))).toBe(false);
  }, 240_000);
});
