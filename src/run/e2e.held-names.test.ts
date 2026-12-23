import { describe, expect, it } from "vitest";
import { SG_ID } from "../collectors/aws/__fixtures__/ec2.js";
import type { TrailEvent } from "../collectors/aws/trail-event.js";
import { type EvidenceRecord, eidFor, type InstanceId, type RunId, stateKeys } from "../model/index.js";
import { sha256Hex } from "../model/primitives.js";
import { RunContain } from "../model/run-contain.js";
import { StateStore } from "../state/s3.js";
import { type Estate, HOME_REGION, HUB, makeOfflineEstate, PLANT, TRAIL_ARN } from "./__fixtures__/estate.js";
import { LIVE_INSTANCE, liveRun } from "./__fixtures__/live-runs.js";
import { compositionOf } from "./composition.js";
import { casesOf, investigationOf } from "./steps/common.js";
import { serialiseTickRecords, tickCycleId, tickRecordsKey } from "./tick-records.js";

// A change check files findings on records another run read: here a security group and a role a five-minute
// check read again after writes changed them, each under a side table of its own. The hourly read that files them names
// each by what it read itself (the writes' own requests), never by this run's entry of the held record's number, and
// naming changes no finding's key, facts, severity or case, nor Defend's targets.

const HOUR = 60 * 60 * 1000;
const TIMEOUT = 240_000;
type Run = Awaited<ReturnType<typeof liveRun>>;

// The group with SSH opened to anywhere and the role trusting an outside account, as a read of the planted estate holds
// them.
async function plantedReads(): Promise<EvidenceRecord[]> {
  const twin = makeOfflineEstate();
  twin.scenario.plants = true;
  const read = await liveRun(twin, 1);
  const role = eidFor("iam.role", HUB, "global", PLANT.ROLE_ID);
  return read.artifacts.evidence.filter((r) => r.kind === "ec2.security_group" || r.eid === role);
}

// What the five-minute check wrote: the account's resources after the writes, each record read under a table of its
// own, so each carries a number this run's table holds for something else.
async function tickRead(estate: Estate, full: Run, agoMs: number): Promise<void> {
  const now = estate.clock.now();
  estate.scenario.plants = true;
  const records = (await plantedReads()).map(
    (r, i): EvidenceRecord => ({
      ...r,
      resource: { ...r.resource, handle: `res-${i + 1}` as EvidenceRecord["resource"]["handle"] },
      observed_at: new Date(now - agoMs).toISOString() as EvidenceRecord["observed_at"],
    }),
  );
  const store = new StateStore({
    s3: estate.bucket.client,
    bucket: "unused",
    instance_id: LIVE_INSTANCE as InstanceId,
  });
  const cycle = tickCycleId(now - agoMs, full.run_id as RunId);
  estate.bucket.objects.set(
    `${store.withProfile("full").prefix}/${tickRecordsKey(cycle)}`,
    new TextEncoder().encode(serialiseTickRecords({ v: 1, cycle, records, gone: [] })),
  );
}

function write(n: number, at: number, source: string, name: string, request: Record<string, string>): TrailEvent {
  return {
    eventVersion: "1.09",
    eventID: `6c1d2e3f-4051-4a62-8b73-00000000a00${n}`,
    eventTime: new Date(at).toISOString(),
    eventName: name,
    eventSource: `${source}.amazonaws.com`,
    awsRegion: HOME_REGION,
    readOnly: false,
    sourceIPAddress: "198.51.100.40",
    userAgent: "aws-cli/2.17.0 md/awscrt#0.20 os/linux",
    recipientAccountId: HUB,
    userIdentity: {
      type: "IAMUser",
      principalId: "AIDAEXAMPLEHELDNAMES1",
      arn: `arn:aws:iam::${HUB}:user/ops-admin`,
      accountId: HUB,
      accessKeyId: "AKIAEXAMPLEHELDNAME1",
      userName: "ops-admin",
    },
    requestParameters: request,
    responseElements: null,
  } as TrailEvent;
}

const opened = (r: Run) =>
  r.artifacts.findings.filter((f) => f.rule_id === "V-051" && f.facts.check === "sg_admin_world");

async function boardOf(estate: Estate, r: Run) {
  const store = new StateStore({
    s3: estate.bucket.client,
    bucket: "unused",
    instance_id: LIVE_INSTANCE as InstanceId,
  });
  return await store.withProfile("log").getDashboardRunInput(r.run_id as RunId);
}

function containOf(estate: Estate, r: Run): RunContain | null {
  const key = stateKeys.runContain({ instance_id: LIVE_INSTANCE, profile: "log" } as never, r.run_id as RunId);
  const bytes = estate.bucket.objects.get(key);
  return bytes === undefined ? null : RunContain.parse(JSON.parse(Buffer.from(bytes).toString("utf8")));
}

describe("an hourly read's finding on a record a five-minute check read", () => {
  it(
    "names the security group by the rule write's own request, and keeps the run's keys and targets",
    async () => {
      const estate = makeOfflineEstate();
      const full = await liveRun(estate, 1);
      estate.clock.advance(HOUR / 4);
      // The first change check after the full scan sets the change checks' baseline.
      await liveRun(estate, 2, { again: true, profile: "log" });
      estate.clock.advance(HOUR / 2);
      await tickRead(estate, full, 20 * 60_000);
      const at = estate.clock.now() - 21 * 60_000;
      estate.scenario.history = [
        write(1, at, "ec2", "AuthorizeSecurityGroupIngress", { groupId: SG_ID }),
        write(2, at, "iam", "UpdateAssumeRolePolicy", { roleName: PLANT.ROLE_NAME, policyDocument: "{}" }),
      ];
      const hourly = await liveRun(estate, 3, { again: true, profile: "log" });
      const [f] = opened(hourly);
      expect(f?.state).toBe("NEW");
      const board = await boardOf(estate, hourly);
      const row = board?.findings.find((x) => x.fid === f?.finding_id);
      expect(row?.resources).toEqual([expect.objectContaining({ type: "AWS::EC2::SecurityGroup", name: SG_ID })]);
      // The role the trust write named by its bare name, by its ARN in that account.
      const trust = board?.findings.find((x) => x.rule_id === "V-009" && x.title.startsWith("Third-party role trust"));
      expect(trust?.resources).toEqual([
        expect.objectContaining({ type: "AWS::IAM::Role", name: `arn:aws:iam::${HUB}:role/${PLANT.ROLE_NAME}` }),
      ]);
      // The stopped trail, a held record of the full scan, by the StopLogging call's own name for it.
      const trail = board?.findings.find((x) => x.rule_id === "V-002");
      expect(trail?.resources).toEqual([expect.objectContaining({ type: "AWS::CloudTrail::Trail", name: TRAIL_ARN })]);
      // What the case and the agents read is this run's numbering: the group by this run's handle for it.
      const store = investigationOf(compositionOf(hourly.artifacts))?.store;
      const inStore = store?.findings.get(f?.finding_id as never);
      expect(
        inStore?.resources.map((r) => String(compositionOf(hourly.artifacts).handles.expand(r.handle)?.text)),
      ).toEqual([SG_ID]);
      const keys = hourly.artifacts.findings
        .map(
          (x) =>
            `${x.rule_id} ${x.fingerprint} ${x.severity.assigned} ${sha256Hex(JSON.stringify(x.facts)).slice(0, 12)}`,
        )
        .sort();
      const targets = containOf(estate, hourly)?.findings.map((x) => ({ id: x.finding_id, targets: x.targets }));
      const cases = (casesOf(compositionOf(hourly.artifacts))?.cases ?? [])
        .map((c) => `${c.case.case_id} ${[...c.case.findings].sort().join(",")}`)
        .sort();
      // The finding keys, severities and facts, the cases and Defend's targets: pinned as the release's main line gives
      // them for these inputs. Naming a resource changes none of them.
      expect(keys).toEqual([
        "V-002 5263cc6809dc4345bd66f1a24415119099554118741ac5bc24971c4f445e363a info be0c6523d80e",
        "V-003 f316040c12ca146dd1cad19a36bf86b2a853208944a1107bc75f236fa561bb4e info 260710b63ed7",
        "V-009 70507e0d726f09498a1bcaa0bd8e90f8e0fd03d1a4f0110fa3260fd50db4f1d2 high 4952a8ce05c0",
        "V-009 d32fd6dc31ee5a7d31d47f878779522f265b3f5602b96f3892daaf79b2472ccf critical 777a07535b4b",
        "V-012 79cedb8468cf188bc531dc7f415fbdb1dfaf78dc2ed576f5099a9c4206b13701 info 94b8a5d4bdea",
        "V-017a c33187eac357fe3497c82438a24d051bfc4d6dff64e51315d52b3e3f0b24c8f1 info 8c20c6b9eecc",
        "V-022 fa94d97bf14da778e3e69ae7dbcce662eaf1cdc7d5b815959eeb4d24611eafda info 2a8ae29bee2b",
        "V-051 8259191d6e8f86ae95d6b673983cf8d8f44ab5a7eb6799eec5a6910a8addf60f medium bc1acf143058",
      ]);
      expect(cases).toEqual(["70507e0d726f09498a1bcaa0bd8e90f8e0fd03d1a4f0110fa3260fd50db4f1d2 f/8ZRrJVwGhW"]);
      // The access-entry event identifies its IAM caller, but supplies no pinned EKS entry to suspend.
      const access = hourly.artifacts.findings.find((x) => x.rule_id === "V-012");
      expect(access?.finding_id).toBe("f/9CVH5e5VL8");
      expect(targets?.some((x) => x.id === access?.finding_id)).toBe(false);
      expect(targets).toEqual([
        {
          id: "f/HMuYQSFV5s",
          targets: [
            { cloud: "aws", account: HUB, region: "global", type: "iam.user", arn: `arn:aws:iam::${HUB}:user/alice` },
          ],
        },
      ]);
    },
    TIMEOUT,
  );
});
