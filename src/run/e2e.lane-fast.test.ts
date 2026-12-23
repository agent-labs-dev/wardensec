import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { renderContainPanel } from "../console/pages/defend-review.js";
import { consoleReaders } from "../console/readers.js";
import { ConsoleStore } from "../console/store.js";
import { containOptions } from "../defend/contain.js";
import { objectLine, parseLaneMessage } from "../lane/event.js";
import { createObsLogger } from "../log.js";
import type { LoadedConfig } from "../model/config.js";
import type { EvidenceRecord, RunId } from "../model/index.js";
import type { JsonValue } from "../model/primitives.js";
import { StateStore } from "../state/s3.js";
import {
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  HOME_REGION,
  HUB,
  healthyDeadmanReads,
  installAwsMocks,
  makeOfflineEstate,
} from "./__fixtures__/estate.js";
import { type RunResult, runLifecycle } from "./lifecycle.js";
import { buildStages } from "./stages.js";
import { TICK_PERIOD_MS, type TriggerCall } from "./tick.js";
import { serialiseTickRecords, tickCycleId, tickRecordsKey } from "./tick-records.js";

// Unit A (lane-fast) end to end: the full run holds the board; the lane's drain wrote a trail stop into its objects;
// a tick that counted it as fresh starts a change check, which reads those objects (never LookupEvents), dials no other
// collector, and files the finding through the production stages: policy, lifecycle, the log board. Only the gate's
// answer is stood in for; the triggered verdict itself is the gate's own (gate.test.ts).

const log = createObsLogger({ level: "silent" });
const LOG_YAML = `${ESTATE_CONFIG_YAML}scan:\n  profile: log\n`;
const TIMEOUT = 180_000;
const TRAIL = `arn:aws:cloudtrail:${HOME_REGION}:${HUB}:trail/lane-trail`;
const CREATED_USER = `arn:aws:iam::${HUB}:user/backdoor`;
const CREATED_ROLE = `arn:aws:iam::${HUB}:role/backdoor-role`;

interface LaneCall {
  name: string;
  source: string;
  params: Record<string, unknown>;
  resources?: { type: string; ARN: string; accountId: string }[];
  response?: Record<string, unknown>;
}

const STOP: LaneCall = {
  name: "StopLogging",
  source: "cloudtrail.amazonaws.com",
  params: { name: TRAIL },
  resources: [{ type: "AWS::CloudTrail::Trail", ARN: TRAIL, accountId: HUB }],
};

// One drained object holding these calls, one line each, a second apart.
function laneObject(at: string, calls: readonly LaneCall[] = [STOP]): Uint8Array {
  const lines = calls.map((c, i) => {
    const n = (0xaa + i).toString(16).padStart(12, "0");
    const when = new Date(Date.parse(at) + i * 1000).toISOString();
    const p = parseLaneMessage(
      JSON.stringify({
        version: "0",
        id: `a1b2c3d4-0000-4000-8000-${n}`,
        "detail-type": "AWS API Call via CloudTrail",
        source: `aws.${c.source.split(".")[0]}`,
        account: HUB,
        time: when,
        region: HOME_REGION,
        resources: [],
        detail: {
          eventVersion: "1.09",
          eventID: `00000000-0000-4000-8000-${n}`,
          eventTime: when,
          eventName: c.name,
          eventSource: c.source,
          awsRegion: HOME_REGION,
          readOnly: false,
          recipientAccountId: HUB,
          userIdentity: { type: "AssumedRole", arn: `arn:aws:sts::${HUB}:assumed-role/ops/mallory` },
          requestParameters: c.params,
          ...(c.resources === undefined ? {} : { resources: c.resources }),
          ...(c.response === undefined ? {} : { responseElements: c.response }),
        },
      }),
      { accounts: new Set([HUB]), regions: new Set([HOME_REGION]) },
    );
    if (!p.ok) throw new Error(`fixture rejected: ${p.reason}`);
    return objectLine(p.event, { queue: "lane", messageId: `m-${n}` });
  });
  return gzipSync(Buffer.from(`${lines.join("\n")}\n`, "utf8"));
}

const stamp = (ms: number) =>
  new Date(ms)
    .toISOString()
    .replace(/[-:]/gu, "")
    .replace(/\.\d{3}Z$/u, "Z");
const hourPath = (ms: number) => new Date(ms).toISOString().slice(0, 13).replace(/[-T]/gu, "/");

describe("a tick's trigger, end to end (lane-fast)", () => {
  it(
    "the change check a tick started reads the lane's objects, dials nothing else, and files the trail stop",
    async () => {
      const estate = makeOfflineEstate();
      const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
      const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
      const round = (n: number, cfg: LoadedConfig, over: { tick?: TriggerCall } = {}): Promise<RunResult> => {
        installAwsMocks(estate.clock, estate.scenario);
        return runLifecycle({
          config: cfg,
          log,
          env: ENV,
          paths,
          clock: estate.clock,
          random: deterministicRandom(`lane-fast-${n}`),
          ...buildStages(estate.deps(n)),
          gate: () =>
            Promise.resolve(
              over.tick === undefined
                ? { run: true, trigger: "scheduled", sentence: "Scheduled run." }
                : { run: true, trigger: "tick", sentence: "A tick asked." },
            ),
          ...(over.tick === undefined ? {} : { lane: over.tick }),
        });
      };
      const full = await round(1, config);
      expect(full.state).not.toBe("FAILED");
      // The hourly check (LookupEvents) leaves the change checks' board the triggered one files onto: here, one standing
      // finding, a pager topic nobody is subscribed to.
      estate.clock.advance(30 * 60_000);
      estate.deadman = {
        ...healthyDeadmanReads(),
        listSubscriptionsByTopic: () => Promise.resolve({ Subscriptions: [] }),
      };
      const logConfig = loadConfig({
        paths: makeEstate({ modelsLock: null, config: LOG_YAML }),
        env: {},
        needs: NEEDS_RUN,
      });
      const hourly = await round(2, logConfig);
      const standing = hourly.artifacts.findings.filter((f) => f.state !== "RESOLVED").map((f) => f.finding_id);
      expect(standing.length).toBeGreaterThan(0);

      // The drain persisted the stop four minutes ago, where the state prefix keeps the lane's objects.
      estate.clock.advance(10 * 60_000);
      const now = estate.clock.now();
      const store = new StateStore({
        s3: estate.bucket.client,
        bucket: config.config.state.bucket,
        instance_id: config.config.instance_id,
        log,
      });
      const drained = now - 4 * 60_000;
      const key = `${store.prefix}/events/${hourPath(drained)}/${stamp(drained)}-0a0b0c0d-0000.ndjson.gz`;
      estate.bucket.objects.set(key, laneObject(new Date(drained - 60_000).toISOString()));

      const mark = Math.floor(now / TICK_PERIOD_MS) * TICK_PERIOD_MS;
      const triggered = await round(3, logConfig, {
        tick: { mark, window: { from: mark - TICK_PERIOD_MS, to: mark }, fresh: 1, last_triggered_mark: null },
      });
      expect(triggered.gate?.trigger).toBe("tick");
      const receipts = triggered.artifacts.receipts;
      // The lane's own receipt, once, and every events cell answered from it with no LookupEvents call.
      expect(receipts.filter((r) => r.collector === "trail-stream")).toHaveLength(1);
      const events = receipts.filter((r) => r.collector === "cloudtrail-events");
      expect(events.length).toBeGreaterThan(0);
      expect(events.every((r) => r.api_calls === 0)).toBe(true);
      // No ec2, GuardDuty or audit-stream read: those wait for the hourly check.
      for (const c of ["ec2", "guardduty", "eks-audit"] as const) {
        expect(receipts.filter((r) => r.collector === c).every((r) => r.status === "SKIPPED")).toBe(true);
      }
      const stop = triggered.artifacts.findings.filter((f) => f.rule_id === "V-002" && f.state === "NEW");
      expect(stop).toHaveLength(1);
      // It only adds: what the hourly check filed stays on the board, none of it closed, resolved or new again.
      const after = new Map(triggered.artifacts.findings.map((f) => [f.finding_id, f.state]));
      for (const id of standing) expect(["PERSISTING", "UNOBSERVED"]).toContain(after.get(id));
      expect(standing).not.toContain(stop[0]?.finding_id);
    },
    TIMEOUT,
  );

  it(
    "V-009, V-003 (user and role) and V-051 through one triggered run; the hourly after it files none of them again",
    async () => {
      const estate = makeOfflineEstate();
      const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
      const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
      const logConfig = loadConfig({
        paths: makeEstate({ modelsLock: null, config: LOG_YAML }),
        env: {},
        needs: NEEDS_RUN,
      });
      const round = (n: number, cfg: LoadedConfig, tick?: TriggerCall): Promise<RunResult> => {
        installAwsMocks(estate.clock, estate.scenario);
        return runLifecycle({
          config: cfg,
          log,
          env: ENV,
          paths,
          clock: estate.clock,
          random: deterministicRandom(`lane-fast-b-${n}`),
          ...buildStages(estate.deps(n)),
          gate: () =>
            Promise.resolve(
              tick === undefined
                ? { run: true, trigger: "scheduled", sentence: "Scheduled run." }
                : { run: true, trigger: "tick", sentence: "A tick asked." },
            ),
          ...(tick === undefined ? {} : { lane: tick }),
        });
      };
      const full = await round(1, config);
      expect(full.state).not.toBe("FAILED");
      estate.clock.advance(30 * 60_000);
      await round(2, logConfig);

      estate.clock.advance(10 * 60_000);
      const now = estate.clock.now();
      const store = new StateStore({
        s3: estate.bucket.client,
        bucket: config.config.state.bucket,
        instance_id: config.config.instance_id,
        log,
      });
      const drained = now - 4 * 60_000;
      const key = `${store.prefix}/events/${hourPath(drained)}/${stamp(drained)}-0a0b0c0d-0000.ndjson.gz`;
      const outside = "999988887777";
      estate.bucket.objects.set(
        key,
        laneObject(new Date(drained - 60_000).toISOString(), [
          {
            name: "UpdateAssumeRolePolicy",
            source: "iam.amazonaws.com",
            params: {
              roleName: "deploy",
              policyDocument: JSON.stringify({
                Version: "2012-10-17",
                Statement: [
                  { Effect: "Allow", Principal: { AWS: `arn:aws:iam::${outside}:root` }, Action: "sts:AssumeRole" },
                ],
              }),
            },
          },
          {
            name: "CreateUser",
            source: "iam.amazonaws.com",
            params: { userName: "backdoor" },
            response: { user: { userName: "backdoor", arn: CREATED_USER } },
          },
          {
            name: "CreateRole",
            source: "iam.amazonaws.com",
            params: { roleName: "backdoor-role" },
            response: { role: { roleName: "backdoor-role", arn: CREATED_ROLE } },
          },
        ]),
      );
      // The tick refreshed a held group after an AuthorizeSecurityGroupIngress: SSH from the world, kept as a tick
      // record the run lays over the held snapshot.
      const sg = full.artifacts.evidence.find((r) => r.kind === "ec2.security_group") as EvidenceRecord;
      const material = sg.material as { IpPermissions: JsonValue[] };
      const opened: EvidenceRecord = {
        ...sg,
        ahash: "1".repeat(64) as EvidenceRecord["ahash"],
        observed_at: new Date(now - 3 * 60_000).toISOString() as EvidenceRecord["observed_at"],
        material: {
          ...material,
          IpPermissions: [
            { IpProtocol: "tcp", FromPort: 22, ToPort: 22, IpRanges: [{ CidrIp: "0.0.0.0/0", CidrIp_v4prefixlen: 0 }] },
            ...material.IpPermissions,
          ],
        },
      };
      const fullStore = store.withProfile("full");
      const cycle = tickCycleId(now - 3 * 60_000, full.run_id as RunId);
      estate.bucket.objects.set(
        `${fullStore.prefix}/${tickRecordsKey(cycle)}`,
        new TextEncoder().encode(serialiseTickRecords({ v: 1, cycle, records: [opened], gone: [] })),
      );

      const mark = Math.floor(now / TICK_PERIOD_MS) * TICK_PERIOD_MS;
      const triggered = await round(3, logConfig, {
        mark,
        window: { from: mark - TICK_PERIOD_MS, to: mark },
        fresh: 4,
        last_triggered_mark: null,
      });
      expect(triggered.gate?.trigger).toBe("tick");
      const fresh = triggered.artifacts.findings.filter((f) => f.state === "NEW");
      const codes = fresh.map((f) => `${f.rule_id} ${String(f.facts.code ?? f.facts.check)}`).sort();
      expect(codes).toEqual(
        expect.arrayContaining([
          "V-003 NEW_ROLE_BY_NON_DEPLOYER",
          "V-003 NEW_USER_BY_NON_DEPLOYER",
          "V-009 trust_event",
          "V-051 sg_admin_world",
        ]),
      );
      // The finding page's Contain panel, read as the console reads it: each created principal is planned on its own.
      const consoleStore = new ConsoleStore(store, config, () => new Date(estate.clock.now()));
      const reads = consoleReaders({
        state: store,
        defendOn: () => Promise.resolve(true),
        dashboard: () => consoleStore.dashboard(),
        nowMs: () => estate.clock.now(),
      });
      for (const [code, arn] of [
        ["NEW_ROLE_BY_NON_DEPLOYER", CREATED_ROLE],
        ["NEW_USER_BY_NON_DEPLOYER", CREATED_USER],
      ] as const) {
        const f = fresh.find((x) => x.rule_id === "V-003" && x.facts.code === code);
        const facts = f === undefined ? null : await reads.defend.facts(f.finding_id);
        const options = facts === null ? [] : containOptions(facts, "eks");
        expect(options.map((o) => o.items[0]?.target.arn)).toContain(arn);
        const page = renderContainPanel({ path: `/${f?.finding_id}`, options, intent: "i", why: null });
        expect(page).toContain("Plan this one action");
      }
      // The run skipped iam and ec2 by profile, and still judged the held IAM join and the group's tick record.
      for (const c of ["ec2", "iam"] as const) {
        expect(triggered.artifacts.receipts.filter((r) => r.collector === c).every((r) => r.status === "SKIPPED")).toBe(
          true,
        );
      }
      // The hourly check two minutes on reads LookupEvents up to 15 minutes before it, which does not reach these
      // events: it closes none of them and files none NEW again (diff/lifecycle.ts window_to).
      estate.clock.advance(2 * 60_000);
      const hourly = await round(4, logConfig);
      const byId = new Map(hourly.artifacts.findings.map((f) => [f.finding_id, f.state]));
      for (const f of fresh.filter((x) => x.mode === "log")) expect(byId.get(f.finding_id)).toBe("PERSISTING");
      expect(hourly.artifacts.findings.filter((f) => f.state === "NEW").map((f) => f.finding_id)).not.toEqual(
        expect.arrayContaining(fresh.map((f) => f.finding_id)),
      );
    },
    TIMEOUT,
  );
});
