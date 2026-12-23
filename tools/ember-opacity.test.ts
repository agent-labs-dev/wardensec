import { readdirSync, readFileSync } from "node:fs";
import { AccessAnalyzerClient } from "@aws-sdk/client-accessanalyzer";
import { AccountClient } from "@aws-sdk/client-account";
import { AthenaClient } from "@aws-sdk/client-athena";
import { CloudTrailClient, LookupEventsCommand } from "@aws-sdk/client-cloudtrail";
import { CloudWatchClient } from "@aws-sdk/client-cloudwatch";
import { CloudWatchLogsClient } from "@aws-sdk/client-cloudwatch-logs";
import { EC2Client } from "@aws-sdk/client-ec2";
import { EKSClient } from "@aws-sdk/client-eks";
import { EventBridgeClient } from "@aws-sdk/client-eventbridge";
import { GuardDutyClient } from "@aws-sdk/client-guardduty";
import { IAMClient } from "@aws-sdk/client-iam";
import { KMSClient } from "@aws-sdk/client-kms";
import { OrganizationsClient } from "@aws-sdk/client-organizations";
import { RDSClient } from "@aws-sdk/client-rds";
import { S3Client } from "@aws-sdk/client-s3";
import { S3ControlClient } from "@aws-sdk/client-s3-control";
import { SecretsManagerClient } from "@aws-sdk/client-secrets-manager";
import { SNSClient } from "@aws-sdk/client-sns";
import { STSClient } from "@aws-sdk/client-sts";
import { mockClient } from "aws-sdk-client-mock";
import { beforeAll, describe, expect, it } from "vitest";
import { makeCtx, offlineClients } from "../src/collectors/aws/__fixtures__/context.js";
import { CUSTOMER_KEY_ID } from "../src/collectors/aws/__fixtures__/kms.js";
import { collectCloudTrailEvents } from "../src/collectors/aws/cloudtrail-events.js";
import { QUERY_TEXT } from "../src/collectors/aws/eks-audit-queries.js";
import * as streamQueries from "../src/collectors/aws/trail-stream-queries.js";
import { PLANTED } from "../src/collectors/k8s/__fixtures__/cluster.js";
import { makeEstate } from "../src/config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../src/config/load.js";
import { planKeySweep } from "../src/embers/sweep.js";
import { createObsLogger } from "../src/log.js";
import { GLOBAL_REGION } from "../src/model/primitives.js";
import {
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  HOME_REGION,
  HUB,
  makeOfflineEstate,
  PLANT,
} from "../src/run/__fixtures__/estate.js";
import { runLifecycle } from "../src/run/lifecycle.js";
import { buildStages } from "../src/run/stages.js";

// Ember opacity: no request any collector builds names an ember. An ember set is injected over the replay estate's own
// resources (a live key, a customer role, a principal the EKS reads enumerate, a customer KMS key, plus a parameter and
// a secret), every request every collector sends in a full run is captured at the SDK, and no ember id, ARN, name or
// key id may appear in any parameter, query string or body, except inside a uniform enumeration: the same request sent
// for every peer alike (every key, every key of KMS, every access entry), so that the request never singles a decoy
// out. The key sweep is held to the same rule.

const ROLE_NAME = "iac-deploy";
const SECRET_NAME = "prod/payments/api";
const PARAM_NAME = "/prod/db/password";
const EMBER_TOKENS: readonly string[] = [
  PLANTED.AWS_ACCESS_KEY_ID,
  PLANT.ACCESS_KEY_ID,
  `arn:aws:iam::${HUB}:role/${ROLE_NAME}`,
  ROLE_NAME,
  PLANT.ACCESS_ENTRY_PRINCIPAL,
  CUSTOMER_KEY_ID,
  `arn:aws:ssm:${HOME_REGION}:${HUB}:parameter${PARAM_NAME}`,
  PARAM_NAME,
  `arn:aws:secretsmanager:${HOME_REGION}:${HUB}:secret:${SECRET_NAME}-Ab12Cd`,
  SECRET_NAME,
];

// Every SDK client the image builds (src/aws/clients.ts). aws-sdk-client-mock stubs `send` on each prototype.
const CLIENTS = {
  AccessAnalyzerClient,
  AccountClient,
  AthenaClient,
  CloudTrailClient,
  CloudWatchClient,
  CloudWatchLogsClient,
  EC2Client,
  EKSClient,
  EventBridgeClient,
  GuardDutyClient,
  IAMClient,
  KMSClient,
  OrganizationsClient,
  RDSClient,
  S3Client,
  S3ControlClient,
  SecretsManagerClient,
  SNSClient,
  STSClient,
} as const;

interface Sent {
  client: string;
  command: string;
  input: unknown;
}

interface StubLike {
  getCalls(): { args: unknown[]; returnValue: unknown }[];
}

function stubCalls(): { client: string; call: { args: unknown[]; returnValue: unknown } }[] {
  const out: { client: string; call: { args: unknown[]; returnValue: unknown } }[] = [];
  for (const [client, cls] of Object.entries(CLIENTS)) {
    const send = (cls.prototype as unknown as { send?: Partial<StubLike> }).send;
    if (typeof send?.getCalls !== "function") continue;
    for (const call of (send as StubLike).getCalls()) out.push({ client, call });
  }
  return out;
}

function sentRequests(): Sent[] {
  return stubCalls().map(({ client, call }) => {
    const cmd = call.args[0] as { constructor: { name: string }; input?: unknown };
    return { client, command: cmd.constructor.name, input: cmd.input ?? {} };
  });
}

// Every string AWS answered in the run: what a collector learned from a wholesale read rather than from anywhere else.
async function answeredValues(): Promise<Set<string>> {
  const out = new Set<string>();
  for (const { call } of stubCalls()) {
    let answer: unknown;
    try {
      answer = await call.returnValue;
    } catch {
      continue;
    }
    for (const v of leaves(answer).values()) out.add(v);
  }
  return out;
}

// path → string leaf, with Dates and numbers as text.
function leaves(v: unknown, path = "$", out = new Map<string, string>()): Map<string, string> {
  if (v instanceof Date) out.set(path, v.toISOString());
  else if (v instanceof Uint8Array) out.set(path, Buffer.from(v).toString("utf8"));
  else if (Array.isArray(v)) {
    for (const [i, x] of v.entries()) leaves(x, `${path}[${i}]`, out);
  } else if (v !== null && typeof v === "object") {
    for (const [k, x] of Object.entries(v as Record<string, unknown>)) leaves(x, `${path}.${k}`, out);
  } else if (v !== undefined) out.set(path, String(v));
  return out;
}

const naming = (s: string): boolean => EMBER_TOKENS.some((t) => s.includes(t));

/**
 * The requests that name an ember, each with whether it sits in a uniform enumeration: requests of one command whose
 * every other field is equal form a group; the group is uniform when it holds more than one value at the naming
 * fields and every value is asked the same number of times.
 */
function opacityViolations(sent: readonly Sent[], answered: ReadonlySet<string> = new Set()): string[] {
  const groups = new Map<string, Map<string, number>>();
  const shaped = sent.map((s) => {
    const l = leaves(s.input);
    const hot = [...l.entries()].filter(([, v]) => naming(v)).map(([p]) => p);
    const hotSet = new Set(hot);
    const shape = JSON.stringify([
      s.client,
      s.command,
      [...l.entries()].map(([p, v]) => [p, hotSet.has(p) || /Token|Marker/i.test(p) ? "*" : v]),
    ]);
    // The peers' own values at the same paths.
    const value = JSON.stringify(hot.map((p) => l.get(p)));
    return { s, hot, shape, value, l };
  });
  // Every request's value at each shape's naming paths, so a peer naming no ember is counted with the rest.
  const hotPaths = new Map<string, string[]>();
  for (const x of shaped) if (x.hot.length > 0) hotPaths.set(x.shape, x.hot);
  for (const x of shaped) {
    for (const [shape, paths] of hotPaths) {
      const asIf = JSON.stringify([
        x.s.client,
        x.s.command,
        [...x.l.entries()].map(([p, v]) => [p, paths.includes(p) || /Token|Marker/i.test(p) ? "*" : v]),
      ]);
      if (asIf !== shape) continue;
      const vals = groups.get(shape) ?? new Map<string, number>();
      const v = JSON.stringify(paths.map((p) => x.l.get(p)));
      vals.set(v, (vals.get(v) ?? 0) + 1);
      groups.set(shape, vals);
    }
  }
  const bad: string[] = [];
  for (const x of shaped.filter((y) => y.hot.length > 0)) {
    const vals = groups.get(x.shape) ?? new Map<string, number>();
    const counts = new Set(vals.values());
    // A group of one is an enumeration of one only when AWS itself listed the value to the run: the request then
    // follows a wholesale read (one key, one customer key of its kind) and names nothing the listing did not.
    const listed = x.hot.every((p) => answered.has(x.l.get(p) ?? ""));
    const uniform = counts.size === 1 && (vals.size >= 2 || listed);
    if (!uniform) bad.push(`${x.s.client}.${x.s.command} ${x.hot.join(",")}`);
  }
  return [...new Set(bad)];
}

describe("ember opacity", () => {
  it("no query text the stream or audit readers send can name an ember", () => {
    const texts: string[] = [];
    const collect = (v: unknown): void => {
      if (typeof v === "string") texts.push(v);
      else if (v !== null && typeof v === "object") for (const x of Object.values(v)) collect(x);
    };
    collect(streamQueries);
    collect(QUERY_TEXT);
    expect(texts.length).toBeGreaterThan(10);
    for (const t of texts) expect(naming(t), t.slice(0, 80)).toBe(false);
  });

  it("no collector can reach an ember identifier: only the input-free sweep plan is importable from the embers tree", () => {
    const dirs = ["src/collectors", "src/run"];
    const offenders: string[] = [];
    for (const dir of dirs) {
      for (const f of readdirSync(new URL(`../${dir}/`, import.meta.url), { recursive: true })) {
        const rel = `${dir}/${String(f)}`;
        if (!rel.endsWith(".ts") || rel.endsWith(".test.ts") || rel.includes("__fixtures__")) continue;
        const text = readFileSync(new URL(`../${rel}`, import.meta.url), "utf8");
        for (const m of text.matchAll(/from "([^"]*embers\/[^"]+)"/g)) {
          if (!/embers\/sweep\.js$/.test(m[1] ?? "")) offenders.push(`${rel} -> ${m[1]}`);
        }
      }
    }
    expect(offenders).toEqual([]);
  });

  it("the checker refuses a request that singles one value out, and accepts a uniform enumeration", () => {
    const peer = "AKIA" + "PEERKEY000000001";
    const lookup = (v: string, extra: Record<string, unknown> = {}): Sent => ({
      client: "CloudTrailClient",
      command: "LookupEventsCommand",
      input: { LookupAttributes: [{ AttributeKey: "AccessKeyId", AttributeValue: v }], ...extra },
    });
    expect(opacityViolations([lookup(PLANTED.AWS_ACCESS_KEY_ID)])).toHaveLength(1);
    expect(opacityViolations([lookup(PLANTED.AWS_ACCESS_KEY_ID), lookup(peer)])).toEqual([]);
    // Uniform in kind but not in shape: the decoy gets more pages than its peer.
    expect(opacityViolations([lookup(PLANTED.AWS_ACCESS_KEY_ID, { MaxResults: 50 }), lookup(peer)])).toHaveLength(1);
    // A lone request is an enumeration of one only for a value AWS listed to the run.
    expect(opacityViolations([lookup(PLANTED.AWS_ACCESS_KEY_ID)], new Set([PLANTED.AWS_ACCESS_KEY_ID]))).toEqual([]);
    // Asked twice where the peer is asked once.
    expect(
      opacityViolations([lookup(PLANTED.AWS_ACCESS_KEY_ID), lookup(PLANTED.AWS_ACCESS_KEY_ID), lookup(peer)]),
    ).toHaveLength(1);
  });

  describe("over a full run of the replay estate", () => {
    let sent: Sent[] = [];
    let answered: Set<string> = new Set();
    beforeAll(async () => {
      const estate = makeOfflineEstate();
      const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
      const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
      // makeOfflineEstate installed the mocks; the run's requests are the stubs' whole history.
      await runLifecycle({
        config,
        log: createObsLogger({ level: "silent" }),
        env: ENV,
        paths,
        clock: estate.clock,
        random: deterministicRandom(),
        ...buildStages(estate.deps(0)),
      });
      sent = sentRequests();
      answered = await answeredValues();
    }, 60_000);

    it("captured the run's requests across the collectors", () => {
      const clients = new Set(sent.map((s) => s.client));
      for (const c of ["IAMClient", "CloudTrailClient", "KMSClient", "EKSClient", "S3Client"])
        expect(clients).toContain(c);
      // The estate's own resources were asked about: the injected set is not vacuous.
      expect(sent.some((s) => naming(JSON.stringify([...leaves(s.input).values()])))).toBe(true);
    });

    it("no request names an ember outside a uniform enumeration", () => {
      expect(opacityViolations(sent, answered)).toEqual([]);
    });
  });

  it("the key sweep names a decoy key only as one of every Active key, each asked alike", async () => {
    const ct = mockClient(CloudTrailClient);
    try {
      ct.on(LookupEventsCommand).resolves({ Events: [] });
      const keys = [
        { AccessKeyId: PLANTED.AWS_ACCESS_KEY_ID, Status: "Active" },
        ...Array.from({ length: 9 }, (_, i) => ({
          AccessKeyId: `AKIA${String(i).padStart(16, "7")}`,
          Status: "Active",
        })),
      ];
      const { ctx, sink } = makeCtx({ region: GLOBAL_REGION });
      await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
        lookup_seconds_per_scope: 900,
        now: "2026-09-08T06:00:00.000Z",
        key_sweep: planKeySweep(keys, "run-1"),
      });
      const swept = sentRequests().filter((s) => s.client === "CloudTrailClient");
      expect(swept.some((s) => JSON.stringify(s.input).includes(PLANTED.AWS_ACCESS_KEY_ID))).toBe(true);
      expect(opacityViolations(swept)).toEqual([]);
    } finally {
      ct.restore();
    }
  });
});
