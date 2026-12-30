// biome-ignore lint/style/noRestrictedImports: test-only OpenSSL creates a short-lived TLS identity for the HTTPS fixture.
import { execFileSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import dns from "node:dns";
import { once } from "node:events";
import { readFileSync, rmSync } from "node:fs";
import { createServer, get, type OutgoingHttpHeaders } from "node:http";
import { createServer as createTlsServer } from "node:https";
import { type AddressInfo, connect } from "node:net";
import { join } from "node:path";
import { Readable } from "node:stream";
import { getCACertificates, setDefaultCACertificates } from "node:tls";
import { CloudWatchClient, DescribeAlarmsCommand } from "@aws-sdk/client-cloudwatch";
import { CloudWatchLogsClient, DescribeLogStreamsCommand } from "@aws-sdk/client-cloudwatch-logs";
import { IAMClient, ListRoleTagsCommand } from "@aws-sdk/client-iam";
import {
  GetObjectCommand,
  type GetObjectCommandInput,
  type GetObjectCommandOutput,
  HeadObjectCommand,
  ListObjectsV2Command,
  ListObjectVersionsCommand,
  PutObjectCommand,
  type PutObjectCommandInput,
  S3Client,
} from "@aws-sdk/client-s3";
import {
  GetSecretValueCommand,
  type GetSecretValueCommandInput,
  SecretsManagerClient,
} from "@aws-sdk/client-secrets-manager";
import { mockClient } from "aws-sdk-client-mock";
import type { DestinationStream } from "pino";
import { describe, expect, it, vi } from "vitest";
import { outcomeIndexKey, unsentBytes, unsentKey } from "../applier/outcome.js";
import {
  FIXTURE_OUTCOME,
  fixtureLedger,
  fixtureObjects,
  MemoryReleaseObjects,
  trustOutcome,
} from "../authority/__fixtures__/trust-release.js";
import { evidenceOf } from "../authority/evidence.js";
import type { FoldState } from "../authority/kernel/fold.js";
import { setupCommitment } from "../authority/kernel/genesis.js";
import { removalStackDigest } from "../authority/kernel/kinds/removal-stacks.js";
import { GENESIS_TAG } from "../authority/read.js";
import { readChart, renderChart } from "../chart/render.js";
import * as cliAuthority from "../cli/authority.js";
import { egressCommandWith } from "../cli/egress.js";
import type { CommandContext } from "../cli/types.js";
import { ECS_ALB_KEY_PROXY_ENV, ECS_ALB_KEY_TUNNEL_REGION_ENV, ecsAlbKeyProxyHost } from "../egress/alb-key-route.js";
import { eksRemovalScan, inventory } from "../footprint/__fixtures__/uninstall.js";
import { whySentence } from "../footprint/why.js";
import {
  A,
  B,
  BUILT_IN,
  Bucket as StockedBucket,
  release as stockedRelease,
  stock as stockRelease,
} from "../gate/__fixtures__/stocked.js";
import { journalKey } from "../gate/lease.js";
import { fullEnv } from "../install/__fixtures__/value-env.js";
import { retainedPlanKey } from "../install/defend-plan-request.js";
import { REGIONAL_AUDIT_RECEIPTS } from "../install/regional-audit.js";
import { stackRows } from "../install/removal-stack-binding.js";
import { UNINSTALL_STACKS } from "../install/removal-target.js";
import { resolveChartValues } from "../install/values.js";
import { ReceiptTally, serialiseReceipt } from "../lane/receipt.js";
import { createObsLogger } from "../log.js";
import { ledgerRecord, RUN_ID } from "../model/__fixtures__/samples.js";
import {
  Allowlists,
  ConsoleConfig,
  type LoadedConfig,
  PolicyFile,
  SOLO_APPROVALS,
  WardenConfig,
} from "../model/config.js";
import { ConfigInvalidError } from "../model/errors.js";
import { ExitCode } from "../model/exit.js";
import { stateKeys } from "../model/manifest.js";
import { sha256Hex } from "../model/primitives.js";
import { HttpError, request } from "../net/http.js";
import { Clock, notaryDeps } from "../notary/__fixtures__/notary.js";
import { createNotary } from "../notary/handler.js";
import { baseDraft, iso } from "../obs/__fixtures__/telemetry.js";
import { buildTelemetry, encodeTelemetry } from "../obs/telemetry.js";
import { quietAsk } from "../policy/measure.js";
import { baselineFacts } from "../posture/__fixtures__/posture.js";
import { encodePosture } from "../posture/store.js";
import { emptyDashboardInput } from "../render/__fixtures__/dashboard.js";
import { attackedEstate } from "../run/__fixtures__/live-runs.js";
import { ulid as runUlid } from "../run/lifecycle.js";
import * as self from "../run/self.js";
import { manifestFor } from "../state/__fixtures__/fakes.js";
import { getDashboardProposals, putDashboardProposals } from "../state/dashboard-proposals.js";
import { StateStore } from "../state/s3.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { hex, keeperId, Ledger, newKey, ORIGIN, RP_ID, SETUP_CODE } from "../testing/authority-ledger.js";
import type { TrustedTime } from "../time/trusted.js";
import { ALB_ARN, ALB_KID, albKeyPem, albToken } from "./__fixtures__/alb.js";
import { rosterSource } from "./__fixtures__/roster.js";
import { DemoScenario } from "./__fixtures__/scenarios.js";
import { everySection } from "./__fixtures__/settings-pages.js";
import {
  ALICE,
  browserHeaders,
  consoleHarness,
  HIGH,
  seedBoard,
  stubToken,
  stubVerifier,
} from "./__fixtures__/signing.js";
import { albKeyHost } from "./alb.js";
import { type ConsoleIo, gateJournalSource, prepareConsole, proxiedFetch, runConsole } from "./command.js";
import { readLive } from "./live-read.js";
import { caseIn, type LiveSnapshot } from "./model/cases.js";
import { consoleBlock, EDGE_REGION } from "./pages/__fixtures__/console.js";
import { footprintSections } from "./pages/footprint.js";
import { doorFor, emailHmac } from "./roles.js";
import { readFootprint } from "./routes/footprint.js";
import { watchFacts } from "./routes/now.js";
import { handleConsoleRequest } from "./server.js";
import type { RequestContext } from "./types.js";

// A loaded config with the console block as given, checked by the block's own schema but not by the config's
// cross-field rules, so the command's refusals are tested on their own.
function loaded(block: Record<string, unknown>): LoadedConfig {
  const config = WardenConfig.parse({
    state: { bucket: "wardensec-state-123456789012-abcdefgh" },
    admission: { managers: ["system:serviceaccount:gitops:application-controller"] },
  });
  return {
    config: { ...config, console: ConsoleConfig.parse(block) },
    policy: PolicyFile.parse({}),
    allowlists: Allowlists.parse({}),
    suppressions: [],
    invalid_suppressions: [],
    operators: {
      viewers: ["viewer@example.com"],
      operators: [{ email: "op@example.com", credentials: [] }],
      admins: [],
      approvals: { ...SOLO_APPROVALS },
    },
    hashes: { config_hash: "0".repeat(64), suppressions_hash: "0".repeat(64), allowlists_hash: "0".repeat(64) },
    warnings: [],
  };
}

// The one object `warden console` reads before it listens: the install's shared intent key. It is held in memory here,
// with If-None-Match honoured the way S3 honours it, so two prepareConsole calls against one bucket stand for the two
// replicas the deployment runs.
function fakeStateBucket() {
  const objects = new Map<string, Uint8Array>();
  const awsError = (name: string, status: number) =>
    Object.assign(new Error(name), { name, $metadata: { httpStatusCode: status } });
  const mock = mockClient(S3Client);
  mock.on(GetObjectCommand).callsFake((input: GetObjectCommandInput) => {
    const bytes = objects.get(input.Key ?? "");
    if (bytes === undefined) throw awsError("NoSuchKey", 404);
    return {
      Body: Object.assign(Readable.from([Buffer.from(bytes)]), { transformToByteArray: () => Promise.resolve(bytes) }),
      ContentLength: bytes.byteLength,
      ETag: '"etag"',
    } as unknown as GetObjectCommandOutput;
  });
  // The live source's poll is a HEAD: the ETag alone, absent until a put.
  mock.on(HeadObjectCommand).callsFake((input: { Key?: string }) => {
    if (!objects.has(input.Key ?? "")) throw awsError("NotFound", 404);
    return { ETag: '"etag"' };
  });
  mock.on(ListObjectsV2Command).callsFake((input: { Prefix?: string }) => ({
    Contents: [...objects.keys()].filter((k) => k.startsWith(input.Prefix ?? "")).map((Key) => ({ Key })),
    IsTruncated: false,
  }));
  mock.on(PutObjectCommand).callsFake((input: PutObjectCommandInput) => {
    const key = input.Key ?? "";
    if (input.IfNoneMatch === "*" && objects.has(key)) throw awsError("PreconditionFailed", 412);
    objects.set(key, new Uint8Array(input.Body as Uint8Array));
    return { ETag: '"etag"' };
  });
  return { objects, mock, restore: () => mock.restore() };
}

const log = createObsLogger({ level: "silent" });
// stateKeys.consoleIntentKey for the instance the fixture config carries.
const INTENT_KEY = "wardensec/wardensec/console/intent-key.json";
const ENV = { AWS_REGION: EDGE_REGION };
// The wrong-host case trusts its test certificate too, so only hostname verification can reject it.
function testTlsIdentity(hostname: string): { cert: string; key: Buffer } {
  const dir = makeTempDir("warden-test-tls-");
  const keyFile = join(dir, "key");
  try {
    const cert = execFileSync(
      "openssl",
      [
        "req",
        "-new",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-keyout",
        keyFile,
        "-days",
        "1",
        "-subj",
        `/CN=${hostname}`,
        "-addext",
        `subjectAltName=DNS:${hostname}`,
      ],
      { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
    );
    return { cert, key: readFileSync(keyFile) };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const ALB = consoleBlock("alb-cognito");
const HOSTS = { enabled: true, hostname: "wardensec.example.com", signing_hostname: "sign.wardensec.example.com" };

function ctx(block: Record<string, unknown>, env: NodeJS.ProcessEnv = ENV): CommandContext {
  return { command: { name: "console" }, log, config: loaded(block), env };
}

describe("warden console: what it refuses before anything listens", () => {
  it("refuses a console with no provider", async () => {
    await expect(prepareConsole(ctx(HOSTS))).rejects.toThrow(ConfigInvalidError);
    await expect(prepareConsole(ctx(HOSTS))).rejects.toThrow(/no console provider/);
  });

  it("refuses a provider whose keys are incomplete", async () => {
    const edge = ALB.edge as Record<string, unknown>;
    for (const key of Object.keys(edge)) {
      await expect(prepareConsole(ctx({ ...ALB, edge: { ...edge, [key]: null } })), key).rejects.toThrow(
        new RegExp(`alb-cognito needs every console.edge value; missing: ${key}$`),
      );
    }
  });

  it("refuses a load balancer outside the home region", async () => {
    await expect(prepareConsole(ctx(ALB, { AWS_REGION: "us-east-2" }))).rejects.toThrow(
      /the load balancer is in eu-central-1, but this console runs in us-east-2/,
    );
  });

  it("refuses a disabled console, one with no hostname, no config, no home region and a listen address it cannot bind", async () => {
    for (const block of [
      { ...ALB, enabled: false },
      { ...ALB, hostname: null },
    ]) {
      await expect(prepareConsole(ctx(block))).rejects.toThrow(/console\.enabled and console\.hostname/);
    }
    await expect(prepareConsole({ command: { name: "console" }, log, env: ENV })).rejects.toThrow(/config not loaded/);
    await expect(prepareConsole(ctx(ALB, {}))).rejects.toThrow(/home region unset/);
    await expect(prepareConsole(ctx(ALB, { ...ENV, WARDEN_CONSOLE_LISTEN: "localhost:8080" }))).rejects.toThrow(
      /expected <ipv4>:<port>/,
    );
  });

  it("refuses every config before it reaches for the intent key", async () => {
    // Nothing above needs a bucket, and that is the point: a config the console will not serve is refused without a
    // single request. The mock throws on any call, so a refusal that reached S3 would fail here.
    const mock = mockClient(S3Client);
    mock.onAnyCommand().rejects(new Error("prepareConsole must refuse a bad config before any S3 call"));
    try {
      await expect(prepareConsole(ctx(HOSTS))).rejects.toThrow(ConfigInvalidError);
    } finally {
      mock.restore();
    }
  });
});

describe("warden console: where it reads the scan schedule", () => {
  it("builds a Kubernetes reader on EKS and none on ECS, where there is no CronJob to read", async () => {
    const bucket = fakeStateBucket();
    try {
      expect((await prepareConsole(ctx(ALB))).deps.kube).toBeDefined();
      const onEcs: CommandContext = { ...ctx(ALB), config: { ...loaded(ALB), hosting: "ecs" } };
      const { deps } = await prepareConsole(onEcs);
      expect(deps.kube).toBeUndefined();
      expect(deps.config.hosting).toBe("ecs");
    } finally {
      bucket.restore();
    }
  });
});

it("pins the release bucket owner for both listing and reading the gate journal", async () => {
  const bucket = fakeStateBucket();
  try {
    const owner = "123456789012";
    const prefix = "gate/reconcile/";
    const key = journalKey(1);
    const journal = gateJournalSource(new S3Client({ region: EDGE_REGION }), owner, "abcdefgh");
    bucket.objects.set(key, Buffer.from("{}"));
    expect(await journal.list(prefix, 2)).toEqual([key]);
    expect(await journal.get(key)).toEqual(Buffer.from("{}"));
    const scope = { Bucket: `wardensec-release-${owner}-abcdefgh`, ExpectedBucketOwner: owner };
    expect(bucket.mock.commandCalls(ListObjectsV2Command)[0]?.args[0].input).toEqual({
      ...scope,
      Prefix: prefix,
      MaxKeys: 2,
    });
    expect(bucket.mock.commandCalls(GetObjectCommand)[0]?.args[0].input).toEqual({
      ...scope,
      Key: key,
      Range: "bytes=0-1048576",
    });
  } finally {
    bucket.restore();
  }
});

it("reports an absent apply proof as unverified", async () => {
  const bucket = fakeStateBucket();
  const credentials = vi.spyOn(cliAuthority, "awsCredentials").mockResolvedValue({
    accessKeyId: "",
    secretAccessKey: "",
    sessionToken: undefined,
  });
  try {
    const { deps } = await prepareConsole(ctx(ALB));
    if (!deps.authority) throw new Error("missing authority");
    deps.authority.body = async () => null;
    const approval = "b".repeat(64);
    const key = outcomeIndexKey(approval);
    const denied = Object.assign(new Error("AccessDenied"), { name: "AccessDenied" });
    bucket.objects.set(`${key}.backup`, Buffer.from("{}"));
    bucket.mock.on(GetObjectCommand, { Key: key }).rejects(denied);
    await expect(deps.deploymentEvidence?.(approval)).resolves.toBe("unverified");
    expect(bucket.mock.commandCalls(ListObjectsV2Command, { Prefix: key })[0]?.args[0].input).toEqual({
      Bucket: `wardensec-apply-123456789012-${EDGE_REGION}-abcdefgh`,
      ExpectedBucketOwner: "123456789012",
      Prefix: key,
      MaxKeys: 1,
    });
    expect(bucket.mock.commandCalls(GetObjectCommand, { Key: key })).toHaveLength(0);
    bucket.objects.set(key, Buffer.from("{}"));
    await expect(deps.deploymentEvidence?.(approval)).rejects.toThrow("AccessDenied");
    bucket.mock.on(ListObjectsV2Command, { Prefix: key }).rejects(denied);
    await expect(deps.deploymentEvidence?.(approval)).rejects.toThrow("AccessDenied");
  } finally {
    credentials.mockRestore();
    bucket.restore();
  }
});

describe("retained Defend deployment reviews", () => {
  const previous = "a".repeat(64);
  const release = "b".repeat(64);
  const preparation = "c".repeat(64);
  const commitment = "d".repeat(64);
  const state = {
    status: "folded",
    degraded: null,
    trust: { adopted: { release_sha256: release } },
    decisions: [{ kind: "defend.enable", status: "applied", body_sha256: previous, defend_preparation_expires_ms: 1 }],
    defend: { on: { by: previous } },
  } as unknown as FoldState;
  const stage = {
    v: 1,
    stage: "prepare",
    plan_id: "e".repeat(64),
    release_sha256: release,
    retained_stack_id: `arn:aws:cloudformation:${EDGE_REGION}:123456789012:stack/wardensec-defend/one`,
    deployment_intents_sha256: commitment,
    expires: "2026-11-13T00:00:00Z",
  };
  const draft = JSON.stringify({ defend_deployment: stage });
  const prior = JSON.stringify({
    defend_deployment: {
      ...stage,
      stage: "activate",
      preparation_sha256: preparation,
      expires: "2026-11-11T00:00:00Z",
      outputs: {
        DefendVpcId: "vpc",
        DefendEip: "eip",
        DefendStsVpce: "sts",
        DefendStsVpceDns: "dns",
        VerifierSecurityGroupId: "sg",
      },
    },
  });
  const marker = unsentKey(previous);
  const proof = unsentBytes(previous, commitment, preparation);
  const now = Date.parse("2026-11-12T12:30:00Z");
  const current = retainedPlanKey(previous, release, now);
  const preceding = retainedPlanKey(previous, release, now - 3600000);

  it("falls back one hour after an unreadable draft and requires both a valid previous activation and its unsent marker", async () => {
    const bucket = fakeStateBucket();
    vi.useFakeTimers({ toFake: ["Date"], now });
    try {
      const { deps } = await prepareConsole(ctx(ALB));
      const auth = deps.authority;
      if (!auth?.retainedDefendDraft) throw new Error("missing retained review");
      bucket.objects.set(`${current}.other`, Buffer.from(draft));
      bucket.objects.set(preceding, Buffer.from(draft));
      auth.body = async () => prior;
      await expect(auth.retainedDefendDraft(state)).resolves.toBeNull();
      for (const key of [current, marker]) {
        expect(bucket.mock.commandCalls(ListObjectsV2Command, { Prefix: key, MaxKeys: 1 })).toHaveLength(1);
        expect(bucket.mock.commandCalls(GetObjectCommand, { Key: key })).toHaveLength(0);
      }
      bucket.objects.set(marker, proof);
      await expect(auth.retainedDefendDraft(state)).resolves.toBe(draft);
      expect(bucket.mock.commandCalls(GetObjectCommand, { Key: marker })[0]?.args[0].input).toEqual({
        Bucket: `wardensec-apply-123456789012-${EDGE_REGION}-abcdefgh`,
        Key: marker,
        ExpectedBucketOwner: "123456789012",
        Range: "bytes=0-32768",
      });
      bucket.objects.set(current, Buffer.from("{"));
      await expect(auth.retainedDefendDraft(state)).resolves.toBe(draft);
      auth.body = async () => "{";
      await expect(auth.retainedDefendDraft(state)).resolves.toBeNull();
      auth.body = async () => prior;
      bucket.objects.set(preceding, Buffer.from("null"));
      await expect(auth.retainedDefendDraft(state)).resolves.toBeNull();
      bucket.mock.on(ListObjectsV2Command, { Prefix: current }).rejects(new Error("AccessDenied"));
      await expect(auth.retainedDefendDraft(state)).rejects.toThrow("AccessDenied");
    } finally {
      vi.useRealTimers();
      bucket.restore();
    }
  });

  it("bounds unsent markers while streaming and propagates storage failures", async () => {
    const bucket = fakeStateBucket();
    vi.useFakeTimers({ toFake: ["Date"], now });
    try {
      const { deps } = await prepareConsole(ctx(ALB));
      const auth = deps.authority;
      if (!auth?.retainedDefendDraft) throw new Error("missing retained review");
      bucket.objects.set(current, Buffer.from(draft));
      auth.body = async () => prior;
      bucket.objects.set(marker, proof);
      const getMarker = () => bucket.mock.on(GetObjectCommand, { Key: marker });
      for (const ContentLength of [32769, undefined, 1]) {
        const Body = Readable.from([Buffer.alloc(32768), Buffer.from("x")], { autoDestroy: false });
        getMarker().resolves({ Body, ContentLength } as unknown as GetObjectCommandOutput);
        await expect(auth.retainedDefendDraft(state)).resolves.toBeNull();
        expect(Body.destroyed).toBe(true);
        expect(Body.readableDidRead).toBe(ContentLength !== 32769);
      }
      getMarker().resolves({ Body: Readable.from([proof]) } as unknown as GetObjectCommandOutput);
      await expect(auth.retainedDefendDraft(state)).resolves.toBe(draft);
      getMarker().rejects(Object.assign(new Error("AccessDenied"), { name: "AccessDenied" }));
      await expect(auth.retainedDefendDraft(state)).rejects.toThrow("AccessDenied");
    } finally {
      vi.useRealTimers();
      bucket.restore();
    }
  });
});

it("propagates a denied deployment journal listing from the installed console", async () => {
  const bucket = fakeStateBucket();
  try {
    const { deps } = await prepareConsole(ctx(ALB));
    const denied = Object.assign(new Error("AccessDenied"), { name: "AccessDenied" });
    bucket.mock.on(ListObjectsV2Command, { Bucket: "wardensec-release-123456789012-abcdefgh" }).rejects(denied);
    await expect(deps.defendDeployment?.()).rejects.toThrow("AccessDenied");
  } finally {
    bucket.restore();
  }
});

it("reads the Regions' forwarding receipts once for the readers of thirty seconds, and never holds a failed read", async () => {
  const bucket = fakeStateBucket();
  const at = "2026-11-02T10:00:00.000Z";
  vi.useFakeTimers({ toFake: ["Date"], now: Date.parse(at) });
  try {
    const { deps } = await prepareConsole(ctx(ALB));
    const put = (region: string, state: "submitted" | "deployed") =>
      bucket.objects.set(
        `${REGIONAL_AUDIT_RECEIPTS}${region}/1.json`,
        Buffer.from(JSON.stringify({ region, at, state, stack_id: "stack", cause: null, next_step: "wait_for_event" })),
      );
    const regions = ["eu-west-1", "us-west-2"];
    for (const region of regions) put(region, "submitted");
    const states = async () => (await deps.regionalAudit?.())?.map((r) => `${r.region} ${r.state}`);
    const submitted = ["eu-west-1 submitted", "us-west-2 submitted"];
    const requests = () => bucket.mock.calls().length;
    const before = requests();
    expect(await Promise.all([states(), states()])).toEqual([submitted, submitted]);
    // One listing and one object per Region, whoever asks.
    expect(requests() - before).toBe(3);
    put("us-west-2", "deployed");
    vi.setSystemTime(Date.parse(at) + 29_999);
    expect(await states()).toEqual(submitted);
    expect(requests() - before).toBe(3);
    vi.setSystemTime(Date.parse(at) + 30_000);
    expect(await states()).toEqual(["eu-west-1 submitted", "us-west-2 deployed"]);
    expect(requests() - before).toBe(6);
    // A receipt that cannot be read is an error for this reader and a new read for the next one.
    bucket.objects.set(`${REGIONAL_AUDIT_RECEIPTS}eu-west-1/1.json`, Buffer.from("{"));
    vi.setSystemTime(Date.parse(at) + 60_000);
    await expect(states()).rejects.toThrow("unreadable for eu-west-1");
    put("eu-west-1", "deployed");
    expect(await states()).toEqual(["eu-west-1 deployed", "us-west-2 deployed"]);
  } finally {
    vi.useRealTimers();
    bucket.restore();
  }
});

it("splits install alarm requests at one hundred names and reads the final partial batch", async () => {
  const bucket = fakeStateBucket();
  const cloud = mockClient(CloudWatchClient);
  const names = Array.from({ length: 201 }, (_, i) => `wardensec-example-${i}`);
  try {
    vi.spyOn(self, "OWN_ALARMS", "get").mockReturnValue(names as unknown as typeof self.OWN_ALARMS);
    cloud.on(DescribeAlarmsCommand).callsFake(({ AlarmNames }: { AlarmNames: string[] }) => ({
      MetricAlarms: AlarmNames.map((AlarmName) => ({
        AlarmName,
        AlarmArn: `arn:aws:cloudwatch:${EDGE_REGION}:123456789012:alarm:${AlarmName}`,
        StateValue: "OK",
      })),
    }));
    const { deps } = await prepareConsole(ctx(ALB));
    expect((await deps.installAlarms?.())?.alarms?.map((a) => a.name)).toEqual(names);
    expect(cloud.commandCalls(DescribeAlarmsCommand).map((c) => c.args[0].input.AlarmNames?.length)).toEqual([
      100, 100, 1,
    ]);
  } finally {
    cloud.restore();
    bucket.restore();
  }
});

it("reads install alarms by explicit names within the console role", async () => {
  const bucket = fakeStateBucket();
  const cloud = mockClient(CloudWatchClient);
  try {
    const name = self.OWN_ALARMS[0];
    const alarm = {
      AlarmName: name,
      AlarmArn: `arn:aws:cloudwatch:${EDGE_REGION}:123456789012:alarm:${name}`,
      StateValue: "OK" as const,
    };
    cloud.on(DescribeAlarmsCommand).resolves({ MetricAlarms: [alarm] });
    const read = async () => (await prepareConsole(ctx(ALB))).deps.installAlarms?.();
    expect((await read())?.alarms).toMatchObject([{ name, state: "OK" }]);
    const calls = cloud.commandCalls(DescribeAlarmsCommand).map((call) => call.args[0].input);
    expect(calls.flatMap((c) => c.AlarmNames)).toEqual(self.OWN_ALARMS);
    expect(calls).toHaveLength(Math.ceil(self.OWN_ALARMS.length / 100));
    for (const call of calls) {
      expect(call).not.toHaveProperty("AlarmNamePrefix");
      expect(call.AlarmNames?.length).toBeLessThanOrEqual(100);
    }
    for (const response of [
      { NextToken: "more" },
      { MetricAlarms: [{ ...alarm, AlarmArn: "wrong" }] },
      { MetricAlarms: [{}] },
    ]) {
      cloud.on(DescribeAlarmsCommand).resolves(response);
      expect((await read())?.alarms).toBeNull();
    }
  } finally {
    cloud.restore();
    bucket.restore();
  }
});

describe("warden console: the install inventory", () => {
  const KEY = (run: string) => `wardensec/wardensec/footprint/${run}.json`;
  it("wires the installed console to case alert status before the first notice", async () => {
    const bucket = fakeStateBucket();
    try {
      const { deps } = await prepareConsole(ctx(ALB));
      expect(await deps.caseNotices?.()).toMatchObject({ pending: 0, accepted: 0, failed: 0 });
      const at = "2026-10-19T08:00:00.000Z";
      const row = {
        case_id: "a".repeat(64),
        case_sha256: "b".repeat(64),
        kind: "under_attack",
        severity: "critical",
        since: at,
        source_profile: "full",
        source_run_id: "01J9Q7ZZZZZZZZZZZZZZZZZZZZ",
        detected_at: at,
        committed_at: at,
        attempt_at: at,
      };
      const key = "wardensec/wardensec/notify/case-outbox.json";
      bucket.objects.set(
        key,
        Buffer.from(
          JSON.stringify({
            v: 1,
            checked: [],
            closed: [],
            discovery: "complete",
            cursors: {},
            rows: [
              { ...row, id: "c".repeat(64), state: "provider_accepted", acknowledged_at: at },
              {
                ...row,
                id: "d".repeat(64),
                state: "failed",
                tries: Array.from({ length: 8 }, () => ({ at, outcome: "send_failed" })),
              },
            ],
          }),
        ),
      );
      expect(await deps.caseNotices?.()).toMatchObject({ pending: 0, accepted: 1, failed: 1 });
      bucket.objects.set(key, Buffer.from("{}"));
      expect(await deps.caseNotices?.()).toBe("unread");
    } finally {
      bucket.restore();
    }
  });

  it("passes reconcile-journaled sign_in_callbacks from the release bucket as deps.signInCallbacks", async () => {
    const bucket = fakeStateBucket();
    try {
      const { deps } = await prepareConsole(ctx(ALB));
      expect(deps.signInCallbacks).toBeTypeOf("function");
      expect(await deps.signInCallbacks?.()).toBeNull();
      const callbacks = [
        "https://wardensec.example.com/oauth2/idpresponse",
        "https://sign.wardensec.example.com/oauth2/idpresponse",
        "https://wardensec.example.com/sign-in/passkey/return",
      ];
      bucket.objects.set(
        journalKey(1),
        new TextEncoder().encode(
          JSON.stringify({
            v: 1,
            seq: 1,
            at_ms: Date.parse("2026-10-19T08:00:00.000Z"),
            outcome: "ran",
            records: [],
            plans: [],
            written: {},
            drift: [],
            refusals: [],
            sign_in_callbacks: callbacks,
          }),
        ),
      );
      expect(await deps.signInCallbacks?.()).toEqual(callbacks);
    } finally {
      bucket.restore();
    }
  });

  it("reads the newest inventory the full sweep stored, and Install > Footprint draws it", async () => {
    const bucket = fakeStateBucket();
    try {
      const older = { ...inventory(), at: "2026-10-19T08:00:00.000Z" };
      const newer = inventory({ defend: true });
      bucket.objects.set(KEY("01JAB3C4D5E6F7G8H9J0K1M2N3"), new TextEncoder().encode(JSON.stringify(older)));
      bucket.objects.set(KEY("01JAB3C4D5E6F7G8H9J0K1M2N4"), new TextEncoder().encode(JSON.stringify(newer)));
      const { deps } = await prepareConsole(ctx(ALB));
      expect(deps.footprint).toBeDefined();
      const read = await readFootprint({ deps });
      expect(read).toEqual({ kind: "inventory", inventory: newer });
      const html = footprintSections(read);
      expect(html).toContain(whySentence("hub/StateBucket"));
      expect(html).toContain("Defend");
    } finally {
      bucket.restore();
    }
  });

  it("says none written yet before any sweep has, and could not read for an object that is not the shape", async () => {
    const bucket = fakeStateBucket();
    try {
      const { deps } = await prepareConsole(ctx(ALB));
      expect(await readFootprint({ deps })).toEqual({ kind: "none" });
      bucket.objects.set(KEY("01JAB3C4D5E6F7G8H9J0K1M2N3"), new TextEncoder().encode('{"v":1}'));
      expect(await readFootprint({ deps })).toEqual({ kind: "unread" });
    } finally {
      bucket.restore();
    }
  });
});

describe("warden console: the live cases and the chat", () => {
  const LIVE_KEY = "wardensec/wardensec/live/snapshot.json";

  it("shows the cases a run wrote, answers the chat from them, and says not running before any run wrote one", async () => {
    // A fixture run through the production stages writes the snapshot; the console's bucket then holds those bytes.
    const { estate } = await attackedEstate();
    const bytes = estate.bucket.objects.get(LIVE_KEY) as Uint8Array;
    const bucket = fakeStateBucket();
    try {
      const { deps } = await prepareConsole(ctx(ALB));
      expect(deps.live).toBeDefined();
      expect(deps.chat).toBeDefined();
      expect((await readLive({ deps })).kind).toBe("none");
      bucket.objects.set(LIVE_KEY, bytes);
      const read = await readLive({ deps });
      expect(read.kind).toBe("ok");
      const snap = read.kind === "ok" ? read.snap : null;
      const attack = snap?.cases.find((c) => c.status === "active_attack");
      if (attack === undefined) throw new Error("Expected the case the scanner wrote");
      expect(caseIn(snap as LiveSnapshot, attack.case_id)?.headline.length).toBeGreaterThan(0);
      deps.identity = stubVerifier("alb-cognito");
      const people = rosterSource([ALICE]);
      const state = await people.fold();
      let enabled = true;
      deps.people = {
        ...people,
        fold: async () => ({ ...state, policy: { ...state.policy, "llm.enabled": enabled } }),
      };
      const post = async (q: string) => {
        const intent = deps.intents.issue(`sub-${ALICE}`, "chat", deps.clock().getTime());
        const headers = browserHeaders(deps.identity, ALICE, "POST", "/api/chat");
        headers.host = deps.config.config.console.hostname as string;
        headers.origin = `https://${headers.host}`;
        const r = await handleConsoleRequest(
          { method: "POST", url: "/api/chat", headers, body: new URLSearchParams({ intent, q }).toString() },
          deps,
        );
        expect(r.status).toBe(200);
        return JSON.parse(r.body) as { intent: string; html: string; plan_id: string | null };
      };
      expect((await post("stop them")).intent).toBe("intercept");
      enabled = false;
      expect((await post("stop them")).html).toContain("outside what Chat answers");
      expect((await post(`What happened in case ${attack.case_id}?`)).html).toContain(`href="/c/${attack.case_id}"`);
      const created = snap?.cases.flatMap((c) => c.evidence).find((e) => e.fields.some((f) => f.field === "roleName"));
      expect(created).toBeDefined();
      const role = created?.fields.find((f) => f.field === "roleName")?.value.estate;
      expect((await post(`Who created role ${role}?`)).html).toContain(`#ev-${created?.id.slice(3)}`);
      let wall = Date.parse("2026-10-19T14:00:00Z");
      const scenario = new DemoScenario("attack", { wall: () => wall });
      wall = scenario.clock.start + 120_000;
      const ready = await scenario.snapshot();
      const plan = ready.cases.find((c) => c.status === "active_attack")?.response.contain_plan_id;
      expect(plan).toBeTruthy();
      // The deployed source has no plan-control port.
      expect(deps.live).not.toHaveProperty("controlPlan");
      deps.live = scenario;
      enabled = true;
      expect(await post("stop them")).toMatchObject({ intent: "intercept", plan_id: plan });
      enabled = false;
      expect(await post("stop them")).toMatchObject({ intent: "explain", plan_id: null });
    } finally {
      bucket.restore();
    }
  }, 60_000);

  // the snapshot is written before the ledger step, so the run that wrote it may have no run record.
  it("does not count a live snapshot's read when the run that wrote it could not write its run record", async () => {
    const { estate } = await attackedEstate();
    const bytes = estate.bucket.objects.get(LIVE_KEY) as Uint8Array;
    const bucket = fakeStateBucket();
    try {
      const { deps } = await prepareConsole(ctx(ALB));
      bucket.objects.set(LIVE_KEY, bytes);
      const read = await readLive({ deps });
      const snap = read.kind === "ok" ? read.snap : null;
      expect(snap).not.toBeNull();
      const s = snap as LiveSnapshot;
      // One request lists the runs once, so each read below is a request of its own.
      const req = () => ({ deps, now: new Date(Date.parse(s.at) + 60_000) }) as unknown as RequestContext;
      expect((await watchFacts(req(), s, null)).lastCompleteAt).toBe(s.now.last_full_read_at);
      const runId = s.version.split(".")[0] as string;
      const marker = {
        v: 1,
        run_id: runId,
        instance_id: "wardensec",
        profile: "full",
        state: "COMPLETE",
        at: s.at,
        failed: ["ledger"],
        codes: ["LEDGER_WRITE_FAILED"],
      };
      bucket.objects.set(
        `wardensec/wardensec/runs/${runId}.unrecorded.json`,
        new TextEncoder().encode(JSON.stringify(marker)),
      );
      // A run that reached its ledger step wrote its start marker first; the listing counts nothing without one.
      bucket.objects.set(`wardensec/wardensec/runs/${runId}.started.json`, new TextEncoder().encode("{}"));
      const facts = await watchFacts(req(), s, null);
      expect(facts.lastCompleteAt).toBeNull();
      expect(facts.unrecorded).toBe(1);
    } finally {
      bucket.restore();
    }
  }, 60_000);
});

describe("warden console: starting", () => {
  // Cloudflare Access is deleted; alb-cognito is the one provider.
  it.each(["alb-cognito"] as const)(
    "starts under %s with that provider's verifier, on an injected listener",
    async (provider) => {
      const lines: string[] = [];
      const destination: DestinationStream = {
        write: (msg: string) => {
          lines.push(msg);
        },
      };
      const listened: [number, string][] = [];
      const io: ConsoleIo = {
        listen: (_server, port, host) => {
          listened.push([port, host]);
          return Promise.resolve();
        },
        stopped: () => Promise.resolve(),
      };
      const c = {
        ...ctx(ALB),
        log: createObsLogger({ level: "info", destination }),
      };
      const bucket = fakeStateBucket();
      try {
        const { deps, host, port } = await prepareConsole(c);
        expect([deps.identity.provider, deps.identity.header, host, port]).toEqual([
          provider,
          "x-amzn-oidc-data",
          "0.0.0.0",
          8080,
        ]);
        expect(await runConsole(c, io)).toEqual({ kind: "exit", code: ExitCode.OK });
        expect(listened).toEqual([[8080, "0.0.0.0"]]);
        const parsed = lines.map((l) => JSON.parse(l) as Record<string, unknown>);
        expect(parsed.find((l) => l.msg === "console.listening")).toMatchObject({
          port: 8080,
          provider,
          operators: 1,
          viewers: 1,
        });
        // The boot line names the key by its id and how this replica came by it. The key itself is never written down.
        expect(parsed.find((l) => l.msg === "console.intent_key")).toMatchObject({
          intent_key: deps.intents.keyId,
          source: "written",
        });
        const stored = JSON.parse(Buffer.from(bucket.objects.get(INTENT_KEY) as Uint8Array).toString("utf8")) as {
          key: string;
        };
        expect(lines.join("\n")).not.toContain(stored.key);
      } finally {
        bucket.restore();
      }
    },
  );

  // The defect this replaced. The deployment runs two replicas behind a load balancer with no stickiness, so a form
  // rendered by one pod is submitted to the other about half the time. While each pod generated its own intent key that
  // POST could not verify, and the refusal read as a CSRF attack rather than as load balancing.
  it("gives both replicas of an install one intent key, so a form rendered by one verifies on the other", async () => {
    const bucket = fakeStateBucket();
    try {
      const now = Date.now();
      const podA = (await prepareConsole(ctx(ALB))).deps;
      const podB = (await prepareConsole(ctx(ALB))).deps;
      const token = podA.intents.issue("sub-op", "draft:config", now);
      expect(podB.intents.verify(token, "sub-op", "draft:config", now + 1_000)).toBe(true);
      expect(podB.intents.check(token, "sub-op", "draft:config", now + 1_000)).toEqual({ ok: true });
      expect(podB.intents.keyId).toBe(podA.intents.keyId);
      // The same key makes the sink's per-person daily chat cap count a person once rather than once per pod.
      expect(podB.intents.actorHash("sub-op")).toBe(podA.intents.actorHash("sub-op"));
      // One object, written once: the second replica read what the first wrote rather than replacing it, which would
      // have refused every form the first had already issued.
      expect([...bucket.objects.keys()]).toEqual([INTENT_KEY]);
    } finally {
      bucket.restore();
    }
  });

  it("does not start when the intent key can be neither read nor written", async () => {
    // A replica that cannot get the install's key would sign with one of its own and refuse the other replica's forms
    // silently. Crash-looping says so in one place instead, and the console cannot read a finding without S3 anyway.
    const mock = mockClient(S3Client);
    mock.on(GetObjectCommand).rejects(Object.assign(new Error("AccessDenied"), { name: "AccessDenied" }));
    try {
      await expect(prepareConsole(ctx(ALB))).rejects.toThrow(/AccessDenied/);
    } finally {
      mock.restore();
    }
  });
});

describe("proxiedFetch", () => {
  it("fetches through the request helper and hands back a Response the verifiers read, following no redirect", async () => {
    const server = createServer((req, res) => {
      if (req.url === "/key") {
        res.writeHead(200, { "content-type": "application/x-pem-file" });
        res.end("-----BEGIN PUBLIC KEY-----");
      } else if (req.url === "/moved") {
        res.writeHead(302, { location: "https://example.com/" });
        res.end();
      } else if (req.url === "/empty") {
        res.writeHead(204);
        res.end();
      } else {
        res.writeHead(404);
        res.end("no");
      }
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const { port } = server.address() as AddressInfo;
    try {
      const fetchFn = proxiedFetch({});
      const ok = await fetchFn(`http://127.0.0.1:${port}/key`, { method: "GET" });
      expect([ok.status, ok.headers.get("content-type"), await ok.text()]).toEqual([
        200,
        "application/x-pem-file",
        "-----BEGIN PUBLIC KEY-----",
      ]);
      const moved = await fetchFn(`http://127.0.0.1:${port}/moved`, { method: "GET", redirect: "error" });
      expect([moved.status, moved.headers.get("location")]).toEqual([302, "https://example.com/"]);
      expect((await fetchFn(`http://127.0.0.1:${port}/empty`, { method: "GET" })).status).toBe(204);
      expect((await fetchFn(`http://127.0.0.1:${port}/other`, { method: "GET" })).status).toBe(404);
    } finally {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});

// A busy egress proxy is retried once, after a short wait, inside the key fetch's own deadline; a second busy answer,
// a policy refusal, or no time left is the existing refusal, never another try.
describe("proxiedFetch and a busy egress proxy", () => {
  const busy = () => new HttpError("ProxyDenied", "busy", { status: 503, refusal: "EGRESS_BUSY" });
  const ok = { status: 200, headers: { "content-type": "text/plain" }, body: Buffer.from("key") };
  function harness(answers: (() => unknown)[], clock = { t: 0 }) {
    const calls: { timeoutMs: number | undefined }[] = [];
    const waits: number[] = [];
    const fetchFn = proxiedFetch(
      {},
      {
        request: (_url, options) => {
          calls.push({ timeoutMs: options?.timeoutMs });
          const next = answers.shift();
          if (next === undefined) throw new Error("no more answers");
          try {
            return Promise.resolve(next() as never);
          } catch (e) {
            return Promise.reject(e);
          }
        },
        sleep: (ms) => {
          waits.push(ms);
          clock.t += ms;
          return Promise.resolve();
        },
        now: () => clock.t,
      },
    );
    return { fetchFn, calls, waits };
  }

  it("retries one busy answer after a wait, within the deadline, and returns the second answer", async () => {
    const h = harness([
      () => {
        throw busy();
      },
      () => ok,
    ]);
    const res = await h.fetchFn("https://keys.example/k", { method: "GET" });
    expect([res.status, await res.text()]).toEqual([200, "key"]);
    expect(h.calls).toHaveLength(2);
    expect(h.waits).toHaveLength(1);
    // The second try has only what is left of the one deadline.
    expect((h.calls[1]?.timeoutMs ?? 0) + (h.waits[0] ?? 0)).toBeLessThanOrEqual(h.calls[0]?.timeoutMs ?? 0);
  });

  it("gives the existing refusal after a second busy answer, and never retries a policy refusal", async () => {
    const twice = harness([
      () => {
        throw busy();
      },
      () => {
        throw busy();
      },
    ]);
    await expect(twice.fetchFn("https://keys.example/k", { method: "GET" })).rejects.toMatchObject({
      code: "ProxyDenied",
      refusal: "EGRESS_BUSY",
    });
    expect(twice.calls).toHaveLength(2);
    const denied = harness([
      () => {
        throw new HttpError("ProxyDenied", "denied", { status: 403, refusal: "EGRESS_HOST_REFUSED" });
      },
    ]);
    await expect(denied.fetchFn("https://keys.example/k", { method: "GET" })).rejects.toMatchObject({
      refusal: "EGRESS_HOST_REFUSED",
    });
    expect(denied.calls).toHaveLength(1);
    expect(denied.waits).toEqual([]);
  });

  it("does not retry when the busy answer came too late to try again inside the deadline", async () => {
    const clock = { t: 0 };
    const late = harness(
      [
        () => {
          clock.t += 9_900;
          throw busy();
        },
      ],
      clock,
    );
    await expect(late.fetchFn("https://keys.example/k", { method: "GET" })).rejects.toMatchObject({
      refusal: "EGRESS_BUSY",
    });
    expect(late.calls).toHaveLength(1);
  });
});

// The door reads only the ledger, so a prepareConsole that wires no ledger leaves a deployed console answering 503 to
// everyone. These boot prepareConsole against an install recorded as AWS would answer it: the
// authority bucket's versions, the hub role's commitment tag and the people key in Secrets Manager, each through the
// SDK client the console itself builds.
describe("warden console: the authority and the door", () => {
  const ACCOUNT = "123456789012";
  const AUTHORITY_BUCKET = `wardensec-authority-${ACCOUNT}-wardensec-g01`;
  const PEOPLE_SECRET = "wardensec/abcdefgh/people-key";
  const STATE_BUCKET = "wardensec-state-123456789012-abcdefgh";
  // The install's own release bucket, which setup stocks with the running release before the console is deployed.
  const OWN_RELEASE_BUCKET = "wardensec-release-123456789012-abcdefgh";
  const STOCKED_RELEASE = fixtureObjects().running.release_sha256;
  const KEY = Buffer.alloc(32, 7);
  const KEEPER = "op@example.com";
  const READER = "viewer@example.com";
  const STRANGER = "stranger@example.com";

  // Genesis founds the install with KEEPER as its one keeper and READER as a viewer, under the people key above.
  function recordedLedger(): Ledger {
    const L = new Ledger(ACCOUNT, "wardensec");
    const k1 = keeperId(1);
    L.genesis([newKey(k1)], undefined, {
      keeper: { keeper_id: k1, email_hmac: emailHmac(KEY, KEEPER), display: "Op" },
      people: [{ email_hmac: emailHmac(KEY, READER), display: "Vi", role: "viewer" }],
    });
    return L;
  }

  function recordedInstall(
    L: Ledger,
    opts: {
      hubError?: string;
      peopleKey?: "ok" | "denied";
      release?: { bucket: string; objects: MemoryReleaseObjects };
      // answer listings of the install's state bucket from `state`, as S3 does; absent, it answers none.
      stateListing?: boolean;
    } = {},
  ) {
    const state = new Map<string, Uint8Array>();
    const modified = new Map<string, number>();
    const awsError = (name: string, status: number) =>
      Object.assign(new Error(name), { name, $metadata: { httpStatusCode: status } });
    const s3 = mockClient(S3Client);
    let lists = 0;
    s3.on(ListObjectVersionsCommand).callsFake((input: { Bucket?: string }) => {
      if (input.Bucket !== AUTHORITY_BUCKET) throw awsError("AccessDenied", 403);
      lists += 1;
      if (opts.hubError) throw awsError(opts.hubError, opts.hubError === "AccessDenied" ? 403 : 429);
      return {
        IsTruncated: false,
        Versions: L.hub.map((v) => ({
          Key: v.key,
          VersionId: v.version_id,
          LastModified: new Date(v.lm),
          Size: v.size,
          ETag: v.etag,
          StorageClass: v.storage_class,
        })),
        DeleteMarkers: [],
      };
    });
    const rel = opts.release ?? { bucket: OWN_RELEASE_BUCKET, objects: fixtureObjects().store };
    s3.on(ListObjectsV2Command).callsFake(
      (input: { Bucket?: string; Prefix?: string; ExpectedBucketOwner?: string }) => {
        if (opts.stateListing === true && input.Bucket === STATE_BUCKET) {
          return {
            IsTruncated: false,
            Contents: [...state.keys()].filter((k) => k.startsWith(input.Prefix ?? "")).map((Key) => ({ Key })),
          };
        }
        if (rel === undefined || input.Bucket !== rel.bucket || input.ExpectedBucketOwner !== ACCOUNT) {
          throw awsError("AccessDenied", 403);
        }
        return {
          IsTruncated: false,
          Contents: [...rel.objects.objects]
            .filter(([k]) => k.startsWith(input.Prefix ?? ""))
            .map(([Key, o]) => ({ Key, LastModified: new Date(o.lm) })),
        };
      },
    );
    s3.on(GetObjectCommand).callsFake((input: GetObjectCommandInput) => {
      if (rel !== undefined && input.Bucket === rel.bucket) {
        const bytes = rel.objects.objects.get(input.Key ?? "")?.bytes;
        if (bytes === undefined) throw awsError("NoSuchKey", 404);
        return {
          Body: { transformToByteArray: () => Promise.resolve(bytes) },
          ContentLength: bytes.byteLength,
        } as unknown as GetObjectCommandOutput;
      }
      if (input.Bucket === AUTHORITY_BUCKET) {
        const v = L.hub.find((h) => h.key === input.Key && h.version_id === input.VersionId);
        if (v?.bytes === undefined || v.bytes === null) throw awsError("NoSuchKey", 404);
        const bytes = v.bytes;
        return {
          Body: { transformToByteArray: () => Promise.resolve(bytes) },
          ContentLength: bytes.byteLength,
          ObjectLockMode: "COMPLIANCE",
          ObjectLockRetainUntilDate: new Date(v.lm + 11 * 365 * 86_400_000),
        } as unknown as GetObjectCommandOutput;
      }
      const bytes = state.get(input.Key ?? "");
      if (bytes === undefined) throw awsError("NoSuchKey", 404);
      return {
        Body: { transformToByteArray: () => Promise.resolve(bytes) },
        ContentLength: bytes.byteLength,
        ETag: '"etag"',
      } as unknown as GetObjectCommandOutput;
    });
    s3.on(PutObjectCommand).callsFake((input: PutObjectCommandInput) => {
      const key = input.Key ?? "";
      if (input.Bucket === AUTHORITY_BUCKET) throw awsError("AccessDenied", 403);
      if (input.IfNoneMatch === "*" && state.has(key)) throw awsError("PreconditionFailed", 412);
      state.set(key, new Uint8Array(input.Body as Uint8Array));
      return { ETag: '"etag"' };
    });
    // The state bucket's HEAD, as a trusted write asks it first: absent until a put.
    s3.on(HeadObjectCommand).callsFake((input: { Key?: string }) => {
      if (!state.has(input.Key ?? "")) throw awsError("NotFound", 404);
      const at = modified.get(input.Key ?? "");
      return { ETag: '"etag"', ...(at === undefined ? {} : { LastModified: new Date(at) }) };
    });
    const iam = mockClient(IAMClient);
    iam.on(ListRoleTagsCommand).resolves({
      IsTruncated: false,
      Tags: [{ Key: GENESIS_TAG, Value: setupCommitment(SETUP_CODE) ?? "" }],
    });
    // The run ledger's log group exists from the hub stack on; before the first run it lists no streams.
    const logs = mockClient(CloudWatchLogsClient);
    logs.on(DescribeLogStreamsCommand).resolves({ logStreams: [] });
    const sm = mockClient(SecretsManagerClient);
    const secretReads: string[] = [];
    sm.on(GetSecretValueCommand).callsFake((input: GetSecretValueCommandInput) => {
      secretReads.push(input.SecretId ?? "");
      if (opts.peopleKey === "denied" || input.SecretId !== PEOPLE_SECRET) throw awsError("AccessDeniedException", 400);
      return { SecretString: KEY.toString("hex") };
    });
    return {
      lists: () => lists,
      state,
      modified,
      secretReads,
      restore: () => {
        s3.restore();
        iam.restore();
        logs.restore();
        sm.restore();
      },
    };
  }

  it.each(["available", "unavailable", "wrong hostname"] as const)(
    "uses the console entry point and the owned ALB key tunnel with upstream %s",
    async (upstream) => {
      const aws = recordedInstall(recordedLedger());
      const installId = "abcdefgh";
      const generation = "2";
      const proxyHost = ecsAlbKeyProxyHost(installId, generation);
      const keyHost = albKeyHost(EDGE_REGION);
      const rotatedKid = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d";
      const rotated = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
      const keyRequests: string[] = [];
      const lookups: string[] = [];
      const roots = getCACertificates("default");
      const tlsHost = upstream === "wrong hostname" ? "localhost" : keyHost;
      const { cert, key } = testTlsIdentity(tlsHost);
      const keyServer = createTlsServer({ cert, key }, (req, res) => {
        keyRequests.push(`${req.method} ${req.headers.host}${req.url}`);
        if (req.url === `/${ALB_KID}`) res.end(albKeyPem());
        else if (req.url === `/${rotatedKid}`) res.end(albKeyPem(rotated.publicKey));
        else res.writeHead(404).end();
      });
      let ready: () => void = () => undefined;
      let stop: () => void = () => undefined;
      const listening = new Promise<void>((resolve) => {
        ready = resolve;
      });
      const stopped = new Promise<void>((resolve) => {
        stop = resolve;
      });
      // The only DNS mapping in this fixture stands in for the owned Cloud Map registration.
      const lookup = vi.spyOn(dns, "lookup").mockImplementation(((
        host: string,
        options: dns.LookupOptions,
        callback: (error: null, address: string | dns.LookupAddress[], family?: number) => void,
      ) => {
        expect([proxyHost, "127.0.0.1"]).toContain(host);
        if (options.all) callback(null, [{ address: "127.0.0.1", family: 4 }]);
        else callback(null, "127.0.0.1", 4);
      }) as typeof dns.lookup);
      let proxy: ReturnType<ReturnType<typeof egressCommandWith>> | undefined;
      try {
        setDefaultCACertificates([...roots, cert]);
        keyServer.listen(0, "127.0.0.1");
        await once(keyServer, "listening");
        const upstreamPort = (keyServer.address() as AddressInfo).port;
        proxy = egressCommandWith({
          read: () => {
            throw new Error("the key tunnel derives its own allowlist");
          },
          listen: async (server, port) => {
            server.listen(port, "127.0.0.1");
            await once(server, "listening");
            ready();
          },
          stopped: () => stopped,
          proxy: {
            resolve: (host) => {
              lookups.push(host);
              return Promise.resolve(upstream === "unavailable" ? [] : ["192.0.2.5"]);
            },
            dial: (ip, port) => {
              expect([ip, port]).toEqual(["192.0.2.5", 443]);
              return connect(upstreamPort, "127.0.0.1");
            },
          },
        })({
          command: { name: "egress" },
          log,
          env: { ...ENV, [ECS_ALB_KEY_TUNNEL_REGION_ENV]: EDGE_REGION },
        });
        await Promise.race([listening, proxy]);
        await expect(
          request(`https://${albKeyHost("us-east-1")}/${ALB_KID}`, {}, { HTTPS_PROXY: `http://${proxyHost}:3128` }),
        ).rejects.toMatchObject({ code: "ProxyDenied", refusal: "EGRESS_HOST_REFUSED" });
        expect(lookups).toEqual([]);
        const edge = { ...(ALB.edge as object), alb_arn: ALB_ARN };
        const exp = Math.floor(Date.now() / 1000) + 300;
        const token = albToken({ claims: { email: READER }, header: { exp } });
        const env = {
          ...ENV,
          WARDEN_INSTALL_ID: installId,
          WARDEN_INSTALL_GENERATION: generation,
          [ECS_ALB_KEY_PROXY_ENV]: proxyHost,
          NO_PROXY: "*",
        };
        const io: ConsoleIo = {
          async listen(server) {
            server.listen(0, "127.0.0.1");
            await once(server, "listening");
          },
          async stopped(server) {
            const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/`;
            const read = (headers: OutgoingHttpHeaders = {}) =>
              new Promise<{ status: number | undefined; body: string }>((resolve, reject) => {
                get(url, { headers }, (response) => {
                  let body = "";
                  response.setEncoding("utf8");
                  response.on("data", (chunk: string) => {
                    body += chunk;
                  });
                  response.once("end", () => resolve({ status: response.statusCode, body }));
                  response.once("error", reject);
                }).once("error", reject);
              });
            try {
              const headers = { host: String(ALB.hostname) };
              expect(await read()).toEqual({ status: 421, body: "" });
              expect((await read(headers)).status).toBe(401);
              const signedRead = (value: string) => read({ ...headers, "x-amzn-oidc-data": value });
              expect((await signedRead(albToken({ header: { exp, signer: "wrong" } }))).status).toBe(401);
              expect((await signedRead(albToken({ header: { exp, kid: "../wrong" } }))).status).toBe(401);
              expect(lookups).toEqual([]);
              const first = await signedRead(token);
              if (upstream === "available") {
                expect(first.status).toBe(200);
                const next = albToken({
                  key: rotated.privateKey,
                  claims: { email: READER },
                  header: { exp, kid: rotatedKid },
                });
                expect((await signedRead(next)).status).toBe(200);
                expect((await signedRead(token)).status).toBe(200);
                expect(keyRequests).toEqual([`GET ${keyHost}/${ALB_KID}`, `GET ${keyHost}/${rotatedKid}`]);
              } else {
                expect(first).toMatchObject({
                  status: 503,
                  body: expect.stringContaining("Warden cannot check your sign-in"),
                });
                expect(keyRequests).toEqual([]);
              }
              expect(lookups.length).toBeGreaterThan(0);
              expect(lookups.every((host) => host === keyHost)).toBe(true);
            } finally {
              server.closeAllConnections();
              await new Promise<void>((resolve) => server.close(() => resolve()));
            }
          },
        };
        expect(await runConsole(ctx({ ...ALB, edge }, env), io)).toEqual({ kind: "exit", code: ExitCode.OK });
      } finally {
        lookup.mockRestore();
        setDefaultCACertificates(roots);
        keyServer.closeAllConnections();
        await new Promise<void>((resolve) => keyServer.close(() => resolve()));
        stop();
        await proxy;
        aws.restore();
      }
    },
  );

  async function boot(
    L: Ledger,
    opts: {
      hubError?: string;
      peopleKey?: "ok" | "denied";
      env?: NodeJS.ProcessEnv;
      release?: { bucket: string; objects: MemoryReleaseObjects };
      releaseRoot?: { builtInRoot: Uint8Array; allowTestRoots: boolean };
      stateListing?: boolean;
      awsTime?: () => Promise<TrustedTime | null>;
    } = {},
  ) {
    const aws = recordedInstall(L, opts);
    const clock = new Clock(L.t + 60_000);
    const notary = createNotary(
      notaryDeps(L, clock, { bucket: AUTHORITY_BUCKET, instance_id: "wardensec", hub_account_id: ACCOUNT }).deps,
    );
    let invoked = 0;
    const { deps } = await prepareConsole(ctx(ALB, { ...ENV, ...opts.env }), undefined, {
      ...(opts.releaseRoot === undefined ? {} : { releaseRoot: opts.releaseRoot }),
      ...(opts.awsTime === undefined ? {} : { awsTime: opts.awsTime }),
      invoke: (p) => {
        invoked += 1;
        return notary(p);
      },
    });
    // The sign-in is not under test here: a stub verifier reads the same header the real one would.
    deps.identity = stubVerifier("alb-cognito");
    const get = (email: string, path: string) =>
      handleConsoleRequest(
        {
          method: "GET",
          url: path,
          headers: { host: deps.config.config.console.hostname ?? "", [deps.identity.header]: stubToken(email) },
          body: "",
        },
        deps,
      );
    return { aws, deps, get, invoked: () => invoked };
  }

  it("reads the installed publication receipts and reconciles the Settings watcher links with the mailbox", async () => {
    const t = await boot(recordedLedger(), { stateListing: true });
    try {
      const sampled = t.deps.clock().getTime();
      const mailbox = Array.from({ length: 14 }, (_, i) => ({
        at: new Date(sampled).toISOString(),
        id: sha256Hex(String(i)),
        watcher: i < 9 ? "wardensec-watch-iam-roles" : i < 12 ? "wardensec-watch-forwarders" : "health",
        route: i < 12 ? "pager" : "notice",
        ...(i < 12 ? {} : { alarmState: "ALARM" }),
      }));
      const key = "wardensec/wardensec/notify/alert-publishes";
      const history = { v: 2, rows: [...mailbox, mailbox[0]], truncatedUntil: 0, lostUntil: 0 };
      const checkpoint = {
        v: 1,
        sampled,
        incomplete: false,
        globalGap: null,
        pendingSince: null,
        pendingThrough: 0,
        noticeGapUntil: 0,
      };
      t.aws.state.set(key + ".json", Buffer.from(JSON.stringify(history)));
      t.aws.state.set(key + "-checkpoint.json", Buffer.from(JSON.stringify(checkpoint)));
      expect(t.deps.alertPublishes).toBeTypeOf("function");
      const res = await everySection(t, KEEPER);
      expect(res.status).toBe(200);
      expect(res.body).toContain("Pages · 12 (0 alarm messages)");
      expect(res.body).toContain("Notices · 2 (2 alarm messages)");
      for (const name of new Set(mailbox.map((r) => r.watcher))) {
        const count = mailbox.filter((r) => r.watcher === name).length;
        expect(res.body).toContain(`href="/install/reference/health#alarms">${name}</a> · ${count}`);
      }
      expect((await t.get(KEEPER, "/install/reference/health")).status).toBe(200);
      for (const partial of [{ globalGap: "us-east-1" }, { truncated: true }]) {
        t.aws.state.set(
          key + ".json",
          Buffer.from(JSON.stringify({ ...history, truncatedUntil: partial.truncated ? sampled + 60000 : 0 })),
        );
        t.aws.state.set(
          key + "-checkpoint.json",
          Buffer.from(JSON.stringify({ ...checkpoint, globalGap: partial.globalGap ?? null })),
        );
        const lower = await everySection(t, KEEPER);
        expect(lower.body).toContain("These are minimum counts");
        expect(lower.body).toContain(partial.truncated ? "storage limit" : "global watchers in us-east-1");
        expect(lower.body).toContain("Pages · 12");
      }
      for (const path of [key + ".json", key + "-checkpoint.json"]) {
        const saved = t.aws.state.get(path);
        t.aws.state.set(path, Buffer.from("{}"));
        await expect(t.deps.alertPublishes?.()).rejects.toThrow();
        t.aws.state.delete(path);
        await expect(t.deps.alertPublishes?.()).rejects.toThrow();
        if (saved) t.aws.state.set(path, saved);
      }
    } finally {
      t.aws.restore();
    }
  });

  it("reads only the accepted full scan for installed Settings proposals", async () => {
    const t = await boot(recordedLedger(), { stateListing: true });
    try {
      expect(t.deps.firstScanRead).toBeTypeOf("function");
      const state = t.deps.store.state;
      await seedBoard(state, []);
      const board = await t.deps.store.dashboard();
      if (!board) throw new Error("board missing");
      const generation = t.deps.config.config.authority.generation;
      const head = { ...ledgerRecord(), started: board.run.started, finished: board.run.finished };
      const role = `arn:aws:iam::${ACCOUNT}:role/team/deploy`;
      await putDashboardProposals(state, board, generation, [
        { list: "allowlists.deployer_principals", value: role, support: 3, why: "iac_calls" },
        { list: "network.org_egress_cidrs", value: "198.51.100.7/32", support: 1, why: "nat_gateway" },
      ]);
      expect(await t.deps.firstScanRead?.(RUN_ID)).toBeNull();
      await state.putLedgerHead(head);
      expect(await t.deps.firstScanRead?.("another")).toBeNull();
      const res = await everySection(t, KEEPER);
      expect(res.status).toBe(200);
      expect(res.body.match(/1 proposed entry/g)).toHaveLength(2);
      expect(res.body).toContain(role + "</code> · 3 deployment calls");
      expect(res.body).toContain("198.51.100.7/32</code> · NAT gateway");
      expect(res.body.match(/<section data-proposals=[\s\S]*?Review and sign/g)).toHaveLength(2);
      expect(await getDashboardProposals(state, board, generation + 1)).toBeNull();
      const key = stateKeys.dashboardProposals(state.scope, RUN_ID);
      const saved = JSON.parse(Buffer.from(t.aws.state.get(key) ?? []).toString());
      for (const change of [
        { board_sha256: "a".repeat(64) },
        { instance_id: "different" },
        { run_id: "01J9Q7ZZZZZZZZZZZZZZZZZZZZ" },
      ]) {
        t.aws.state.set(key, Buffer.from(JSON.stringify({ ...saved, ...change })));
        expect(await t.deps.firstScanRead?.(RUN_ID)).toBeNull();
      }
      t.aws.state.set(key, Buffer.from("{}"));
      const unread = await everySection(t, KEEPER);
      expect(unread.body).not.toContain("1 proposed entry");
      expect(unread.body).not.toContain("0 proposed entries");
      t.aws.state.set(key, Buffer.from(JSON.stringify(saved)));
      for (const change of [{ profile: "log" as const }, { state: "FAILED" as const }]) {
        await state.putLedgerHead({ ...head, ...change });
        expect(await t.deps.firstScanRead?.(RUN_ID)).toBeNull();
      }
    } finally {
      t.aws.restore();
    }
  });

  it.each(["AccessDenied", "ThrottlingException", "SlowDown"])(
    "carries the real degraded ledger report through the production reader for %s",
    async (hubError) => {
      const h = await consoleHarness();
      const t = await boot(recordedLedger(), { hubError });
      try {
        // Keep the door independent so the tested read is the ledger after admission.
        const authority = t.deps.authority;
        if (!authority) throw new Error("missing production authority");
        h.deps.authority = authority;
        expect((await authority.fold()).degraded).toBe("unread");
        expect(t.aws.lists()).toBeGreaterThan(0);
        const reason =
          hubError === "AccessDenied"
            ? "The console role lacks permission. Ask an administrator to check its read permissions."
            : "The source throttled the request. Wait a minute before retrying.";
        for (const path of ["/ledger", "/install/reference/health", "/defend/test-run", "/ledger/1"]) {
          const { status, body } = await h.get(ALICE, path);
          expect(status, path).toBe(path === "/ledger" || path.endsWith("health") ? 200 : 503);
          const main = body.split("<main")[1]?.split("</main>")[0] ?? "";
          expect(main, path).toContain(reason);
          expect(main, path).not.toMatch(/Signing passkey required|failed without a specific reason/);
          if (path.endsWith("health")) expect(main.match(/<p[^>]*data-ledger-read[^>]*>[^<]+/)?.[0]).toContain(reason);
        }
      } finally {
        t.aws.restore();
      }
    },
  );

  const who = (email: string) => ({ key: `sub-${email}`, email });

  it("folds with the release trust facts it reads from the release bucket", async () => {
    const { L, params } = fixtureLedger(ACCOUNT, "wardensec");
    const { store, running } = fixtureObjects();
    const bucket = `wardensec-releases-${ACCOUNT}`;
    const env = {
      WARDEN_FOUNDER_EMAIL: "founder@example.test",
      WARDEN_RELEASE_VERSION: "1.4.2",
      WARDEN_RELEASE_SHA256: running.release_sha256,
      WARDEN_KERNEL_SHA256: running.kernel_sha256,
      WARDEN_RELEASE_SEQ: "15",
      WARDEN_INSTALL_PARAMS: JSON.stringify([
        { stack: "hub", name: "AlertEmail", value_sha256: "0".repeat(64), shown: "alarms@example.test" },
      ]),
    };
    const t = await boot(L, {
      env: { ...env, WARDEN_RELEASE_BUCKET: bucket },
      release: { bucket, objects: store },
    });
    try {
      const state = await t.deps.authority?.fold();
      expect(state === undefined ? null : trustOutcome(state, params)).toEqual(FIXTURE_OUTCOME);
    } finally {
      t.aws.restore();
    }
  });

  // A console always runs with its release facts and its own stocked release bucket. Without them it cannot read the
  // parameters a signed record names, so it concludes nothing and says which input it could not read.
  it("refuses an authority conclusion without its release facts, naming the unread parameters", async () => {
    const { L } = fixtureLedger(ACCOUNT, "wardensec");
    const { running } = fixtureObjects();
    const blind = await boot(L, { env: { WARDEN_FOUNDER_EMAIL: "founder@example.test" } });
    try {
      const state = await blind.deps.authority?.fold();
      expect(state?.degraded).toBe("unread");
      expect(state === undefined ? [] : evidenceOf(state)).toEqual([
        { kind: "parameters", key: running.release_sha256 },
      ]);
    } finally {
      blind.aws.restore();
    }
  });

  // Version shows the trust behind the release the ledger adopted, verified from the image's built-in root through the
  // release bucket's stocked objects. The adopted release here was signed under root 2, a rotation.
  it("shows the adopted release's root and signers after a root rotation, verified from the built-in root", async () => {
    const r = stockedRelease();
    const gate = new StockedBucket();
    stockRelease(gate, r, []);
    const objects = new MemoryReleaseObjects();
    for (const [k, b] of gate.objects) objects.put(k, b);
    for (const [k, o] of fixtureObjects().store.objects) objects.put(k, o.bytes, o.lm);
    const L = new Ledger(ACCOUNT, "wardensec");
    const k1 = keeperId(1);
    L.genesis([newKey(k1)], undefined, {
      keeper: { keeper_id: k1, email_hmac: emailHmac(KEY, KEEPER), display: "Op" },
      install: {
        signing_rp_id: RP_ID,
        signing_origin: ORIGIN,
        console_origin: "https://console.wd.example.test",
        authority_bucket: L.bucket,
        release: { version: "1.4.2", release_sha256: r.sha, kernel_sha256: "b".repeat(64), seq: 15 },
        params: [],
        accepted_gaps: [],
      },
    });
    const bucket = `wardensec-releases-${ACCOUNT}`;
    // The chart names the running release and its bucket together; the trust shown is the adopted release's.
    const running = {
      WARDEN_FOUNDER_EMAIL: "founder@example.test",
      WARDEN_RELEASE_VERSION: "1.4.2",
      // Another release than the adopted one: the block follows the ledger, not the pod's own claim.
      WARDEN_RELEASE_SHA256: STOCKED_RELEASE,
      WARDEN_KERNEL_SHA256: "b".repeat(64),
      WARDEN_RELEASE_SEQ: "16",
      WARDEN_INSTALL_PARAMS: "[]",
      WARDEN_RELEASE_BUCKET: bucket,
    };
    const t = await boot(L, {
      env: running,
      release: { bucket, objects },
      releaseRoot: { builtInRoot: new Uint8Array(BUILT_IN), allowTestRoots: true },
    });
    try {
      const trust = await t.deps.authority?.releaseTrust?.();
      expect(trust?.rootSerial).toBe(2);
      expect(trust?.signers.map((x) => x.kid).sort()).toEqual([A.kid, B.kid].sort());
      expect(trust?.keys.filter((k) => k.role === "release").map((k) => k.class)).toEqual([
        "security_key",
        "security_key",
        "security_key",
      ]);
      const page = await t.get(KEEPER, "/install/reference/version");
      expect(page.status).toBe(200);
      for (const kid of [A.kid, B.kid]) {
        const row = page.body.match(new RegExp(`<tr><th scope="row"><code>${kid}</code></th>(.*?)</tr>`))?.[1];
        expect(row).toContain("<td>release</td><td>security key</td>");
        expect(row).toContain("<td>Signed</td>");
      }
      expect(page.body).toContain("2 release signatures counted · 2 required.");
      expect(page.body).toContain("root 2: 3 security keys, 2 needed");
      // One verification serves later pages: the stocked objects never change.
      const gets = objects.gets;
      await t.deps.authority?.releaseTrust?.();
      expect(objects.gets).toBe(gets);
    } finally {
      t.aws.restore();
    }
    // The image's own root 1 signed none of these objects: nothing is shown, never a guess.
    const product = await boot(L, { env: running, release: { bucket, objects } });
    try {
      expect(await product.deps.authority?.releaseTrust?.()).toBeNull();
    } finally {
      product.aws.restore();
    }
    // No release bucket: nothing is read.
    const blind = await boot(L, { releaseRoot: { builtInRoot: new Uint8Array(BUILT_IN), allowTestRoots: true } });
    try {
      expect(await blind.deps.authority?.releaseTrust?.()).toBeNull();
    } finally {
      blind.aws.restore();
    }
  });

  // the licence comes from the same kept fold every CLI boot line judges, and a quieting change is judged against the
  // newest finished run's board in the state bucket.
  it("wires the licence from the fold and a quiet basis from the newest finished run", async () => {
    const t = await boot(recordedLedger());
    try {
      const state = await t.deps.authority?.fold();
      const lic = await t.deps.license?.();
      expect(lic?.status).toEqual(state?.license);
      expect(lic?.status.state).toBe("unlicensed");
      const settings = await t.get(KEEPER, "/settings?tab=licence");
      expect(settings.body).toContain('id="s-licence"');
      expect(settings.body).not.toContain("could not read the license");
      const quiet = { key: "rules.shadow_days", op: "set" as const, value: 30 };
      // Before any run there is nothing to judge against: no basis, never a made-up one.
      const before = await t.deps.authority?.fold();
      if (before === undefined) throw new Error("no fold");
      expect(await t.deps.authority?.quietBasis?.(quiet, before)).toBeNull();
    } finally {
      t.aws.restore();
    }
    const t2 = await boot(recordedLedger(), { stateListing: true });
    try {
      const quiet = { key: "rules.shadow_days", op: "set" as const, value: 30 };
      const seeded = new StateStore({
        s3: new S3Client({ region: EDGE_REGION }),
        bucket: t2.deps.config.config.state.bucket,
        instance_id: t2.deps.config.config.instance_id,
        log,
      });
      const state = await t2.deps.authority?.fold();
      if (state === undefined) throw new Error("no fold");
      // An allowlist row names what it quiets, as the run measured it against the value it changes now.
      const add = { key: "allowlists.intentionally_public_buckets", op: "add" as const, value: "public-site" };
      const ask = quietAsk(state, add);
      if (ask === null) throw new Error("not measurable");
      const measured = { change_sha256: ask.change_sha256, before_sha256: ask.before_sha256 };
      await seedBoard(seeded, [HIGH], {}, undefined, {
        measured: [
          // The same change measured against an older value of the list: stale, never this change's basis. The change
          // hash does not cover the value before, so only the before hash tells the two apart; it is listed first.
          { change_sha256: ask.change_sha256, before_sha256: "d".repeat(64), quiets: [], quiets_total: 7 },
          { ...measured, quiets: [HIGH.finding_id.slice(2)], quiets_total: 1 },
          // Another change measured against the same value: not this change's basis either.
          { change_sha256: "e".repeat(64), before_sha256: ask.before_sha256, quiets: [], quiets_total: 0 },
        ],
      });
      const board = await seeded.getFindings(RUN_ID);
      const basis = await t2.deps.authority?.quietBasis?.(quiet, state);
      const scan = { run_id: RUN_ID, started: expect.any(String), complete: true, made: 0, tried: 0 };
      expect(basis).toEqual({ run_id: RUN_ID, report_hash: board?.report_hash, quiets: [], quiets_total: 0, scan });
      expect(await t2.deps.authority?.quietBasis?.(add, state)).toEqual({
        run_id: RUN_ID,
        report_hash: board?.report_hash,
        quiets: [HIGH.finding_id.slice(2)],
        quiets_total: 1,
        scan,
      });
      // A change the run did not measure has no basis: the console never guesses what it quiets.
      const other = { key: "assets.public_by_design", op: "add" as const, value: "arn:aws:s3:::other-site" };
      expect(await t2.deps.authority?.quietBasis?.(other, state)).toBeNull();
      // Asking the next run to measure it writes one request the rules step reads, under the console's own prefix.
      expect(await t2.deps.authority?.measureLater?.(other, keeperId(1))).toBe(true);
      const now = Date.now();
      const { ids } = await seeded.listMeasureRequests(now - 60_000, now + 60_000, 4);
      expect(ids).toHaveLength(1);
      expect(await seeded.getMeasureRequest(ids[0] as string)).toMatchObject({
        kind: "measure",
        actor: keeperId(1),
        change: other,
      });
      // Nobody to name, nothing asked.
      expect(await t2.deps.authority?.measureLater?.(other, null)).toBe(false);
    } finally {
      t2.aws.restore();
    }
  });

  // A scan that stopped at a limit is a finished scan: one unread host must not hold back every quieting change until a
  // scan reads everything. A failed scan is no basis.
  it("judges a quieting change by a scan with limits, and by no scan that failed", async () => {
    const quiet = { key: "rules.shadow_days", op: "set" as const, value: 30 };
    for (const state of ["PARTIAL", "DEGRADED", "FAILED", "FAILED_POST"] as const) {
      const t = await boot(recordedLedger(), { stateListing: true });
      try {
        const seeded = new StateStore({
          s3: new S3Client({ region: EDGE_REGION }),
          bucket: t.deps.config.config.state.bucket,
          instance_id: t.deps.config.config.instance_id,
          log,
        });
        const empty = emptyDashboardInput();
        await seedBoard(seeded, [HIGH], {
          run: { ...empty.run, run_id: RUN_ID, instance_id: t.deps.config.config.instance_id, state },
          coverage: {
            ...empty.coverage,
            receipts: ["OK", "OK", "FAILED"].map((status) => ({
              collector: "s3",
              account: ACCOUNT,
              region: "us-east-1",
              status,
              ...(status === "OK" ? {} : { reason: "Throttled" }),
            })),
          },
        });
        const fold = await t.deps.authority?.fold();
        if (fold === undefined) throw new Error("no fold");
        const basis = await t.deps.authority?.quietBasis?.(quiet, fold);
        if (state.startsWith("FAILED")) expect(basis, state).toBeNull();
        else expect(basis, state).toMatchObject({ run_id: RUN_ID, scan: { complete: false, made: 2, tried: 3 } });
      } finally {
        t.aws.restore();
      }
    }
  });

  // Health, its lower blocks, the estate counts and the Contain panel are wired to the state bucket; a bucket that
  // answers nothing is "not read" on the page, never zero.
  it("wires the state-bucket readers, and a bucket with no runs reads as not read", async () => {
    const t = await boot(recordedLedger());
    try {
      expect(t.deps.health).toBeDefined();
      expect(t.deps.estateChange).toBeDefined();
      expect(t.deps.healthDetail).toBeDefined();
      expect(t.deps.defend).toBeDefined();
      // review: the contain timelines are read from the state bucket too; unlisted here, so not read.
      expect(t.deps.containTimelines).toBeDefined();
      await expect(t.deps.containTimelines?.()).resolves.toMatchObject({
        records: null,
        warning: expect.stringContaining("Contain timeline page 1 could not be read"),
      });
      // This mock answers no listing of the state bucket: every reader fails, and the page says so.
      await expect(t.deps.health?.()).rejects.toThrow();
      const page = await t.get(KEEPER, "/install");
      expect(page.status).toBe(200);
      expect(page.body).not.toContain("reads made");
      expect(await t.deps.defend?.facts("f_absent")).toBeNull();
    } finally {
      t.aws.restore();
    }
  });

  it("draws Health, the lane block, the assurance panel and the signed-change count from recorded state-bucket objects", async () => {
    const now = Date.now();
    const awsAt = (ms: number): TrustedTime => ({
      local_ms: ms,
      aws_ms: ms,
      skew_ms: 0,
      now: { early: ms, late: ms },
      skewed: false,
      slow_readings: 0,
    });
    const t = await boot(recordedLedger(), { stateListing: true, awsTime: () => Promise.resolve(awsAt(now)) });
    try {
      const enc = (v: unknown) => new TextEncoder().encode(JSON.stringify(v));
      const prefix = "wardensec/wardensec";
      // The newest full run: its manifest and its sealed telemetry, finished 20 minutes ago.
      const runId = runUlid(now - 25 * 60_000);
      const draft = baseDraft();
      draft.run_id = runId;
      draft.profile = "full";
      draft.started = iso(now - 30 * 60_000);
      draft.scheduled_for = iso(now - 31 * 60_000);
      draft.sealed_at = iso(now - 20 * 60_000);
      const sealed = encodeTelemetry(buildTelemetry(draft, { scopeSize: 50 }));
      if (!sealed.ok) throw new Error("telemetry fixture did not encode");
      t.aws.state.set(`${prefix}/runs/${runId}.manifest.json`, enc(manifestFor(runId as never)));
      t.aws.state.set(`${prefix}/runs/${runId}.telemetry.json.gz`, new Uint8Array(sealed.body));
      // The panel the run wrote, the lane's receipt of the last hour, and nothing else.
      t.aws.state.set(
        `${prefix}/posture/assurance.json`,
        encodePosture({ run_id: runId, at_ms: now - 20 * 60_000, facts: baselineFacts() }),
      );
      const start = now - 120_000 - 270_000;
      const cycle = `${new Date(start).toISOString().slice(0, 19).replace(/[-:]/g, "")}Z-0000beef`;
      const tally = new ReceiptTally(cycle, start);
      tally.received(10, 3_000);
      tally.persisted(9);
      tally.deleted(10);
      tally.handedOff({ casesSeeded: 0, plansRequested: 0, budgetStops: 0 });
      const d = new Date(start).toISOString();
      t.aws.state.set(
        `${prefix}/lane/receipts/${d.slice(0, 4)}/${d.slice(5, 7)}/${d.slice(8, 10)}/${d.slice(11, 13)}/${cycle}.json`,
        enc(JSON.parse(serialiseReceipt(tally.finish(now - 120_000, { receive: 0, persist: 0, delete: 0, fetch: 0 })))),
      );

      for (const dep of ["health", "estateChange", "healthDetail", "laneHealth", "assurance"] as const) {
        expect(t.deps[dep], dep).toBeDefined();
      }
      const health = await t.deps.health?.();
      // Computed by the console's reader over what it read, not the placeholder the record carries.
      expect(health?.full.as_of).toBe(new Date(now).toISOString());
      expect(health?.full.checks.find((c) => c.id === "cadence.full")?.status).toBe("pass");
      expect(health?.full.checks.find((c) => c.id === "run.state")?.status).toBe("pass");
      // The ledger binds no Witness, so there is none to read.
      expect(health?.full.checks.find((c) => c.id === "witness.fresh")?.status).toBe("pass");
      expect((await t.deps.estateChange?.("24h"))?.signed_changes).toBe(0);
      const page = (await t.get(KEEPER, "/install")).body;
      expect(page).not.toContain("Warden could not read its own health");
      expect(page).toContain("The newest cycle ended");
      expect(page).toContain("Every row is as signed");
      const panel = (await t.get(KEEPER, "/assurance")).body;
      expect(panel).toContain("Every row is as signed");
      // Nothing was written: the console reads, and the one write it has is the decision witness.
      expect([...t.aws.state.keys()].filter((k) => k.includes("/console/") && !k.includes("intent-key"))).toEqual([]);
    } finally {
      t.aws.restore();
    }
  });

  it("says not read, never zero, for each of them when the objects are missing", async () => {
    const t = await boot(recordedLedger(), { stateListing: true });
    try {
      expect(await t.deps.health?.()).toBeNull();
      expect(await t.deps.estateChange?.("24h")).toBeNull();
      expect(await t.deps.assurance?.()).toBeNull();
      const lane = await t.deps.laneHealth?.();
      expect(lane?.receipts).toEqual([]);
      const panel = (await t.get(KEEPER, "/assurance")).body;
      expect(panel).toContain("Warden has no setup record to show.");
      expect(panel).not.toContain("Every row is as signed");
    } finally {
      t.aws.restore();
    }
  });

  const FOUNDER = "Owner@Example.com";
  const FACTS = {
    WARDEN_FOUNDER_EMAIL: FOUNDER,
    WARDEN_RELEASE_VERSION: "1.0.0",
    WARDEN_RELEASE_SHA256: STOCKED_RELEASE,
    WARDEN_KERNEL_SHA256: "b".repeat(64),
    WARDEN_RELEASE_SEQ: "1",
    WARDEN_INSTALL_PARAMS: JSON.stringify([
      { stack: "wardensec-hub", name: "OwnerEmail", value_sha256: "c".repeat(64), shown: "owner@example.com" },
    ]),
  };

  it("drafts the adopted release's decommission from the installed keeper's form", async () => {
    // The pod's digest differs from the adopted one, and the stocked objects are unread. The gate and the terminal hold a
    // decommission to the adopted release (verifier/removal.ts), so the form names that one.
    const env = {
      ...FACTS,
      WARDEN_RELEASE_VERSION: "0.0.0-beta.80",
      WARDEN_RELEASE_SHA256: STOCKED_RELEASE,
      WARDEN_RELEASE_SEQ: "81",
    };
    const t = await boot(recordedLedger(), { env, stateListing: true, awsTime: async () => null });
    try {
      const key = `wardensec/wardensec/footprint/${RUN_ID}.json`;
      t.aws.state.set(key, Buffer.from(JSON.stringify(inventory())));
      const unread = await t.get(KEEPER, "/install/reference/uninstall");
      expect(unread.body).toContain("Refused: Warden could not read what Defend is holding.");
      expect(unread.body).not.toContain('action="/authority/install.decommission/draft"');
      t.aws.state.set(key, Buffer.from(JSON.stringify(eksRemovalScan())));
      const region = "us-east-1";
      const targets = Object.fromEntries(
        UNINSTALL_STACKS.map((name) => [
          name,
          name === "wardensec-hub"
            ? `arn:aws:cloudformation:${region}:${ACCOUNT}:stack/${name}/00000000-0000-0000-0000-000000000001`
            : null,
        ]),
      );
      if (!t.deps.uninstall) throw new Error("uninstall reader is missing");
      t.deps.uninstall.independentTargets = async (_state, at) => ({
        region,
        targets,
        statuses: { "wardensec-hub": "CREATE_COMPLETE" },
        singleAccount: true,
        issued_ms: at - 60_000,
        expires_ms: at + 540_000,
      });
      const page = await t.get(KEEPER, "/install/reference/uninstall");
      expect(page.status).toBe(200);
      const path = "/authority/install.decommission/draft";
      const form = page.body.split(`action="${path}">`)[1]?.split("</form>")[0] ?? "";
      expect(form).toContain("Continue to sign with your passkey");
      const fields = new URLSearchParams({ note: "Retiring this install." });
      for (const [, name = "", value = ""] of form.matchAll(/type="hidden" name="([^"]+)" value="([^"]*)"/g)) {
        fields.set(name, value.replaceAll("&quot;", '"'));
      }
      const headers = browserHeaders(t.deps.identity, KEEPER, "POST", path);
      const review = await handleConsoleRequest(
        { method: "POST", url: path, headers, body: fields.toString() },
        t.deps,
      );
      expect(review.status).toBe(200);
      const link = /href="https:[^"]+\/warrant#([A-Za-z0-9_-]+)"/.exec(review.body)?.[1];
      expect(link).toBeDefined();
      const handoff = JSON.parse(Buffer.from(link ?? "", "base64url").toString());
      expect(JSON.parse(handoff.body)).toMatchObject({
        kind: "install.decommission",
        // the release the ledger's genesis adopted
        release_sha256: "a".repeat(64),
        reason: "retire",
        stack_digest: removalStackDigest(stackRows(targets, region)),
      });
      expect(t.invoked()).toBe(0);
    } finally {
      t.aws.restore();
    }
  });

  it("wires the authority and the people source, so no dep the routes read is missing", async () => {
    const t = await boot(recordedLedger(), { env: FACTS });
    try {
      expect(t.deps.authority?.release).toMatchObject({
        version: FACTS.WARDEN_RELEASE_VERSION,
        release_sha256: FACTS.WARDEN_RELEASE_SHA256,
        kernel_sha256: FACTS.WARDEN_KERNEL_SHA256,
      });
      expect(t.deps.authority?.genesis?.founderEmail).toBe(FOUNDER.toLowerCase());
      for (const reader of [
        "genesisCommitment",
        "lastUsed",
        "body",
        "emailHmac",
        "sealDoor",
        "openDoor",
        "quietBasis",
        "measureLater",
        "packBodies",
        "releaseTrust",
        "stocked",
        "paramsManifest",
      ] as const)
        expect(t.deps.authority?.[reader], reader).toBeTypeOf("function");
      expect(t.deps.people).toBeDefined();
      const state = await t.deps.authority?.fold();
      expect(state?.status).toBe("folded");
      expect(state?.degraded ?? null).toBeNull();
      // The people key is read when the door first asks, once, and kept.
      expect(t.aws.secretReads).toEqual([]);
      await doorFor(t.deps.people, who(KEEPER), Date.now());
      await doorFor(t.deps.people, who(READER), Date.now());
      expect(t.aws.secretReads).toEqual([PEOPLE_SECRET]);
    } finally {
      t.aws.restore();
    }
  });

  it("lets a confirmed approver in as the signer, a people.set viewer as the viewer, and tells anyone else to ask", async () => {
    const t = await boot(recordedLedger());
    try {
      const now = Date.now();
      expect(await doorFor(t.deps.people, who(KEEPER), now)).toEqual({ role: "keeper" });
      expect(await doorFor(t.deps.people, who(READER), now)).toEqual({ role: "viewer" });
      expect(await doorFor(t.deps.people, who(STRANGER), now)).toEqual({ role: null, why: "not_invited" });
      const keeper = await everySection(t, KEEPER);
      expect(keeper.status).toBe(200);
      expect(keeper.body).not.toContain("Cannot read the ledger");
      expect(keeper.body).toContain('<details class="setting-change"');
      const k = t.deps.authority?.keeperOf(who(KEEPER), (await t.deps.authority?.fold()) as never);
      expect(k).toBe(keeperId(1));
      const reader = await everySection(t, READER);
      expect(reader.status).toBe(200);
      expect(reader.body).not.toContain('<details class="setting-change"');
      const stranger = await everySection(t, STRANGER);
      expect(stranger.status).toBe(403);
      expect(stranger.body).toContain("Ask an approver to invite you");
    } finally {
      t.aws.restore();
    }
  });

  describe("before genesis, on an empty authority bucket", () => {
    const empty = () => new Ledger(ACCOUNT, "wardensec");

    it("lets the founder reach the genesis form and nobody else", async () => {
      const t = await boot(empty(), { env: FACTS });
      try {
        expect((await t.deps.authority?.fold())?.status).toBe("awaiting_genesis");
        expect(t.deps.authority?.genesis).toMatchObject({
          founderEmail: "owner@example.com",
          hubAccountId: ACCOUNT,
          authorityBucket: AUTHORITY_BUCKET,
          generation: 1,
          release: { version: "1.0.0", seq: 1 },
        });
        const founder = await t.get("owner@example.com", "/genesis");
        expect(founder.status).toBe(200);
        // This test's subject changed: the founder's genesis form is onboarding's five screens, which post to Review,
        // where the words field and the draft are.
        expect(founder.body).toContain("Set up Warden");
        expect(founder.body).toContain("<form");
        expect(founder.body).toContain('action="/genesis/draft"');
        const stranger = await t.get(STRANGER, "/genesis");
        expect(stranger.body).not.toContain('action="/genesis/draft"');
        expect(stranger.body).not.toContain('action="/genesis/draft"');
        expect(await doorFor(t.deps.people, who(STRANGER), Date.now())).toMatchObject({ role: null });
      } finally {
        t.aws.restore();
      }
    });

    // a render made by hand carries the chart's placeholders; the console refuses each and founds nothing.
    it("refuses the chart's placeholder genesis facts", async () => {
      for (const [key, value] of [
        ["WARDEN_FOUNDER_EMAIL", "owner@example.invalid"],
        ["WARDEN_RELEASE_SHA256", "0".repeat(64)],
        ["WARDEN_KERNEL_SHA256", "0".repeat(64)],
        ["WARDEN_RELEASE_VERSION", "0.0.0"],
      ] as const) {
        await expect(boot(empty(), { env: { ...FACTS, [key]: value } }), key).rejects.toThrow(/placeholder/);
      }
    });

    it("founds on a release candidate's version, which is not the chart's placeholder", async () => {
      await expect(
        boot(empty(), { env: { ...FACTS, WARDEN_RELEASE_VERSION: "0.0.0-beta.28" } }),
      ).resolves.toBeDefined();
    });

    // the genesis facts come from the chart the gate renders, not from a test's hand: resolve the values from the
    // gate's sources, render the console Deployment, and boot prepareConsole on exactly the environment it sets.
    it("boots on the environment the rendered chart sets and reaches onboarding for the owner", async () => {
      // The gate renders the release it stocked; the bucket holds it before the console starts.
      const values = fullEnv();
      const resolved = resolveChartValues({
        ...values,
        release: { ...values.release, "release sha256": STOCKED_RELEASE },
      });
      if (!resolved.ok) throw new Error(resolved.reasons.join("; "));
      const chart = readChart(new URL("../../charts/wardensec", import.meta.url).pathname);
      const objects = renderChart(chart, resolved.values).objects as {
        kind: string;
        metadata: { name: string };
        spec: { template: { spec: { containers: { env: { name: string; value: string }[] }[] } } };
      }[];
      const deployment = objects.find((o) => o.kind === "Deployment" && o.metadata.name === "wardensec-console");
      const rendered = Object.fromEntries(
        (deployment?.spec.template.spec.containers[0]?.env ?? [])
          .filter(
            (e) => e.name.startsWith("WARDEN_") && /FOUNDER|RELEASE|KERNEL|INSTALL_PARAMS|ACCEPTED_GAPS/.test(e.name),
          )
          .map((e) => [e.name, e.value]),
      );
      expect(Object.keys(rendered).sort()).toEqual([
        "WARDEN_FOUNDER_EMAIL",
        "WARDEN_INSTALL_PARAMS",
        "WARDEN_KERNEL_SHA256",
        "WARDEN_RELEASE_SEQ",
        "WARDEN_RELEASE_SHA256",
        "WARDEN_RELEASE_VERSION",
      ]);
      const t = await boot(empty(), { env: rendered });
      try {
        expect(t.deps.authority?.genesis).toMatchObject({
          founderEmail: "owner@example.com",
          release: { version: "1.4.2", release_sha256: STOCKED_RELEASE, kernel_sha256: "f".repeat(64), seq: 15 },
          // the snapshot carries every planned parameter, the derived InstallId among them.
          params: [
            { stack: "hub", name: "AlertEmail", value_sha256: "1".repeat(64), shown: "alarms@example.com" },
            { stack: "hub", name: "InstallId", value_sha256: "3".repeat(64), shown: "abcdefgh" },
            { stack: "hub", name: "OwnerEmail", value_sha256: "2".repeat(64), shown: "" },
          ],
          acceptedGaps: [],
        });
        const founder = await t.get("owner@example.com", "/genesis");
        expect(founder.status).toBe(200);
        expect(founder.body).toContain("Set up Warden");
        expect(founder.body).toContain('action="/genesis/draft"');
        const stranger = await t.get(STRANGER, "/genesis");
        expect(stranger.body).not.toContain('action="/genesis/draft"');
      } finally {
        t.aws.restore();
      }
      // A partial rendered set still refuses to start.
      const { WARDEN_INSTALL_PARAMS: _, ...partial } = rendered;
      await expect(prepareConsole(ctx(ALB, { ...ENV, ...partial }))).rejects.toThrow(ConfigInvalidError);
    });

    it("admits the founder to the genesis words with no release facts, and offers no browser path", async () => {
      const t = await boot(empty(), { env: { WARDEN_FOUNDER_EMAIL: FOUNDER } });
      try {
        expect(t.deps.authority?.genesis).toBeUndefined();
        const founder = await t.get("owner@example.com", "/genesis");
        expect(founder.status).toBe(200);
        expect(founder.body).toContain("Finish setup");
        expect(founder.body).not.toContain('action="/genesis/draft"');
      } finally {
        t.aws.restore();
      }
    });

    it("refuses a partial set of install facts before it listens", async () => {
      const { WARDEN_KERNEL_SHA256: _, ...partial } = FACTS;
      await expect(prepareConsole(ctx(ALB, { ...ENV, ...partial }))).rejects.toThrow(ConfigInvalidError);
      await expect(prepareConsole(ctx(ALB, { ...ENV, ...FACTS, WARDEN_FOUNDER_EMAIL: "" }))).rejects.toThrow(
        ConfigInvalidError,
      );
      await expect(prepareConsole(ctx(ALB, { ...ENV, ...FACTS, WARDEN_INSTALL_PARAMS: "[{}]" }))).rejects.toThrow(
        ConfigInvalidError,
      );
    });
  });

  it("answers no route 503 for a missing dep", async () => {
    const t = await boot(recordedLedger());
    try {
      for (const path of [
        "/settings",
        "/defend",
        "/ledger",
        "/keepers",
        "/needs",
        "/pending",
        "/release",
        "/genesis",
      ]) {
        const res = await t.get(KEEPER, path);
        expect(res.status, `${path}: ${res.body.slice(0, 200)}`).not.toBe(503);
      }
      expect((await t.get(KEEPER, "/defend")).status).toBe(200);
    } finally {
      t.aws.restore();
    }
  });

  it("finds a record's body by its hash in what it read", async () => {
    const L = recordedLedger();
    const t = await boot(L);
    try {
      const env = JSON.parse(Buffer.from(L.hub[0]?.bytes as Uint8Array).toString("utf8")) as { body_c14n: string };
      expect(await t.deps.authority?.body?.(hex(env.body_c14n))).toBe(env.body_c14n);
      expect(await t.deps.authority?.body?.("0".repeat(64))).toBeNull();
    } finally {
      t.aws.restore();
    }
  });

  it("folds once for a burst of requests, and again after the notary writes", async () => {
    const t = await boot(recordedLedger());
    try {
      for (let i = 0; i < 5; i += 1) await t.get(KEEPER, "/settings");
      expect(t.aws.lists()).toBe(1);
      await t.deps.authority?.invoke({ op: "submit", record: "{}" }).catch(() => undefined);
      expect(t.invoked()).toBe(1);
      await t.deps.authority?.fold();
      expect(t.aws.lists()).toBe(2);
    } finally {
      t.aws.restore();
    }
  });

  it("lets nobody in, and says why, while the people key cannot be read; it starts all the same", async () => {
    const t = await boot(recordedLedger(), { peopleKey: "denied" });
    try {
      expect(await doorFor(t.deps.people, who(KEEPER), Date.now())).toEqual({ role: null, why: "unreadable" });
      // The fold itself does not need the key: a keeper-free read of the ledger still works.
      expect((await t.deps.authority?.fold())?.status).toBe("folded");
    } finally {
      t.aws.restore();
    }
  });
});
