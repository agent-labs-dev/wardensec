import { createHash, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it, vi } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import { AwsError } from "../awslite/http.js";
import { serializeQuery } from "../awslite/query.js";
import type { ChangeSetRequest, CloudFormationClient } from "../awslite/svc/cloudformation.js";
import { lambdaCloseWindow } from "../gate/window-close-authority.js";
import { gateWindowMaintenance } from "../gate/window-maintenance.js";
import * as windowPorts from "../gate/window-port.js";
import { WindowWorld } from "../install/__fixtures__/deploy-window.js";
import { releaseObjectKey } from "../install/contract.js";
import { closeWindow, fusePolicyArn, openWindow, type WindowPort } from "../install/deploy-window.js";
import {
  type DeploymentIntent,
  deploymentIntentSetSha256,
  deploymentIntentSha256,
} from "../install/deployment-intent.js";
import { startingStateSha256 } from "../install/deployment-state.js";
import {
  serialEstateDigest,
  serialPhysicalRole,
  serialRoleArn,
  serialRoleIntent,
  serialRunId,
} from "../install/serial-window-authority.js";
import { WINDOW_CLOSE_GAP_MS } from "../install/window-close-wire.js";
import { closeActiveJournal, enterCloseProtocol } from "../install/window-close-writer.js";
import { iamReservation } from "../install/window-context.js";
import {
  closeWindowBlobs,
  closeWindowJournal,
  serialWindowJournal,
  type WindowJournalStore,
  windowJournal,
} from "../install/window-journal.js";
import { lineStdout } from "../obs/line.js";
import { canonTemplate, parseTemplateStrict } from "../release/canon.js";
import { STORES } from "../release/text.js";
import { CREDS } from "../testing/__fixtures__/awslite-fake.js";
import { ACCOUNT, DAY, INSTANCE, iso, keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { defendTestLicense } from "../testing/license-keys.js";
import { asObject } from "./code.js";
import { defendPreparationBytes, defendPreparationKey } from "./defend-stage.js";
import { handlerEcs, handlerEks } from "./handler.js";
import { rollbackTarget } from "./rollback.js";

const aws = vi.hoisted(() => ({
  readAuthority: vi.fn(),
  identity: vi.fn(),
  stock: vi.fn(),
  release: vi.fn(),
  s3: vi.fn(),
  iam: vi.fn(),
  cfn: vi.fn(),
}));
vi.mock("../authority/kernel/read.js", () => ({ readAuthority: aws.readAuthority }));
vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);
vi.mock("../awslite/svc/sts.js", () => ({ stsClient: () => ({ getCallerIdentity: aws.identity }) }));
vi.mock("../awslite/svc/iam.js", () => ({ iamClient: aws.iam }));
vi.mock("../awslite/svc/cloudformation.js", async (load) => ({
  ...(await load<typeof import("../awslite/svc/cloudformation.js")>()),
  cloudFormationClient: aws.cfn,
}));
vi.mock("../awslite/s3.js", () => ({ s3Client: aws.s3 }));
vi.mock("../release/builtin-root.js", () => ({ builtInRootBytes: () => new Uint8Array([42]) }));
vi.mock("../gate/release-load.js", () => ({ verifyStocked: aws.stock }));
vi.mock("./release.js", async (load) => ({
  ...(await load<typeof import("./release.js")>()),
  applierRelease: aws.release,
}));
vi.mock("./signing.js", async (load) => ({
  ...(await load<typeof import("./signing.js")>()),
  verifySignedArchive: async () => ({ ok: true }),
}));

const region = "eu-west-1";
const scope = { account: ACCOUNT, install: INSTANCE, region, partition: "aws" };
const name = "wardensec-defend";
const stackId = `arn:aws:cloudformation:${region}:${ACCOUNT}:stack/${name}/01234567-0000-0000-0000-000000000001`;
const bucket = `wardensec-release-${ACCOUNT}-${INSTANCE}`;
const role = serialRoleArn(ACCOUNT, "aws");
const roleId = "AROAEXAMPLEEXAMPLE01";
const bytes = readFileSync("infra/cloudformation/wardensec-defend.yaml");
const sha = (b: Uint8Array | string) => createHash("sha256").update(b).digest("hex");
const file = { name: name + ".yaml", bytes: bytes.length, sha256: sha(bytes) };
const canonical = sha(canonTemplate(bytes));
const release = "a".repeat(64);
const plan = "b".repeat(64);
const archive = "c".repeat(64);
const configArn = `arn:aws:lambda:${region}:${ACCOUNT}:code-signing-config:csc-00000000000000001`;
const outputs = {
  DefendVpcId: "vpc-00000000000000001",
  DefendEip: "203.0.113.1",
  DefendStsVpce: "vpce-00000000000000001",
  DefendS3Vpce: "vpce-00000000000000003",
  DefendStsVpceDns: "vpce-00000000000000001.sts.eu-west-1.vpce.amazonaws.com",
  VerifierSecurityGroupId: "sg-00000000000000001",
};
const rows = (values: Record<string, string>) => Object.entries(values).map(([key, value]) => ({ key, value }));
const parameters = asObject(asObject(parseTemplateStrict(bytes)).Parameters);

function approval(hosting: "ecs" | "eks", activate: boolean) {
  const ledger = new Ledger();
  const key = newKey(keeperId(1));
  ledger.genesis([key], undefined, { license: defendTestLicense(ACCOUNT, ledger.t - DAY) });
  const initial = {
    ...Object.fromEntries(Object.entries(parameters).map(([k, v]) => [k, String(asObject(v).Default ?? "")])),
    InstallId: INSTANCE,
    DeploymentStage: "prepare",
    Hosting: hosting,
    DeployRoleSuffix: "V2",
    ConfirmKeyArn: `arn:aws:kms:${region}:${ACCOUNT}:key/01234567-0000-0000-0000-000000000001`,
    StateBucket: `wardensec-state-${ACCOUNT}-${INSTANCE}`,
    AuthorityBucket: ledger.bucket,
    Release: "v1.0.0",
    SignedCodeBucket: `wardensec-signed-${ACCOUNT}-${INSTANCE}`,
    CodeSigningConfigArn: configArn,
    VerifierRuntimeVersionArn: `arn:aws:lambda:${region}::runtime:${archive}`,
    GenesisSha256: plan,
    SigningHost: "sign.wd.example.test",
    DefendAccounts: ACCOUNT,
    ...(hosting === "eks"
      ? { HubVpcId: "vpc-00000001", ClusterSubnetCidr1: "10.0.0.0/24", ClusterRouteTable1: "rtb-00000001" }
      : {}),
  };
  const prepare: DeploymentIntent = {
    v: 2,
    region,
    account: ACCOUNT,
    install_id: INSTANCE,
    release_sha256: release,
    template_sha256: file.sha256,
    nonce: "d".repeat(64),
    target: { kind: "stack", name },
    parameters: initial,
    code: {},
    before_sha256: startingStateSha256({ stack_id: null, name, account: ACCOUNT, region }),
  };
  const intent: DeploymentIntent = activate
    ? {
        ...prepare,
        parameters: {
          ...initial,
          DeploymentStage: "active",
          VerifierSignedKey: "code/" + archive,
          VerifierSignedVersion: "archive-v1",
          VerifierCodeSha256: Buffer.from(archive, "hex").toString("base64"),
        },
        before_sha256: startingStateSha256({ stack_id: stackId, template_sha256: canonical, parameters: initial }),
        code: Object.fromEntries(
          ["VerifierFunction", "IntakeFunction", "PlanFunction", "OrdersFunction"].map((k) => [k, archive]),
        ),
      }
    : prepare;
  const choice = {
    classes: ["identity"],
    scope: { accounts: [ACCOUNT], clusters: [] },
    hold: [{ account_id: ACCOUNT, mode: "account" }],
    release_keyset_sha256: plan,
    settings: {},
  };
  const base = { v: 1, plan_id: plan, release_sha256: release, expires: iso(ledger.t + 7 * DAY) };
  const commitment = (i: DeploymentIntent) => deploymentIntentSetSha256([deploymentIntentSha256(i)]);
  const first = ledger.put(
    "defend.enable",
    key.keeper,
    { ...choice, defend_deployment: { ...base, stage: "prepare", deployment_intents_sha256: commitment(prepare) } },
    { key },
  );
  ledger.wait(3 * DAY + 600_000);
  const signed = activate
    ? ledger.put(
        "defend.enable",
        key.keeper,
        {
          ...choice,
          defend_deployment: {
            ...base,
            stage: "activate",
            preparation_sha256: first.body_sha256,
            outputs,
            deployment_intents_sha256: commitment(intent),
          },
        },
        { key },
      )
    : first;
  if (activate) ledger.wait(3 * DAY + 600_000);
  return {
    intent,
    initial,
    ledger,
    first: first.body_sha256,
    request: {
      op: "apply",
      intent: canon(intent),
      approval_sha256: signed.body_sha256,
      intent_hashes: [deploymentIntentSha256(intent)],
    },
  };
}

async function installation(
  hosting: "ecs" | "eks",
  activate = false,
  /** The approval whose window came before this one's. */
  before: (first: string) => string = () => "",
) {
  const { intent, initial, ledger, first, request } = approval(hosting, activate);
  const world = new WindowWorld(ACCOUNT);
  world.nowMs = ledger.t;
  vi.useFakeTimers({ toFake: ["Date"], now: ledger.t });
  vi.stubEnv("AWS_REGION", region);
  vi.stubEnv("AWS_ACCESS_KEY_ID", CREDS.accessKeyId);
  vi.stubEnv("AWS_SECRET_ACCESS_KEY", CREDS.secretAccessKey);
  vi.stubEnv("AWS_SESSION_TOKEN", CREDS.sessionToken);
  const tables = new Map<string, { body: Buffer; lastModified: Date }[]>();
  const phases: string[] = [];
  const write = (key: string, body: Uint8Array, etag: string | null) => {
    const versions = tables.get(key) ?? [];
    if ((versions.length ? `"${versions.length}"` : null) !== etag)
      return { ok: false as const, reason: "exists" as const };
    versions.push({ body: Buffer.from(body), lastModified: new Date(world.nowMs) });
    tables.set(key, versions);
    if (key === "deploy-window.json") phases.push(JSON.parse(Buffer.from(body).toString()).phase);
    return { ok: true as const, versionId: String(versions.length), etag: `"${versions.length}"` };
  };
  const store: WindowJournalStore = {
    getObject(_, key, { versionId }) {
      const versions = tables.get(key) ?? [];
      const version = versionId ?? String(versions.length);
      const found = versions[Number(version) - 1];
      return Promise.resolve(
        found
          ? { ...found, versionId: version, etag: `"${version}"`, date: new Date(world.nowMs).toUTCString() }
          : null,
      );
    },
    putObjectIfAbsent(_, key, body) {
      return Promise.resolve(write(key, body, null));
    },
    putObjectIfMatch(_, key, body, etag) {
      return Promise.resolve(write(key, body, etag));
    },
  };
  const id = request.approval_sha256;
  const nextRun = { run: serialRunId(id), plan: id };
  const earlier = before(first) || id;
  const previous = serialWindowJournal(store, bucket);
  const admitted = await previous.admit({
    run: serialRunId(earlier),
    plan: earlier,
    owner: randomUUID(),
    role: serialRoleIntent(scope),
    scope: serialEstateDigest(scope),
  });
  const bound = await previous.replace(admitted, {
    ...admitted.state,
    role: serialPhysicalRole(role, roleId),
    initialVersion: admitted.version,
  });
  const journal = closeWindowJournal(store, bucket);
  await enterCloseProtocol({ journal, blobs: closeWindowBlobs(store, bucket) }, bound, admitted.version, () =>
    Promise.resolve(),
  );
  const manifest = Buffer.from('{"never_replace":{}}');
  write(releaseObjectKey(sha(manifest)), manifest, null);
  if (activate) write(defendPreparationKey(first), defendPreparationBytes(intent, plan, stackId, outputs), null);
  const s3 = {
    putObjectIfAbsent: (_bucket: string, key: string, body: Uint8Array) =>
      Promise.resolve({ ...write(key, body, null), date: new Date(world.nowMs) }),
    putObjectIfMatch: (_bucket: string, key: string, body: Uint8Array, tag: string) => {
      if (hooks.loseHandoff && key === "deploy-window.json") {
        const next = JSON.parse(Buffer.from(body).toString());
        if (next.phase === "active" && next.lease.until < world.nowMs + 100_000) {
          throw Error("handoff write lost");
        }
      }
      const updated = write(key, body, tag);
      return Promise.resolve({
        ...updated,
        date: new Date(world.nowMs),
        ...(!updated.ok ? { reason: "changed" as const } : {}),
      });
    },
    listObjectVersions: vi.fn(),
    listAllVersions: vi.fn(),
    versionsOfKey: vi.fn(),
    getObjectAttributes: vi.fn(),
    async getObject(b: string, k: string, opts?: { versionId?: string }) {
      const obj = k.endsWith("/" + file.sha256 + ".yaml")
        ? { body: bytes, versionId: "version-1", etag: '"1"', lastModified: new Date(world.nowMs) }
        : await store.getObject(b, k, { maxBytes: 65536, ...opts });
      if (!obj) throw new AwsError("s3", "GetObject", "not_found", 404, "NoSuchKey", null);
      return {
        ...obj,
        date: new Date(world.nowMs),
        storageClass: "STANDARD",
        contentType: null,
        checksumSha256: null,
        objectLockMode: null,
        objectLockRetainUntil: null,
      };
    },
    listObjects() {
      return Promise.resolve({
        entries: [],
        truncated: false,
        nextContinuationToken: null,
        date: new Date(world.nowMs),
      });
    },
  };
  aws.s3.mockReturnValue(s3);
  const verified = {
    release_sha256: release,
    manifest: { params_sha256: sha(manifest) },
    text: {
      release: "v1.0.0",
      seq: 1,
      rollback_floor: 1,
      schema: Object.fromEntries(STORES.map((key) => [key, { writes: 1, reads_min: 1 }])),
      image: { index: "" },
      files: [file, { name: "wardensec-verifier.zip", sha256: archive }],
      canon: [{ name: file.name, sha256: canonical }],
    },
  };
  aws.readAuthority.mockImplementation(async () => ({ input: ledger.input() }));
  aws.release.mockResolvedValue(verified);
  aws.stock.mockResolvedValue({ ok: true, release: verified });
  aws.identity.mockImplementation(async () => ({ account: ACCOUNT, date: new Date(world.nowMs) }));
  const iam = {
    getRole: async () => ({
      arn: role,
      roleId,
      roleName: "Wardensec-DeployV2",
      path: "/",
      createDate: new Date(world.nowMs),
      assumeRolePolicyDocument: null,
      description: null,
      maxSessionDuration: null,
      permissionsBoundaryArn: null,
      tags: [],
      lastUsedDate: null,
    }),
  };
  aws.iam.mockReturnValue(iam);
  world.tags.set("wardensec:hosting", hosting);
  world.tags.set("wardensec:defend", "defend");
  const fuse = fusePolicyArn(world.policyArns, hosting);
  world.attached.add(fuse);
  const base = world.port();
  const counts: number[] = [];
  const hooks: {
    signed?: () => void;
    before?: () => void;
    replaceStack?: boolean;
    activationMs?: number;
    rollback?: boolean;
    loseHandoff?: boolean;
  } = {};
  let reads = 0;
  async function transport(send: () => Promise<void>, keys?: readonly string[]) {
    const guard = iamReservation.getStore();
    if (!guard?.signed) throw Error("missing signed transport");
    hooks.before?.();
    await guard();
    hooks.signed?.();
    await guard.signed(new Date(world.nowMs).toISOString().replace(/[:-]|\.\d{3}/g, ""), {
      headers: {
        authorization: `AWS4-HMAC-SHA256 Credential=${CREDS.accessKeyId}/fixture`,
        "x-amz-security-token": CREDS.sessionToken,
      },
      method: "POST",
      hostname: "iam.amazonaws.com",
      path: "/",
      body: keys
        ? serializeQuery("query", "UntagRole", "2010-05-08", { RoleName: "Wardensec-DeployV2", TagKeys: keys })
        : "",
    });
    await send();
    counts.push(aws.readAuthority.mock.calls.length - reads);
    reads = aws.readAuthority.mock.calls.length;
  }
  const raw: WindowPort = {
    ...base,
    stackStatus: (ref) =>
      ref.stack === name && updating() ? Promise.resolve("UPDATE_IN_PROGRESS") : base.stackStatus(ref),
    roleGeneration: "2",
    policyScope: hosting,
    tagRole: (tags) => transport(() => base.tagRole(tags)),
    untagRole: (keys) => transport(() => base.untagRole(keys), keys),
    attachPolicy: (arn) => transport(() => base.attachPolicy(arn)),
    detachPolicy: (arn) => transport(() => base.detachPolicy(arn)),
  };
  vi.spyOn(windowPorts, "gateWindowPort").mockReturnValue(raw);
  const calls: string[] = [];
  let sent: ChangeSetRequest | undefined;
  let arn = "";
  let executed: string | undefined;
  const baseStack = {
    stackName: "wardensec-base",
    stackId: stackId.replace(name, "wardensec-base"),
    stackStatus: "CREATE_COMPLETE",
    roleArn: null,
    parameters: rows({ Hosting: hosting, InstallId: INSTANCE, DeployJournalVersion: admitted.version }),
    outputs: rows({ DeployRoleArn: role }),
  };
  const hubStack = {
    parameters: rows({ AuthorityGeneration: "01" }),
    outputs: rows({
      CodeSigningConfigArn: configArn,
      CodeSigningProfileVersionArn: `arn:aws:signer:${region}:${ACCOUNT}:/signing-profiles/wd_test/1234567890`,
    }),
  };
  const page = (...items: unknown[]) => ({ items, next: null });
  let updatingUntil = 0;
  const updating = () => updatingUntil > world.nowMs;
  const stackPage = (stack: string) => {
    if (stack === "wardensec-base") return page(baseStack);
    if (stack === "wardensec-hub") return page(hubStack);
    if (stack !== name && stack !== stackId) throw Error("unexpected stack");
    if (!activate && !sent) return page();
    return page({
      stackName: name,
      stackId,
      roleArn: role,
      parameters: rows(executed ? intent.parameters : initial),
      outputs: rows(outputs),
      stackStatus: updating()
        ? "UPDATE_IN_PROGRESS"
        : executed
          ? activate
            ? "UPDATE_COMPLETE"
            : "CREATE_COMPLETE"
          : activate
            ? "CREATE_COMPLETE"
            : "REVIEW_IN_PROGRESS",
      lastUpdatedTime: executed ? new Date(world.nowMs) : null,
      tags: rows({ "wardensec:install": INSTANCE }),
    });
  };
  const describeStacks = (stack: string) => Promise.resolve(stackPage(stack));
  aws.cfn.mockImplementation(
    ({ dispatch }: Parameters<typeof import("../awslite/svc/cloudformation.js").cloudFormationClient>[0]) => {
      const query = <T>(op: string, input: Record<string, string>, send: () => Promise<T>) => {
        const track = () => {
          calls.push(op + " " + (input.StackName ?? ""));
          return send();
        };
        return dispatch
          ? dispatch(op, track, region, input).catch((error: unknown) => {
              if (error instanceof Error) calls.push(op + " blocked: " + error.message);
              throw error;
            })
          : track();
      };
      return {
        describeStacks: (stack: string) => query("DescribeStacks", { StackName: stack }, () => describeStacks(stack)),
        getTemplate: () => query("GetTemplate", {}, async () => ({ templateBody: bytes.toString() })),
        getStackPolicy: () => query("GetStackPolicy", {}, async () => "{}"),
        createChangeSet: (input: ChangeSetRequest) =>
          dispatch?.(
            "CreateChangeSet",
            () => {
              calls.push("CreateChangeSet");
              sent = input;
              arn = `arn:aws:cloudformation:${region}:${ACCOUNT}:changeSet/${input.ChangeSetName}/22222222-2222-2222-2222-222222222222`;
              return Promise.resolve({ id: arn, stackId });
            },
            region,
            { ...input },
          ),
        describeChangeSet: () =>
          query("DescribeChangeSet", {}, async () => ({
            changeSetId: arn,
            changeSetName: sent?.ChangeSetName,
            stackId: hooks.replaceStack && world.markers().length ? stackId.slice(0, -1) + "2" : stackId,
            stackName: name,
            description: sent?.Description,
            parameters: sent?.Parameters,
            tags: sent?.Tags,
            capabilities: sent?.Capabilities,
            notificationArns: [],
            includeNestedStacks: false,
            status: "CREATE_COMPLETE",
            executionStatus: "AVAILABLE",
            next: null,
            changes: [
              {
                logicalId: activate ? "VerifierFunction" : "DefendVpc",
                action: "Add",
                resourceType: activate ? "AWS::Lambda::Function" : "AWS::EC2::VPC",
                replacement: "False",
                details: [],
              },
            ],
          })),
        executeChangeSet: (change: string, token: string, target: string) =>
          query("ExecuteChangeSet", { ChangeSetName: change, ClientRequestToken: token, StackName: target }, () => {
            executed = token;
            if (activate && hooks.activationMs) updatingUntil = world.nowMs + hooks.activationMs;
            world.stack(
              region,
              name,
              hooks.rollback ? "UPDATE_ROLLBACK_COMPLETE" : activate ? "UPDATE_COMPLETE" : "CREATE_COMPLETE",
            );
            world.op(region, name, token);
            return Promise.resolve();
          }),
        describeStackEvents: () =>
          query("DescribeStackEvents", {}, async () =>
            page({
              stackId,
              logicalResourceId: name,
              resourceType: "AWS::CloudFormation::Stack",
              clientRequestToken: executed,
              resourceStatus: updating() ? "UPDATE_IN_PROGRESS" : activate ? "UPDATE_COMPLETE" : "CREATE_COMPLETE",
            }),
          ),
      };
    },
  );
  const context = (started: number) => ({ getRemainingTimeInMillis: () => 900_000 - (world.nowMs - started) });
  const adapter = (started = world.nowMs) =>
    lambdaCloseWindow({
      raw,
      scope,
      s3: s3 as Parameters<typeof lambdaCloseWindow>[0]["s3"],
      cfn: { describeStacks } as Pick<CloudFormationClient, "describeStacks">,
      iam,
      context: { getRemainingTimeInMillis: () => 900_000 - (world.nowMs - started) },
      credentials: () => CREDS,
      nextRun,
      verifyApproval: async () => ({ id, expires: ledger.t + DAY }),
    });
  const under = (plan: string) =>
    lambdaCloseWindow({
      raw,
      scope,
      s3: s3 as Parameters<typeof lambdaCloseWindow>[0]["s3"],
      cfn: { describeStacks } as Pick<CloudFormationClient, "describeStacks">,
      iam,
      context: { getRemainingTimeInMillis: () => 900_000 },
      credentials: () => CREDS,
      nextRun: { run: serialRunId(plan), plan },
      verifyApproval: async () => ({ id: plan, expires: ledger.t + DAY }),
    });
  return {
    store,
    id,
    first,
    under,
    s3,
    hooks,
    invoke: (started = ledger.t) => (hosting === "eks" ? handlerEks : handlerEcs)(request, context(started)),
    world,
    raw,
    journal,
    phases,
    calls,
    counts,
    tables,
    adapter,
    updating,
    fuse,
  };
}
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  vi.resetAllMocks();
});

it.each(["eks", "ecs"] as const)("submits both signed Defend stages through the serial %s applier", async (hosting) => {
  for (const active of [false, true]) {
    aws.readAuthority.mockClear();
    aws.stock.mockClear();
    const f = await installation(hosting, active);
    const result = await f.invoke();
    const trace = {
      result,
      phases: [...new Set(f.phases)],
      calls: f.calls.filter((c) => !c.endsWith("hub") && !c.endsWith("base")),
      reads: aws.readAuthority.mock.calls.length,
      counts: f.counts,
    };
    expect(trace.calls, JSON.stringify(trace)).toContain("CreateChangeSet");
    expect(trace.calls, JSON.stringify(trace)).toContain("ExecuteChangeSet " + stackId);
    expect(trace.phases).toEqual(["admitted", "opening", "active", "closing", "sample1"]);
    expect.soft(trace.reads, JSON.stringify(trace)).toBeLessThan(100);
    expect(aws.stock.mock.calls.length).toBe(1);
    expect(result).toMatchObject({ ok: false, code: "APPLIER_BUSY", detail: expect.stringContaining("settling") });
    const maintenance = gateWindowMaintenance(
      f.raw,
      windowJournal(f.store, bucket),
      () => 800_000,
      undefined,
      () => Promise.resolve(),
      closeActiveJournal(await f.adapter()),
    );
    expect(await maintenance.sealedPlan()).toBe(f.id);
    expect([...f.world.attached]).toEqual([f.fuse]);
    f.world.nowMs += WINDOW_CLOSE_GAP_MS + 4000;
    const retry = await f.invoke();
    expect((await f.journal.read())?.state.phase, JSON.stringify(retry)).toBe("released");
    expect(retry).toMatchObject({ ok: false, code: "APPLIER_ALREADY_APPLIED" });
    if (!active) expect(f.tables.has(defendPreparationKey(f.id))).toBe(true);
    expect(await maintenance.sealedPlan()).toBeNull();
    expect(f.calls.filter((c) => c.startsWith("ExecuteChangeSet "))).toHaveLength(1);
  }
});
it("acknowledges and renews the same approved Defend update across a long activation", async () => {
  const f = await installation("eks", true);
  f.hooks.activationMs = 660_000;
  const start = f.world.nowMs;
  const result = await f.invoke();
  expect(f.world.nowMs - start).toBeGreaterThanOrEqual(660_000);
  expect(f.calls.filter((c) => c.startsWith("ExecuteChangeSet "))).toHaveLength(1);
  expect(f.phases).toContain("sample1");
  expect(result).toMatchObject({ ok: false, code: "APPLIER_BUSY", detail: expect.stringContaining("settling") });
  expect([...f.world.attached]).toEqual([f.fuse]);
  f.world.nowMs += WINDOW_CLOSE_GAP_MS + 4000;
  await f.invoke();
  expect((await f.journal.read())?.state.phase).toBe("released");
  expect(f.calls.filter((c) => c.startsWith("ExecuteChangeSet "))).toHaveLength(1);
});

it.each([false, true])("hands an unfinished activation to one scheduled close (rollback %s)", async (rollback) => {
  const f = await installation("ecs", true);
  f.hooks.rollback = rollback;
  const start = f.world.nowMs;
  let concurrent = false;
  const sleep = f.raw.sleep;
  vi.spyOn(f.raw, "sleep").mockImplementation(async (ms) => {
    if (f.updating() && !concurrent) {
      concurrent = true;
      const live = await f.journal.read();
      await (await f.adapter()).maintain({ waitForClose: true });
      expect((await f.journal.read())?.version).toBe(live?.version);
    }
    await sleep(ms);
  });
  // Simulate the approval and pre-deployment work in the same invocation.
  f.world.nowMs += 300_000;
  f.hooks.activationMs = 540_000;
  const result = await f.invoke();
  expect(concurrent).toBe(true);
  expect(result).toMatchObject({ ok: false, code: "APPLIER_BUSY", detail: expect.stringContaining("gate will close") });
  expect(f.world.nowMs - start).toBeGreaterThanOrEqual(660_000);
  expect(f.world.nowMs - start).toBeLessThanOrEqual(720_000);
  const active = await f.journal.read();
  if (!active?.state.lease) throw Error("missing lease");
  const { key, until } = active.state.lease;
  expect(active.state).toMatchObject({ phase: "active", pending: null, claims: [{ state: "accepted" }] });
  expect(until - f.world.nowMs).toBeGreaterThanOrEqual(90_000);
  expect(until - f.world.nowMs).toBeLessThan(95_000);
  expect(f.world.tags.get(key)).toBe(String(until / 1000));
  expect(f.world.markers()).toHaveLength(1);
  expect(f.world.attached.size).toBeGreaterThan(1);
  expect(f.world.attached.has(f.fuse)).toBe(true);
  expect(f.world.calls.some((c) => c.startsWith("DetachRolePolicy "))).toBe(false);

  // A concurrent bell cannot take the owner's live lease or wait it out.
  await (await f.adapter()).maintain({ waitForClose: true });
  expect((await f.journal.read())?.version).toBe(active.version);
  f.world.nowMs = until + 3000;
  expect(f.updating()).toBe(true);
  // A bell too short for both observations must leave the active fence intact.
  await (await f.adapter(f.world.nowMs - 680_000)).maintain({ waitForClose: true });
  expect((await f.journal.read())?.version).toBe(active.version);
  expect(f.world.calls.some((c) => c.startsWith("DetachRolePolicy "))).toBe(false);
  const observed: boolean[] = [];
  f.world.beforeDetach = () => observed.push(f.updating());
  const began = f.world.nowMs;
  await (await f.adapter()).maintain({ waitForClose: true });
  expect(observed).toEqual([false]);
  const closed = await f.journal.read();
  expect(closed?.state.phase).toBe("released");
  const sample = closed?.state.sample;
  if (!sample?.second || !("kind" in sample)) throw Error("missing recovery receipt");
  expect(sample.second - sample.first).toBeGreaterThanOrEqual(WINDOW_CLOSE_GAP_MS);
  expect(f.world.nowMs - began).toBeLessThan(900_000);
  expect(f.world.markers()).toHaveLength(0);
  expect([...f.world.attached]).toEqual([f.fuse]);
  expect(f.calls.filter((c) => c.startsWith("ExecuteChangeSet "))).toHaveLength(1);
});

it("keeps the original deadline if the handoff journal write is lost after tagging", async () => {
  const f = await installation("eks", true);
  f.world.nowMs += 300_000;
  f.hooks.activationMs = 540_000;
  f.hooks.loseHandoff = true;
  expect(await f.invoke()).toMatchObject({
    code: "APPLIER_BUSY",
    detail: expect.stringContaining("could not be confirmed"),
  });
  const active = await f.journal.read();
  if (!active?.state.lease) throw Error("missing lease");
  const { key, until } = active.state.lease;
  const taggedUntil = Number(f.world.tags.get(key)) * 1000;
  expect(until).toBeGreaterThan(taggedUntil);
  f.world.nowMs = taggedUntil + 5000;
  await (await f.adapter()).maintain({ waitForClose: true });
  expect((await f.journal.read())?.version).toBe(active.version);
  expect(f.world.markers()).toHaveLength(1);
  expect(f.world.calls.some((c) => c.startsWith("DetachRolePolicy "))).toBe(false);
  expect(f.world.attached.has(f.fuse)).toBe(true);
  f.world.nowMs = until + 5000;
  await (await f.adapter()).maintain({ waitForClose: true });
  expect((await f.journal.read())?.state.phase).toBe("released");
  expect([...f.world.attached]).toEqual([f.fuse]);
});
it("bounds repeated authority reads while signing and sending every Defend grant", async () => {
  const f = await installation("eks");
  await f.invoke();
  const attach = f.counts.slice(1, 9);
  expect(attach).toHaveLength(8);
  expect(attach.slice(1)).toEqual(Array(7).fill(2));
});
it.each(["opening", "active", "reopening", "closing"] as const)(
  "recovers an expired Lambda %s only after the fence and independent inventory",
  async (phase) => {
    const f = await installation("eks");
    const writer = await f.adapter();
    const opened = await openWindow({ ...f.raw, openingPort: writer.writer }, "gate");
    expect(opened.ok).toBe(true);
    const head = await f.journal.read();
    if (!head?.state.lease) throw Error("missing lease");
    const displaced = await f.journal.replace(head, { ...head.state, phase });
    await (await f.adapter()).settle();
    expect((await f.journal.read())?.version).toBe(displaced.version);
    f.world.nowMs = head.state.lease.until + 5000;
    const recover = await f.adapter();
    await recover.maintain();
    expect((await f.journal.read())?.state.phase).toBe("recovery");
    expect([...f.world.attached]).toEqual([f.fuse]);
    await (await f.adapter()).maintain();
    expect((await f.journal.read())?.state.phase).toBe("recovery");
    f.world.nowMs += WINDOW_CLOSE_GAP_MS + 4000;
    await recover.maintain();
    expect((await f.journal.read())?.state.phase).toBe("recovery");
    await (await f.adapter()).settle();
    expect((await f.journal.read())?.state.phase).toBe("released");
  },
);

it.each(["opening", "active"] as const)("reports only the approved, live Defend %s as progress", async (phase) => {
  const f = await installation("eks");
  const writer = await f.adapter();
  const opened = await openWindow({ ...f.raw, openingPort: writer.writer }, "gate");
  expect(opened.ok).toBe(true);
  const head = await f.journal.read();
  if (!head?.state.lease) throw Error("missing lease");
  const at = await f.journal.replace(head, {
    ...head.state,
    phase,
    pending: {
      id: randomUUID(),
      action: "attach",
      state: "reserved",
      at: f.world.nowMs,
      lastSignedAmzDate: null,
      attempts: 0,
      payload: plan,
    },
  });
  const maintenance = gateWindowMaintenance(
    f.raw,
    windowJournal(f.store, bucket),
    () => 800_000,
    undefined,
    () => Promise.resolve(),
    closeActiveJournal(writer),
  );
  const poll = () => maintenance.frozenWindow(false, async (id) => (id === f.id ? "prepare" : null));
  expect(await poll()).toEqual({ stage: "prepare" });
  expect(await maintenance.frozenWindow(false, async () => null)).toBe("ambiguous");
  expect(await maintenance.frozenWindow(false)).toBe("ambiguous");
  if (!at.state.pending) throw Error("missing reservation");
  const unknown = await f.journal.replace(at, {
    ...at.state,
    pending: { ...at.state.pending, state: "unknown", lastSignedAmzDate: f.world.nowMs, attempts: 1 },
  });
  expect(await poll()).toBe("ambiguous");
  await f.journal.replace(unknown, at.state);
  f.world.nowMs = head.state.lease.until + 5000;
  expect(await poll()).toBe("ambiguous");
});

it.each(["before", "signed"] as const)("rechecks a revoked release at the %s IAM boundary", async (boundary) => {
  const f = await installation("eks");
  f.hooks[boundary] = () => {
    if (f.world.attached.size === 2) aws.release.mockResolvedValue(null);
  };
  await f.invoke();
  expect(f.world.calls.filter((c) => c.startsWith("AttachRolePolicy "))).toHaveLength(1);
  expect(f.calls).not.toContain("CreateChangeSet");
});

it("never submits a proposal whose stack ARN moved after the marker was written", async () => {
  const f = await installation("eks");
  f.hooks.replaceStack = true;
  await f.invoke();
  expect(f.calls).toContain("CreateChangeSet");
  expect(f.calls.some((c) => c.startsWith("ExecuteChangeSet "))).toBe(false);
});

it.each(["UPDATE_IN_PROGRESS", "throttled"] as const)(
  "retains an expired gate window for a marked stack reading %s",
  async (status) => {
    const f = await installation("eks");
    const writer = await f.adapter();
    const opened = await openWindow({ ...f.raw, openingPort: writer.writer }, "gate", {
      region,
      stack: name,
      token: "wd-deploy",
      exact: { stackId, owner: INSTANCE },
    });
    if (!opened.ok) throw Error(opened.detail);
    f.world.stack(region, name, status);
    f.world.nowMs = opened.lease.expires * 1000 + 5000;
    await expect((await f.adapter()).maintain()).rejects.toThrow();
    expect((await f.journal.read())?.state.phase).toBe("active");
    expect(f.world.calls.some((c) => c.startsWith("DetachRolePolicy "))).toBe(false);
  },
);

it("waits out even a late signed attempt and refuses a changed recovery inventory", async () => {
  const f = await installation("eks");
  const writer = await f.adapter();
  const opened = await openWindow({ ...f.raw, openingPort: writer.writer }, "gate");
  if (!opened.ok) throw Error(opened.detail);
  const prior = await f.journal.read();
  if (!prior?.state.lease) throw Error("no lease");
  const signed = prior.state.lease.until - 1000;
  await f.journal.replace(prior, {
    ...prior.state,
    phase: "closing",
    pending: {
      id: randomUUID(),
      action: "detach",
      payload: plan,
      state: "unknown",
      at: signed,
      attempts: 1,
      lastSignedAmzDate: signed,
    },
  });
  f.world.nowMs = signed + 120_000;
  await (await f.adapter()).maintain();
  expect((await f.journal.read())?.state.phase).toBe("closing");
  f.world.nowMs += 900_000;
  f.world.tags.set("wardensec:window:gate:0000000000009999", "1");
  await expect((await f.adapter()).maintain()).rejects.toThrow(/outside/);
  expect(f.world.calls.some((c) => c.startsWith("DetachRolePolicy "))).toBe(false);
});

/** The preparation's applier opened its window, removed every grant and left the second reading to a later call. */
async function sealedBy(f: Awaited<ReturnType<typeof installation>>, plan: string) {
  const opened = await openWindow({ ...f.raw, openingPort: (await f.under(plan)).writer }, "gate");
  if (!opened.ok) throw Error(opened.detail);
  await expect(closeWindow({ ...f.raw }, opened.lease, { settled: true })).rejects.toThrow(/settling/);
  const head = await f.journal.read();
  expect(head?.state).toMatchObject({ phase: "sample1", plan });
  expect([...f.world.attached]).toEqual([f.fuse]);
  if (!head?.state.lease) throw Error("missing sealed lease");
  return head.state.lease;
}
const executions = (f: Awaited<ReturnType<typeof installation>>) =>
  f.calls.filter((c) => c.startsWith("ExecuteChangeSet "));

// Live, twice: the activation was signed while the preparation's window stood sealed. Nothing could finish that close,
// so no gate check rolled the activation out and only `warden setup recover --window` freed the role.
it.each(["eks", "ecs"] as const)(
  "closes the preparation's sealed window and rolls the %s activation out",
  async (h) => {
    const f = await installation(h, true, (first) => first);
    const lease = await sealedBy(f, f.first);
    f.world.nowMs += WINDOW_CLOSE_GAP_MS + 4000;
    expect(f.world.nowMs).toBeLessThan(lease.until);
    await f.invoke();
    expect(executions(f)).toEqual(["ExecuteChangeSet " + stackId]);
    expect((await f.journal.read())?.state).toMatchObject({ phase: "sample1", plan: f.id });
    expect([...f.world.attached]).toEqual([f.fuse]);
  },
);

it("does not let an activation close a window that another approval sealed", async () => {
  const other = "e".repeat(64);
  const f = await installation("ecs", true, () => other);
  await sealedBy(f, other);
  const sealed = await f.journal.read();
  f.world.nowMs += WINDOW_CLOSE_GAP_MS + 4000;
  expect(await f.invoke()).toMatchObject({ ok: false, code: "APPLIER_BUSY" });
  expect((await f.journal.read())?.version).toBe(sealed?.version);
  expect(executions(f)).toEqual([]);
});

it("does not let an activation resume a preparation's window that still holds grants", async () => {
  const f = await installation("ecs", true, (first) => first);
  const opened = await openWindow({ ...f.raw, openingPort: (await f.under(f.first)).writer }, "gate");
  expect(opened.ok).toBe(true);
  const open = await f.journal.read();
  expect(await f.invoke()).toMatchObject({ ok: false });
  expect((await f.journal.read())?.version).toBe(open?.version);
  expect(executions(f)).toEqual([]);
});

it.each(["sample1", "finalizing"])(
  "recovers a %s window by schedule once its lease ends, not before",
  async (phase) => {
    const f = await installation("ecs", true, (first) => first);
    const lease = await sealedBy(f, f.first);
    f.world.nowMs += WINDOW_CLOSE_GAP_MS + 4000;
    if (phase === "finalizing") {
      vi.spyOn(f.raw, "untagRole").mockRejectedValueOnce(Error("the invocation stopped"));
      await expect((await f.under(f.first)).settle()).rejects.toThrow("the invocation stopped");
    }
    const sealed = await f.journal.read();
    expect(sealed?.state.phase).toBe(phase);
    await (await f.adapter()).maintain({ waitForClose: true });
    expect((await f.journal.read())?.version).toBe(sealed?.version);
    f.world.nowMs = lease.until + 5000;
    await (await f.adapter()).maintain({ waitForClose: true });
    expect((await f.journal.read())?.state.phase).toBe("released");
    expect(f.world.markers()).toHaveLength(0);
    expect([...f.world.attached]).toEqual([f.fuse]);
    await f.invoke(f.world.nowMs);
    expect(executions(f)).toEqual(["ExecuteChangeSet " + stackId]);
  },
);

describe("an S3 fault on the applier's window journal", () => {
  const fault = (status: number) =>
    new AwsError("s3", "PutObject", status >= 500 ? "server" : "client", status, "InternalError", null);
  /** Fails the journal write that follows the third grant: the middle of the opening. */
  function failing(f: Awaited<ReturnType<typeof installation>>, status: number, times: number, landed: boolean) {
    const put = f.s3.putObjectIfMatch;
    let left = times;
    f.s3.putObjectIfMatch = (bucket, key, body, tag) => {
      if (key !== "deploy-window.json" || f.world.attached.size !== 4 || left === 0) return put(bucket, key, body, tag);
      left--;
      if (landed) put(bucket, key, body, tag);
      return Promise.reject(fault(status));
    };
    return () => times - left;
  }

  it.each([false, true])("is sent again and the activation still rolls out (write landed %s)", async (landed) => {
    const f = await installation("eks", true);
    const failed = failing(f, 500, 1, landed);
    await f.invoke();
    expect(failed()).toBe(1);
    expect(executions(f)).toEqual(["ExecuteChangeSet " + stackId]);
  });

  it("is not sent again when S3 refused it, and the log says why nothing rolled out", async () => {
    const f = await installation("eks", true);
    const failed = failing(f, 403, 1, false);
    const lines: string[] = [];
    vi.spyOn(lineStdout, "write", "get").mockReturnValue((line) => void lines.push(line));
    await f.invoke();
    expect(failed()).toBe(1);
    expect(executions(f)).toEqual([]);
    expect(lines.map((line) => JSON.parse(line))).toContainEqual(
      expect.objectContaining({ msg: "install_gate.refused", fn: "applier", code: "GATE_DEPLOY_WINDOW_REFUSED" }),
    );
  });
});

// The applier continues a failed rollback only when its own journal holds the update and the state before it. Setup makes
// the first state of a stack, so the update itself has to record that state.
it("records the signed state before an update, so that a failed rollback of it can be continued", async () => {
  const f = await installation("ecs", true);
  await f.invoke();
  const read = (key: string) => Promise.resolve(f.tables.get(key)?.at(-1)?.body ?? null);
  const attempt = [...f.tables.keys()].find((key) => key.startsWith(`claims/applied/outcome-attempt/${f.id}/`)) ?? "";
  const token = /"token":"(wardensec-[0-9a-f]{16})"/.exec(String(await read(attempt)))?.[1];
  expect(token).toBeDefined();
  const event = {
    stackId,
    logicalResourceId: name,
    resourceType: "AWS::CloudFormation::Stack",
    resourceStatus: "UPDATE_ROLLBACK_FAILED",
    clientRequestToken: token,
  };
  const live = { stackId, stackName: name, stackStatus: "UPDATE_ROLLBACK_FAILED", roleArn: role };
  const cfn = {
    describeStacks: async () => ({ items: [live], next: null }),
    describeStackEvents: async () => ({ items: [event], next: null }),
  } as unknown as Pick<CloudFormationClient, "describeStacks" | "describeStackEvents">;
  const target = { stack: name, account: ACCOUNT, region, role };
  expect(await rollbackTarget(cfn, read, target)).toMatchObject({ stackId, token });
  // An update that the applier did not send is still refused.
  event.clientRequestToken = "wardensec-0000000000000000";
  expect(await rollbackTarget(cfn, read, target)).toBeNull();
});
