import { createHash } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import { fold } from "../authority/kernel/fold.js";
import { TRUST_PATH_FILES } from "../authority/kernel/kinds/release-adopt.js";
import { valueSha256 } from "../authority/kernel/policykeys.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { ownTrust, trustHashes } from "../authority/kernel/trust.js";
import { AwsError, TransportError } from "../awslite/http.js";
import * as lambda from "../awslite/svc/lambda.js";
import * as planner from "../gate/apply/cfn-plan.js";
import { publishJournalRows } from "../gate/journal-publication.js";
import { bootstrapRoleProof } from "../gate/mode.js";
import { readVerifiedApproval } from "../gate/verified-outcome.js";
import * as windowPorts from "../gate/window-port.js";
import { WindowWorld } from "../install/__fixtures__/deploy-window.js";
import {
  type DeploymentIntent,
  deploymentIntentSetSha256,
  deploymentIntentSha256,
  readDeploymentIntent,
} from "../install/deployment-intent.js";
import { readDeploymentReview } from "../install/deployment-review.js";
import { startingStateSha256 } from "../install/deployment-state.js";
import { memberStartingState } from "../install/member-deployment-state.js";
import { canonTemplate } from "../release/canon.js";
import { closeCapture } from "../testing/__fixtures__/bootstrap-close-rows.js";
import { ACCOUNT, DAY, hex, iso, keeperId, Ledger, newKey, ORIGIN, RP_ID } from "../testing/authority-ledger.js";
import { testLicense } from "../testing/license-keys.js";
import { applySignedDeployment } from "./apply.js";
import { handler, handlerEcs, handlerEks } from "./handler.js";
import { memberOperationId } from "./member.js";
import {
  outcomeAttemptKey,
  outcomeBytes,
  outcomeIndexBytes,
  outcomeIndexKey,
  outcomeKey,
  readOutcomeIndex,
} from "./outcome.js";
import { verifyUnsentBatch } from "./outcome-request.js";
import { deploymentAttempt, deploymentAttemptKey } from "./settled.js";
import { claimBytes, closureKey, recordedAttempt, submissionKey, submissionToken } from "./submission.js";

const ports = vi.hoisted(() => ({
  windowObject: { value: Buffer.alloc(0), revision: 0, modified: 0 },
  readAuthority: vi.fn(),
  identity: vi.fn(),
  assumeRole: vi.fn(),
  journalRead: vi.fn(),
  legacyRows: vi.fn(),
  journalPut: vi.fn(),
  subscriptions: vi.fn(),
  describeStackSetOperation: vi.fn(),
  describeStackSet: vi.fn(),
  describeStackInstance: vi.fn(),
  listStackSetOperationResults: vi.fn(),
  describeStackEvents: vi.fn(),
  stack: vi.fn(),
  base: vi.fn(),
  template: vi.fn(),
  changeSet: vi.fn(),
  execute: vi.fn(),
  updateStackInstances: vi.fn(),
  route: vi.fn(),
  verifyStocked: vi.fn(),
  release: vi.fn(),
}));

vi.mock("../authority/kernel/read.js", () => ({ readAuthority: ports.readAuthority }));
vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);
vi.mock("../awslite/svc/sts.js", () => ({
  stsClient: () => ({ getCallerIdentity: ports.identity, assumeRole: ports.assumeRole }),
}));
vi.mock("../release/builtin-root.js", () => ({ builtInRootBytes: () => new Uint8Array([42]) }));
vi.mock("../gate/release-load.js", () => ({ verifyStocked: ports.verifyStocked }));
vi.mock("../awslite/s3.js", () => {
  const objects = new Map<string, Buffer>();
  return {
    s3Client: () => ({
      listObjects: (_bucket: string, opts: { prefix: string }) =>
        Promise.resolve({ entries: ports.legacyRows(opts.prefix) ?? [], truncated: false }),
      getObject: (_bucket: string, key: string) => {
        if (key === "deploy-window.json") {
          const body = ports.windowObject.value.length
            ? ports.windowObject.value
            : Buffer.from(
                JSON.stringify({
                  protocol: 1,
                  revision: "f4874fc1-a937-4e1e-8718-7ef847f98fa4",
                  frozen: null,
                  pending: null,
                  lastWrite: 0,
                  emptyAt: null,
                }),
              );
          return Promise.resolve({
            body,
            lastModified: new Date(ports.windowObject.modified),
            etag: `"${ports.windowObject.revision}"`,
            versionId: `v${ports.windowObject.revision}`,
          });
        }
        if (!key.startsWith("claims/applied/writer/") && ports.journalRead.getMockImplementation())
          return ports.journalRead(key);
        if (key.startsWith("claims/") && !objects.has(key))
          return Promise.reject(new AwsError("s3", "GetObject", "not_found", 404, "NoSuchKey", null));
        return Promise.resolve({ body: objects.get(key) ?? Buffer.alloc(0), lastModified: null });
      },
      putObjectIfMatch: (_bucket: string, key: string, body: Uint8Array, etag: string) => {
        if (key !== "deploy-window.json" || etag !== `"${ports.windowObject.revision}"`)
          return Promise.resolve({ ok: false, reason: "changed" });
        ports.windowObject.value = Buffer.from(body);
        ports.windowObject.revision++;
        ports.windowObject.modified = Date.now();
        return Promise.resolve({
          ok: true,
          etag: `"${ports.windowObject.revision}"`,
          versionId: `v${ports.windowObject.revision}`,
        });
      },
      putObjectIfAbsent: (_bucket: string, key: string, body: Uint8Array) => {
        ports.journalPut(key, body);
        if (objects.has(key)) return Promise.resolve({ ok: false, reason: "exists", date: null });
        objects.set(key, Buffer.from(body));
        return Promise.resolve({ ok: true, date: null, versionId: null, etag: null });
      },
    }),
  };
});
vi.mock("./request.js", async (original) => {
  const { applyDeploymentRequest } = await original<typeof import("./request.js")>();
  return {
    applyDeploymentRequest: (...args: Parameters<typeof applyDeploymentRequest>) =>
      ports.route.getMockImplementation() ? ports.route(...args) : applyDeploymentRequest(...args),
  };
});
vi.mock("../awslite/svc/sns.js", () => ({
  snsClient: ({ credentials }: { credentials: () => unknown }) => ({
    listSubscriptionsByTopic: (topic: string, token: string | null) => ports.subscriptions(topic, token, credentials()),
  }),
}));
vi.mock("./release.js", () => ({
  bindingDeploymentSequence: () => Promise.resolve(1),
  applierRelease: (...args: unknown[]) => ports.release(...args) ?? Promise.resolve(null),
}));

const baseRole = {
  roleArn: null,
  outputs: [{ key: "DeployRoleArn", value: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`, exportName: null }],
};
vi.mock("../awslite/svc/cloudformation.js", () => ({
  cloudFormationClient: () => ({
    describeChangeSet: ports.changeSet,
    executeChangeSet: ports.execute,
    getStackPolicy: async () => "{}",
    getTemplate: async (name: string) => ({ templateBody: ports.template(name) ?? "{}" }),
    describeStacks: (name: string, token: string | null) =>
      name === "wardensec-base" && ports.base.getMockImplementation()
        ? ports.base(token)
        : name !== "wardensec-base" && ports.stack.getMockImplementation()
          ? ports.stack(name)
          : Promise.resolve({
              next: null,
              items: [
                {
                  ...(name === "wardensec-base" ? baseRole : {}),
                  parameters: [
                    name === "wardensec-base"
                      ? { key: "InstallId", value: "abcdefgh" }
                      : { key: "AuthorityGeneration", value: "01" },
                    ...(name === "wardensec-base" ? [{ key: "Hosting", value: "eks" }] : []),
                  ],
                },
              ],
            }),
    updateStackInstances: ports.updateStackInstances,
    describeStackSetOperation: ports.describeStackSetOperation,
    describeStackSet: ports.describeStackSet,
    describeStackInstance: ports.describeStackInstance,
    listStackSetOperationResults: ports.listStackSetOperationResults,
    describeStackEvents: ports.describeStackEvents,
  }),
}));

afterEach(() => {
  ports.windowObject.value = Buffer.alloc(0);
  ports.windowObject.revision = 0;
  ports.windowObject.modified = Date.now();
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  vi.resetAllMocks();
});

it.each([
  { hosting: "ecs", configured: "ecs", legacy: false },
  { hosting: "eks", configured: "eks", legacy: false },
  { hosting: "ecs", configured: "eks", legacy: false },
  { hosting: "eks", configured: "eks", legacy: true },
])("checks a captured $hosting close ($configured, legacy $legacy)", async (fixture) => {
  const { hosting, configured, legacy } = fixture;
  const invoke = configured === "ecs" ? handlerEcs : hosting === "eks" ? handlerEks : handler;
  vi.stubEnv("AWS_REGION", "eu-west-1");
  const ledger = new Ledger();
  const key = newKey(keeperId(1));
  ledger.genesis([key]);
  const adopted = "a".repeat(64);
  ports.readAuthority.mockResolvedValue({
    input: ledger.input({
      trust: { models: [], release: { release_sha256: adopted, kernel_sha256: "b".repeat(64) } },
    }),
  });
  ports.identity.mockImplementation(() => Promise.resolve({ account: ACCOUNT, date: new Date(ledger.t) }));
  const template = Buffer.from("Parameters: {GateBootstrap: {Type: String}, Hosting: {Type: String}}");
  const file = {
    name: "wardensec-gate.yaml",
    bytes: template.length,
    sha256: createHash("sha256").update(template).digest("hex"),
  };
  const canonical = { ...file, sha256: createHash("sha256").update(canonTemplate(template)).digest("hex") };
  ports.verifyStocked.mockResolvedValue({
    ok: true,
    release: { text: { files: [file], canon: [canonical] }, manifest: { params_sha256: "c".repeat(64) } },
  });
  const journal = new Map<string, Buffer>();
  const isRefusalKey = (key: string) => key.startsWith("claims/configurations/bootstrap-close/");
  let failure: "role read" | "journal read" | "journal write" | "journal readback" | "malformed" | undefined;
  ports.journalPut.mockImplementation((key, bytes) => {
    if (isRefusalKey(key) && failure === "journal write")
      throw new AwsError("s3", "PutObject", "denied", 403, "AccessDenied", null);
    journal.set(key, Buffer.from(bytes));
  });
  ports.journalRead.mockImplementation((key: string) => {
    if (key.endsWith(`/${file.sha256}.yaml`)) return Promise.resolve({ body: template, versionId: "version" });
    const body = journal.get(key);
    if (isRefusalKey(key)) {
      if (failure === "journal read" || (failure === "journal readback" && body !== undefined))
        return Promise.reject(new AwsError("s3", "GetObject", "throttled", 503, "SlowDown", null));
      if (failure === "malformed") return Promise.resolve({ body: Buffer.from("{}") });
    }
    return body === undefined
      ? Promise.reject(new AwsError("s3", "GetObject", "not_found", 404, "NoSuchKey", null))
      : Promise.resolve({ body });
  });
  ports.base.mockResolvedValue({
    next: null,
    items: [
      {
        ...baseRole,
        stackId: `arn:aws:cloudformation:eu-west-1:${ACCOUNT}:stack/wardensec-base/id`,
        parameters: [
          { key: "InstallId", value: "abcdefgh" },
          legacy ? { key: "InstallerClusterName", value: "legacy-cluster" } : { key: "Hosting", value: hosting },
        ],
      },
    ],
  });
  const stackId = `arn:aws:cloudformation:eu-west-1:${ACCOUNT}:stack/wardensec-gate/id`;
  let gateHosting = hosting;
  ports.stack.mockImplementation((name: string) =>
    Promise.resolve({
      next: null,
      items: [
        {
          stackId,
          stackStatus: "UPDATE_COMPLETE",
          parameters:
            name === "wardensec-hub"
              ? [{ key: "AuthorityGeneration", value: "01" }]
              : [
                  { key: "GateBootstrap", value: "yes" },
                  { key: "Hosting", value: gateHosting },
                ],
        },
      ],
    }),
  );
  ports.template.mockImplementation((name) =>
    legacy && name?.includes("/wardensec-base/")
      ? "Parameters: {InstallerClusterName: {Type: String}}"
      : template.toString(),
  );
  const world = new WindowWorld(ACCOUNT);
  const makePort = vi.spyOn(windowPorts, "gateWindowPort").mockImplementation((deps) => ({
    ...world.port(),
    policyScope: deps.policyScope,
    ...(deps.legacyHosting ? { legacyHosting: true } : {}),
  }));
  const request = { op: "close-bootstrap" };
  if (hosting !== configured) {
    await expect(invoke({ op: "bootstrap-close-status" })).resolves.toMatchObject({
      ok: false,
      code: "APPLIER_BOOTSTRAP_CLOSE_HOSTING",
    });
    expect(ports.journalPut).not.toHaveBeenCalled();
    await expect(invoke(request)).resolves.toMatchObject({
      ok: false,
      code: "APPLIER_BOOTSTRAP_CLOSE_HOSTING",
      data: { configured: "eks", installation: "ecs" },
      detail: expect.stringMatching(/warden --root-sha256=[0-9a-f]{64} base-update/),
    });
    expect(world.calls).toEqual([]);
    expect(makePort).not.toHaveBeenCalled();
    return;
  }
  await expect(invoke({ op: "bootstrap-close-status", unexpected: true })).resolves.toEqual({
    ok: false,
    code: "APPLIER_REQUEST_INVALID",
  });
  const probe = await invoke({ op: "bootstrap-close-status" });
  if (legacy) expect(probe).toEqual({ ok: true });
  else
    expect(probe).toEqual({
      ok: false,
      code: "APPLIER_HOSTING_UNREAD",
      detail: expect.stringMatching(/wardensec:hosting.*Wardensec-Deploy/),
    });
  expect(ports.journalPut).not.toHaveBeenCalled();
  world.calls.length = 0;
  const otherHosting = hosting === "ecs" ? "eks" : "ecs";
  world.tags.set("wardensec:hosting", otherHosting);
  const now = vi.spyOn(Date, "now").mockReturnValue(ledger.t);
  const refused = { ok: false, code: "APPLIER_BOOTSTRAP_CLOSE_HOSTING", since: ledger.t, unchanged: false };
  const response = (data: typeof refused) => ({ ok: false, code: refused.code, data });
  await expect(invoke({ op: "bootstrap-close-status" })).resolves.toMatchObject(response(refused));
  expect(ports.journalPut).not.toHaveBeenCalled();
  world.calls.length = 0;
  await expect(invoke(request)).resolves.toMatchObject(response(refused));
  expect(makePort).toHaveBeenLastCalledWith(expect.objectContaining({ policyScope: hosting }));
  now.mockReturnValue(ledger.t + 3_600_000);
  await expect(invoke(request)).resolves.toMatchObject(response({ ...refused, unchanged: true }));
  expect(world.calls).toEqual(["ListRoleTags", "ListRoleTags"]);
  const refusalWrites = () => ports.journalPut.mock.calls.filter(([key]) => isRefusalKey(key));
  expect(refusalWrites()).toHaveLength(1);
  gateHosting = otherHosting;
  await expect(invoke(request)).resolves.toMatchObject(response({ ...refused, since: ledger.t + 3_600_000 }));
  expect(refusalWrites()).toHaveLength(2);

  for (const step of ["role read", "journal read", "journal write", "journal readback", "malformed"] as const) {
    failure = step;
    world.tags.set("wardensec:hosting", step.replaceAll(" ", "-"));
    if (step === "role read") world.failing.set("ListRoleTags", "AccessDenied");
    await expect(invoke(request), step).resolves.toEqual({ ok: false, code: "APPLIER_EVIDENCE_UNREAD" });
    world.failing.clear();
  }
  failure = undefined;
  expect(world.calls.every((call) => call === "ListRoleTags")).toBe(true);

  gateHosting = hosting;
  if (legacy) world.tags.delete("wardensec:hosting");
  else world.tags.set("wardensec:hosting", hosting);
  world.stack("eu-west-1", "wardensec-gate", "UPDATE_COMPLETE");
  const changeName = `wd-applier-${"a".repeat(16)}-${"b".repeat(32)}`;
  const changeSet = `arn:aws:cloudformation:eu-west-1:${ACCOUNT}:changeSet/${changeName}/00000000-1111-4222-8333-aabbccddeeff`;
  const recorded = closeCapture("tag only").Changes[0]?.ResourceChange;
  if (!recorded) throw new Error("Missing close fixture");
  const reduction = bootstrapRoleProof({
    action: recorded.Action,
    replacement: recorded.Replacement,
    scope: recorded.Scope,
    beforeContext: recorded.BeforeContext,
    afterContext: recorded.AfterContext,
    details: recorded.Details.map(({ Target, ChangeSource, CausingEntity }) => ({
      attribute: Target.Attribute,
      path: Target.Path,
      beforeValue: Target.BeforeValue,
      afterValue: Target.AfterValue,
      attributeChangeType: Target.AttributeChangeType,
      requiresRecreation: Target.RequiresRecreation,
      changeSource: ChangeSource,
      causingEntity: CausingEntity,
    })),
  });
  expect(reduction).toBe("bootstrap-tag");
  const planned = vi.spyOn(planner, "planStack").mockResolvedValue({
    template: { file: file.name, raw_sha256: file.sha256, matched: "raw" },
    change_set_name: changeName,
    change_set_arn: changeSet,
    changes_sha256: null,
    changes: [{ action: "Modify", logical_id: "GateRole", resource_type: "AWS::IAM::Role", replacement: "False" }],
    refusals: [],
    gateRoleReduction: "bootstrap-tag",
  });
  ports.execute.mockResolvedValue(undefined);
  await expect(invoke(request, { getRemainingTimeInMillis: () => 0 })).resolves.toEqual({ ok: true });
  expect(planned).toHaveBeenCalledOnce();
  expect(ports.execute).toHaveBeenCalledOnce();
  // The hosting's six grants and its fuse, the fuse first.
  const attaches = world.calls.filter((call) => call.startsWith("AttachRolePolicy"));
  expect(attaches[0]).toBe(`AttachRolePolicy Wardensec-Deploy-${hosting === "ecs" ? "Ecs-" : ""}Fuse`);
  expect(new Set(attaches)).toEqual(
    new Set([
      ...Array.from(
        { length: 6 },
        (_, index) => `AttachRolePolicy Wardensec-Deploy-${hosting === "ecs" ? "Ecs-" : ""}${index + 1}`,
      ),
      `AttachRolePolicy Wardensec-Deploy-${hosting === "ecs" ? "Ecs-" : ""}Fuse`,
    ]),
  );
});

it.each([
  { name: "explicit ECS", parameter: "ecs", outcome: "ok" },
  { name: "explicit EKS", parameter: "eks", outcome: "ok" },
  { name: "legacy EKS proof", legacy: true, outcome: "ok" },
  { name: "absent without proof", outcome: "unread" },
  { name: "invalid value", parameter: "ECS", outcome: "unread" },
  { name: "read denied", failed: "denied", outcome: "unread" },
  { name: "read throttled past retries", failed: "throttled", outcome: "unread" },
  { name: "two pages disagreeing", next: "page-two", outcome: "unread" },
] as const)("proves installation Hosting from $name", async (test) => {
  vi.stubEnv("AWS_REGION", "eu-west-1");
  const invoke = test.parameter === "ecs" ? handlerEcs : handler;
  ports.identity.mockResolvedValue({ account: ACCOUNT });
  ports.route.mockResolvedValue({ ok: true });
  const parameters = [{ key: "InstallId", value: "abcdefgh" }];
  if (test.parameter !== undefined) parameters.push({ key: "Hosting", value: test.parameter });
  if ("legacy" in test) {
    parameters.push({ key: "InstallerClusterName", value: "legacy-cluster" });
    ports.template.mockReturnValue("Parameters: {InstallerClusterName: {Type: String}}");
  }
  if (test.failed !== undefined) {
    const denied = test.failed === "denied";
    ports.base.mockRejectedValue(
      new AwsError(
        "cloudformation",
        "DescribeStacks",
        test.failed,
        denied ? 403 : 429,
        denied ? "AccessDenied" : "Throttling",
        null,
      ),
    );
  } else {
    const stackId = `arn:aws:cloudformation:eu-west-1:${ACCOUNT}:stack/wardensec-base/id`;
    if ("next" in test) {
      ports.base.mockImplementation((token) =>
        Promise.resolve({
          items: [{ stackId, parameters: [...parameters, { key: "Hosting", value: token === null ? "ecs" : "eks" }] }],
          next: token === null ? test.next : null,
        }),
      );
    } else {
      ports.base.mockResolvedValue({ items: [{ ...baseRole, parameters, stackId }], next: null });
    }
  }
  const output = await invoke({ op: "apply", intent: "hosting fixture" }, { getRemainingTimeInMillis: () => 9000 });
  if ("next" in test) {
    expect(ports.base).toHaveBeenCalledTimes(2);
    expect(ports.base).toHaveBeenNthCalledWith(1, null);
    expect(ports.base).toHaveBeenNthCalledWith(2, test.next);
  }
  if ("failed" in test) expect(ports.base).toHaveBeenCalledTimes(test.failed === "throttled" ? 3 : 1);
  if (test.outcome === "ok") expect(output).toEqual({ ok: true });
  else {
    expect(output).toEqual({
      ok: false,
      code: "APPLIER_HOSTING_UNREAD",
      detail: expect.stringMatching(/Hosting.*wardensec-base/),
    });
    expect(ports.journalPut).not.toHaveBeenCalled();
  }
});

it.each([
  { signed: null, tag: null },
  { signed: "1".repeat(64), tag: null },
  { signed: null, tag: "2".repeat(64) },
])(
  "verifies a later generation independently of its optional recovery tag ($signed, $tag)",
  async ({ signed, tag }) => {
    vi.stubEnv("AWS_REGION", "eu-west-1");
    const old = new Ledger(ACCOUNT, "abcdefgh");
    const head = old.genesis([newKey(keeperId(1))]);
    const live = new Ledger(ACCOUNT, "abcdefgh");
    live.generation = 2;
    live.t = old.t + DAY;
    live.genesis([newKey(keeperId(1))], undefined, {
      carry: { generation: 1, head_sha256: head.hash },
      recovery: { lock_days: 7, ...(signed ? { commitment: signed } : {}) },
    });
    live.recovery = tag;
    let generation = "02";
    ports.identity.mockResolvedValue({ account: ACCOUNT, date: new Date(live.t + 60000) });
    ports.stack.mockImplementation(() =>
      Promise.resolve({
        next: null,
        items: [{ parameters: [{ key: "AuthorityGeneration", value: generation }] }],
      }),
    );
    ports.readAuthority.mockImplementation(({ bucket }) =>
      Promise.resolve({ input: (bucket.generation === 2 ? live : old).input() }),
    );
    ports.verifyStocked.mockResolvedValue({ ok: true, release: { manifest: { params_sha256: "b".repeat(64) } } });
    ports.route.mockResolvedValue({ ok: true });
    await handler({ op: "apply", intent: "generation fixture" });
    const writer = ports.route.mock.calls[0]?.[0] as import("./request.js").ApplierRequestPorts;
    const ledger = await writer.readLedger();
    expect(fold(ledger.input, ledger.now)).toMatchObject({ carried_head: head.hash, recovery_commitment: signed });
    expect(ledger.input.commitments.recovery).toBe(tag);
    expect(ledger.input.bucket).toEqual({ name: live.bucket, generation: 2 });
    expect(ports.readAuthority.mock.calls.map(([r]) => r.bucket.name)).toEqual([live.bucket, old.bucket]);
    generation = "01";
    await expect(writer.readLedger()).rejects.toThrow("authority generation");
    expect(ports.readAuthority).toHaveBeenCalledTimes(2);
    expect(ports.execute).not.toHaveBeenCalled();
  },
);

it("loads the carried generation's founding and adoption manifests before verifying its signed settings", async () => {
  vi.stubEnv("AWS_REGION", "eu-west-1");
  const old = new Ledger(ACCOUNT, "abcdefgh");
  const key = newKey(keeperId(1));
  const first = "a".repeat(64),
    next = "2".repeat(64),
    current = "3".repeat(64);
  const before = "ops@example.test",
    after = "notice@example.test";
  old.genesis([key], undefined, {}, [{ stack: "hub", name: "NoticeEmail", value_sha256: hex(before), shown: before }]);
  const manifest = (because: string) =>
    Buffer.from(
      canon({
        v: 1,
        widening: ["NoticeEmail"],
        time_boxed: [],
        never_replace: {},
        templates: {
          "wardensec-hub.yaml": { NoticeEmail: { class: "keeper", effect: "widens", because, public: true } },
        },
      }),
    );
  const founding = manifest("Founding setting"),
    adopted = manifest("Adopted setting"),
    liveParams = manifest("Current setting");
  const declared = {
    capabilities_sha256: "c".repeat(64),
    capabilities_defend_sha256: "d".repeat(64),
    detection_sha256: "e".repeat(64),
  };
  const derived = Buffer.from(
    canon({
      v: 1,
      release_sha256: next,
      capabilities: [],
      detection: [],
      schema_writes: { authority: 1, config: 1, ledger: 1, state: 1 },
      declared,
      declared_agrees: true,
    }),
  );
  old.put(
    "release.adopt",
    key.keeper,
    {
      version: "1.0.1",
      release_sha256: next,
      kernel_sha256: "b".repeat(64),
      trust: trustHashes(ownTrust([])) as Record<string, Json>,
      seq: 2,
      root_serial: 1,
      counted_kids: ["wdr-0123456789abcdef"],
      ...declared,
      params_sha256: hex(adopted),
      derived_sha256: hex(derived),
      trust_paths: Object.fromEntries(TRUST_PATH_FILES.map((file) => [file, "1".repeat(64)])),
      capability_delta: [],
      detection_delta: [],
      source_delta_sha256: "9".repeat(64),
      from: { version: "1.0.0", seq: 1, release_sha256: first },
      rollback: false,
      below_floor: false,
    },
    { key },
  );
  old.wait(4 * DAY);
  const head = old.put(
    "install.params",
    key.keeper,
    {
      release_sha256: next,
      expires: null,
      changes: [
        {
          stack: "hub",
          name: "NoticeEmail",
          before_sha256: hex(before),
          after_sha256: hex(after),
          shown: after,
          effect: "widens",
        },
      ],
    },
    { key },
  );
  const live = new Ledger(ACCOUNT, "abcdefgh");
  live.generation = 2;
  live.t = old.t + DAY;
  live.genesis([newKey(keeperId(1))], undefined, {
    carry: { generation: 1, head_sha256: head.hash },
    install: {
      signing_rp_id: RP_ID,
      signing_origin: ORIGIN,
      console_origin: "https://console.wd.example.test",
      authority_bucket: live.bucket,
      release: { version: "1.0.2", release_sha256: current, kernel_sha256: "b".repeat(64), seq: 3 },
      params: [],
      accepted_gaps: [],
    },
  });
  const files = new Map([founding, adopted, liveParams, derived].map((bytes) => [hex(bytes), bytes]));
  const previous = fold(
    old.input({
      trust: {
        models: [],
        manifests: files,
        release: {
          release_sha256: first,
          kernel_sha256: "b".repeat(64),
          params_sha256: hex(founding),
        },
      },
    }),
    old.now(),
  );
  expect(previous.refused).toEqual([]);
  expect(previous.head?.hash).toBe(head.hash);
  ports.identity.mockResolvedValue({ account: ACCOUNT, date: new Date(live.t + 60000) });
  ports.stack.mockResolvedValue({ next: null, items: [{ parameters: [{ key: "AuthorityGeneration", value: "02" }] }] });
  ports.readAuthority.mockImplementation(({ bucket }) =>
    Promise.resolve({ input: (bucket.generation === 2 ? live : old).input() }),
  );
  ports.verifyStocked.mockImplementation((_store, hash) =>
    Promise.resolve({
      ok: true,
      release: { manifest: { params_sha256: hex(hash === current ? liveParams : founding) } },
    }),
  );
  ports.journalRead.mockImplementation((name: string) =>
    Promise.resolve({ body: files.get(name.slice("sha256/".length)) ?? Buffer.alloc(0) }),
  );
  ports.route.mockResolvedValue({ ok: true });
  await handler({ op: "apply", intent: "generation fixture" });
  const writer = ports.route.mock.calls[0]?.[0] as import("./request.js").ApplierRequestPorts;
  const ledger = await writer.readLedger();
  expect(ledger.input.trust.release).toMatchObject({ release_sha256: current, params_sha256: hex(liveParams) });
  expect(ledger.input.trust.manifests).toEqual(files);
  expect(fold(ledger.input, ledger.now).carried_head).toBe(head.hash);
  expect(ports.verifyStocked.mock.calls.map(([, hash]) => hash).sort()).toEqual([first, current].sort());
  files.delete(hex(adopted));
  await expect(writer.readLedger()).rejects.toThrow("authority generation");
});

it.each(["ecs", "eks"] as const)(
  "judges a return on %s by the live stacks and the stocked release",
  async (hosting) => {
    vi.stubEnv("AWS_REGION", "eu-west-1");
    ports.identity.mockResolvedValue({ account: ACCOUNT, date: new Date() });
    ports.base.mockResolvedValue({
      next: null,
      items: [
        {
          ...baseRole,
          parameters: [
            { key: "InstallId", value: "abcdefgh" },
            { key: "Hosting", value: hosting },
          ],
        },
      ],
    });
    const code = "c".repeat(64);
    const runtime = { stackStatus: "UPDATE_ROLLBACK_COMPLETE", parameters: [{ key: "InstallId", value: "abcdefgh" }] };
    const gate = { stackStatus: "UPDATE_COMPLETE", parameters: [{ key: "GateZipSha256", value: code }] };
    const live = new Map<string, object>([
      ["wardensec-ecs", runtime],
      ["wardensec-gate", gate],
    ]);
    ports.stack.mockImplementation((name: string) =>
      live.has(name)
        ? Promise.resolve({ next: null, items: [live.get(name)] })
        : Promise.reject(new AwsError("cloudformation", "DescribeStacks", "client", 400, "ValidationError", null)),
    );
    const store = { reads_min: 1, writes: 1 };
    const schema = { authority: store, config: store, ledger: store, state: store };
    const release_sha256 = "a".repeat(64);
    const text = { release: "1.0.0", seq: 7, rollback_floor: 3, files: [], schema };
    ports.verifyStocked.mockImplementation((_store, hash) =>
      Promise.resolve(hash === release_sha256 ? { ok: true, release: { release_sha256, text } } : { ok: false }),
    );
    ports.route.mockResolvedValue({ ok: true });
    await (hosting === "ecs" ? handlerEcs : handlerEks)({ op: "apply", intent: "return fixture" });
    const writer = ports.route.mock.calls[0]?.[0] as import("./request.js").ApplierRequestPorts;
    const { returns } = writer;

    expect(await returns.facts(release_sha256)).toMatchObject({ release_sha256, seq: 7, rollback_floor: 3 });
    expect(await returns.facts("b".repeat(64))).toBeNull();
    // The Gate stack names its code and no release, so its code says whether the older release is installed.
    expect(await returns.installed()).toBe(code);
    expect(await returns.console()).toBe(hosting === "ecs" ? "UPDATE_ROLLBACK_COMPLETE" : undefined);
    live.set("wardensec-ecs", { ...runtime, parameters: [{ key: "InstallId", value: "another2" }] });
    expect(await returns.console()).toBe(hosting === "ecs" ? null : undefined);
    live.clear();
    expect(await returns.console()).toBe(hosting === "ecs" ? null : undefined);
    expect(await returns.installed()).toBeNull();
  },
);

it("keeps a second invocation out of the handler while its writer is sending", async () => {
  vi.stubEnv("AWS_REGION", "eu-west-1");
  ports.identity.mockResolvedValue({ account: ACCOUNT, date: new Date() });
  let notify = (): void => undefined;
  let finish = (): void => undefined;
  const sending = new Promise<void>((resolve) => {
    notify = resolve;
  });
  const done = new Promise<void>((resolve) => {
    finish = resolve;
  });
  const first = { op: "apply", intent: "first" };
  const second = { op: "apply", intent: "second" };
  ports.route
    .mockImplementationOnce(async () => {
      notify();
      await done;
      return { ok: true };
    })
    .mockResolvedValue({ ok: true });

  const active = handler(first);
  await Promise.race([sending, active]);
  expect(ports.route).toHaveBeenCalledTimes(1);
  await expect(handler(second)).resolves.toEqual({ ok: false, code: "APPLIER_BUSY" });
  expect(ports.route).toHaveBeenCalledExactlyOnceWith(expect.anything(), first);
  finish();
  await expect(active).resolves.toEqual({ ok: true });
  await expect(handler(second)).resolves.toEqual({ ok: true });
  expect(ports.route).toHaveBeenLastCalledWith(expect.anything(), second);
});

it("reports an orphaned pending receipt as not applied only after the conservative takeover bound", async () => {
  vi.stubEnv("AWS_REGION", "eu-west-1");
  const intent: DeploymentIntent = {
    v: 2,
    account: ACCOUNT,
    region: "eu-west-1",
    install_id: "abcdefgh",
    target: {
      kind: "member-instances",
      name: "wardensec-member-defend",
      stackset_id: "wardensec-member-defend:01234567-0000-0000-0000-000000000001",
      accounts: ["222233334444"],
    },
    release_sha256: "1".repeat(64),
    template_sha256: "2".repeat(64),
    before_sha256: "3".repeat(64),
    nonce: "4".repeat(64),
    parameters: {},
    code: {},
  };
  const stamp = Date.parse("2026-11-29T00:00:00Z");
  const ledger = new Ledger(),
    keeper = newKey(keeperId(1));
  ledger.t = stamp - 5 * DAY;
  ledger.genesis([keeper]);
  const approval = ledger.put(
    "defend.disable",
    keeper.keeper,
    {
      member_deployment: {
        release_sha256: intent.release_sha256,
        apply: deploymentIntentSetSha256([deploymentIntentSha256(intent)]),
        expiry: null,
      },
    },
    { key: keeper },
  ).body_sha256;
  ports.readAuthority.mockResolvedValue({ input: ledger.input() });
  ports.verifyStocked.mockResolvedValue({ ok: true, release: { manifest: { params_sha256: "b".repeat(64) } } });
  const pending = `claims/member-pending/${approval}/${deploymentIntentSha256(intent)}.json`;
  const records = new Map<string, Buffer>([
    [outcomeIndexKey(approval), outcomeIndexBytes(approval, [deploymentIntentSha256(intent)], null)],
  ]);
  ports.journalPut.mockImplementation((key: string, body: Buffer) => records.set(key, Buffer.from(body)));
  ports.journalRead.mockImplementation((key: string) =>
    records.has(key)
      ? Promise.resolve({ body: records.get(key), lastModified: new Date(stamp) })
      : key === pending
        ? Promise.resolve({
            body: Buffer.from(
              canon({
                v: 2,
                intent_sha256: deploymentIntentSha256(intent),
                stackset_id: intent.target.kind === "member-instances" ? intent.target.stackset_id : "",
                operation: memberOperationId(intent, undefined, approval),
              }),
            ),
            lastModified: new Date(stamp),
          })
        : Promise.reject(new AwsError("s3", "GetObject", "not_found", 404, "NoSuchKey", null)),
  );
  const request = { op: "outcome", approval_sha256: approval, intent: canon(intent) };
  ports.identity.mockResolvedValue({ account: ACCOUNT, date: new Date(stamp + 800_000) });
  await expect(handler(request)).resolves.toEqual({ outcome: "pending" });
  ports.identity.mockResolvedValue({ account: ACCOUNT, date: new Date(stamp + 1_000_000) });
  ports.describeStackSetOperation.mockImplementation(async (stackSetId, operationId) => ({
    status: "RUNNING",
    stackSetId,
    operationId,
  }));
  await expect(handler(request)).resolves.toEqual({ outcome: "pending" });
  ports.describeStackSetOperation.mockImplementation(async (stackSetId, operationId) => ({
    status: "SUCCEEDED",
    stackSetId,
    operationId,
  }));
  await expect(handler(request)).resolves.toEqual({ outcome: "pending" });
  ports.describeStackSetOperation.mockRejectedValue(
    new AwsError("cloudformation", "DescribeStackSetOperation", "client", 404, "OperationNotFoundException", null),
  );
  await expect(handler(request)).resolves.toEqual({ outcome: "pending" });
  ports.describeStackSetOperation.mockRejectedValue(new Error("unavailable"));
  await expect(handler(request)).resolves.toEqual({ ok: false, code: "APPLIER_EVIDENCE_UNREAD" });
  const expected = {
    status: "FAILED",
    stackSetId: intent.target.kind === "member-instances" ? intent.target.stackset_id : "",
    operationId: memberOperationId(intent, undefined, approval),
  };
  for (const mismatch of [
    { ...expected, stackSetId: "other:01234567-0000-0000-0000-000000000001" },
    { ...expected, operationId: "other-operation" },
  ]) {
    ports.describeStackSetOperation.mockResolvedValue(mismatch);
    await expect(handler(request)).resolves.toEqual({ outcome: "pending" });
  }
  ports.describeStackSetOperation.mockImplementation(async (stackSetId, operationId) => ({
    status: "FAILED",
    stackSetId,
    operationId,
  }));
  await expect(handler(request)).resolves.toEqual({
    outcome: "failed",
    closed: true,
    closureCode: "APPLIER_CHANGE_SET_FAILED",
    closureIntent: deploymentIntentSha256(intent),
    closureReason: "CloudFormation declined or failed the operation.",
    proof: {
      closure: {
        approval,
        refusing: deploymentIntentSha256(intent),
        code: "APPLIER_CHANGE_SET_FAILED",
        reason: "CloudFormation declined or failed the operation.",
      },
      resource: "wardensec-member-defend:01234567-0000-0000-0000-000000000001",
      token: memberOperationId(intent, undefined, approval),
    },
    approval_sha256: approval,
    intent_sha256: deploymentIntentSha256(intent),
  });
  const read = ports.journalRead.getMockImplementation();
  for (const error of [
    new Error("journal unavailable"),
    new AwsError("s3", "GetObject", "client", 403, "AccessDenied", null),
  ]) {
    ports.journalRead.mockImplementation((key: string) => (key === pending ? read?.(key) : Promise.reject(error)));
    ports.describeStackSetOperation.mockClear();
    await expect(handler(request)).resolves.toEqual({ ok: false, code: "APPLIER_EVIDENCE_UNREAD" });
    expect(ports.describeStackSetOperation).not.toHaveBeenCalled();
  }
  const write = {
    op: "apply",
    intent: canon(intent),
    approval_sha256: approval,
    intent_hashes: [deploymentIntentSha256(intent)],
  };
  const mutate = vi.fn();
  ports.route.mockImplementation(async (writer: import("./request.js").ApplierRequestPorts) => ({
    result: await writer.claim(intent, deploymentIntentSha256(intent), mutate),
  }));
  for (const object of [
    () => Promise.reject(new Error("journal unavailable")),
    () => Promise.resolve({ body: Buffer.from("{}") }),
  ]) {
    ports.journalRead.mockImplementation(object);
    ports.journalPut.mockClear();
    await expect(handler(write)).resolves.toEqual({ ok: false, code: "APPLIER_EVIDENCE_UNREAD" });
    expect(ports.journalPut.mock.calls.every(([key]) => String(key).startsWith("claims/applied/writer/"))).toBe(true);
    expect(mutate).not.toHaveBeenCalled();
  }
  expect(ports.updateStackInstances).not.toHaveBeenCalled();
});

it("issues a publication witness through the applier's S3 and token-bound CloudFormation reads", async () => {
  vi.stubEnv("AWS_REGION", "eu-west-1");
  ports.identity.mockResolvedValue({ account: ACCOUNT, date: new Date() });
  const approval = "a".repeat(64);
  const intent = readDeploymentIntent(
    canon({
      v: 2,
      account: ACCOUNT,
      region: "eu-west-1",
      install_id: "abcdefgh",
      target: { kind: "stack", name: "wardensec-gate" },
      release_sha256: "1".repeat(64),
      template_sha256: "2".repeat(64),
      before_sha256: "3".repeat(64),
      nonce: "4".repeat(64),
      parameters: {},
      code: {},
    }),
  );
  if (!intent) throw new Error("fixture intent was not readable");
  const hash = deploymentIntentSha256(intent);
  const token = "wardensec-1234567890abcdef";
  const stack = `arn:aws:cloudformation:eu-west-1:${ACCOUNT}:stack/wardensec-gate/1111`;
  ports.journalRead.mockImplementation((key: string) => {
    if (key !== outcomeAttemptKey(approval, hash))
      return Promise.reject(new AwsError("s3", "GetObject", "not_found", 404, "NoSuchKey", null));
    return Promise.resolve({ body: outcomeBytes(approval, intent, 1, stack, token, intent.template_sha256) });
  });
  const sdk = lambda.lambdaClient;
  vi.spyOn(lambda, "lambdaClient").mockImplementation((opts) => ({
    ...sdk(opts),
    invoke: async (name, qualifier, request) => {
      expect([name, qualifier]).toEqual(["wardensec-applier", null]);
      return JSON.stringify(await handler(request));
    },
  }));
  const run = () =>
    publishJournalRows(
      [
        {
          source: "signed-parameters",
          rows: [{ record_sha256: approval, outcome: "applied" }],
        },
      ],
      () => readVerifiedApproval(30_000, approval, [hash], [intent]),
    );
  const event = {
    stackId: stack,
    logicalResourceId: "wardensec-gate",
    resourceType: "AWS::CloudFormation::Stack",
    clientRequestToken: token,
    resourceStatus: "UPDATE_COMPLETE",
  };
  ports.describeStackEvents.mockResolvedValue({
    next: null,
    items: [{ ...event, clientRequestToken: "wardensec-1111111111111111" }],
  });
  await expect(run()).resolves.toEqual([]);
  ports.describeStackEvents.mockRejectedValue(new Error("event read unavailable"));
  await expect(run()).resolves.toEqual([]);
  ports.describeStackEvents.mockResolvedValue({ next: null, items: [event] });
  await expect(run()).resolves.toEqual([{ record_sha256: approval, outcome: "applied" }]);
  const applied = { record_sha256: approval, outcome: "applied" } as const;
  expect(await readVerifiedApproval(30_000, approval, [hash, hash], [intent])).toBeNull();
  expect(await readVerifiedApproval(30_000, approval, ["b".repeat(64)], [intent])).toBeNull();
  expect(await readVerifiedApproval(30_000, "c".repeat(64), [hash], [intent])).toBeNull();
  const witness = await readVerifiedApproval(30_000, approval, [hash], [intent]);
  if (!witness) throw new Error("missing independently verified outcome");
  const group = { source: "signed-parameters", rows: [applied] } as const;
  expect(await publishJournalRows([group], async () => ({ ...witness }))).toEqual([]);
  const history = {
    source: "history",
    rows: [{ ...applied, outcome: "refused", refusal: "GATE_PLAN_STALE" }, applied],
  } as const;
  expect(await publishJournalRows([group, history], async () => witness)).toEqual([applied]);
  expect(await publishJournalRows([{ source: "history", rows: [applied] }], async () => witness)).toEqual([]);
  expect(ports.describeStackEvents).toHaveBeenCalledWith(stack, null);
  expect(ports.updateStackInstances).not.toHaveBeenCalled();
});

it("verifies an existing no-change receipt when S3 denies the absent attempt key", async () => {
  vi.stubEnv("AWS_REGION", "eu-west-1");
  ports.identity.mockResolvedValue({ account: ACCOUNT });
  const approval = "a".repeat(64);
  const template = valueSha256({});
  const intent: DeploymentIntent = {
    v: 2,
    account: ACCOUNT,
    region: "eu-west-1",
    install_id: "abcdefgh",
    target: { kind: "stack", name: "wardensec-gate" },
    release_sha256: "1".repeat(64),
    template_sha256: template,
    before_sha256: "3".repeat(64),
    nonce: "4".repeat(64),
    parameters: {},
    code: {},
  };
  const hash = deploymentIntentSha256(intent);
  const stack = `arn:aws:cloudformation:eu-west-1:${ACCOUNT}:stack/wardensec-gate/1111`;
  ports.journalRead.mockImplementation((key: string) => {
    if (key !== outcomeKey(approval, hash))
      return Promise.reject(new AwsError("s3", "GetObject", "client", 403, "AccessDenied", null));
    return Promise.resolve({ body: outcomeBytes(approval, intent, 1, stack, null, template) });
  });
  ports.stack.mockResolvedValue({
    next: null,
    items: [
      {
        stackId: stack,
        stackStatus: "UPDATE_COMPLETE",
        parameters: [],
        tags: [{ key: "wardensec:install", value: intent.install_id }],
        roleArn: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`,
      },
    ],
  });
  const request = { op: "outcome", approval_sha256: approval, intent: canon(intent) };
  await expect(handler(request)).resolves.toEqual({
    outcome: "already-current",
    approval_sha256: approval,
    intent_sha256: hash,
  });
  ports.stack.mockRejectedValue(new Error("unavailable"));
  await expect(handler(request)).resolves.toEqual({ ok: false, code: "APPLIER_EVIDENCE_UNREAD" });
});

it("records unsent expiry only for the entire signed set with bound affirmative reads", async () => {
  const approval = "a".repeat(64),
    preparation = "b".repeat(64);
  const first: DeploymentIntent = {
    v: 2,
    account: ACCOUNT,
    region: "eu-west-1",
    install_id: "abcdefgh",
    target: { kind: "stack", name: "wardensec-gate" },
    release_sha256: "1".repeat(64),
    template_sha256: "2".repeat(64),
    before_sha256: "3".repeat(64),
    nonce: "4".repeat(64),
    parameters: {},
    code: {},
  };
  const second = { ...first, target: { kind: "stack", name: "wardensec-hub" } } as const;
  const intents = [first, second],
    hashes = intents.map(deploymentIntentSha256);
  const commitment = deploymentIntentSetSha256(hashes);
  if (!commitment) throw new Error("invalid approval fixture");
  const request = { op: "verify-unsent", approval_sha256: approval, intents: intents.map(canon) };
  const signed = vi.fn().mockResolvedValue({ commitment, preparation });
  const check = vi.fn().mockImplementation((sha: string, intent: DeploymentIntent) =>
    Promise.resolve({
      outcome: "never-submitted",
      approval_sha256: sha,
      intent_sha256: deploymentIntentSha256(intent),
    }),
  );
  const save = vi.fn().mockResolvedValue(undefined);
  expect(await verifyUnsentBatch({ ...request, intents: [canon(first)] }, signed, check, save)).toEqual({
    outcome: "pending",
  });
  expect(check).not.toHaveBeenCalled();
  for (const result of [
    { outcome: "pending" },
    { outcome: "applied" },
    { outcome: "never-submitted", approval_sha256: preparation, intent_sha256: hashes[0] },
  ]) {
    check.mockResolvedValueOnce(result);
    expect(await verifyUnsentBatch(request, signed, check, save)).toEqual({ outcome: "pending" });
  }
  check.mockRejectedValueOnce(new Error("read failed"));
  await expect(verifyUnsentBatch(request, signed, check, save)).rejects.toThrow("read failed");
  expect(save).not.toHaveBeenCalled();
  expect(await verifyUnsentBatch(request, signed, check, save)).toEqual({
    outcome: "never-submitted",
    approval_sha256: approval,
    intent_sha256: commitment,
  });
  expect(save).toHaveBeenCalledTimes(1);
});

it("redelivers only the recorded change set and token through the conditional deploy window", async () => {
  const region = "eu-west-1";
  vi.stubEnv("AWS_REGION", region);
  const name = "wardensec-gate",
    stack = `arn:aws:cloudformation:${region}:${ACCOUNT}:stack/${name}/1111`;
  const changeSet = `arn:aws:cloudformation:${region}:${ACCOUNT}:changeSet/wd-applier-1234567890abcdef/1111`;
  const approval = "c".repeat(64),
    template = valueSha256({});
  const intent: DeploymentIntent = {
    v: 2,
    account: ACCOUNT,
    region,
    install_id: "abcdefgh",
    release_sha256: "1".repeat(64),
    template_sha256: template,
    before_sha256: startingStateSha256({ stack_id: stack, template_sha256: template, parameters: {} }),
    nonce: "5".repeat(64),
    target: { kind: "stack", name },
    parameters: {},
    code: {},
  };
  const hash = deploymentIntentSha256(intent),
    token = submissionToken(approval, intent);
  const bytes = recordedAttempt(outcomeBytes(approval, intent, 1, stack, token, template), {
    operation: "ExecuteChangeSet",
    changeSet,
    stack,
    token,
  });
  const stored = new Map([
    [outcomeAttemptKey(approval, hash), bytes],
    [submissionKey(approval, hash), claimBytes(approval, intent)],
  ]);
  ports.journalRead.mockImplementation((key: string) => {
    const body = stored.get(key);
    return body
      ? Promise.resolve({ body, lastModified: new Date(Date.now() - 2_000_000) })
      : Promise.reject(new AwsError("s3", "GetObject", "not_found", 404, "NoSuchKey", null));
  });
  const world = new WindowWorld(ACCOUNT);
  vi.spyOn(windowPorts, "gateWindowPort").mockReturnValue(world.port());
  let stackStatus = "UPDATE_COMPLETE";
  ports.stack.mockImplementation(() =>
    Promise.resolve({
      next: null,
      items: [
        {
          stackId: stack,
          stackStatus,
          parameters: [],
          tags: [{ key: "wardensec:install", value: intent.install_id }],
          roleArn: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`,
        },
      ],
    }),
  );
  const described = { changeSetId: changeSet, stackId: stack, status: "CREATE_COMPLETE", executionStatus: "AVAILABLE" };
  ports.describeStackEvents.mockResolvedValue({ items: [], next: null });
  ports.identity.mockResolvedValue({ account: ACCOUNT, date: new Date() });
  const request = { op: "apply", approval_sha256: approval, intent: canon(intent), intent_hashes: [hash] };
  ports.route.mockResolvedValueOnce({ ok: true });
  await handler(request);
  const ready = vi.fn().mockResolvedValue(false);
  ports.route.mockImplementation((writer: import("./request.js").ApplierRequestPorts) =>
    writer.redeliver?.(intent, approval, ready),
  );
  ports.changeSet.mockRejectedValue(new Error("service unavailable"));
  await expect(handler(request)).resolves.toMatchObject({ ok: false, code: "APPLIER_EVIDENCE_UNREAD" });
  ports.changeSet.mockResolvedValue({ ...described, executionStatus: "EXECUTE_IN_PROGRESS" });
  await handler(request);
  ports.changeSet.mockResolvedValue(described);
  await handler(request);
  expect(ports.execute).not.toHaveBeenCalled();
  ready.mockResolvedValue(true);
  ports.execute.mockImplementation(() => {
    stackStatus = "UPDATE_IN_PROGRESS";
    world.stack(region, name, stackStatus);
    world.op(region, name, token);
    ports.changeSet.mockResolvedValue({ ...described, executionStatus: "EXECUTE_IN_PROGRESS" });
    return Promise.resolve();
  });
  await handler(request);
  await handler(request);
  expect(ports.execute).toHaveBeenCalledExactlyOnceWith(changeSet, token, stack);
  ports.describeStackEvents.mockResolvedValue({
    next: null,
    items: [
      {
        stackId: stack,
        resourceType: "AWS::CloudFormation::Stack",
        logicalResourceId: name,
        resourceStatus: "UPDATE_COMPLETE",
        clientRequestToken: token,
      },
    ],
  });
  await expect(handler({ op: "outcome", approval_sha256: approval, intent: canon(intent) })).resolves.toMatchObject({
    outcome: "applied",
  });
});

function configuredHandler(hosting: string) {
  ports.base.mockResolvedValue({
    next: null,
    items: [
      {
        ...baseRole,
        parameters: [
          { key: "InstallId", value: "abcdefgh" },
          { key: "Hosting", value: hosting },
        ],
      },
    ],
  });
  return hosting === "ecs" ? handlerEcs : handlerEks;
}

describe.each(["ecs", "eks"])("closed Pager changes on %s", (hosting) => {
  it.each([
    "not accepted",
    "accepted",
    "final check",
    "closure unavailable",
    "settings changed",
    "accepted settings",
    "first denied",
    "redelivery denied",
    "first lost reply",
    "first completion reply",
    "first attempt receipt interruption",
    "first idless",
    "later terminal failure",
    "interrupted sibling read",
    "before closure",
    "after closure",
  ] as const)("resolves the past attempt and stops delivery: %s", async (variant) => {
    const region = "eu-west-1",
      name = "wardensec-gate";
    vi.stubEnv("AWS_REGION", region);
    const invoke = configuredHandler(hosting);
    const template = valueSha256({});
    const stack = `arn:aws:cloudformation:${region}:${ACCOUNT}:stack/${name}/1111`;
    const changeName = "wd-applier-" + "1".repeat(16) + "-" + "2".repeat(32);
    const changeSet = `arn:aws:cloudformation:${region}:${ACCOUNT}:changeSet/${changeName}/00000000-1111-4222-8333-444455556667`;
    const before = { Hosting: hosting, PagerEmail: "primary@example.test" };
    const source = { Parameters: { Hosting: { Type: "String" }, PagerEmail: { Type: "String" } } };
    const artifact = Buffer.from(canon(source));
    const intent: DeploymentIntent = {
      v: 2,
      account: ACCOUNT,
      region,
      install_id: "abcdefgh",
      target: { kind: "stack", name },
      release_sha256: "a".repeat(64),
      template_sha256: valueSha256(source),
      before_sha256: startingStateSha256({ stack_id: stack, template_sha256: template, parameters: before }),
      parameters: { ...before, PagerEmail: "" },
      code: {},
      nonce: "2".repeat(64),
    };
    const hash = deploymentIntentSha256(intent);
    const sibling: DeploymentIntent = {
      ...intent,
      target: { kind: "stack", name: "wardensec-edge" },
      nonce: "3".repeat(64),
    };
    const scope = variant === "later terminal failure" ? [hash, deploymentIntentSha256(sibling)] : [hash];
    const ledger = new Ledger(),
      keeper = newKey(keeperId(1));
    ledger.t = Date.now() - 5 * DAY;
    ledger.genesis([keeper], undefined, {
      license: testLicense({ hub: ACCOUNT, issued: ledger.t - DAY, expires: ledger.t + 90 * DAY }),
    });
    const sign = () =>
      ledger.put(
        "release.adopt",
        keeper.keeper,
        {
          release_sha256: intent.release_sha256,
          kernel_sha256: "b".repeat(64),
          version: "1.0.1",
          trust: trustHashes(ownTrust([])) as Record<string, Json>,
          deployment_intents_sha256: deploymentIntentSetSha256(scope),
        },
        { key: keeper },
      ).body_sha256;
    const approval = sign(),
      token = submissionToken(approval, intent),
      close = closureKey(approval);
    const stored = new Map<string, Buffer>();
    const params = { never_replace: { [name + ".yaml"]: [] } },
      paramsHash = valueSha256(params);
    stored.set("sha256/" + paramsHash, Buffer.from(canon(params)));
    stored.set(`templates/${name}/${intent.template_sha256}.yaml`, artifact);
    // A prior slot may already have claimed this approval and stopped before creating the attempt.
    if (variant === "after closure") stored.set(submissionKey(approval, hash), claimBytes(approval, intent));
    const crash = variant === "before closure" || variant === "after closure" || variant === "interrupted sibling read";
    let interrupt = crash || variant === "first attempt receipt interruption";
    let failTerminalSeal = variant === "later terminal failure";
    let lastIO = "",
      slotHeld = false;
    ports.journalRead.mockImplementation((key: string) => {
      lastIO = key;
      if (interrupt && variant === "interrupted sibling read" && key === outcomeAttemptKey(approval, hash)) {
        interrupt = false;
        throw Error("journal unavailable");
      }
      const body = stored.get(key);
      if (!body) throw new AwsError("s3", "GetObject", "not_found", 404, "NoSuchKey", null);
      return Promise.resolve({ body, versionId: "pinned", lastModified: new Date(Date.now() - 2_000_000) });
    });
    ports.journalPut.mockImplementation((key: string, bytes: Buffer) => {
      lastIO = key;
      if (key.startsWith("claims/applied/writer/")) slotHeld = !key.endsWith(".done");
      if (key === close && failTerminalSeal) {
        expect(slotHeld).toBe(true);
        throw Error("closure unavailable");
      }
      if (key === close && variant === "closure unavailable") throw Error("closure unread");
      if (key === close && interrupt && variant === "before closure") {
        interrupt = false;
        throw Error("write interrupted");
      }
      if (!stored.has(key)) stored.set(key, Buffer.from(bytes));
      if (key === outcomeAttemptKey(approval, hash) && interrupt && variant === "first attempt receipt interruption") {
        interrupt = false;
        throw Error("Process exited after recording the attempt");
      }
      if (key === close && interrupt && variant === "after closure") {
        interrupt = false;
        throw Error("reply lost");
      }
    });
    const world = new WindowWorld(ACCOUNT);
    vi.spyOn(windowPorts, "gateWindowPort").mockReturnValue(world.port());
    ports.identity.mockResolvedValue({ account: ACCOUNT, date: new Date() });
    ports.stack.mockImplementation((target: string) =>
      Promise.resolve(
        target === "wardensec-hub"
          ? { items: [{ parameters: [{ key: "AuthorityGeneration", value: "01" }] }] }
          : {
              next: null,
              items: [
                {
                  stackId: stack,
                  stackStatus: "UPDATE_COMPLETE",
                  parameters: Object.entries(before).map(([key, value]) => ({ key, value })),
                  tags: [{ key: "wardensec:install", value: intent.install_id }],
                  roleArn: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`,
                },
              ],
            },
      ),
    );
    ports.changeSet.mockResolvedValue({
      changeSetId: changeSet,
      stackId: stack,
      status: "CREATE_COMPLETE",
      executionStatus: "AVAILABLE",
    });
    ports.describeStackEvents.mockResolvedValue({
      next: null,
      items:
        variant === "accepted" || variant === "accepted settings"
          ? [
              {
                stackId: stack,
                resourceType: "AWS::CloudFormation::Stack",
                logicalResourceId: name,
                resourceStatus: "UPDATE_COMPLETE",
                clientRequestToken: token,
              },
            ]
          : [],
    });
    let backup = !crash;
    let removeAfterRead = false;
    const readSession = Symbol("read session");
    ports.assumeRole.mockResolvedValue({ credentials: readSession });
    ports.subscriptions.mockImplementation((topicArn: string, _token: string | null, session: unknown) => {
      expect(session).toBe(readSession);
      expect(ports.assumeRole).toHaveBeenCalledWith({
        roleArn: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Applier-Read`,
        roleSessionName: "wardensec-applier-read",
        durationSeconds: 900,
      });
      const confirmedBackup = backup;
      if (removeAfterRead) backup = false;
      return Promise.resolve({
        next: null,
        items: [before.PagerEmail, ...(confirmedBackup ? ["backup@example.test"] : [])].map((endpoint) => ({
          protocol: "email",
          endpoint,
          topicArn,
          subscriptionArn: `${topicArn}:00000000-1111-4222-8333-444455556667`,
        })),
      });
    });
    const request = { op: "apply", approval_sha256: approval, intent: canon(intent), intent_hashes: scope };
    const files = [{ name: `${name}.yaml`, sha256: intent.template_sha256, bytes: artifact.length }];
    ports.readAuthority.mockResolvedValue({
      input: ledger.input({
        trust: { models: [], release: { release_sha256: intent.release_sha256, kernel_sha256: "b".repeat(64) } },
      }),
    });
    const release = {
      release_sha256: intent.release_sha256,
      text: { files, canon: files },
      manifest: { params_sha256: paramsHash },
    };
    ports.verifyStocked.mockResolvedValue({ ok: true, release });
    ports.release.mockResolvedValue(release);
    vi.spyOn(planner, "planStack").mockResolvedValue({
      template: { file: name + ".yaml", raw_sha256: intent.template_sha256, matched: "raw" },
      change_set_name: changeName,
      change_set_arn: changeSet,
      changes_sha256: null,
      changes: [
        { action: "Modify", logical_id: "Pager", resource_type: "AWS::SNS::Subscription", replacement: "False" },
      ],
      refusals: [],
    });
    const requestId = "cd741848-911c-41a4-8bc2-97c58e590071";
    const denial = new AwsError("cloudformation", "ExecuteChangeSet", "denied", 403, "AccessDenied", requestId);
    ports.execute.mockImplementationOnce(() => {
      expect(slotHeld).toBe(true);
      expect(lastIO).toBe(close);
      if (variant === "first denied") throw denial;
      if (variant === "first idless")
        throw new AwsError("cloudformation", "ExecuteChangeSet", "denied", 403, "AccessDenied", null);
      if (variant === "first lost reply") throw new TransportError("deadline", "The execute reply was lost.");
      if (variant === "first completion reply" || variant === "first attempt receipt interruption")
        return Promise.resolve();
      throw Error("lost delivery acknowledgement");
    });
    let settingsMatch = true;
    const settingsCase = variant === "settings changed" || variant === "accepted settings";
    ports.route.mockImplementation((writer: import("./request.js").ApplierRequestPorts, payload: typeof request) =>
      applySignedDeployment(
        {
          ...writer,
          approvedIntents: vi.fn().mockResolvedValue({
            authorityGeneration: 1,
            releaseSha256: intent.release_sha256,
            intents: new Set(scope),
            scopes: [scope],
            ...(settingsCase ? { settings: [] } : {}),
          }),
          verifiedCode: vi.fn().mockResolvedValue({}),
          settingsMatch: () => Promise.resolve(settingsMatch),
        },
        payload.intent,
        payload.approval_sha256,
      ),
    );
    if (crash || variant === "first denied") {
      const code = crash ? "APPLIER_PAGER_ROUTE_REQUIRED" : "APPLIER_CHANGE_SET_FAILED";
      if (crash) {
        expect(await invoke(request)).toEqual({ ok: false, code: "APPLIER_EVIDENCE_UNREAD" });
        if (variant === "interrupted sibling read") {
          expect(stored.has(close)).toBe(false);
          expect(ports.execute).not.toHaveBeenCalled();
        }
      }
      expect(await invoke(request)).toEqual({ ok: false, code });
      backup = true;
      for (let i = 0; i < 2; i++) expect(await invoke(request)).toEqual({ ok: false, code });
      const closed = JSON.parse(String(stored.get(close)));
      expect(closed.intents[hash]).toMatchObject(
        crash
          ? { state: "unsent" }
          : {
              state: "not-accepted",
              token,
              resource: stack,
              requestId,
              errorCode: "AccessDenied",
              operation: "ExecuteChangeSet",
            },
      );
      if (!crash)
        expect(JSON.parse(String(stored.get(outcomeKey(approval, hash))))).toMatchObject({
          approval,
          intent: hash,
          requestId,
        });
      expect(ports.execute).toHaveBeenCalledTimes(crash ? 0 : 1);
      const next = { ...request, approval_sha256: valueSha256([approval, "fresh"]) };
      ports.execute.mockReset().mockImplementation(() => {
        expect(slotHeld).toBe(true);
        expect(lastIO).toBe(closureKey(next.approval_sha256));
        return Promise.resolve();
      });
      expect(await invoke(next)).toMatchObject({ ok: true });
      expect(ports.execute).toHaveBeenCalledExactlyOnceWith(
        changeSet,
        submissionToken(next.approval_sha256, intent),
        stack,
      );
      return;
    }
    if (variant === "first attempt receipt interruption") {
      await expect(invoke(request)).resolves.toMatchObject({ ok: false });
      expect(ports.execute).not.toHaveBeenCalled();
      const attempt = stored.get(outcomeAttemptKey(approval, hash));
      expect(attempt).toBeDefined();
      await expect(invoke(request)).resolves.toEqual({ ok: false, code: "APPLIER_ATTEMPT_UNSETTLED" });
      expect(ports.execute).toHaveBeenCalledExactlyOnceWith(changeSet, token, stack);
      expect(stored.get(outcomeAttemptKey(approval, hash))).toEqual(attempt);
      return;
    }
    if (variant === "first idless" || variant === "first lost reply" || variant === "first completion reply") {
      const first = await invoke(request);
      if (variant === "first completion reply") expect(first).toEqual({ ok: true });
      else
        expect(first).toEqual(
          variant === "first idless"
            ? { ok: false, code: "APPLIER_ATTEMPT_UNSETTLED" }
            : { ok: false, code: "APPLIER_CFN_OUTCOME_UNKNOWN", detail: "ExecuteChangeSet" },
        );
      expect(ports.execute).toHaveBeenCalledExactlyOnceWith(changeSet, token, stack);
      expect(stored.has(close)).toBe(false);
      expect(stored.has(outcomeKey(approval, hash))).toBe(false);
      if (variant !== "first idless") {
        ports.describeStackEvents.mockResolvedValue({
          next: null,
          items: [
            {
              stackId: stack,
              resourceType: "AWS::CloudFormation::Stack",
              logicalResourceId: name,
              resourceStatus: "UPDATE_COMPLETE",
              clientRequestToken: token,
            },
          ],
        });
        await expect(invoke(request)).resolves.toMatchObject({ ok: false, code: "APPLIER_ALREADY_APPLIED" });
        expect(ports.execute).toHaveBeenCalledExactlyOnceWith(changeSet, token, stack);
      }
      return;
    }
    expect(await invoke(request)).toEqual({ ok: false, code: "APPLIER_EVIDENCE_UNREAD" });
    expect(ports.execute).toHaveBeenCalledExactlyOnceWith(changeSet, token, stack);
    expect(stored.get(submissionKey(approval, hash))).toEqual(claimBytes(approval, intent));
    if (variant === "later terminal failure") {
      const query = { op: "outcome", approval_sha256: approval, intent: canon(intent) };
      ports.describeStackEvents.mockResolvedValue({
        next: null,
        items: [
          {
            stackId: stack,
            resourceType: "AWS::CloudFormation::Stack",
            logicalResourceId: name,
            resourceStatus: "UPDATE_FAILED",
            clientRequestToken: token,
          },
        ],
      });
      expect(await invoke(query)).toEqual({ ok: false, code: "APPLIER_EVIDENCE_UNREAD" });
      expect(stored.has(close)).toBe(false);
      failTerminalSeal = false;
      expect(await invoke(query)).toMatchObject({
        outcome: "failed",
        closed: true,
        closureCode: "APPLIER_CHANGE_SET_FAILED",
        intent_sha256: hash,
      });
      expect(JSON.parse(String(stored.get(close)))).toMatchObject({
        approval,
        refusing: hash,
        intents: { [hash]: { state: "attempted", token }, [deploymentIntentSha256(sibling)]: { state: "unsent" } },
      });
      ports.route.mockClear();
      expect(await invoke({ ...request, intent: canon(sibling) })).toEqual({
        ok: false,
        code: "APPLIER_CHANGE_SET_FAILED",
      });
      expect(ports.route).not.toHaveBeenCalled();
      expect(ports.execute).toHaveBeenCalledTimes(1);
      return;
    }
    if (variant === "redelivery denied") {
      ports.execute.mockRejectedValueOnce(denial);
      const answer = await invoke(request);
      expect(answer).toMatchObject({ ok: false });
      expect(["APPLIER_ATTEMPT_UNSETTLED", "APPLIER_EVIDENCE_UNREAD"]).toContain((answer as { code: string }).code);
      expect(ports.execute).toHaveBeenCalledTimes(2);
      expect(stored.has(close)).toBe(false);
      expect(stored.has(outcomeKey(approval, hash))).toBe(false);
      return;
    }
    settingsMatch = !settingsCase;
    backup = variant === "final check" || settingsCase;
    removeAfterRead = variant === "final check";
    const expected =
      variant === "closure unavailable"
        ? { ok: false, code: "APPLIER_EVIDENCE_UNREAD" }
        : variant === "accepted" || variant === "accepted settings"
          ? {
              ok: false,
              code: "APPLIER_ALREADY_APPLIED",
              detail: "This change was applied by an earlier attempt. The approval is closed to further sends.",
            }
          : { ok: false, code: settingsCase ? "APPLIER_SETTING_SCOPE_MISMATCH" : "APPLIER_PAGER_ROUTE_REQUIRED" };
    expect(await invoke(request)).toEqual(expected);
    expect(ports.execute).toHaveBeenCalledTimes(1);
    if (variant === "closure unavailable") {
      expect(stored.has(close)).toBe(false);
      return;
    }
    expect(JSON.parse(String(stored.get(close)))).toMatchObject({
      approval,
      refusing: hash,
      code: settingsCase ? "APPLIER_SETTING_SCOPE_MISMATCH" : "APPLIER_PAGER_ROUTE_REQUIRED",
      intents: { [hash]: { state: "attempted", token } },
    });
    backup = true;
    settingsMatch = true;
    removeAfterRead = false;
    ports.route.mockClear();
    expect(await invoke(request)).toEqual(expected);
    expect(ports.route).not.toHaveBeenCalled();
    if (variant === "accepted" || variant === "accepted settings") {
      // A final receipt remains verifiable when the attempt disappears. The surviving claim alone proves nothing.
      stored.delete(outcomeAttemptKey(approval, hash));
      expect(await invoke(request)).toEqual(expected);
      stored.delete(outcomeKey(approval, hash));
      expect(await invoke({ op: "outcome", approval_sha256: approval, intent: canon(intent) })).toEqual({
        outcome: "pending",
      });
    } else {
      ports.describeStackEvents.mockRejectedValueOnce(Error("CloudFormation unavailable"));
      expect(await invoke(request)).toEqual({ ok: false, code: "APPLIER_EVIDENCE_UNREAD" });
      ports.changeSet.mockResolvedValue({
        changeSetId: changeSet,
        stackId: stack,
        status: "CREATE_COMPLETE",
        executionStatus: "EXECUTE_IN_PROGRESS",
      });
      expect(await invoke(request)).toEqual({ ok: false, code: "APPLIER_ATTEMPT_UNSETTLED" });
      ports.describeStackEvents.mockResolvedValue({
        next: null,
        items: [
          {
            stackId: stack,
            resourceType: "AWS::CloudFormation::Stack",
            logicalResourceId: name,
            resourceStatus: "UPDATE_ROLLBACK_COMPLETE",
            clientRequestToken: token,
          },
        ],
      });
      expect(await invoke(request)).toEqual({
        ok: false,
        code: settingsCase ? "APPLIER_SETTING_SCOPE_MISMATCH" : "APPLIER_PAGER_ROUTE_REQUIRED",
      });
    }
    expect(ports.execute).toHaveBeenCalledTimes(1);
  });
});

const memberCrashPoints = ["before send", "after send", "after reply", "after denied retry"] as const;

it.each(memberCrashPoints)("restarts a recorded member request after a crash %s", verifyRecordedMemberRestart);

async function verifyRecordedMemberRestart(cutoff: (typeof memberCrashPoints)[number]) {
  const region = "eu-west-1";
  vi.stubEnv("AWS_REGION", region);
  const id = "wardensec-member-defend:01234567-0000-0000-0000-000000000001",
    member = "222233334444";
  const approval = "a".repeat(64),
    template = valueSha256({}),
    start = { DefendEnabled: "no" };
  const before = memberStartingState(id, region, template, start, [
    { account: member, status: "CURRENT", overrides: {}, parameters: start },
  ]);
  const intent: DeploymentIntent = {
    v: 2,
    account: ACCOUNT,
    region,
    install_id: "abcdefgh",
    release_sha256: "1".repeat(64),
    template_sha256: "2".repeat(64),
    before_sha256: before,
    nonce: "4".repeat(64),
    target: { kind: "member-instances", name: "wardensec-member-defend", accounts: [member], stackset_id: id },
    parameters: { DefendEnabled: "yes" },
    code: {},
  };
  const hash = deploymentIntentSha256(intent),
    token = submissionToken(approval, intent);
  const input = {
    operationId: token,
    stackSet: id,
    accounts: [member],
    regions: [region],
    overrides: [{ key: "DefendEnabled", value: "yes" }],
  };
  const bytes = recordedAttempt(outcomeBytes(approval, intent, 1, id, token, template), {
    operation: "UpdateStackInstances",
    input,
  });
  const records = new Map([
    [outcomeAttemptKey(approval, hash), bytes],
    [submissionKey(approval, hash), claimBytes(approval, intent)],
  ]);
  const started = Date.now() - 1_000_000;
  ports.journalRead.mockImplementation((key: string) => {
    const body = records.get(key);
    if (!body) return Promise.reject(new AwsError("s3", "GetObject", "not_found", 404, "NoSuchKey", null));
    return Promise.resolve({ body, lastModified: new Date(started) });
  });
  ports.describeStackSet.mockResolvedValue({
    id,
    name: "wardensec-member-defend",
    arn: `arn:aws:cloudformation:${region}:${ACCOUNT}:stackset/${id}`,
    status: "ACTIVE",
    template: "{}",
    permissionModel: "SELF_MANAGED",
    administrationRole: `arn:aws:iam::${ACCOUNT}:role/Wardensec-MemberAdmin`,
    executionRole: "Wardensec-MemberExec",
    parameters: [{ key: "DefendEnabled", value: "no" }],
    tags: [{ key: "wardensec:member-executor", value: "abcdefgh" }],
  });
  ports.describeStackInstance.mockResolvedValue({ status: "CURRENT", overrides: {} });
  ports.describeStackSetOperation.mockRejectedValue(
    new AwsError("cloudformation", "DescribeStackSetOperation", "client", 404, "OperationNotFoundException", null),
  );
  ports.identity.mockResolvedValue({ account: ACCOUNT, date: new Date() });
  ports.route.mockResolvedValueOnce({ ok: true });
  await handler({ op: "apply", approval_sha256: approval, intent: canon(intent), intent_hashes: [hash] });
  const ready = vi.fn().mockResolvedValue(false);
  ports.route.mockImplementation((writer: import("./request.js").ApplierRequestPorts) =>
    writer.redeliver?.(intent, approval, ready),
  );
  const send = () => handler({ op: "apply", approval_sha256: approval, intent: canon(intent), intent_hashes: [hash] });
  if (cutoff === "after send") {
    ports.describeStackSetOperation.mockImplementation(async (stackSetId, operationId) => ({
      status: "RUNNING",
      stackSetId,
      operationId,
    }));
    ready.mockResolvedValue(true);
    await expect(send()).resolves.toMatchObject({ ok: false, code: "APPLIER_ATTEMPT_UNSETTLED" });
    expect(ports.updateStackInstances).not.toHaveBeenCalled();
    expect(ports.describeStackSetOperation).toHaveBeenCalledWith(id, token);
    expect(records.get(outcomeAttemptKey(approval, hash))).toEqual(bytes);
    return;
  }
  ports.identity.mockResolvedValue({ account: ACCOUNT, date: new Date(started + 800_000) });
  await send();
  expect(ports.updateStackInstances).not.toHaveBeenCalled();
  ports.identity.mockResolvedValue({ account: ACCOUNT, date: new Date() });
  await send();
  expect(ready).toHaveBeenCalled();
  expect(ports.updateStackInstances).not.toHaveBeenCalled();
  ready.mockResolvedValue(true);
  if (cutoff === "after denied retry") {
    ports.updateStackInstances.mockRejectedValueOnce(
      new AwsError("cloudformation", "UpdateStackInstances", "denied", 403, "AccessDenied", null),
    );
    await expect(send()).resolves.toMatchObject({ ok: false, code: "APPLIER_CFN_OUTCOME_UNKNOWN" });
    expect(ports.updateStackInstances).toHaveBeenCalledExactlyOnceWith(input);
    expect(records.get(outcomeAttemptKey(approval, hash))).toEqual(bytes);
    expect(records.has(outcomeKey(approval, hash))).toBe(false);
    return;
  }
  ports.updateStackInstances.mockImplementation((request) => {
    expect(JSON.stringify(request)).toBe(JSON.stringify(input));
    ports.describeStackSetOperation.mockImplementation(async (stackSetId, operationId) => ({
      status: "RUNNING",
      stackSetId,
      operationId,
    }));
    return Promise.resolve({ operationId: token });
  });
  await send();
  await send();
  expect(ports.updateStackInstances).toHaveBeenCalledTimes(1);
  expect(ports.journalPut.mock.calls.some(([key]) => String(key).startsWith("claims/applied/redelivery/"))).toBe(true);
  ports.describeStackSetOperation.mockImplementation(async (stackSetId, operationId) => ({
    status: "SUCCEEDED",
    stackSetId,
    operationId,
  }));
  ports.describeStackInstance.mockResolvedValue({ status: "CURRENT", overrides: intent.parameters });
  ports.listStackSetOperationResults.mockResolvedValue({
    items: [{ account: member, region, status: "SUCCEEDED" }],
    next: null,
  });
  if (cutoff === "after reply") {
    const resultKey = outcomeKey(approval, hash);
    let interrupt = true;
    ports.journalPut.mockImplementation((key: string, body: Buffer) => {
      if (key === resultKey && interrupt) throw new Error("Process exited before recording the outcome");
      if (!records.has(key)) records.set(key, Buffer.from(body));
    });
    await handler({ op: "outcome", approval_sha256: approval, intent: canon(intent) });
    expect(ports.journalPut.mock.calls.some(([key]) => key === resultKey)).toBe(true);
    expect(records.has(resultKey)).toBe(false);
    expect(records.get(outcomeAttemptKey(approval, hash))).toEqual(bytes);
    interrupt = false;
  }
  await expect(handler({ op: "outcome", approval_sha256: approval, intent: canon(intent) })).resolves.toMatchObject({
    outcome: "applied",
    intent_sha256: hash,
  });
  expect(ports.updateStackInstances).toHaveBeenCalledTimes(1);
}

describe("the independent applier's timed member request", () => {
  it("refuses the old signed phase when fresh AWS time straddles or crosses expiry", async () => {
    vi.stubEnv("AWS_REGION", "eu-west-1");
    const key = newKey(keeperId(1));
    const ledger = new Ledger();
    const release = "a".repeat(64);
    ledger.genesis([key], undefined, {
      license: testLicense({ hub: ACCOUNT, issued: ledger.t - DAY, expires: ledger.t + 90 * DAY }),
    });
    const intent: DeploymentIntent = {
      v: 2,
      install_id: "abcdefgh",
      account: ACCOUNT,
      region: "eu-west-1",
      target: {
        kind: "member-instances",
        name: "wardensec-member-defend",
        stackset_id: "wardensec-member-defend:01234567-0000-0000-0000-000000000001",
        accounts: ["222233334444"],
      },
      release_sha256: release,
      template_sha256: "b".repeat(64),
      before_sha256: "c".repeat(64),
      nonce: "d".repeat(64),
      parameters: { DefendEnabled: "no" },
      code: {},
    };
    const hash = deploymentIntentSha256(intent);
    const change = { key: "scope.accounts", op: "set", value: { mode: "only", accounts: [ACCOUNT] } };
    const expires = Math.trunc((ledger.t + 8 * DAY) / 1000) * 1000;
    const approval = ledger.put(
      "policy.change",
      key.keeper,
      {
        change,
        effect: {
          class: "quiet",
          before_sha256: valueSha256({ mode: "all", accounts: [] }),
          after_sha256: valueSha256(change.value),
          basis: { run_id: "run-2026-10-20", report_hash: "e".repeat(64) },
        },
        reason: "Narrow the account scope.",
        expires: iso(expires),
        member_deployment: {
          release_sha256: release,
          apply: deploymentIntentSetSha256([hash]),
          expiry: deploymentIntentSetSha256(["f".repeat(64)]),
        },
      },
      { key },
    );
    const input = ledger.input({
      trust: { models: [], release: { release_sha256: release, kernel_sha256: "b".repeat(64) } },
    });
    const slow = expires - 60_000;
    const now = vi.spyOn(Date, "now").mockReturnValue(slow);
    const folded = fold(input, { early: slow, late: slow });
    expect(folded.refused).not.toContainEqual(expect.objectContaining({ body_sha256: approval.body_sha256 }));
    expect(folded.decisions).toContainEqual(
      expect.objectContaining({
        body_sha256: approval.body_sha256,
        status: "applied",
        expires_ms: expires,
      }),
    );
    ports.readAuthority.mockResolvedValue({ input });
    ports.verifyStocked.mockImplementation((_store, sha) =>
      Promise.resolve(
        sha === release ? { ok: true, release: { manifest: { params_sha256: release } } } : { ok: false },
      ),
    );
    const request = {
      op: "apply",
      intent: canon(intent),
      intent_hashes: [hash],
      scope_openings: [["f".repeat(64)]],
      approval_sha256: approval.body_sha256,
    };
    ports.identity.mockResolvedValue({ account: ACCOUNT, date: new Date(expires - 5_000) });
    // Before the point where AWS time becomes ambiguous, approval is read and release verification is reached.
    expect(await handler(request)).toEqual({ ok: false, code: "APPLIER_RELEASE_UNVERIFIED" });
    // AWS's second-resolution interval overlaps expiry even though the runtime's wall clock is a minute behind.
    ports.identity.mockResolvedValue({ account: ACCOUNT, date: new Date(expires - 1_000) });
    expect(await handler(request)).toEqual({ ok: false, code: "APPLIER_APPROVAL_MISSING" });
    ports.identity.mockResolvedValue({ account: ACCOUNT, date: new Date(expires + 60_000) });
    expect(await handler(request)).toEqual({ ok: false, code: "APPLIER_APPROVAL_MISSING" });
    now.mockReturnValue(expires + 30_000);
    expect(await handler(request)).toEqual({ ok: false, code: "APPLIER_APPROVAL_MISSING" });
    expect(ports.updateStackInstances).not.toHaveBeenCalled();
  });
});

describe.each(["ecs", "eks"] as const)("complete stand-down closure on %s", (hosting) => {
  it.each(["local", "member"] as const)(
    "uses both signed reviews when the %s operation fails first",
    async (firstKind) => {
      const region = "eu-west-1",
        id = "wardensec-member-defend:01234567-0000-0000-0000-000000000001";
      vi.stubEnv("AWS_REGION", region);
      const invoke = configuredHandler(hosting);
      const common = {
        v: 2 as const,
        account: ACCOUNT,
        install_id: "abcdefgh",
        region,
        release_sha256: "a".repeat(64),
        template_sha256: "2".repeat(64),
        before_sha256: "3".repeat(64),
        nonce: "4".repeat(64),
        code: {},
        parameters: { DefendEnabled: "no" },
      };
      const local: DeploymentIntent = {
        ...common,
        target: { kind: "stack", name: hosting === "ecs" ? "wardensec-member-defend" : "wardensec-cluster" },
      };
      const member: DeploymentIntent = {
        ...common,
        target: {
          kind: "member-instances",
          name: "wardensec-member-defend",
          stackset_id: id,
          accounts: ["222233334444"],
        },
      };
      const localHash = deploymentIntentSha256(local),
        memberHash = deploymentIntentSha256(member);
      const ledger = new Ledger(),
        key = newKey(keeperId(1));
      ledger.genesis([key]);
      const fields = {
        local_deployment: [local] as unknown as Json,
        member_deployment: {
          release_sha256: common.release_sha256,
          apply: deploymentIntentSetSha256([memberHash]),
          expiry: null,
        },
      };
      const earlier = ledger.put("defend.disable", key.keeper, fields, { key }).body_sha256;
      ledger.wait(4 * DAY);
      const approval = ledger.put("defend.disable", key.keeper, fields, { key }).body_sha256;
      ledger.wait(4 * DAY);
      ports.identity.mockResolvedValue({ account: ACCOUNT, date: new Date(ledger.t) });
      ports.readAuthority.mockResolvedValue({ input: ledger.input() });
      ports.verifyStocked.mockResolvedValue({ ok: true, release: { manifest: { params_sha256: "b".repeat(64) } } });
      const scopeKey = outcomeIndexKey(approval),
        close = closureKey(approval),
        records = new Map<string, Buffer>();
      ports.journalRead.mockImplementation((k: string) => {
        const body = records.get(k);
        if (!body) throw new AwsError("s3", "GetObject", "not_found", 404, "NoSuchKey", null);
        return Promise.resolve({ body, lastModified: new Date(ledger.t - 2_000_000) });
      });
      ports.journalPut.mockImplementation((k: string, body: Buffer) => {
        if (!records.has(k)) records.set(k, Buffer.from(body));
      });
      const first = firstKind === "local" ? local : member,
        sibling = first === local ? member : local;
      const hash = deploymentIntentSha256(first),
        other = deploymentIntentSha256(sibling);
      const request = (intent: DeploymentIntent) => ({
        op: "apply",
        approval_sha256: approval,
        intent: canon(intent),
        intent_hashes: [deploymentIntentSha256(intent)],
        ...(intent === local ? { scope_openings: [[memberHash]] } : {}),
      });
      if (first === local) {
        await expect(invoke({ ...request(first), scope_openings: [["f".repeat(64)]] })).resolves.toEqual({
          ok: false,
          code: "APPLIER_EVIDENCE_UNREAD",
        });
        await expect(invoke({ ...request(first), scope_openings: [[memberHash], [memberHash]] })).resolves.toEqual({
          ok: false,
          code: "APPLIER_EVIDENCE_UNREAD",
        });
        expect(records.has(scopeKey)).toBe(false);
      }
      records.set(scopeKey, outcomeIndexBytes(approval, [other], null));
      await expect(invoke(request(first))).resolves.toEqual({ ok: false, code: "APPLIER_EVIDENCE_UNREAD" });
      expect(records.get(scopeKey)).toEqual(outcomeIndexBytes(approval, [other], null));
      expect(records.has(close)).toBe(false);
      // The corrected fresh installation and the prior-head partial-index diagnostic are separate estates.
      records.delete(scopeKey);
      await expect(invoke(request(first))).resolves.toEqual({ ok: false, code: "APPLIER_RELEASE_UNVERIFIED" });
      const indexed = records.get(scopeKey);
      if (!indexed) throw Error("missing complete signed index");
      expect(readOutcomeIndex(indexed, approval)?.intents).toEqual([localHash, memberHash].sort());
      await expect(invoke(request(sibling))).resolves.toEqual({ ok: false, code: "APPLIER_RELEASE_UNVERIFIED" });
      expect(records.get(scopeKey)).toEqual(indexed);
      const token = submissionToken(approval, first);
      const stack = `arn:aws:cloudformation:${region}:${ACCOUNT}:stack/${local.target.name}/1111`;
      const resource = first === local ? stack : id;
      records.set(
        outcomeAttemptKey(approval, hash),
        outcomeBytes(approval, first, 2, resource, token, common.template_sha256),
      );
      ports.describeStackEvents.mockResolvedValue({
        next: null,
        items: [
          {
            stackId: stack,
            resourceType: "AWS::CloudFormation::Stack",
            logicalResourceId: local.target.name,
            resourceStatus: "UPDATE_FAILED",
            clientRequestToken: token,
          },
        ],
      });
      ports.describeStackSetOperation.mockImplementation(async (stackSetId, operationId) => ({
        status: "FAILED",
        stackSetId,
        operationId,
      }));
      if (sibling === local)
        records.set(
          deploymentAttemptKey(localHash),
          deploymentAttempt(
            stack,
            submissionToken(earlier, local),
            startingStateSha256({
              stack_id: stack,
              template_sha256: local.template_sha256,
              parameters: local.parameters,
            }),
          ),
        );
      const outcome = { op: "outcome", approval_sha256: approval, intent: canon(first) };
      for (const partial of [[hash], [other]]) {
        records.set(scopeKey, outcomeIndexBytes(approval, partial, null));
        expect(await invoke(outcome)).toEqual({ ok: false, code: "APPLIER_EVIDENCE_UNREAD" });
        expect(records.has(close)).toBe(false);
      }
      records.set(scopeKey, indexed);
      if (sibling === local) {
        const legacyKey = `claims/${other}.json`;
        const old = { key: legacyKey, lastModified: new Date(ledger.t - 6 * DAY) };
        ports.legacyRows.mockImplementation((prefix: string) => (prefix === legacyKey ? [old] : []));
      }
      expect(await invoke(outcome)).toMatchObject({ outcome: "failed", closed: true, closureIntent: hash });
      expect(JSON.parse(String(records.get(close))).intents).toMatchObject({
        [hash]: { state: "attempted", token },
        [other]: { state: "unsent" },
      });
      await invoke(request(sibling));
      expect(ports.execute).not.toHaveBeenCalled();
      expect(ports.updateStackInstances).not.toHaveBeenCalled();
    },
  );
});

describe.each(["ecs", "eks"])("aggregate timed approval on %s", (hosting) => {
  it.each([129, 256])("admits both %i-intent phases without changing their per-review guard", async (count) => {
    const region = "eu-west-1",
      id = "wardensec-member-defend:01234567-0000-0000-0000-000000000001";
    vi.stubEnv("AWS_REGION", region);
    const invoke = configuredHandler(hosting);
    const phases = ["apply", "expiry"].map((phase) =>
      Array.from(
        { length: count },
        (_, i): DeploymentIntent => ({
          v: 2,
          account: ACCOUNT,
          region,
          install_id: "abcdefgh",
          release_sha256: "a".repeat(64),
          template_sha256: "2".repeat(64),
          target: {
            kind: "member-instances",
            name: "wardensec-member-defend",
            stackset_id: id,
            accounts: [String(i + 1).padStart(12, "0")],
          },
          before_sha256: valueSha256([phase, i]),
          nonce: valueSha256([hosting, phase, i]),
          code: {},
          parameters: { DefendEnabled: "no" },
        }),
      ),
    );
    const groups = phases.map((rows) => rows.map(deploymentIntentSha256));
    const [apply, expiry] = groups;
    if (!apply || !expiry) throw Error("missing phases");
    for (const rows of phases)
      expect(readDeploymentReview(Buffer.from(canon(rows)), "a".repeat(64))?.intents).toHaveLength(count);
    const ledger = new Ledger(),
      key = newKey(keeperId(1));
    ledger.genesis([key], undefined, {
      license: testLicense({ hub: ACCOUNT, issued: ledger.t - DAY, expires: ledger.t + 90 * DAY }),
    });
    const expires = Math.trunc((ledger.t + 8 * DAY) / 1000) * 1000;
    const change = { key: "scope.accounts", op: "set", value: { mode: "only", accounts: [ACCOUNT] } };
    const approval = ledger.put(
      "policy.change",
      key.keeper,
      {
        change,
        effect: {
          class: "quiet",
          before_sha256: valueSha256({ mode: "all", accounts: [] }),
          after_sha256: valueSha256(change.value),
          basis: { run_id: "run-2026-10-20", report_hash: "e".repeat(64) },
        },
        reason: "Review member accounts.",
        expires: iso(expires),
        member_deployment: {
          release_sha256: "a".repeat(64),
          apply: deploymentIntentSetSha256(apply),
          expiry: deploymentIntentSetSha256(expiry),
        },
      },
      { key },
    ).body_sha256;
    const records = new Map<string, Buffer>();
    ports.readAuthority.mockResolvedValue({ input: ledger.input() });
    ports.verifyStocked.mockResolvedValue({ ok: true, release: { manifest: { params_sha256: "b".repeat(64) } } });
    ports.journalRead.mockImplementation((k: string) => {
      const body = records.get(k);
      if (!body) throw new AwsError("s3", "GetObject", "not_found", 404, "NoSuchKey", null);
      return Promise.resolve({ body, lastModified: new Date(ledger.t) });
    });
    ports.journalPut.mockImplementation((k: string, body: Buffer) => {
      if (!records.has(k)) records.set(k, Buffer.from(body));
    });
    const now = vi.spyOn(Date, "now");
    for (const i of [0, 1]) {
      now.mockReturnValue(expires + (i ? 60_000 : -60_000));
      const first = phases[i]?.[0];
      if (!first) throw Error("missing first member");
      ports.identity.mockResolvedValue({ account: ACCOUNT, date: new Date(expires + (i ? 60_000 : -60_000)) });
      const request = {
        op: "apply",
        approval_sha256: approval,
        intent: canon(first),
        intent_hashes: groups[i],
        scope_openings: [groups[1 - i]],
      };
      expect(await invoke(request)).toEqual({ ok: false, code: "APPLIER_RELEASE_UNVERIFIED" });
      const saved = records.get(outcomeIndexKey(approval));
      if (!saved) throw Error("missing signed scope");
      expect(readOutcomeIndex(saved, approval)?.intents).toEqual(groups.flat().sort());
      expect(saved.length).toBeLessThanOrEqual(32768);
    }
    const failed = phases[0]?.[0];
    if (!failed) throw Error("no failed member");
    const failedHash = deploymentIntentSha256(failed),
      operation = memberOperationId(failed, undefined, approval);
    records.set(
      outcomeAttemptKey(approval, failedHash),
      outcomeBytes(approval, failed, 1, id, operation, failed.template_sha256),
    );
    ports.describeStackSetOperation.mockImplementation(async (stackSetId, operationId) => ({
      status: "FAILED",
      stackSetId,
      operationId,
    }));
    expect(await invoke({ op: "outcome", approval_sha256: approval, intent: canon(failed) })).toMatchObject({
      outcome: "failed",
      closed: true,
    });
    const closure = JSON.parse(String(records.get(closureKey(approval))));
    expect(Object.keys(closure.intents).sort()).toEqual(groups.flat().sort());
    expect(closure.intents[failedHash]).toMatchObject({ state: "attempted", token: operation });
    expect(ports.updateStackInstances).not.toHaveBeenCalled();
  });
});
