// An upgrade between the two approvals that turn Defend on.
//
// The first approval creates the network of the stack wardensec-defend. An upgrade leaves that stack out of its plan,
// so the stack keeps the template of the earlier release. After the upgrade the gate asks for a fresh pair of
// approvals that keeps the network. These tests sign the first approval of that pair and send it to the real applier.
// The ledger, the plan entry and the applier are the real code. AWS is replaced.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { afterEach, expect, it, vi } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import { fold } from "../authority/kernel/fold.js";
import { TRUST_PATH_FILES } from "../authority/kernel/kinds/release-adopt.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { ownTrust, trustHashes } from "../authority/kernel/trust.js";
import { AwsError } from "../awslite/http.js";
import type { ChangeSetRequest } from "../awslite/svc/cloudformation.js";
import { defendIntent } from "../gate/defend-deployment-review.js";
import * as windowPorts from "../gate/window-port.js";
import { WindowWorld } from "../install/__fixtures__/deploy-window.js";
import { releaseObjectKey } from "../install/contract.js";
import { fusePolicyArn } from "../install/deploy-window.js";
import { deploymentIntentSetSha256, deploymentIntentSha256 } from "../install/deployment-intent.js";
import { WINDOW_JOURNAL_KEY } from "../install/window-journal.js";
import { canonTemplate, parseTemplateStrict } from "../release/canon.js";
import { STORES } from "../release/text.js";
import { ACCOUNT, DAY, INSTANCE, iso, keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { defendTestLicense } from "../testing/license-keys.js";
import { asObject } from "./code.js";
import { defendPreparationKey, permitsDefendStackTransition, predictedDefendArns } from "./defend-stage.js";
import { handlerEcs } from "./handler.js";

const aws = vi.hoisted(() => ({
  readAuthority: vi.fn(),
  identity: vi.fn(),
  stock: vi.fn(),
  release: vi.fn(),
  s3: vi.fn(),
  cfn: vi.fn(),
}));
vi.mock("../authority/kernel/read.js", () => ({ readAuthority: aws.readAuthority }));
vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);
vi.mock("../awslite/svc/sts.js", () => ({ stsClient: () => ({ getCallerIdentity: aws.identity }) }));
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

const REGION = "eu-west-1";
const NAME = "wardensec-defend";
const STACK = `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/${NAME}/01234567-0000-0000-0000-000000000001`;
const ROLE = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`;
const KERNEL = "b".repeat(64);
const PLAN = "c".repeat(64);
const sha = (value: Uint8Array | string) => createHash("sha256").update(value).digest("hex");
const rows = (values: Record<string, string>) => Object.entries(values).map(([key, value]) => ({ key, value }));

const OLD = readFileSync(`infra/cloudformation/${NAME}.yaml`);
const OLD_RELEASE = "a".repeat(64);
const NEW_RELEASE = "d".repeat(64);
/** The Defend template of the next release, with one more word in its description. */
const CHANGED = Buffer.from(OLD.toString().replace("Warden Defend, hub account", "Warden Defend, one hub account"));
const EXTENDED = Buffer.from(
  OLD.toString().replace("\nParameters:\n", '\nParameters:\n  NewSetting: {Type: String, Default: "on"}\n'),
);
/** The next release changes only a function of the active stage. The prepared stack does not have it yet. */
const ACTIVE_ONLY = Buffer.from(
  OLD.toString().replace(
    /(\n {2}VerifierFunction:\n {4}Type: AWS::Lambda::Function\n {4}Condition: \w+\n[\s\S]*?\n {6}Description: )/,
    "$1Next release. ",
  ),
);
const NO_CHANGES =
  "The submitted information didn't contain changes. Submit different information to create a change set.";
const PARAMS = Buffer.from(canon({ v: 1, widening: [], time_boxed: [], never_replace: {}, templates: {} }));
const DECLARED = {
  capabilities_sha256: "c".repeat(64),
  capabilities_defend_sha256: "d".repeat(64),
  detection_sha256: "e".repeat(64),
};
const DERIVED = Buffer.from(
  canon({
    v: 1,
    release_sha256: NEW_RELEASE,
    capabilities: [],
    detection: [],
    schema_writes: { authority: 1, config: 1, ledger: 1, state: 1 },
    declared: DECLARED,
    declared_agrees: true,
  }),
);

const OUTPUTS = {
  DefendVpcId: "vpc-00000000000000001",
  DefendEip: "203.0.113.1",
  DefendStsVpce: "vpce-00000000000000001",
  DefendS3Vpce: "vpce-00000000000000003",
  DefendStsVpceDns: "vpce-00000000000000001.sts.eu-west-1.vpce.amazonaws.com",
  VerifierSecurityGroupId: "sg-00000000000000001",
};
/** The journal of the deploy window with no change in progress. Every install has one. */
const EMPTY_WINDOW = JSON.stringify({
  protocol: 1,
  revision: "f4874fc1-a937-4e1e-8718-7ef847f98fa4",
  frozen: null,
  pending: null,
  lastWrite: 0,
  emptyAt: null,
});
const CHOICE = {
  classes: ["identity"],
  scope: { accounts: [ACCOUNT], clusters: [] },
  hold: [{ account_id: ACCOUNT, mode: "account" }],
  release_keyset_sha256: PLAN,
  settings: {},
};

function releaseOf(version: string, seq: number, release_sha256: string, template: Buffer) {
  const file = { name: `${NAME}.yaml`, bytes: template.length, sha256: sha(template) };
  return {
    release_sha256,
    manifest: { params_sha256: sha(PARAMS) },
    text: {
      release: `v${version}`,
      seq,
      rollback_floor: 1,
      schema: Object.fromEntries(STORES.map((key) => [key, { writes: 1, reads_min: 1 }])),
      image: { index: "" },
      files: [file, { name: "wardensec-verifier.zip", bytes: 1, sha256: "e".repeat(64) }],
      canon: [{ name: file.name, sha256: sha(canonTemplate(template)) }],
    },
  };
}

/** An ECS install with the Defend network of v1.0.0. It adopts v1.0.1, then signs the fresh first approval. */
function upgradedInstall(template: Buffer, unchangedWhilePrepared = false) {
  const ledger = new Ledger();
  const key = newKey(keeperId(1));
  ledger.genesis([key], undefined, { license: defendTestLicense(ACCOUNT, ledger.t - DAY) });
  const declared = asObject(asObject(parseTemplateStrict(OLD)).Parameters);
  const parameters: Record<string, string> = {
    ...Object.fromEntries(Object.entries(declared).map(([k, v]) => [k, String(asObject(v).Default ?? "")])),
    InstallId: INSTANCE,
    DeploymentStage: "prepare",
    Hosting: "ecs",
    ConfirmKeyArn: `arn:aws:kms:${REGION}:${ACCOUNT}:key/01234567-0000-0000-0000-000000000001`,
    StateBucket: `wardensec-state-${ACCOUNT}-${INSTANCE}`,
    AuthorityBucket: ledger.bucket,
    Release: "v1.0.0",
    SignedCodeBucket: `wardensec-signed-${ACCOUNT}-${INSTANCE}`,
    CodeSigningConfigArn: `arn:aws:lambda:${REGION}:${ACCOUNT}:code-signing-config:csc-00000000000000001`,
    VerifierRuntimeVersionArn: `arn:aws:lambda:${REGION}::runtime:${"c".repeat(64)}`,
    GenesisSha256: PLAN,
    SigningHost: "sign.wd.example.test",
    DefendAccounts: ACCOUNT,
  };
  const target = { account: ACCOUNT, region: REGION, target: { kind: "stack", name: NAME } } as const;
  const approve = (release: ReturnType<typeof releaseOf>, bytes: Buffer, held: boolean, nonce: string) => {
    const intent = defendIntent({
      target,
      installId: INSTANCE,
      release: release as unknown as Parameters<typeof defendIntent>[0]["release"],
      bytes,
      before: held
        ? { stack_id: STACK, template_sha256: sha(canonTemplate(OLD)), parameters }
        : { stack_id: null, name: NAME, account: ACCOUNT, region: REGION },
      desired: held ? {} : parameters,
      nonce: nonce.repeat(64),
    });
    if (!intent) throw new Error("no plan for the Defend network");
    const hash = deploymentIntentSha256(intent);
    const record = ledger.put(
      "defend.enable",
      key.keeper,
      {
        ...CHOICE,
        defend_deployment: {
          v: 1,
          stage: "prepare",
          ...(held ? { retained_stack_id: STACK } : {}),
          plan_id: nonce.repeat(64),
          release_sha256: release.release_sha256,
          expires: iso(ledger.t + 7 * DAY),
          deployment_intents_sha256: deploymentIntentSetSha256([hash]),
        },
      },
      { key },
    );
    ledger.wait(2 * 3_600_000);
    return {
      op: "apply",
      intent: canon(intent as unknown as Json),
      approval_sha256: record.body_sha256,
      intent_hashes: [hash],
    };
  };
  const first = releaseOf("1.0.0", 1, OLD_RELEASE, OLD);
  approve(first, OLD, false, "1");
  const next = releaseOf("1.0.1", 2, NEW_RELEASE, template);
  ledger.put(
    "release.adopt",
    key.keeper,
    {
      version: "1.0.1",
      release_sha256: NEW_RELEASE,
      kernel_sha256: KERNEL,
      trust: trustHashes(ownTrust()) as Json,
      seq: 2,
      root_serial: 1,
      counted_kids: ["wdr-0123456789abcdef"],
      ...DECLARED,
      params_sha256: sha(PARAMS),
      derived_sha256: sha(DERIVED),
      trust_paths: Object.fromEntries(TRUST_PATH_FILES.map((name) => [name, sha(name)])),
      capability_delta: [],
      detection_delta: [],
      source_delta_sha256: sha("source"),
      from: { version: "1.0.0", seq: 1, release_sha256: OLD_RELEASE },
      rollback: false,
      below_floor: false,
    },
    { key },
  );
  ledger.wait(DAY + 600_000);
  // Both approvals of a pair end at the same time.
  const expires = iso(ledger.t + 7 * DAY);
  const request = approve(next, template, true, "2");

  vi.useFakeTimers({ toFake: ["Date"], now: ledger.t });
  vi.stubEnv("AWS_REGION", REGION);
  const world = new WindowWorld(ACCOUNT);
  world.nowMs = ledger.t;
  world.tags.set("wardensec:hosting", "ecs");
  world.attached.add(fusePolicyArn(world.policyArns, "ecs"));
  vi.spyOn(windowPorts, "gateWindowPort").mockReturnValue({ ...world.port(), policyScope: "ecs" });
  const at = () => new Date(world.nowMs);
  const journal = new Map<string, Buffer[]>();
  const write = (name: string, body: Uint8Array, tag: string | null) => {
    const held = journal.get(name) ?? [];
    if ((held.length ? `"${held.length}"` : null) !== tag)
      return { ok: false, reason: tag === null ? "exists" : "changed", date: at() };
    journal.set(name, [...held, Buffer.from(body)]);
    return { ok: true, versionId: String(held.length + 1), etag: `"${held.length + 1}"`, date: at() };
  };
  aws.s3.mockReturnValue({
    getObject: (_bucket: string, name: string) => {
      const held = name.endsWith(`/${sha(template)}.yaml`) ? [template] : (journal.get(name) ?? []);
      const body = held.at(-1);
      const row = { body, versionId: String(held.length), etag: `"${held.length}"`, lastModified: at(), date: at() };
      return body
        ? Promise.resolve(row)
        : Promise.reject(new AwsError("s3", "GetObject", "not_found", 404, "NoSuchKey", null));
    },
    putObjectIfAbsent: async (_bucket: string, name: string, body: Uint8Array) => write(name, body, null),
    putObjectIfMatch: async (_bucket: string, name: string, body: Uint8Array, tag: string) => write(name, body, tag),
    listObjects: async () => ({ entries: [], truncated: false, nextContinuationToken: null, date: at() }),
  });
  for (const bytes of [PARAMS, DERIVED]) write(releaseObjectKey(sha(bytes)), bytes, null);
  write(WINDOW_JOURNAL_KEY, Buffer.from(EMPTY_WINDOW), null);
  aws.identity.mockImplementation(async () => ({ account: ACCOUNT, date: new Date(ledger.t) }));
  aws.readAuthority.mockImplementation(async () => ({ input: ledger.input() }));
  aws.release.mockResolvedValue(next);
  aws.stock.mockImplementation(async (_store: unknown, release_sha256: string) => ({
    ok: true,
    release: release_sha256 === NEW_RELEASE ? next : first,
  }));
  let live = {
    template: OLD as Buffer,
    parameters: rows(parameters),
    status: "CREATE_COMPLETE",
    token: "",
    sent: undefined as ChangeSetRequest | undefined,
  };
  const stacks = (): Record<string, object> => ({
    "wardensec-base": {
      stackName: "wardensec-base",
      stackStatus: "CREATE_COMPLETE",
      roleArn: null,
      parameters: rows({ Hosting: "ecs", InstallId: INSTANCE }),
      outputs: rows({ DeployRoleArn: ROLE }),
      tags: [],
    },
    "wardensec-hub": {
      stackName: "wardensec-hub",
      stackStatus: "CREATE_COMPLETE",
      roleArn: null,
      parameters: rows({ AuthorityGeneration: "01", InstallId: INSTANCE }),
      outputs: rows({
        CodeSigningConfigArn: parameters.CodeSigningConfigArn as string,
        CodeSigningProfileVersionArn: `arn:aws:signer:${REGION}:${ACCOUNT}:/signing-profiles/wd_test/1234567890`,
      }),
      tags: [],
    },
    [NAME]: {
      stackName: NAME,
      stackId: STACK,
      stackStatus: live.status,
      roleArn: ROLE,
      parameters: live.parameters,
      // The template has outputs for the functions only when they exist.
      outputs: rows({
        ...OUTPUTS,
        ...(live.parameters.some(({ key, value }) => key === "DeploymentStage" && value === "active")
          ? predictedDefendArns({ account: ACCOUNT, region: REGION, install_id: INSTANCE })
          : {}),
      }),
      tags: rows({ "wardensec:install": INSTANCE }),
    },
  });
  // The applier moves the network to the new template with a change set.
  const empty = () =>
    unchangedWhilePrepared &&
    live.sent?.Parameters?.some((p) => p.ParameterKey === "DeploymentStage" && p.ParameterValue === "prepare") === true;
  const changeSet = () => STACK.replace(`stack/${NAME}`, `changeSet/${live.sent?.ChangeSetName}`);
  aws.cfn.mockReturnValue({
    describeStacks: async (name: string) => ({ items: [stacks()[name === STACK ? NAME : name]], next: null }),
    getTemplate: async (stack: string | null) => ({ templateBody: (stack ? live.template : template).toString() }),
    getStackPolicy: async () => "{}",
    createChangeSet: (sent: ChangeSetRequest) => {
      live = { ...live, sent };
      return Promise.resolve({ id: changeSet(), stackId: STACK });
    },
    describeChangeSet: async () => ({
      changeSetId: changeSet(),
      changeSetName: live.sent?.ChangeSetName,
      stackId: STACK,
      stackName: NAME,
      description: live.sent?.Description,
      parameters: live.sent?.Parameters,
      tags: live.sent?.Tags,
      capabilities: live.sent?.Capabilities,
      notificationArns: [],
      includeNestedStacks: false,
      next: null,
      ...(empty()
        ? { status: "FAILED", statusReason: NO_CHANGES, executionStatus: "UNAVAILABLE", changes: [] }
        : {
            status: "CREATE_COMPLETE",
            executionStatus: "AVAILABLE",
            changes: [
              {
                logicalId: "DefendVpc",
                action: "Modify",
                resourceType: "AWS::EC2::VPC",
                replacement: "False",
                details: [],
              },
            ],
          }),
    }),
    deleteChangeSet: () => Promise.resolve(),
    executeChangeSet: (_change: string, token: string) => {
      const sent = live.sent?.Parameters ?? [];
      live = {
        ...live,
        template,
        parameters: sent.map((p) => ({
          key: p.ParameterKey,
          value: p.ParameterValue ?? parameters[p.ParameterKey] ?? "",
        })),
        status: "UPDATE_COMPLETE",
        token,
      };
      world.stack(REGION, NAME, "UPDATE_COMPLETE");
      world.op(REGION, NAME, token);
      return Promise.resolve();
    },
    describeStackEvents: async () => ({
      items: [
        {
          stackId: STACK,
          logicalResourceId: NAME,
          resourceType: "AWS::CloudFormation::Stack",
          clientRequestToken: live.token,
          resourceStatus: live.status,
        },
      ],
      next: null,
    }),
  });
  /** The second approval. It turns Defend on with the functions of the adopted release. */
  const activate = () => {
    const archive = "e".repeat(64);
    const intent = defendIntent({
      target,
      installId: INSTANCE,
      release: next as unknown as Parameters<typeof defendIntent>[0]["release"],
      bytes: template,
      before: {
        stack_id: STACK,
        template_sha256: sha(canonTemplate(live.template)),
        parameters: Object.fromEntries(live.parameters.map(({ key, value }) => [key, value])),
      },
      desired: {
        DeploymentStage: "active",
        Release: "v1.0.1",
        VerifierSignedKey: `code/${archive}`,
        VerifierSignedVersion: "archive-v1",
        VerifierCodeSha256: Buffer.from(archive, "hex").toString("base64"),
      },
      nonce: "3".repeat(64),
    });
    if (!intent) throw new Error("no plan that turns Defend on");
    const hash = deploymentIntentSha256(intent);
    const record = ledger.put(
      "defend.enable",
      key.keeper,
      {
        ...CHOICE,
        defend_deployment: {
          v: 1,
          stage: "activate",
          retained_stack_id: STACK,
          plan_id: "2".repeat(64),
          release_sha256: NEW_RELEASE,
          expires,
          deployment_intents_sha256: deploymentIntentSetSha256([hash]),
          preparation_sha256: request.approval_sha256,
          outputs: OUTPUTS,
        },
      },
      { key },
    );
    ledger.wait(3 * DAY + 600_000);
    world.nowMs = ledger.t;
    vi.setSystemTime(ledger.t);
    return {
      op: "apply",
      intent: canon(intent as unknown as Json),
      approval_sha256: record.body_sha256,
      intent_hashes: [hash],
    };
  };
  const manifests = new Map([PARAMS, DERIVED].map((bytes) => [sha(bytes), bytes]));
  const state = fold(ledger.input({ trust: { models: [], manifests } }), ledger.now());
  return {
    ledger,
    world,
    journal,
    request,
    state,
    activate,
    template: () => live.template,
    parameter: (name: string) => live.parameters.find((row) => row.key === name)?.value,
  };
}

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  vi.resetAllMocks();
});

it.each([
  { change: "control: the release leaves the Defend template unchanged", template: OLD },
  { change: "the release changes one word of the Defend template", template: CHANGED },
  { change: "the release adds a parameter with a default to the Defend template", template: EXTENDED },
])("keeps the prepared Defend network after an upgrade ($change)", async ({ template }) => {
  const f = upgradedInstall(template);
  expect(f.state).toMatchObject({ status: "folded", degraded: null, refused: [] });
  expect(f.state).toMatchObject({ trust: { adopted: { release_sha256: NEW_RELEASE } } });
  // The gate sends the signed plan again every five minutes.
  const answers: unknown[] = [];
  for (let ring = 0; ring < 3; ring++) {
    answers.push(await handlerEcs(f.request));
    f.ledger.wait(300_000);
    f.world.nowMs = f.ledger.t;
    vi.setSystemTime(f.ledger.t);
  }
  expect(answers.map((answer) => (answer as { code?: string }).code ?? "ok")).not.toContain(
    "APPLIER_ATTEMPT_UNSETTLED",
  );
  expect(answers[0]).toEqual({ ok: true });
  expect(f.template()).toEqual(template);
  // The second approval, which turns Defend on, needs this receipt.
  expect(f.journal.has(defendPreparationKey(f.request.approval_sha256))).toBe(true);
});

it("turns Defend on after CloudFormation found nothing to change in the kept network", async () => {
  expect(ACTIVE_ONLY).not.toEqual(OLD);
  const f = upgradedInstall(ACTIVE_ONLY, true);
  expect(f.state).toMatchObject({ status: "folded", degraded: null, refused: [] });
  // CloudFormation refuses the empty change set, so the stack keeps the template of the earlier release.
  expect(await handlerEcs(f.request)).toEqual({ ok: true });
  expect(f.template()).toEqual(OLD);
  expect(f.journal.has(defendPreparationKey(f.request.approval_sha256))).toBe(true);
  // The second approval starts from that earlier template and moves the stack to the adopted release.
  expect(await handlerEcs(f.activate())).toEqual({ ok: true });
  expect(f.template()).toEqual(ACTIVE_ONLY);
  expect(f.parameter("DeploymentStage")).toBe("active");
  expect(f.parameter("Release")).toBe("v1.0.1");
});

// What a correction must keep. All of these are refused today.
it.each([
  {
    what: "a release name that is not the verified release",
    stage: "activate",
    from: "prepare",
    to: { Release: "v9" },
  },
  { what: "another signing host for the functions", stage: "activate", from: "prepare", to: { SigningHost: "x.test" } },
  { what: "another signing host for the network", stage: "prepare", from: "prepare", to: { SigningHost: "x.test" } },
  {
    what: "a new release name for a network that is kept",
    stage: "prepare",
    from: "prepare",
    to: { Release: "v1.0.1" },
  },
  { what: "a new release name for functions that run", stage: "prepare", from: "active", to: { Release: "v1.0.1" } },
])("control: refuses $what", ({ stage, from, to }) => {
  const before = { DeploymentStage: from, Release: "v1.0.0", SigningHost: "sign.wd.example.test" };
  const intent = {
    target: { kind: "stack", name: NAME },
    parameters: { ...before, DeploymentStage: stage === "activate" ? "active" : from, ...to },
  };
  const approval = { stage, ...(stage === "prepare" ? { retained_stack_id: STACK } : {}) };
  // The fourth argument is the name of the verified release.
  const verified = ["v1.0.1"] as unknown as [];
  expect(
    permitsDefendStackTransition(
      { stack_id: STACK, template_sha256: PLAN, parameters: before },
      intent as unknown as Parameters<typeof permitsDefendStackTransition>[1],
      approval as unknown as Parameters<typeof permitsDefendStackTransition>[2],
      ...verified,
    ),
  ).toBe(false);
});
