// An upgrade in which the new template of one stack changes nothing in that stack.
//
// The plan of an upgrade contains every stack. For most stacks a value changes with every release, so CloudFormation
// always has something to change. Three kinds of stack have no such value: wardensec-hub-global, wardensec-address and
// the audit stack in each other Region. The new template of such a stack can change only words, or only a resource
// that is off in this stack. CloudFormation then answers "didn't contain changes" and keeps the earlier template.
// These tests sign the upgrade and send that stack to the real applier. The ledger, the signed record, the templates
// and the applier are the real code. AWS is replaced. The replaced CloudFormation compares the resources and outputs
// that are on in the stack, with their values.
//
// Such a stack keeps the earlier template. The last tests sign a later change of the release that then runs. The
// console plans it from the live stack with the real planner, and the same applier must carry it out.
import { createHash, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { afterEach, expect, it, vi } from "vitest";
import { pinEdgeTemplate } from "../../tools/release/tree.js";
import { canon } from "../authority/kernel/canon.js";
import { fold } from "../authority/kernel/fold.js";
import { TRUST_PATH_FILES } from "../authority/kernel/kinds/release-adopt.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { ownTrust, trustHashes } from "../authority/kernel/trust.js";
import { AwsError, type Transport } from "../awslite/http.js";
import { StackDoesNotExist, serializeQuery } from "../awslite/query.js";
import type { ChangeSetRequest, cloudFormationClient } from "../awslite/svc/cloudformation.js";
import {
  planGlobalRecon,
  planLiveDeployment,
  planStackSetting,
  reviewDefendStandDown,
} from "../console/authority/deployment-setting.js";
import { computePolicyEffect } from "../console/authority/effect-draft.js";
import { lambdaCloseWindow } from "../gate/window-close-authority.js";
import * as windowPorts from "../gate/window-port.js";
import { WindowWorld } from "../install/__fixtures__/deploy-window.js";
import { releaseObjectKey } from "../install/contract.js";
import { fusePolicyArn } from "../install/deploy-window.js";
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
import { enterCloseProtocol } from "../install/window-close-writer.js";
import { iamReservation } from "../install/window-context.js";
import { windowStackOptions } from "../install/window-dispatch.js";
import {
  closeWindowBlobs,
  closeWindowJournal,
  type SerialRecord,
  serialWindowJournal,
  WINDOW_JOURNAL_KEY,
  type WindowJournalStore,
} from "../install/window-journal.js";
import { savedStackSend, stackSendSettled } from "../install/window-no-send.js";
import { canonicalJson, canonTemplate, parseTemplateStrict } from "../release/canon.js";
import { evaluateConditions } from "../release/cfn-values.js";
import { STORES } from "../release/text.js";
import type { VerifiedRelease } from "../release/verify.js";
import { CREDS, xmlAnswer } from "../testing/__fixtures__/awslite-fake.js";
import { ACCOUNT, DAY, homeRegionParam, INSTANCE, keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { testLicense } from "../testing/license-keys.js";
import { asObject } from "./code.js";
import { predictedDefendArns } from "./defend-stage.js";
import { handlerEcs, handlerEks } from "./handler.js";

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
/** The signer archive of both releases. Its signature check has its own tests (src/applier/signing.test.ts). */
const SIGNER = "5".repeat(64);
vi.mock("./code.js", async (load) => {
  const real = await load<typeof import("./code.js")>();
  const stackCode = async (...input: Parameters<typeof real.stackCode>): Promise<Record<string, string> | null> =>
    input[2].target.name === "wardensec-edge"
      ? { SignerFunction: "5".repeat(64) }
      : input[2].target.name === "wardensec-gate"
        ? {}
        : real.stackCode(...input);
  return { ...real, stackCode };
});

const HOME = "us-east-1";
const ROLE = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`;
const KERNEL = "b".repeat(64);
const sha = (value: Uint8Array | string) => createHash("sha256").update(value).digest("hex");
const rows = (values: Readonly<Record<string, string>>) =>
  Object.entries(values).map(([key, value]) => ({ key, value }));
const NO_CHANGES =
  "The submitted information didn't contain changes. Submit different information to create a change set.";

const OLD_RELEASE = "a".repeat(64);
const NEW_RELEASE = "d".repeat(64);
const PARAMS = Buffer.from(
  canon({
    v: 1,
    widening: [],
    time_boxed: [],
    never_replace: {},
    templates: {
      "wardensec-edge.yaml": {
        EdgeEnabled: { class: "keeper", effect: "narrows", because: "Closes the console.", public: true },
      },
    },
  }),
);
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
/** The journal of the deploy window with no change in progress. Every install has one. */
const EMPTY_WINDOW = JSON.stringify({
  protocol: 1,
  revision: "f4874fc1-a937-4e1e-8718-7ef847f98fa4",
  frozen: null,
  pending: null,
  lastWrite: 0,
  emptyAt: null,
});

interface StackCase {
  readonly name: string;
  readonly region: string;
  readonly file: string;
  readonly values: Readonly<Record<string, string>>;
  /** The hub's Region, when it is not HOME. */
  readonly home?: string;
  readonly hosting?: "eks";
}
/** The three kinds of stack in an ECS install that have no value of the release. */
const GLOBAL: StackCase = {
  name: "wardensec-hub-global",
  region: HOME,
  file: "wardensec-hub-global.yaml",
  values: { HubRegion: HOME },
};
const ADDRESS: StackCase = {
  name: "wardensec-address",
  region: HOME,
  file: "wardensec-address.yaml",
  values: { InstallId: INSTANCE, WhereDnsLives: "elsewhere", ZoneName: "wd.example.test" },
};
const AUDIT: StackCase = {
  name: "wardensec-member-audit-eu-west-1",
  region: "eu-west-1",
  file: "wardensec-member.yaml",
  values: {
    InstallId: INSTANCE,
    HubAccountId: ACCOUNT,
    HubRegion: HOME,
    HubClusterName: "",
    TrailLogGroupName: "/wardensec/trail",
    StateBucketName: `wardensec-state-${ACCOUNT}-${INSTANCE}`,
    VpceIds: "",
    NatEgressCidrs: "",
    GlobalRegion: HOME,
    RegionalAuditOnly: "yes",
  },
};

/** The other stacks that can keep the earlier template, and that a later signed change can name. */
const RECON: StackCase = {
  ...GLOBAL,
  home: "eu-west-1",
  values: { HubRegion: "eu-west-1", ReconHubRegion: "eu-west-1" },
};
const CLUSTER: StackCase = {
  name: "wardensec-cluster",
  region: HOME,
  hosting: "eks",
  file: "wardensec-cluster.yaml",
  values: {
    InstallId: INSTANCE,
    ClusterName: "cluster",
    NodeGroupName: "wardensec",
    NodeSubnetIds: "subnet-01234567,subnet-89abcdef",
    OidcIssuerHost: "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE0123",
    DefendEnabled: "yes",
  },
};
const EDGE: StackCase = {
  name: "wardensec-edge",
  region: HOME,
  file: "wardensec-edge.yaml",
  values: {
    InstallId: INSTANCE,
    Release: "v1.0.0",
    ReleaseBucket: `wardensec-releases-${ACCOUNT}`,
    EdgeEnabled: "yes",
    EdgeUserPoolId: "us-east-1_example",
    EdgeUserPoolArn: `arn:aws:cognito-idp:${HOME}:${ACCOUNT}:userpool/us-east-1_example`,
    EdgeClientId: "client",
    EdgeDomain: "wardensec-edge-abcdefgh",
    EdgeWebAclArn: `arn:aws:wafv2:${HOME}:${ACCOUNT}:regional/webacl/wardensec-edge/00000000-0000-4000-8000-000000000000`,
    ZoneName: "wd.example.test",
    ZoneId: "Z0123456789",
    ZoneNameServers: "ns-1.example.test,ns-2.example.test",
    WhereDnsLives: "elsewhere",
    ConsoleHostname: "console.wd.example.test",
    SigningHostname: "sign.wd.example.test",
    ClusterName: "cluster",
    VpcId: "vpc-01234567",
    ClusterSecurityGroupId: "sg-01234567",
    EdgeSubnetCidrs: "10.0.0.0/26,10.0.0.64/26",
    EdgeAvailabilityZones: "use1-az1,use1-az2",
    InternetGatewayId: "igw-01234567",
    CodeSigningConfigArn: `arn:aws:lambda:${HOME}:${ACCOUNT}:code-signing-config:csc-${"0".repeat(17)}`,
    SignedCodeBucket: `wardensec-signed-${ACCOUNT}`,
    SignerSignedKey: `code/${SIGNER}`,
    SignerCodeVersion: "pinned-test-version",
    SignerCodeSha256: `${"A".repeat(43)}=`,
    FirstOperatorEmail: "owner@example.test",
  },
};

const GATE: StackCase = {
  name: "wardensec-gate",
  region: HOME,
  file: "wardensec-gate.yaml",
  values: {
    DeployRoleSuffix: "V2",
    LogsKeyArn: `arn:aws:kms:${HOME}:${ACCOUNT}:key/01234567-0000-0000-0000-000000000001`,
    EdgeUserPoolArn: `arn:aws:cognito-idp:${HOME}:${ACCOUNT}:userpool/us-east-1_example`,
    EdgeUserPoolId: "us-east-1_example",
    EdgeClientId: "client",
    EdgeDomain: "wardensec-edge-abcdefgh",
    EdgeWebAclArn: `arn:aws:wafv2:${HOME}:${ACCOUNT}:regional/webacl/wardensec-edge/00000000-0000-4000-8000-000000000000`,
    InstallId: INSTANCE,
    Hosting: "ecs",
    ClusterName: "",
    ClusterSecurityGroupId: "",
    VpcId: "",
    PrivateSubnetIds: "",
    S3PrefixListId: "pl-01234567",
    GateZipKey: "stock",
    GateZipVersion: "pinned-test-version",
    GateZipSha256: "6".repeat(64),
    ReleaseBucket: `wardensec-release-${ACCOUNT}-${INSTANCE}`,
  },
};

const templateOf = (stack: StackCase) => {
  const source = readFileSync(`infra/cloudformation/${stack.file}`);
  return stack === EDGE ? pinEdgeTemplate(source) : source;
};
/** The template of the next release: the running release's template with one piece of text replaced. */
const edited = (stack: StackCase, from: string, to: string) => {
  const text = templateOf(stack).toString();
  if (text.split(from).length !== 2) throw new Error(`"${from}" is not in ${stack.file} exactly once`);
  return Buffer.from(text.replace(from, to));
};

/** What CloudFormation compares: the text and the used values of each resource and output that is on in the stack. */
function active(template: Buffer, parameters: Readonly<Record<string, string>>, region: string) {
  const root = asObject(parseTemplateStrict(template));
  const declared = asObject(root.Parameters);
  const refs = Object.fromEntries(
    Object.entries(parameters).map(([key, value]) => [
      key,
      asObject(declared[key]).Type === "CommaDelimitedList" ? value.split(",") : value,
    ]),
  );
  const conditions = evaluateConditions(root, {
    refs,
    getAtts: {},
    pseudo: {
      "AWS::Partition": "aws",
      "AWS::AccountId": ACCOUNT,
      "AWS::Region": region,
      "AWS::URLSuffix": "amazonaws.com",
    },
  });
  const on = (section: string) =>
    new Map(
      Object.entries(asObject(root[section])).flatMap(([id, raw]) => {
        const { Condition: condition, Type: type } = asObject(raw);
        if (typeof condition === "string" && conditions[condition] === false) return [];
        const text = canonicalJson(raw);
        const used = Object.entries(parameters).filter(([key]) => new RegExp(`["{]${key}["}]`).test(text));
        const held = Object.entries(conditions).filter(([name]) => text.includes(`"${name}"`));
        const values = canonicalJson(Object.fromEntries([...used, ...held]));
        return [[id, { type: String(type), text: text + values }] as const];
      }),
    );
  return { resources: on("Resources"), outputs: on("Outputs") };
}

function releaseOf(version: string, seq: number, release_sha256: string, file: string, template: Buffer) {
  return {
    release_sha256,
    manifest: { params_sha256: sha(PARAMS) },
    text: {
      release: `v${version}`,
      seq,
      rollback_floor: 1,
      schema: Object.fromEntries(STORES.map((key) => [key, { writes: 1, reads_min: 1 }])),
      image: { index: "" },
      files: [
        { name: file, bytes: template.length, sha256: sha(template) },
        { name: "wardensec-signer.zip", bytes: 1, sha256: SIGNER },
      ],
      canon: [{ name: file, sha256: sha(canonTemplate(template)) }],
    },
  };
}

/**
 * An ECS install of v1.0.0 whose approver has signed the upgrade to v1.0.1. The wait is over. A `vacant` stack does not
 * exist yet, and the upgrade creates it.
 */
function signedUpgrade(stack: StackCase, template: Buffer, vacant = false) {
  const old = templateOf(stack);
  const { name, region, file, home = HOME, hosting = "ecs" } = stack;
  const handler = hosting === "eks" ? handlerEks : handlerEcs;
  const id = `arn:aws:cloudformation:${region}:${ACCOUNT}:stack/${name}/01234567-0000-0000-0000-000000000001`;
  const ledger = new Ledger();
  const key = newKey(keeperId(1));
  ledger.genesis(
    [key],
    undefined,
    { license: testLicense({ hub: ACCOUNT, issued: ledger.t - DAY, expires: ledger.t + 90 * DAY }) },
    [homeRegionParam(home), { stack: "hub", name: "ReconEnabled", value_sha256: sha("yes"), shown: "yes" }],
  );
  const valuesOf = (bytes: Buffer, held: Readonly<Record<string, string>>) =>
    Object.fromEntries(
      Object.entries(asObject(asObject(parseTemplateStrict(bytes)).Parameters)).map(([k, v]) => [
        k,
        held[k] ?? String(asObject(v).Default ?? ""),
      ]),
    );
  const before = valuesOf(old, stack.values);
  const first = releaseOf("1.0.0", 1, OLD_RELEASE, file, old);
  const next = releaseOf("1.0.1", 2, NEW_RELEASE, file, template);
  // The same entry that src/setup/deployment-review.ts makes for this stack.
  const intent: DeploymentIntent = {
    v: 2,
    account: ACCOUNT,
    region,
    install_id: INSTANCE,
    target: { kind: "stack", name },
    release_sha256: NEW_RELEASE,
    template_sha256: sha(template),
    parameters: { ...valuesOf(template, before), ...("Release" in before ? { Release: "v1.0.1" } : {}) },
    code: file === EDGE.file ? { SignerFunction: SIGNER } : {},
    before_sha256: startingStateSha256(
      vacant
        ? { stack_id: null, account: ACCOUNT, region, name }
        : { stack_id: id, template_sha256: sha(canonTemplate(old)), parameters: before },
    ),
    nonce: "2".repeat(64),
  };
  const hash = deploymentIntentSha256(intent);
  const { body_sha256 } = ledger.put(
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
      trust_paths: Object.fromEntries(TRUST_PATH_FILES.map((path) => [path, sha(path)])),
      capability_delta: [],
      detection_delta: [],
      source_delta_sha256: sha("source"),
      from: { version: "1.0.0", seq: 1, release_sha256: OLD_RELEASE },
      rollback: false,
      below_floor: false,
      deployment_intents_sha256: deploymentIntentSetSha256([hash]),
    },
    { key },
  );
  ledger.wait(DAY + 600_000);

  vi.useFakeTimers({ toFake: ["Date"], now: ledger.t });
  vi.stubEnv("AWS_REGION", home);
  const world = new WindowWorld(ACCOUNT);
  world.nowMs = ledger.t;
  world.tags.set("wardensec:hosting", hosting);
  world.attached.add(fusePolicyArn(world.policyArns, hosting));
  world.stack(region, name, vacant ? null : "CREATE_COMPLETE");
  vi.spyOn(windowPorts, "gateWindowPort").mockReturnValue({ ...world.port(), policyScope: hosting });
  const at = () => new Date(world.nowMs);
  const journal = new Map<string, Buffer[]>();
  const written = new WeakMap<Buffer, Date>();
  const write = (object: string, body: Uint8Array, tag: string | null) => {
    const held = journal.get(object) ?? [];
    if ((held.length ? `"${held.length}"` : null) !== tag)
      return { ok: false, reason: tag === null ? "exists" : "changed", date: at() };
    const saved = Buffer.from(body);
    written.set(saved, at());
    journal.set(object, [...held, saved]);
    return { ok: true, versionId: String(held.length + 1), etag: `"${held.length + 1}"`, date: at() };
  };
  aws.s3.mockReturnValue({
    getObject: (_bucket: string, object: string, opts?: { versionId?: string }) => {
      const held = object.endsWith(`/${sha(template)}.yaml`) ? [template] : (journal.get(object) ?? []);
      const version = Number(opts?.versionId ?? held.length);
      const body = held[version - 1];
      const lastModified = (body && written.get(body)) ?? at();
      const row = { body, versionId: String(version), etag: `"${version}"`, lastModified, date: at() };
      return body
        ? Promise.resolve(row)
        : Promise.reject(new AwsError("s3", "GetObject", "not_found", 404, "NoSuchKey", null));
    },
    putObjectIfAbsent: async (_bucket: string, object: string, body: Uint8Array) => write(object, body, null),
    putObjectIfMatch: async (_bucket: string, object: string, body: Uint8Array, tag: string) =>
      write(object, body, tag),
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

  /** The version of the serial deploy journal the base stack names, once the install has one. */
  const serial = { version: "" };
  const role = () => (serial.version ? `${ROLE}V2` : ROLE);
  const live = {
    template: old as Buffer,
    values: before as Record<string, string>,
    status: vacant ? "ABSENT" : "CREATE_COMPLETE",
    token: "",
    sent: undefined as ChangeSetRequest | undefined,
    sends: 0,
  };
  const described = (): Record<string, object> => ({
    "wardensec-base": {
      stackName: "wardensec-base",
      stackId: id.replace(name, "wardensec-base"),
      stackStatus: "CREATE_COMPLETE",
      roleArn: null,
      parameters: rows({
        Hosting: hosting,
        InstallId: INSTANCE,
        ...(serial.version ? { DeployJournalVersion: serial.version } : {}),
      }),
      outputs: rows({ DeployRoleArn: role() }),
      tags: [],
    },
    "wardensec-hub": {
      parameters: rows({ AuthorityGeneration: "01" }),
      outputs: rows({
        CodeSigningProfileVersionArn: `arn:aws:signer:${home}:${ACCOUNT}:/signing-profiles/wardensec/0123456789`,
        CodeSigningConfigArn: `arn:aws:lambda:${home}:${ACCOUNT}:code-signing-config:csc-${"0".repeat(17)}`,
      }),
      tags: [],
    },
    "wardensec-gate": { parameters: rows({ Hosting: hosting }), outputs: [], tags: [] },
    "wardensec-defend": {
      parameters: rows({ DeploymentStage: "active" }),
      outputs: rows(predictedDefendArns({ account: ACCOUNT, region: home, install_id: INSTANCE })),
      tags: [],
    },
    [name]: {
      stackName: name,
      stackId: id,
      stackStatus: live.status,
      roleArn: role(),
      parameters: rows(live.values),
      outputs: [],
      tags: name === "wardensec-gate" ? [] : rows({ "wardensec:install": INSTANCE }),
    },
  });
  const changeSet = () =>
    `arn:aws:cloudformation:${region}:${ACCOUNT}:changeSet/${live.sent?.ChangeSetName}/01234567-0000-0000-0000-000000000002`;
  const proposed = () =>
    Object.fromEntries((live.sent?.Parameters ?? []).map((p) => [p.ParameterKey, p.ParameterValue ?? ""]));
  const changes = () => {
    const [was, will] = [active(live.template, live.values, region), active(template, proposed(), region)];
    const changed = (key: "resources" | "outputs") =>
      [...will[key]].filter(([logicalId, { text }]) => was[key].get(logicalId)?.text !== text);
    const rows = changed("resources").map(([logicalId, { type }]) => ({
      logicalId,
      action: was.resources.has(logicalId) ? "Modify" : "Add",
      resourceType: type,
      replacement: was.resources.has(logicalId) ? "False" : null,
      details: [],
    }));
    for (const [logicalId, { type }] of was.resources)
      if (!will.resources.has(logicalId))
        rows.push({ logicalId, action: "Remove", resourceType: type, replacement: null, details: [] });
    return { rows, any: rows.length + changed("outputs").length > 0 };
  };
  const cloud = {
    describeStacks: (stackName: string) => {
      const asked = stackName === id ? name : stackName;
      if (asked === name && live.status === "ABSENT")
        return Promise.reject(
          new StackDoesNotExist("cloudformation", "DescribeStacks", "client", 400, "ValidationError", null),
        );
      return Promise.resolve({ items: [described()[asked]], next: null });
    },
    getTemplate: async (held: string | null) => ({ templateBody: (held ? live.template : template).toString() }),
    getStackPolicy: async () => "{}",
    createChangeSet: (sent: ChangeSetRequest) => {
      live.sent = sent;
      live.token = sent.ClientToken;
      if (vacant) {
        live.status = "REVIEW_IN_PROGRESS";
        world.stack(region, name, "REVIEW_IN_PROGRESS");
      }
      return Promise.resolve({ id: changeSet(), stackId: id });
    },
    describeStackOperations: async () => ({
      items: [
        {
          stackId: id,
          operationId: "create",
          operationType: "CREATE_CHANGESET",
          clientRequestToken: live.token,
          time: at(),
        },
      ],
      next: null,
    }),
    describeChangeSet: () => {
      if (!live.sent)
        return Promise.reject(
          new AwsError("cloudformation", "DescribeChangeSet", "not_found", 404, "ChangeSetNotFound", null),
        );
      const { rows: found, any } = changes();
      return Promise.resolve({
        changeSetId: changeSet(),
        changeSetName: live.sent.ChangeSetName,
        stackId: id,
        stackName: name,
        description: live.sent.Description,
        parameters: live.sent.Parameters,
        tags: live.sent.Tags,
        capabilities: live.sent.Capabilities,
        notificationArns: [],
        includeNestedStacks: false,
        status: any ? "CREATE_COMPLETE" : "FAILED",
        statusReason: any ? null : NO_CHANGES,
        executionStatus: any ? "AVAILABLE" : "UNAVAILABLE",
        next: null,
        changes: found,
      });
    },
    deleteChangeSet: () => {
      live.sent = undefined;
      return Promise.resolve();
    },
    executeChangeSet: (_change: string, token: string) => {
      live.sends++;
      Object.assign(live, { template, values: proposed(), status: "UPDATE_COMPLETE", token });
      world.stack(region, name, "UPDATE_COMPLETE");
      world.op(region, name, token);
      return Promise.resolve();
    },
    describeStackEvents: async () => ({
      items: [
        {
          stackId: id,
          logicalResourceId: name,
          resourceType: "AWS::CloudFormation::Stack",
          clientRequestToken: live.token,
          resourceStatus: live.status,
        },
      ],
      next: null,
    }),
  };
  aws.cfn.mockReturnValue(cloud);
  const manifests = new Map([PARAMS, DERIVED].map((bytes) => [sha(bytes), bytes]));
  const text = canon(intent as unknown as Json);
  const wait = (ms: number) => {
    ledger.wait(world.nowMs - ledger.t + ms);
    world.nowMs = ledger.t;
    vi.setSystemTime(ledger.t);
  };
  const send = async () => {
    const started = world.nowMs;
    const context = { getRemainingTimeInMillis: () => 900_000 - (world.nowMs - started) };
    const out = await handler(
      { op: "apply", intent: text, approval_sha256: body_sha256, intent_hashes: [hash] },
      serial.version ? context : undefined,
    );
    wait(300_000);
    return out as { ok: boolean; code?: string; detail?: string };
  };
  const state = () => fold(ledger.input({ trust: { models: [], manifests } }), ledger.now());
  return {
    live,
    journal,
    world,
    serial,
    cloud,
    wait,
    stackId: id,
    approval: body_sha256,
    intentSha256: hash,
    state: state(),
    send,
    /** What the console and `warden edge stop` read before they plan a change: they run the adopted release. */
    console: () => ({
      scope: { account: ACCOUNT, region: home, installId: INSTANCE, upgraded: true },
      release: next as unknown as VerifiedRelease,
      state: state(),
      now: new Date(ledger.t),
      stack: {
        stackId: id,
        stackStatus: live.status,
        roleArn: ROLE,
        tags: rows({ "wardensec:install": INSTANCE }),
        parameters: rows(live.values),
      },
    }),
    /** Signs the change, waits, and sends its stack request. */
    async change(kind: string, fields: Record<string, Json>, planned: DeploymentIntent) {
      // Only a change that closes something is a restraint, and a restraint does not wait for its place in the ledger.
      const link = kind === "install.params" ? "anchor" : "prev";
      const signed = ledger.put(kind, key.keeper, fields, { key, link });
      wait(4 * DAY);
      const request = { op: "apply", intent: canon(planned as unknown as Json), approval_sha256: signed.body_sha256 };
      const answer = await handler({ ...request, intent_hashes: [deploymentIntentSha256(planned)] });
      return { answer: answer as { ok: boolean; code?: string }, refused: state().refused };
    },
    /** The gate sends an unfinished stack again every five minutes. */
    async threeRuns() {
      const answers: (string | undefined)[] = [];
      for (let run = 0; run < 3; run++) {
        const { ok, code } = await send();
        answers.push(ok ? "ok" : code);
      }
      return answers;
    },
    /** What the gate asks before it moves the ECS stack. */
    outcome: () => handler({ op: "outcome", approval_sha256: body_sha256, intent: text }) as Promise<object>,
  };
}

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  vi.resetAllMocks();
});

const newText = edited(GLOBAL, "with their own pager topic.", "with their own alert topic.");
const cases: [string, StackCase, Buffer][] = [
  ["an unchanged wardensec-hub-global template (control)", GLOBAL, templateOf(GLOBAL)],
  ["an unchanged wardensec-address template (control)", ADDRESS, templateOf(ADDRESS)],
  ["an unchanged audit template (control)", AUDIT, templateOf(AUDIT)],
  ["a new word in the description of wardensec-hub-global", GLOBAL, newText],
  [
    "a new word in the setup notes of wardensec-address",
    ADDRESS,
    edited(ADDRESS, "without creating another hosted zone.", "without creating a second hosted zone."),
  ],
  [
    "a new word in the description of an audit parameter",
    AUDIT,
    edited(AUDIT, "The NAT addresses, each a /32,", "The NAT addresses, each as a /32,"),
  ],
  [
    "a new permission for the read role of other accounts, which is off in an audit stack",
    AUDIT,
    edited(AUDIT, '"apigateway:GET","athena:Get', '"apigateway:GET","aps:ListWorkspaces","athena:Get'),
  ],
  [
    "a new parameter with a default that no resource of an audit stack uses",
    AUDIT,
    edited(AUDIT, "\nParameters:\n", '\nParameters:\n  ReadRoleNote:\n    Type: String\n    Default: ""\n'),
  ],
];

it.each(cases)("finishes the stack after %s", async (_title, stack, template) => {
  const f = signedUpgrade(stack, template);
  expect(f.state).toMatchObject({ status: "folded", degraded: null, refused: [] });
  expect(f.state).toMatchObject({ trust: { adopted: { release_sha256: NEW_RELEASE } } });
  expect(await f.threeRuns()).toEqual(["ok", "APPLIER_REPLAY", "APPLIER_REPLAY"]);
  expect(f.live.sends).toBe(0);
  expect(await f.outcome()).toMatchObject({ outcome: "already-current" });
  // The answer holds only as long as the stack stays as it was.
  f.live.values = { ...f.live.values, ...(stack === ADDRESS ? { ZoneName: "x.example.test" } : { ManagedBy: "x" }) };
  expect(await f.outcome()).not.toMatchObject({ outcome: "already-current" });
});

it("finishes the stack after a new output of wardensec-hub-global", async () => {
  const f = signedUpgrade(
    GLOBAL,
    edited(GLOBAL, "\nOutputs:\n", "\nOutputs:\n  WatchedRegion:\n    Value: !Ref GlobalRegion\n"),
  );
  expect(await f.threeRuns()).toEqual(["ok", "APPLIER_ALREADY_APPLIED", "APPLIER_ALREADY_APPLIED"]);
  expect(f.live.sends).toBe(1);
  expect(await f.outcome()).toMatchObject({ outcome: "applied" });
});

// A release can also change a resource that is on in the stack in the same release.
it("control: a new permission for the read role together with a note on a rule that is on", async () => {
  const text = edited(AUDIT, '"apigateway:GET","athena:Get', '"apigateway:GET","aps:ListWorkspaces","athena:Get');
  const rule = "  TrailForwarder:\n    Type: AWS::Events::Rule\n";
  expect(text.toString().split(rule)).toHaveLength(2);
  const f = signedUpgrade(AUDIT, Buffer.from(text.toString().replace(rule, `${rule}    Metadata: {Revision: 2}\n`)));
  expect(await f.threeRuns()).toEqual(["ok", "APPLIER_ALREADY_APPLIED", "APPLIER_ALREADY_APPLIED"]);
  expect(f.live.sends).toBe(1);
  expect(await f.outcome()).toMatchObject({ outcome: "applied" });
});

// What a correction must keep. The project's own test "rejects a matching no-change stack in UPDATE_ROLLBACK_COMPLETE"
// (src/applier/apply.test.ts) demands this. src/gate/upgrade-half-done.test.ts finishes such an upgrade.
it.each(["UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED"])(
  "control: an unchanged stack in %s is not finished",
  async (status) => {
    const f = signedUpgrade(AUDIT, templateOf(AUDIT));
    f.live.status = status;
    expect(await f.send()).not.toMatchObject({ ok: true });
    expect(f.live.sends).toBe(0);
    expect(await f.outcome()).not.toMatchObject({ outcome: "already-current" });
  },
);

it("control: closes the approval when the stack changed after the plan", async () => {
  const f = signedUpgrade(GLOBAL, newText);
  f.live.values = { ...f.live.values, ManagedBy: "somebody" };
  expect(await f.send()).toMatchObject({ ok: false, code: "APPLIER_STATE_CHANGED" });
  expect(f.live.sends).toBe(0);
});

/** The three later changes: what the person signs, and the one value that it moves. */
const later = {
  "the stand-down of Defend on wardensec-cluster": {
    stack: CLUSTER,
    template: edited(CLUSTER, "takes the scanner's next run with it.", "takes the scanner's next run along."),
    value: ["DefendEnabled", "no"],
    async sign(f: Upgraded, template: Buffer) {
      const { scope, release, stack } = f.console();
      const cfn = {
        describeStacks: async (name: string) => ({ items: name === CLUSTER.name ? [stack] : [], next: null }),
      };
      const [plan] = (await reviewDefendStandDown(cfn, scope, release, new Map([[CLUSTER.file, template]]))) ?? [];
      if (!plan) return null;
      return f.change("defend.disable", { local_deployment: [plan as unknown as Json] }, plan);
    },
  },
  "the global rule of a Region policy on wardensec-hub-global": {
    stack: RECON,
    template: edited(RECON, "with their own pager topic.", "with their own alert topic."),
    value: ["ReconHubRegion", ""],
    sign(f: Upgraded, template: Buffer) {
      const { scope, release, stack, state, now } = f.console();
      const params = Object.fromEntries(stack.parameters.map(({ key, value }) => [key, value]));
      const { stackId, stackStatus, roleArn } = stack;
      const global = { id: stackId, status: stackStatus, params, role: roleArn, install: INSTANCE };
      const plan = planGlobalRecon(scope, release, template, global, "");
      if (plan === null) return null;
      const effect = computePolicyEffect(
        state,
        {
          change: { key: "scope.regions", op: "set", value: { mode: "only", regions: ["eu-west-1"] } },
          expires: null,
          ceiling: null,
          basis: { run_id: "run-2026-10-05", report_hash: "e".repeat(64), quiets: [], quiets_total: 0 },
        },
        now,
      );
      if (!effect.ok) throw new Error(effect.refusal);
      const stack_deployment = { v: 1, apply: [plan as unknown as Json], expiry: null };
      return f.change("policy.change", { ...effect.effect.fields, reason: "One Region.", stack_deployment }, plan);
    },
  },
  "`warden edge stop` on wardensec-edge": {
    stack: EDGE,
    // Not one word changes. Only the unused value `Release` is new.
    template: templateOf(EDGE),
    value: ["EdgeEnabled", "no"],
    sign(f: Upgraded, template: Buffer) {
      const { scope, release, stack } = f.console();
      const change = {
        stack: "edge",
        name: "EdgeEnabled",
        before_sha256: sha("yes"),
        after_sha256: sha("no"),
        shown: "no",
        effect: "narrows",
      } as const;
      const setting = { release_sha256: NEW_RELEASE, changes: [change], expires_ms: null };
      const plan = planStackSetting(stack, scope, release, setting, template);
      if (plan === null) return null;
      return f.change(
        "install.params",
        {
          release_sha256: NEW_RELEASE,
          changes: [change],
          expires: null,
          deployment_intent: plan as unknown as Json,
          deployment_intents_sha256: deploymentIntentSetSha256([deploymentIntentSha256(plan)]),
        },
        plan,
      );
    },
  },
} as const;
type Upgraded = ReturnType<typeof signedUpgrade>;
const changesAfter = Object.entries(later);

/** An upgrade that changed nothing in this stack, so the stack kept the earlier template and values. */
async function keptTemplate({ stack, template }: { stack: StackCase; template: Buffer }) {
  const f = signedUpgrade(stack, template);
  const before = { template: f.live.template, values: f.live.values };
  expect(await f.send()).toEqual({ ok: true });
  expect(f.live).toMatchObject({ ...before, sends: 0 });
  return f;
}

it.each(changesAfter)("carries out %s after such an upgrade", async (_name, c) => {
  const f = await keptTemplate(c);
  expect(await c.sign(f, c.template)).toEqual({ answer: { ok: true }, refused: [] });
  expect(f.live.sends).toBe(1);
  const [name, value] = c.value;
  expect(f.live.values[name]).toBe(value);
  // The change brings the template of the release that runs.
  expect(f.live.template.equals(c.template)).toBe(true);
});

it.each(changesAfter)("refuses %s when the stack changed after the upgrade", async (_name, c) => {
  const f = await keptTemplate(c);
  const { values } = f.live;
  const signed = c.sign(
    {
      ...f,
      change(...input) {
        f.live.values = { ...values, ManagedBy: "somebody" };
        return f.change(...input);
      },
    },
    c.template,
  );
  expect((await signed)?.answer).toMatchObject({ ok: false, code: "APPLIER_SETTING_SCOPE_MISMATCH" });
  expect(f.live.sends).toBe(0);
});

it.each(changesAfter)("refuses %s without the applier's own record of that upgrade", async (_name, c) => {
  const f = await keptTemplate(c);
  const kept = [...f.journal.keys()].filter((key) => key.startsWith("claims/applied/retained/"));
  expect(kept).toHaveLength(1);
  for (const key of kept) f.journal.delete(key);
  expect((await c.sign(f, c.template))?.answer).toMatchObject({ ok: false, code: "APPLIER_SETTING_SCOPE_MISMATCH" });
  expect(f.live.sends).toBe(0);
});

it("plans no console switch from the earlier `Release` while the upgrade is not finished", () => {
  const f = signedUpgrade(EDGE, templateOf(EDGE));
  const { scope, release, stack } = f.console();
  const plan = (upgraded: boolean) =>
    planLiveDeployment(stack, { ...scope, upgraded }, release, "edge", templateOf(EDGE), () => true);
  expect(plan(false)).toBeNull();
  expect(plan(true)?.parameters.Release).toBe("v1.0.1");
});

/**
 * The same install after its deploy role moved to the serial journal. The window, its journal and the CloudFormation
 * client are the real code: each write is claimed from its exact request, signed, and read here as CloudFormation
 * receives it. Reads are answered as before, through the same dispatch.
 */
async function inSerialWindow(f: Upgraded, stack: StackCase) {
  const { world, cloud, live } = f;
  const real = await vi.importActual<typeof import("../awslite/svc/cloudformation.js")>(
    "../awslite/svc/cloudformation.js",
  );
  vi.stubEnv("AWS_ACCESS_KEY_ID", CREDS.accessKeyId);
  vi.stubEnv("AWS_SECRET_ACCESS_KEY", CREDS.secretAccessKey);
  vi.stubEnv("AWS_SESSION_TOKEN", CREDS.sessionToken);
  const scope = { account: ACCOUNT, install: INSTANCE, region: HOME, partition: "aws" };
  const bucket = `wardensec-release-${ACCOUNT}-${INSTANCE}`;
  const role = { arn: serialRoleArn(ACCOUNT, "aws"), roleId: "AROAEXAMPLEEXAMPLE01" };
  f.journal.delete(WINDOW_JOURNAL_KEY);
  const s3 = aws.s3();
  const store: WindowJournalStore = {
    ...s3,
    getObject: async (...input) => {
      const held = await s3.getObject(...input).catch(() => null);
      return held && { ...held, date: held.date.toUTCString() };
    },
  };
  const first = serialWindowJournal(store, bucket);
  const admitted = await first.admit({
    run: serialRunId(f.approval),
    plan: f.approval,
    owner: randomUUID(),
    role: serialRoleIntent(scope),
    scope: serialEstateDigest(scope),
  });
  const bound = await first.replace(admitted, {
    ...admitted.state,
    role: serialPhysicalRole(role.arn, role.roleId),
    initialVersion: admitted.version,
  });
  const journal = closeWindowJournal(store, bucket);
  const blobs = closeWindowBlobs(store, bucket);
  await enterCloseProtocol({ journal, blobs }, bound, admitted.version, () => Promise.resolve());
  f.serial.version = admitted.version;
  aws.iam.mockReturnValue({ getRole: async () => ({ ...role, roleName: "Wardensec-DeployV2", path: "/" }) });

  const base = world.port();
  const signed = async (send: () => Promise<void>, keys?: readonly string[]) => {
    const guard = iamReservation.getStore();
    if (!guard?.signed) throw new Error("an IAM write had no reservation");
    await guard();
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
  };
  vi.spyOn(windowPorts, "gateWindowPort").mockReturnValue({
    ...base,
    roleGeneration: "2",
    policyScope: "ecs",
    tagRole: (tags) => signed(() => base.tagRole(tags)),
    untagRole: (keys) => signed(() => base.untagRole(keys), keys),
    attachPolicy: (arn) => signed(() => base.attachPolicy(arn)),
    detachPolicy: (arn) => signed(() => base.detachPolicy(arn)),
  });

  const writes: Record<string, string>[] = [];
  const hooks: {
    policy: string | null;
    answer?: (action: string) => void;
    /** Runs once CloudFormation took the request, before its reply. */
    reply?: (action: string) => Promise<void>;
  } = { policy: "{}" };
  const changeSetArn = (name: string) =>
    `arn:aws:cloudformation:${stack.region}:${ACCOUNT}:changeSet/${name}/01234567-0000-0000-0000-000000000002`;
  const answer = (request: Parameters<Transport>[0]) => {
    const form = Object.fromEntries(new URLSearchParams(request.body.toString("utf8")));
    const { Action = "", StackName: on, ChangeSetName: change = "" } = form;
    writes.push(form);
    hooks.answer?.(Action);
    const refuse = (code: string, message: string) =>
      xmlAnswer(`<ErrorResponse><Error><Code>${code}</Code><Message>${message}</Message></Error></ErrorResponse>`, 400);
    // CloudFormation takes a change set's bare name only with its stack.
    if (!change.startsWith("arn:") && !on) return refuse("ValidationError", "StackName must be specified");
    if (on !== undefined && on !== stack.name && on !== f.stackId) return refuse("ValidationError", "no such stack");
    if (Action === "DeleteChangeSet" && ![change, changeSetArn(change)].includes(live.sent?.ChangeSetName ?? ""))
      return refuse("ChangeSetNotFound", `ChangeSet [${change}] does not exist`);
    const made = `<Id>${changeSetArn(change)}</Id><StackId>${f.stackId}</StackId>`;
    return xmlAnswer(
      `<${Action}Response><${Action}Result>${Action === "CreateChangeSet" ? made : ""}</${Action}Result></${Action}Response>`,
    );
  };
  const wire: Transport = async (request) => {
    const answered = answer(request);
    await hooks.reply?.(new URLSearchParams(request.body.toString("utf8")).get("Action") ?? "");
    return answered;
  };
  aws.cfn.mockImplementation((options: Parameters<typeof cloudFormationClient>[0]) => {
    const { dispatch, region } = options;
    if (!dispatch) throw new Error("a CloudFormation client was made without the window's dispatch");
    const client = real.cloudFormationClient(windowStackOptions({ ...options, transport: wire }));
    const read =
      <A extends unknown[], T>(operation: string, answer: (...input: A) => Promise<T>) =>
      (...input: A) =>
        dispatch(operation, () => answer(...input), region, {});
    return {
      describeStacks: read("DescribeStacks", cloud.describeStacks),
      getTemplate: read("GetTemplate", cloud.getTemplate),
      getStackPolicy: read("GetStackPolicy", async () => hooks.policy),
      describeChangeSet: read("DescribeChangeSet", cloud.describeChangeSet),
      describeStackEvents: read("DescribeStackEvents", cloud.describeStackEvents),
      describeStackOperations: read("DescribeEvents", cloud.describeStackOperations),
      async createChangeSet(input: ChangeSetRequest) {
        const made = await client.createChangeSet(input);
        await cloud.createChangeSet(input);
        return made;
      },
      async deleteChangeSet(change: string, on?: string) {
        await client.deleteChangeSet(change, on);
        await cloud.deleteChangeSet();
      },
      async setPermissiveStackPolicy(name: string) {
        await client.setPermissiveStackPolicy(name);
        hooks.policy = real.PERMISSIVE_STACK_POLICY;
      },
      async executeChangeSet(change: string, token: string, on?: string) {
        await client.executeChangeSet(change, token, on);
        await cloud.executeChangeSet(change, token);
      },
    };
  });
  /** Each stack request the journal claimed, with the states its claim went through. */
  const claims = () => {
    const seen = new Map<string, { claim: SerialRecord["claims"][number]; states: string[] }>();
    for (const bytes of f.journal.get(WINDOW_JOURNAL_KEY) ?? [])
      for (const claim of (JSON.parse(bytes.toString()) as SerialRecord).claims) {
        const row = seen.get(claim.id) ?? { claim, states: [] };
        if (row.states.at(-1) !== claim.state) row.states.push(claim.state);
        seen.set(claim.id, row);
      }
    return Promise.all(
      [...seen.values()].map(async ({ claim, states }) => {
        const sent = savedStackSend(await blobs.get(claim.request), claim);
        if (!sent) throw new Error("a saved stack request does not bind its claim");
        return { ...sent, states };
      }),
    );
  };
  return {
    writes,
    hooks,
    claims,
    phase: async () => (await journal.read())?.state.phase,
    /** The scheduled close of a window its own approval cannot finish. */
    async maintain() {
      const started = world.nowMs;
      const closing = await lambdaCloseWindow({
        raw: windowPorts.gateWindowPort({} as never),
        scope,
        s3: aws.s3(),
        cfn: cloud as never,
        iam: aws.iam(),
        credentials: () => CREDS,
        context: { getRemainingTimeInMillis: () => 900_000 - (world.nowMs - started) },
        verifyApproval: () => Promise.reject(new Error("The closed approval has no authority.")),
      });
      await closing.maintain();
    },
    outcome: () => {
      const held = f.journal.get(`claims/applied/outcome/${f.approval}/${f.intentSha256}.json`)?.at(-1);
      return held ? JSON.parse(held.toString()) : null;
    },
    changeSets: () => (live.sent ? [live.sent.ChangeSetName] : []),
  };
}

const settled = ["granted", "submitting", "reconciled"];

it.each([
  ["wardensec-gate", GATE],
  ["wardensec-address", ADDRESS],
])("finishes an unchanged %s through the sealed serial window", async (_name, stack) => {
  const f = signedUpgrade(stack, templateOf(stack));
  const w = await inSerialWindow(f, stack);
  expect(await f.send()).toEqual({ ok: true });
  const name = expect.stringMatching(/^wd-applier-[0-9a-f]{16}-[0-9a-f]{32}$/);
  expect(w.writes).toMatchObject([
    { Action: "CreateChangeSet", ChangeSetName: name, StackName: stack.name },
    { Action: "DeleteChangeSet", ChangeSetName: w.writes[0]?.ChangeSetName, StackName: f.stackId },
  ]);
  expect(w.changeSets()).toEqual([]);
  const claims = await w.claims();
  expect(claims).toMatchObject([
    { action: "CreateChangeSet", states: settled },
    {
      action: "DeleteChangeSet",
      states: settled,
      ref: { stack: stack.name, exact: { stackId: f.stackId, owner: "" } },
    },
  ]);
  // Had the applier stopped here, recovery settles the saved delete by the change set it names on that stack.
  const asked = vi.fn(async () => null);
  const [, removal] = claims;
  if (!removal) throw new Error("no delete was claimed");
  const reads = { tokens: async () => [], changeSet: asked };
  expect(await stackSendSettled(reads, async () => "UPDATE_COMPLETE", removal)).toBe("no change set");
  expect(asked).toHaveBeenCalledWith(removal.ref, w.writes[0]?.ChangeSetName);
  expect(await w.phase()).toBe("sample1");
  expect(f.world.markers()).toEqual([]);
  expect(w.outcome()).toMatchObject({ result: "no-change", resource: f.stackId, token: null });
  // The next rings find the answer and send nothing.
  expect((await f.send()).code).toBe("APPLIER_REPLAY");
  expect(w.writes).toHaveLength(2);
  expect(await f.outcome()).toMatchObject({ outcome: "already-current" });
});

it("deletes a change set CloudFormation could not make on its own stack through the sealed serial window", async () => {
  const f = signedUpgrade(ADDRESS, templateOf(ADDRESS));
  const { describeChangeSet } = f.cloud;
  f.cloud.describeChangeSet = async () => ({ ...(await describeChangeSet()), statusReason: "Another reason" });
  const w = await inSerialWindow(f, ADDRESS);
  const refusal = { ok: false, code: "APPLIER_BUSY", detail: expect.stringContaining("settling") };
  expect(await f.send()).toMatchObject(refusal);
  const removed = [
    { Action: "CreateChangeSet", StackName: ADDRESS.name },
    { Action: "DeleteChangeSet", ChangeSetName: w.writes[0]?.ChangeSetName, StackName: f.stackId },
  ];
  expect(w.writes).toMatchObject(removed);
  expect(await w.claims()).toMatchObject([
    { action: "CreateChangeSet", states: settled },
    { action: "DeleteChangeSet", states: settled, ref: { stack: ADDRESS.name } },
  ]);
  expect(w.changeSets()).toEqual([]);
  // Refused is not unchanged: the approval gets no receipt, and no claim of this window holds it.
  expect(w.outcome()).toBeNull();
  expect(await w.phase()).toBe("sample1");
  // The next call finishes that seal and proposes again. The new proposal is deleted the same way.
  expect(await f.send()).toMatchObject(refusal);
  expect(w.writes.map(({ Action }) => Action)).toEqual([
    "CreateChangeSet",
    "DeleteChangeSet",
    "CreateChangeSet",
    "DeleteChangeSet",
  ]);
  expect((await w.claims()).map(({ states }) => states)).toEqual([settled, settled, settled, settled]);
  expect(w.changeSets()).toEqual([]);
  expect(w.outcome()).toBeNull();
  expect(f.live.sends).toBe(0);
});

it("names the stack in every write of an update through the sealed serial window", async () => {
  const f = signedUpgrade(
    GLOBAL,
    edited(GLOBAL, "\nOutputs:\n", "\nOutputs:\n  WatchedRegion:\n    Value: !Ref GlobalRegion\n"),
  );
  const w = await inSerialWindow(f, GLOBAL);
  w.hooks.policy = null;
  expect(await f.send()).toMatchObject({ ok: false, detail: expect.stringContaining("settling") });
  expect(w.writes).toMatchObject([
    { Action: "CreateChangeSet", StackName: GLOBAL.name },
    { Action: "SetStackPolicy", StackName: GLOBAL.name },
    { Action: "ExecuteChangeSet", StackName: f.stackId },
  ]);
  expect(await w.claims()).toMatchObject([
    { action: "CreateChangeSet", states: settled },
    { action: "SetStackPolicy", states: settled },
    { action: "ExecuteChangeSet", states: ["granted", "submitting", "accepted", "reconciled"] },
  ]);
  expect((await f.send()).code).toBe("APPLIER_ALREADY_APPLIED");
  expect(await f.outcome()).toMatchObject({ outcome: "applied" });
  expect(w.writes).toHaveLength(3);
});

/** What ends an approval: CloudFormation cannot make the change set, or it holds a change no template declares. */
const ENDINGS = {
  APPLIER_CHANGE_SET_FAILED: { statusReason: "Another reason" },
  APPLIER_CHANGE_SET_REFUSED: {
    status: "CREATE_COMPLETE",
    statusReason: null,
    executionStatus: "AVAILABLE",
    changes: [
      { logicalId: "SomethingElse", action: "Add", resourceType: "AWS::SNS::Topic", replacement: null, details: [] },
    ],
  },
};
type Ending = keyof typeof ENDINGS;
const endings = Object.keys(ENDINGS) as Ending[];

/** Every closure of the approval, with the grants and markers the deploy role held when it was written. */
function closuresOf(f: Upgraded) {
  const fuse = fusePolicyArn(f.world.policyArns, "ecs");
  const held: string[][] = [];
  const s3 = aws.s3();
  const { putObjectIfAbsent } = s3;
  s3.putObjectIfAbsent = (bucket: string, key: string, body: Uint8Array) => {
    if (key === `claims/applied/closed/${f.approval}.json`)
      held.push([...[...f.world.attached].filter((arn) => arn !== fuse), ...f.world.markers()]);
    return putObjectIfAbsent(bucket, key, body);
  };
  return held;
}

/** The upgrade creates a stack, and the change set of that CREATE ends the approval. */
async function failedCreate(code: Ending = "APPLIER_CHANGE_SET_FAILED") {
  const f = signedUpgrade(ADDRESS, templateOf(ADDRESS), true);
  const { describeChangeSet } = f.cloud;
  f.cloud.describeChangeSet = async () => ({ ...(await describeChangeSet()), ...ENDINGS[code] });
  const w = await inSerialWindow(f, ADDRESS);
  const proposal = `claims/applied/proposals/${f.approval}/${f.intentSha256}.json`;
  return {
    ...f,
    w,
    accepted: `${proposal}.accepted`,
    failed: `${proposal}.failed`,
    closure: `claims/applied/closed/${f.approval}.json`,
    sent: () => w.writes.map(({ Action }) => Action),
    /** One CREATE was sent, its change set is deleted on its stack, and the approval is closed for every later call. */
    async refusedForGood() {
      const refusal = { ok: false, code };
      expect(w.writes).toMatchObject([
        { Action: "CreateChangeSet", ChangeSetType: "CREATE", StackName: ADDRESS.name },
        { Action: "DeleteChangeSet", ChangeSetName: w.writes[0]?.ChangeSetName, StackName: f.stackId },
      ]);
      expect((await w.claims()).map(({ states }) => states)).toEqual([settled, settled]);
      expect(w.changeSets()).toEqual([]);
      expect(JSON.parse(f.journal.get(this.closure)?.at(-1)?.toString() ?? "null")).toMatchObject({
        refusing: f.intentSha256,
        code: refusal.code,
        intents: { [f.intentSha256]: { state: "unsent" } },
      });
      expect(await f.send()).toEqual(refusal);
      expect(await f.send()).toEqual(refusal);
      expect(w.writes).toHaveLength(2);
      expect(await f.outcome()).toMatchObject({
        outcome: "refused",
        closed: true,
        proof: { state: "unsent", reason: refusal.code, closure: { code: refusal.code } },
      });
      expect(f.live.sends).toBe(0);
    },
  };
}
/** The seal took every grant and marker off the deploy role. Only its fuse stays attached. */
async function sealedWithoutGrants(f: Awaited<ReturnType<typeof failedCreate>>) {
  expect(await f.w.phase()).toBe("sample1");
  expect([...f.world.attached]).toEqual([fusePolicyArn(f.world.policyArns, "ecs")]);
  expect(f.world.markers()).toEqual([]);
}

it.each(endings)("closes the approval of a CREATE with %s after it seals the window", async (code) => {
  const f = await failedCreate(code);
  const closures = closuresOf(f);
  const recorded: unknown[] = [];
  f.w.hooks.answer = (action) => {
    if (action === "DeleteChangeSet") recorded.push(JSON.parse(f.journal.get(f.failed)?.at(-1)?.toString() ?? "null"));
  };
  expect(await f.send()).toEqual({ ok: false, code });
  expect(recorded).toMatchObject([{ changeSetName: f.w.writes[0]?.ChangeSetName, stackId: f.stackId, code }]);
  expect(closures).toEqual([[]]);
  await sealedWithoutGrants(f);
  await f.refusedForGood();
  // The closed approval cannot take the window's second reading. The scheduled close does.
  f.wait(4 * 3_600_000);
  await f.w.maintain();
  f.wait(300_000);
  await f.w.maintain();
  expect(await f.w.phase()).toBe("released");
});

/** Refuses every write of one journal record until it is called again. */
function unwritable(record: string) {
  const s3 = aws.s3();
  const { putObjectIfAbsent } = s3;
  s3.putObjectIfAbsent = (bucket: string, key: string, body: Uint8Array) =>
    key === record ? Promise.reject(new Error("stopped")) : putObjectIfAbsent(bucket, key, body);
  return () => {
    s3.putObjectIfAbsent = putObjectIfAbsent;
  };
}

/** The bounded reads for a lost reply wait on real timers. */
async function withoutPauses<T>(run: () => Promise<T>): Promise<T> {
  const timers = vi.spyOn(globalThis, "setTimeout").mockImplementation(((done: () => void) => {
    setImmediate(done);
  }) as unknown as typeof setTimeout);
  try {
    return await run();
  } finally {
    timers.mockRestore();
  }
}

it.each(endings)("closes the approval with %s on a later call when the closure could not be written", async (code) => {
  const f = await failedCreate(code);
  const restore = unwritable(f.closure);
  expect(await f.send()).toEqual({ ok: false, code: "APPLIER_EVIDENCE_UNREAD" });
  await sealedWithoutGrants(f);
  expect(f.sent()).toEqual(["CreateChangeSet", "DeleteChangeSet"]);
  restore();
  expect(await f.send()).toEqual({ ok: false, code });
  await sealedWithoutGrants(f);
  await f.refusedForGood();
});

it("reads a failure record without a code as a failed CREATE, and refuses a code it does not know", async () => {
  const f = await failedCreate("APPLIER_CHANGE_SET_REFUSED");
  const restore = unwritable(f.closure);
  expect(await f.send()).toEqual({ ok: false, code: "APPLIER_EVIDENCE_UNREAD" });
  restore();
  const { code: _code, ...record } = JSON.parse(f.journal.get(f.failed)?.at(-1)?.toString() ?? "null");
  const save = (value: object) => f.journal.set(f.failed, [Buffer.from(JSON.stringify(value))]);
  save({ ...record, code: "APPLIER_STATE_CHANGED" });
  expect(await f.send()).toEqual({ ok: false, code: "APPLIER_EVIDENCE_UNREAD" });
  expect(f.journal.has(f.closure)).toBe(false);
  save(record);
  expect(await f.send()).toEqual({ ok: false, code: "APPLIER_CHANGE_SET_FAILED" });
});

it.each([
  ["", true],
  [" on a later call when the first could not write the closure", false],
])(
  "closes the approval of an update with an undeclared change after it seals the window%s",
  async (_when, writable) => {
    const code = "APPLIER_CHANGE_SET_REFUSED";
    const f = signedUpgrade(ADDRESS, templateOf(ADDRESS));
    const { describeChangeSet } = f.cloud;
    f.cloud.describeChangeSet = async () => ({ ...(await describeChangeSet()), ...ENDINGS[code] });
    const w = await inSerialWindow(f, ADDRESS);
    const closures = closuresOf(f);
    const proposed = [
      { Action: "CreateChangeSet", ChangeSetType: "UPDATE", StackName: ADDRESS.name },
      { Action: "DeleteChangeSet", StackName: f.stackId },
    ];
    if (!writable) {
      const restore = unwritable(`claims/applied/closed/${f.approval}.json`);
      expect(await f.send()).toEqual({ ok: false, code: "APPLIER_EVIDENCE_UNREAD" });
      expect(w.writes).toMatchObject(proposed);
      restore();
    }
    expect(await f.send()).toEqual({ ok: false, code });
    // An update can be proposed again, so the later call finds the same undeclared change by itself.
    const writes = writable ? proposed : [...proposed, ...proposed];
    expect(w.writes).toMatchObject(writes);
    expect(w.writes.at(-1)?.ChangeSetName).toBe(w.writes.at(-2)?.ChangeSetName);
    expect(w.changeSets()).toEqual([]);
    expect(closures).toEqual([[]]);
    expect(await w.phase()).toBe("sample1");
    expect([...f.world.attached]).toEqual([fusePolicyArn(f.world.policyArns, "ecs")]);
    expect(await f.send()).toEqual({ ok: false, code });
    expect(w.writes).toHaveLength(writes.length);
    expect(await f.outcome()).toMatchObject({ outcome: "refused", closed: true, proof: { reason: code } });
    expect(f.live.sends).toBe(0);
    f.wait(4 * 3_600_000);
    await w.maintain();
    f.wait(300_000);
    await w.maintain();
    expect(await w.phase()).toBe("released");
  },
);

/** The applier's process ends right after CloudFormation deleted the failed CREATE. Its window is still open. */
async function stoppedAfterDelete(answered: boolean, code: Ending) {
  const f = await failedCreate(code);
  const { hooks } = f.w;
  const { deleteChangeSet } = f.cloud;
  const forever = new Promise<never>(() => undefined);
  await new Promise<void>((stopped) => {
    if (answered)
      f.cloud.deleteChangeSet = async () => {
        await deleteChangeSet();
        stopped();
        return forever;
      };
    else
      hooks.reply = async (action) => {
        if (action !== "DeleteChangeSet") return;
        await deleteChangeSet();
        stopped();
        return forever;
      };
    void f.send();
  });
  hooks.reply = undefined;
  f.cloud.deleteChangeSet = deleteChangeSet;
  const fuse = fusePolicyArn(f.world.policyArns, "ecs");
  return { ...f, grants: () => [...f.world.attached].filter((arn) => arn !== fuse) };
}

it.each<[string, Ending, boolean]>([
  ["before it read the reply to the delete", "APPLIER_CHANGE_SET_FAILED", false],
  ["after the delete was settled", "APPLIER_CHANGE_SET_FAILED", true],
  ["before it read the reply to the delete", "APPLIER_CHANGE_SET_REFUSED", false],
  ["after the delete was settled", "APPLIER_CHANGE_SET_REFUSED", true],
])("seals the window of an applier that stopped %s, and only then closes with %s", async (_when, code, answered) => {
  const f = await stoppedAfterDelete(answered, code);
  expect(f.sent()).toEqual(["CreateChangeSet", "DeleteChangeSet"]);
  expect(f.w.changeSets()).toEqual([]);
  expect(f.journal.has(f.failed)).toBe(true);
  expect(await f.w.phase()).toBe("active");
  expect(f.grants()).not.toEqual([]);
  // The stopped applier can hold the journal for its full term, and its lease holds the role for longer.
  expect(await f.send()).toEqual({ ok: false, code: "APPLIER_BUSY" });
  f.wait(620_000);
  expect(await f.send()).toEqual({ ok: false, code: "APPLIER_BUSY" });
  expect(await f.w.phase()).toBe("active");
  expect(f.grants()).not.toEqual([]);
  expect(f.journal.has(f.closure)).toBe(false);
  // The lease has ended. A grant that cannot be detached keeps the approval open.
  f.wait(3_600_000);
  f.world.failing.set("DetachRolePolicy", "Throttling");
  expect((await f.send()).code).not.toBe(code);
  expect((await f.send()).code).not.toBe(code);
  expect(f.grants()).not.toEqual([]);
  expect(f.journal.has(f.closure)).toBe(false);
  f.world.failing.clear();
  f.wait(3_600_000);
  const closures = closuresOf(f);
  const codes: (string | undefined)[] = [];
  while (!f.journal.has(f.closure) && codes.length < 5) codes.push((await f.send()).code);
  expect(codes).toEqual(["APPLIER_BUSY", code]);
  // The one closure was written while the role held no grant and no marker.
  expect(closures).toEqual([[]]);
  await sealedWithoutGrants(f);
  await f.refusedForGood();
});

it("never takes a missing proposal for a failed one without the record of its failure", async () => {
  const f = await failedCreate();
  const { describeChangeSet } = f.cloud;
  f.cloud.describeChangeSet = () =>
    Promise.reject(new AwsError("cloudformation", "DescribeChangeSet", "denied", 403, "AccessDenied", null));
  expect(await f.send()).toMatchObject({ ok: false });
  expect(f.journal.has(f.accepted)).toBe(true);
  expect(f.journal.has(f.failed)).toBe(false);
  f.cloud.describeChangeSet = () =>
    Promise.reject(new AwsError("cloudformation", "DescribeChangeSet", "not_found", 404, "ChangeSetNotFound", null));
  for (const age of [0, 901_000, 30 * 3_600_000]) {
    f.wait(age);
    expect(await withoutPauses(f.send)).toMatchObject({ ok: false, code: "APPLIER_CFN_OUTCOME_UNKNOWN" });
    expect(f.journal.has(f.closure)).toBe(false);
  }
  expect(f.sent()).toEqual(["CreateChangeSet"]);
  // The proposal was live all the time. Once CloudFormation shows it again, the same approval continues it.
  // The first call only finishes the window of the interrupted one, whose lease has ended by now.
  f.cloud.describeChangeSet = describeChangeSet;
  expect(await f.send()).toEqual({ ok: false, code: "APPLIER_ATTEMPT_UNSETTLED" });
  expect(await f.send()).toEqual({ ok: false, code: "APPLIER_CHANGE_SET_FAILED" });
  await f.refusedForGood();
});

it("keeps the approval open while the window of the recovering call cannot be sealed", async () => {
  const f = await failedCreate();
  const restore = unwritable(f.closure);
  expect(await f.send()).toEqual({ ok: false, code: "APPLIER_EVIDENCE_UNREAD" });
  restore();
  f.world.failing.set("DetachRolePolicy", "Throttling");
  expect((await f.send()).code).not.toBe("APPLIER_CHANGE_SET_FAILED");
  expect(f.world.attached.size).toBeGreaterThan(1);
  expect(f.journal.has(f.closure)).toBe(false);
  f.world.failing.clear();
  const codes: (string | undefined)[] = [];
  f.wait(3_600_000);
  while (!f.journal.has(f.closure) && codes.length < 5) codes.push((await f.send()).code);
  expect(codes.at(-1)).toBe("APPLIER_CHANGE_SET_FAILED");
  await sealedWithoutGrants(f);
  await f.refusedForGood();
});

it.each<[Ending, boolean]>([
  ["APPLIER_CHANGE_SET_FAILED", true],
  ["APPLIER_CHANGE_SET_REFUSED", true],
  ["APPLIER_CHANGE_SET_REFUSED", false],
])(
  "without the serial journal, closes with %s only once no other lease holds the role (vacant: %s)",
  async (code, vacant) => {
    const f = signedUpgrade(ADDRESS, templateOf(ADDRESS), vacant);
    const closure = `claims/applied/closed/${f.approval}.json`;
    const { describeChangeSet } = f.cloud;
    const ended = async () => ({ ...(await describeChangeSet()), ...ENDINGS[code] });
    const other = "wardensec:window:gate:0123456789abcdef";
    f.cloud.describeChangeSet = () => {
      // Another write opens its window while this one waits for the change set.
      f.world.tags.set(other, String(Math.floor(f.world.nowMs / 1000) + 1200));
      return ended();
    };
    expect(await f.send()).toMatchObject({ ok: false, code: "APPLIER_BUSY" });
    expect(f.live.sent).toBeUndefined();
    expect(f.world.attached.size).toBeGreaterThan(1);
    expect(f.journal.has(closure)).toBe(false);
    expect(await f.send()).toMatchObject({ ok: false, code: "APPLIER_BUSY" });
    expect(f.journal.has(closure)).toBe(false);
    f.wait(1_200_000);
    f.cloud.describeChangeSet = ended;
    expect(await f.send()).toEqual({ ok: false, code });
    expect(f.world.attached.size).toBe(0);
    expect(f.journal.has(closure)).toBe(true);
  },
);

it("records the failure of a CREATE whose acceptance was not recorded, before it deletes the change set", async () => {
  const f = await failedCreate();
  unwritable(f.accepted);
  const recorded: boolean[] = [];
  f.w.hooks.answer = (action) => {
    if (action === "DeleteChangeSet") recorded.push(f.journal.has(f.failed));
  };
  const restore = unwritable(f.closure);
  expect(await withoutPauses(f.send)).toEqual({ ok: false, code: "APPLIER_EVIDENCE_UNREAD" });
  expect(recorded).toEqual([true]);
  expect(f.journal.has(f.accepted)).toBe(false);
  expect(JSON.parse(f.journal.get(f.failed)?.at(-1)?.toString() ?? "null")).toEqual({
    arn: expect.stringContaining(`:changeSet/${f.w.writes[0]?.ChangeSetName}/`),
    changeSetName: f.w.writes[0]?.ChangeSetName,
    stackId: f.stackId,
    code: "APPLIER_CHANGE_SET_FAILED",
  });
  restore();
  expect(await f.send()).toEqual({ ok: false, code: "APPLIER_CHANGE_SET_FAILED" });
  expect(f.journal.has(f.accepted)).toBe(false);
  await sealedWithoutGrants(f);
  await f.refusedForGood();
});

it("keeps a failed CREATE it could not record, and deletes it on the next call", async () => {
  const f = await failedCreate();
  const restore = unwritable(f.failed);
  expect((await f.send()).ok).toBe(false);
  expect(f.sent()).toEqual(["CreateChangeSet"]);
  expect(f.w.changeSets()).toHaveLength(1);
  expect(f.journal.has(f.closure)).toBe(false);
  restore();
  expect(await f.send()).toEqual({ ok: false, code: "APPLIER_CHANGE_SET_FAILED" });
  await f.refusedForGood();
});

it("continues the one CREATE of an interrupted call, then closes its approval when that CREATE failed", async () => {
  const f = await failedCreate();
  const { describeChangeSet } = f.cloud;
  f.cloud.describeChangeSet = () =>
    Promise.reject(new AwsError("cloudformation", "DescribeChangeSet", "denied", 403, "AccessDenied", null));
  expect(await f.send()).toMatchObject({ ok: false });
  expect(f.sent()).toEqual(["CreateChangeSet"]);
  expect(f.w.changeSets()).toHaveLength(1);
  expect(f.journal.has(f.closure)).toBe(false);
  // Without the record of CloudFormation's reply, the saved request token still finds the proposal.
  expect(f.journal.delete(f.accepted)).toBe(true);
  f.cloud.describeChangeSet = describeChangeSet;
  expect(await f.send()).toEqual({ ok: false, code: "APPLIER_CHANGE_SET_FAILED" });
  await sealedWithoutGrants(f);
  await f.refusedForGood();
});
