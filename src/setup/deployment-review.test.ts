import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import { adoptFields } from "../console/stocked-releases.js";
import { AwsCallError, type AwsCaller } from "../install/aws-call.js";
import { bindAccountRole, intentAccountRole } from "../install/deployment-intent.js";
import {
  buildDeploymentReview,
  deploymentReviewKey,
  edgeCutover,
  loadDeploymentReview,
} from "../install/deployment-review.js";
import { startingStateSha256 } from "../install/deployment-state.js";
import { canonicalJson, canonTemplate, type Json, parseTemplateStrict } from "../release/canon.js";
import { releaseCommand } from "../release/command.js";
import type { VerifiedRelease } from "../release/verify.js";
import { recordingAws, verifiedWith } from "./__fixtures__/verified.js";
import {
  discoverRegionalDeployments,
  readEcsEndpointGroupId,
  readUpgradeStartingState,
  reviewMatchesBillingScope,
  reviewUpgradeDeployments,
  upgradeBillingScope,
} from "./deployment-review.js";

// The same nonces in every run. The first one of a test repeats one byte. A plan of several stacks needs different ones,
// because its order follows from them.
const random = vi.hoisted(() => ({ draws: 0 }));
vi.mock("node:crypto", async (load) => ({
  ...(await load<typeof import("node:crypto")>()),
  randomBytes: (size: number) => {
    const bytes = Buffer.alloc(size, 0xa7);
    bytes.writeUInt32BE((0xa7a7a7a7 + random.draws++) >>> 0);
    return bytes;
  },
}));
beforeEach(() => {
  random.draws = 0;
});

it("preserves the adoption bytes read by the pre-deployment console", () => {
  const legacy = readFileSync(
    new URL("./__fixtures__/legacy-release-adoption.json", import.meta.url),
    "utf8",
  ).trimEnd();
  const { trust, ...release } = JSON.parse(legacy);
  expect(adoptFields(release, trust)).toBe(canon(JSON.parse(legacy)));
});

const sha = (content: Uint8Array) => createHash("sha256").update(content).digest("hex");
const scope = { account: "111122223333", region: "us-east-1", installId: "abcd2345" };
const raw = Buffer.from(`
Parameters:
  InstallId: {Type: String}
  GateBootstrap: {Type: String}
  GateZipKey: {Type: String}
  GateZipVersion: {Type: String}
  GateZipSha256: {Type: String}
Resources:
  GateFunction: {Type: AWS::Lambda::Function}
`);
const name = "wardensec-gate.yaml";
const zip = "a".repeat(64);

const release = {
  release_sha256: "c".repeat(64),
  text: {
    release: "v1.2.3",
    seq: 23,
    files: [
      { name, bytes: raw.byteLength, sha256: sha(raw) },
      { name: "wardensec-gate.zip", sha256: zip },
    ],
  },
} as unknown as VerifiedRelease;

it.each([
  ["AccessDenied", "", "false", "member"],
  ["AccessDeniedException", "", "true", "management"],
  ["AccessDenied", "o-abcdefghij", "false", null],
  ["AccessDenied", "", "unknown", null],
  ["Timeout", "", "false", null],
])(
  "checks the installed billing role on %s with OrgId %s and ManagementAccount %s",
  async (code, org, flag, expected) => {
    const template = Buffer.from("Parameters:\n  ManagementAccount: {Type: String}\n");
    const aws = recordingAws({
      "organizations:DescribeOrganization": () => {
        throw new AwsCallError("organizations", "DescribeOrganization", String(code), 403);
      },
      "cloudformation:DescribeStacks": () => ({
        Stacks: [
          {
            StackName: "wardensec-hub",
            StackStatus: "UPDATE_COMPLETE",
            StackId: `arn:aws:cloudformation:${scope.region}:${scope.account}:stack/wardensec-hub/id`,
            Parameters: [
              { ParameterKey: "OrgId", ParameterValue: org },
              { ParameterKey: "ManagementAccount", ParameterValue: flag },
            ],
          },
        ],
      }),
    });
    const result = await upgradeBillingScope(aws, scope.account, {
      verified: {
        ...release,
        text: {
          ...release.text,
          files: [{ name: "wardensec-hub.yaml", bytes: template.length, sha256: sha(template) }],
        },
      },
      read: () => template,
    });
    if (expected) expect(result).toEqual({ value: expected });
    else expect(result).toHaveProperty("unread");
  },
);

describe("read-only release deployment review", () => {
  it("reviews a load balancer replacement as five chained updates while keeping ordinary updates single", async () => {
    const file = "wardensec-edge.yaml";
    const archive = "wardensec-signer.zip";
    const parameters = {
      InstallId: scope.installId,
      Release: "v1.2.2",
      EdgeGeneration: "8",
      EdgeTraffic: "active",
      EdgeDeletionProtection: "on",
      SignerSignedKey: "old",
      SignerCodeVersion: "existing",
      SignerCodeSha256: "prior",
    };
    const template = (Scheme: string) =>
      Buffer.from(
        JSON.stringify({
          Parameters: Object.fromEntries(Object.keys(parameters).map((k) => [k, { Type: "String" }])),
          Resources: {
            Alb: { Type: "AWS::ElasticLoadBalancingV2::LoadBalancer", Properties: { Name: "console", Scheme } },
            SignerFunction: { Type: "AWS::Lambda::Function" },
          },
        }),
      );
    const before = template("internet-facing");
    const current = {
      stack_id: `arn:aws:cloudformation:${scope.region}:${scope.account}:stack/wardensec-edge/id`,
      template_sha256: sha(canonTemplate(before)),
      parameters,
    };
    const prior = {
      ...release,
      text: {
        ...release.text,
        release: parameters.Release,
        files: [
          { name: file, bytes: before.length, sha256: sha(before) },
          { name: archive, bytes: 1, sha256: "e".repeat(64) },
        ],
        canon: [{ name: file, sha256: current.template_sha256 }],
      },
    };
    const review = (bytes: Buffer, available = true) =>
      reviewUpgradeDeployments({
        ...scope,
        release: {
          ...release,
          text: {
            ...release.text,
            files: [
              { name: file, bytes: bytes.length, sha256: sha(bytes) },
              { name: archive, bytes: 1, sha256: zip },
            ],
          },
        },
        template: () => bytes,
        installedEdgeTemplate: () => before,
        installedEdgeRelease: async () => (available ? prior : null),
        codeVersion: async () => null,
        signing: {
          [archive]: {
            v: 1,
            input_sha256: zip,
            profile_arn: `arn:aws:signer:${scope.region}:${scope.account}:/signing-profiles/WardenProfile`,
            profile_version: "abcdefghij",
            job_id: "00000000-0000-4000-8000-000000000001",
            signer_output: { key: "signed/wardensec-signer/job", version: "signed-version" },
            output: { key: `code/${zip}`, version: "incoming", sha256: zip },
          },
        },
        current: ({ target, region, account }) => {
          if (target.name !== "wardensec-edge")
            return Promise.resolve({ stack_id: null, name: target.name, region, account });
          return Promise.resolve(current);
        },
      });
    const next = template("internal");
    expect((await review(before))?.intents).toHaveLength(1);
    expect(await review(next, false)).toBeNull();
    const phases = edgeCutover((await review(next))?.intents ?? []);
    if (!phases) throw new Error("missing cutover");
    let state = { ...current, parameters: { ...parameters } as Readonly<Record<string, string>> };
    for (const [i, intent] of phases.entries()) {
      expect(intent.before_sha256).toBe(startingStateSha256(state));
      expect(intent.template_sha256).toBe(sha(i < 2 ? before : next));
      expect(intent.code.SignerFunction).toBe(i < 2 ? "e".repeat(64) : zip);
      expect(intent.parameters.EdgeGeneration).toBe(i < 2 ? "8" : "9");
      expect(intent.parameters.EdgeTraffic).toBe(i === 1 || i === 2 ? "pending" : "active");
      expect(intent.parameters.EdgeDeletionProtection).toBe(i === 4 ? "on" : "off");
      state = { ...state, template_sha256: sha(canonTemplate(i < 2 ? before : next)), parameters: intent.parameters };
    }
    expect(
      buildDeploymentReview(
        phases.map((p, i) => (i === 3 ? { ...p, parameters: { ...p.parameters, Release: "v1.2.1" } } : p)),
      ),
    ).toBeNull();
  });

  it.each(["eks", "ecs"])("binds the protected member archive and version for upgrade on %s", async (Hosting) => {
    const file = "wardensec-member-defend.yaml";
    const archive = "wardensec-fence-writer.zip";
    const bytes = readFileSync(new URL(`../../infra/cloudformation/${file}`, import.meta.url));
    const verified = {
      ...release,
      text: {
        ...release.text,
        files: [
          { name: file, bytes: bytes.length, sha256: sha(bytes) },
          { name: archive, bytes: 1, sha256: zip },
        ],
      },
    };
    const output = { key: `member-code/${"b".repeat(64)}`, version: "new+signed/version=1", sha256: "b".repeat(64) };
    const evidence = {
      v: 1 as const,
      input_sha256: zip,
      profile_arn: `arn:aws:signer:${scope.region}:${scope.account}:/signing-profiles/WardenProfile`,
      profile_version: "abcdefghij",
      job_id: "00000000-0000-4000-8000-000000000001",
      signer_output: { key: `signed/wardensec-fence-writer/${zip}/job-1`, version: "signed-version" },
      output,
    };
    const parameters = {
      InstallId: scope.installId,
      Hosting,
      HubAccountId: scope.account,
      HubRegion: scope.region,
      GlobalRegion: scope.region,
      DefendEnabled: "yes",
      DefendEip: "203.0.113.1",
      DefendStsVpce: "vpce-00000000000000001",
      DefendS3Vpce: "vpce-00000000000000002",
      ProtectedPrincipals: `arn:aws:iam::${scope.account}:role/BreakGlass`,
      Release: verified.text.release,
      ReleaseBucket: `wardensec-release-${scope.account}-${scope.installId}`,
      SignedCodeBucket: `wardensec-signed-${scope.account}-${scope.installId}`,
      SigningProfileVersionArn: `${evidence.profile_arn}/${evidence.profile_version}`,
    };
    const pins = {
      FenceWriterSignedKey: output.key,
      FenceWriterSignedVersion: output.version,
      FenceWriterCodeSha256: Buffer.from(output.sha256, "hex").toString("base64"),
    };
    const upgrade = (version: string) =>
      reviewUpgradeDeployments({
        ...scope,
        release: verified,
        template: (name) => (name === file ? bytes : null),
        signing: { [archive]: { ...evidence, output: { ...output, version } } },
        codeVersion: () => Promise.resolve(null),
        current: ({ target, region, account }) =>
          Promise.resolve(
            target.name === "wardensec-member-defend"
              ? {
                  stack_id: `arn:aws:cloudformation:${region}:${account}:stack/${target.name}/id`,
                  template_sha256: "c".repeat(64),
                  parameters: {
                    ...parameters,
                    Release: "v1.2.2",
                    FenceWriterSignedKey: `member-code/${"c".repeat(64)}`,
                    FenceWriterSignedVersion: "prior-version",
                  },
                }
              : { stack_id: null, name: target.name, region, account },
          ),
      });
    expect((await upgrade(output.version))?.intents).toMatchObject([
      { parameters: pins, code: { FenceWriterFunction: zip } },
    ]);
    for (const version of ["", "null", "x".repeat(1025)]) expect(await upgrade(version)).toBeNull();
  });
  it.each(["management", "member", "standalone", "unread"] as const)(
    "re-reads %s placement for the signed hub update",
    async (kind) => {
      const keys = ["NotaryCodeVersion", "ChecksCodeVersion", "AdvisoriesCodeVersion"];
      const template = Buffer.from(
        "Parameters:\n" +
          ["InstallId", "ManagementAccount", ...keys].map((k) => `  ${k}: {Type: String}`).join("\n") +
          "\n",
      );
      const files = [
        { name: "wardensec-hub.yaml", bytes: template.length, sha256: sha(template) },
        ...["notary", "checks", "advisories"].map((n) => ({ name: `wardensec-${n}.zip`, bytes: 1, sha256: zip })),
      ];
      const review = await reviewUpgradeDeployments({
        ...scope,
        release: { ...release, text: { ...release.text, files } },
        signing: {},
        template: () => template,
        hubPlacement: async () => ({ kind }),
        codeVersion: async () => "next-version",
        current: async ({ target, region, account }) =>
          target.name === "wardensec-hub"
            ? {
                stack_id: `arn:aws:cloudformation:${region}:${account}:stack/wardensec-hub/id`,
                template_sha256: "b".repeat(64),
                parameters: { InstallId: scope.installId, ManagementAccount: String(kind !== "management") },
              }
            : { stack_id: null, name: target.name, region, account },
      });
      if (kind === "unread") expect(review).toBeNull();
      else {
        expect(review?.intents[0]?.parameters.ManagementAccount).toBe(String(kind === "management"));
        if (!review) throw new Error("missing reviewed hub");
        expect(review.intents.every((i) => intentAccountRole(i) === kind && !Object.hasOwn(i, "account_role"))).toBe(
          true,
        );
        const other = kind === "member" ? "standalone" : "member";
        expect(buildDeploymentReview(review.intents.map((i) => bindAccountRole(i, other)))?.commitment).not.toBe(
          review.commitment,
        );
        const bytes = Buffer.from(canon(review.intents));
        if (kind === "standalone") {
          const previous = JSON.parse(
            readFileSync(new URL("./__fixtures__/signed-placement-review.json", import.meta.url), "utf8"),
          );
          expect(bytes.toString()).toBe(canon(previous.intents));
          expect(review.commitment).toBe(previous.commitment);
        }
        const currentReview = buildDeploymentReview(
          review.intents.map((i) => ({
            ...i,
            before_sha256: startingStateSha256({
              stack_id: `arn:aws:cloudformation:${scope.region}:${scope.account}:stack/wardensec-hub/id`,
              template_sha256: sha(canonTemplate(template)),
              parameters: { InstallId: scope.installId, ManagementAccount: String(kind !== "management") },
            }),
          })),
        );
        if (!currentReview) throw Error("missing live review");
        const key = deploymentReviewKey(currentReview, 1);
        const currentBytes = Buffer.from(canon(currentReview.intents));
        let liveBilling = String(kind !== "management");
        let fail = "";
        const aws: AwsCaller = {
          call: (svc, action, _params, schema) => {
            if (action === fail) throw new Error("denied");
            if (action === "DescribeStacks" && _params.StackName === "wardensec-defend")
              throw new AwsCallError("cloudformation", action, "ValidationError", 400, "Stack does not exist");
            if (action === "DescribeStacks")
              return Promise.resolve(
                schema.parse({
                  Stacks: [
                    {
                      StackId: `arn:aws:cloudformation:${scope.region}:${scope.account}:stack/wardensec-hub/id`,
                      StackName: "wardensec-hub",
                      StackStatus: "UPDATE_COMPLETE",
                      Parameters: [
                        { ParameterKey: "InstallId", ParameterValue: scope.installId },
                        { ParameterKey: "ManagementAccount", ParameterValue: liveBilling },
                      ],
                    },
                  ],
                }),
              );
            if (action === "GetTemplate") return Promise.resolve(schema.parse({ TemplateBody: template.toString() }));
            expect(svc).toBe("s3");
            const page =
              action === "ListObjectsV2"
                ? { Contents: [{ Key: key }], IsTruncated: false }
                : { ContentLength: currentBytes.length, Body: { transformToByteArray: async () => currentBytes } };
            return Promise.resolve(schema.parse(page));
          },
        };
        const at = { ...scope, bucket: "review-fixture", owner: scope.account };
        const check = () => reviewMatchesBillingScope(aws, at, release.release_sha256, kind);
        expect(await check()).toBe(true);
        liveBilling = String(kind === "management");
        expect(await check(), "stale starting state").toBe(false);
        for (fail of ["ListObjectsV2", "GetObject", "DescribeStacks", "GetTemplate"])
          expect(await check(), fail).toBeNull();
        fail = "";
        const original = Buffer.from(currentBytes);
        currentBytes[0] = 0;
        expect(await check()).toBeNull();
        original.copy(currentBytes);
        expect(
          await reviewMatchesBillingScope(aws, at, release.release_sha256, kind === "member" ? "standalone" : "member"),
        ).toBe(false);
      }
    },
  );

  it.each(["eks", "invalid"] as const)("checks the live Hosting value %s before signing", async (setting) => {
    const gate = parseTemplateStrict(readFileSync("infra/cloudformation/wardensec-gate.yaml")) as {
      Parameters: Record<string, Json>;
    };
    const spec = gate.Parameters.Hosting;
    if (!spec) throw new Error("missing gate parameter declaration");
    const existing = parseTemplateStrict(raw) as { Parameters: Record<string, Json>; Resources: Json };
    const bytes = Buffer.from(
      canonicalJson({
        ...existing,
        Parameters: { ...existing.Parameters, Hosting: spec },
      }),
    );
    const result = await reviewUpgradeDeployments({
      ...scope,
      release: {
        ...release,
        text: {
          ...release.text,
          files: [
            { name, bytes: bytes.length, sha256: sha(bytes) },
            { name: "wardensec-gate.zip", bytes: 1, sha256: zip },
          ],
        },
      },
      template: () => bytes,
      signing: {},
      codeVersion: async () => "next-zip-version",
      current: async ({ target, region, account }) =>
        target.name === "wardensec-gate"
          ? {
              stack_id: `arn:aws:cloudformation:${region}:${account}:stack/wardensec-gate/id`,
              template_sha256: "b".repeat(64),
              parameters: { InstallId: scope.installId, Hosting: setting },
            }
          : { stack_id: null, name: target.name, account, region },
    });
    expect(result?.intents[0]?.parameters.Hosting ?? null).toBe(setting === "eks" ? setting : null);
  });

  it.each([
    "legacy network",
    "current network",
    "existing pins",
    "missing subnet",
    "missing group",
    "wrong stack",
    "bad output",
    "foreign install",
    "eks",
  ] as const)("binds hub upgrade parameters to the reviewed network (%s)", async (scenario) => {
    const hub = "wardensec-hub";
    const runtime = "wardensec-ecs";
    const stackId = (stack: string) => `arn:aws:cloudformation:${scope.region}:${scope.account}:stack/${stack}/id`;
    const templates = new Map([
      [
        hub,
        Buffer.from(`Parameters:
  InstallId: {Type: String}
  Hosting: {Type: String}
  EcsChecksSubnetId: {Type: String, Default: ""}
  EcsEndpointSecurityGroupId: {Type: String, Default: ""}
  NotaryCodeVersion: {Type: String}
  ChecksCodeVersion: {Type: String}
  AdvisoriesCodeVersion: {Type: String}
`),
      ],
      [
        runtime,
        Buffer.from(`Parameters:
  InstallId: {Type: String}
  ImageDigest: {Type: String}
`),
      ],
    ]);
    const files = [
      ...Array.from(templates, ([name, bytes]) => ({ name: `${name}.yaml`, bytes: bytes.length, sha256: sha(bytes) })),
      ...["notary", "checks", "advisories"].map((n) => ({ name: `wardensec-${n}.zip`, bytes: 1, sha256: zip })),
    ];
    const subnet = "subnet-0123456789abcdef2";
    const group = "sg-0123456789abcdef3";
    const before: Record<string, string> = { InstallId: scope.installId, Hosting: scenario === "eks" ? "eks" : "ecs" };
    if (scenario === "existing pins")
      Object.assign(before, { EcsChecksSubnetId: "subnet-11111111", EcsEndpointSecurityGroupId: "sg-22222222" });
    const aws = recordingAws({
      "cloudformation:DescribeStackResources": () => ({
        StackResources:
          scenario === "missing group"
            ? []
            : [
                {
                  StackId: stackId(scenario === "wrong stack" ? hub : runtime),
                  LogicalResourceId: "EndpointsGroup",
                  ResourceType: "AWS::EC2::SecurityGroup",
                  ResourceStatus: "CREATE_COMPLETE",
                  PhysicalResourceId: group,
                },
              ],
      }),
    });
    const review = await reviewUpgradeDeployments({
      ...scope,
      release: {
        ...release,
        text: { ...release.text, image: { ...release.text.image, index: `sha256:${zip}` }, files },
      },
      signing: {},
      template: (file) => templates.get(file.replace(".yaml", "")) ?? null,
      codeVersion: () => Promise.resolve("next-version"),
      ecsEndpointGroupId: (id) => readEcsEndpointGroupId(aws, id),
      current: ({ target, account, region }, observe) => {
        if (target.name === hub)
          return Promise.resolve({ stack_id: stackId(hub), template_sha256: zip, parameters: before });
        if (target.name !== runtime || scenario === "eks")
          return Promise.resolve({ stack_id: null, name: target.name, account, region });
        const outputs = scenario === "missing subnet" ? [] : [{ OutputKey: "ProxySubnetId", OutputValue: subnet }];
        if (scenario === "current network" || scenario === "bad output")
          outputs.push({ OutputKey: "EndpointSecurityGroupId", OutputValue: scenario === "bad output" ? "" : group });
        const runtimeTemplate = templates.get(runtime);
        if (!runtimeTemplate) throw new Error("Missing runtime template");
        observe?.(outputs, runtimeTemplate);
        return Promise.resolve({
          stack_id: stackId(runtime),
          template_sha256: zip,
          parameters: { InstallId: scenario === "foreign install" ? "dcba2345" : scope.installId },
        });
      },
    });
    if (["missing subnet", "missing group", "wrong stack", "bad output", "foreign install"].includes(scenario)) {
      expect(review).toBeNull();
      if (scenario === "bad output") expect(aws.calls).toEqual([]);
      return;
    }
    const intent = review?.intents.find((i) => i.target.name === hub);
    expect(intent?.parameters).toMatchObject({
      EcsChecksSubnetId: scenario === "eks" ? "" : (before.EcsChecksSubnetId ?? subnet),
      EcsEndpointSecurityGroupId: scenario === "eks" ? "" : (before.EcsEndpointSecurityGroupId ?? group),
    });
    expect(intent?.before_sha256).toBe(
      startingStateSha256({ stack_id: stackId(hub), template_sha256: zip, parameters: before }),
    );
    expect(aws.calls.map((c) => c.input)).toEqual(
      scenario === "legacy network" ? [{ StackName: stackId(runtime), LogicalResourceId: "EndpointsGroup" }] : [],
    );
  });

  it.each([
    ["new parameter", undefined, "DefendS3Vpce", "vpce-12345678", "vpce-12345678"],
    ["empty parameter", "", "S3Endpoint", "vpce-12345678", "vpce-12345678"],
    ["existing pin", "vpce-87654321", "DefendS3Vpce", "vpce-12345678", "vpce-87654321"],
    ["no live output", undefined, "Other", "vpce-12345678", ""],
    ["older template", undefined, "DefendS3Vpce", "vpce-12345678", undefined],
    ["malformed endpoint", "", "DefendS3Vpce", "*", null],
  ] as const)(
    "reviews the member's Defend S3 endpoint from the live stack (%s)",
    async (scenario, pin, output, endpoint, expected) => {
      const defend = "wardensec-defend";
      const member = "wardensec-member-defend";
      const templates = new Map([
        [
          defend,
          Buffer.from(`Parameters:
  InstallId: {Type: String}
  DeploymentStage: {Type: String}
  VerifierSignedKey: {Type: String}
  VerifierSignedVersion: {Type: String}
  VerifierCodeSha256: {Type: String}
Resources:
  VerifierFunction: {Type: AWS::Lambda::Function}
`),
        ],
        [
          member,
          Buffer.from(`Parameters:
  InstallId: {Type: String}
  FenceWriterSignedKey: {Type: String}
  FenceWriterSignedVersion: {Type: String}
  FenceWriterCodeSha256: {Type: String}
${scenario === "older template" ? "" : '  DefendS3Vpce: {Type: String, Default: ""}'}
Resources:
  FenceWriterFunction: {Type: AWS::Lambda::Function}
`),
        ],
      ]);
      const stackId = (name: string) => `arn:aws:cloudformation:${scope.region}:${scope.account}:stack/${name}/id`;
      const aws = recordingAws({
        "cloudformation:DescribeStacks": ({ StackName }) => ({
          Stacks: [
            {
              StackId: stackId(String(StackName)),
              StackName,
              StackStatus: "UPDATE_COMPLETE",
              Parameters: [
                { ParameterKey: "InstallId", ParameterValue: scope.installId },
                ...(StackName === defend ? [{ ParameterKey: "DeploymentStage", ParameterValue: "active" }] : []),
                ...(StackName === member && pin !== undefined
                  ? [{ ParameterKey: "DefendS3Vpce", ParameterValue: pin }]
                  : []),
              ],
              Outputs: StackName === defend ? [{ OutputKey: output, OutputValue: endpoint }] : [],
            },
          ],
        }),
        "cloudformation:GetTemplate": () => ({ TemplateBody: "Resources: {}" }),
      });
      const writer = "wardensec-fence-writer.zip";
      const verifier = "wardensec-verifier.zip";
      const files = [
        ...Array.from(templates, ([name, bytes]) => ({
          name: `${name}.yaml`,
          bytes: bytes.length,
          sha256: sha(bytes),
        })),
        { name: writer, bytes: 1, sha256: zip },
        { name: verifier, bytes: 1, sha256: zip },
      ];
      const signed = "d".repeat(64);
      const evidence = (archive: string, prefix: string) => ({
        v: 1 as const,
        input_sha256: zip,
        profile_arn: `arn:aws:signer:${scope.region}:${scope.account}:/signing-profiles/test`,
        profile_version: "1234567890",
        job_id: "11111111-2222-4333-8444-555555555555",
        signer_output: { key: `signed/${archive.slice(0, -4)}/${zip}/${archive}`, version: "original" },
        output: { key: `${prefix}/${signed}`, version: "stored", sha256: signed },
      });
      const review = await reviewUpgradeDeployments({
        ...scope,
        release: { ...release, text: { ...release.text, files } },
        template: (file) => templates.get(file.replace(".yaml", "")) ?? null,
        signing: { [writer]: evidence(writer, "member-code"), [verifier]: evidence(verifier, "code") },
        codeVersion: async () => null,
        current: async (at, observe) =>
          templates.has(at.target.name)
            ? readUpgradeStartingState(aws, at, observe)
            : { stack_id: null, name: at.target.name, account: at.account, region: at.region },
      });
      if (expected === null) return expect(review).toBeNull();
      const intent = review?.intents.find((i) => i.target.name === member);
      expect(intent).toBeDefined();
      expect(intent?.parameters.DefendS3Vpce).toBe(expected);
      expect(review?.intents.find((i) => i.target.name === defend)?.before_sha256).toBe(
        startingStateSha256({
          stack_id: stackId(defend),
          template_sha256: sha(canonTemplate(Buffer.from("Resources: {}"))),
          parameters: { InstallId: scope.installId, DeploymentStage: "active" },
        }),
      );
    },
  );

  it.each(["ecs", "eks"])(
    "leaves only verified preparation out of a %s adoption and invalidates stale reviews",
    async (hosting) => {
      const parameters = (...names: string[]) =>
        Buffer.from("Parameters:\n" + names.map((key) => `  ${key}: {Type: String}`).join("\n") + "\nResources: {}\n");
      const files = new Map([
        ["wardensec-gate.yaml", raw],
        [
          "wardensec-hub.yaml",
          parameters(
            "InstallId",
            "DefendEnabled",
            "Hosting",
            "Release",
            "NotaryCodeVersion",
            "ChecksCodeVersion",
            "AdvisoriesCodeVersion",
          ),
        ],
        ["wardensec-cluster.yaml", parameters("InstallId", "DefendEnabled", "Release")],
        [
          "wardensec-defend.yaml",
          parameters(
            "InstallId",
            "DeploymentStage",
            "Release",
            "VerifierSignedKey",
            "VerifierSignedVersion",
            "VerifierCodeSha256",
          ),
        ],
      ]);
      const verified = verifiedWith(Object.fromEntries([...files].map(([name, bytes]) => [name, { bytes }])));
      const verifier = "wardensec-verifier.zip";
      const digest = verified.manifest.files[verifier]?.sha256;
      if (!digest) throw Error("missing verifier fixture");
      const record = {
        v: 1 as const,
        input_sha256: digest,
        profile_arn: "test",
        profile_version: "1234567890",
        job_id: "11111111-2222-4333-8444-555555555555",
        signer_output: { key: "signed/test", version: "signed" },
        output: { key: `code/${zip}`, version: "protected-version", sha256: zip },
      };
      const defend = "wardensec-defend";
      const hub = "wardensec-hub";
      const cluster = "wardensec-cluster";
      const installed = { InstallId: scope.installId, Release: "v1.2.2" };
      const live: Record<string, Record<string, string>> = {
        [hub]: { ...installed, Hosting: hosting, DefendEnabled: "no" },
        [defend]: { ...installed, DeploymentStage: "prepare" },
        "wardensec-gate": { ...installed, GateBootstrap: "no" },
      };
      if (hosting === "eks") live[cluster] = { ...installed, DefendEnabled: "no" };
      let duplicate = false;
      let activeOutput = false;
      let denied = false;
      let stored = Buffer.alloc(0);
      let key = "";
      const aws = recordingAws({
        "cloudformation:DescribeStacks": ({ StackName }) => {
          const name = String(StackName);
          const params = live[name];
          if (!params)
            throw new AwsCallError("cloudformation", "DescribeStacks", "ValidationError", 400, "Stack does not exist");
          if (name === defend && denied)
            throw new AwsCallError("cloudformation", "DescribeStacks", "AccessDenied", 403);
          const entries = Object.entries(params).map(([ParameterKey, ParameterValue]) => ({
            ParameterKey,
            ParameterValue,
          }));
          if (name === defend && duplicate) entries.push({ ParameterKey: "DeploymentStage", ParameterValue: "active" });
          return {
            Stacks: [
              {
                StackId: `arn:aws:cloudformation:${scope.region}:${scope.account}:stack/${name}/id`,
                StackName: name,
                StackStatus: "UPDATE_COMPLETE",
                Parameters: entries,
                Outputs:
                  name === defend && activeOutput ? [{ OutputKey: "VerifierAliasArn", OutputValue: "active" }] : [],
              },
            ],
          };
        },
        "cloudformation:GetTemplate": () => ({ TemplateBody: "Resources: {}" }),
        "s3:ListObjectsV2": () => ({ Contents: [{ Key: key }], IsTruncated: false }),
        "s3:GetObject": () => ({
          ContentLength: stored.length,
          Body: { transformToByteArray: () => Promise.resolve(stored) },
        }),
      });
      const review = (activeMembers = false) =>
        reviewUpgradeDeployments({
          ...scope,
          activeMembers,
          release: verified,
          template: (file) => files.get(file) ?? null,
          current: (target, observe) => readUpgradeStartingState(aws, target, observe),
          signing: { [verifier]: record },
          codeVersion: () => Promise.resolve("upgraded-version"),
        });
      const prepared = await review();
      if (!prepared) throw Error("missing upgrade review");
      expect(prepared.intents.map((i) => i.target.name).sort()).toEqual(
        [hub, "wardensec-gate", ...(hosting === "eks" ? [cluster] : [])].sort(),
      );
      for (const intent of prepared.intents.filter((i) => [hub, cluster].includes(i.target.name)))
        expect(intent.parameters).toMatchObject({ DefendEnabled: "no", Release: verified.text.release });
      stored = Buffer.from(canon(prepared.intents));
      key = deploymentReviewKey(prepared, 1);
      const cached = () =>
        reviewMatchesBillingScope(
          aws,
          { ...scope, bucket: "test", owner: scope.account },
          verified.release_sha256,
          undefined,
        );
      expect(await cached()).toBe(true);
      for (const name of [hub, ...(hosting === "eks" ? [cluster] : [])]) {
        const liveStack = live[name];
        if (!liveStack) throw Error("missing stack");
        liveStack.DefendEnabled = "yes";
        expect(await review()).toBeNull();
        liveStack.DefendEnabled = "no";
      }
      expect(await review(true)).toBeNull();
      live["wardensec-member-defend"] = installed;
      expect(await review()).toBeNull();
      expect(await cached()).toBe(false);
      delete live["wardensec-member-defend"];
      denied = true;
      await expect(review()).rejects.toThrow("AccessDenied");
      expect(await cached()).toBeNull();
      denied = false;
      activeOutput = true;
      expect(await review()).toBeNull();
      activeOutput = false;
      duplicate = true;
      expect(await review()).toBeNull();
      duplicate = false;
      for (const p of [
        installed,
        { ...installed, DeploymentStage: "other" },
        { ...installed, DeploymentStage: "prepare", VerifierSignedKey: "unexpected" },
      ]) {
        live[defend] = p;
        expect(await review()).toBeNull();
        expect(await cached()).toBeNull();
      }
      live[defend] = { ...installed, DeploymentStage: "active" };
      expect(await cached()).toBe(false);
      const active = await review(true);
      const activeIntent = active?.intents.find((i) => i.target.name === defend);
      expect(activeIntent?.parameters).toMatchObject({
        DeploymentStage: "active",
        VerifierSignedKey: record.output.key,
        VerifierSignedVersion: record.output.version,
      });
      if (!active) throw Error("missing active review");
      key = deploymentReviewKey(active, 2);
      stored = Buffer.from(canon(active.intents));
      expect(await cached()).toBe(true);
      const previous = { ...installed, DeploymentStage: "prepare" };
      live[defend] = previous;
      const old = buildDeploymentReview(
        active.intents.map((i) =>
          i.target.name === defend
            ? {
                ...i,
                parameters: { ...i.parameters, DeploymentStage: "prepare" },
                before_sha256: startingStateSha256({
                  stack_id: `arn:aws:cloudformation:${scope.region}:${scope.account}:stack/${defend}/id`,
                  parameters: previous,
                  template_sha256: sha(canonTemplate(Buffer.from("Resources: {}"))),
                }),
              }
            : i,
        ),
      );
      if (!old) throw Error("missing old review");
      key = deploymentReviewKey(old, 3);
      stored = Buffer.from(canon(old.intents));
      expect(await cached()).toBe(false);
    },
  );

  it("commits the exact starting state, pinned code and complete parameters before signing", async () => {
    const review = await reviewUpgradeDeployments({
      ...scope,
      release,
      template: () => raw,
      signing: {},
      codeVersion: () => Promise.resolve("next-zip-version"),
      current: ({ target, region, account }) =>
        Promise.resolve(
          target.name === "wardensec-gate"
            ? {
                stack_id: `arn:aws:cloudformation:${region}:${account}:stack/wardensec-gate/id`,
                template_sha256: "b".repeat(64),
                parameters: {
                  InstallId: scope.installId,
                  GateBootstrap: "yes",
                  GateZipKey: "stock",
                  GateZipVersion: "old",
                  GateZipSha256: "d".repeat(64),
                },
              }
            : { stack_id: null, name: target.name, account, region },
        ),
    });
    if (!review) throw new Error("deployment review unavailable");
    expect(review.intents).toMatchObject([
      {
        target: { kind: "stack", name: "wardensec-gate" },
        template_sha256: sha(raw),
        parameters: { GateBootstrap: "no", GateZipVersion: "next-zip-version", GateZipSha256: zip },
        code: { GateFunction: zip },
      },
    ]);
    const key = deploymentReviewKey(review, 1);
    const source = {
      list: () => Promise.resolve([key]),
      get: () => Promise.resolve(Buffer.from(canon(review.intents))),
    };
    await expect(loadDeploymentReview(source, release.release_sha256, review.commitment)).resolves.toEqual(review);
    const altered = review.intents.map((intent) => ({
      ...intent,
      parameters: { ...intent.parameters, InstallId: "wrong" },
    }));
    const tampered = { ...source, get: () => Promise.resolve(Buffer.from(canon(altered))) };
    await expect(loadDeploymentReview(tampered, release.release_sha256, review.commitment)).resolves.toBeNull();
    const repairKey = deploymentReviewKey(review, 2, true);
    await expect(
      loadDeploymentReview(
        { ...source, list: () => Promise.resolve([key, repairKey]) },
        release.release_sha256,
        review.commitment,
      ),
    ).resolves.toEqual({ ...review, repair: true });
    await expect(
      loadDeploymentReview(
        { ...tampered, list: () => Promise.resolve([repairKey]) },
        release.release_sha256,
        review.commitment,
      ),
    ).resolves.toBeNull();
  });
});

it("reads every page and adds only this install's exact regional audit and Defend cluster stacks", async () => {
  const region = "us-west-2";
  const audit = "wardensec-member-audit-us-west-2";
  const cluster = "wardensec-defend-cluster-prod";
  const anotherInstall = "wardensec-defend-cluster-other";
  const calls: unknown[] = [];
  const aws: AwsCaller = {
    call(service, action, input, schema, options) {
      calls.push([service, action, input, options?.region]);
      const page =
        input.NextToken === undefined
          ? {
              StackSummaries: [
                { StackName: audit, StackStatus: "UPDATE_COMPLETE" },
                { StackName: "wardensec-member-audit-us-west-1", StackStatus: "CREATE_COMPLETE" },
                { StackName: "wardensec-defend-cluster-deleted", StackStatus: "DELETE_COMPLETE" },
              ],
              NextToken: "next",
            }
          : {
              StackSummaries: [
                { StackName: cluster, StackStatus: "CREATE_COMPLETE" },
                { StackName: anotherInstall, StackStatus: "CREATE_COMPLETE" },
                { StackName: "wardensec-applier", StackStatus: "CREATE_COMPLETE" },
              ],
            };
      return Promise.resolve(schema.parse(page));
    },
  };
  const regional = await discoverRegionalDeployments(aws, scope.account, scope.region, [region]);
  expect(calls).toEqual([
    ["cloudformation", "ListStacks", {}, region],
    ["cloudformation", "ListStacks", { NextToken: "next" }, region],
  ]);
  expect(regional.map(({ target }) => target.name)).toEqual([audit, cluster, anotherInstall]);
  const template = Buffer.from("Parameters:\n  InstallId: {Type: String}\n");
  const files = ["wardensec-member.yaml", "wardensec-defend-cluster.yaml"].map((name) => ({
    name,
    bytes: template.length,
    sha256: sha(template),
  }));
  const review = await reviewUpgradeDeployments({
    ...scope,
    regional,
    release: { ...release, text: { ...release.text, files } },
    template: () => template,
    signing: {},
    codeVersion: () => Promise.resolve(null),
    current: (row) =>
      Promise.resolve(
        row.region !== region
          ? { stack_id: null, account: scope.account, region: row.region, name: row.target.name }
          : {
              stack_id: `arn:aws:cloudformation:${region}:${scope.account}:stack/${row.target.name}/id`,
              template_sha256: "b".repeat(64),
              parameters: { InstallId: row.target.name === anotherInstall ? "dcba5432" : scope.installId },
            },
      ),
  });
  expect(review?.intents.map(({ target }) => target.name).sort()).toEqual([cluster, audit]);
});

it.each(["ready", "wrong account", "missing"] as const)(
  "pins log encryption to the installation key (%s)",
  async (result) => {
    const template = Buffer.from(raw.toString().replace("Parameters:", "Parameters:\n  LogsKeyArn: {Type: String}"));
    const key = `arn:aws:kms:${scope.region}:${scope.account}:key/00000000-0000-4000-8000-000000000006`;
    const reason = vi.fn();
    const review = await reviewUpgradeDeployments({
      ...scope,
      release: {
        ...release,
        text: {
          ...release.text,
          files: [
            { name, bytes: template.byteLength, sha256: sha(template) },
            { name: "wardensec-gate.zip", bytes: 1, sha256: zip },
            { name: "authority-kernel.js", bytes: 1, sha256: zip },
          ],
        },
      },
      template: (file) => (file === name ? template : null),
      signing: {},
      codeVersion: async () => "next-version",
      logSettings: async () =>
        result === "missing"
          ? undefined
          : {
              key: result === "ready" ? key : key.replace(scope.account, "111111111111"),
              auditor: "",
            },
      refuse: reason,
      current: async ({ target, account, region }) =>
        target.name === "wardensec-gate"
          ? {
              stack_id: `arn:aws:cloudformation:${region}:${account}:stack/${target.name}/00000000-0000-4000-8000-000000000001`,
              template_sha256: "f".repeat(64),
              parameters: {
                InstallId: scope.installId,
                Hosting: "ecs",
                AuthorityBucket: "wardensec-authority-demo",
                ClaimTicketOn: "no",
                GateBootstrap: "no",
                GateZipKey: "stock",
                GateZipVersion: "prior-version",
                GateZipSha256: "c".repeat(64),
              },
            }
          : { stack_id: null, name: target.name, account, region },
    });
    if (result === "ready") {
      expect(review?.intents[0]?.parameters.LogsKeyArn).toBe(key);
      expect(reason).not.toHaveBeenCalled();
    } else {
      expect(review).toBeNull();
      expect(reason).toHaveBeenCalledWith(
        expect.stringContaining(releaseCommand("base-update", undefined, [], release.text.release)),
      );
    }
  },
);
