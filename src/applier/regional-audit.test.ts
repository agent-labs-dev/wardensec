import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { StackDoesNotExist } from "../awslite/query.js";
import type { Stack } from "../awslite/svc/cloudformation.js";
import { DEPLOY_ROLE_NAME } from "../install/deploy-window.js";
import {
  memberAuditName,
  REGIONAL_AUDIT_TEMPLATE,
  regionalAuditChangesMatch,
  WATCH_RULES,
} from "../install/regional-audit.js";
import { canonTemplate } from "../release/canon.js";
import { ACCOUNT, INSTANCE, keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import {
  approvedRegionalAuditConfig,
  inspectRegionalAuditTarget,
  regionalAuditIntent,
  regionalAuditRulesState,
} from "./regional-audit.js";
import { applyVerifiedStack, type StackArtifact, type StackWriter } from "./stack.js";

const HOME = "us-east-1";
const RELEASE = "a".repeat(64);
const DEPLOY_ROLE = `arn:aws:iam::${ACCOUNT}:role/${DEPLOY_ROLE_NAME}`;
const TEMPLATE_BYTES = Buffer.from(
  JSON.stringify({
    AWSTemplateFormatVersion: "2010-09-09",
    Parameters: {
      InstallId: { Type: "String" },
      HubAccountId: { Type: "String" },
      HubRegion: { Type: "String" },
      GlobalRegion: { Type: "String" },
      HubClusterName: { Type: "String" },
      TrailLogGroupName: { Type: "String" },
      StateBucketName: { Type: "String" },
      VpceIds: { Type: "CommaDelimitedList" },
      NatEgressCidrs: { Type: "CommaDelimitedList" },
      ReconEnabled: { Type: "String" },
      RegionalAuditOnly: { Type: "String" },
    },
    Resources: {
      TrailForwarder: { Type: "AWS::Events::Rule", Properties: {} },
      TrailForwarderEcr: { Type: "AWS::Events::Rule", Properties: {} },
      TrailIntegrity: { Type: "AWS::Events::Rule", Properties: {} },
    },
  }),
);
const FILE_SHA = createHash("sha256").update(TEMPLATE_BYTES).digest("hex");
const CANON_SHA = createHash("sha256").update(canonTemplate(TEMPLATE_BYTES)).digest("hex");
const approvedParams: Readonly<Record<string, string>> = {
  InstallId: INSTANCE,
  HubAccountId: ACCOUNT,
  HubRegion: HOME,
  GlobalRegion: "us-east-1",
  HubClusterName: "",
  TrailLogGroupName: "/wardensec/trail",
  StateBucketName: `wardensec-state-${ACCOUNT}-${INSTANCE}`,
  VpceIds: "",
  NatEgressCidrs: "",
  ReconEnabled: "no",
  RegionalAuditOnly: "yes",
};
const ARTIFACT: StackArtifact = {
  file: { name: REGIONAL_AUDIT_TEMPLATE, sha256: FILE_SHA, bytes: TEMPLATE_BYTES.length },
  canon: { name: REGIONAL_AUDIT_TEMPLATE, sha256: CANON_SHA },
  bytes: TEMPLATE_BYTES,
  version: "v-pinned-1",
};

const sha256 = (value: string) => createHash("sha256").update(value, "utf8").digest("hex");

function signedHubLedger(regions: string, optOut = "") {
  const ledger = new Ledger();
  const key = newKey(keeperId(1));
  ledger.genesis([key], undefined, {}, [
    { stack: "hub", name: "RegionalAuditRegions", value_sha256: sha256(regions), shown: regions },
    { stack: "hub", name: "RegionalAuditOptOut", value_sha256: sha256(optOut), shown: optOut },
    { stack: "hub", name: "TrailLogGroupName", value_sha256: sha256("/wardensec/trail"), shown: "/wardensec/trail" },
  ]);
  const at = ledger.t + 60_000;
  return { input: ledger.input(), now: { early: at, late: at } };
}

function liveHubStack(regions: string, optOut = ""): Stack {
  return {
    stackId: `arn:aws:cloudformation:${HOME}:${ACCOUNT}:stack/wardensec-hub/00000000-0000-0000-0000-000000000001`,
    stackName: "wardensec-hub",
    stackStatus: "UPDATE_COMPLETE",
    roleArn: DEPLOY_ROLE,
    parameters: [
      { key: "InstallId", value: INSTANCE },
      { key: "RegionalAuditRegions", value: regions },
      { key: "RegionalAuditOptOut", value: optOut },
      { key: "TrailLogGroupName", value: "/wardensec/trail" },
    ],
    outputs: [{ key: "StateBucketName", value: `wardensec-state-${ACCOUNT}-${INSTANCE}`, exportName: null }],
    tags: [{ key: "wardensec:install", value: INSTANCE }],
    creationTime: new Date("2026-10-05T12:00:00Z"),
    lastUpdatedTime: new Date("2026-10-05T12:05:00Z"),
    changeSetId: null,
    enableTerminationProtection: false,
    driftStatus: null,
    capabilities: [],
  };
}

function targetStack(region: string, status: string, installTag = INSTANCE, roleArn = DEPLOY_ROLE): Stack {
  const name = memberAuditName(region) as string;
  return {
    stackId: `arn:aws:cloudformation:${region}:${ACCOUNT}:stack/${name}/11111111-1111-1111-1111-111111111111`,
    stackName: name,
    stackStatus: status,
    roleArn,
    parameters: [],
    outputs: [],
    tags: [{ key: "wardensec:install", value: installTag }],
    creationTime: new Date("2026-10-05T12:00:00Z"),
    lastUpdatedTime: null,
    changeSetId: null,
    enableTerminationProtection: false,
    driftStatus: null,
    capabilities: [],
  };
}

describe("post-genesis regional forwarding applier path", () => {
  it("authorizes an approved missing Region from signed install parameters and creates only the 3 forwarding rules", async () => {
    const ledger = signedHubLedger("eu-west-1,us-west-2");
    const hubCfn = {
      describeStacks: vi.fn().mockResolvedValue({ items: [liveHubStack("eu-west-1,us-west-2")], next: null }),
    };
    const approved = await approvedRegionalAuditConfig(async () => ledger, hubCfn, {
      account: ACCOUNT,
      homeRegion: HOME,
      installId: INSTANCE,
      targetRegion: "eu-west-1",
    });

    expect(approved).not.toBeNull();
    expect(approved?.releaseSha256).toBe(RELEASE);
    expect(approved?.parameters.RegionalAuditOnly).toBe("yes");
    expect(approved?.parameters.InstallId).toBe(INSTANCE);

    const intent = regionalAuditIntent(
      { account: ACCOUNT, targetRegion: "eu-west-1", installId: INSTANCE, releaseSha256: RELEASE },
      approved?.parameters ?? {},
      ARTIFACT,
    );
    expect(intent).not.toBeNull();
    expect(intent?.target).toEqual({ kind: "stack", name: "wardensec-member-audit-eu-west-1" });

    const created: {
      ChangeSetType: string;
      Description: string;
      Capabilities: readonly string[];
      Tags?: readonly { Key: string; Value: string }[];
      Parameters: readonly { ParameterKey: string; ParameterValue: string }[];
    }[] = [];
    const executed: string[] = [];
    const writer: StackWriter = {
      artifactRegion: HOME,
      clock: { now: () => 0, sleep: async () => undefined },
      stillApproved: async () => true,
      execute: (arn) => {
        executed.push(arn);
        return Promise.resolve();
      },
      cfn: {
        describeStack: async () => "absent",
        continueUpdateRollback: async () => undefined,
        createChangeSet: (input) => {
          created.push({
            ChangeSetType: input.ChangeSetType,
            Description: input.Description,
            Capabilities: input.Capabilities,
            Tags: input.Tags,
            Parameters: input.Parameters,
          });
          return Promise.resolve({
            arn: `arn:aws:cloudformation:eu-west-1:${ACCOUNT}:changeSet/${input.ChangeSetName}/22222222-2222-2222-2222-222222222222`,
            stackId: `arn:aws:cloudformation:eu-west-1:${ACCOUNT}:stack/wardensec-member-audit-eu-west-1/11111111-1111-1111-1111-111111111111`,
          });
        },
        describeChangeSet: (arn) => {
          const sent = created.at(-1);
          return Promise.resolve({
            status: "CREATE_COMPLETE",
            statusReason: null,
            next: null,
            changes: Object.keys(WATCH_RULES).map((id) => ({
              action: "Add",
              logicalId: id,
              resourceType: "AWS::Events::Rule",
              replacement: "False",
            })),
            held: {
              changeSetId: arn,
              changeSetName: arn.split("/")[1] ?? "",
              stackName: "wardensec-member-audit-eu-west-1",
              stackId: `arn:aws:cloudformation:eu-west-1:${ACCOUNT}:stack/wardensec-member-audit-eu-west-1/11111111-1111-1111-1111-111111111111`,
              description: sent?.Description ?? "",
              capabilities: sent?.Capabilities ?? ["CAPABILITY_NAMED_IAM"],
              notificationArns: [],
              ...(sent?.Tags === undefined ? {} : { tags: sent.Tags }),
              includeNestedStacks: false,
              parameters: sent?.Parameters ?? [],
            },
          });
        },
        getStackTemplate: async () => "",
        getTemplate: async () => TEMPLATE_BYTES.toString("utf8"),
        executionOf: async () => "AVAILABLE",
        deleteChangeSet: async () => undefined,
      },
    };

    if (intent === null) throw new Error("expected regional audit intent");
    const result = await applyVerifiedStack(writer, intent, ARTIFACT, [], (rows) => regionalAuditChangesMatch(rows));
    expect(result).toBe("applied");
    expect(created).toHaveLength(1);
    expect(created[0]?.ChangeSetType).toBe("CREATE");
    expect(created[0]?.Tags).toEqual([
      { Key: "wardensec:install", Value: INSTANCE },
      { Key: "wardensec:release", Value: RELEASE },
    ]);
    expect(executed).toHaveLength(1);
  });

  it("refuses Regions outside signed RegionalAuditRegions, opted-out Regions, home Region, and pre-genesis ledgers", async () => {
    const ledger = signedHubLedger("eu-west-1,us-west-2", "us-west-2");
    const hubCfn = {
      describeStacks: vi
        .fn()
        .mockResolvedValue({ items: [liveHubStack("eu-west-1,us-west-2", "us-west-2")], next: null }),
    };

    // Opted-out Region is refused.
    expect(
      await approvedRegionalAuditConfig(async () => ledger, hubCfn, {
        account: ACCOUNT,
        homeRegion: HOME,
        installId: INSTANCE,
        targetRegion: "us-west-2",
      }),
    ).toBeNull();

    // Unlisted Region is refused even if live hub is tampered to include it.
    const tamperedHub = {
      describeStacks: vi.fn().mockResolvedValue({ items: [liveHubStack("eu-west-1,ap-south-1")], next: null }),
    };
    expect(
      await approvedRegionalAuditConfig(async () => ledger, tamperedHub, {
        account: ACCOUNT,
        homeRegion: HOME,
        installId: INSTANCE,
        targetRegion: "ap-south-1",
      }),
    ).toBeNull();

    // Home Region is refused.
    expect(
      await approvedRegionalAuditConfig(async () => ledger, hubCfn, {
        account: ACCOUNT,
        homeRegion: HOME,
        installId: INSTANCE,
        targetRegion: HOME,
      }),
    ).toBeNull();

    // Pre-genesis (empty) ledger is refused.
    const emptyLedger = new Ledger();
    expect(
      await approvedRegionalAuditConfig(
        async () => ({ input: emptyLedger.input(), now: { early: emptyLedger.t, late: emptyLedger.t } }),
        hubCfn,
        {
          account: ACCOUNT,
          homeRegion: HOME,
          installId: INSTANCE,
          targetRegion: "eu-west-1",
        },
      ),
    ).toBeNull();
  });

  it("classifies absent, owned REVIEW_IN_PROGRESS, complete, and foreign stacks accurately", async () => {
    const scope = { account: ACCOUNT, targetRegion: "eu-west-1", installId: INSTANCE };

    const expected = { parameters: approvedParams, templateCanonSha256: CANON_SHA };

    // Absent
    expect(
      await inspectRegionalAuditTarget(
        {
          describeStacks: vi
            .fn()
            .mockRejectedValue(
              new StackDoesNotExist("cloudformation", "DescribeStacks", "client", 400, "ValidationError", "missing"),
            ),
        },
        scope,
        expected,
      ),
    ).toEqual({ kind: "absent" });

    // Owned REVIEW_IN_PROGRESS shell -> allowed to finish
    expect(
      await inspectRegionalAuditTarget(
        {
          describeStacks: vi
            .fn()
            .mockResolvedValue({ items: [targetStack("eu-west-1", "REVIEW_IN_PROGRESS")], next: null }),
        },
        scope,
        expected,
      ),
    ).toMatchObject({ kind: "review_in_progress" });

    // Owned CREATE_COMPLETE -> already complete, never touched
    expect(
      await inspectRegionalAuditTarget(
        {
          describeStacks: vi.fn().mockResolvedValue({
            items: [
              {
                ...targetStack("eu-west-1", "CREATE_COMPLETE"),
                parameters: Object.entries(approvedParams).map(([key, value]) => ({ key, value })),
              },
            ],
            next: null,
          }),
          getTemplate: vi
            .fn()
            .mockResolvedValue({ templateBody: TEMPLATE_BYTES.toString("utf8"), stagesAvailable: [] }),
        },
        scope,
        expected,
      ),
    ).toMatchObject({ kind: "complete" });

    // Foreign REVIEW_IN_PROGRESS shell (wrong install tag) -> unowned, refused
    expect(
      await inspectRegionalAuditTarget(
        {
          describeStacks: vi
            .fn()
            .mockResolvedValue({ items: [targetStack("eu-west-1", "REVIEW_IN_PROGRESS", "other999")], next: null }),
        },
        scope,
        expected,
      ),
    ).toEqual({ kind: "unowned" });

    // Foreign role -> unowned, refused
    expect(
      await inspectRegionalAuditTarget(
        {
          describeStacks: vi.fn().mockResolvedValue({
            items: [targetStack("eu-west-1", "REVIEW_IN_PROGRESS", INSTANCE, `arn:aws:iam::${ACCOUNT}:role/Other`)],
            next: null,
          }),
        },
        scope,
        expected,
      ),
    ).toEqual({ kind: "unowned" });
  });
});

describe("complete-but-different regional stacks", () => {
  const scope = { account: ACCOUNT, targetRegion: "eu-west-1", installId: INSTANCE };
  const withParams = (stack: Stack, params: Readonly<Record<string, string>>): Stack => ({
    ...stack,
    parameters: Object.entries(params).map(([key, value]) => ({ key, value })),
  });
  const cfnOf = (stack: Stack) => ({
    describeStacks: vi.fn().mockResolvedValue({ items: [stack], next: null }),
    getTemplate: vi.fn().mockResolvedValue({ templateBody: TEMPLATE_BYTES.toString("utf8"), stagesAvailable: [] }),
  });

  it("checks regional ownership against the installed home role", async () => {
    const expected = { parameters: approvedParams, templateCanonSha256: CANON_SHA };
    const v2 = { ...scope, deployRoleSuffix: "V2" as const };
    const target = (role: string) =>
      cfnOf(withParams(targetStack("eu-west-1", "CREATE_COMPLETE", INSTANCE, role), approvedParams));
    expect((await inspectRegionalAuditTarget(target(DEPLOY_ROLE + "V2"), v2, expected)).kind).toBe("complete");
    expect((await inspectRegionalAuditTarget(target(DEPLOY_ROLE), v2, expected)).kind).toBe("unowned");
    expect((await inspectRegionalAuditTarget(target(DEPLOY_ROLE + "V2"), scope, expected)).kind).toBe("unowned");
  });

  it("a COMPLETE stack with no parameters is drifted, never complete (review probe A)", async () => {
    const state = await inspectRegionalAuditTarget(cfnOf(targetStack("eu-west-1", "CREATE_COMPLETE")), scope, {
      parameters: approvedParams,
      templateCanonSha256: CANON_SHA,
    });
    expect(state.kind).toBe("drifted");
  });

  it("a COMPLETE stack with RegionalAuditOnly=no or a different template is drifted", async () => {
    const wrongParams = withParams(targetStack("eu-west-1", "UPDATE_COMPLETE"), {
      ...approvedParams,
      RegionalAuditOnly: "no",
    });
    expect(
      (
        await inspectRegionalAuditTarget(cfnOf(wrongParams), scope, {
          parameters: approvedParams,
          templateCanonSha256: CANON_SHA,
        })
      ).kind,
    ).toBe("drifted");
    const rightParams = withParams(targetStack("eu-west-1", "CREATE_COMPLETE"), approvedParams);
    expect(
      (
        await inspectRegionalAuditTarget(cfnOf(rightParams), scope, {
          parameters: approvedParams,
          templateCanonSha256: "0".repeat(64),
        })
      ).kind,
    ).toBe("drifted");
    expect(
      (
        await inspectRegionalAuditTarget(cfnOf(rightParams), scope, {
          parameters: approvedParams,
          templateCanonSha256: CANON_SHA,
        })
      ).kind,
    ).toBe("complete");
  });

  it("TrailLogGroupName must come from the signed snapshot; the live value alone authorizes nothing (review probe B)", async () => {
    const ledger = new Ledger();
    ledger.genesis([newKey(keeperId(1))], undefined, {}, [
      { stack: "hub", name: "RegionalAuditRegions", value_sha256: sha256("eu-west-1"), shown: "eu-west-1" },
      { stack: "hub", name: "RegionalAuditOptOut", value_sha256: sha256(""), shown: "" },
    ]);
    const at = ledger.t + 60_000;
    const hub = liveHubStack("eu-west-1");
    const approved = await approvedRegionalAuditConfig(
      async () => ({ input: ledger.input(), now: { early: at, late: at } }),
      { describeStacks: vi.fn().mockResolvedValue({ items: [hub], next: null }) },
      { account: ACCOUNT, homeRegion: HOME, installId: INSTANCE, targetRegion: "eu-west-1" },
    );
    expect(approved).toBeNull();
  });

  it("the three forwarding rules must each be present and ENABLED under their exact ARNs", async () => {
    const rule = (name: string, state = "ENABLED") => ({
      name,
      arn: `arn:aws:events:eu-west-1:${ACCOUNT}:rule/${name}`,
      state,
      eventPattern: null,
      scheduleExpression: null,
      description: null,
      roleArn: null,
      managedBy: null,
      eventBusName: null,
    });
    const events = (handler: (name: string) => Promise<unknown>) => ({ describeRule: vi.fn(handler) });
    await expect(
      regionalAuditRulesState(events(async (name) => rule(name)) as never, {
        account: ACCOUNT,
        partition: "aws",
        targetRegion: "eu-west-1",
      }),
    ).resolves.toBe("present");
    const { AwsError } = await import("../awslite/http.js");
    await expect(
      regionalAuditRulesState(
        events((name) =>
          name === "wardensec-trail-ecr"
            ? Promise.reject(new AwsError("events", "DescribeRule", "client", 400, "ResourceNotFoundException", null))
            : Promise.resolve(rule(name)),
        ) as never,
        { account: ACCOUNT, partition: "aws", targetRegion: "eu-west-1" },
      ),
    ).resolves.toBe("missing");
    await expect(
      regionalAuditRulesState(events(async (name) => rule(name, "DISABLED")) as never, {
        account: ACCOUNT,
        partition: "aws",
        targetRegion: "eu-west-1",
      }),
    ).resolves.toBe("missing");
    await expect(
      regionalAuditRulesState(
        events(() =>
          Promise.reject(new AwsError("events", "DescribeRule", "client", 403, "AccessDeniedException", null)),
        ) as never,
        { account: ACCOUNT, partition: "aws", targetRegion: "eu-west-1" },
      ),
    ).rejects.toBeInstanceOf(AwsError);
  });
});
