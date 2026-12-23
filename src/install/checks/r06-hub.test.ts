import { describe, expect, it } from "vitest";
import {
  awsError,
  daysBefore,
  type EstateOptions,
  estate,
  HUB_TEMPLATE_SHA256,
  MANIFEST,
  OIDC_HOST,
  OTHER_ADMIN_ARN,
  shapeIssues,
} from "../__fixtures__/estate.js";
import { HUB_REQUIRED_PARAMETERS } from "../contract.js";
import { r06Hub } from "./r06-hub.js";

async function r6(opts: EstateOptions = {}) {
  const e = estate(opts);
  const result = await r06Hub(e.deps).run(e.ctx);
  expect(shapeIssues(result)).toEqual([]);
  return { e, result };
}

const SWITCH_ROLE =
  /^https:\/\/signin\.aws\.amazon\.com\/switchrole\?account=111111111111&roleName=wardensec-iac-deploy&/;

describe("R6 The hub", () => {
  it("is done when both hub stacks run this release's parameters with the console on and the pager confirmed", async () => {
    const { e, result } = await r6();
    expect(result.status).toBe("done");
    expect(result.evidence.map((x) => x.label)).toEqual([
      "wardensec-hub",
      "Console",
      "Pager",
      "Front-door alerts",
      "wardensec-hub-global",
    ]);
    expect(result.evidence.find((x) => x.label === "Front-door alerts")?.value).toBe(
      "Sent to wardensec-pager, the same topic the hub pages",
    );
    expect(e.aws.calls.filter((c) => c.region === "us-east-1").map((c) => c.action)).toEqual([
      "DescribeStacks",
      "GetTemplateSummary",
    ]);
  });

  it.each(["eks", "ecs"] as const)("holds %s setup until every inventoried watcher zone verifies", async (hosting) => {
    const e = estate();
    const run = (watcherZones: () => Promise<{ missing: string[] }>) =>
      r06Hub({ ...e.deps, ...(hosting === "ecs" ? { hosting } : {}), watcherZones }).run(e.ctx);
    const held = await run(async () => ({ missing: ["ZFOREIGN"] }));
    expect(held).toMatchObject({
      status: "needs_you",
      summary: expect.stringContaining("ZFOREIGN"),
      fix: { text: expect.stringContaining("ZFOREIGN") },
    });
    expect(
      await run(() =>
        Promise.reject(
          new Error(
            "A07 could not verify the console endpoint inventory in us-west-2. Resume setup after the inventory can be read.",
          ),
        ),
      ),
    ).toMatchObject({ status: "waiting", summary: expect.stringContaining("us-west-2") });
    expect((await run(async () => ({ missing: [] }))).status).toBe("done");
  });

  it("needs a change set when the hub's template predates this release", async () => {
    const { result } = await r6({
      hub: {
        lastUpdatedAt: new Date("2026-09-08T12:00:00Z"),
        parameters: { ConsoleEnabled: undefined, ReviewedCapabilities: undefined },
      },
    });
    expect(result.status).toBe("needs_you");
    expect(result.summary).toBe(
      "wardensec-hub runs a template from 8 Sep with no ConsoleEnabled parameter. This release's template is newer. Switch role to wardensec-iac-deploy and create the change set; it will list the console role and bucket statements and every hub change since 8 Sep.",
    );
    expect(result.fix?.link).toMatch(SWITCH_ROLE);
    expect(decodeURIComponent(decodeURIComponent(result.fix?.link ?? ""))).toContain(
      `templateURL=https://wardensec-releases-111111111111.s3.eu-central-1.amazonaws.com/sha256/${HUB_TEMPLATE_SHA256}`,
    );
  });

  it("names who attempted a hub update the bucket policy refused", async () => {
    const { result } = await r6({
      hub: { status: "UPDATE_ROLLBACK_COMPLETE" },
      routes: {
        "cloudformation:DescribeStackEvents": () => ({
          StackEvents: [
            { Timestamp: daysBefore(3), ResourceStatus: "UPDATE_ROLLBACK_COMPLETE" },
            {
              Timestamp: daysBefore(3),
              ResourceStatus: "UPDATE_FAILED",
              ResourceStatusReason:
                'Resource handler returned message: "User is not authorized to perform: s3:PutBucketPolicy (Service: S3, Status Code: 403, Error Code: AccessDenied)"',
            },
          ],
        }),
      },
      trail: {
        "EventName=UpdateStack": [
          {
            name: "UpdateStack",
            at: daysBefore(3),
            principal: OTHER_ADMIN_ARN,
            request: { stackName: "wardensec-hub" },
          },
        ],
      },
    });
    expect(result.status).toBe("problem");
    expect(result.summary).toBe(
      "The last update of wardensec-hub was attempted by user/alex and failed with AccessDenied on s3:PutBucketPolicy. Switch role to wardensec-iac-deploy first.",
    );
  });

  it("reports any other failed update with its reason", async () => {
    const { result } = await r6({
      hub: { status: "UPDATE_ROLLBACK_COMPLETE" },
      routes: {
        "cloudformation:DescribeStackEvents": () => ({
          StackEvents: [
            { ResourceStatus: "UPDATE_FAILED", ResourceStatusReason: "Parameter ExternalId must match pattern" },
          ],
        }),
      },
    });
    expect(result.summary).toBe(
      "wardensec-hub is UPDATE_ROLLBACK_COMPLETE. The last failure was: Parameter ExternalId must match pattern",
    );
  });

  it("waits while the hub updates, and needs a launch when there is no hub", async () => {
    const busy = await r6({ hub: { status: "UPDATE_IN_PROGRESS" } });
    expect(busy.result.status).toBe("waiting");
    expect(busy.result.summary).toBe("wardensec-hub is UPDATE_IN_PROGRESS.");
    const none = await r6({ hub: null });
    expect(none.result.status).toBe("needs_you");
    expect(none.result.summary).toBe(
      "There is no wardensec-hub stack. Switch role to wardensec-iac-deploy and launch it.",
    );
    expect(none.result.fix?.link).toMatch(SWITCH_ROLE);
    expect(decodeURIComponent(none.result.fix?.link ?? "")).toContain("#/stacks/create/review?templateURL=");
  });

  // I9: wardensec-hub declares sixteen parameters with no default, so an install guide that says to expect the
  // launch to fail two or three times before it creates is wrong. Every one of these values is on this page already. The boxes
  // nothing here reads since, in the order the template asks for them.
  const BLANK = HUB_REQUIRED_PARAMETERS.filter((name) =>
    [
      "TrailLogGroupName",
      "ClusterAuditLogGroup",
      "WardensecSourceAddressPrefix",
      "NatEgressCidrs",
      "EndpointSubnetIds",
      "RouteTableIds",
    ].includes(name),
  );

  it.each(["management", "standalone"] as const)("fills ManagementAccount for a %s account", async (scope) => {
    const { result } = await r6({
      hub: null,
      routes: {
        "organizations:DescribeOrganization": () => {
          if (scope === "standalone")
            throw awsError("organizations", "DescribeOrganization", "AWSOrganizationsNotInUseException");
          return { Organization: { Id: "o-exampleorg1", MasterAccountId: "111111111111" } };
        },
      },
    });
    expect(decodeURIComponent(result.fix?.link ?? "")).toContain(`param_ManagementAccount=${scope === "management"}`);
  });

  it("fills the hub's launch link with every box it has read, and names the ones it cannot", async () => {
    const { result } = await r6({ hub: null });
    const link = decodeURIComponent(result.fix?.link ?? "");
    const filled = new Map(
      [...link.matchAll(/[&?]param_([A-Za-z0-9]+)=([^&]*)/g)].map((m) => [
        m[1] as string,
        decodeURIComponent(m[2] ?? ""),
      ]),
    );
    expect(Object.fromEntries(filled)).toEqual({
      ManagementAccount: "false",
      InstallId: "abcdefgh",
      ClusterName: "example-cluster",
      OrgId: "o-exampleorg1",
      LedgerKeyArn: "arn:aws:kms:eu-central-1:111111111111:key/01234567-0000-4000-8000-000000000000",
      SecretsKeyArn: "arn:aws:kms:eu-central-1:111111111111:key/01234567-0000-4000-8000-000000000001",
      AnalystRoleName: "wardensec-analyst",
      OperatorRoleName: "wardensec-operator",
      OidcProviderArn: `arn:aws:iam::111111111111:oidc-provider/${OIDC_HOST}`,
      OidcIssuerHost: OIDC_HOST,
      VpcId: "vpc-0123456789abcdef0",
      EndpointIngressCidr: "10.0.0.0/16",
      ConsoleEnabled: "true",
      ReviewedCapabilities: MANIFEST.sha256,
    });
    // Every box this link may not fill is one a person answers. NatEgressCidrs, EndpointSubnetIds and RouteTableIds
    // were read off the edge stack's setup-page network, which went with; the walk's hub act reads them itself.
    const blank = HUB_REQUIRED_PARAMETERS.filter((name) => !filled.has(name));
    expect(blank).toEqual(BLANK);
    expect(result.fix?.text).toBe(
      "Launch wardensec-hub as INSTALL Step 9 shows; the link switches role, opens the template and fills in 14 boxes this page has already read. 6 boxes are yours to answer, and one more carries a one-way default: what each is, below.",
    );
    // Naming three parameters and leaving the reader to guess is how a value gets typed wrong. What each one IS
    // travels as evidence, where the 400-character cap on a fix does not apply.
    const labels = (result.evidence ?? []).map((e) => e.label);
    expect(labels).toEqual([...BLANK, "StateRetentionDays", "The step in full"]);
    const byLabel = Object.fromEntries((result.evidence ?? []).map((e) => [e.label, e]));
    expect(byLabel.ClusterAuditLogGroup?.value).toContain("/aws/eks/");
    expect(byLabel.ClusterAuditLogGroup?.value).toContain("empty only");
    // The one decision on this row that cannot be undone, on a parameter that is never blank because it defaults.
    expect(byLabel.StateRetentionDays?.value).toContain("COMPLIANCE");
    expect(byLabel.StateRetentionDays?.value).toContain("one-way");
    expect(byLabel["The step in full"]?.link).toContain("https://wardensec.ai/docs/install-checks#step-9");
  });

  it("links OrgId empty for an account in no organization, and does not count it as a box to answer", async () => {
    const { result } = await r6({
      hub: null,
      routes: {
        "organizations:DescribeOrganization": () => {
          throw awsError("organizations", "DescribeOrganization", "AWSOrganizationsNotInUseException");
        },
      },
    });
    const link = decodeURIComponent(result.fix?.link ?? "");
    expect(link).toContain("param_OrgId=&");
    expect((result.evidence ?? []).map((e) => e.label)).not.toContain("OrgId");
    expect(result.fix?.text).toContain("6 boxes are yours to answer");
  });

  it("links every CIDR associated with the VPC as the endpoint group's ingress, and none being taken away", async () => {
    const { result } = await r6({
      hub: null,
      routes: {
        "ec2:DescribeVpcs": () => ({
          Vpcs: [
            {
              VpcId: "vpc-0123456789abcdef0",
              CidrBlock: "10.0.0.0/16",
              CidrBlockAssociationSet: [
                { CidrBlock: "10.0.0.0/16", CidrBlockState: { State: "associated" } },
                { CidrBlock: "100.64.0.0/16", CidrBlockState: { State: "associated" } },
                { CidrBlock: "10.9.0.0/16", CidrBlockState: { State: "disassociating" } },
              ],
            },
          ],
        }),
      },
    });
    const link = decodeURIComponent(result.fix?.link ?? "");
    const value = link.match(/[&?]param_EndpointIngressCidr=([^&]*)/)?.[1];
    expect(decodeURIComponent(value ?? "")).toBe("10.0.0.0/16,100.64.0.0/16");
  });

  it("links an optional role empty when IAM answers that it does not exist (distribution 3.11.3)", async () => {
    const { result } = await r6({
      hub: null,
      routes: {
        "iam:GetRole": (input) => {
          if (input.RoleName === "wardensec-operator") throw awsError("iam", "GetRole", "NoSuchEntityException", 404);
          return {
            Role: { RoleName: String(input.RoleName), Arn: `arn:aws:iam::111111111111:role/${String(input.RoleName)}` },
          };
        },
      },
    });
    const link = decodeURIComponent(result.fix?.link ?? "");
    expect(link).toContain("param_OperatorRoleName=&");
    expect(link).toContain("param_AnalystRoleName=wardensec-analyst&");
    expect((result.evidence ?? []).map((e) => e.label)).not.toContain("OperatorRoleName");
    expect(result.fix?.text).toContain("6 boxes are yours to answer");
  });

  it("leaves a box blank rather than guessing it, and says so", async () => {
    const { result } = await r6({
      hub: null,
      routes: {
        "organizations:DescribeOrganization": () => {
          throw awsError("organizations", "DescribeOrganization", "AccessDeniedException");
        },
        "iam:GetRole": (input) => {
          // the analyst role is optional, so a role that is not there is linked empty; a refused read is what leaves
          // its box blank.
          if (input.RoleName === "wardensec-analyst") throw awsError("iam", "GetRole", "AccessDenied", 403);
          return {
            Role: { RoleName: String(input.RoleName), Arn: `arn:aws:iam::111111111111:role/${String(input.RoleName)}` },
          };
        },
        "ec2:DescribeRouteTables": () => ({ RouteTables: [] }),
      },
    });
    const link = decodeURIComponent(result.fix?.link ?? "");
    for (const name of ["OrgId", "ManagementAccount", "AnalystRoleName", "RouteTableIds"])
      expect(link, name).not.toContain(`param_${name}=`);
    expect(result.fix?.text).toBe(
      "Launch wardensec-hub as INSTALL Step 9 shows; the link switches role, opens the template and fills in 11 boxes this page has already read. 9 boxes are yours to answer, and one more carries a one-way default: what each is, below.",
    );
    const labels = (result.evidence ?? []).map((e) => e.label);
    for (const name of [...BLANK, "OrgId", "ManagementAccount", "AnalystRoleName"])
      expect(labels, name).toContain(name);
    expect(labels.slice(-2)).toEqual(["StateRetentionDays", "The step in full"]);
  });

  it("needs the console turned on, and refuses a missing console association", async () => {
    const off = await r6({ hub: { parameters: { ConsoleEnabled: "false" } } });
    expect(off.result.summary).toBe(
      "wardensec-hub runs with ConsoleEnabled=false. Switch role to wardensec-iac-deploy and update it with ConsoleEnabled=true.",
    );
    const lost = await r6({ routes: { "eks:ListPodIdentityAssociations": () => ({ associations: [] }) } });
    expect(lost.result.status).toBe("problem");
    expect(lost.result.summary).toBe(
      "wardensec-hub has ConsoleEnabled=true, but example-cluster has no Pod Identity association for wardensec-console, so the console cannot read Warden's record.",
    );
  });

  it("needs a confirmed pager subscription", async () => {
    const { result } = await r6({
      routes: {
        "sns:ListSubscriptionsByTopic": () => ({
          Subscriptions: [{ SubscriptionArn: "PendingConfirmation", Protocol: "email" }],
        }),
      },
    });
    expect(result.status).toBe("needs_you");
    expect(result.summary).toBe(
      "The pager topic wardensec-pager has no confirmed subscription, so nobody receives Warden's alerts.",
    );
    expect(result.fix?.link).toMatch(/^https:\/\/eu-central-1\.console\.aws\.amazon\.com\/sns\/v3\/home/);
  });

  it("reads every page of the pager topic's subscriptions: the confirmed one on the second page counts", async () => {
    const { result } = await r6({
      routes: {
        "sns:ListSubscriptionsByTopic": (input: Readonly<Record<string, unknown>>) =>
          input.NextToken === undefined
            ? { Subscriptions: [{ SubscriptionArn: "PendingConfirmation", Protocol: "email" }], NextToken: "page-2" }
            : { Subscriptions: [{ SubscriptionArn: "arn:aws:sns:eu-central-1:111111111111:wardensec-pager:2222" }] },
      },
    });
    expect(result.status).toBe("done");
    expect(result.evidence.find((x) => x.label === "Pager")?.value).toContain(
      "1 confirmed subscription, 1 awaiting confirmation",
    );
  });

  // A first install: Launch 1 found no pager topic, so the edge made its own and subscribed AlertEmail to it. Once the
  // hub has a pager, this is the only row that says to move the front door's alerts onto it.
  it("says to move the console endpoint's alerts onto the hub's pager when the console endpoint made its own topic", async () => {
    const own = "arn:aws:sns:eu-central-1:111111111111:wardensec-edge-alerts";
    const { result } = await r6({
      edge: { outputs: { AlertTopicArn: own }, parameters: { PagerTopicArn: "" } },
      routes: {
        "sns:ListSubscriptionsByTopic": (input: Readonly<Record<string, unknown>>) => ({
          Subscriptions:
            input.TopicArn === own
              ? [{ SubscriptionArn: "PendingConfirmation", Protocol: "email" }]
              : [{ SubscriptionArn: "arn:aws:sns:eu-central-1:111111111111:wardensec-pager:1111", Protocol: "email" }],
        }),
      },
    });
    expect(result.status).toBe("needs_you");
    expect(result.summary).toBe(
      "The console endpoint's change alerts go to wardensec-edge-alerts, a topic this stack made when no pager existed yet, not to the hub's wardensec-pager. A change to your console endpoint rules would not reach the people the hub pages.",
    );
    expect(result.evidence.find((x) => x.label === "Front-door alerts")?.value).toBe(
      "Sent to this stack's own topic wardensec-edge-alerts, with 0 confirmed subscribers",
    );
    expect(result.fix?.copy).toBe("PagerTopicArn=arn:aws:sns:eu-central-1:111111111111:wardensec-pager");
    // this update repoints the edge's five alarms at the hub topic, and the org guard denies cloudwatch:PutMetricAlarm
    // on wardensec-* alarms to every principal but the deploy role. So the link switches role first and the sentence
    // says so; as the signed-in admin it would roll back on an explicit deny.
    expect(result.fix?.text).toContain("Switch role to wardensec-iac-deploy");
    expect(result.fix?.link).toMatch(SWITCH_ROLE);
    expect(decodeURIComponent(result.fix?.link ?? "")).toMatch(/cloudformation\/home.*stacks\/update/);
  });

  it.each([
    ["CREATE_IN_PROGRESS", "waiting"],
    ["UPDATE_IN_PROGRESS", "waiting"],
    ["ROLLBACK_COMPLETE", "problem"],
    ["UPDATE_ROLLBACK_COMPLETE", "problem"],
    ["UPDATE_FAILED", "problem"],
    ["IMPORT_COMPLETE", "problem"],
    ["CREATE_COMPLETE", "done"],
    ["UPDATE_COMPLETE", "done"],
  ] as const)("checks the global stack status %s even with the right watcher zones", async (status, expected) => {
    const { e, result } = await r6({ hubGlobal: { status } });
    expect(result.status).toBe(expected);
    if (expected !== "done") {
      expect(result.summary).toContain("wardensec-hub-global");
      expect(result.summary).toContain(status);
      expect(e.aws.calls.filter((c) => c.region === "us-east-1").map((c) => c.action)).toEqual(["DescribeStacks"]);
    }
  });

  it("needs hub-global in the global region, on this release, watching this zone", async () => {
    expect((await r6({ hubGlobal: null })).result.summary).toBe(
      "There is no wardensec-hub-global stack in us-east-1, so DNS and account changes page nobody.",
    );
    expect((await r6({ hubGlobal: { parameters: { EdgeZoneIds: undefined } } })).result.summary).toBe(
      "wardensec-hub-global in us-east-1 runs a template without EdgeZoneIds, so this zone's DNS changes page nobody.",
    );
    expect((await r6({ hubGlobal: { parameters: { EdgeZoneIds: "" } } })).result.summary).toBe(
      "wardensec-hub-global in us-east-1 does not list Z0123456789EXAMPLE in EdgeZoneIds, so this zone's DNS changes page nobody.",
    );
  });
});
