import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { GATE_CHANGE_SET_PREFIX } from "../src/gate/api.js";
import { NOISE_NAMES } from "../src/lane/noise.js";
import {
  type CfnObject,
  type CfnValue,
  evaluateConditions,
  type NormaliseMap,
  normalise,
  parseTemplate,
} from "./cfn.js";
import { evaluate, type Policy } from "./defend-iam.js";
import { type EventPattern, type InputTransformer, matchesEvent, renderInput } from "./event-match.js";
import { envelope } from "./forward-pattern.js";

// The hub's three deploy-call watchers on its trail bus and the hub account's AssumeRole forwarder, evaluated over
// CloudTrail records shaped as AWS documents them:
// https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/cfn-api-logging-cloudtrail.html (stackName and the
// other request members in lower camel case, a boolean member as a JSON boolean),
// https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html (AssumeRole: requestParameters.roleArn,
// readOnly true) and
// https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html (an AWS
// service's own call: type AWSService and invokedBy). A read-only event reaches a rule only in the state
// ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS, on the forwarding rule and on the bus rule alike
// (https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-service-event-cloudtrail.html); `delivered` models it.

const DIR = join(import.meta.dirname, "..", "infra", "cloudformation");
const read = (f: string): CfnObject => parseTemplate(readFileSync(join(DIR, f), "utf8"));
const propsOf = (t: CfnObject, id: string): CfnObject => {
  const r = (t.Resources as Record<string, CfnObject>)[id];
  if (r === undefined) throw new Error(`no resource ${id}`);
  return r.Properties as CfnObject;
};

const P = "aws";
const HUB = "111122223333";
const OTHER = "444455556666";
const REGION = "eu-central-1";
const REGIONS = [REGION, "us-east-1", "us-east-2", "ap-southeast-1"];
const PAGER = `arn:${P}:sns:${REGION}:${HUB}:wardensec-pager`;
const TRAIL_BUS = `arn:${P}:events:${REGION}:${HUB}:event-bus/wardensec-trail`;
const ADMIN_ROLE = "AWSCloudFormationStackSetAdministrationRole";
const ALL_EVENTS = "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS";
// A service principal holds no identity policy: what it may do here is what the resource's own policy grants.
const SERVICE_SIDE: Policy = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] };

const SS_SENTENCE =
  "The applier can update admitted member instances under a keeper-approved plan. An account administrator can enroll or remove member instances. Check the call against the signed plan or the administrator approval.";
const ADMIN_SENTENCE =
  "Only CloudFormation StackSets assumes this role; anyone else who does can act as AWSCloudFormationStackSetExecutionRole in every held account.";
const STACK_SENTENCE =
  "The approved setup session applies initial stacks before founding. After founding, the applier verifies the keeper-approved deployment. The account administrator owns the administrator stacks and uses the administrator removal procedure when needed.";

// ---- the templates, rendered for the hub account ----

type Rule = { readonly id: string; readonly condition: string | undefined; readonly props: CfnObject };

function rulesOf(t: CfnObject, map: Omit<NormaliseMap, "conditions">): Rule[] {
  const conditions = evaluateConditions(t, map);
  return Object.entries(t.Resources as Record<string, CfnObject>)
    .filter(([, r]) => r.Type === "AWS::Events::Rule")
    .map(([id, r]) => ({
      id,
      condition: r.Condition as string | undefined,
      props: normalise(r.Properties as CfnValue, { ...map, conditions }) as CfnObject,
    }))
    .filter((r) => r.condition === undefined || conditions[r.condition] === true);
}

const hubMap = {
  pseudo: { "AWS::Partition": P, "AWS::AccountId": HUB, "AWS::Region": REGION },
  refs: { TrailBus: "wardensec-trail", PagerTopic: PAGER, DeployRoleSuffix: "" },
  getAtts: { "LaneQueue.Arn": "lane-queue", "LanePriorityQueue.Arn": "lane-priority-queue" },
};
const HUB_T = read("wardensec-hub.yaml");
// The trail-bus rules carry no condition, so they render without the hub's other parameters.
const HUB_RULES: Rule[] = Object.entries(HUB_T.Resources as Record<string, CfnObject>)
  .filter(([, r]) => r.Type === "AWS::Events::Rule" && (r.Properties as CfnObject).EventBusName !== undefined)
  .map(([id, r]) => {
    expect(r.Condition, id).toBeUndefined();
    return {
      id,
      condition: undefined,
      props: normalise(r.Properties as CfnValue, { ...hubMap, conditions: { ReconOn: true } }) as CfnObject,
    };
  });

// the hub account's own forwarder in its home region is the hub stack's (the default bus's rules there).
const HUB_FORWARDERS: Rule[] = Object.entries(HUB_T.Resources as Record<string, CfnObject>)
  .filter(([, r]) => r.Type === "AWS::Events::Rule" && (r.Properties as CfnObject).EventBusName === undefined)
  .filter(([, r]) => /^wardensec-trail/.test(String((r.Properties as CfnObject).Name)))
  .map(([id, r]) => ({
    id,
    condition: r.Condition as string | undefined,
    props: normalise(r.Properties as CfnValue, {
      ...hubMap,
      getAtts: {
        ...hubMap.getAtts,
        "TrailBus.Arn": TRAIL_BUS,
        "TrailForwardRole.Arn": `arn:${P}:iam::${HUB}:role/Wardensec-Trail-Forward`,
      },
      conditions: {},
    }) as CfnObject,
  }));

/** The forwarder rules in one account and Region: the hub stack's in the hub's home region, else the member stack's. */
function forwarders(account: string, region: string): Rule[] {
  if (account === HUB && region === REGION) return HUB_FORWARDERS;
  return rulesOf(read("wardensec-member.yaml"), {
    pseudo: { "AWS::Partition": P, "AWS::AccountId": account, "AWS::Region": region },
    refs: {
      HubRegion: REGION,
      HubAccountId: HUB,
      HubClusterName: "prod-1",
      RegionalAuditOnly: "no",
      ReconEnabled: "yes",
      GlobalRegion: "us-east-1",
      SbomExportAccount: "",
    },
    getAtts: {},
  });
}

const byName = (rules: readonly Rule[], name: string): Rule => {
  const r = rules.find((x) => x.props.Name === name);
  if (r === undefined) throw new Error(`no rule ${name}`);
  return r;
};

type Ev = Record<string, unknown> & { detail: Record<string, unknown> };

/** Whether EventBridge delivers this event to this rule: its pattern, and its state for a read-only event. */
function delivered(rule: Rule, e: Ev): boolean {
  if (e.detail.readOnly === true && rule.props.State !== ALL_EVENTS) return false;
  return matchesEvent(rule.props.EventPattern as EventPattern, e);
}

function forwardsToTrailBus(rule: Rule) {
  return (rule.props.Targets as CfnObject[]).some(({ Arn }) => Arn === TRAIL_BUS);
}

/** The pages one hub rule sends for an event recorded in the hub account: carried by a forwarder, then matched. */
function pages(name: string, e: Ev): string[] {
  const fwd = forwarders(e.account as string, e.region as string).filter(
    (f) => forwardsToTrailBus(f) && delivered(f, e),
  );
  if (fwd.length === 0) return [];
  const rule = byName(HUB_RULES, name);
  if (!delivered(rule, e)) return [];
  return (rule.props.Targets as CfnObject[]).map((t) => {
    expect(t.Arn).toBe(PAGER);
    return renderInput(t.InputTransformer as unknown as InputTransformer, e);
  });
}

// ---- CloudTrail records ----

type Who = Record<string, unknown>;
const assumed = (role: string, account = HUB): Who => ({
  type: "AssumedRole",
  principalId: "AROAEXAMPLE:session",
  arn: `arn:${P}:sts::${account}:assumed-role/${role}/session`,
  accountId: account,
  sessionContext: {
    sessionIssuer: {
      type: "Role",
      principalId: "AROAEXAMPLE",
      arn: `arn:${P}:iam::${account}:role/${role}`,
      accountId: account,
      userName: role,
    },
    attributes: { creationDate: "2026-10-29T00:00:00Z", mfaAuthenticated: "false" },
  },
});
const user = (name: string): Who => ({
  type: "IAMUser",
  principalId: "AIDAEXAMPLE",
  arn: `arn:${P}:iam::${HUB}:user/${name}`,
  accountId: HUB,
  userName: name,
});
const ROOT: Who = { type: "Root", principalId: HUB, arn: `arn:${P}:iam::${HUB}:root`, accountId: HUB };
const CLOUDFORMATION: Who = { type: "AWSService", invokedBy: "cloudformation.amazonaws.com" };
const GATE = assumed("Wardensec-Gate");
const RETIRE = assumed("Wardensec-Gate-Retire");
const ADMIN = assumed("Admin");
const INSTALLER = assumed("Wardensec-Installer");

it.each(["ecs", "eks"])(
  "%s pages on deletion or deletion protection changes for every ledger log group identifier",
  (hosting) => {
    const resources = HUB_T.Resources as Record<string, CfnObject>;
    for (const id of ["LedgerLogGroup", "LedgerProtectionRule"]) expect(resources[id]?.Condition, id).toBeUndefined();
    const conditions = { IsEcs: hosting === "ecs", IsEks: hosting === "eks" };
    const name = "/wardensec/ledger/abcdefgh";
    expect(
      normalise(propsOf(HUB_T, "LedgerLogGroup").LogGroupName ?? null, {
        ...hubMap,
        refs: { ...hubMap.refs, Hosting: hosting, InstallId: "abcdefgh" },
        conditions,
      }),
    ).toBe(name);
    const arn = `arn:${P}:logs:${REGION}:${HUB}:log-group:${name}`;
    const rule = normalise(propsOf(HUB_T, "LedgerProtectionRule"), {
      ...hubMap,
      refs: { ...hubMap.refs, Hosting: hosting, LedgerLogGroup: name },
      conditions,
    }) as CfnObject;
    expect(rule).toMatchObject({ State: "ENABLED", Targets: [{ Arn: PAGER, Id: "pager" }] });
    const pattern = rule.EventPattern as EventPattern;
    expect(matchesEvent(pattern, record("logs", "DeleteLogGroup", { logGroupName: name }, ADMIN))).toBe(true);
    expect(matchesEvent(pattern, record("logs", "DeleteLogGroup", { logGroupName: name + "-other" }, ADMIN))).toBe(
      false,
    );
    for (const logGroupIdentifier of [name, arn, `${arn}:*`])
      expect(
        matchesEvent(pattern, record("logs", "PutLogGroupDeletionProtection", { logGroupIdentifier }, ADMIN)),
      ).toBe(true);
    const other = { logGroupIdentifier: `${arn}-other:*` };
    expect(matchesEvent(pattern, record("logs", "PutLogGroupDeletionProtection", other, ADMIN))).toBe(false);

    // Any key can make a denied or throttled call without end, so none of those may send mail. Only a caller with the
    // right to delete the group is stopped by its protection, and that attempt still pages.
    const refused = (eventName: string, rp: Record<string, unknown>, errorCode: string) => {
      const e = record("logs", eventName, rp, ADMIN);
      return matchesEvent(pattern, { ...e, detail: { ...e.detail, errorCode } });
    };
    for (const code of [
      "AccessDenied",
      "AccessDeniedException",
      "Client.AccessDenied",
      "ThrottlingException",
      "TooManyRequestsException",
      "LimitExceededException",
      "ResourceNotFoundException",
      "ServiceUnavailableException",
    ]) {
      expect(refused("DeleteLogGroup", { logGroupName: name }, code), code).toBe(false);
      for (const logGroupIdentifier of [name, arn, `${arn}:*`])
        expect(refused("PutLogGroupDeletionProtection", { logGroupIdentifier }, code), code).toBe(false);
    }
    // AWS answers InvalidParameterException when the group's protection stops the deletion.
    for (const code of ["InvalidParameterException", "OperationAbortedException", "ValidationException"])
      expect(refused("DeleteLogGroup", { logGroupName: name }, code), code).toBe(true);
    expect(refused("PutLogGroupDeletionProtection", { logGroupIdentifier: name }, "ValidationException")).toBe(false);
  },
);

// One watcher per hub setting: endpoints the hub made, endpoints it was given, and the reused S3 gateway endpoint.
it("reports a changed or deleted endpoint in every shape CloudTrail can write", () => {
  const made = "vpce-0a1b2c3d4e5f60701";
  const given = "vpce-0a1b2c3d4e5f60702";
  const s3 = "vpce-0a1b2c3d4e5f60703";
  const matches = (id: string, creates: boolean, e: Ev) => {
    const rule = normalise(propsOf(HUB_T, id), {
      ...hubMap,
      refs: {
        ...hubMap.refs,
        ...Object.fromEntries(
          Object.entries(HUB_T.Resources as Record<string, CfnObject>)
            .filter(([, r]) => r.Type === "AWS::EC2::VPCEndpoint")
            .map(([endpoint]) => [endpoint, endpoint === "StsEndpoint" ? made : `vpce-${endpoint}`]),
        ),
        ReuseEndpointIds: [given],
        ReuseS3EndpointId: s3,
      },
      conditions: { CreateEndpoints: creates, CreateS3Endpoint: creates, CreateGlobalEndpoints: creates },
    }) as CfnObject;
    return matchesEvent(rule.EventPattern as EventPattern, e);
  };
  const other = "vpce-0ffffffffffffffff";
  const changed = (id: string) => [
    record("ec2", "ModifyVpcEndpoint", { vpcEndpointId: id }, ADMIN),
    record("ec2", "ModifyVpcEndpoint", { ModifyVpcEndpointRequest: { VpcEndpointId: id, ResetPolicy: true } }, ADMIN),
  ];
  const deleted = (id: string) =>
    [
      id,
      [other, id],
      { content: id, tag: 1 },
      [
        { content: other, tag: 1 },
        { content: id, tag: 2 },
      ],
    ].map((ids) => record("ec2", "DeleteVpcEndpoints", { DeleteVpcEndpointsRequest: { VpcEndpointId: ids } }, ADMIN));
  for (const [rule, id, creates, calls] of [
    ["EndpointWatcherRule", made, true, changed],
    ["EndpointWatcherRule", given, false, changed],
    ["EndpointDeletionWatcherRule", made, true, deleted],
    ["EndpointDeletionWatcherRule", given, false, deleted],
    ["ReusedS3EndpointNoticeRule", s3, false, (of: string) => [...changed(of), ...deleted(of)]],
  ] as const) {
    for (const e of calls(id)) {
      const said = `${rule} ${JSON.stringify(e.detail.requestParameters)}`;
      expect(matches(rule, creates, e), said).toBe(true);
      expect(matches(rule, creates, { ...e, detail: { ...e.detail, errorCode: "Client.UnauthorizedOperation" } })).toBe(
        false,
      );
    }
    for (const e of calls(other)) expect(matches(rule, creates, e), rule).toBe(false);
  }
});

function record(
  source: string,
  eventName: string,
  requestParameters: Record<string, unknown>,
  who: Who,
  o: { account?: string; region?: string; readOnly?: boolean } = {},
): Ev {
  return envelope({
    eventVersion: "1.09",
    userIdentity: who,
    eventTime: "2026-10-29T00:00:00Z",
    eventSource: `${source}.amazonaws.com`,
    eventName,
    awsRegion: o.region ?? REGION,
    sourceIPAddress: "192.0.2.10",
    userAgent: "aws-cli/2.15.33",
    requestParameters,
    responseElements: null,
    readOnly: o.readOnly ?? false,
    eventType: "AwsApiCall",
    managementEvent: true,
    recipientAccountId: o.account ?? HUB,
    eventCategory: "Management",
  }) as Ev;
}
const cfn = (name: string, params: Record<string, unknown>, who: Who, o: { region?: string; account?: string } = {}) =>
  record("cloudformation", name, params, who, o);

const STACKSET_CALLS = [
  "CreateStackSet",
  "UpdateStackSet",
  "DeleteStackSet",
  "CreateStackInstances",
  "UpdateStackInstances",
  "DeleteStackInstances",
  "ImportStacksToStackSet",
  "StopStackSetOperation",
] as const;

/** One StackSet call as CloudTrail records it; the instance calls name accounts and Regions, never a role. */
function stackSetCall(name: string, stackSet: string, who: Who, o: { region?: string; account?: string } = {}): Ev {
  const params: Record<string, unknown> =
    name === "CreateStackSet" || name === "UpdateStackSet"
      ? { stackSetName: stackSet, templateURL: "https://example-bucket.s3.amazonaws.com/t.yaml" }
      : name === "StopStackSetOperation"
        ? { stackSetName: stackSet, operationId: "wd-0123" }
        : name === "DeleteStackSet"
          ? { stackSetName: stackSet }
          : { stackSetName: stackSet, accounts: [OTHER], regions: [REGION] };
  return cfn(name, params, who, o);
}

const assumeAdminRole = (who: Who, o: { account?: string; region?: string; roleAccount?: string } = {}): Ev =>
  record(
    "sts",
    "AssumeRole",
    { roleArn: `arn:${P}:iam::${o.roleAccount ?? o.account ?? HUB}:role/${ADMIN_ROLE}`, roleSessionName: "s" },
    who,
    { ...o, readOnly: true },
  );

const STACK_ARN = (name: string, region = REGION) =>
  `arn:${P}:cloudformation:${region}:${HUB}:stack/${name}/3f9a1c2e-1111-4222-8333-444455556666`;
const CHANGE_SET_ARN = (name: string) =>
  `arn:${P}:cloudformation:${REGION}:${HUB}:changeSet/${name}/3f9a1c2e-1111-4222-8333-444455556667`;

function onePage(got: string[], caller: Who, call: string, sentence: string, ...named: string[]): void {
  expect(got).toHaveLength(1);
  const [text] = got as [string];
  if (caller.arn !== undefined) expect(text).not.toContain(String(caller.arn));
  expect(text).not.toContain(call);
  for (const n of named) expect(text).not.toContain(n);
  const watcher =
    sentence === SS_SENTENCE
      ? "watch-stacksets"
      : sentence === ADMIN_SENTENCE
        ? "watch-stackset-admin-role"
        : "watch-stack-calls";
  // the watcher's name, what changed in plain words, and one next act; never a bare console pointer.
  expect(text).toMatch(new RegExp(`^Warden: ${watcher}\\. [A-Z][^.]+\\. Next: `));
  expect(text).toContain("warden status prints its address");
  expect(text).not.toContain("Open the Warden console");
  expect(text).not.toMatch(/\bexpected\b/i);
}

// ---- the StackSet watcher ----

describe("wardensec-watch-stacksets pages on every StackSet call AWS accepts in the hub account but the gate's", () => {
  it("is on the trail bus, pinned to the hub account, with one target and one transformer", () => {
    const r = byName(HUB_RULES, "wardensec-watch-stacksets");
    expect(r.props.EventBusName).toBe("wardensec-trail");
    expect((r.props.EventPattern as CfnObject).account).toEqual([HUB]);
    expect(r.props.Targets as CfnObject[]).toHaveLength(1);
  });

  it("is silent for the gate, for each of the eight calls", () => {
    for (const call of STACKSET_CALLS)
      expect(pages("wardensec-watch-stacksets", stackSetCall(call, "wardensec-member-defend", GATE)), call).toEqual([]);
  });

  it("pages once, with the neutral words, for every other caller and from every Region", () => {
    const callers: [string, Who][] = [
      ["an administrator running A07b", ADMIN],
      ["the installer", INSTALLER],
      ["an IAM user", user("alice")],
      ["the root user", ROOT],
      ["another role", assumed("ci-deployer")],
      ["a role named Wardensec-Gate in another account", assumed("Wardensec-Gate", OTHER)],
    ];
    for (const [what, who] of callers) {
      const got = pages("wardensec-watch-stacksets", stackSetCall("CreateStackInstances", "wardensec-member", who));
      expect(got, what).toHaveLength(1);
      onePage(got, who, "CreateStackInstances", SS_SENTENCE, "wardensec-member", REGION);
    }
    for (const region of REGIONS) {
      const e = stackSetCall("UpdateStackSet", "wardensec-member", ADMIN, { region });
      onePage(pages("wardensec-watch-stacksets", e), ADMIN, "UpdateStackSet", SS_SENTENCE, region);
    }
  });

  it("pages on each of the eight calls on a StackSet under any name, one made before the install included", () => {
    for (const call of STACKSET_CALLS) {
      onePage(
        pages("wardensec-watch-stacksets", stackSetCall(call, "payments-baseline", ADMIN)),
        ADMIN,
        call,
        SS_SENTENCE,
        "payments-baseline",
      );
    }
  });

  it("sends no mail for a refused call, because any key can make as many of them as it likes", () => {
    for (const call of STACKSET_CALLS) {
      const e = stackSetCall(call, "wardensec-member", user("alice")) as { detail: Record<string, unknown> };
      expect(pages("wardensec-watch-stacksets", e), call).toHaveLength(1);
      const refused = { ...e, detail: { ...e.detail, errorCode: "AccessDenied" } };
      expect(pages("wardensec-watch-stacksets", refused), call).toEqual([]);
    }
  });

  it("ignores a member account's own StackSet calls (the account pin) and calls that are not StackSet calls", () => {
    expect(
      pages(
        "wardensec-watch-stacksets",
        stackSetCall("UpdateStackSet", "own", assumed("Admin", OTHER), { account: OTHER }),
      ),
    ).toEqual([]);
    expect(pages("wardensec-watch-stacksets", cfn("DescribeStackSet", { stackSetName: "x" }, ADMIN))).toEqual([]);
  });
});

// ---- the administration role ----

describe("the hub's StackSets administration role is watched like Wardensec-Deploy", () => {
  it("forwards only that role's AssumeRole to the alert bus in every Region and routes decoy candidates to Watch", () => {
    for (const region of REGIONS) {
      const hub = forwarders(HUB, region);
      const e = assumeAdminRole(ADMIN, { region });
      const carried = hub.filter((f) => delivered(f, e));
      expect(
        carried.filter(forwardsToTrailBus).map((f) => f.props.Name),
        region,
      ).toEqual(["wardensec-trail-stackset-admin"]);
      expect(
        carried.filter((f) => !forwardsToTrailBus(f)).map((f) => f.props.Name),
        region,
      ).toEqual(region === REGION ? ["wardensec-trail-decoys-in"] : []);
      const rule = byName(hub, "wardensec-trail-stackset-admin");
      expect(rule.condition).toBe(region === REGION ? undefined : "StackSetAdminHere");
      expect(rule.props.State).toBe(ALL_EVENTS);
      expect(rule.props.EventPattern).toEqual({
        source: ["aws.sts"],
        "detail-type": ["AWS API Call via CloudTrail"],
        detail: {
          eventSource: ["sts.amazonaws.com"],
          eventName: ["AssumeRole"],
          requestParameters: { roleArn: [{ suffix: `role/${ADMIN_ROLE}` }] },
        },
      });
      expect(rule.props.Targets).toEqual([
        { Id: "hub", Arn: TRAIL_BUS, RoleArn: `arn:${P}:iam::${HUB}:role/Wardensec-Trail-Forward` },
      ]);
      // An ordinary role assumption can still be a decoy touch, so Watch gets it in the home Region.
      const other = record(
        "sts",
        "AssumeRole",
        { roleArn: `arn:${P}:iam::${HUB}:role/Admin`, roleSessionName: "s" },
        ADMIN,
        { region, readOnly: true },
      );
      expect(hub.filter((f) => delivered(f, other)).map((f) => f.props.Name)).toEqual(
        region === REGION ? ["wardensec-trail-decoys-in"] : [],
      );
    }
    const decoys = byName(forwarders(HUB, REGION), "wardensec-trail-decoys-in");
    expect(decoys.props.Targets).toEqual([{ Id: "lane", Arn: "lane-queue" }]);
    // A member account's forwarder has no such rule: the sentence is true only of the hub's role.
    expect(forwarders(OTHER, REGION).map((f) => f.props.Name)).not.toContain("wardensec-trail-stackset-admin");
  });

  it("holds that rule in the hub stack (the hub account's own forwarder) and in wardensec-member.yaml under StackSetAdminHere, and in no other template, the organization's member body included", () => {
    const found: string[] = [];
    const walk = (file: string, node: unknown): void => {
      if (Array.isArray(node)) for (const v of node) walk(file, v);
      else if (typeof node === "object" && node !== null) {
        for (const [k, v] of Object.entries(node)) {
          if (k === "TemplateBody" && typeof v === "string") walk(`${file} (StackSet body)`, parseTemplate(v));
          const r = v as CfnObject | null;
          if (r !== null && typeof r === "object" && r.Type === "AWS::Events::Rule") {
            if ((r.Properties as CfnObject).Name === "wardensec-trail-stackset-admin")
              found.push(`${file} ${k} ${String(r.Condition)}`);
          }
          walk(file, v);
        }
      }
    };
    for (const f of readdirSync(DIR).filter((x) => x.endsWith(".yaml"))) walk(f, read(f));
    expect(found.sort()).toEqual([
      "wardensec-hub.yaml HubTrailStackSetAdmin undefined",
      "wardensec-member.yaml TrailStackSetAdmin StackSetAdminHere",
    ]);
  });

  it("lets the forwarder rule put on the hub's bus through the hub account's forward role", () => {
    const admin = read("wardensec-boundaries.yaml");
    const role = (admin.Resources as Record<string, CfnObject>).TrailForwardRole as CfnObject;
    const trust = normalise((role.Properties as CfnObject).AssumeRolePolicyDocument as CfnValue, {
      ...hubMap,
      conditions: {},
    }) as unknown as Policy;
    const verdict = evaluate(
      { identity: [SERVICE_SIDE], resource: trust },
      {
        principal: "events.amazonaws.com",
        action: "sts:AssumeRole",
        resource: `arn:${P}:iam::${HUB}:role/Wardensec-Trail-Forward`,
        resourceAccount: HUB,
        context: {
          "aws:SourceAccount": HUB,
          "aws:SourceArn": `arn:${P}:events:us-east-2:${HUB}:rule/wardensec-trail-stackset-admin`,
        },
      },
    ).verdict;
    expect(verdict).toBe("allow");
  });

  it("pages on an administrator's AssumeRole of the hub's role, never on CloudFormation's own, a member account's own or another account's role", () => {
    const rule = byName(HUB_RULES, "wardensec-watch-stackset-admin-role");
    expect(rule.props.State).toBe(ALL_EVENTS);
    expect((rule.props.EventPattern as CfnObject).account).toEqual([HUB]);
    for (const region of REGIONS) {
      onePage(
        pages("wardensec-watch-stackset-admin-role", assumeAdminRole(ADMIN, { region })),
        ADMIN,
        "AssumeRole",
        ADMIN_SENTENCE,
      );
      expect(pages("wardensec-watch-stackset-admin-role", assumeAdminRole(CLOUDFORMATION, { region }))).toEqual([]);
    }
    onePage(
      pages("wardensec-watch-stackset-admin-role", assumeAdminRole(user("alice"))),
      user("alice"),
      "AssumeRole",
      ADMIN_SENTENCE,
    );
    // A member account's AssumeRole of its own administration role: not forwarded there, and not matched here.
    const own = assumeAdminRole(assumed("Admin", OTHER), { account: OTHER });
    expect(matchesEvent(rule.props.EventPattern as EventPattern, own)).toBe(false);
    // A hub principal assuming a member account's administration role: the RCP admits only the hub's role.
    const theirs = assumeAdminRole(ADMIN, { roleAccount: OTHER });
    expect(pages("wardensec-watch-stackset-admin-role", theirs)).toEqual([]);
  });

  it("pages on UpdateAssumeRolePolicy, AttachRolePolicy and PutRolePolicy on the role through wardensec-watch-iam-roles", () => {
    const global = read("wardensec-hub-global.yaml");
    const iam = rulesOf(global, {
      pseudo: { "AWS::Partition": P, "AWS::AccountId": HUB, "AWS::Region": "us-east-1" },
      refs: {
        GlobalRegion: "us-east-1",
        HubRegion: "us-east-1",
        ReconHubRegion: "",
        DeployRoleSuffix: "",
        SpokeRoleName: "Wardensec-Spoke-ReadOnly",
        PagerEndpoint: "",
        EdgeZoneIds: [""],
        GlobalPagerTopic: "pager-global",
      },
      getAtts: {},
    });
    const watcher = byName(iam, "wardensec-watch-iam-roles");
    for (const call of ["UpdateAssumeRolePolicy", "AttachRolePolicy", "PutRolePolicy", "TagRole", "DeleteRole"]) {
      const e = record("iam", call, { roleName: ADMIN_ROLE }, ADMIN, { region: "us-east-1" });
      expect(matchesEvent(watcher.props.EventPattern as EventPattern, e), call).toBe(true);
    }
  });
});

// ---- the stack-call watcher ----

describe("wardensec-watch-stack-calls pages at the call on a wardensec- stack by anyone but the gate and retire", () => {
  const W = "wardensec-watch-stack-calls";

  it("is on the trail bus, pinned to the hub account, with one target and one transformer", () => {
    const r = byName(HUB_RULES, W);
    expect(r.props.EventBusName).toBe("wardensec-trail");
    expect((r.props.EventPattern as CfnObject).account).toEqual([HUB]);
    expect(r.props.Targets as CfnObject[]).toHaveLength(1);
  });

  it("keys the change-set ARN branch on exactly the prefix the gate's code names its change sets with", () => {
    const text = JSON.stringify(byName(HUB_RULES, W).props.EventPattern);
    const prefixes = [...text.matchAll(/changeSet\/([A-Za-z0-9-]+)\*/g)].map((m) => m[1]);
    expect(prefixes).toEqual([GATE_CHANGE_SET_PREFIX]);
    // Retire creates no change set: its CloudFormation port is DeleteStack alone.
    const retire = readFileSync(join(import.meta.dirname, "..", "src", "gate", "retire", "aws.ts"), "utf8");
    expect(
      [...retire.matchAll(/client\.call\(\s*"([A-Za-z]+)"/g)]
        .map((m) => m[1] ?? "")
        .filter((c) => /Stack|ChangeSet/.test(c)),
    ).toEqual(["DeleteStack"]);
  });

  it("is silent for the gate and retire, the gate's ExecuteChangeSet by ARN alone included", () => {
    const gateSet = CHANGE_SET_ARN(`${GATE_CHANGE_SET_PREFIX}0123456789abcdef-0123`);
    expect(
      pages(
        W,
        cfn(
          "CreateChangeSet",
          { stackName: "wardensec-hub", changeSetName: "wd-gate-0123456789abcdef-0123", changeSetType: "UPDATE" },
          GATE,
        ),
      ),
    ).toEqual([]);
    expect(pages(W, cfn("ExecuteChangeSet", { changeSetName: gateSet }, GATE))).toEqual([]);
    expect(
      pages(
        W,
        cfn(
          "DeleteStack",
          { stackName: "wardensec-edge", roleARN: `arn:${P}:iam::${HUB}:role/Wardensec-Deploy` },
          RETIRE,
        ),
      ),
    ).toEqual([]);
  });

  it("pages on a non-gate execution of a gate change set by ARN, with no StackName or a decoy one", () => {
    const gateSet = CHANGE_SET_ARN(`${GATE_CHANGE_SET_PREFIX}0123456789abcdef-0123`);
    onePage(
      pages(W, cfn("ExecuteChangeSet", { changeSetName: gateSet }, ADMIN)),
      ADMIN,
      "ExecuteChangeSet",
      STACK_SENTENCE,
      gateSet,
    );
    onePage(
      pages(W, cfn("ExecuteChangeSet", { changeSetName: gateSet, stackName: "payments-app" }, ADMIN)),
      ADMIN,
      "ExecuteChangeSet",
      STACK_SENTENCE,
      gateSet,
    );
    // A customer's own change set on a customer's stack does not page.
    expect(
      pages(
        W,
        cfn("ExecuteChangeSet", { changeSetName: CHANGE_SET_ARN("release-42"), stackName: "payments-app" }, ADMIN),
      ),
    ).toEqual([]);
  });

  // A new wardensec- stack created with RoleARN Wardensec-Deploy inside an open window runs as the role: its
  // CreateStack pages at the call, by name or by ARN, in any Region; a customer's own stack does not.
  it("pages on a CreateStack of a wardensec- stack by anyone but the gate, retire and the approved setup's deployment roles, never on a customer's own", () => {
    const deploy = `arn:${P}:iam::${HUB}:role/Wardensec-Deploy`;
    const create = (stackName: string, who: typeof ADMIN, region?: string) =>
      cfn(
        "CreateStack",
        { stackName, roleARN: deploy, templateURL: "https://example-bucket.s3.amazonaws.com/t.yaml" },
        who,
        region === undefined ? undefined : { region },
      );
    onePage(pages(W, create("wardensec-x", ADMIN)), ADMIN, "CreateStack", STACK_SENTENCE, "wardensec-x");
    onePage(
      pages(W, create("wardensec-defend-cluster-x", ADMIN, "ap-southeast-2")),
      ADMIN,
      "CreateStack",
      STACK_SENTENCE,
      "wardensec-defend-cluster-x",
    );
    // The installer role may make no stack write (wardensec-base.yaml DenyStackWrites). A call of its that AWS accepts
    // means that this deny is gone, so it pages. The approved setup's bootstrap deployment and applier sessions are the
    // install's own work, silent as the gate's are.
    onePage(pages(W, create("wardensec-x", INSTALLER)), INSTALLER, "CreateStack", STACK_SENTENCE, "wardensec-x");
    for (const setup of ["Wardensec-BootstrapDeployment", "Wardensec-Applier"])
      expect(pages(W, create("wardensec-x", assumed(setup))), setup).toEqual([]);
    expect(pages(W, create("wardensec-x", GATE))).toEqual([]);
    expect(pages(W, create("payments-app", ADMIN))).toEqual([]);
  });

  it("pages when termination protection is turned off, never when setup turns it on", () => {
    const on = cfn(
      "UpdateTerminationProtection",
      { enableTerminationProtection: true, stackName: STACK_ARN("wardensec-hub") },
      INSTALLER,
    );
    expect(pages(W, on)).toEqual([]);
    const off = cfn(
      "UpdateTerminationProtection",
      { enableTerminationProtection: false, stackName: "wardensec-hub" },
      ADMIN,
    );
    onePage(pages(W, off), ADMIN, "UpdateTerminationProtection", STACK_SENTENCE, "wardensec-hub");
  });

  it("pages on a refactor naming a wardensec- stack and on every refactor execution, never on a customer's own refactor", () => {
    const create = (names: string[]) =>
      cfn(
        "CreateStackRefactor",
        {
          stackDefinitions: names.map((stackName) => ({
            stackName,
            templateURL: "https://example-bucket.s3.amazonaws.com/t.yaml",
          })),
          enableStackCreation: true,
        },
        ADMIN,
      );
    onePage(pages(W, create(["payments-app", "wardensec-hub"])), ADMIN, "CreateStackRefactor", STACK_SENTENCE);
    onePage(pages(W, create([STACK_ARN("wardensec-gate"), "mine"])), ADMIN, "CreateStackRefactor", STACK_SENTENCE);
    expect(pages(W, create(["payments-app", "payments-db"]))).toEqual([]);
    onePage(
      pages(W, cfn("ExecuteStackRefactor", { stackRefactorId: "3f9a1c2e-1111-4222-8333-444455556666" }, ADMIN)),
      ADMIN,
      "ExecuteStackRefactor",
      STACK_SENTENCE,
    );
  });

  it("pages once per call on every administrator act the sentence names, in the shape each makes it", () => {
    const usePrevious = (keys: string[], set: Record<string, string>) =>
      keys.map((k) => (k in set ? { parameterKey: k } : { parameterKey: k, usePreviousValue: true }));
    const cases: [string, Ev][] = [
      // runbooks/R-flowlogs.md, in the flow-log bucket's Region.
      [
        "flow-log update",
        cfn(
          "UpdateStack",
          {
            stackName: "wardensec-flowlogs",
            usePreviousTemplate: true,
            parameters: usePrevious(["FlowLogBucket", "Regions"], { Regions: "x" }),
          },
          ADMIN,
          { region: "us-east-2" },
        ),
      ],
      ["flow-log delete", cfn("DeleteStack", { stackName: "wardensec-flowlogs" }, ADMIN, { region: "us-east-2" })],
      // warden edge stop: a change set on the previous template, then its execution by ARN.
      [
        "edge stop create",
        cfn(
          "CreateChangeSet",
          {
            stackName: "wardensec-edge",
            changeSetName: "wardensec-edge-stop-1",
            usePreviousTemplate: true,
            parameters: usePrevious(["EdgeEnabled", "ZoneId"], { EdgeEnabled: "no" }),
          },
          ADMIN,
        ),
      ],
      [
        "edge stop execute",
        cfn(
          "ExecuteChangeSet",
          { changeSetName: CHANGE_SET_ARN("wardensec-edge-stop-1"), stackName: STACK_ARN("wardensec-edge") },
          ADMIN,
        ),
      ],
      ["edge remove", cfn("DeleteStack", { stackName: "wardensec-edge" }, ADMIN)],
      [
        "installer-shaped call",
        cfn("UpdateStack", { stackName: "wardensec-hub", usePreviousTemplate: true }, INSTALLER),
      ],
      // Install > Parameters: one changed parameter on the previous template.
      [
        "base value",
        cfn(
          "UpdateStack",
          {
            stackName: "wardensec-base",
            usePreviousTemplate: true,
            parameters: usePrevious(["InstallId", "AlarmEmail"], { AlarmEmail: "x" }),
          },
          ADMIN,
        ),
      ],
      [
        "base NodeRoleArn",
        cfn(
          "UpdateStack",
          {
            stackName: "wardensec-base",
            usePreviousTemplate: true,
            parameters: usePrevious(["InstallId", "NodeRoleArn"], { NodeRoleArn: "x" }),
          },
          ADMIN,
        ),
      ],
      // A18 through the door: the hub's template URL and the new generation's parameters, then the ARN.
      [
        "A18 create",
        cfn(
          "CreateChangeSet",
          {
            stackName: "wardensec-hub",
            changeSetName: "wardensec-a18-0123",
            templateURL:
              "https://wardensec-release-111122223333-abcdefgh.s3.eu-central-1.amazonaws.com/wardensec-hub.yaml",
            parameters: [{ parameterKey: "AuthorityGeneration" }],
          },
          ADMIN,
        ),
      ],
      [
        "A18 execute",
        cfn(
          "ExecuteChangeSet",
          {
            changeSetName: CHANGE_SET_ARN("wardensec-a18-0123"),
            stackName: STACK_ARN("wardensec-hub"),
            clientRequestToken: "t",
          },
          ADMIN,
        ),
      ],
      // A06c's recovery: AuthorityBucket changed, every other parameter UsePreviousValue.
      [
        "A06c create",
        cfn(
          "CreateChangeSet",
          {
            stackName: "wardensec-gate",
            changeSetName: "wardensec-a06c-0123",
            usePreviousTemplate: true,
            parameters: usePrevious(["AuthorityBucket", "InstallId"], { AuthorityBucket: "x" }),
          },
          ADMIN,
        ),
      ],
      [
        "A06c execute",
        cfn(
          "ExecuteChangeSet",
          {
            changeSetName: CHANGE_SET_ARN("wardensec-a06c-0123"),
            stackName: STACK_ARN("wardensec-gate"),
            clientRequestToken: "t",
          },
          ADMIN,
        ),
      ],
      [
        "hub update",
        cfn(
          "UpdateStack",
          { stackName: "wardensec-hub", templateURL: "https://example-bucket.s3.amazonaws.com/t.yaml" },
          user("alice"),
        ),
      ],
      ["uninstall delete", cfn("DeleteStack", { stackName: "wardensec-hub" }, ADMIN)],
      ["root update", cfn("UpdateStack", { stackName: STACK_ARN("wardensec-gate"), usePreviousTemplate: true }, ROOT)],
    ];
    for (const [what, e] of cases) {
      const d = e.detail as { eventName: string; userIdentity: Who };
      const got = pages(W, e);
      expect(got, what).toHaveLength(1);
      onePage(got, d.userIdentity, d.eventName, STACK_SENTENCE, e.region as string);
    }
  });

  it("pages on each stack call it names and on none of a customer's own stacks", () => {
    for (const call of [
      "UpdateStack",
      "CreateChangeSet",
      "ExecuteChangeSet",
      "DeleteStack",
      "ContinueUpdateRollback",
      "CancelUpdateStack",
      "RollbackStack",
      "SetStackPolicy",
    ]) {
      onePage(
        pages(W, cfn(call, { stackName: "wardensec-address" }, ADMIN)),
        ADMIN,
        call,
        STACK_SENTENCE,
        "wardensec-address",
      );
      onePage(pages(W, cfn(call, { stackName: STACK_ARN("wardensec-address") }, ADMIN)), ADMIN, call, STACK_SENTENCE);
      expect(pages(W, cfn(call, { stackName: "payments-app" }, ADMIN)), call).toEqual([]);
    }
    expect(
      pages(W, cfn("UpdateStack", { stackName: "wardensec-hub" }, assumed("Admin", OTHER), { account: OTHER })),
    ).toEqual([]);
  });
});

// ---- every name each rule uses reaches the bus ----

describe("every event name the watchers use reaches the hub's trail bus", () => {
  const namesIn = (pattern: unknown, out = new Set<string>()): Set<string> => {
    if (Array.isArray(pattern)) for (const v of pattern) namesIn(v, out);
    else if (typeof pattern === "object" && pattern !== null) {
      for (const [k, v] of Object.entries(pattern)) {
        if (k !== "eventName") namesIn(v, out);
        else for (const n of v as unknown[]) if (typeof n === "string") out.add(n);
      }
    }
    return out;
  };

  it("carries every write the StackSet and stack-call watchers name through the member forwarder, from every Region", () => {
    for (const name of ["wardensec-watch-stacksets", "wardensec-watch-stack-calls"]) {
      const names = [...namesIn(byName(HUB_RULES, name).props.EventPattern)];
      expect(names.length).toBeGreaterThan(0);
      for (const n of names) {
        expect(NOISE_NAMES as readonly string[], n).not.toContain(n);
        for (const region of REGIONS) {
          const fwd = byName(forwarders(HUB, region), "wardensec-trail");
          expect(delivered(fwd, cfn(n, { stackName: "wardensec-hub" }, ADMIN, { region })), `${n} ${region}`).toBe(
            true,
          );
        }
      }
    }
  });

  it("lets every new trail-bus rule publish to the pager", () => {
    const topic = normalise(propsOf(read("wardensec-gate.yaml"), "PagerTopicPolicy").PolicyDocument as CfnValue, {
      ...hubMap,
      conditions: {},
    }) as unknown as Policy;
    for (const name of [
      "wardensec-watch-stacksets",
      "wardensec-watch-stackset-admin-role",
      "wardensec-watch-stack-calls",
    ]) {
      const verdict = evaluate(
        { identity: [SERVICE_SIDE], resource: topic },
        {
          principal: "events.amazonaws.com",
          action: "sns:Publish",
          resource: PAGER,
          resourceAccount: HUB,
          context: {
            "aws:SourceAccount": HUB,
            "aws:SourceArn": `arn:${P}:events:${REGION}:${HUB}:rule/wardensec-trail/${name}`,
          },
        },
      ).verdict;
      expect(verdict, name).toBe("allow");
    }
    // A rule of another account is not admitted.
    const foreign = evaluate(
      { identity: [SERVICE_SIDE], resource: topic },
      {
        principal: "events.amazonaws.com",
        action: "sns:Publish",
        resource: PAGER,
        resourceAccount: HUB,
        context: { "aws:SourceAccount": OTHER, "aws:SourceArn": `arn:${P}:events:${REGION}:${OTHER}:rule/x` },
      },
    ).verdict;
    expect(foreign).not.toBe("allow");
  });

  it("pages an edit or delete of any new rule through the hub's existing watchers", () => {
    const lane = (HUB_T.Resources as Record<string, CfnObject>).LaneWatcherRule as CfnObject;
    const pattern = normalise((lane.Properties as CfnObject).EventPattern as CfnValue, {
      ...hubMap,
      conditions: {},
    }) as EventPattern;
    for (const name of [
      "wardensec-watch-stacksets",
      "wardensec-watch-stackset-admin-role",
      "wardensec-watch-stack-calls",
    ]) {
      for (const call of ["PutRule", "DeleteRule", "DisableRule"]) {
        expect(
          matchesEvent(pattern, record("events", call, { name, eventBusName: "wardensec-trail" }, ADMIN)),
          `${call} ${name}`,
        ).toBe(true);
      }
      for (const call of ["PutTargets", "RemoveTargets"]) {
        expect(
          matchesEvent(pattern, record("events", call, { rule: name, eventBusName: "wardensec-trail" }, ADMIN)),
          `${call} ${name}`,
        ).toBe(true);
      }
    }
    // The forwarder rule lives on each Region's default bus: its edits ride the integrity rule to the hub, and page in
    // the global Region through wardensec-watch-forwarders.
    const integrity = byName(forwarders(HUB, "us-east-2"), "wardensec-trail-integrity");
    expect(
      delivered(
        integrity,
        record("events", "DeleteRule", { name: "wardensec-trail-stackset-admin" }, ADMIN, { region: "us-east-2" }),
      ),
    ).toBe(true);
    const global = read("wardensec-hub-global.yaml");
    const fw = propsOf(global, "ForwarderWatcherRule").EventPattern as EventPattern;
    expect(
      matchesEvent(
        fw,
        record("events", "DisableRule", { name: "wardensec-trail-stackset-admin" }, ADMIN, { region: "us-east-1" }),
      ),
    ).toBe(true);
  });
});

describe("the runbook says what each page says", () => {
  it("carries each watcher's sentence with the runbook's approver terminology", () => {
    const page = readFileSync(join(import.meta.dirname, "..", "runbooks", "R-deploy-calls.md"), "utf8").replace(
      /\s+/g,
      " ",
    );
    for (const sentence of [SS_SENTENCE, ADMIN_SENTENCE, STACK_SENTENCE]) {
      expect(page).toContain(
        sentence.replace("a keeper-approved", "an approver-signed").replace("keeper-approved", "approver-signed"),
      );
    }
  });
});
