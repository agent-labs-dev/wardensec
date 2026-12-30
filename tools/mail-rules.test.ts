import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { MAX_SCOPE } from "../src/authority/kernel/genesiscarry.js";
import { ACCT, context, event } from "../src/lane/rules/__fixtures__/lane.js";
import { lr11 } from "../src/lane/rules/lr-11.js";
import { type CfnObject, parseTemplate } from "./cfn.js";
import { CAPS, sizedTemplateDocs } from "./policy-docs.js";
import { type AttributeFilter, snsDelivers } from "./sns-filter.js";

// An EventBridge rule sends one mail for each event it takes, and nothing holds it back. Any key of the account can make
// refused calls as often as it likes. AWS switches off a mail address that gets more than 10 messages a second:
// https://docs.aws.amazon.com/sns/latest/dg/sns-email-notifications.html
// So a rule that sends mail takes only calls that worked. An exception needs its reason here.
const TAKES_MORE: Readonly<Record<string, string>> = {
  LedgerProtectionRule:
    "Only a caller with the right to delete the ledger log group is stopped by its protection, so that attempt is the news. A call denied for want of the right does not match.",
  ActedPageRule: "Only a session of Defend's own roles matches, so no other key can trigger it.",
  StackWatcherRule: "It reads CloudFormation's status events, not calls: a refused call changes no stack.",
};

const DIR = join(import.meta.dirname, "..", "infra", "cloudformation");
const resources = readdirSync(DIR)
  .filter((file) => file.endsWith(".yaml"))
  .flatMap((file) =>
    Object.entries(
      (parseTemplate(readFileSync(join(DIR, file), "utf8")).Resources ?? {}) as Record<string, CfnObject>,
    ).map(([id, r]) => ({ file, id, type: r.Type, props: (r.Properties ?? {}) as CfnObject })),
  );

const topics = new Set(resources.filter(({ type }) => type === "AWS::SNS::Topic").map(({ id }) => id));

/** Whether a target's ARN is a topic: one the template makes, one it is given, or one named by a written ARN. */
function namesTopic(arn: unknown): boolean {
  if (typeof arn === "string") return arn.includes(":sns:");
  if (Array.isArray(arn)) return arn.some(namesTopic);
  if (typeof arn !== "object" || arn === null) return false;
  return Object.entries(arn).some(([key, value]) =>
    key === "Ref" ? topics.has(String(value)) || String(value).endsWith("TopicArn") : namesTopic(value),
  );
}

type Leaves = Readonly<Record<string, readonly unknown[]>>;

/** Each way an event can match the pattern: its matchers by path, with every $or and every !If branch taken apart. */
function ways(pattern: unknown, path = ""): Leaves[] {
  if (Array.isArray(pattern)) return [{ [path]: pattern }];
  const [only, choice] = Object.entries(pattern as object)[0] ?? [];
  if (only === "Fn::If") return (choice as unknown[]).slice(1).flatMap((branch) => ways(branch, path));
  if (only === "Ref" || only?.startsWith("Fn::")) return [{ [path]: [pattern] }];
  return Object.entries(pattern as object).reduce<Leaves[]>(
    (sofar, [key, value]) => {
      const next =
        key === "$or"
          ? (value as unknown[]).flatMap((branch) =>
              typeof branch === "object" && branch !== null && "Fn::If" in branch
                ? (branch["Fn::If"] as CfnObject[])
                    .slice(1)
                    .filter((b) => JSON.stringify(b) !== '{"Ref":"AWS::NoValue"}')
                    .flatMap((b) => ways(b, path))
                : ways(branch, path),
            )
          : ways(value, path === "" ? key : `${path}.${key}`);
      return sofar.flatMap((left) =>
        next.map((right) => {
          const both: Record<string, readonly unknown[]> = { ...left };
          // EventBridge puts the matchers of one path into one list, wherever in the pattern they stand.
          for (const [at, any] of Object.entries(right)) both[at] = [...(both[at] ?? []), ...any];
          return both;
        }),
      );
    },
    [{}],
  );
}

// A pattern this close to the limit has no room for one more name, and then fails only where the names are longest.
const ROOM = 40;

const takesOnlyWorked = (pattern: unknown): boolean =>
  ways(pattern).every((way) => JSON.stringify(way["detail.errorCode"]) === JSON.stringify([{ exists: false }]));

const mailRules = resources.filter(
  ({ type, props }) =>
    type === "AWS::Events::Rule" && ((props.Targets ?? []) as CfnObject[]).some(({ Arn }) => namesTopic(Arn)),
);

describe("the EventBridge rules that send mail", () => {
  it("finds them in each template that has some", () => {
    const count = Object.fromEntries(
      [...new Set(mailRules.map(({ file }) => file))].map((file) => [
        file,
        mailRules.filter((r) => r.file === file).length,
      ]),
    );
    expect(count).toEqual({
      "wardensec-defend.yaml": 4,
      "wardensec-edge.yaml": 9,
      "wardensec-hub-global.yaml": 10,
      "wardensec-hub.yaml": 22,
    });
  });

  it.each(mailRules.map((r) => [r.id, r] as const))("%s sends no mail for a refused call", (id, { file, props }) => {
    const reason = TAKES_MORE[id];
    if (reason === undefined) expect(takesOnlyWorked(props.EventPattern), `${file} ${id}`).toBe(true);
    else expect(takesOnlyWorked(props.EventPattern), `${id} takes only calls that worked: remove it here`).toBe(false);
  });

  it("names only rules that exist as exceptions", () => {
    expect(Object.keys(TAKES_MORE).filter((id) => !mailRules.some((r) => r.id === id))).toEqual([]);
  });

  it("keeps every pattern inside EventBridge's limit, with room, at the longest names an install can have", () => {
    const sized = sizedTemplateDocs();
    // The sizes hold two accounts of Defend's scope. A signature may name MAX_SCOPE of them.
    const moreAccounts = (MAX_SCOPE - 2) * '"000000000000",'.length;
    const scoped: string[] = [];
    for (const { file, id, props } of mailRules) {
      const doc = sized.find((d) => `wardensec-${d.template}.yaml` === file && d.logicalId === id);
      expect(doc?.size, `${file} ${id}`).toBeGreaterThan(0);
      const byScope = JSON.stringify(props.EventPattern).includes('{"Ref":"DefendAccounts"}');
      if (byScope) scoped.push(id);
      expect((doc?.size ?? 0) + (byScope ? moreAccounts : 0), `${file} ${id}`).toBeLessThanOrEqual(
        CAPS.eventPattern - ROOM,
      );
    }
    expect(scoped).toEqual(["ActedPageRule", "SpokeWatcherRule"]);
    expect(CAPS.eventPattern).toBe(2048);
  });

  it("sees a branch that lets a refused call through", () => {
    const worked = { errorCode: [{ exists: false }] };
    expect(takesOnlyWorked({ detail: worked, $or: [{ source: ["a"] }, { detail: { eventName: ["b"] } }] })).toBe(true);
    expect(takesOnlyWorked({ $or: [{ detail: worked }, { detail: { eventName: ["b"] } }] })).toBe(false);
    expect(takesOnlyWorked({ detail: worked, $or: [{ detail: { errorCode: ["AccessDenied"] } }] })).toBe(false);
    expect(takesOnlyWorked({ "Fn::If": ["On", { detail: worked }, { detail: { eventName: ["b"] } }] })).toBe(false);
  });
});

const REQUEST = "detail.requestParameters.";

/** The request fields a pattern matches on, each with the service that writes it and its matchers. */
function requestFields(pattern: unknown): { field: string; matchers: readonly unknown[] }[] {
  return ways(pattern).flatMap((way) =>
    Object.entries(way)
      .filter(([path]) => path.startsWith(REQUEST))
      .flatMap(([path, matchers]) =>
        (way.source ?? []).map((source) => ({
          field: `${String(source).replace("aws.", "")}.${path.slice(REQUEST.length)}`,
          matchers,
        })),
      ),
  );
}

const arn = (service: string, rest: string) => `arn:aws:${service}:us-east-1:${ACCT}:${rest}`;
const role = `arn:aws:iam::${ACCT}:role/`;
// The request fields the live rule for Warden's own resources (LR-11) reads, each with an id the inventory lists, and
// what the call writes where that is not the id itself.
const READ_LIVE: Readonly<Record<string, string | readonly [listed: string, written: string]>> = {
  "acm.certificateArn": arn("acm", "certificate/0b1c2d3e-1111-4222-8333-444455556666"),
  "ec2.DeleteVpcEndpointsRequest.VpcEndpointId": "vpce-0a1b2c3d4e5f60718",
  "ec2.DeleteVpcEndpointsRequest.VpcEndpointId.content": "vpce-0a1b2c3d4e5f60718",
  "ec2.ModifySecurityGroupRulesRequest.GroupId": "sg-0a1b2c3d4e5f60718",
  "ec2.ModifyVpcEndpointRequest.VpcEndpointId": "vpce-0a1b2c3d4e5f60718",
  "ec2.associationId": "rtbassoc-0a1b2c3d4e5f60718",
  "ec2.groupId": "sg-0a1b2c3d4e5f60718",
  "ec2.resourcesSet.items.resourceId": "nat-0a1b2c3d4e5f60718",
  "ec2.routeTableId": "rtb-0a1b2c3d4e5f60718",
  "ec2.securityGroupRuleIds.items.securityGroupRuleId": "sgr-0a1b2c3d4e5f60718",
  "ec2.subnetId": "subnet-0a1b2c3d4e5f60718",
  "ec2.vpcEndpointId": "vpce-0a1b2c3d4e5f60718",
  "ec2.vpcId": "vpc-0a1b2c3d4e5f60718",
  "ecs.loadBalancers.advancedConfiguration.alternateTargetGroupArn": arn(
    "elasticloadbalancing",
    "targetgroup/wardensec-edge-console/1",
  ),
  "ecs.loadBalancers.targetGroupArn": arn("elasticloadbalancing", "targetgroup/wardensec-edge-console/1"),
  "elasticloadbalancing.listenerArn": arn("elasticloadbalancing", "listener/app/wardensec-a-e1/1/2"),
  "elasticloadbalancing.loadBalancerArn": arn("elasticloadbalancing", "loadbalancer/app/wardensec-a-e1/1"),
  "elasticloadbalancing.resourceArns": arn("elasticloadbalancing", "loadbalancer/app/wardensec-a-e1/1"),
  "elasticloadbalancing.ruleArn": arn("elasticloadbalancing", "listener-rule/app/wardensec-a-e1/1/2/3"),
  "elasticloadbalancing.rulePriorities.ruleArn": arn("elasticloadbalancing", "listener-rule/app/wardensec-a-e1/1/2/3"),
  "elasticloadbalancing.targetGroupArn": arn("elasticloadbalancing", "targetgroup/wardensec-edge-console/1"),
  "iam.policyArn": `arn:aws:iam::${ACCT}:policy/Wardensec-Boundary`,
  "iam.roleName": [`${role}Wardensec-Gate`, "Wardensec-Gate"],
  "route53.hostedZoneId": "Z0123456789ABCDEFGHIJ",
  "secretsmanager.secretId": [arn("secretsmanager", "secret:wardensec/console-aBc123"), "wardensec/console"],
  "wafv2.resourceArn": arn("elasticloadbalancing", "loadbalancer/app/wardensec-a-e1/1"),
};
// A refused call that only these fields name is reported by nobody. A field leaves this list when the live rule reads
// it. A new field in a mail rule goes into the list above, or here with its reason.
const NOT_READ_LIVE: Readonly<Record<string, readonly string[]>> = {
  "It holds a name or a URL. Warden's own services write to such resources in ordinary work, so inventoryArns leaves them out.":
    [
      "cloudformation.changeSetName",
      "cloudformation.stackDefinitions.stackName",
      "cloudformation.stackName",
      "ecr.repositoryName",
      "ecs.cluster",
      "ecs.family",
      "eks.clusterName",
      "eks.name",
      "events.eventBusName",
      "events.name",
      "events.queueUrl",
      "events.rule",
      "iam.functionName",
      "kms.aliasName",
      "lambda.functionName",
      "lambda.roleName",
      "logs.logGroupName",
      "s3.ReplicationConfiguration.Rule.Destination.Bucket",
      "s3.bucketName",
      "scheduler.GroupName",
      "scheduler.Name",
      "scheduler.ResourceArn",
      "scheduler.groupName",
      "scheduler.name",
      "scheduler.resourceArn",
      "signer.profileName",
      "sqs.eventBusName",
      "sqs.name",
      "sqs.queueUrl",
      "wafv2.name",
    ],
  "It holds an ARN or an id that LR-11 does not look at.": [
    "cognito-idp.userPoolId",
    "ecs.executionRoleArn",
    "ecs.overrides.executionRoleArn",
    "ecs.overrides.taskRoleArn",
    "ecs.service",
    "ecs.task",
    "ecs.taskDefinition",
    "ecs.taskDefinitions",
    "ecs.taskRoleArn",
    "lambda.codeSigningConfigArn",
    "lambda.role",
    "sns.subscriptionArn",
    "sns.topicArn",
  ],
  "AWS records taking a role as a read, and LR-11 judges writes.": ["sts.roleArn"],
  "The group that changes is the customer's, and a load balancer controller writes such rules in ordinary work.": [
    "ec2.ipPermissions.items.groups.items.groupId",
  ],
  "It says what the call changes and names no resource.": [
    "cloudformation.enableTerminationProtection",
    "ecs.overrides.containerOverrides.command",
    "ecs.overrides.containerOverrides.environment.name",
    "ecs.overrides.containerOverrides.environmentFiles.value",
    "iam.tagKeys",
    "iam.tags.key",
  ],
};
// Ids a stack is given as a parameter. The inventory lists what Warden's stacks made, so LR-11 knows one of these only
// where the reason says so.
const GIVEN: Readonly<Record<string, string>> = {
  AdministratorAlbSecurityGroupId: "the customer's group: not known",
  AdministratorConsoleSecurityGroupId: "the customer's group: not known",
  ClusterSecurityGroupId: "known on ECS, where a Warden stack makes it; the customer's on EKS",
  EdgeUserPoolArn: "the inventory lists the pool by its id: not known",
  EdgeWebAclArn: "the inventory lists the web ACL by its name and id: not known",
  EdgeZoneIds: "known where Warden made the zone; in the customer's zone the console's record names are known",
  ReuseEndpointIds: "the customer's endpoints: not known",
  ReuseS3EndpointId: "known on ECS, where a Warden stack makes it; the customer's on EKS",
  SpokeRoleName: "known: the lane lists this role itself (src/cli/lane.ts)",
};

describe("a refused call the mail rules leave out", () => {
  const watched = mailRules
    .filter(({ id }) => TAKES_MORE[id] === undefined)
    .flatMap(({ file, props }) => requestFields(props.EventPattern).map((f) => ({ file, ...f })));

  it("names its target in a field the live rule reads, or in one that is listed with a reason", () => {
    expect([...new Set(watched.map(({ field }) => field))].sort()).toEqual(
      [...Object.keys(READ_LIVE), ...Object.values(NOT_READ_LIVE).flat()].sort(),
    );
  });

  it.each(Object.entries(READ_LIVE))("is reported by the live rule through %s", (field, id) => {
    const [listed, written] = typeof id === "string" ? [id, id] : id;
    const [service = "", ...path] = field.split(".");
    const rp = path.reduceRight<unknown>((value, key) => ({ [key]: value }), written);
    const wrapped = path.find((key) => key.endsWith("Request"));
    const call = (name: string) =>
      lr11(
        event({
          name: wrapped === undefined ? "DeleteIt" : wrapped.replace(/Request$/, ""),
          source: `${service}.amazonaws.com`,
          rp,
          error: "AccessDenied",
        }),
        context({ ownResourceArns: new Set([name]) }),
      );
    expect(call(listed)).toEqual([
      expect.objectContaining({ severity: "critical", reason: "own_resource_write_refused" }),
    ]);
    expect(call(arn("sqs", "unrelated"))).toEqual([]);
  });

  it("says of every id a stack is given whether the live rule knows it", () => {
    const given = watched.flatMap(({ file, field, matchers }) => {
      if (READ_LIVE[field] === undefined) return [];
      const parameters = parseTemplate(readFileSync(join(DIR, file), "utf8")).Parameters as CfnObject;
      return [...JSON.stringify(matchers).matchAll(/"Ref":"(\w+)"/g)]
        .map(([, name = ""]) => name)
        .filter((name) => Object.hasOwn(parameters, name));
    });
    expect([...new Set(given)].sort()).toEqual(Object.keys(GIVEN).sort());
  });
});

/** The ids a rule names in one request field, over every way it can match. */
const idsAt = (pattern: unknown, field: string): Set<string> =>
  new Set(
    requestFields(pattern)
      .filter((f) => f.field === field)
      .flatMap(({ matchers }) => matchers.map((m) => JSON.stringify(m))),
  );

// CloudTrail writes ModifySecurityGroupRules with its group one level down. A watcher with the flat shape alone misses a
// rule edited in place.
it("names every watched security group in both request shapes, in every template", () => {
  const groups = resources
    .filter(({ type, props }) => type === "AWS::Events::Rule" && props.EventPattern !== undefined)
    .map(({ file, id, props }) => ({
      rule: `${file} ${id}`,
      flat: idsAt(props.EventPattern, "ec2.groupId"),
      wrapped: idsAt(props.EventPattern, "ec2.ModifySecurityGroupRulesRequest.GroupId"),
    }))
    .filter(({ flat, wrapped }) => flat.size + wrapped.size > 0);
  expect(groups.map(({ rule }) => rule)).toEqual([
    "wardensec-defend.yaml DefendWatcherRule",
    "wardensec-edge.yaml EdgeSecurityGroupWatcherRule",
  ]);
  for (const { rule, flat, wrapped } of groups) expect([...wrapped].sort(), rule).toEqual([...flat].sort());
});

// An endpoint's change has two request shapes, and its deletion names each id as text or as { content, tag }. Rules of one
// template share the work, so each template is judged as a whole.
it("names every watched endpoint in both shapes of a change and both forms of a deletion, in every template", () => {
  const fields = [
    "vpcEndpointId",
    "ModifyVpcEndpointRequest.VpcEndpointId",
    "DeleteVpcEndpointsRequest.VpcEndpointId",
    "DeleteVpcEndpointsRequest.VpcEndpointId.content",
  ];
  const watched = [...new Set(mailRules.map(({ file }) => file))]
    .map((file) => ({
      file,
      ids: fields.map((field) =>
        mailRules
          .filter((r) => r.file === file)
          .flatMap(({ props }) => [...idsAt(props.EventPattern, `ec2.${field}`)])
          .sort(),
      ),
    }))
    .filter(({ ids }) => ids.some((of) => of.length > 0));
  expect(watched.map(({ file }) => file)).toEqual(["wardensec-defend.yaml", "wardensec-hub.yaml"]);
  for (const { file, ids } of watched)
    fields.forEach((field, i) => {
      expect(ids[i], `${file} ${field}`).toEqual(ids[0]);
    });
});

// EventBridge and CloudWatch publish without message attributes, so a filter on any address would drop every such mail.
it("lets every address of every topic get a message without attributes", () => {
  const subscriptions = resources.filter(({ type }) => type === "AWS::SNS::Subscription");
  expect(subscriptions.length).toBeGreaterThan(15);
  expect(
    subscriptions
      .filter(({ props }) => !snsDelivers(props.FilterPolicy as AttributeFilter | undefined))
      .map(({ file, id }) => `${file} ${id}`),
  ).toEqual([]);
});
