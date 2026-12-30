import { describe, expect, it } from "vitest";
import { type CfnObject, type CfnValue, type NormaliseMap, normalise } from "../../tools/cfn.js";
import { type EventPattern, matchesEvent } from "../../tools/event-match.js";
import { loadTemplate, TEMPLATES } from "../../tools/policy-docs.js";
import { pagerSubject } from "../awslite/pager-subject.js";
import { notification } from "../notify/__fixtures__/notification.js";
import { deliver } from "../notify/deliver.js";
import type { Notification } from "../notify/destination.js";
import { emailDestination } from "../notify/email.js";
import {
  INSTALL_DAY_MAILS,
  isWardenSubject,
  MAX_INSTALL_DAY_EMAILS,
  MAX_INSTALL_DAY_INCIDENT_PAGES,
  pageTextProblems,
  SNS_DEFAULT_SUBJECT,
} from "./alert-budget.js";

// One ECS install day, replayed against every shipped watcher: the setup
// session's deploy windows, CloudFormation's own writes as the deploy role, the setup's and the gate's stack calls,
// ECS registering the console's targets and the first operator's creation. The calls are CloudTrail records shaped
// as AWS documents them; each is matched with tools/event-match.ts against every EventBridge rule of every template.

type Obj = { [k: string]: CfnValue };
// A CloudTrail record or an EventBridge event, as the matcher reads it.
type Ev = { [k: string]: unknown };
const P = "<P>";
const ACCOUNT = "<HUB_ACCT>";
const REGION = "<REGION>";
const role = (name: string) => `arn:${P}:iam::${ACCOUNT}:role/${name}`;
// The deploy role's name ends in the suffix its generation gives it: every value the templates allow is replayed.
const DEPLOY_ROLE_SUFFIXES = ["", "V2"] as const;
type DeployRoleSuffix = (typeof DEPLOY_ROLE_SUFFIXES)[number];
const SUFFIX = "<DEPLOY_ROLE_SUFFIX>";
const DEPLOY_ROLE = `Wardensec-Deploy${SUFFIX}`;
const withSuffix = (event: Ev, suffix: DeployRoleSuffix): Ev =>
  JSON.parse(JSON.stringify(event).replaceAll(SUFFIX, suffix)) as Ev;

// What each template's rules look like once rendered: the policy maps' own placeholders, every rule of every
// condition (a page under any hosting counts), and the ECS install's edge, which has no load balancer controller.
const OVERRIDES: Record<string, { refs?: Record<string, string | string[]>; conditions?: Record<string, boolean> }> = {
  edge: { refs: { ControllerRoleArn: "" }, conditions: { HasControllerRole: false, HasPagerTopic: true } },
};

interface Watcher {
  readonly template: string;
  readonly id: string;
  readonly name: string;
  readonly pattern: EventPattern;
  readonly paths: Obj;
  readonly text: string;
}

function watchers(suffix: DeployRoleSuffix): Watcher[] {
  const out: Watcher[] = [];
  for (const t of TEMPLATES) {
    const resources = (loadTemplate(t) as CfnObject).Resources as Record<string, Obj>;
    const over = OVERRIDES[t.name] ?? {};
    const refs: Record<string, string | string[]> = { ...t.map.refs, ...over.refs, DeployRoleSuffix: suffix };
    const map: NormaliseMap = {
      ...t.map,
      refs: new Proxy(refs, { get: (o, k: string) => o[k] ?? `<${k}>` }),
      getAtts: new Proxy({ ...t.map.getAtts }, { get: (o, k: string) => o[k] ?? `<${k}>` }),
      conditions: new Proxy({ ...t.map.conditions, ...over.conditions }, { get: (o, k: string) => o[k] ?? true }),
    };
    for (const [id, r] of Object.entries(resources)) {
      if (r.Type !== "AWS::Events::Rule") continue;
      const props = normalise(r.Properties as CfnValue, map) as Obj;
      for (const target of (props.Targets ?? []) as Obj[]) {
        const transformer = target.InputTransformer as Obj | undefined;
        if (transformer === undefined) continue;
        out.push({
          template: t.name,
          id,
          name: String(props.Name),
          pattern: props.EventPattern as EventPattern,
          paths: (transformer.InputPathsMap ?? {}) as Obj,
          text: JSON.parse(String(transformer.InputTemplate)) as string,
        });
      }
    }
  }
  return out;
}

// A role session: the gate's, the setup's, CloudFormation's as the deploy role, ECS's own service role.
const assumed = (arn: string, invokedBy?: string): Ev => ({
  type: "AssumedRole",
  principalId: "AROAEXAMPLE:session",
  arn: `arn:${P}:sts::${ACCOUNT}:assumed-role/${arn.split("/").pop()}/session`,
  accountId: ACCOUNT,
  sessionContext: { sessionIssuer: { type: "Role", arn, accountId: ACCOUNT, userName: arn.split("/").pop() } },
  ...(invokedBy === undefined ? {} : { invokedBy }),
});
const DEPLOY = assumed(role(DEPLOY_ROLE), "cloudformation.amazonaws.com");
const INSTALLER = assumed(role("Wardensec-Installer"));
const BOOTSTRAP = assumed(role("Wardensec-BootstrapDeployment"));
const FUSE_CLOCK = assumed(role("Wardensec-Applier-Fuse"));
const GATE = assumed(role("Wardensec-Gate"));
const ECS = assumed(role("aws-service-role/ecs.amazonaws.com/AWSServiceRoleForECS"), "ecs.amazonaws.com");
const STRANGER = assumed(role("ops-admin"));
const IAM_USER: Ev = { type: "IAMUser", arn: `arn:${P}:iam::${ACCOUNT}:user/alex`, accountId: ACCOUNT };

const call = (service: string, eventName: string, requestParameters: Ev, userIdentity: Ev): Ev => ({
  source: `aws.${service}`,
  "detail-type": "AWS API Call via CloudTrail",
  account: ACCOUNT,
  region: REGION,
  detail: { eventSource: `${service}.amazonaws.com`, eventName, requestParameters, userIdentity },
});
const status = (stack: string, s: string): Ev => ({
  source: "aws.cloudformation",
  "detail-type": "CloudFormation Stack Status Change",
  account: ACCOUNT,
  region: REGION,
  detail: {
    "stack-id": `arn:${P}:cloudformation:${REGION}:${ACCOUNT}:stack/${stack}/0f0f`,
    "status-details": { status: s },
  },
});

const DEPLOY_POLICIES = [1, 2, 3, 4, 5, 6].map((n) => `arn:${P}:iam::${ACCOUNT}:policy/Wardensec-Deploy-Ecs-${n}`);
const DEPLOY_FUSE = `arn:${P}:iam::${ACCOUNT}:policy/Wardensec-Deploy-Ecs-Fuse`;
const LEASE = "wardensec:window:admin:0123456789abcdef";
const MARK = "wardensec:window:stack:0123456789abcdef";
const iam = (eventName: string, rp: Ev, who: Ev) => call("iam", eventName, rp, who);

// The approved setup's deployment session opens a deploy window, CloudFormation does the stack's work as the deploy
// role, and the session closes the window. The installer role may make none of these calls (wardensec-base.yaml), so
// it is never the one opening a window here.
function window(stack: string): Ev[] {
  return [
    iam("TagRole", { roleName: DEPLOY_ROLE, tags: [LEASE, MARK].map((key) => ({ key, value: "1" })) }, BOOTSTRAP),
    iam("CreatePolicyVersion", { policyArn: DEPLOY_FUSE, setAsDefault: true }, FUSE_CLOCK),
    iam("DeletePolicyVersion", { policyArn: DEPLOY_FUSE, versionId: "v1" }, FUSE_CLOCK),
    iam("AttachRolePolicy", { roleName: DEPLOY_ROLE, policyArn: DEPLOY_FUSE }, BOOTSTRAP),
    ...DEPLOY_POLICIES.map((policyArn) => iam("AttachRolePolicy", { roleName: DEPLOY_ROLE, policyArn }, BOOTSTRAP)),
    call("cloudformation", "CreateChangeSet", { stackName: stack, changeSetName: "wd-setup-1" }, BOOTSTRAP),
    call("cloudformation", "ExecuteChangeSet", { stackName: stack, changeSetName: "wd-setup-1" }, BOOTSTRAP),
    ...DEPLOY_POLICIES.map((policyArn) => iam("DetachRolePolicy", { roleName: DEPLOY_ROLE, policyArn }, BOOTSTRAP)),
    iam("DetachRolePolicy", { roleName: DEPLOY_ROLE, policyArn: DEPLOY_FUSE }, BOOTSTRAP),
    iam("UntagRole", { roleName: DEPLOY_ROLE, tagKeys: [LEASE, MARK] }, BOOTSTRAP),
  ];
}

const POOL = "<REGION>_<POOL_SUFFIX>";
const TARGET_GROUP = `arn:${P}:elasticloadbalancing:${REGION}:${ACCOUNT}:targetgroup/wardensec-edge-console/0f0f`;
const LOAD_BALANCER = `arn:${P}:elasticloadbalancing:${REGION}:${ACCOUNT}:loadbalancer/app/wardensec-<INSTALL_ID>-e999999999999/0f0f`;

const behindConsole = (service: string, cluster: string): Ev => ({
  serviceName: service,
  cluster,
  loadBalancers: [{ targetGroupArn: TARGET_GROUP, containerName: "container", containerPort: 8080 }],
});
const CONSOLE_SERVICE = behindConsole("wardensec-console", "wardensec");
// A blue/green service that serves from its own group and names the console's as the one its next revision moves to.
const alternateBehindConsole = (service: string, cluster: string): Ev => ({
  serviceName: service,
  cluster,
  loadBalancers: [
    {
      targetGroupArn: `arn:${P}:elasticloadbalancing:${REGION}:${ACCOUNT}:targetgroup/shop-web/0f0f`,
      containerName: "container",
      containerPort: 8080,
      advancedConfiguration: { alternateTargetGroupArn: TARGET_GROUP },
    },
  ],
});

// CloudFormation's own writes while it builds the hub, the edge and the global stack, as the deploy role.
const STACK_WORK: Ev[] = [
  iam("PutRolePolicy", { roleName: "Wardensec-Console", policyName: "console" }, DEPLOY),
  iam(
    "AttachRolePolicy",
    { roleName: "Wardensec-Hub-ReadOnly", policyArn: `arn:${P}:iam::${ACCOUNT}:policy/Wardensec-ReadExtras` },
    DEPLOY,
  ),
  iam("TagRole", { roleName: "Wardensec-Authority-Notary", tags: [{ key: "product", value: "wardensec" }] }, DEPLOY),
  iam("UpdateAssumeRolePolicy", { roleName: "wardensec-pod-scanner", policyDocument: "{}" }, DEPLOY),
  iam(
    "CreatePolicyVersion",
    { policyArn: `arn:${P}:iam::${ACCOUNT}:policy/Wardensec-ReadExtras`, setAsDefault: true },
    DEPLOY,
  ),
  call("lambda", "UpdateFunctionConfiguration20150331v2", { functionName: "wardensec-authority-notary" }, DEPLOY),
  call("lambda", "PublishVersion20150331", { functionName: "wardensec-signer" }, DEPLOY),
  call("s3", "PutBucketPolicy", { bucketName: "<AUTHORITY_BUCKET>" }, DEPLOY),
  call("events", "PutRule", { name: "wardensec-lane-in", eventBusName: "wardensec-trail" }, DEPLOY),
  call(
    "sqs",
    "SetQueueAttributes",
    { queueUrl: `https://sqs.${REGION}.amazonaws.com/${ACCOUNT}/wardensec-lane` },
    DEPLOY,
  ),
  call("route53", "ChangeResourceRecordSets", { hostedZoneId: "<EDGE_ZONE_IDS>" }, DEPLOY),
  call("elasticloadbalancing", "CreateListener", { loadBalancerArn: LOAD_BALANCER }, DEPLOY),
  call("elasticloadbalancing", "ModifyTargetGroupAttributes", { targetGroupArn: TARGET_GROUP }, DEPLOY),
  call("cognito-idp", "UpdateUserPoolClient", { userPoolId: POOL }, DEPLOY),
  call("cognito-idp", "AdminCreateUser", { userPoolId: POOL }, DEPLOY),
];

const INSTALL_DAY: Ev[] = [
  call(
    "cloudformation",
    "CreateChangeSet",
    { stackName: "wardensec-gate", changeSetName: "wd-bootstrap-1" },
    BOOTSTRAP,
  ),
  ...["wardensec-hub", "wardensec-edge", "wardensec-hub-global"].flatMap(window),
  ...STACK_WORK,
  call("ecs", "CreateService", CONSOLE_SERVICE, DEPLOY),
  ...["RegisterTargets", "DeregisterTargets"].map((name) =>
    call("elasticloadbalancing", name, { targetGroupArn: TARGET_GROUP }, ECS),
  ),
  ...["RegisterTargets", "DeregisterTargets"].map((name) =>
    call("elasticloadbalancing", name, { targetGroupArn: TARGET_GROUP }, DEPLOY),
  ),
  call(
    "cloudformation",
    "ExecuteChangeSet",
    {
      changeSetName: `arn:${P}:cloudformation:${REGION}:${ACCOUNT}:changeSet/wd-gate-0f0f/0f0f`,
      stackName: "wardensec-hub",
    },
    GATE,
  ),
  status("wardensec-hub", "CREATE_COMPLETE"),
];

// What an install day still pages, on purpose: each stack's durable completion event, which no call
// record can stand in for; and the install service's directory writes, which stay watched because nothing yet proves
// one approved. ECS or CloudFormation registering the console's targets pages nobody: the call that points a service
// at them does.
const STILL_PAGED: readonly (readonly [Ev, string])[] = [
  ...["wardensec-hub", "wardensec-edge", "wardensec-hub-global"].map(
    (stack) => [status(stack, "UPDATE_COMPLETE"), "wardensec-watch-stacks"] as const,
  ),
  [call("cognito-idp", "AdminCreateUser", { userPoolId: POOL }, GATE), "wardensec-edge-w3-user-pool"],
];

// HIGH 1-3 of the review: the exemptions cover CloudFormation acting as the deploy role and nothing else.
const WINDOW_BY_INSTALLER: Ev[] = [
  iam("AttachRolePolicy", { roleName: DEPLOY_ROLE, policyArn: DEPLOY_POLICIES[0] }, INSTALLER),
  iam("TagRole", { roleName: DEPLOY_ROLE, tags: [{ key: LEASE, value: "1" }] }, INSTALLER),
];
const DIRECT = assumed(role(DEPLOY_ROLE), "lambda.amazonaws.com");
const BARE = assumed(role(DEPLOY_ROLE));
const DEPLOY_DIRECT: (readonly [string, Ev, string])[] = [
  [
    "console role policy",
    iam("PutRolePolicy", { roleName: "Wardensec-Console", policyName: "x" }, DIRECT),
    "wardensec-watch-iam-roles",
  ],
  [
    "Warden policy",
    iam("CreatePolicyVersion", { policyArn: `arn:${P}:iam::${ACCOUNT}:policy/Wardensec-ReadExtras` }, BARE),
    "wardensec-watch-iam-policies",
  ],
  [
    "notary",
    call("lambda", "UpdateFunctionConfiguration20150331v2", { functionName: "wardensec-authority-notary" }, BARE),
    "wardensec-watch-notary",
  ],
  ["user pool", call("cognito-idp", "UpdateUserPool", { userPoolId: POOL }, BARE), "wardensec-edge-w3-user-pool"],
  [
    "load balancer",
    call("elasticloadbalancing", "CreateListener", { loadBalancerArn: LOAD_BALANCER }, DIRECT),
    "wardensec-edge-w1-load-balancer",
  ],
  [
    "console zone",
    call("route53", "ChangeResourceRecordSets", { hostedZoneId: "<EDGE_ZONE_IDS>" }, BARE),
    "wardensec-watch-edge-zones",
  ],
];
const GATE_DIRECTORY: Ev[] = [
  "UpdateUserPool",
  "SetUserPoolMfaConfig",
  "UpdateUserPoolClient",
  "CreateUserPoolClient",
  "DeleteUserPoolClient",
  "AdminDeleteUser",
  "AdminCreateUser",
  "DeleteUserPool",
].map((name) => call("cognito-idp", name, { userPoolId: POOL }, GATE));

const isNotice = (w: Watcher) => w.text.startsWith("Notice:");

it("replays every deploy role suffix the templates allow", () => {
  const declared = TEMPLATES.map((t) => ((loadTemplate(t) as CfnObject).Parameters as Obj | undefined) ?? {})
    .map((parameters) => parameters.DeployRoleSuffix as Obj | undefined)
    .filter((parameter) => parameter !== undefined);
  expect(declared.length).toBeGreaterThan(0);
  for (const parameter of declared) expect(parameter.AllowedValues).toEqual([...DEPLOY_ROLE_SUFFIXES]);
});

describe.each(DEPLOY_ROLE_SUFFIXES)("the install-day alert budget, deploy role suffix '%s'", (suffix) => {
  const WATCHERS = watchers(suffix);
  const pagesFor = (event: Ev): Watcher[] => WATCHERS.filter((w) => matchesEvent(w.pattern, withSuffix(event, suffix)));

  it("renders every shipped watcher that mails someone", () => {
    expect(WATCHERS.length).toBeGreaterThanOrEqual(40);
    expect(new Set(WATCHERS.map((w) => w.name))).toContain("wardensec-watch-iam-roles");
  });

  it("the calls of Warden's own deployment roles on an install day page nobody", () => {
    const pages = INSTALL_DAY.flatMap((e) =>
      pagesFor(e)
        .filter((w) => !isNotice(w))
        .map((w) => w.name),
    );
    expect(pages).toEqual([]);
    expect(pages.length).toBeLessThanOrEqual(MAX_INSTALL_DAY_INCIDENT_PAGES);
  });

  // The status watcher's one fixed text holds for each status it matches, an update's completion included.
  it("words the stack status page for an update as truly as for a delete or a rollback", () => {
    for (const s of ["UPDATE_COMPLETE", "DELETE_IN_PROGRESS", "ROLLBACK_COMPLETE"]) {
      const [page, ...more] = pagesFor(status("wardensec-hub", s));
      expect(more, s).toEqual([]);
      expect(page?.text, s).toBe(
        "Warden: watch-stacks. One of Warden's stacks finished an update, started a delete or rolled back. Next: if it was not an install, an upgrade or a change you approved, open runbook R-deploy-calls in your Warden console; warden status prints its address.",
      );
    }
  });

  it("pages exactly the reviewed events an install day still raises, each once", () => {
    for (const [event, watcher] of STILL_PAGED)
      expect(
        pagesFor(event)
          .filter((w) => !isNotice(w))
          .map((w) => w.name),
      ).toEqual([watcher]);
  });

  it.each<readonly [string, Ev, string]>([
    [
      "an IAM user attaching a policy to the deploy role",
      iam("AttachRolePolicy", { roleName: DEPLOY_ROLE, policyArn: DEPLOY_POLICIES[0] }, IAM_USER),
      "wardensec-watch-iam-roles",
    ],
    [
      "the setup's deployment session attaching a policy outside the deploy sets",
      iam(
        "AttachRolePolicy",
        { roleName: DEPLOY_ROLE, policyArn: `arn:${P}:iam::aws:policy/AdministratorAccess` },
        BOOTSTRAP,
      ),
      "wardensec-watch-deploy-attachments",
    ],
    ...WINDOW_BY_INSTALLER.map(
      (e) =>
        [
          `the installer role making a window call (${String((e.detail as Ev).eventName)})`,
          e,
          "wardensec-watch-iam-roles",
        ] as const,
    ),
    ...DEPLOY_DIRECT.map(
      ([what, e, w]) => [`the deploy role's session invoked by anything but CloudFormation: ${what}`, e, w] as const,
    ),
    ...GATE_DIRECTORY.map(
      (e) =>
        [
          `the install service ${String((e.detail as Ev).eventName)} on the console's user pool`,
          e,
          "wardensec-edge-w3-user-pool",
        ] as const,
    ),
    ...["CreateService", "UpdateService", "CreateTaskSet"].map(
      (name) =>
        [
          `another role pointing its own ECS service at the console's targets with ${name}`,
          call("ecs", name, behindConsole("shop", "shop"), STRANGER),
          "wardensec-edge-w2-registrations",
        ] as const,
    ),
    ...["CreateService", "UpdateService", "CreateTaskSet"].map(
      (name) =>
        [
          `another role naming the console's targets as its service's alternate group with ${name}`,
          call("ecs", name, alternateBehindConsole("shop", "shop"), STRANGER),
          "wardensec-edge-w2-registrations",
        ] as const,
    ),
    ...["RegisterTargets", "DeregisterTargets"].flatMap((name) =>
      (
        [
          ["on its own", BARE],
          ["through another service", DIRECT],
        ] as const
      ).map(
        ([how, who]) =>
          [
            `the deploy role's session making ${name} on the console's targets ${how}`,
            call("elasticloadbalancing", name, { targetGroupArn: TARGET_GROUP }, who),
            "wardensec-edge-w2-registrations",
          ] as const,
      ),
    ),
    [
      "the deploy role's session pointing an ECS service at the console's targets without CloudFormation",
      call("ecs", "CreateService", behindConsole("shop", "shop"), BARE),
      "wardensec-edge-w2-registrations",
    ],
    ["a stack completing an update", status("wardensec-hub", "UPDATE_COMPLETE"), "wardensec-watch-stacks"],
    [
      "another role writing the console role's policy",
      iam("PutRolePolicy", { roleName: "Wardensec-Console", policyName: "x" }, STRANGER),
      "wardensec-watch-iam-roles",
    ],
    ...["Wardensec-Gate", "Wardensec-Applier"].flatMap((roleName) =>
      ["PutRolePolicy", "AttachRolePolicy", "DeleteRolePermissionsBoundary", "UpdateAssumeRolePolicy"].map(
        (name) =>
          [
            `another role making ${name} on ${roleName}`,
            iam(name, { roleName }, STRANGER),
            "wardensec-watch-iam-service-roles",
          ] as const,
      ),
    ),
    ...["Wardensec-Boundary-Gate", "Wardensec-Applier-Grants"].map(
      (policy) =>
        [
          `another role changing ${policy}`,
          iam("CreatePolicyVersion", { policyArn: `arn:${P}:iam::${ACCOUNT}:policy/${policy}` }, STRANGER),
          "wardensec-watch-iam-boundaries",
        ] as const,
    ),
    [
      "another role changing a Warden policy",
      iam("CreatePolicyVersion", { policyArn: `arn:${P}:iam::${ACCOUNT}:policy/Wardensec-ReadExtras` }, STRANGER),
      "wardensec-watch-iam-policies",
    ],
    [
      "another role changing a Warden stack",
      call("cloudformation", "CreateChangeSet", { stackName: "wardensec-hub" }, STRANGER),
      "wardensec-watch-stack-calls",
    ],
    [
      "another role creating a console user",
      call("cognito-idp", "AdminCreateUser", { userPoolId: POOL }, STRANGER),
      "wardensec-edge-w3-user-pool",
    ],
    [
      "another role registering a console target",
      call("elasticloadbalancing", "RegisterTargets", { targetGroupArn: TARGET_GROUP }, STRANGER),
      "wardensec-edge-w2-registrations",
    ],
    [
      "another role changing the signer",
      call("lambda", "PublishVersion20150331", { functionName: "wardensec-signer" }, STRANGER),
      "wardensec-edge-w7-signer",
    ],
    [
      "another role changing the lane",
      call("events", "PutRule", { name: "x", eventBusName: "wardensec-trail" }, STRANGER),
      "wardensec-watch-lane",
    ],
    [
      "another role changing the authority bucket",
      call("s3", "PutBucketPolicy", { bucketName: "<AUTHORITY_BUCKET>" }, STRANGER),
      "wardensec-watch-authority-bucket",
    ],
    [
      "another role changing the console's zone",
      call("route53", "ChangeResourceRecordSets", { hostedZoneId: "<EDGE_ZONE_IDS>" }, STRANGER),
      "wardensec-watch-edge-zones",
    ],
    ["a stack starting a delete", status("wardensec-hub", "DELETE_IN_PROGRESS"), "wardensec-watch-stacks"],
  ])("still pages for %s", (_what, event, watcher) => {
    expect(pagesFor(event).map((w) => w.name)).toContain(watcher);
  });

  it("every page and notice says what changed, without internal words, and one next act", () => {
    const problems = WATCHERS.flatMap((w) => pageTextProblems(w.text).map((p) => `${w.template}/${w.name}: ${p}`));
    expect(problems).toEqual([]);
    for (const w of WATCHERS) expect(w.text, w.name).toMatch(/^(Warden: |Notice: )/);
  });

  it.each([
    ["lane", "R-14", { resource: "name", bus: "eventBusName", rule: "rule", queue: "queueUrl" }],
    ["sbom", "R-01", { resource: "functionName", role: "roleName" }],
  ] as const)("prints CloudTrail context for every watch-%s resource shape", (tag, book, fields) => {
    const rows = WATCHERS.filter((w) => w.name === `wardensec-watch-${tag}`);
    expect(rows).toHaveLength(1);
    for (const { paths, text } of rows) {
      expect(paths).toEqual({
        account: "$.account",
        region: "$.region",
        time: "$.time",
        eventName: "$.detail.eventName",
        actor: "$.detail.userIdentity.arn",
        principal: "$.detail.userIdentity.principalId",
        service: "$.detail.userIdentity.invokedBy",
        ...Object.fromEntries(Object.entries(fields).map(([k, v]) => [k, `$.detail.requestParameters.${v}`])),
      });
      for (const key of Object.keys(paths)) expect(text).toContain(`<${key}>`);
      expect(text).toContain("UTC time: <time>");
      expect(text).toContain(`runbook ${book}`);
    }
  });

  it("counts notices as well as pages when replaying approved setup calls", () => {
    const deliveries = INSTALL_DAY.map(pagesFor);
    for (const matches of deliveries) expect(matches.length).toBeLessThanOrEqual(1);
    // Reserve one slot for the first scan's operations-notice mail; consolidating the legacy notice alarm is tracked under .
    expect(INSTALL_DAY_MAILS.length + 1 + deliveries.flat().length).toBeLessThanOrEqual(6);
  });

  it("the install day's own mails fit the budget, each under a Warden subject", () => {
    expect(INSTALL_DAY_MAILS.length).toBeLessThanOrEqual(MAX_INSTALL_DAY_EMAILS);
    const base = loadTemplate(TEMPLATES.find((t) => t.name === "base") as (typeof TEMPLATES)[number]) as CfnObject;
    const pool = Object.values(base.Resources as Record<string, Obj>).find((r) => r.Type === "AWS::Cognito::UserPool");
    expect(pool).toBeDefined();
    const invite = (((pool as Obj).Properties as Obj).AdminCreateUserConfig as Obj).InviteMessageTemplate as Obj;
    expect(isWardenSubject(String(invite.EmailSubject))).toBe(true);
    expect(String(invite.EmailSubject)).toMatch(/^Warden/);
  });
});

describe("every mail Warden publishes carries its own subject", () => {
  it("refuses a publish with no subject, a blank one or SNS's default, before it is sent", () => {
    for (const subject of [undefined, "", "   ", SNS_DEFAULT_SUBJECT])
      expect(() => pagerSubject(subject)).toThrow(/subject/);
    expect(pagerSubject("Warden: alert destination added")).toBe("Warden: alert destination added");
  });

  const KINDS: Notification[] = [
    notification(),
    { kind: "self", summary: "Watchdog alarm opened.", links: [], lines: ["Open Health in the console."] },
    { kind: "ember", summary: "A canary was touched.", links: [] },
  ];
  it.each(KINDS.map((n) => [n.kind, n] as const))(
    "a %s notification is mailed under a Warden subject",
    async (_k, n) => {
      const sent: { subject: string }[] = [];
      const dest = emailDestination({
        topicArn: "arn:aws:sns:us-east-1:111122223333:wardensec-pager",
        publish: (input) => {
          sent.push({ subject: pagerSubject(input.subject) });
          return Promise.resolve({ MessageId: "m1" });
        },
      });
      const out = await deliver(dest, n, {
        packs: ["core"],
        canaries: ["wardensec-canary-7QmZ"],
        allowed_links: ["https://"],
      });
      expect(out.status).toBe("delivered");
      expect(sent).toHaveLength(1);
      for (const { subject } of sent) {
        expect(isWardenSubject(subject)).toBe(true);
        expect(subject).toMatch(/^Warden[ :]/);
        expect(subject).not.toMatch(/undefined/);
      }
    },
  );
});
