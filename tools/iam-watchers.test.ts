import { describe, expect, it } from "vitest";
import {
  allWindowPolicies,
  DEPLOY_POLICY_COUNT,
  deployPolicyArns,
  isFusePolicy,
} from "../src/install/deploy-window.js";
import { type CfnObject, type CfnValue, evaluateConditions, type NormaliseMap, normalise } from "./cfn.js";
import { type EventPattern, matchesEvent } from "./event-match.js";
import { loadTemplate, TEMPLATES, type Template } from "./policy-docs.js";

// The global IAM watchers, judged by CloudTrail events through the one EventBridge evaluator. Wardensec-Deploy holds
// a grant only while the deploy window is open, and the gate and retire open it by attaching the generated
// Wardensec-Deploy-n policies and writing wardensec:window:* tags on the role. Exactly those calls, by exactly those
// two roles' sessions, are silent; every other change to a watched role pages, and so does every new version or delete
// of a policy the window grants.

type Obj = Record<string, unknown>;
const GLOBAL = loadTemplate(TEMPLATES.find((t) => t.name === "hub-global") as Template);
const resources = (t: CfnObject) => t.Resources as Record<string, CfnObject>;

const P = "aws";
const ACCOUNT = "111111111111";
const GLOBAL_REGION = "us-east-1";
const role = (name: string, account = ACCOUNT) => `arn:${P}:iam::${account}:role/${name}`;
const GATE = role("Wardensec-Gate");
const RETIRE = role("Wardensec-Gate-Retire");
const INSTALLER = role("Wardensec-Installer");
const ADMIN = role("Admin");
const POLICIES = deployPolicyArns(P, ACCOUNT);
const WINDOW_POLICIES = allWindowPolicies(POLICIES);
const FUSE_POLICIES = WINDOW_POLICIES.filter(isFusePolicy);
const WATCHED = [
  "Wardensec-Hub-ReadOnly",
  "Wardensec-Spoke-ReadOnly",
  "Wardensec-Authority-Notary",
  "Wardensec-Console",
  "Wardensec-Installer",
  "wardensec-pod-scanner",
  "wardensec-pod-console",
];
const VERBS = [
  "AttachRolePolicy",
  "DetachRolePolicy",
  "PutRolePolicy",
  "DeleteRolePolicy",
  "UpdateAssumeRolePolicy",
  "PutRolePermissionsBoundary",
  "DeleteRolePermissionsBoundary",
  "UpdateRole",
  "DeleteRole",
  "TagRole",
  "UntagRole",
];

function patternOf(id: string, suffix = ""): EventPattern {
  const defaults: Record<string, string | string[]> = {};
  for (const [name, p] of Object.entries(GLOBAL.Parameters as Record<string, CfnObject>)) {
    if (p.Default === undefined) continue;
    defaults[name] =
      p.Type === "CommaDelimitedList"
        ? String(p.Default)
            .split(",")
            .filter((s) => s !== "")
        : String(p.Default);
  }
  const base: Omit<NormaliseMap, "conditions"> = {
    pseudo: { "AWS::Partition": P, "AWS::AccountId": ACCOUNT, "AWS::Region": GLOBAL_REGION },
    refs: {
      ...Object.fromEntries(Object.keys(resources(GLOBAL)).map((k) => [k, k])),
      ...defaults,
      DeployRoleSuffix: suffix,
    },
    getAtts: {},
  };
  const map: NormaliseMap = { ...base, conditions: evaluateConditions(GLOBAL, base) };
  const r = resources(GLOBAL)[id] as CfnObject;
  expect(map.conditions[String(r.Condition)], id).toBe(true);
  const props = normalise(r.Properties as CfnValue, map) as CfnObject;
  return props.EventPattern as EventPattern;
}

// A Lambda's session (the gate's and retire's) and a role session in general: an assumed role whose issuer is the role.
const assumed = (roleArn: string): Obj => ({
  type: "AssumedRole",
  principalId: "AROAEXAMPLE:session",
  arn: `arn:${P}:sts::${ACCOUNT}:assumed-role/${roleArn.split("/").pop()}/session`,
  accountId: ACCOUNT,
  sessionContext: {
    sessionIssuer: { type: "Role", arn: roleArn, accountId: ACCOUNT, userName: roleArn.split("/").pop() },
  },
});
const IAM_USER: Obj = { type: "IAMUser", arn: `arn:${P}:iam::${ACCOUNT}:user/alex`, accountId: ACCOUNT };
const ROOT_USER: Obj = { type: "Root", arn: `arn:${P}:iam::${ACCOUNT}:root`, accountId: ACCOUNT };
const call = (eventName: string, requestParameters: Obj, userIdentity: Obj): Obj => ({
  source: "aws.iam",
  "detail-type": "AWS API Call via CloudTrail",
  detail: { eventSource: "iam.amazonaws.com", eventName, requestParameters, userIdentity },
});

const lease = (opener: string) => `wardensec:window:${opener}:0123456789abcdef`;
const attach = (policyArn: string, who: Obj, roleName = "Wardensec-Deploy") =>
  call("AttachRolePolicy", { roleName, policyArn }, who);
const detach = (policyArn: string, who: Obj, roleName = "Wardensec-Deploy") =>
  call("DetachRolePolicy", { roleName, policyArn }, who);
const tag = (keys: readonly string[], who: Obj, roleName = "Wardensec-Deploy") =>
  call("TagRole", { roleName, tags: keys.map((key) => ({ key, value: "1767225600" })) }, who);
const untag = (keys: readonly string[], who: Obj, roleName = "Wardensec-Deploy") =>
  call("UntagRole", { roleName, tagKeys: [...keys] }, who);

it.each(["", "V2"])("pages for unauthorized changes to the installed deploy role with suffix %j", (suffix) => {
  const roles = patternOf("IamRoleWatcherRule", suffix);
  const attachments = patternOf("DeployAttachmentsWatcherRule", suffix);
  const installed = `Wardensec-Deploy${suffix}`;
  const other = suffix === "" ? "Wardensec-DeployV2" : "Wardensec-Deploy";
  const unfamiliar = `arn:${P}:iam::${ACCOUNT}:policy/AdministratorAccess`;
  for (const [name, shouldMatch] of [
    [installed, true],
    [other, false],
  ] as const) {
    expect(matchesEvent(roles, call("PutRolePolicy", { roleName: name }, assumed(ADMIN)))).toBe(shouldMatch);
    expect(matchesEvent(roles, detach(unfamiliar, assumed(ADMIN), name))).toBe(shouldMatch);
    expect(matchesEvent(roles, tag(["other"], assumed(GATE), name))).toBe(shouldMatch);
    expect(matchesEvent(roles, untag(["other"], assumed(GATE), name))).toBe(shouldMatch);
    expect(matchesEvent(attachments, attach(unfamiliar, assumed(GATE), name))).toBe(shouldMatch);
  }
  for (const arn of WINDOW_POLICIES) {
    expect(matchesEvent(roles, attach(arn, assumed(GATE), installed))).toBe(false);
    expect(matchesEvent(attachments, attach(arn, assumed(GATE), installed))).toBe(false);
  }
});

describe("wardensec-watch-iam-roles: the deploy window's own calls by the gate and retire are silent", () => {
  const roles = patternOf("IamRoleWatcherRule");
  const attachments = patternOf("DeployAttachmentsWatcherRule");
  const pages = (event: Obj) => matchesEvent(roles, event) || matchesEvent(attachments, event);
  const OPENERS = [assumed(GATE), assumed(RETIRE)];
  const WINDOW_KEYS = [lease("gate"), "wardensec:window:stack:fedcba9876543210", "wardensec:window:idle"];

  it("does not page the gate's or retire's attach and detach of every generated policy", () => {
    expect(POLICIES).toHaveLength(DEPLOY_POLICY_COUNT);
    expect(FUSE_POLICIES).toHaveLength(2);
    for (const who of OPENERS) {
      for (const arn of WINDOW_POLICIES) {
        expect(pages(attach(arn, who)), `attach ${arn}`).toBe(false);
        expect(pages(detach(arn, who)), `detach ${arn}`).toBe(false);
      }
    }
  });

  it("does not page the gate's or retire's lease, marker and idle tags, written or removed", () => {
    for (const who of OPENERS) {
      expect(pages(tag([lease("gate")], who))).toBe(false);
      expect(pages(tag([lease("retire"), "wardensec:window:stack:fedcba9876543210"], who))).toBe(false);
      expect(pages(tag(["wardensec:window:idle"], who))).toBe(false);
      expect(pages(untag(WINDOW_KEYS, who))).toBe(false);
    }
  });

  // The installer role may make no IAM write (wardensec-base.yaml DenyIamWrites). A call of its that AWS accepts means
  // that this deny is gone, so it pages.
  it("pages an installer session making the very same calls", () => {
    const installer = assumed(INSTALLER);
    for (const arn of WINDOW_POLICIES) {
      expect(pages(attach(arn, installer)), arn).toBe(true);
      expect(pages(detach(arn, installer)), arn).toBe(true);
    }
    expect(pages(tag([lease("admin")], installer))).toBe(true);
    expect(pages(untag([lease("admin")], installer))).toBe(true);
  });

  // the approved setup's bootstrap deployment and applier open and close deploy windows exactly as the gate
  // does, and are silent for exactly those calls; the same session attaching anything else, or writing another tag, pages.
  it("is silent for the bootstrap deployment and the applier making the gate's window calls, and pages them otherwise", () => {
    for (const setup of ["Wardensec-BootstrapDeployment", "Wardensec-Applier"]) {
      const session = assumed(role(setup));
      for (const arn of WINDOW_POLICIES) {
        expect(pages(attach(arn, session)), `${setup} ${arn}`).toBe(false);
        expect(pages(detach(arn, session)), `${setup} ${arn}`).toBe(false);
      }
      expect(pages(tag([lease("admin")], session)), setup).toBe(false);
      expect(pages(untag([lease("admin")], session)), setup).toBe(false);
      expect(pages(attach(`arn:${P}:iam::aws:policy/AdministratorAccess`, session)), setup).toBe(true);
      expect(pages(tag(["owner"], session)), setup).toBe(true);
    }
  });

  it("pages any other principal attaching a generated policy or writing a window tag", () => {
    const others = [
      assumed(ADMIN),
      assumed(role("Wardensec-Deploy")),
      assumed(role("Wardensec-Gate-Kube")),
      assumed(role("Wardensec-Gate-Retire-Kube")),
      // the gate's name in another account is not the gate.
      assumed(role("Wardensec-Gate", "222222222222")),
      // a session that names the gate as its user but was issued by another role.
      { ...assumed(ADMIN), arn: `arn:${P}:sts::${ACCOUNT}:assumed-role/Wardensec-Gate/session` },
      IAM_USER,
      ROOT_USER,
      // an assumed role whose record lacks the issuer.
      { type: "AssumedRole", arn: `arn:${P}:sts::${ACCOUNT}:assumed-role/Wardensec-Gate/session` },
      // a record that names the gate as issuer but is not an assumed-role session.
      { ...IAM_USER, sessionContext: { sessionIssuer: { type: "Role", arn: GATE } } },
    ];
    for (const who of others) {
      const label = JSON.stringify(who);
      expect(pages(attach(POLICIES[0] as string, who)), label).toBe(true);
      expect(pages(detach(POLICIES[1] as string, who)), label).toBe(true);
      expect(pages(tag([lease("gate")], who)), label).toBe(true);
      expect(pages(untag([lease("gate")], who)), label).toBe(true);
    }
  });

  it("pages the gate attaching or detaching any other policy", () => {
    const outside = [
      `arn:${P}:iam::aws:policy/AdministratorAccess`,
      `arn:${P}:iam::${ACCOUNT}:policy/Wardensec-Boundary`,
      `arn:${P}:iam::${ACCOUNT}:policy/Wardensec-Deploy-${DEPLOY_POLICY_COUNT + 1}`,
      `arn:${P}:iam::${ACCOUNT}:policy/Wardensec-Deploy-1x`,
      `arn:${P}:iam::${ACCOUNT}:policy/wardensec/Wardensec-Deploy-1`,
      `arn:${P}:iam::222222222222:policy/Wardensec-Deploy-1`,
    ];
    for (const who of OPENERS) {
      for (const arn of outside) {
        expect(pages(attach(arn, who)), arn).toBe(true);
        expect(pages(detach(arn, who)), arn).toBe(true);
      }
      expect(pages(call("AttachRolePolicy", { roleName: "Wardensec-Deploy" }, who)), "no policyArn").toBe(true);
    }
  });

  it("pages the gate writing or removing any tag key outside wardensec:window:", () => {
    for (const who of OPENERS) {
      expect(pages(tag(["product"], who))).toBe(true);
      expect(pages(tag([lease("gate"), "wardensec:commitment"], who))).toBe(true);
      expect(pages(tag(["wardensec:windows"], who))).toBe(true);
      expect(pages(untag(["managed-by"], who))).toBe(true);
      expect(pages(untag([lease("gate"), "product"], who))).toBe(true);
      expect(pages(call("TagRole", { roleName: "Wardensec-Deploy" }, who)), "no tags").toBe(true);
      expect(pages(call("UntagRole", { roleName: "Wardensec-Deploy" }, who)), "no tagKeys").toBe(true);
    }
  });

  it("pages every other change to the deploy role, whoever makes it", () => {
    const other = VERBS.filter((v) => !["AttachRolePolicy", "DetachRolePolicy", "TagRole", "UntagRole"].includes(v));
    expect(other).toHaveLength(7);
    for (const who of [assumed(GATE), assumed(RETIRE), assumed(INSTALLER), assumed(ADMIN), IAM_USER, ROOT_USER]) {
      for (const eventName of other) {
        expect(pages(call(eventName, { roleName: "Wardensec-Deploy" }, who)), eventName).toBe(true);
      }
    }
  });

  it("silences the window's calls on the deploy role only: on every other watched role they page", () => {
    for (const roleName of WATCHED) {
      for (const who of OPENERS) {
        expect(pages(attach(POLICIES[0] as string, who, roleName)), roleName).toBe(true);
        expect(pages(detach(POLICIES[0] as string, who, roleName)), roleName).toBe(true);
        expect(pages(tag([lease("gate")], who, roleName)), roleName).toBe(true);
        expect(pages(untag([lease("gate")], who, roleName)), roleName).toBe(true);
      }
      for (const eventName of VERBS) {
        expect(pages(call(eventName, { roleName }, assumed(GATE))), `${eventName} ${roleName}`).toBe(true);
      }
    }
  });

  // The gate and the other service roles are the next rule's (wardensec-watch-iam-service-roles): one page per call.
  it("watches no role outside the list, the deploy role aside", () => {
    for (const roleName of ["Admin", "wardensec-deploy", "Wardensec-Deploy-x", "Wardensec-Gate"]) {
      for (const eventName of VERBS) {
        expect(pages(call(eventName, { roleName }, assumed(ADMIN))), `${eventName} ${roleName}`).toBe(false);
      }
    }
  });
});

describe("wardensec-watch-iam-policies lists the policies the deploy window grants", () => {
  const policies = patternOf("IamPolicyWatcherRule");
  const pages = (event: Obj) => matchesEvent(policies, event);
  const VERSION_VERBS = ["CreatePolicyVersion", "SetDefaultPolicyVersion", "DeletePolicyVersion", "DeletePolicy"];

  it("names exactly the generated Wardensec-Deploy-n, one per generated policy", () => {
    const arns = (policies.detail as { requestParameters: { policyArn: { suffix: string }[] } }).requestParameters
      .policyArn;
    const deploy = arns.map((a) => a.suffix).filter((s) => s.startsWith(":policy/Wardensec-Deploy-"));
    expect(deploy).toEqual(
      WINDOW_POLICIES.filter((arn) => !isFusePolicy(arn)).map((arn) => arn.slice(arn.indexOf(":policy/"))),
    );
  });

  it("pages a new version, a default switch, a version delete or a delete of each, by anyone", () => {
    for (const arn of WINDOW_POLICIES.filter((arn) => !isFusePolicy(arn))) {
      for (const eventName of VERSION_VERBS) {
        for (const who of [assumed(GATE), assumed(RETIRE), assumed(INSTALLER), assumed(ADMIN), IAM_USER]) {
          expect(pages(call(eventName, { policyArn: arn }, who)), `${eventName} ${arn}`).toBe(true);
        }
      }
    }
    expect(pages(call("CreatePolicyVersion", { policyArn: POLICIES[1], setAsDefault: true }, assumed(ADMIN)))).toBe(
      true,
    );
  });

  it("names every Warden policy the hub read role and the embedded EKS pod roles hold, their boundaries included", () => {
    const hub = loadTemplate(TEMPLATES.find((t) => t.name === "hub") as Template);
    const resources = hub.Resources as Record<string, CfnObject>;
    const refs = (v: unknown): string[] =>
      v !== null && typeof v === "object"
        ? "Ref" in v
          ? [String((v as { Ref: unknown }).Ref)]
          : Object.values(v).flatMap(refs)
        : Array.isArray(v)
          ? v.flatMap(refs)
          : [];
    const role = resources.HubRole?.Properties as CfnObject;
    const held = [...refs(role.ManagedPolicyArns), ...refs(role.PermissionsBoundary)]
      .map((id) => (resources[id]?.Properties as CfnObject | undefined)?.ManagedPolicyName)
      .filter((n): n is string => typeof n === "string");
    expect(held.length).toBeGreaterThan(5);
    const foundation = loadTemplate(TEMPLATES.find((t) => t.name === "boundaries") as Template);
    const policiesById = foundation.Resources as Record<string, CfnObject>;
    const boundaryName = (policiesById.Boundary?.Properties as CfnObject | undefined)?.ManagedPolicyName;
    expect(boundaryName).toBe("Wardensec-Boundary");
    expect(role.PermissionsBoundary).toEqual({
      "Fn::Sub": `arn:\${AWS::Partition}:iam::\${AWS::AccountId}:policy/${boundaryName}`,
    });
    held.push(String(boundaryName));
    // Each pod role's boundary is its whole reach: a new version of one widens what the pod role may become.
    const signIn = loadTemplate(TEMPLATES.find((t) => t.name === "base-sign-in") as Template);
    const signInResources = signIn.Resources as Record<string, CfnObject>;
    const podBoundaries = ["ScannerPodRole", "ConsolePodRole"]
      .flatMap((id) => refs((signInResources[id]?.Properties as CfnObject | undefined)?.PermissionsBoundary))
      .map((id) => String((signInResources[id]?.Properties as CfnObject | undefined)?.ManagedPolicyName));
    expect(podBoundaries).toEqual(["wardensec-pod-boundary-scanner", "wardensec-pod-boundary-console"]);
    held.push(...podBoundaries);
    const arns = (policies.detail as { requestParameters: { policyArn: { suffix: string }[] } }).requestParameters
      .policyArn;
    const watched = arns.map((a) => a.suffix).filter((x) => !x.startsWith(":policy/Wardensec-Deploy-"));
    expect([...watched].sort()).toEqual(held.map((n) => `:policy/${n}`).sort());
  });

  it("keeps the scanner's policies and pages nothing else", () => {
    for (const name of ["Wardensec-Boundary", "wardensec-pod-boundary-scanner", "wardensec-pod-boundary-console"])
      for (const eventName of VERSION_VERBS)
        expect(
          pages(call(eventName, { policyArn: `arn:${P}:iam::${ACCOUNT}:policy/${name}` }, IAM_USER)),
          `${eventName} ${name}`,
        ).toBe(true);
    for (const name of [
      `Wardensec-Deploy-${DEPLOY_POLICY_COUNT + 1}`,
      "Wardensec-Deploy-1x",
      "wardensec-pod-boundary",
      "Other",
    ]) {
      const arn = `arn:${P}:iam::${ACCOUNT}:policy/${name}`;
      expect(pages(call("CreatePolicyVersion", { policyArn: arn }, IAM_USER)), name).toBe(false);
    }
  });
});

describe("tampering with what the install service, the approved setup or any other Warden role may do pages", () => {
  const RULES = [
    "IamRoleWatcherRule",
    "IamServiceRoleWatcherRule",
    "DeployAttachmentsWatcherRule",
    "IamPolicyWatcherRule",
    "IamBoundaryWatcherRule",
    "DeployFuseWatcherRule",
  ];
  const patterns = RULES.map((id) => [id, patternOf(id)] as const);
  const pagedBy = (event: Obj) => patterns.filter(([, p]) => matchesEvent(p, event)).map(([id]) => id);
  const VERSION_VERBS = ["CreatePolicyVersion", "SetDefaultPolicyVersion", "DeletePolicyVersion", "DeletePolicy"];
  const DEPLOY = assumed(role("Wardensec-Deploy"));
  const STACK = { ...DEPLOY, invokedBy: "cloudformation.amazonaws.com" };
  const TAMPERERS: readonly (readonly [string, Obj])[] = [
    ["an administrator's session", assumed(ADMIN)],
    ["an IAM user", IAM_USER],
    ["the root user", ROOT_USER],
    ["the gate itself", assumed(GATE)],
    ["the applier itself", assumed(role("Wardensec-Applier"))],
    ["the deploy role used directly", DEPLOY],
    ["an administrator's stack", { ...assumed(ADMIN), invokedBy: "cloudformation.amazonaws.com" }],
  ];

  it.each(["Wardensec-Gate", "Wardensec-Applier"])("pages every change to %s once, whoever makes it", (roleName) => {
    for (const eventName of VERBS) {
      for (const [who, identity] of TAMPERERS)
        expect(pagedBy(call(eventName, { roleName }, identity)), `${eventName} by ${who}`).toEqual([
          "IamServiceRoleWatcherRule",
        ]);
      expect(pagedBy(call(eventName, { roleName }, STACK)), `${eventName} by a stack`).toEqual([]);
    }
  });

  it.each([
    "Wardensec-Boundary-Gate",
    "Wardensec-Boundary-Gate-Retire",
    "Wardensec-Gate-Measure",
    "Wardensec-Gate-RegionalAudit",
    "Wardensec-Boundary-Applier",
    "Wardensec-Applier-Grants",
    "Wardensec-Applier-ArtifactPins",
  ])("pages every new version, default switch or delete of %s once, whoever makes it", (name) => {
    const policyArn = `arn:${P}:iam::${ACCOUNT}:policy/${name}`;
    for (const eventName of VERSION_VERBS) {
      for (const [who, identity] of TAMPERERS)
        expect(pagedBy(call(eventName, { policyArn }, identity)), `${eventName} by ${who}`).toEqual([
          "IamBoundaryWatcherRule",
        ]);
      expect(pagedBy(call(eventName, { policyArn }, STACK)), `${eventName} by a stack`).toEqual([]);
    }
  });

  it("names a role and a policy as they are, and leaves the customer's own alone", () => {
    for (const roleName of ["Wardensec-Gate-x", "Wardensec-Applier-x", "wardensec-gate", "IAMRole", "Admin"])
      expect(pagedBy(call("PutRolePolicy", { roleName }, assumed(ADMIN))), roleName).toEqual([]);
    for (const arn of [
      `arn:${P}:iam::${ACCOUNT}:policy/Other`,
      `arn:${P}:iam::${ACCOUNT}:policy/team/Wardensec-Boundary-Gate`,
      `arn:${P}:iam::222222222222:policy/Wardensec-Boundary-Gate`,
    ])
      expect(pagedBy(call("CreatePolicyVersion", { policyArn: arn }, assumed(ADMIN))), arn).toEqual([]);
  });

  // Every template that makes a role or a policy in the hub account. A name somebody adds without a watcher fails here.
  const named = (type: string, property: string) =>
    TEMPLATES.filter((t) => !["member", "member-fence-admin"].includes(t.name)).flatMap((t) =>
      Object.values(resources(loadTemplate(t))).flatMap((r) => {
        const props = (r.Properties ?? {}) as Record<string, unknown>;
        if (r.Type !== type || props[property] === undefined) return [];
        return [{ template: t.name, name: props[property], path: String(props.Path ?? "/") }];
      }),
    );
  /** The names a template property can take: a literal, either branch of an If, a Sub's text, or a parameter's. */
  const namesOf = (v: unknown): string[] => {
    if (typeof v === "string") return [v];
    const o = v as Obj;
    if (Array.isArray(o["Fn::If"])) return (o["Fn::If"] as unknown[]).slice(1).flatMap(namesOf);
    if (typeof o["Fn::Sub"] === "string") return [o["Fn::Sub"].replace(/\$\{InstallId\}/, "q2r3s4t5")];
    if (typeof o.Ref === "string") {
      const model = /^ModelLane(Lead|Triage|Hunt|Refuter)Role$/.exec(o.Ref);
      if (model) return [`Wardensec-Model-${model[1]}-r1`];
      if (o.Ref === "SpokeRoleName") return ["Wardensec-Spoke-ReadOnly"];
    }
    throw new Error(`a name this test cannot read: ${JSON.stringify(v)}`);
  };

  it("watches every role the templates name in the hub account", () => {
    const roles = named("AWS::IAM::Role", "RoleName");
    expect(roles.length).toBeGreaterThanOrEqual(40);
    const unwatched = roles.flatMap(({ template, name }) =>
      namesOf(name)
        .filter((roleName) => {
          const suffix = /^Wardensec-Deploy(V2)?$/.exec(roleName)?.[1] ?? "";
          const event = call("PutRolePolicy", { roleName }, assumed(ADMIN));
          return !RULES.some((id) => matchesEvent(suffix === "" ? patternOf(id) : patternOf(id, suffix), event));
        })
        .map((roleName) => `${template} ${roleName}`),
    );
    expect(unwatched).toEqual([]);
  });

  it("watches every policy the templates name in the hub account", () => {
    // The fixed deny policies page through the Defend stack's own rule (tools/alarms.test.ts).
    const elsewhere = ["Wardensec-Defend-DenyAll", "Wardensec-Defend-DenyAllBoundary", "Wardensec-Defend-Perimeter"];
    const policies = named("AWS::IAM::ManagedPolicy", "ManagedPolicyName");
    expect(policies.length).toBeGreaterThan(60);
    const unwatched = policies.flatMap(({ template, name, path }) =>
      namesOf(name)
        .filter((n) => !elsewhere.includes(n))
        .filter((n) => {
          const policyArn = `arn:${P}:iam::${ACCOUNT}:policy${path}${n}`;
          return pagedBy(call("CreatePolicyVersion", { policyArn }, assumed(ADMIN))).length !== 1;
        })
        .map((n) => `${template} ${path}${n}`),
    );
    expect(unwatched).toEqual([]);
  });

  it("holds each pattern inside EventBridge's 2,048 characters, with the longest account and partition", () => {
    for (const [id, pattern] of patterns)
      expect(JSON.stringify(pattern).replaceAll("arn:aws:", "arn:aws-us-gov:").length, id).toBeLessThanOrEqual(2048);
  });
});

describe("wardensec-watch-deploy-fuse watches both deploy-window fuse policies", () => {
  const fuseRule = patternOf("DeployFuseWatcherRule");
  const pages = (event: Obj) => matchesEvent(fuseRule, event);
  const FUSE_CLOCK = assumed(role("Wardensec-Applier-Fuse"));

  it("is silent ONLY for Wardensec-Applier-Fuse creating and pruning fuse versions, and pages its forbidden verbs", () => {
    expect(FUSE_POLICIES).toEqual([
      `arn:${P}:iam::${ACCOUNT}:policy/Wardensec-Deploy-Fuse`,
      `arn:${P}:iam::${ACCOUNT}:policy/Wardensec-Deploy-Ecs-Fuse`,
    ]);
    for (const arn of FUSE_POLICIES) {
      expect(pages(call("CreatePolicyVersion", { policyArn: arn }, FUSE_CLOCK)), `create ${arn}`).toBe(false);
      expect(pages(call("DeletePolicyVersion", { policyArn: arn }, FUSE_CLOCK)), `deleteVersion ${arn}`).toBe(false);
      expect(pages(call("SetDefaultPolicyVersion", { policyArn: arn }, FUSE_CLOCK)), `setDefault ${arn}`).toBe(true);
      expect(pages(call("DeletePolicy", { policyArn: arn }, FUSE_CLOCK)), `deletePolicy ${arn}`).toBe(true);
    }
  });

  it("pages openers and any other principal editing or deleting either fuse policy, and ignores non-fuse policies", () => {
    const others = [
      assumed(GATE),
      assumed(RETIRE),
      assumed(role("Wardensec-BootstrapDeployment")),
      assumed(role("Wardensec-Applier")),
      assumed(INSTALLER),
      assumed(ADMIN),
      assumed(role("Wardensec-Deploy")),
      assumed(role("Wardensec-Applier-Fuse", "222222222222")),
      { ...assumed(ADMIN), arn: `arn:${P}:sts::${ACCOUNT}:assumed-role/Wardensec-Applier-Fuse/session` },
      IAM_USER,
      ROOT_USER,
    ];
    for (const arn of FUSE_POLICIES) {
      for (const eventName of [
        "CreatePolicyVersion",
        "SetDefaultPolicyVersion",
        "DeletePolicyVersion",
        "DeletePolicy",
      ]) {
        for (const who of others) {
          expect(pages(call(eventName, { policyArn: arn }, who)), `${eventName} ${arn}`).toBe(true);
        }
      }
    }
    for (const name of ["Wardensec-Deploy-1", "Wardensec-Deploy-Fuse-x", "Other"]) {
      expect(
        pages(call("CreatePolicyVersion", { policyArn: `arn:${P}:iam::${ACCOUNT}:policy/${name}` }, IAM_USER)),
        name,
      ).toBe(false);
    }
  });
});

describe("the evaluator reads the matchers these watchers use as EventBridge does", () => {
  it("matches an array field when any element matches, scalars and objects alike", () => {
    expect(matchesEvent({ k: ["a"] }, { k: ["b", "a"] })).toBe(true);
    expect(matchesEvent({ k: ["a"] }, { k: ["b"] })).toBe(false);
    expect(matchesEvent({ t: { key: ["a"] } }, { t: [{ key: "b" }, { key: "a" }] })).toBe(true);
    expect(matchesEvent({ t: { key: ["a"] } }, { t: [{ key: "b" }] })).toBe(false);
  });

  it("reads anything-but as a scalar, a list and a prefix, each needing the field", () => {
    expect(matchesEvent({ k: [{ "anything-but": "a" }] }, { k: "b" })).toBe(true);
    expect(matchesEvent({ k: [{ "anything-but": "a" }] }, { k: "a" })).toBe(false);
    expect(matchesEvent({ k: [{ "anything-but": ["a", "b"] }] }, { k: "b" })).toBe(false);
    expect(matchesEvent({ k: [{ "anything-but": ["a", "b"] }] }, { k: "c" })).toBe(true);
    expect(matchesEvent({ k: [{ "anything-but": { prefix: "wd:" } }] }, { k: "wd:x" })).toBe(false);
    expect(matchesEvent({ k: [{ "anything-but": { prefix: "wd:" } }] }, { k: "other" })).toBe(true);
    expect(matchesEvent({ k: [{ "anything-but": { prefix: "wd:" } }] }, { k: ["wd:x", "other"] })).toBe(true);
    expect(matchesEvent({ k: [{ "anything-but": { prefix: "wd:" } }] }, { k: ["wd:x", "wd:y"] })).toBe(false);
    for (const want of ["a", ["a"], { prefix: "a" }]) {
      expect(matchesEvent({ k: [{ "anything-but": want }] }, {}), JSON.stringify(want)).toBe(false);
    }
    expect(() => matchesEvent({ k: [{ "anything-but": { wildcard: "a*" } }] }, { k: "b" })).toThrow(/not modeled/);
  });

  it("reads suffix, and exists false on a field whose parents are absent", () => {
    expect(matchesEvent({ k: [{ suffix: ":x" }] }, { k: "a:x" })).toBe(true);
    expect(matchesEvent({ k: [{ suffix: ":x" }] }, { k: "a:y" })).toBe(false);
    expect(matchesEvent({ a: { b: { c: [{ exists: false }] } } }, {})).toBe(true);
    expect(matchesEvent({ a: { b: { c: [{ exists: false }] } } }, { a: { b: { c: "x" } } })).toBe(false);
  });
});
