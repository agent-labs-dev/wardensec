import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { protectedReason } from "../src/fence-writer/index.js";
import { shapeOf } from "../src/gate/apply/shape.js";
import { MAX_PROTECTED } from "../src/gate/derived/defend.js";
import { OPERATOR_ROLE_DEFAULTS } from "../src/install/context.js";
import type { Json } from "../src/release/canon.js";
import { OPERATOR_ROLE_NAMES, POLICY_CHECK_ROLE } from "../src/setup/operator-roles.js";
import { FENCE_DOCUMENT, fencePolicyArn } from "../src/verifier/actions/fence.js";
import { DENY_ALL_BOUNDARY_DOCUMENT, DENY_ALL_DOCUMENT } from "../src/verifier/actions/held-docs.js";
import { perimeterPolicyArn } from "../src/verifier/actions/perimeter.js";
import { DEFEND_ACTIONS } from "../src/verifier/actions/table.js";
import { NEVER_ACTED_ON, SESSION_MODES } from "../src/verifier/parse.js";
import { DENY_ALL, DENY_ALL_BOUNDARY } from "../src/verifier/session-policy.js";
import { TAG_KEYS } from "../src/verifier/tags.js";
import { type CfnObject, type CfnValue, extractPolicyDocuments, findPolicyDoc, parseTemplate } from "./cfn.js";
import { type Block, evaluate, type Policy, statementsOf } from "./defend-iam.js";
import {
  actBoundary,
  actGuard,
  actPolicies,
  actProtectedDeny,
  actTrust,
  FENCE_WRITER_CHANGES,
  fenceWriterPolicy,
  k8sPolicy,
  renderSub,
} from "./defend-policy.js";
import { DEFEND_VALUES, renderDefendOrg } from "./defend-scp.js";
import { NAME_ONLY_TEMPLATES } from "./estate-names.js";
import { generatedBlock, k8sBoundary, regenerate, SPOKE_FILE, SPOKE_INSTANCE } from "./gen-defend-spoke.js";
import {
  BASE_MAP,
  CAPS,
  DEFEND_SPOKE_MAP,
  INSTALL_VALUES,
  loadOrgJson,
  loadTemplate,
  placeholderDoc,
  ROOT,
  sizedTemplateDocs,
  sizeIssues,
  TEMPLATES,
  type Template,
} from "./policy-docs.js";
import { renderJson } from "./render-placeholders.js";
import { renderStack } from "./stack-render.js";

// The Defend spoke and per-cluster stacks. The spoke's roles and policies are generated
// from tools/defend-policy.ts and the template holds them byte for byte; rendered, they are the documents the offline
// evaluator already proves (tools/defend-policy.test.ts). The cluster stack maps the Kubernetes role into the cluster
// with no access policy.

const SPEC = TEMPLATES.find((t) => t.name === "member-defend") as Template;
const T = loadTemplate(SPEC);
const CLUSTER = loadTemplate(NAME_ONLY_TEMPLATES.find((t) => t.name === "defend-cluster") as Template);
const res = (t: CfnObject): Record<string, CfnObject> => t.Resources as Record<string, CfnObject>;
const props = (t: CfnObject, id: string): CfnObject => (res(t)[id]?.Properties ?? {}) as CfnObject;
const ref = (name: string): CfnValue => ({ Ref: name });

const P = INSTALL_VALUES.P as string;
const HUB = INSTALL_VALUES.HUB_ACCT as string;
const SPOKE = INSTALL_VALUES.SPOKE_ACCT as string;
const EIP = INSTALL_VALUES.DEFEND_EIP as string;
const VPCE = `vpce-${INSTALL_VALUES.HEX17 as string}`;
const VERIFIER = `arn:${P}:iam::${HUB}:role/Wardensec-Defend-Verifier`;
const VARS = {
  "AWS::Partition": P,
  "AWS::AccountId": SPOKE,
  "AWS::Region": INSTALL_VALUES.REGION as string,
  HubAccountId: HUB,
  HubRegion: INSTALL_VALUES.REGION as string,
  InstanceName: INSTALL_VALUES.INSTALL_ID as string,
  DefendEip: EIP,
  DefendStsVpce: VPCE,
  DefendS3Vpce: VPCE,
};

/** The stack's ProtectedPrincipals as the size gate's map renders them. */
const protectedArns = (): string[] =>
  renderJson(DEFEND_SPOKE_MAP.refs.ProtectedPrincipals, INSTALL_VALUES, { strict: true }) as string[];

const rendered = (logicalId: string, path = "PolicyDocument"): Policy =>
  renderJson(
    placeholderDoc(
      findPolicyDoc(
        extractPolicyDocuments(
          logicalId === "FenceWriterBoundary"
            ? loadTemplate(TEMPLATES.find((t) => t.name === "boundaries") as Template)
            : T,
        ),
        logicalId,
        path,
      ),
      logicalId === "FenceWriterBoundary" ? { ...BASE_MAP, pseudo: SPEC.map.pseudo } : SPEC.map,
    ),
    INSTALL_VALUES,
    {
      strict: true,
    },
  ) as Policy;

describe("wardensec-member-defend.yaml", () => {
  it("holds the generated block exactly as tools/gen-defend-spoke.ts writes it", () => {
    const text = readFileSync(join(ROOT, SPOKE_FILE), "utf8");
    expect(regenerate(text)).toBe(text);
    expect(text).toContain(generatedBlock());
    expect(SPOKE_INSTANCE).toBe("!Ref InstallId");
  });

  it("pins the member writer archive and version in the source template", () => {
    const params = T.Parameters as Record<string, CfnObject>;
    expect(params.FenceWriterSignedKey?.AllowedPattern).toBe("^member-code/[0-9a-f]{64}$");
    expect(params.FenceWriterSignedVersion).toMatchObject({ Type: "String", MinLength: 1, MaxLength: 1024 });
    expect(params.FenceWriterSignedVersion).not.toHaveProperty("Default");
    const version = new RegExp(String(params.FenceWriterSignedVersion?.AllowedPattern));
    for (const id of ["v1.2+/A=b@c~", "a".repeat(1024)]) expect(version.test(id)).toBe(true);
    for (const id of ["", "a".repeat(1025), "v 1", "\n"]) expect(version.test(id)).toBe(false);
    expect((T.Rules as CfnObject).PinnedWriterVersion).toMatchObject({
      Assertions: [{ Assert: { "Fn::Not": [{ "Fn::Equals": [ref("FenceWriterSignedVersion"), "null"] }] } }],
    });
    expect(props(T, "FenceWriterFunction").Code).toEqual({
      S3Bucket: { "Fn::Sub": `wardensec-templates-\${HubAccountId}-\${HubRegion}-\${InstallId}` },
      S3Key: ref("FenceWriterSignedKey"),
      S3ObjectVersion: ref("FenceWriterSignedVersion"),
    });
  });

  it("has no empty condition arrays in any member IAM document", () => {
    const docs = extractPolicyDocuments(T);
    const found: string[] = [];
    for (const { logicalId, path } of docs) {
      const policy = rendered(logicalId, path);
      for (const statement of statementsOf(policy)) {
        for (const [operator, keys] of Object.entries(statement.Condition ?? {})) {
          for (const [key, value] of Object.entries(keys)) {
            if (Array.isArray(value) && value.length === 0)
              found.push(`${logicalId}.${path} ${statement.Sid} ${operator} ${key}`);
          }
        }
      }
    }
    expect(found).toEqual([]);
    const suspend = docs
      .filter((d) => d.logicalId.startsWith("ActActions"))
      .flatMap((d) => statementsOf(rendered(d.logicalId, d.path)))
      .filter((s) => s.Sid === "SuspendEntry");
    expect(suspend).toHaveLength(1);
    expect(suspend[0]?.Condition?.Null).toEqual({ "eks:kubernetesGroups": "true" });
  });

  it("limits all three Kubernetes ceilings to cluster and network interface reads", () => {
    for (const [template, id] of [
      ["base", "K8sBoundary"],
      ["member-defend", "K8sBoundary"],
      ["member-fence-admin", "MemberK8sBoundary"],
    ] as const) {
      const t = loadTemplate(TEMPLATES.find((item) => item.name === template) as Template);
      const document = props(t, id).PolicyDocument as CfnObject;
      const boundary = typeof document["Fn::Sub"] === "string" ? JSON.parse(document["Fn::Sub"]) : document;
      expect(boundary, template).toEqual(k8sBoundary());
      expect(boundary.Statement).toEqual([
        {
          Sid: "DefendK8sCeiling",
          Effect: "Allow",
          Action: ["eks:DescribeCluster", "ec2:DescribeNetworkInterfaces"],
          Resource: "*",
        },
      ]);
    }
  });

  it("renders to the documents tools/defend-policy.ts generates, for one estate", () => {
    const want = (p: Policy) => renderSub(p, VARS);
    expect(rendered("ActRole", "AssumeRolePolicyDocument")).toEqual(want(actTrust()));
    expect(rendered("K8sRole", "AssumeRolePolicyDocument")).toEqual(want(actTrust(false)));
    expect(rendered("ActGuard")).toEqual(want(actGuard()));
    expect(rendered("ActBoundary")).toEqual(want(actBoundary()));
    for (const [i, p] of actPolicies().entries())
      expect(rendered(`ActActions${i + 1}`), `part ${i + 1}`).toEqual(want(p));
    expect(rendered("K8sRole", "Policies[0].PolicyDocument")).toEqual(want(k8sPolicy()));
    expect(rendered("K8sBoundary")).toEqual(k8sBoundary());
    expect(sizeIssues(sizedTemplateDocs().filter((d) => d.template === "member-defend"))).toEqual([]);
  });

  it.each(["eks", "ecs"])("limits the shipped fence writer to its exact deny policy on %s", (hosting) => {
    const identity = [
      rendered("FenceWriterRole", "Policies[0].PolicyDocument"),
      rendered("FenceWriterRole", "Policies[1].PolicyDocument"),
    ];
    const boundary = rendered("FenceWriterBoundary");
    const full: Policy = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] };
    const scps: Policy[][] = [
      [
        full,
        renderJson(loadOrgJson("scp"), DEFEND_VALUES, { strict: true }) as Policy,
        renderDefendOrg("hold", DEFEND_VALUES),
      ],
    ];
    const principal = `arn:${P}:iam::${SPOKE}:role/Wardensec-Defend-FenceWriter`;
    const source = `arn:${P}:lambda:${VARS.HubRegion}:${SPOKE}:function:wardensec-fence-writer`;
    for (const kind of ["Role", "User"]) {
      const res = (name: string) => `arn:${P}:iam::${SPOKE}:${kind.toLowerCase()}/${name}`;
      const target = res("CustomerWorkload");
      const exact = fencePolicyArn(target, String(INSTALL_VALUES.INSTALL_ID));
      const ask = (action: string, resource = target, policyArn: string | null = exact, fn = source) =>
        evaluate(
          { identity, boundary, scps },
          {
            action: `iam:${action}`,
            principal,
            resource,
            context: {
              "aws:PrincipalTag/wardensec:install": String(INSTALL_VALUES.INSTALL_ID),
              "lambda:SourceFunctionArn": fn,
              ...(policyArn === null ? {} : { "iam:PolicyARN": policyArn }),
            },
          },
        ).verdict;
      for (const verb of ["Put", "Delete"]) expect(ask(`${verb}${kind}Policy`)).not.toBe("allow");
      for (const verb of ["Attach", "Detach"]) {
        const action = `${verb}${kind}Policy`;
        expect(ask(action)).toBe("allow");
        for (const arn of [
          "arn:aws:iam::aws:policy/AdministratorAccess",
          null,
          `${exact}/v2`,
          `${exact}-Copy`,
          fencePolicyArn(target, "bcdefghi"),
          exact.replace(SPOKE, HUB),
          "",
        ])
          expect(ask(action, target, arn)).not.toBe("allow");
        if (kind === "Role") expect(ask(action, res("OrganizationAccountAccessRole"))).toBe("explicit deny");
        expect(ask(action, res("Wardensec-Protected"))).toBe("explicit deny");
        expect(ask(action, res(INSTALL_VALUES.PERMISSION_SET as string))).toBe("explicit deny");
        expect(ask(action, target, exact, source.replace("fence-writer", "other"))).toBe("explicit deny");
      }
      for (const action of [
        "CreatePolicy",
        "CreatePolicyVersion",
        "SetDefaultPolicyVersion",
        "DeletePolicyVersion",
        "DeletePolicy",
      ]) {
        expect(ask(action, exact)).not.toBe("allow");
      }
      for (const verb of ["Put", "Delete"]) expect(ask(`${verb}${kind}PermissionsBoundary`)).not.toBe("allow");
    }
    const base = loadTemplate(TEMPLATES.find((t) => t.name === "base") as Template);
    const deny = props(base, "FenceDenyPolicy").PolicyDocument as unknown as Policy;
    expect(deny).toEqual(FENCE_DOCUMENT);
    const before = "2026-11-27T12:00:00Z";
    const scope = { Effect: "Deny", Action: "*", Resource: "*" } as const;
    const oldFence: Policy = {
      Version: "2012-10-17",
      Statement: [
        { ...scope, Condition: { DateLessThan: { "aws:TokenIssueTime": before } } },
        { ...scope, Condition: { IpAddress: { "aws:SourceIp": "203.0.113.7/32" } } },
      ],
    };
    const contexts: readonly (readonly [Block, boolean])[] = [
      [{ "aws:TokenIssueTime": "2026-11-27T11:00:00Z" }, true],
      [{ "aws:TokenIssueTime": "2026-11-27T13:00:00Z", "aws:SourceIp": "203.0.113.7" }, true],
      [{ "aws:TokenIssueTime": "2026-11-27T13:00:00Z", "aws:SourceIp": "198.51.100.8" }, false],
      [{ "aws:SourceIp": "198.51.100.8" }, false],
      [{}, false],
    ];
    for (const [context, wasBlocked] of contexts) {
      const request = { action: "s3:ListBucket", principal, resource: "arn:aws:s3:::fixture", context };
      expect(evaluate({ identity: [full, oldFence] }, request).verdict).toBe(wasBlocked ? "explicit deny" : "allow");
      expect(evaluate({ identity: [full, deny] }, request).verdict).toBe("explicit deny");
      expect(evaluate({ identity: [full] }, request).verdict).toBe("allow");
    }
    expect(res(base).FenceDenyPolicy).toMatchObject({
      DeletionPolicy: "RetainExceptOnCreate",
      UpdateReplacePolicy: "Retain",
    });
    expect(props(base, "FenceDenyPolicy")).toMatchObject({
      ManagedPolicyName: { "Fn::Sub": `Wardensec-Defend-Fence-\${InstallId}` },
      Path: "/wardensec/",
      PolicyDocument: FENCE_DOCUMENT,
    });
    const values = {
      Hosting: hosting,
      InstallId: "abcdefgh",
      HubAccountId: HUB,
      DefendEnabled: "yes",
      HubRegion: "us-east-1",
      GlobalRegion: "us-east-1",
    };
    const pseudo = { "AWS::Region": "us-east-1", "AWS::AccountId": SPOKE };
    const remote = renderStack(T, values, pseudo);
    expect(remote.resources).not.toHaveProperty("FenceDenyPolicy");
    const hub = renderStack(T, values, { ...pseudo, "AWS::AccountId": HUB });
    expect(hub.resources).not.toHaveProperty("FenceDenyPolicy");
  });

  // IAM refuses the act role every way to contain a protected principal the stack names, whatever the session asks:
  // the plan judge is not the only thing between a verifier and a break-glass identity.
  it("denies the act role attaching to, setting a boundary on or tagging each protected principal the stack names", () => {
    const named = rendered("ActRole", "Policies[0].PolicyDocument");
    expect(named).toEqual(renderSub(actProtectedDeny(protectedArns()), VARS));
    const wide: Policy = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] };
    const act = `arn:${P}:iam::${SPOKE}:role/Wardensec-Defend-Act`;
    const policies = [...actPolicies().map((p) => renderSub(p, VARS)), renderSub(actGuard(), VARS)];
    const name = INSTALL_VALUES.PERMISSION_SET as string;
    const ask = (mode: string, actionId: string, action: string, resource: string, context: Block) =>
      evaluate(
        { identity: [...policies, named], session: [wide] },
        {
          principal: act,
          action,
          resource,
          resourceAccount: SPOKE,
          context: {
            "aws:PrincipalTag/wd-action": actionId,
            "aws:PrincipalTag/wd-mode": mode,
            "aws:PrincipalTag/wd-target": resource.split("/").pop() as string,
            "aws:SourceIp": EIP,
            ...context,
          },
        },
      );
    const contain = (kind: "role" | "user") => {
      const id = `aws.iam.${kind}.quarantine`;
      const v = kind === "role" ? "Role" : "User";
      return [
        [id, `iam:Attach${v}Policy`, { "iam:PolicyARN": DENY_ALL(SPOKE, P) }],
        [id, `iam:Put${v}PermissionsBoundary`, { "iam:PermissionsBoundary": DENY_ALL_BOUNDARY(SPOKE, P) }],
        [id, `iam:Tag${v}`, { "aws:TagKeys": ["wardensec-held"] }],
        ...(kind === "role"
          ? [
              ["aws.iam.role.perimeter", "iam:AttachRolePolicy", { "iam:PolicyARN": perimeterPolicyArn(P, SPOKE) }],
              ["aws.iam.role.perimeter", "iam:TagRole", { "aws:TagKeys": ["wardensec-perimeter"] }],
            ]
          : []),
      ] as [string, string, Block][];
    };
    let asked = 0;
    for (const kind of ["role", "user"] as const) {
      const target = `arn:${P}:iam::${SPOKE}:${kind}/${name}`;
      for (const [id, action, context] of contain(kind)) {
        for (const mode of SESSION_MODES) {
          const d = ask(mode, id, action, target, context);
          expect(d.verdict, `${mode} ${kind} ${action}`).toBe("explicit deny");
          expect(JSON.stringify(d.deniedBy), `${kind} ${action}`).toContain("NeverProtectedNamed");
        }
        // The same call on a principal the stack does not name is the act role's to make.
        expect(ask("act", id, action, `arn:${P}:iam::${SPOKE}:${kind}/orders-api`, context).verdict, action).toBe(
          "allow",
        );
        asked++;
      }
      if (kind === "user") {
        const key = "aws.iam.access_key.deactivate";
        const tagged = { "aws:ResourceTag/wardensec-key-held": "123456789abc" };
        const other = `arn:${P}:iam::${SPOKE}:user/orders-api`;
        const tagKey = { "aws:TagKeys": ["wardensec-key-held"] };
        for (const mode of SESSION_MODES) {
          expect(ask(mode, key, "iam:TagUser", target, tagKey).verdict).toBe("explicit deny");
          for (const user of [target, other]) {
            expect(ask(mode, key, "iam:UpdateAccessKey", user, {}).verdict).not.toBe("allow");
            expect(ask(mode, key, "iam:UpdateAccessKey", user, tagged).verdict === "allow").toBe(
              mode === "act" || mode === "revert",
            );
          }
        }
        expect(ask("act", key, "iam:UpdateAccessKey", target, {}).verdict).toBe("implicit deny");
        expect(ask("act", key, "iam:TagUser", other, tagKey).verdict).toBe("allow");
        expect(ask("revert", key, "iam:UntagUser", target, tagKey).verdict).toBe("allow");
        for (const keys of [["team"], ["wardensec-key-held", "team"]]) {
          expect(ask("revert", key, "iam:UntagUser", target, { "aws:TagKeys": keys }).verdict).not.toBe("allow");
        }
      }
      const prior = {
        "aws:ResourceTag/wardensec-held": "123456789abc",
        "iam:PermissionsBoundary": `arn:${P}:iam::${SPOKE}:policy/prior`,
      };
      const put = kind === "role" ? "iam:PutRolePermissionsBoundary" : "iam:PutUserPermissionsBoundary";
      expect(ask("revert", `aws.iam.${kind}.quarantine`, put, target, prior).verdict).toBe("explicit deny");
      // Taking Warden's own containment off a protected principal stays possible.
      const off = ask(
        "revert",
        `aws.iam.${kind}.quarantine`,
        `iam:Detach${kind === "role" ? "Role" : "User"}Policy`,
        target,
        {
          "iam:PolicyARN": DENY_ALL(SPOKE, P),
        },
      );
      expect(off.verdict, `${kind} detach`).toBe("allow");
    }
    expect(asked).toBe(8);
  });

  it("protects shipped roles from Defend and keeps customer-named roles eligible for fencing", () => {
    const wide: Policy = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] };
    const install = String(INSTALL_VALUES.INSTALL_ID);
    const writer = {
      identity: [
        rendered("FenceWriterRole", "Policies[0].PolicyDocument"),
        rendered("FenceWriterRole", "Policies[1].PolicyDocument"),
      ],
      boundary: rendered("FenceWriterBoundary"),
      scps: [
        [
          wide,
          renderJson(loadOrgJson("scp"), DEFEND_VALUES, { strict: true }) as Policy,
          renderDefendOrg("hold", DEFEND_VALUES),
        ],
      ],
    };
    const fence = (action: string, target: string) =>
      evaluate(writer, {
        action,
        principal: `arn:${P}:iam::${SPOKE}:role/Wardensec-Defend-FenceWriter`,
        resource: target,
        context: {
          "aws:PrincipalTag/wardensec:install": install,
          "lambda:SourceFunctionArn": `arn:${P}:lambda:${VARS.HubRegion}:${SPOKE}:function:wardensec-fence-writer`,
          "iam:PolicyARN": fencePolicyArn(target, install),
        },
      });
    const hands = {
      identity: [
        ...actPolicies().map((_p, i) => rendered(`ActActions${i + 1}`)),
        rendered("ActGuard"),
        rendered("ActRole", "Policies[0].PolicyDocument"),
      ],
      session: [wide],
    };
    const act = (id: string, action: string, target: string, context: Block) =>
      evaluate(hands, {
        principal: `arn:${P}:iam::${SPOKE}:role/Wardensec-Defend-Act`,
        action,
        resource: target,
        resourceAccount: SPOKE,
        context: {
          "aws:PrincipalTag/wd-action": id,
          "aws:PrincipalTag/wd-mode": "act",
          "aws:PrincipalTag/wd-target": target.split("/").pop() as string,
          "aws:SourceIp": EIP,
          ...context,
        },
      });
    const calls = [
      ["aws.iam.role.fence", "iam:TagRole", { "aws:TagKeys": ["wardensec-fenced"] }],
      ["aws.iam.role.quarantine", "iam:AttachRolePolicy", { "iam:PolicyARN": DENY_ALL(SPOKE, P) }],
      ["aws.iam.role.quarantine", "iam:TagRole", { "aws:TagKeys": ["wardensec-held"] }],
    ] as const satisfies readonly (readonly [string, string, Block])[];
    /** Check the role against both IAM policies, the firing parser and the fence writer. */
    const held = (target: string): string[] => {
      const out: string[] = [];
      for (const action of FENCE_WRITER_CHANGES.filter((a) => a.endsWith("RolePolicy"))) {
        const d = fence(action, target);
        if (d.verdict !== "explicit deny" || !d.deniedBy.some((by) => /\bNeverProtected$/.test(by)))
          out.push(`writer IAM ${action}: ${d.verdict}`);
      }
      for (const [id, action, context] of calls) {
        const d = act(id, action, target, context);
        if (d.verdict !== "explicit deny" || !d.deniedBy.some((by) => /\bNeverSelf$/.test(by)))
          out.push(`act IAM ${id} ${action}: ${d.verdict}`);
      }
      if (!NEVER_ACTED_ON.test(target)) out.push("firing parser: acted on");
      if (protectedReason(target, { account: SPOKE, protected: [] }) === null) out.push("writer code: fenced");
      return out;
    };
    const fenceable = (target: string): string[] => {
      const out: string[] = [];
      for (const action of FENCE_WRITER_CHANGES.filter((a) => a.endsWith("RolePolicy"))) {
        const d = fence(action, target);
        if (d.verdict !== "allow") out.push(`writer IAM ${action}: ${d.verdict}`);
      }
      for (const [id, action, context] of calls) {
        const d = act(id, action, target, context);
        if (d.verdict !== "allow") out.push(`act IAM ${id} ${action}: ${d.verdict}`);
      }
      if (NEVER_ACTED_ON.test(target)) out.push("firing parser: never acted on");
      const why = protectedReason(target, { account: SPOKE, protected: [] });
      if (why !== null) out.push(`writer code: ${why}`);
      return out;
    };
    const role = (name: string, path = "/"): string => `arn:${P}:iam::${SPOKE}:role${path}${name}`;

    interface ShippedRole {
      file: string;
      id: string;
      condition: CfnValue | undefined;
      names: string[];
      path: string;
      session: CfnValue | undefined;
    }
    // Walk shipped templates, including inline StackSets. Any unfamiliar role-name expression needs explicit coverage.
    function rolesIn(template: CfnObject, file: string): ShippedRole[] {
      const parameters = (template.Parameters ?? {}) as Record<string, CfnObject>;
      function names(value: CfnValue | undefined): string[] {
        if (typeof value === "string") return [value];
        const expression = (
          typeof value === "object" && value !== null && !Array.isArray(value) ? value : {}
        ) as CfnObject;
        if (Array.isArray(expression["Fn::If"])) return expression["Fn::If"].slice(1).flatMap(names);
        const parameter = typeof expression.Ref === "string" ? parameters[expression.Ref] : undefined;
        const pattern = parameter?.AllowedPattern;
        if (typeof parameter?.Default === "string" && typeof pattern === "string") {
          // Require a literal prefix before any quantifier or alternative can affect the role name.
          const prefix = "^Wardensec-";
          expect(pattern.startsWith(prefix), file).toBe(true);
          expect(pattern.slice(prefix.length, prefix.length + 1), file).toMatch(/[\w[$]/);
          expect(pattern, file).not.toContain("|");
          expect(pattern.endsWith("$"), file).toBe(true);
          expect(parameter.Default, file).toMatch(new RegExp(pattern));
          return [parameter.Default];
        }
        throw new Error(`${file}: unsupported role name ${JSON.stringify(value)}`);
      }
      return Object.entries(res(template)).flatMap(([id, resource]) => {
        const properties = props(template, id);
        if (resource.Type === "AWS::CloudFormation::StackSet" && typeof properties.TemplateBody === "string") {
          return rolesIn(parseTemplate(properties.TemplateBody), `${file} ${id}`);
        }
        if (resource.Type !== "AWS::IAM::Role") return [];
        const path = properties.Path ?? "/";
        if (typeof path !== "string") throw new Error(`${file} ${id}: unsupported role path`);
        return [
          {
            file,
            id,
            condition: resource.Condition,
            names: names(properties.RoleName),
            path,
            session: properties.MaxSessionDuration,
          },
        ];
      });
    }
    const dir = join(ROOT, "infra/cloudformation");
    const made = readdirSync(dir)
      .filter((file) => file.endsWith(".yaml"))
      .sort()
      .flatMap((file) => rolesIn(parseTemplate(readFileSync(join(dir, file), "utf8")), file));
    expect(made.length).toBeGreaterThan(40);
    const failures = made.flatMap((r) =>
      r.names.flatMap((name) => held(role(name, r.path)).map((f) => `${r.file} ${r.id} ${name}: ${f}`)),
    );
    expect(failures).toEqual([]);

    const people = made.filter((r) => r.condition === "MakeOperatorRoles" || r.condition === "PolicyCheck");
    const peopleNames = people.flatMap((r) => r.names).sort();
    expect(peopleNames).toEqual(Object.values(OPERATOR_ROLE_DEFAULTS).sort());
    expect(peopleNames.filter((name) => name !== OPERATOR_ROLE_DEFAULTS.AuditorRoleName)).toEqual(
      [...OPERATOR_ROLE_NAMES, POLICY_CHECK_ROLE].sort(),
    );
    for (const { id, path, session } of people) {
      expect(path, id).toBe("/");
      expect(session, id).toBe(3600);
    }

    // Defend also protects service-linked roles, Identity Center roles and the organization access role.
    for (const reserved of [
      role("AWSServiceRoleForECS", "/aws-service-role/ecs.amazonaws.com/"),
      role("AWSReservedSSO_AdministratorAccess_0123456789abcdef", "/aws-reserved/sso.amazonaws.com/eu-central-1/"),
      role("OrganizationAccountAccessRole"),
    ])
      expect(held(reserved), reserved).toEqual([]);

    // Defend can fence a customer-named role unless the customer adds it to the protected list.
    for (const name of ["security-analyst", "Analyst", "team-wardensec-analyst"]) {
      expect(fenceable(role(name)), name).toEqual([]);
      expect(protectedReason(role(name), { account: SPOKE, protected: [role(name)] }), name).toBe(
        "protected_principal",
      );
    }
  });

  it("fits the largest protected list the gate passes in each role's inline policies", () => {
    // The gate refuses more than MAX_PROTECTED principals (src/gate/derived/defend.ts); each a role or user named at
    // IAM's 64-character limit.
    const full = Array.from(
      { length: MAX_PROTECTED },
      (_, i) => `arn:aws:iam::${SPOKE}:${i % 2 === 0 ? "role" : "user"}/${String(i).padStart(64, "x")}`,
    );
    const size = (...p: Policy[]) => p.reduce((n, d) => n + JSON.stringify(d).replace(/\s/g, "").length, 0);
    const wideVars = { ...VARS, "AWS::Partition": "aws-iso-b" };
    expect(size(renderSub(actProtectedDeny(full), wideVars))).toBeLessThanOrEqual(CAPS.inlineRolePolicy);
    const writerNamed = {
      ...actProtectedDeny(full),
      Statement: [{ ...statementsOf(actProtectedDeny(full))[0], Action: [...FENCE_WRITER_CHANGES] }],
    } as Policy;
    expect(size(renderSub(fenceWriterPolicy(), wideVars), writerNamed)).toBeLessThanOrEqual(CAPS.inlineRolePolicy);
  });

  it("gives the act role its guard and every part of its policy, under its boundary, and no wd- tag of its own", () => {
    const role = props(T, "ActRole");
    expect(role.RoleName).toBe("Wardensec-Defend-Act");
    expect(role.MaxSessionDuration).toBe(3600);
    expect(role.PermissionsBoundary).toMatchObject({
      "Fn::If": [
        "HubAccount",
        { "Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:policy/Wardensec-Boundary-Defend-Act" },
        { "Fn::If": ["LocalDefendBoundaries", ref("ActBoundary"), expect.anything()] },
      ],
    });
    expect(role.ManagedPolicyArns).toEqual([
      ref("ActGuard"),
      ...actPolicies().map((_, i) => ref(`ActActions${i + 1}`)),
    ]);
    // A role holds at most ten managed policies by default; the guard and the parts leave room.
    expect((role.ManagedPolicyArns as CfnValue[]).length).toBeLessThanOrEqual(10);
    // One inline policy: the deny on the protected principals the stack names.
    expect(((role.Policies ?? []) as CfnObject[]).map((x) => x.PolicyName)).toEqual(["NeverProtectedNamed"]);
    const tags = (role.Tags ?? []) as CfnObject[];
    expect(tags.filter((t) => String(t.Key).toLowerCase().startsWith("wd-"))).toEqual([]);
    const k8s = props(T, "K8sRole");
    expect([k8s.RoleName, k8s.PermissionsBoundary, k8s.ManagedPolicyArns]).toEqual([
      "Wardensec-Defend-K8s",
      {
        "Fn::If": [
          "HubAccount",
          { "Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:policy/Wardensec-Boundary-Defend-K8s" },
          { "Fn::If": ["LocalDefendBoundaries", ref("K8sBoundary"), expect.anything()] },
        ],
      },
      undefined,
    ]);
  });

  it("is assumable by the verifier alone, through the enclave's STS endpoint, with declared tags", () => {
    const trust = rendered("ActRole", "AssumeRolePolicyDocument");
    const act = `arn:${P}:iam::${SPOKE}:role/Wardensec-Defend-Act`;
    const tags: Record<string, string | string[]> = {
      "aws:RequestTag/wd-instance": INSTALL_VALUES.INSTALL_ID as string,
      "aws:RequestTag/wd-mode": "observe",
      "aws:RequestTag/wd-action": (DEFEND_ACTIONS[0] as { id: string }).id,
      "aws:RequestTag/wd-act": "0123456789ab",
      "aws:RequestTag/wd-target": "arn:aws:iam::111111111111:role/app",
      "aws:RequestTag/wd-region": "eu-central-1",
      "aws:TagKeys": ["wd-instance", "wd-mode", "wd-action", "wd-act", "wd-target", "wd-region"],
      "aws:SourceVpce": VPCE,
      "sts:RoleSessionName": "wd-o-0123456789ab",
      "sts:SourceIdentity": "wd-defend-0123456789ab",
    };
    const assume = (principal: string, context: Record<string, string | string[]>) =>
      evaluate(
        {
          identity: [{ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] }],
          resource: trust,
        },
        { principal, action: "sts:AssumeRole", resource: act, resourceAccount: SPOKE, context },
      ).verdict;
    expect(assume(VERIFIER, tags)).toBe("allow");
    expect(assume(VERIFIER, { ...tags, "aws:SourceVpce": "vpce-0fffffffffffffff0" })).not.toBe("allow");
    expect(assume(VERIFIER, { ...tags, "aws:RequestTag/wd-instance": "other" })).not.toBe("allow");
    expect(assume(VERIFIER, { ...tags, "aws:TagKeys": [...(tags["aws:TagKeys"] as string[]), "wd-extra"] })).not.toBe(
      "allow",
    );
    expect(assume(`arn:${P}:iam::${HUB}:role/Wardensec-Hub-ReadOnly`, tags)).not.toBe("allow");
    expect(TAG_KEYS).toContain("wd-instance");
  });

  it("makes the two fixed policies, under the names the verifier's session policies require", () => {
    // Re-assertion compares each live default version with these exact documents (actions/held-docs.ts).
    expect(rendered("DenyAll")).toEqual(DENY_ALL_DOCUMENT);
    expect(rendered("DenyAllBoundary")).toEqual(DENY_ALL_BOUNDARY_DOCUMENT);
    expect(DENY_ALL_DOCUMENT).toEqual({
      Version: "2012-10-17",
      Statement: [{ Sid: "WardensecDefendContained", Effect: "Deny", Action: "*", Resource: "*" }],
    });
    expect(DENY_ALL_BOUNDARY_DOCUMENT).toEqual({
      Version: "2012-10-17",
      Statement: [{ Sid: "WardensecDefendBoundaryContained", Effect: "Deny", Action: "*", Resource: "*" }],
    });
    const arn = (id: string) =>
      `arn:aws:iam::${SPOKE}:policy${String(props(T, id).Path)}${String(props(T, id).ManagedPolicyName)}`;
    expect(arn("DenyAll")).toBe(DENY_ALL(SPOKE));
    expect(arn("DenyAllBoundary")).toBe(DENY_ALL_BOUNDARY(SPOKE));
  });

  // Defend's writes here page through the member stack's forwarder and the hub's trail bus (tools/defend-iam.test.ts),
  // the one hub-bound path, so this stack sends no event anywhere and holds no role but the three that act.
  it("sends no event out of the account and makes no role but the act, Kubernetes and fence writer roles", () => {
    const types = Object.values(res(T)).map((r) => r.Type);
    expect(types).not.toContain("AWS::Events::Rule");
    expect(types).not.toContain("AWS::Events::EventBus");
    const roles = Object.values(res(T))
      .filter((r) => r.Type === "AWS::IAM::Role")
      .map((r) => (r.Properties as CfnObject).RoleName)
      .sort();
    expect(roles).toEqual(["Wardensec-Defend-Act", "Wardensec-Defend-FenceWriter", "Wardensec-Defend-K8s"]);
    expect(JSON.stringify(T)).not.toContain("event-bus/");
  });

  it("accepts the verified hub/member signing split and rejects any substituted import", () => {
    expect(shapeOf(T as unknown as Json)).toEqual([]);
    const changed = structuredClone(T);
    const config = props(changed, "FenceWriterFunction").CodeSigningConfigArn as CfnObject;
    const branches = config["Fn::If"] as CfnValue[];
    branches[2] = { "Fn::ImportValue": "unverified-config" };
    expect(shapeOf(changed as unknown as Json)).toContainEqual(
      expect.objectContaining({
        detail: expect.stringContaining("names a code signing config the template does not define or take"),
      }),
    );
  });

  it("creates the fence writer after its role wherever both are in one stack", () => {
    const role = props(T, "FenceWriterFunction").Role;
    expect(role).toMatchObject({
      "Fn::If": ["FenceWriterIam", { "Fn::GetAtt": ["FenceWriterRole", "Arn"] }, expect.anything()],
    });
    expect(res(T).FenceWriterRole?.Condition).toBe("FenceWriterIam");
  });
});

describe("wardensec-defend-cluster.yaml (defend 3.10; S33)", () => {
  it("keeps the network path private to the peered resident cluster", () => {
    const parameters = CLUSTER.Parameters as CfnObject;
    const description = (parameters.ClusterSecurityGroupId as CfnObject).Description;
    expect(description).toContain("private, peered resident cluster");
    expect(description).not.toContain("public endpoint");
  });

  it("maps the Kubernetes role as the group wardensec-defend, with no access policy", () => {
    const e = props(CLUSTER, "DefendAccessEntry");
    expect(res(CLUSTER).DefendAccessEntry?.Type).toBe("AWS::EKS::AccessEntry");
    expect(e.PrincipalArn).toEqual({
      // biome-ignore lint/suspicious/noTemplateCurlyInString: a CloudFormation Sub, not JavaScript
      "Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:role/Wardensec-Defend-K8s",
    });
    expect([e.Type, e.Username, e.KubernetesGroups]).toEqual([
      "STANDARD",
      "wardensec-defend:{{SessionName}}",
      ["wardensec-defend"],
    ]);
    expect(e.AccessPolicies).toBeUndefined();
    expect(
      Object.values(res(CLUSTER))
        .map((r) => r.Type)
        .sort(),
    ).toEqual(["AWS::EKS::AccessEntry"]);
  });

  it("leaves cluster security groups with their owner", () => {
    expect(res(CLUSTER).ControlPlaneFromEnclave).toBeUndefined();
  });
});

it("provides the Kubernetes identity only on EKS", () => {
  const spec = TEMPLATES.find((t) => t.name === "member-defend") as Template;
  const t = loadTemplate(spec);
  const values = {
    InstallId: "abcdefgh",
    HubAccountId: HUB,
    DefendEnabled: "yes",
    HubRegion: "us-east-1",
    GlobalRegion: "us-east-1",
  };
  const pseudo = { "AWS::Region": "us-east-1", "AWS::AccountId": HUB };
  const eks = renderStack(t, values, pseudo);
  const ecs = renderStack(t, { ...values, Hosting: "ecs" }, pseudo);
  expect(
    Object.keys(eks.resources)
      .filter((id) => !Object.hasOwn(ecs.resources, id))
      .sort(),
  ).toEqual(["K8sRole"]);
  expect(Object.keys(eks.outputs).filter((id) => !Object.hasOwn(ecs.outputs, id))).toEqual(["K8sRoleArn"]);
  expect(ecs.resources).toHaveProperty("ActRole");
});
