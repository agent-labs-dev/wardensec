import { describe, expect, it } from "vitest";
import { parseAllDocuments } from "yaml";
import { recordKey } from "../src/authority/kernel/record.js";
import { chartValues, readChart, renderChart } from "../src/chart/render.js";
import { GATE_STACK_NAMES } from "../src/gate/api.js";
import { GATE_FUNCTIONS } from "../src/gate/functions.js";
import { preGenesisStacks } from "../src/gate/mode.js";
import { CLUSTER_SCOPED_ORDER } from "../src/gate/retire/index.js";
import { DEPLOY_POLICY_NAMES } from "../src/install/deploy-window.js";
import { ECS_SERVICES } from "../src/install/ecs-ready.js";
import { appliedKey, kubePlanKey, renderKey } from "../src/install/kube/chart-records.js";
import { CLUSTER_KEY } from "../src/install/kube/cluster-record.js";
import { retirementManifestKey } from "../src/install/retirement-manifest.js";
import { GENESIS_CLAIM_KEY } from "../src/notary/genesis-claim.js";
import { type CfnObject, type CfnValue, extractPolicyDocuments, findPolicyDoc } from "./cfn.js";
import { evaluate as enclaveEvaluate } from "./defend-iam.js";
import { readGateCalls, rolesFor } from "./gate-calls.js";
import { GATE_MAP, loadTemplate, placeholderDoc, TEMPLATES } from "./policy-docs.js";
import { evaluate, type Policy } from "./policy-eval.js";
import { renderJson } from "./render-placeholders.js";

const EMPTY: Policy = { Version: "2012-10-17", Statement: [] };
const ACCOUNT = "<HUB_ACCT>";
const FUNCTION = "arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:";
const ENI = "arn:<P>:ec2:<REGION>:<HUB_ACCT>:network-interface/eni-example";
const MUTATIONS = [
  "ec2:AssignPrivateIpAddresses",
  "ec2:UnassignPrivateIpAddresses",
  "ec2:CreateNetworkInterface",
  "ec2:DeleteNetworkInterface",
  "ec2:DetachNetworkInterface",
];

function present<T>(value: T | undefined, name: string): T {
  if (value === undefined) throw new Error(`missing ${name} in rendered template`);
  return value;
}
type Resource = { Type: string; Condition?: string; Properties: CfnObject };
function verdict(policy: Policy, action: string, resource: string, context: Record<string, string> = {}) {
  if (context["lambda:SourceFunctionArn"]?.includes("wardensec-defend")) {
    const d = enclaveEvaluate(
      { identity: [policy] },
      { principal: context["aws:PrincipalArn"] ?? `arn:<P>:iam::${ACCOUNT}:role/Warden`, action, resource, context },
    );
    return d.verdict === "explicit deny" ? "deny" : d.verdict;
  }
  return evaluate(
    EMPTY,
    policy,
    { principal: context["aws:PrincipalArn"] ?? `arn:<P>:iam::${ACCOUNT}:role/Warden`, action, resource, context },
    ACCOUNT,
  ).verdict;
}

const administrator = TEMPLATES.find((t) => t.name === "boundaries");
if (!administrator) throw new Error("missing administrator boundaries");
const adminResources = loadTemplate(administrator).Resources as unknown as Record<string, Resource>;

describe("every VPC Lambda's own code and service placement", () => {
  for (const template of TEMPLATES) {
    const resources = loadTemplate(template).Resources as unknown as Record<string, Resource>;
    for (const fn of Object.values(resources)) {
      if (fn.Type !== "AWS::Lambda::Function" || !fn.Properties.VpcConfig) continue;
      const name = String(fn.Properties.FunctionName);
      it(`${name} cannot mutate interfaces with its execution credentials`, () => {
        const roleId = (fn.Properties.Role as { "Fn::GetAtt": [string, string] })["Fn::GetAtt"][0];
        const role = present(resources[roleId], roleId).Properties;
        const ref = role.PermissionsBoundary as { Ref?: string; "Fn::Sub"?: string };
        const boundary = ref.Ref
          ? resources[ref.Ref]?.Properties.PolicyDocument
          : Object.values(adminResources).find(
              (r) => ref["Fn::Sub"]?.split(":policy/")[1] === r.Properties.ManagedPolicyName,
            )?.Properties.PolicyDocument;
        const doc = (raw: CfnValue) =>
          placeholderDoc(raw, { ...template.map, refs: { ...template.map.refs, NatAddress: "203.0.113.7" } }) as Policy;
        const policies = (role.Policies as CfnObject[]).map((p) => doc(present(p.PolicyDocument, "PolicyDocument")));
        const identity: Policy = { ...EMPTY, Statement: policies.flatMap((p) => p.Statement) };
        const code = { "lambda:SourceFunctionArn": FUNCTION + name };
        for (const action of MUTATIONS) {
          expect(verdict(identity, action, ENI, code), action).toBe("deny");
          // Lambda uses the four mutations granted for placement. Detach has no service Allow.
          if (action === "ec2:DetachNetworkInterface") continue;
          for (const layer of [
            identity,
            placeholderDoc(present(boundary, "boundary"), ref.Ref ? template.map : administrator.map) as Policy,
          ])
            expect(verdict(layer, action, ENI), action).toBe("allow");
        }
        expect(verdict(identity, "ec2:DescribeNetworkInterfaces", "*", code)).toBe("allow");
      });
    }
  }
});

// The zip inventory supplies action names from the shipped call sites. These calls are implicit in
// the clients or are made by a service on behalf of the role, so there is no corresponding handler call.
const implicitHead = [
  // installImageIssue uses the two methods returned by releaseImageClient, rather than a typed service interface.
  "ecr:BatchGetImage",
  "ecr:BatchCheckLayerAvailability",
  // pushStagedPort passes the Secrets Manager method through its structural writer port.
  "secretsmanager:PutSecretValue",
  "s3:GetObjectVersion", // notary/store.ts reads each record with its version ID.
  "kms:GenerateDataKey", // Secrets Manager writes the staged value.
  "kms:Decrypt", // Secrets Manager reads the people key, and Lambda supplies the environment.
  "logs:CreateLogStream",
  "logs:PutLogEvents", // Lambda delivers stdout to the gate log group.
];
const implicitHands = [
  "kms:Decrypt",
  "logs:CreateLogStream",
  "logs:PutLogEvents",
  // Lambda places the hands in their subnets. The function's own mutation requests are denied above.
  ...MUTATIONS.filter((a) => a !== "ec2:DetachNetworkInterface"),
  "ec2:DescribeNetworkInterfaces",
  "ec2:DescribeSubnets",
];
const spec = present(
  TEMPLATES.find((t) => t.name === "gate"),
  "gate",
);
const resources = {
  ...adminResources,
  ...(loadTemplate(spec).Resources as Record<string, Resource>),
};
function attachedStatements(props: CfnObject, render: (raw: CfnValue) => Policy) {
  return ((props.ManagedPolicyArns ?? []) as { Ref: string }[]).flatMap(
    ({ Ref }) => render(present(resources[Ref]?.Properties.PolicyDocument, Ref)).Statement,
  );
}
const base = present(
  TEMPLATES.find((t) => t.name === "base"),
  "base",
);
const basePolicies = extractPolicyDocuments(loadTemplate(base));
const readerLayers = ["GateMeasurementPolicy", "GateMeasurementBoundary"].map(
  (id) => placeholderDoc(findPolicyDoc(basePolicies, id), base.map) as Policy,
);
const list = (v: string | readonly string[] | undefined): readonly string[] =>
  v === undefined ? [] : typeof v === "string" ? [v] : v;
const cf = (suffix: string, region = "<REGION>") => `arn:<P>:cloudformation:${region}:${ACCOUNT}:stack/${suffix}/*`;
const bucket = (name: string) => `arn:<P>:s3:::wardensec-${name}-${ACCOUNT}-<INSTALL_ID>`;
const regional = (service: string, name: string) => `arn:<P>:${service}:<REGION>:${ACCOUNT}:${name}`;
const deploy = `arn:<P>:iam::${ACCOUNT}:role/Wardensec-Deploy`;
const gen = `${bucket("authority")}-g??`;
const release = bucket("release");
const topic = (n: string) => regional("sns", `wardensec-${n}`);
const group = regional("logs", "log-group:/wardensec/gate:*");
const archiveDigest = "a".repeat(64);
const archive = `arn:<P>:s3:::wardensec-templates-${ACCOUNT}-<REGION>-<INSTALL_ID>/code/<SHA256_HEX>`;
const allCalls = readGateCalls();
const gateActions = (role: string) =>
  allCalls.calls.filter((c) =>
    role === "HandsRole" ? c.file.startsWith("src/gate/kube/") : rolesFor(c.file).includes("GateRole"),
  );

for (const ecs of [false, true]) {
  for (const bootstrap of [false, true]) {
    const hostingPolicies = DEPLOY_POLICY_NAMES.map((name) =>
      ecs ? name.replace("Wardensec-Deploy-", "Wardensec-Deploy-Ecs-") : name,
    );
    const conditions = { ...GATE_MAP.conditions, IsEks: !ecs, IsEcs: ecs, Bootstrap: bootstrap };
    const doc = (raw: CfnValue) => placeholderDoc(raw, { ...GATE_MAP, conditions }) as Policy;
    const boundary = doc(present(resources.GateBoundary?.Properties.PolicyDocument, "GateBoundary"));
    const aliases = Object.keys(GATE_FUNCTIONS)
      .filter((name) => !ecs || !name.endsWith("-kube"))
      .map((n) => `${FUNCTION + n}:live`);
    const functions = aliases.map((a) => a.replace(/:live$/, ""));
    const stacks = Object.entries(GATE_STACK_NAMES)
      .filter(([k]) => !["base", "defendCluster", "memberAudit", "hubGlobal", ecs ? "cluster" : "runtime"].includes(k))
      .map(([, v]) => cf(v));
    stacks.push(cf("wardensec-hub-global", "us-east-1"), cf("wardensec-defend-cluster-*", "*"));
    const retire = present(resources.RetireRole, "RetireRole").Properties;
    for (const [layer, raw] of [
      ["role", (retire.Policies as CfnObject[])[0]?.PolicyDocument],
      ["boundary", resources.RetireBoundary?.Properties.PolicyDocument],
    ] as const) {
      const authority = gen.replace("??", "37");
      const map = {
        ...GATE_MAP,
        conditions,
        refs: { ...GATE_MAP.refs, AuthorityBucket: authority.slice("arn:<P>:s3:::".length) },
      };
      const policy = placeholderDoc(present(raw, layer), map) as Policy;
      const ask = (action: string, target: string, ctx: Record<string, string> = {}) =>
        verdict(policy, action, target, { "lambda:SourceFunctionArn": FUNCTION + "wardensec-gate-retire", ...ctx });
      describe(`Retire ${layer} (ecs=${ecs}, bootstrap=${bootstrap})`, () => {
        it("admits exactly the six deploy policies through both layers", () => {
          const other =
            layer === "role"
              ? resources.RetireBoundary?.Properties.PolicyDocument
              : (retire.Policies as CfnObject[])[0]?.PolicyDocument;
          const otherPolicy = placeholderDoc(present(other, "other retire layer"), map) as Policy;
          for (const action of ["iam:AttachRolePolicy", "iam:DetachRolePolicy"])
            for (const name of [
              ...hostingPolicies,
              ...(ecs ? DEPLOY_POLICY_NAMES : ["Wardensec-Deploy-Ecs-1"]),
              "Wardensec-Deploy-Unlisted",
              "Wardensec-Deploy-7",
              "Wardensec-Deploy-extra-1",
            ]) {
              const context = { "iam:PolicyARN": `arn:<P>:iam::${ACCOUNT}:policy/${name}` };
              expect(
                ask(action, deploy, context) === "allow" && verdict(otherPolicy, action, deploy, context) === "allow",
                name,
              ).toBe(hostingPolicies.includes(name));
            }
        });
        it("reads the folded generation, pinned manifest and stopped claim", () => {
          const manifest = retirementManifestKey("a".repeat(64));
          expect(ask("s3:GetObject", "arn:<P>:s3:::wardensec-authority-other-install-g01/r/000000000000.json")).toBe(
            "implicit deny",
          );
          for (const a of ["s3:ListBucketVersions", "s3:ListBucket"]) expect(ask(a, authority)).toBe("allow");
          expect(ask("s3:GetObjectVersion", `${authority}/${recordKey(2)}`)).toBe("allow");
          expect(ask("s3:GetObject", `${authority}/${manifest}`)).toBe("allow");
          const stopped = gen.replace("??", "01");
          expect(ask("s3:ListBucketVersions", stopped, { "s3:prefix": recordKey(0) })).toBe("allow");
          expect(ask("s3:GetObject", `${stopped}/${GENESIS_CLAIM_KEY}`)).toBe("allow");
          expect(ask("s3:ListBucketVersions", stopped, { "s3:prefix": recordKey(1) })).toBe("implicit deny");
          expect(ask("s3:GetObject", `${authority}/unrelated`)).toBe("implicit deny");
          const initial = placeholderDoc(present(raw, layer), {
            ...map,
            refs: { ...map.refs, AuthorityBucket: "" },
          }) as Policy;
          expect(verdict(initial, "s3:ListBucketVersions", stopped, { "s3:prefix": recordKey(0) })).toBe("allow");
          expect(verdict(initial, "s3:GetObject", `${stopped}/${GENESIS_CLAIM_KEY}`)).toBe("allow");
          for (const other of [stopped, authority.replace("<INSTALL_ID>", "other"), authority + "0"]) {
            expect(ask("s3:GetObjectVersion", `${other}/${recordKey(2)}`)).toBe("implicit deny");
            expect(ask("s3:GetObject", `${other}/${manifest}`)).toBe("implicit deny");
          }
          for (const key of [GENESIS_CLAIM_KEY, manifest, "r/short.json", "unrelated"])
            expect(ask("s3:GetObjectVersion", `${authority}/${key}`)).toBe("implicit deny");
        });
        it("has no bootstrap change-set reader", () => {
          for (const name of ["base", "base-deploy", "release", "gate"]) {
            const target = cf("wardensec-" + name).replace("/*", "/uuid");
            expect(ask("cloudformation:DescribeChangeSet", target)).toBe("implicit deny");
            expect(ask("cloudformation:DescribeStacks", target)).toBe("allow");
          }
        });
      });
    }
    for (const role of ecs ? ["GateRole"] : ["GateRole", "HandsRole"]) {
      const props = present(resources[role], role).Properties;
      const identity = doc(present((props.Policies as CfnObject[])[0]?.PolicyDocument, "PolicyDocument"));
      const head = role === "GateRole";
      // Each entry names the action and resource shapes used together at the port, including
      // service requests whose context differs from that of the function. Keep the request context
      // independent of the template so a bad condition cannot generate its own passing witness.
      const targets = new Map<string, Set<string>>();
      const check = (
        action: string,
        pattern: string,
        context: Record<string, string | readonly string[]> = {},
        example = pattern.replaceAll("?", "0").replaceAll("*", "sample").replaceAll("<SHA256_HEX>", archiveDigest),
        service = false,
      ) => {
        const patterns = targets.get(action) ?? new Set<string>();
        patterns.add(pattern);
        targets.set(action, patterns);
        for (const layer of [
          { ...identity, Statement: [...identity.Statement, ...attachedStatements(props, doc)] },
          boundary,
        ]) {
          const request = {
            principal: `arn:<P>:iam::${ACCOUNT}:role/${String(props.RoleName)}`,
            action,
            resource: example,
            context: {
              ...(head ? { "aws:PrincipalTag/wardensec:gate-bootstrap": bootstrap ? "yes" : "no" } : {}),
              ...(service
                ? {}
                : { "lambda:SourceFunctionArn": FUNCTION + (head ? "wardensec-gate" : "wardensec-gate-kube") }),
              ...context,
            },
          };
          const policy = pattern.includes("<SHA256_HEX>")
            ? renderJson<Policy>(layer, { SHA256_HEX: archiveDigest }, { strict: false })
            : layer;
          expect(evaluate(EMPTY, policy, request, ACCOUNT).verdict, `${role} ${action} ${example}`).toBe("allow");
        }
      };
      it(`${role} grants the resources of its calls (ecs=${ecs}, bootstrap=${bootstrap})`, () => {
        for (const a of ["logs:CreateLogStream", "logs:PutLogEvents"])
          check(a, group, {}, group.replace("*", "log-stream:stream"), true);
        check(
          "kms:Decrypt",
          "*",
          { "kms:ViaService": "lambda.<REGION>.amazonaws.com" },
          regional("kms", "key/example"),
          true,
        );
        if (!head) {
          const hash = "a".repeat(64);
          for (const key of [
            CLUSTER_KEY,
            renderKey(hash),
            kubePlanKey(hash),
            appliedKey(hash),
            "sha256/" + hash,
            "stock/" + hash,
          ])
            check(
              "s3:GetObject",
              `${release}/${key.replace(hash, key.startsWith("gate/") ? "?".repeat(64) : "*")}`,
              {},
              `${release}/${key}`,
            );
          for (const a of implicitHands.filter((a) => a.startsWith("ec2:"))) check(a, "*", {}, ENI, true);
        } else {
          for (const s of stacks)
            for (const a of [
              "DescribeChangeSet",
              "GetTemplate",
              "DescribeStacks",
              "DescribeEvents",
              "DescribeStackEvents",
            ])
              check(
                `cloudformation:${a}`,
                s,
                {},
                s.replace(":*:", ":eu-west-2:").replace("cluster-*", "cluster-prod").replace("/*", "/uuid"),
              );
          check("cloudformation:DescribeStacks", cf(ecs ? "wardensec-cluster" : "wardensec-ecs"));
          check("cloudformation:DescribeStacks", cf("wardensec-boundaries"));
          for (const s of [cf("wardensec-base"), cf("wardensec-release")])
            for (const a of ["DescribeStacks", "DescribeStackEvents"]) check(`cloudformation:${a}`, s);
          for (const n of [
            "wardensec-gate",
            "wardensec-hub",
            "wardensec-defend",
            "wardensec-member-defend",
            ...(ecs ? ["wardensec-ecs"] : []),
          ])
            check("cloudformation:DescribeStackResources", cf(n));
          for (const n of ["wardensec-gate", "wardensec-hub", ...(ecs ? ["wardensec-ecs"] : [])])
            check("cloudformation:ListStackResources", cf(n));
          for (const a of ["s3:GetObject", "s3:GetObjectVersion"]) {
            check(a, `${gen}/r/????????????.json`, {}, `${gen.replace("??", "01")}/${recordKey(0)}`);
            check(a, `${release}/*`, {}, `${release}/sha256/${"a".repeat(64)}`);
          }
          check("s3:GetObjectVersion", archive);
          for (const a of ["s3:ListBucket", "s3:ListBucketVersions"])
            for (const b of [gen, release]) check(a, b, {}, b.replace("??", "01"));
          const memberPlans = `${bucket("state")}/wardensec/<INSTALL_ID>/console/member-plans/`;
          check("s3:GetObject", `${memberPlans}*`, {}, `${memberPlans}${"a".repeat(64)}.json`);
          for (const k of ["gate/*", "index/*", "deploy-window.json"]) check("s3:PutObject", `${release}/${k}`);
          for (const a of ["GetAlias", "ListVersionsByFunction"]) for (const f of functions) check(`lambda:${a}`, f);
          check("lambda:GetFunctionConfiguration", `${FUNCTION}wardensec-gate`);
          check("lambda:GetFunctionConfiguration", `${FUNCTION}wardensec-defend`);
          if (!ecs) check("lambda:InvokeFunction", `${FUNCTION}wardensec-gate-kube:live`);
          for (const a of ["ListRoleTags", "ListAttachedRolePolicies", "ListRolePolicies"]) check(`iam:${a}`, deploy);
          check("iam:ListRoleTags", `arn:<P>:iam::${ACCOUNT}:role/Wardensec-Hub-ReadOnly`);
          check("lambda:InvokeFunction", `${FUNCTION}wardensec-applier`);
          check("lambda:InvokeFunction", `${FUNCTION}wardensec-applier-fuse`);
          for (const a of ["iam:AttachRolePolicy", "iam:DetachRolePolicy"])
            check(a, deploy, { "iam:PolicyARN": `arn:<P>:iam::${ACCOUNT}:policy/${hostingPolicies[0]}` });
          // The window fuse (src/install/deploy-window.ts): attached and detached like a grant, verified read-only;
          // deadline writes belong solely to wardensec-applier-fuse.
          const fuse = `arn:<P>:iam::${ACCOUNT}:policy/Wardensec-Deploy-${ecs ? "Ecs-" : ""}Fuse`;
          for (const a of ["iam:AttachRolePolicy", "iam:DetachRolePolicy"]) check(a, deploy, { "iam:PolicyARN": fuse });
          for (const a of ["iam:GetPolicy", "iam:GetPolicyVersion"]) check(a, fuse);
          for (const a of ["iam:TagRole", "iam:UntagRole"])
            check(a, deploy, { "aws:TagKeys": ["wardensec:window:idle"] });
          for (const a of ["ecr:BatchGetImage", "ecr:BatchCheckLayerAvailability"])
            check(a, regional("ecr", "repository/wardensec/<INSTALL_ID>/wardensec"));
          const gateIdentity = { ...identity, Statement: [...identity.Statement, ...attachedStatements(props, doc)] };
          const checkReader = (action: string, resource: string) => {
            const gate = {
              principal: `arn:<P>:iam::${ACCOUNT}:role/Wardensec-Gate`,
              action,
              resource,
              context: { "lambda:SourceFunctionArn": FUNCTION + "wardensec-gate" },
            };
            expect(evaluate(EMPTY, gateIdentity, gate, ACCOUNT).verdict, action).not.toBe("allow");
            for (const layer of readerLayers)
              expect(
                evaluate(
                  EMPTY,
                  layer,
                  { principal: `arn:<P>:iam::${ACCOUNT}:role/wardensec/IAM`, action, resource },
                  ACCOUNT,
                ).verdict,
                action,
              ).toBe("allow");
          };
          const pool = regional("cognito-idp", "userpool/<REGION>_<POOL_SUFFIX>");
          for (const a of ["AdminCreateUser", "AdminDeleteUser", "AdminGetUser", "ListUsers"])
            check(`cognito-idp:${a}`, pool, { "aws:ResourceTag/wardensec:edge": "wardensec-edge" });
          check(
            "secretsmanager:GetSecretValue",
            regional("secretsmanager", "secret:wardensec/<INSTALL_ID>/people-key-??????"),
          );
          check(
            "secretsmanager:PutSecretValue",
            regional("secretsmanager", "secret:wardensec/<INSTALL_ID>/push-staged-??????"),
          );
          for (const a of ["kms:Decrypt", "kms:GenerateDataKey"])
            check(
              a,
              "*",
              { "kms:ViaService": "secretsmanager.<REGION>.amazonaws.com" },
              regional("kms", "key/example"),
              true,
            );
          for (const n of ["defend-confirm", "pager"]) {
            check("sns:Subscribe", topic(n));
            checkReader("sns:ListSubscriptionsByTopic", topic(n));
          }
          check("sns:Publish", topic("pager"));
          for (const a of ["account:ListRegions", "eks:DescribeCluster"]) check(a, "*");
          for (const a of [
            "iam:ListRoles",
            "iam:ListUsers",
            "ec2:DescribeRouteTables",
            "ec2:DescribeNatGateways",
            "ec2:DescribeNetworkInterfaces",
            "ec2:DescribeVpcEndpoints",
            "ec2:DescribeSubnets",
            "ec2:DescribeManagedPrefixLists",
            "ec2:GetManagedPrefixListEntries",
            "ec2:DescribeInstances",
          ])
            checkReader(a, "*");
          for (const principal of ["role/reviewed", "user/reviewed"])
            checkReader("iam:SimulatePrincipalPolicy", `arn:<P>:iam::${ACCOUNT}:${principal}`);
          for (const name of ["wardensec-verifier", "wardensec-fence-writer"]) {
            const prefix = `signed/${name}/`;
            check("s3:ListBucket", bucket("signed"), { "s3:prefix": prefix });
            check("s3:GetObject", `${bucket("signed")}/${prefix}*`);
          }
          for (const a of ["ListStackInstances", "DescribeStackInstance", "DescribeStackSetOperation"])
            check(`cloudformation:${a}`, regional("cloudformation", "stackset/wardensec-member-defend:*"));
          if (ecs) {
            check("ecs:ListTasks", "*", { "ecs:cluster": regional("ecs", "cluster/wardensec") }, "*");
            expect(ECS_SERVICES).toEqual([
              "wardensec-console",
              "wardensec-egress",
              "wardensec-lane",
              "wardensec-preview",
            ]);
            for (const service of ECS_SERVICES)
              check("ecs:DescribeServices", regional("ecs", "service/wardensec/" + service));
            check("ecs:DescribeTasks", regional("ecs", "task/wardensec/*"));
            check("ecs:DescribeTaskDefinition", "*", {}, regional("ecs", "task-definition/wardensec-console:1"));
          }
        }
        const relevant = (action: string, resource: string) => {
          if (resource !== "*" && resource.split(":")[2] !== action.split(":")[0]) return false;
          if (action.startsWith("s3:")) return /GetObject|PutObject/.test(action) === resource.includes("/");
          if (action === "ecs:DescribeServices") return resource.includes(":service/");
          if (action === "ecs:DescribeTasks") return resource.includes(":task/");
          return true;
        };
        for (const statement of identity.Statement.filter((s) => s.Effect === "Allow")) {
          const actions = list(statement.Action);
          for (const resource of list(statement.Resource)) {
            const applicable = actions.filter((a) => relevant(a, resource));
            expect(applicable.length, `${role} has no call on ${resource}`).toBeGreaterThan(0);
            for (const action of applicable) {
              expect(targets.get(action)?.has(resource), `${role} has no call for ${action} on ${resource}`).toBe(true);
            }
          }
        }
      });
      it(`${role} names only actions used by code or a service (ecs=${ecs}, bootstrap=${bootstrap})`, () => {
        expect(allCalls.issues).toEqual([]);
        const actions = new Set([...gateActions(role).map((c) => c.action), ...(head ? implicitHead : implicitHands)]);
        const allows = identity.Statement.filter((s) => s.Effect === "Allow");
        for (const s of allows) {
          for (const action of list(s.Action)) expect(actions.has(action), `${s.Sid} ${action}`).toBe(true);
        }
      });
      if (!head) {
        it(`denies the hands unrelated gate receipts (bootstrap=${bootstrap})`, () => {
          expect(verdict(identity, "s3:GetObject", release + "/gate/refusals/fixture.json")).toBe("implicit deny");
        });
        continue;
      }
      it(`denies reads of an unrelated service (ecs=${ecs}, bootstrap=${bootstrap})`, () => {
        expect(verdict(identity, "ecs:DescribeServices", regional("ecs", "service/wardensec/other"))).toBe(
          "implicit deny",
        );
      });
      it(`allows the head's named targets in both layers (ecs=${ecs}, bootstrap=${bootstrap})`, () => {
        const fn = `${FUNCTION}wardensec-gate`;
        const ask = (a: string, r: string, allowed: boolean, c: Record<string, string> = {}) => {
          expect(
            [identity, boundary].every(
              (policy) =>
                verdict(policy, a, r, {
                  "lambda:SourceFunctionArn": fn,
                  "aws:PrincipalArn": `arn:<P>:iam::${ACCOUNT}:role/Wardensec-Gate`,
                  "aws:PrincipalTag/wardensec:gate-bootstrap": bootstrap ? "yes" : "no",
                  ...c,
                }) === "allow",
            ),
            `${a} ${r}`,
          ).toBe(allowed);
        };
        for (const [action, resource] of [
          ["s3:DeleteBucket", bucket("edge-logs")],
          ["kms:ScheduleKeyDeletion", regional("kms", "key/*")],
          ["kms:DeleteAlias", regional("kms", "alias/wardensec-ledger-<INSTALL_ID>")],
          ["logs:DeleteLogGroup", regional("logs", "log-group:/wardensec/ledger/<INSTALL_ID>")],
          ["cognito-idp:DeleteUserPool", regional("cognito-idp", "userpool/<REGION>_abcdefghijkl")],
        ] as const)
          ask(action, resource, false, { "aws:ResourceTag/wardensec:install": "<INSTALL_ID>" });
        expect(
          verdict(identity, "cloudformation:SetStackPolicy", cf("wardensec-unmanaged").replace("/*", "/uuid")),
        ).not.toBe("allow");
        for (const s of stacks)
          ask(
            "cloudformation:SetStackPolicy",
            s.replace("cluster-*", "cluster-prod").replace(":*:", ":eu-west-2:").replace("/*", "/uuid"),
            false,
          );
        for (const s of [cf("wardensec-base"), cf("wardensec-release"), cf("wardensec-boundaries")])
          ask("cloudformation:DescribeStacks", s.replace("/*", "/uuid"), true);
        for (const key of preGenesisStacks(ecs).filter((k) => k !== "gate")) {
          const r = cf(GATE_STACK_NAMES[key], key === "hubGlobal" ? "us-east-1" : "<REGION>").replace("/*", "/uuid");
          const c = { "aws:ResourceTag/wardensec:install": "<INSTALL_ID>" };
          ask("cloudformation:DeleteStack", r, false, c);
        }
        // The live-alias proof's reads name the function alone: IAM authorizes them on its unqualified ARN.
        for (const a of ["lambda:GetAlias", "lambda:ListVersionsByFunction"]) {
          for (const f of functions) ask(a, f, true);
          ask(a, `${fn}-unrelated`, false);
        }
        ask("lambda:GetFunctionConfiguration", fn, true);
        ask("lambda:GetFunctionConfiguration", `${FUNCTION}wardensec-defend`, true);
        ask("lambda:GetFunctionConfiguration", `${FUNCTION}wardensec-defend-other`, false);
        ask("lambda:GetAlias", `${FUNCTION}wardensec-defend`, false);
        for (const g of ["01", "37", "99"]) {
          const b = gen.replace("??", g);
          for (const a of ["s3:ListBucket", "s3:ListBucketVersions"]) ask(a, b, true);
          for (const a of ["s3:GetObject", "s3:GetObjectVersion"]) ask(a, `${b}/${recordKey(0)}`, true);
        }
        ask("s3:GetObject", `${gen.replace("<INSTALL_ID>", "other").replace("??", "01")}/${recordKey(0)}`, false);
        for (const action of ["iam:AttachRolePolicy", "iam:DetachRolePolicy"]) {
          for (const name of [...hostingPolicies, "Wardensec-Deploy-7", "Wardensec-Deploy-extra-1"])
            ask(action, deploy, hostingPolicies.includes(name), {
              "iam:PolicyARN": `arn:<P>:iam::${ACCOUNT}:policy/${name}`,
            });
        }
      });
    }
  }
}

for (const ecs of [false, true]) {
  for (const bootstrap of [false, true]) {
    describe(`shared gate boundary (ecs=${ecs}, bootstrap=${bootstrap})`, () => {
      const map: typeof GATE_MAP = {
        ...GATE_MAP,
        conditions: { ...GATE_MAP.conditions, IsEks: !ecs, IsEcs: ecs, Bootstrap: bootstrap },
      };
      const doc = (raw: CfnValue) => placeholderDoc(raw, map) as Policy;
      const boundary = doc(present(resources.GateBoundary?.Properties.PolicyDocument, "GateBoundary"));
      const names: Record<string, string | null> = {
        GateRole: "wardensec-gate",
        SchedulerRole: null,
        ...(!ecs && { HandsRole: "wardensec-gate-kube", RetireKubeRole: "wardensec-gate-retire-kube" }),
      };
      it("covers every role using this boundary", () => {
        const roles = Object.entries(resources).filter(
          ([, r]) =>
            r.Type === "AWS::IAM::Role" &&
            (!r.Condition || map.conditions[r.Condition]) &&
            (r.Properties.PermissionsBoundary as { "Fn::Sub"?: string } | undefined)?.["Fn::Sub"] ===
              "arn:${AWS::Partition}:iam::${AWS::AccountId}:policy/Wardensec-Boundary-Gate",
        );
        expect(roles.map(([id]) => id).sort()).toEqual(Object.keys(names).sort());
      });
      for (const [id, name] of Object.entries(names)) {
        const props = present(resources[id], id).Properties;
        const identity: Policy = {
          ...EMPTY,
          Statement: [
            ...((props.Policies as CfnObject[] | undefined) ?? []).flatMap(
              (p) => doc(present(p.PolicyDocument, id)).Statement,
            ),
            ...attachedStatements(props, doc),
          ],
        };
        const probes = [
          ["cloudformation:SetStackPolicy", cf("wardensec-unmanaged").replace("/*", "/uuid")],
          ["s3:GetObject", `${gen.replace("<INSTALL_ID>", "other").replace("??", "01")}/${recordKey(0)}`],
          ["lambda:GetAlias", `${FUNCTION}wardensec-gate-unrelated`],
          ["iam:AttachRolePolicy", deploy],
          ["ec2:DeleteNetworkInterface", ENI],
        ] as const;
        for (const [action, resource] of probes) {
          it(`${id} cannot use ${action} on ${resource}`, () => {
            expect(props.ManagedPolicyArns).toEqual(
              id === "GateRole" ? [{ Ref: "GateRegionalAuditPolicy" }, { Ref: "GateMeasurementAccess" }] : undefined,
            );
            const request = {
              principal: `arn:<P>:iam::${ACCOUNT}:role/${props.RoleName}`,
              action,
              resource,
              context: {
                ...(name && { "lambda:SourceFunctionArn": FUNCTION + name }),
                ...(action === "iam:AttachRolePolicy" && {
                  "iam:PolicyARN": `arn:<P>:iam::${ACCOUNT}:policy/Wardensec-Deploy-Unlisted`,
                }),
              },
            };
            const decisions = [identity, boundary].map((policy) => evaluate(EMPTY, policy, request, ACCOUNT).verdict);
            expect(decisions).not.toEqual(["allow", "allow"]);
          });
        }
      }
      it("denies Gate a regional change set even with the former install, role and template pins", () => {
        const identity = doc(present(resources.GateRegionalAuditPolicy?.Properties.PolicyDocument, "regional policy"));
        const target = cf("wardensec-member-audit-us-west-2", "us-west-2").replace("/*", "/uuid");
        const context = {
          "aws:RequestTag/wardensec:install": "<INSTALL_ID>",
          "aws:ResourceTag/wardensec:install": "<INSTALL_ID>",
          "cloudformation:ChangeSetName": "wd-gate-region",
          "cloudformation:RoleArn": deploy,
          "cloudformation:TemplateUrl":
            "https://wardensec-release-<HUB_ACCT>-<INSTALL_ID>.s3.<REGION>.amazonaws.com/gate/0123456789abcdef/wardensec-member.yaml?versionId=1",
        };
        for (const op of ["CreateChangeSet", "ExecuteChangeSet", "DeleteChangeSet"])
          expect(verdict(identity, `cloudformation:${op}`, target, context)).toBe("deny");
      });
      it("refuses stack writes in the Gate ceiling across the install and outside it", () => {
        const stack = (name: string, region?: string) => cf(name, region).replace("/*", "/uuid");
        for (const resource of [
          stack("wardensec-unmanaged"),
          stack("wardensec-hub-global", "us-east-1"),
          stack("wardensec-defend-cluster-prod", "ap-south-1"),
          stack("unmanaged"),
          stack("wardensec-hub", "ap-south-1"),
          stack("wardensec-hub").replace(ACCOUNT, "other"),
        ])
          for (const action of ["CreateChangeSet", "SetStackPolicy", "DeleteStack", "ContinueUpdateRollback"])
            expect(verdict(boundary, `cloudformation:${action}`, resource), resource).not.toBe("allow");
      });
    });
  }
}

it("limits retire to reading its named cluster inventory and deleting only the four Defend objects", () => {
  const chart = readChart("charts/wardensec");
  const yaml = renderChart(chart, chartValues(chart)).files.get("rbac.yaml");
  const role = parseAllDocuments(present(yaml, "rbac.yaml"))
    .map((d) => d.toJS())
    .find((obj) => obj?.kind === "ClusterRole" && obj.metadata.name === "wardensec-retire");
  type Rule = { apiGroups: string[]; resources: string[]; verbs: string[]; resourceNames?: string[] };
  const matches = (values: string[], value: string) => values.includes("*") || values.includes(value);
  for (const [kind, resource, group, owned] of [
    ["ClusterRole", "clusterroles", "rbac.authorization.k8s.io", "wardensec-defend"],
    ["ClusterRoleBinding", "clusterrolebindings", "rbac.authorization.k8s.io", "wardensec-defend"],
    [
      "ValidatingAdmissionPolicy",
      "validatingadmissionpolicies",
      "admissionregistration.k8s.io",
      "wardensec-defend-guard",
    ],
    [
      "ValidatingAdmissionPolicyBinding",
      "validatingadmissionpolicybindings",
      "admissionregistration.k8s.io",
      "wardensec-defend-guard",
    ],
  ] as const) {
    const allows = (verb: string, name: string) =>
      (role.rules as Rule[]).some(
        (r) =>
          matches(r.apiGroups, group) &&
          matches(r.resources, resource) &&
          matches(r.verbs, verb) &&
          (!r.resourceNames?.length || r.resourceNames.includes(name)),
      );
    expect(allows("delete", "wardensec-retire"), kind).toBe(false);
    expect(allows("get", "wardensec-retire"), kind).toBe(false);
    const inventory = CLUSTER_SCOPED_ORDER.filter((r) => r.kind === kind);
    expect(inventory.map((r) => r.name)).toContain(owned);
    expect(allows("delete", `${owned}-other`)).toBe(false);
    for (const ref of inventory)
      for (const verb of ["get", "delete"])
        expect(allows(verb, ref.name), ref.name).toBe(verb === "get" || ref.name === owned);
  }
});
