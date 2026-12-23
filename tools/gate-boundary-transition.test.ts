import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { AwsError } from "../src/awslite/http.js";
import { adoptionProofResult } from "../src/gate/adoption-proof.js";
import { gateArchiveProof } from "../src/gate/code-pin.js";
import { readObservedStackResources } from "../src/gate/stack-observation.js";
import { maxOrder, order, PARTIAL, WHOLE } from "../src/proof/__fixtures__/scope.js";
import { renderArena } from "../src/proof/arena.js";
import { drillNames } from "../src/proof/drill/names.js";
import { stackTemplate } from "../src/proof/drill/render.js";
import { renderModule, resolveModule } from "../src/proof/module/template.js";
import {
  CfnError,
  type CfnObject,
  type CfnValue,
  extractPolicyDocuments,
  findPolicyDoc,
  type NormaliseMap,
} from "./cfn.js";
import {
  asList,
  evaluate,
  glob,
  type Policy as IamPolicy,
  type Statement as IamStatement,
  statementsOf,
} from "./defend-iam.js";
import {
  BASE_MAP,
  conditionCombinations,
  documentConditions,
  GATE_MAP,
  GATE_PARTITIONS,
  INSTALL_VALUES,
  loadTemplate,
  placeholderDoc,
  TEMPLATES,
} from "./policy-docs.js";
import { PROOF_ACCOUNTS, sizedProofDocs } from "./proof-sizes.js";
import { renderJson } from "./render-placeholders.js";

interface Statement {
  Effect: string;
  Action: string | string[];
  Resource: string | string[];
  Condition?: unknown;
  Sid?: string;
}
interface Policy {
  Version: string;
  Statement: Statement[];
}
const before = JSON.parse(
  readFileSync(new URL("./__fixtures__/gate-reader-before-transfer.json", import.meta.url), "utf8"),
) as {
  commit: string;
  boundary: CfnValue;
  gate: CfnValue[];
  reader: CfnValue;
};
const reviewedAdjustments = JSON.parse(
  readFileSync(new URL("./__fixtures__/gate-reader-reviewed-adjustments.json", import.meta.url), "utf8"),
) as {
  name: string;
  member: number;
  sources: string[];
  targets?: ("gate" | "boundary")[];
  before: CfnValue | CfnValue[] | null;
  after: CfnValue[];
}[];
for (const adjustment of reviewedAdjustments) {
  if (!adjustment.sources?.length) throw new Error(`Missing source for ${adjustment.name}`);
  if (adjustment.member === 463) continue;
  for (const target of adjustment.targets ?? ["gate"]) {
    const documents = (target === "gate" ? before.gate : [before.boundary]) as { Statement: CfnValue[] }[];
    const destination = documents[0];
    if (!destination) throw new Error("Missing authority document for " + adjustment.name);
    const originals =
      adjustment.before === null ? [] : Array.isArray(adjustment.before) ? adjustment.before : [adjustment.before];
    for (const original of originals) {
      const matches = documents.flatMap(({ Statement: statements }) =>
        statements.flatMap((statement, index) =>
          JSON.stringify(statement) === JSON.stringify(original) ? [{ statements, index }] : [],
        ),
      );
      if (matches.length !== 1 || !matches[0])
        throw new Error(
          `Missing unique frozen statement for ${adjustment.name} ${JSON.stringify(original).slice(0, 240)}`,
        );
      matches[0].statements.splice(matches[0].index, 1);
    }
    destination.Statement.push(...adjustment.after);
  }
}

function documents(name: string) {
  const t = TEMPLATES.find((t) => t.name === name);
  if (!t) throw new Error("Missing template " + name);
  return extractPolicyDocuments(loadTemplate(t));
}
const g = documents("gate"),
  b = documents("base");
const gateSpec = TEMPLATES.find((t) => t.name === "gate");
if (!gateSpec) throw new Error("Missing gate template");
const gateTemplate = loadTemplate(gateSpec);
const resources = gateTemplate.Resources as Record<string, { Properties: { ManagedPolicyArns: { Ref: string }[] } }>;
const gate = [
  ...g.filter((d) => d.logicalId === "GateRole" && d.path.startsWith("Policies[")).map((d) => d.doc),
  ...(resources.GateRole?.Properties.ManagedPolicyArns ?? []).map((ref) => findPolicyDoc(g, ref.Ref)),
];
const boundary = findPolicyDoc(documents("boundaries"), "GateBoundary");
const grant = findPolicyDoc(b, "GateMeasurementPolicy"),
  cap = findPolicyDoc(b, "GateMeasurementBoundary");
const render = (d: CfnValue, m: NormaliseMap) => placeholderDoc(d, m) as Policy;
const codeArn = "arn:<P>:s3:::wardensec-templates-<HUB_ACCT>-<REGION>-<INSTALL_ID>/code/";
// The approved Gate-only read.
const archiveIdentity = { Effect: "Allow", Action: "s3:GetObjectVersion", Resource: `${codeArn}<SHA256_HEX>` };
const archiveBoundary = { ...archiveIdentity, Resource: codeArn + "?".repeat(64) };
const archiveChange = (layer: "gate" | "boundary") =>
  tuples([{ Version: "2012-10-17", Statement: [layer === "gate" ? archiveIdentity : archiveBoundary] }]);
const observedStackResources = (ecs: boolean): Statement => ({
  Effect: "Allow",
  Action: "cloudformation:ListStackResources",
  Resource: [
    "arn:<P>:cloudformation:<REGION>:<HUB_ACCT>:stack/wardensec-gate/*",
    "arn:<P>:cloudformation:<REGION>:<HUB_ACCT>:stack/wardensec-hub/*",
    ...(ecs ? ["arn:<P>:cloudformation:<REGION>:<HUB_ACCT>:stack/wardensec-ecs/*"] : []),
  ],
});
const observedStackChange = (ecs: boolean) =>
  tuples([{ Version: "2012-10-17", Statement: [observedStackResources(ecs)] }]);
const codePrefix = renderJson<string>(codeArn, INSTALL_VALUES, { strict: true });

// IAM policy variables can expand to more than the example values, including characters before the /code/ boundary.
const policyPattern = (value: string) => value.replace(/\$\{[^}]*\}/g, "*");
type Character = string | { accepts: RegExp; repeat?: true };
const codePaths: readonly Character[][] = GATE_PARTITIONS.map((partition) => [
  ...`arn:${partition}:s3:::wardensec-templates-`,
  ...Array.from({ length: 12 }, () => ({ accepts: /[0-9]/ })),
  "-",
  { accepts: /[a-z0-9-]/, repeat: true },
  "-",
  ...Array.from({ length: 8 }, () => ({ accepts: /[a-z2-7]/ })),
  ..."/code/",
  { accepts: /[\s\S]/, repeat: true },
]);

/** Intersection with a valid deployment bucket and its code path, independently of the fixture's account or Region. */
function overlapsCode(resource: string): boolean {
  const pattern = policyPattern(resource);
  return codePaths.some((code) => {
    const states: [number, number][] = [[0, 0]];
    const seen = new Set<string>();
    while (states.length > 0) {
      const [i, j] = states.pop() as [number, number];
      const key = `${i}/${j}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const left = pattern[i];
      const right = code[j];
      const repeats = typeof right === "object" && right.repeat;
      if (left === undefined && right === undefined) return true;
      if (left === "*") states.push([i + 1, j]);
      if (repeats) states.push([i, j + 1]);
      if (left === undefined || right === undefined) continue;
      const matches =
        left === "*" || left === "?" || (typeof right === "string" ? left === right : right.accepts.test(left));
      if (matches) states.push([left === "*" ? i : i + 1, repeats ? j : j + 1]);
    }
    return false;
  });
}

function codeGrants(policy: IamPolicy) {
  type Match = {
    action: readonly string[];
    notAction: IamStatement["NotAction"];
    resources?: readonly string[];
    notResource?: readonly string[];
    condition?: IamStatement["Condition"];
  };
  return statementsOf(policy).flatMap<Match>((statement) => {
    if (statement.Effect !== "Allow") return [];
    const action = archiveIdentity.Action;
    const matching = asList(statement.Action).filter((pattern) => glob(policyPattern(pattern), action, true));
    const allows = statement.NotAction
      ? !asList(statement.NotAction).some(
          (pattern) => pattern === policyPattern(pattern) && glob(pattern, action, true),
        )
      : matching.length > 0;
    if (!allows) return [];
    if (statement.NotResource) {
      const excluded = asList(statement.NotResource);
      if (excluded.includes("*")) return [];
      return [
        { action: matching, notAction: statement.NotAction, notResource: excluded, condition: statement.Condition },
      ];
    }
    const resources = asList(statement.Resource).filter(overlapsCode);
    return resources.length === 0
      ? []
      : [{ action: matching, notAction: statement.NotAction, resources, condition: statement.Condition }];
  });
}

type DocumentEvidence = { id: string; policy: IamPolicy };
function allRoleDocuments(hosting: "ecs" | "eks"): DocumentEvidence[] {
  const templates = TEMPLATES.flatMap((template) =>
    extractPolicyDocuments(loadTemplate(template)).flatMap((document) => {
      if (!document.type.startsWith("AWS::IAM::") || document.path === "AssumeRolePolicyDocument") return [];
      const map = {
        ...template.map,
        conditions: { ...template.map.conditions, IsEcs: hosting === "ecs", IsEks: hosting === "eks" },
      };
      const options = documentConditions(document.doc).filter((name) => name !== "IsEcs" && name !== "IsEks");
      return conditionCombinations(map, options).flatMap((combination) => {
        try {
          const policy = renderJson<IamPolicy>(placeholderDoc(document.doc, combination), INSTALL_VALUES, {
            strict: true,
          });
          return [{ id: `${template.name}/${document.logicalId}.${document.path}`, policy }];
        } catch (error) {
          // The size gate uses the same assignments. A branch with an unmapped resource renders no document.
          if ((error instanceof CfnError && /^unmapped /.test(error.message)) || error instanceof SyntaxError)
            return [];
          throw error;
        }
      });
    }),
  );
  return [...templates, ...generatedProofDocuments()];
}

/** The same runtime renderers that send the arena, module and drill documents to AWS. */
function generatedProofDocuments(): DocumentEvidence[] {
  const identity = (template: string, rendered: CfnObject) =>
    extractPolicyDocuments(rendered)
      .filter(({ type, path }) => type.startsWith("AWS::IAM::") && path !== "AssumeRolePolicyDocument")
      .map(({ logicalId, path, doc }) => ({
        id: `${template}/${logicalId}.${path}`,
        policy: doc as unknown as IamPolicy,
      }));
  const variants = PROOF_ACCOUNTS.flatMap((count) => [
    { name: `${count}-accounts-whole`, order: order(count, WHOLE) },
    { name: `${count}-accounts-partial`, order: order(count, PARTIAL) },
    { name: `${count}-accounts-whole-max`, order: maxOrder(count, WHOLE) },
    { name: `${count}-accounts-partial-max`, order: maxOrder(count, PARTIAL) },
  ]);
  const account = String(INSTALL_VALUES.HUB_ACCT);
  const region = String(INSTALL_VALUES.REGION);
  const module = resolveModule(renderModule(), account, region, {
    install: String(INSTALL_VALUES.INSTALL_ID),
    trailLogGroup: "fixture-trail",
    clusterAuditLogGroup: "/aws/eks/fixture/cluster",
  }) as CfnObject;
  const drill = {
    run: "q4m8x2k7",
    partition: "aws" as const,
    account,
    region,
    launcher_role_arn: `arn:aws:iam::${account}:role/FixtureLauncher`,
    not_before: "2026-12-01T16:00:00Z",
    expires: "2026-12-01T19:00:00Z",
  };
  return [
    ...identity("proof-module-runtime", module),
    ...identity("proof-drill-runtime", stackTemplate(drillNames(drill.run, drill), drill) as unknown as CfnObject),
    ...variants.flatMap(({ name, order: arena }) => identity(`proof-arena-${name}`, renderArena(arena))),
    ...sizedProofDocs()
      // Arena and module identity policies come from the actual rendered template above.
      .filter(({ type }) => type === "SessionPolicy")
      .map(({ template, logicalId, path, doc }) => ({
        id: `${template}/${logicalId}.${path}`,
        policy: doc as IamPolicy,
      })),
  ];
}

function grantsOf(documents: readonly DocumentEvidence[]) {
  const grants = new Map<string, string>();
  for (const { id, policy } of documents) {
    for (const row of codeGrants(policy)) {
      const key = JSON.stringify([id, row]);
      grants.set(key, key);
    }
  }
  return [...grants.keys()].sort();
}

function tuples(docs: Policy[], skip: ReadonlySet<string> = new Set()) {
  const result = new Set<string>();
  for (const doc of docs) {
    expect(doc.Version).toBe("2012-10-17");
    for (const { Effect, Action, Resource, Condition, Sid: _sid, ...rest } of doc.Statement) {
      expect(Object.keys(rest)).toEqual([]);
      const actions = [Action].flat();
      // These boundary reads are packed across four distinct AWS resource namespaces.
      const packed = actions.includes("events:DescribeRule") && actions.includes("kms:DescribeKey");
      for (const action of actions) {
        if (skip.has(action)) continue;
        for (const resource of [Resource].flat()) {
          const service = /^arn:[^:]+:(cloudformation|s3|events|kms):/.exec(resource)?.[1];
          if (packed && service !== undefined && !action.startsWith(service + ":")) continue;
          result.add(JSON.stringify([Effect, action, resource, Condition ?? null]).replaceAll("arn:<P>:", "arn:aws:"));
        }
      }
    }
  }
  return result;
}
const FUSE_ACTIONS = ["iam:GetPolicy", "iam:GetPolicyVersion"] as const;

function fuseWindowAdjusted(
  expected: Set<string>,
  layer: "gate" | "boundary",
  ecs: boolean,
  skip?: ReadonlySet<string>,
) {
  const prefix = ecs ? "Wardensec-Deploy-Ecs" : "Wardensec-Deploy";
  const oldSuffixes = ["*1", "*2", "*3", "*4", "*5", "*6"];
  const oldAttach: Statement = {
    Effect: "Allow",
    Action: ["iam:AttachRolePolicy", "iam:DetachRolePolicy"],
    Resource: "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Deploy",
    Condition: {
      ArnLike: { "iam:PolicyARN": `arn:<P>:iam::<HUB_ACCT>:policy/${prefix}-?` },
      StringLike: { "iam:PolicyARN": oldSuffixes },
    },
  };
  const removed: Statement[] = [oldAttach];
  const added: Statement[] = [];
  if (layer === "gate") {
    added.push(
      {
        Effect: "Allow",
        Action: ["iam:AttachRolePolicy", "iam:DetachRolePolicy"],
        Resource: "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Deploy",
        Condition: {
          ArnLike: {
            "iam:PolicyARN": [
              `arn:<P>:iam::<HUB_ACCT>:policy/${prefix}-?`,
              `arn:<P>:iam::<HUB_ACCT>:policy/${prefix}-Fuse`,
            ],
          },
          StringLike: { "iam:PolicyARN": [...oldSuffixes, "*Fuse"] },
        },
      },
      {
        Effect: "Allow",
        Action: "iam:AttachRolePolicy",
        Resource: "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Deploy",
        Condition: {
          StringEquals: { "aws:ResourceTag/wardensec:defend": "defend" },
          ArnEquals: {
            "iam:PolicyARN": (ecs ? [1] : [1, 2]).map((n) => `arn:<P>:iam::<HUB_ACCT>:policy/${prefix}-Defend-${n}`),
          },
        },
      },
      {
        Effect: "Allow",
        Action: "iam:DetachRolePolicy",
        Resource: "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Deploy",
        Condition: {
          ArnEquals: {
            "iam:PolicyARN": (ecs ? [1] : [1, 2]).map((n) => `arn:<P>:iam::<HUB_ACCT>:policy/${prefix}-Defend-${n}`),
          },
        },
      },
      {
        Effect: "Allow",
        Action: [...FUSE_ACTIONS],
        Resource: `arn:<P>:iam::<HUB_ACCT>:policy/${prefix}-Fuse`,
      },
      {
        Effect: "Allow",
        Action: "lambda:InvokeFunction",
        Resource: "arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-applier-fuse",
      },
    );
  } else {
    const stacksActions = [
      "cloudformation:DescribeChangeSet",
      "cloudformation:GetTemplate",
      "cloudformation:DescribeStacks",
      "cloudformation:DescribeStackEvents",
      "cloudformation:DescribeStackResources",
      "cloudformation:DescribeEvents",
      "cloudformation:GetStackPolicy",
      "s3:GetObject",
      "s3:GetObjectVersion",
      "s3:ListBucket",
      "s3:ListBucketVersions",
      "lambda:InvokeFunction",
      "sts:AssumeRole",
      "sns:Subscribe",
    ];
    const groupedActions = [
      "iam:ListRoleTags",
      "iam:ListAttachedRolePolicies",
      "iam:ListRolePolicies",
      "lambda:GetFunctionConfiguration",
      "secretsmanager:PutSecretValue",
      "sns:Subscribe",
      "sns:Publish",
    ];
    const groupedOtherResources = [
      "arn:aws:sns:<REGION>:<HUB_ACCT>:wardensec-pager",
      "arn:aws:lambda:<REGION>:<HUB_ACCT>:function:wardensec-defend",
      "arn:aws:secretsmanager:<REGION>:<HUB_ACCT>:secret:wardensec/<INSTALL_ID>/push-staged-??????",
    ];
    removed.push(
      {
        Effect: "Allow",
        Action: stacksActions,
        Resource: "arn:aws:lambda:<REGION>:<HUB_ACCT>:function:wardensec-applier",
      },
      {
        Effect: "Allow",
        Action: ["iam:TagRole", "iam:UntagRole"],
        Resource: "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Deploy",
        Condition: { "ForAllValues:StringLike": { "aws:TagKeys": "wardensec:window:*" } },
      },
      {
        Effect: "Allow",
        Action: groupedActions,
        Resource: "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Deploy",
      },
    );
    added.push(
      {
        Effect: "Allow",
        Action: stacksActions,
        Resource: "arn:aws:lambda:<REGION>:<HUB_ACCT>:function:wardensec-applier*",
      },
      {
        Effect: "Allow",
        Action: ["iam:AttachRolePolicy", "iam:DetachRolePolicy"],
        Resource: "arn:<P>:iam::*:role/Wardensec-Deploy",
        Condition: { ArnLike: { "iam:PolicyARN": "arn:<P>:iam::<HUB_ACCT>:policy/Wardensec-Deploy-*" } },
      },
      {
        Effect: "Allow",
        Action: ["iam:TagRole", "iam:UntagRole"],
        Resource: "arn:<P>:iam::*:role/Wardensec-Deploy",
        Condition: { "ForAllValues:StringLike": { "aws:TagKeys": "wardensec:window:*" } },
      },
      {
        Effect: "Allow",
        Action: [...groupedActions, ...FUSE_ACTIONS],
        Resource: ["arn:<P>:iam::*:role/Wardensec-Deploy", "arn:<P>:iam::*:policy/Wardensec-Deploy-*"],
      },
      {
        Effect: "Allow",
        Action: [...FUSE_ACTIONS],
        Resource: groupedOtherResources,
      },
    );
  }
  for (const item of tuples([{ Version: "2012-10-17", Statement: removed }], skip))
    expect(expected.delete(item), item).toBe(true);
  for (const item of tuples([{ Version: "2012-10-17", Statement: added }], skip)) expected.add(item);
  return expected;
}

/** Apply the cited deployment changes as authorization tuples, independent of earlier statement folds. */
function deploymentAdjusted(docs: Policy[], layer: "gate" | "boundary", map: NormaliseMap, skip?: ReadonlySet<string>) {
  const expected = tuples(docs, skip);
  const removed = new Set<string>();
  const added = new Set<string>();
  // ecsHealthAt reads the preview service too. The frozen statement paired both actions with both
  // resource types. Retain the task read only on tasks and each service read only on that service.
  if (layer === "gate" && map.conditions.IsEcs) {
    const arn = "arn:aws:ecs:<REGION>:<HUB_ACCT>:";
    const services = `${arn}service/wardensec/wardensec-`;
    removed.add(JSON.stringify(["Allow", "ecs:DescribeServices", `${arn}task/wardensec/*`, null]));
    for (const name of ["console", "egress", "lane"])
      removed.add(JSON.stringify(["Allow", "ecs:DescribeTasks", services + name, null]));
    added.add(JSON.stringify(["Allow", "ecs:DescribeServices", `${services}preview`, null]));
  }
  for (const adjustment of reviewedAdjustments) {
    if (adjustment.member !== 463 || !adjustment.targets?.includes(layer)) continue;
    const before =
      adjustment.before === null ? [] : Array.isArray(adjustment.before) ? adjustment.before : [adjustment.before];
    for (const entry of tuples([render({ Version: "2012-10-17", Statement: before }, map)], skip)) removed.add(entry);
    for (const entry of tuples([render({ Version: "2012-10-17", Statement: adjustment.after }, map)], skip))
      added.add(entry);
  }
  for (const item of removed) expect(expected.delete(item), item).toBe(true);
  for (const item of added) expected.add(item);
  // The journal joins the existing index write statement. Only PutObject applies to its S3 object.
  for (const item of [...expected]) {
    const [effect, action, resource, condition] = JSON.parse(item) as [string, string, string, unknown];
    if (
      effect === "Allow" &&
      resource.endsWith("/index/*") &&
      resource.startsWith("arn:aws:s3:::wardensec-release-") &&
      (action === "s3:PutObject" || (layer === "boundary" && !action.startsWith("s3:")))
    )
      expected.add(
        JSON.stringify([effect, action, resource.slice(0, -"index/*".length) + "deploy-window.json", condition]),
      );
  }
  return expected;
}
const reference = JSON.parse(readFileSync(new URL("../data/iam/service-reference.json", import.meta.url), "utf8")) as {
  services: Record<string, { actions: Record<string, { write: boolean }> }>;
};
// IAM's Service Authorization Reference classes are List, List and Read, respectively.
const iamReads = new Set(["iam:ListRoles", "iam:ListUsers", "iam:SimulatePrincipalPolicy"]);
function readerActions(doc: Policy) {
  const out = new Set<string>();
  for (const statement of doc.Statement) {
    expect(statement.Effect).toBe("Allow");
    for (const action of [statement.Action].flat()) {
      const [family, name] = action.split(":");
      if (family === "iam") expect(iamReads.has(action), action).toBe(true);
      else {
        expect(["ec2", "sns"]).toContain(family);
        expect(reference.services[family ?? ""]?.actions[name ?? ""]?.write, action).toBe(false);
        expect(name).toMatch(/^(Describe|Get|List)[A-Za-z0-9]+$/);
      }
      out.add(action);
    }
  }
  return out;
}
describe("gate and reader authority", () => {
  it("keeps the exact before-transfer record", () => {
    expect(
      createHash("sha256")
        .update(readFileSync(new URL("./__fixtures__/gate-reader-before-transfer.json", import.meta.url)))
        .digest("hex"),
    ).toBe("10b127c9a16e79e8163606e7de8843c2162337d24c96d400fa75e7d5abdf25a1");
  });
  it.each(["eks", "ecs"])("preserves the frozen reader transfer and cited gate changes for %s", (hosting) => {
    expect(before.commit).toBe("e7406d8cf47806a871e562f4b40bb46ec0b5140d");
    const conditions = [
      ...new Set([before.boundary, ...before.gate, boundary, ...gate].flatMap(documentConditions)),
    ].filter((n) => n !== "IsEcs" && n !== "IsEks" && n !== "SerialDeploy");
    for (const combination of conditionCombinations(GATE_MAP, conditions)) {
      const map = {
        ...combination,
        refs: { ...combination.refs, DeployRoleSuffix: "" },
        conditions: {
          ...combination.conditions,
          IsEcs: hosting === "ecs",
          IsEks: hosting === "eks",
          SerialDeploy: false,
        },
      };
      const readerConditions = [...new Set([before.reader, grant, cap].flatMap(documentConditions))];
      for (const base of conditionCombinations(BASE_MAP, readerConditions)) {
        const oldReader = render(before.reader, base),
          reader = render(grant, base),
          readerCap = render(cap, base);
        const reads = readerActions(reader);
        readerActions(readerCap);
        const newReads = [...reads].filter((action) => !iamReads.has(action));
        const headActions = gate.flatMap((d) => render(d, map).Statement.flatMap((s) => [s.Action].flat()));
        const capActions = render(boundary, map).Statement.flatMap((s) => [s.Action].flat());
        for (const action of newReads) {
          expect(headActions, action).not.toContain(action);
          // The VPC-attached hands continue to need these two reads from Lambda itself.
          expect(capActions.includes(action), action).toBe(
            ["ec2:DescribeNetworkInterfaces", "ec2:DescribeSubnets"].includes(action),
          );
        }
        expect(tuples([reader])).toEqual(tuples([readerCap]));
        for (const [layer, previous, current, added] of [
          ["gate", before.gate, gate, reader],
          ["boundary", [before.boundary], [boundary], readerCap],
        ] as const) {
          const old = previous.map((d) => render(d, map)),
            fresh = current.map((d) => render(d, map));
          const auditRules = ["wardensec-trail", "wardensec-trail-ecr", "wardensec-trail-integrity"];
          const approved = new Set([
            ...archiveChange(layer),
            ...observedStackChange(Boolean(map.conditions.IsEcs)),
            ...tuples([
              {
                Version: "2012-10-17",
                Statement: [
                  {
                    Effect: "Allow",
                    Action: "events:DescribeRule",
                    Resource: (layer === "gate" ? auditRules : ["wardensec-trail*"]).map(
                      (rule) => `arn:aws:events:*:<HUB_ACCT>:rule/${rule}`,
                    ),
                  },
                ],
              },
            ]),
          ]);
          const ecs = Boolean(map.conditions.IsEcs);
          const withExport = (expected: Set<string>) => {
            if (!combination.conditions.HasExportKey) {
              const key = "arn:aws:kms:<REGION>:<HUB_ACCT>:key/<SBOM_KEY_ID>";
              for (const action of ["kms:DescribeKey", "kms:EnableKey", "kms:DisableKey"])
                expect(expected.delete(JSON.stringify(["Allow", action, key, null]))).toBe(true);
              if (layer === "gate")
                for (const action of ["kms:Decrypt", "kms:GenerateDataKey"])
                  expect(expected.delete(JSON.stringify(["Deny", action, key, null]))).toBe(true);
            }
            return expected;
          };
          expect(tuples([...fresh, added])).toEqual(
            withExport(
              fuseWindowAdjusted(
                new Set([...deploymentAdjusted(old, layer, map), ...approved, ...tuples([oldReader])]),
                layer,
                ecs,
              ),
            ),
          );
          expect(tuples(fresh, reads)).toEqual(
            withExport(
              fuseWindowAdjusted(
                new Set([...deploymentAdjusted(old, layer, map, reads), ...approved]),
                layer,
                ecs,
                reads,
              ),
            ),
          );
        }
      }
    }
  });

  it("detects a widened topic and rejects a subscription write on the reader", () => {
    const reader = render(grant, BASE_MAP);
    const widened = structuredClone(reader);
    const list = widened.Statement.find((s) => s.Action === "sns:ListSubscriptionsByTopic");
    if (!list) throw new Error("missing topic grant");
    list.Resource = "*";
    expect(tuples([reader])).not.toEqual(tuples([widened]));
    list.Action = "sns:Subscribe";
    expect(() => readerActions(widened)).toThrow();
  });
});

it.each(["eks", "ecs"])("allows only the approved versioned Gate archive read on %s", (hosting) => {
  const map = {
    ...GATE_MAP,
    conditions: { ...GATE_MAP.conditions, IsEks: hosting === "eks", IsEcs: hosting === "ecs" },
  };
  for (const [layer, expected] of [
    ["gate", archiveIdentity],
    ["boundary", archiveBoundary],
  ] as const) {
    const old = (layer === "gate" ? before.gate : [before.boundary]).map((doc) => render(doc, map));
    const beforeRead = deploymentAdjusted(old, layer, map);
    const approved = new Set([...beforeRead, ...archiveChange(layer)]);
    const change = (statement: Statement) =>
      new Set([...beforeRead, ...tuples([{ Version: "2012-10-17", Statement: [statement] }])]);
    expect(change(expected)).toEqual(approved);
    for (const rejected of [
      { ...expected, Resource: codeArn + "another-object" },
      { ...expected, Resource: codeArn + "*" },
      { ...expected, Action: [expected.Action, "s3:GetObject"] },
      { ...expected, Condition: { StringEquals: { "aws:RequestedRegion": "us-east-1" } } },
    ])
      expect(change(rejected)).not.toEqual(approved);
  }
});

it.each(["eks", "ecs"] as const)("finds every deployment code read across all rendered roles on %s", (hosting) => {
  const documents = allRoleDocuments(hosting);
  const grants = grantsOf(documents);
  expect(generatedProofDocuments()).toHaveLength(54);
  expect(new Set(documents.map(({ id }) => id)).size).toBeGreaterThan(100);
  // The generator packs statements into its numbered documents by size, so the code read is found by its Sid. The
  // Defend deploy policy's FunctionCode statement reads the signed bucket, never the deployment code path.
  const packedInto = (template: string): string => {
    const found = documents.filter(
      ({ id, policy }) =>
        id.startsWith(`${template}/DeployPolicy`) &&
        [policy.Statement]
          .flat()
          .some(
            (st) =>
              (st as { Sid?: string }).Sid === "FunctionCode" &&
              codeGrants({ Version: "2012-10-17", Statement: [st] } as IamPolicy).length > 0,
          ),
    );
    const ids = [...new Set(found.map(({ id }) => id))];
    expect(ids, template).toHaveLength(1);
    return ids[0] ?? "";
  };
  const document = (id: string, Action: string, Resource: string): DocumentEvidence => ({
    id,
    policy: { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action, Resource }] },
  });
  const prior = [
    // The applier's existing artifact-store read is also attached to its role as identity authority.
    document("applier/ApplierBoundary.PolicyDocument", "s3:GetObjectVersion", codePrefix.slice(0, -6) + "/*"),
    // The same artifact-store read in the applier's identity grants, held apart from its boundary for size.
    document("applier/ApplierGrants.PolicyDocument", "s3:GetObjectVersion", codePrefix.slice(0, -6) + "/*"),
    // CloudFormation's Deploy role reads the versioned Lambda archive when creating or updating Lambda.
    document(packedInto("base-deploy"), "s3:GetObjectVersion", codePrefix + "*"),
    document(packedInto("base-deploy-ecs"), "s3:GetObjectVersion", codePrefix + "*"),
    // The Deploy boundary is the ceiling for the narrowly enumerated deployment identity policies.
    document("base/DeployBoundary.PolicyDocument", "*", "*"),
    // Both Watch ceilings allow read-only families. Their S3 data restrictions and identities are tested separately.
    document("boundaries/Boundary.PolicyDocument", "s3:Get*", "*"),
    document("member/Boundary.PolicyDocument", "s3:Get*", "*"),
    // Console's ceiling excludes deployment data through ConsoleDenyS3Data.
    document("boundaries/ConsoleBoundary.PolicyDocument", "s3:GetObjectVersion", "*"),
    // The member StackSet execution ceiling allows S3 archive reads. Its role pins the signed template source.
    document("member-fence-admin/ExecutionBoundary.PolicyDocument", "s3:GetObjectVersion", "*"),
    // The Proof ceiling's baseline allow is governed by its explicit off-flag data deny.
    ...PROOF_ACCOUNTS.flatMap((count) =>
      ["partial", "partial-max", "whole", "whole-max"].map((scope) =>
        document(`proof-arena-${count}-accounts-${scope}/ProofBoundary.PolicyDocument`, "*", "*"),
      ),
    ),
    // The source fixture mirrors a broad policy. Each arena foothold is still subject to ProofBoundary.
    ...PROOF_ACCOUNTS.flatMap((count) =>
      ["partial", "whole"].map((scope) =>
        document(`proof-arena-${count}-accounts-${scope}/Foothold1.Policies[0].PolicyDocument`, "s3:*", "*"),
      ),
    ),
    // The two session ceilings use an allow-first form followed by their scope and data denials.
    ...PROOF_ACCOUNTS.flatMap((count) =>
      ["partial", "partial-max", "whole", "whole-max"].flatMap((scope) =>
        ["foothold-session", "run-session"].map((session) =>
          document(`proof/${session}.${count}-accounts-${scope}`, "*", "*"),
        ),
      ),
    ),
  ];
  const expected = [
    ...prior,
    document(
      "gate/GateRole.Policies[0].PolicyDocument",
      archiveIdentity.Action,
      renderJson<string>(archiveIdentity.Resource, INSTALL_VALUES, { strict: true }),
    ),
    document("boundaries/GateBoundary.PolicyDocument", archiveBoundary.Action, codePrefix + "?".repeat(64)),
  ];
  expect(grants).toEqual(grantsOf(expected));
  for (const [action, resource] of [
    ["s3:GetObject*", "arn:aws:s3:::wardensec-template?*"],
    ["*", "*"],
    ["s3:GetObjectVersion", codePrefix + "a".repeat(64)],
    ["s3:GetObjectVersion", codePrefix.replace(String(INSTALL_VALUES.REGION), "us-west-1") + "*"],
    ["s3:GetObjectVersion", "arn:aws:s3:::wardensec-templates-${aws:PrincipalAccount}-us-west-1-abcdefgh/code/*"],
    ["s3:${aws:PrincipalTag/Verb}", codePrefix + "*"],
  ] as const) {
    const intruder = document("another-template/AnotherRole.PolicyDocument", action, resource);
    expect(grantsOf([...documents, intruder])).not.toEqual(grantsOf(expected));
  }
  const variableExclusion: DocumentEvidence = {
    id: "another-template/VariableExclusion.PolicyDocument",
    policy: {
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", NotAction: "${aws:PrincipalTag/ExcludedAction}", Resource: codePrefix + "*" }],
    },
  };
  expect(grantsOf([...documents, variableExclusion])).not.toEqual(grantsOf(expected));
});

it.each(["eks", "ecs"])("keeps archive proof inconclusive until both Gate permissions land on %s", async (hosting) => {
  const body = Buffer.from("the signed Gate package");
  const zip = { sha256: createHash("sha256").update(body).digest("hex"), bytes: body.length };
  const values: typeof INSTALL_VALUES = { ...INSTALL_VALUES, SHA256_HEX: zip.sha256 };
  const map = {
    ...GATE_MAP,
    conditions: { ...GATE_MAP.conditions, IsEks: hosting === "eks", IsEcs: hosting === "ecs" },
  };
  const held = (doc: CfnValue) => renderJson<IamPolicy>(placeholderDoc(doc, map), values, { strict: true });
  const account = String(values.HUB_ACCT);
  const storeRegion = String(values.REGION);
  const installId = String(values.INSTALL_ID);
  const releaseBucket = `wardensec-release-${account}-${installId}`;
  for (const [boundariesUpdated, gateUpdated] of [
    [false, false],
    [true, false],
    [false, true],
    [true, true],
  ]) {
    const docs = {
      boundary: held(boundariesUpdated ? boundary : before.boundary),
      identity: (gateUpdated ? gate : before.gate).map(held),
    };
    const s3 = {
      getObject: vi.fn((bucket: string, key: string) => {
        const decision = evaluate(docs, {
          action: "s3:GetObjectVersion",
          resource: `arn:${values.P}:s3:::${bucket}/${key}`,
          principal: `arn:${values.P}:iam::${account}:role/Wardensec-Gate`,
          context: {
            "lambda:SourceFunctionArn": `arn:${values.P}:lambda:${storeRegion}:${account}:function:wardensec-gate`,
          },
        });
        if (decision.verdict !== "allow") throw new AwsError("s3", "GetObject", "denied", 403, "AccessDenied", null);
        return Promise.resolve({ body, versionId: "protected-version" });
      }),
    } as unknown as Parameters<typeof gateArchiveProof>[0];
    const proof = await gateArchiveProof(
      s3,
      { account, storeRegion, installId, releaseBucket, protected: true },
      zip,
      "protected-version",
    );
    const result = adoptionProofResult(zip.sha256, proof);
    if (gateUpdated && boundariesUpdated) {
      expect(result.record?.outcome).toBe("applied");
    } else {
      expect(proof).toEqual({ kind: "unread", read: "gate package", refused: true });
      expect(result.record).toBeNull();
      expect(result.issue?.detail).toContain("AWS refused the install service package read.");
    }
  }
});

it("detects widening within the reviewed enrollment adjustment", () => {
  const statement = reviewedAdjustments[0]?.after[1];
  if (!statement) throw new Error("Missing enrollment condition");
  const reviewed = render({ Version: "2012-10-17", Statement: [statement] }, GATE_MAP);
  const expected = tuples([reviewed]);
  const original = reviewed.Statement[0];
  if (!original) throw new Error("Missing enrolled grant");
  for (const change of [
    { Action: [...[original.Action].flat(), "cloudformation:DeleteStackInstances"] },
    { Resource: "*" },
    { Condition: undefined },
  ]) {
    expect(tuples([{ ...reviewed, Statement: [{ ...original, ...change }] }])).not.toEqual(expected);
  }
});

it("detects changing the reviewed KMS key, widening its actions, or dropping the data-use deny", () => {
  const sources = reviewedAdjustments.filter((a) => a.member === 405 && a.name.startsWith("Reserved SBOM key:"));
  expect(sources).toHaveLength(3);
  const deny = reviewedAdjustments.find(
    (a) => a.name === "Deny indirect decrypt and data key creation on the reserved SBOM key",
  );
  if (!deny) throw new Error("Missing SBOM key restriction");
  const expected = render(
    { Version: "2012-10-17", Statement: [...sources.flatMap((a) => a.after), ...deny.after] },
    GATE_MAP,
  );
  for (const mutate of [
    (p: Policy) => {
      const row = p.Statement[0];
      if (!row) throw new Error("missing key read");
      row.Resource = "*";
    },
    (p: Policy) => {
      const row = p.Statement[0];
      if (!row) throw new Error("missing key read");
      row.Action = ["kms:DescribeKey", "kms:PutKeyPolicy"];
    },
    (p: Policy) => {
      p.Statement.pop();
    },
  ]) {
    const modified = structuredClone(expected);
    mutate(modified);
    expect(tuples([modified])).not.toEqual(tuples([expected]));
  }
});

it.each(["eks", "ecs"])(
  "confines SBOM key state to one physical key, without key use or administration on %s",
  (hosting) => {
    const map = {
      ...GATE_MAP,
      conditions: { ...GATE_MAP.conditions, IsEks: hosting === "eks", IsEcs: hosting === "ecs", Bootstrap: true },
    };
    const concrete = (doc: CfnValue, m: NormaliseMap) =>
      renderJson(placeholderDoc(doc, m), INSTALL_VALUES, { strict: true }) as IamPolicy;
    const keyPolicy = findPolicyDoc(b, "SbomKey", "KeyPolicy");
    const docs = {
      identity: gate.map((doc) => concrete(doc, map)),
      boundary: concrete(boundary, map),
      resource: concrete(keyPolicy, BASE_MAP),
    };
    const account = String(INSTALL_VALUES.HUB_ACCT),
      region = String(INSTALL_VALUES.REGION),
      part = String(INSTALL_VALUES.P);
    const key = `arn:${part}:kms:${region}:${account}:key/${INSTALL_VALUES.SBOM_KEY_ID}`;
    const principal = `arn:${part}:iam::${account}:role/Wardensec-Gate`;
    const ask = (action: string, resource: string, context: Record<string, string> = {}) =>
      evaluate(docs, {
        action,
        resource,
        principal,
        context: {
          "lambda:SourceFunctionArn": `arn:${part}:lambda:${region}:${account}:function:wardensec-gate`,
          "aws:RequestedRegion": region,
          ...context,
        },
      }).verdict;
    for (const a of ["kms:DescribeKey", "kms:EnableKey", "kms:DisableKey"]) {
      expect(ask(a, key), a).toBe("allow");
      for (const foreign of [
        key.replace(String(INSTALL_VALUES.SBOM_KEY_ID), "11111111-2222-4333-8444-555555555555"),
        key.replace(":key/", ":alias/"),
      ])
        expect(ask(a, foreign), foreign).not.toBe("allow");
    }
    for (const a of [
      "kms:Decrypt",
      "kms:Encrypt",
      "kms:GenerateDataKey",
      "kms:ReEncryptFrom",
      "kms:ReEncryptTo",
      "kms:GetKeyPolicy",
      "kms:PutKeyPolicy",
      "kms:CreateGrant",
      "kms:ListGrants",
      "kms:RevokeGrant",
      "kms:ScheduleKeyDeletion",
      "kms:CancelKeyDeletion",
      "kms:EnableKeyRotation",
      "kms:DisableKeyRotation",
      "kms:TagResource",
      "kms:UntagResource",
    ]) {
      for (const service of ["lambda", "secretsmanager", "s3"])
        expect(ask(a, key, { "kms:ViaService": `${service}.${region}.amazonaws.com` }), a).not.toBe("allow");
    }
  },
);

it.each(["eks", "ecs"])("reads the exact administrator stack to identify the Defend key on %s", (hosting) => {
  const map = {
    ...GATE_MAP,
    conditions: { ...GATE_MAP.conditions, IsEks: hosting === "eks", IsEcs: hosting === "ecs", Bootstrap: false },
  };
  const physical = (d: CfnValue) => renderJson<IamPolicy>(placeholderDoc(d, map), INSTALL_VALUES, { strict: true });
  const docs = { identity: gate.map(physical), boundary: physical(boundary) };
  const account = String(INSTALL_VALUES.HUB_ACCT),
    region = String(INSTALL_VALUES.REGION);
  const stack = `arn:aws:cloudformation:${region}:${account}:stack/wardensec-boundaries/12345678-1234-4234-8234-123456789abc`;
  const ask = (action: string, resource: string) =>
    evaluate(docs, {
      principal: `arn:aws:iam::${account}:role/Wardensec-Gate`,
      action,
      resource,
      context: { "lambda:SourceFunctionArn": `arn:aws:lambda:${region}:${account}:function:wardensec-gate` },
    }).verdict;
  expect(ask("cloudformation:DescribeStacks", stack)).toBe("allow");
  for (const resource of [
    stack.replace(region, "us-west-2"),
    stack.replace(account, "222222222222"),
    stack.replace("wardensec-boundaries/", "wardensec-boundaries-other/"),
    "*",
  ])
    expect(ask("cloudformation:DescribeStacks", resource)).not.toBe("allow");
  for (const action of [
    "DescribeStackEvents",
    "GetTemplate",
    "UpdateStack",
    "DeleteStack",
    "CreateChangeSet",
    "ExecuteChangeSet",
  ])
    expect(ask("cloudformation:" + action, stack), action).not.toBe("allow");
  const key = `arn:aws:kms:${region}:${account}:key/00000000-0000-4000-8000-000000000005`;
  for (const action of [
    "DescribeKey",
    "EnableKey",
    "DisableKey",
    "GenerateMac",
    "VerifyMac",
    "CreateGrant",
    "ScheduleKeyDeletion",
    "PutKeyPolicy",
  ])
    expect(ask("kms:" + action, key), action).not.toBe("allow");
});

it.each(["eks", "ecs"] as const)(
  "keeps hub resource observation partial on the 100-item path until both Gate permissions land, then pages in full on %s",
  async (hosting) => {
    const ecs = hosting === "ecs";
    const map = {
      ...GATE_MAP,
      conditions: { ...GATE_MAP.conditions, IsEks: !ecs, IsEcs: ecs },
    };
    const held = (doc: CfnValue) => renderJson<IamPolicy>(placeholderDoc(doc, map), INSTALL_VALUES, { strict: true });
    const account = String(INSTALL_VALUES.HUB_ACCT);
    const region = String(INSTALL_VALUES.REGION);
    const part = String(INSTALL_VALUES.P);
    const stackArn = (name: string) =>
      `arn:${part}:cloudformation:${region}:${account}:stack/${name}/3f9a1c2e-1111-4222-8333-444455556666`;
    const items = Array.from({ length: 178 }, (_, index) => ({
      logicalResourceId: index === 9 || index === 177 ? `HubRole${index + 1}` : `HubRes${index + 1}`,
      physicalResourceId: `phys-${index + 1}`,
      resourceType: index === 9 || index === 177 ? "AWS::IAM::Role" : "AWS::Logs::LogGroup",
      resourceStatus: "CREATE_COMPLETE",
    }));

    for (const [boundariesUpdated, gateUpdated] of [
      [false, false],
      [true, false],
      [false, true],
      [true, true],
    ] as const) {
      const docs = {
        boundary: held(boundariesUpdated ? boundary : before.boundary),
        identity: (gateUpdated ? gate : before.gate).map(held),
      };
      const check = (action: string, stack: string) =>
        evaluate(docs, {
          action,
          resource: stackArn(stack),
          principal: `arn:${part}:iam::${account}:role/Wardensec-Gate`,
          context: {
            "lambda:SourceFunctionArn": `arn:${part}:lambda:${region}:${account}:function:wardensec-gate`,
          },
        }).verdict === "allow";

      expect(check("cloudformation:ListStackResources", "wardensec-base")).toBe(false);
      expect(check("cloudformation:ListStackResources", "wardensec-cluster")).toBe(false);
      expect(check("cloudformation:ListStackResources", "wardensec-ecs")).toBe(ecs && boundariesUpdated && gateUpdated);

      const observed = await readObservedStackResources(
        {
          listStackResources: (stack, token) => {
            if (!check("cloudformation:ListStackResources", stack)) {
              return Promise.reject(
                new AwsError("cloudformation", "ListStackResources", "client", 403, "AccessDenied", null),
              );
            }
            return Promise.resolve(
              token === null ? { items: items.slice(0, 100), next: "page-2" } : { items: items.slice(100), next: null },
            );
          },
          describeStackResourceList: (stack) => {
            if (!check("cloudformation:DescribeStackResources", stack)) {
              return Promise.reject(
                new AwsError("cloudformation", "DescribeStackResources", "client", 403, "AccessDenied", null),
              );
            }
            return Promise.resolve(items.slice(0, 100));
          },
        },
        "wardensec-hub",
      );

      if (boundariesUpdated && gateUpdated) {
        expect(observed.count).toBe(178);
        expect(observed.resources).toHaveLength(178);
      } else {
        expect(observed.count).toBeNull();
        expect(observed.resources).toHaveLength(100);
      }
    }
  },
);
