import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import ts from "typescript";
import { expect, it } from "vitest";
import {
  type CfnObject,
  type CfnValue,
  conditionReads,
  evaluateConditions,
  extractPolicyDocuments,
  normalise,
  parseTemplate,
} from "./cfn.js";
import { evaluate, type Policy } from "./policy-eval.js";

const dir = "infra/cloudformation";
const read = (name: string) => parseTemplate(readFileSync(join(dir, name), "utf8"));

function literals(value: CfnValue, branches: ReadonlyMap<string, boolean>, path: string): string[] {
  if (typeof value === "string")
    return value === "Wardensec-Deploy" ||
      /role\/Wardensec-Deploy(?![A-Za-z0-9_+=,.@/-]|\$\{DeployRoleSuffix\})/.test(value)
      ? [path]
      : [];
  if (Array.isArray(value)) return value.flatMap((v, n) => literals(v, branches, `${path}[${n}]`));
  if (value === null || typeof value !== "object") return [];
  if (typeof value.Condition === "string" && branches.get(value.Condition) === true) return [];
  const choice = value["Fn::If"];
  if (Array.isArray(choice) && typeof choice[0] === "string" && choice.length === 3) {
    const legacy = branches.get(choice[0]);
    if (legacy !== undefined) return literals(choice[legacy ? 2 : 1] as CfnValue, branches, `${path}.Fn::If`);
  }
  return Object.entries(value).flatMap(([k, v]) => literals(v, branches, `${path}.${k}`));
}

it("scopes every literal deploy-role name or ARN in generation-selecting templates to legacy only", () => {
  const bad: string[] = [];
  for (const name of readdirSync(dir).filter((file) => file.endsWith(".yaml"))) {
    const template = read(name);
    if (!Object.hasOwn((template.Parameters ?? {}) as CfnObject, "DeployRoleSuffix")) continue;
    const conditions = template.Conditions as CfnObject | undefined;
    const onSuffix = Object.fromEntries(
      Object.entries(conditions ?? {}).filter(([key]) => {
        const { refs, readsMapping } = conditionReads(template, key);
        return !readsMapping && refs.size === 1 && refs.has("DeployRoleSuffix");
      }),
    );
    const resolve = (suffix: string) =>
      evaluateConditions({ Conditions: onSuffix }, { refs: { DeployRoleSuffix: suffix }, getAtts: {} });
    const legacy = resolve("");
    const serial = resolve("V2");
    const legacyBranches = new Map(
      Object.entries(legacy).filter(([key, value]) => Object.hasOwn(serial, key) && serial[key] !== value),
    );
    bad.push(...literals(template, legacyBranches, name));
  }
  expect(bad).toEqual([]);
});

const account = "111122223333";
const region = "us-east-1";
const pseudo = { "AWS::Partition": "aws", "AWS::AccountId": account, "AWS::Region": region };
const empty: Policy = { Version: "2012-10-17", Statement: [] };

function policy(file: string, id: string, hosting: string, suffix: string): Policy {
  const template = read(`wardensec-${file}.yaml`);
  const parameters = (template.Parameters ?? {}) as Record<string, CfnObject>;
  const refs = Object.fromEntries(
    Object.entries(parameters).map(([key, p]) => {
      const first = Array.isArray(p.AllowedValues) ? p.AllowedValues[0] : undefined;
      const value = String(p.Default ?? first ?? `Fixture${key}`);
      return [key, /List/.test(String(p.Type)) ? value.split(",").filter(Boolean) : value];
    }),
  );
  Object.assign(refs, {
    Hosting: hosting,
    DefendProduct: "defend",
    DeployRoleSuffix: suffix,
    InstallId: "abcdefgh",
    ReleaseBucket: `wardensec-release-${account}-abcdefgh`,
    AuthorityBucket: `wardensec-authority-${account}-abcdefgh-g01`,
  });
  const map = { refs, pseudo, getAtts: {} };
  const conditions = evaluateConditions(template, map);
  const docs = extractPolicyDocuments(template).filter((d) => d.logicalId === id && d.path.includes("PolicyDocument"));
  expect(docs.length, id).toBeGreaterThan(0);
  return {
    Version: "2012-10-17",
    Statement: docs.flatMap(({ doc }) => (normalise(doc, { ...map, conditions }) as unknown as Policy).Statement),
  };
}

it.each([
  ["Gate", "gate", "GateRole", "boundaries", "GateBoundary"],
  ["Gate-Retire", "gate", "RetireRole", "boundaries", "RetireBoundary"],
  ["Applier", "applier", "ApplierGrants", "applier", "ApplierBoundary"],
] as const)(
  "scopes %s Defend attachments and detachments to the installed role",
  (actor, file, grant, capFile, cap) => {
    for (const hosting of ["eks", "ecs"]) {
      for (const suffix of ["", "V2"]) {
        const identity = policy(file, grant, hosting, suffix);
        const boundary = policy(capFile, cap, hosting, suffix);
        const policyNames =
          hosting === "eks"
            ? ["Wardensec-Deploy-Defend-1", "Wardensec-Deploy-Defend-2"]
            : ["Wardensec-Deploy-Ecs-Defend-1"];
        for (const name of policyNames) {
          for (const action of ["iam:AttachRolePolicy", "iam:DetachRolePolicy"]) {
            const context = {
              "iam:PolicyARN": `arn:aws:iam::${account}:policy/${name}`,
              "aws:ResourceTag/wardensec:defend": "defend",
            };
            const req = {
              principal: `arn:aws:iam::${account}:role/Wardensec-${actor}`,
              action,
              context,
              resource: `arn:aws:iam::${account}:role/Wardensec-Deploy${suffix}`,
            };
            const reason = `${hosting} ${req.resource} ${action} ${name}`;
            for (const layer of [identity, boundary])
              expect(evaluate(empty, layer, req, account).verdict, reason).toBe("allow");
            const other = {
              ...req,
              resource: `arn:aws:iam::${account}:role/Wardensec-Deploy${suffix === "" ? "V2" : ""}`,
            };
            expect(evaluate(empty, identity, other, account).verdict, reason).not.toBe("allow");
            if (action === "iam:AttachRolePolicy") {
              const watch = { ...req, context: { ...context, "aws:ResourceTag/wardensec:defend": "watch" } };
              expect(evaluate(empty, identity, watch, account).verdict, reason).not.toBe("allow");
            }
          }
        }
      }
    }
  },
);

// Each entry permits one literal under its audited parent expression, never a whole file.
// The generated stack catalogue repeats the original execution name in ten static rows.
const reviewed: Record<string, readonly string[]> = {
  "model/stack-execution.generated.ts": [
    'deployRole: "Wardensec-Deploy"',
    ...Array<string>(10).fill('role: "Wardensec-Deploy"'),
  ],
  "footprint/identities.ts": ['["Wardensec-Deploy", "Wardensec-DeployV2"]', "CloudFormation StackSets, in Warden"],
  "footprint/where.ts": ['"Wardensec-Deploy",\n      "Wardensec-DeployV2"'],
  "footprint/who-can-change.ts": ['deploy_role: "principals allowed to pass Wardensec-Deploy"'],
  "authority/kernel/genesiscarry.ts": [
    'd.settings.other.deploy_assumers === undefined ? "Wardensec-Deploy" : "the deployment role"',
  ],
  "replay/scenarios/defend-churn.ts": ["arn: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`"],
  // Legacy fallback, explicit two-generation choices and the old receipt wire format.
  "applier/stack.ts": ["writer.deployRoleArn ?? `arn:aws:iam::${intent.account}:role/${DEPLOY_ROLE_NAME}`"],
  "applier/starting-state.ts": ["deployRole = `arn:aws:iam::${intent.account}:role/Wardensec-Deploy`"],
  "console/authority/deployment-setting.ts": ["legacy = `arn:aws:iam::${account}:role/Wardensec-Deploy`"],
  "gate/retire/wiring.ts": ['suffix === "V2" ? "Wardensec-DeployV2" : "Wardensec-Deploy"'],
  "setup/a02.ts": ['freshFoundation ? "Wardensec-DeployV2" : "Wardensec-Deploy"'],
  "install/deploy-window-fuse.ts": [
    'DEPLOY_ROLE_NAME = "Wardensec-Deploy"',
    "[`${namespace}:role/${DEPLOY_ROLE_NAME}`, ...grants.filter",
    "role === `${namespace}:role/${DEPLOY_ROLE_NAME}`",
    "role !== `${namespace}:role/${DEPLOY_ROLE_NAME}`",
  ],
  "setup/window-closure.ts": ["arn = `arn:${d.partition}:iam::${d.account}:role/${DEPLOY_ROLE_NAME}`"],
};

function legacyRoleReferences(file: string, source: string) {
  const refs: string[] = [];
  const remaining = [...(reviewed[file] ?? [])];
  if (!source.includes("Wardensec-Deploy") && !source.includes("DEPLOY_ROLE_NAME")) return refs;
  const tree = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true);
  function visit(node: ts.Node) {
    if (ts.isStringLiteralLike(node) || ts.isTemplateExpression(node) || ts.isRegularExpressionLiteral(node)) {
      const value = ts.isStringLiteralLike(node) ? node.text : node.getText(tree).slice(1, -1);
      if (/Wardensec-Deploy\$(?!\{)|Wardensec-Deploy$|role\/\$\{DEPLOY_ROLE_NAME\}(?!\$\{)/.test(value)) {
        const line = tree.getLineAndCharacterOfPosition(node.getStart(tree)).line;
        const context = node.parent.getText(tree);
        const index = remaining.findIndex((fragment) => context.includes(fragment));
        if (index < 0) refs.push(`${file}:${line + 1}`);
        else remaining.splice(index, 1);
      }
    }
    ts.forEachChild(node, visit);
  }
  visit(tree);
  return refs;
}

it.each([
  String.raw`const match = /:role\/Wardensec-Deploy$/;`,
  'arn.endsWith(":role/Wardensec-Deploy")',
  'role === "Wardensec-Deploy"',
  'role !== "Wardensec-Deploy"',
  "const role = `arn:${p}:iam::${a}:role/Wardensec-Deploy`",
  "const role = `arn:${p}:iam::${a}:role/${DEPLOY_ROLE_NAME}`",
  "const role = /Wardensec-Deploy$/",
])("recognizes legacy-only deploy role syntax in %s", (source) => {
  expect(legacyRoleReferences("probe.ts", source)).toEqual(["probe.ts:1"]);
});

it("forbids legacy-only deploy role patterns in runtime source", () => {
  const bad: string[] = [];
  for (const file of readdirSync("src", { recursive: true, encoding: "utf8" })) {
    if (!/\.[cm]?tsx?$/.test(file) || /\.test\.|__fixtures__\//.test(file)) continue;
    bad.push(...legacyRoleReferences(file, readFileSync(join("src", file), "utf8")));
  }
  expect(bad.sort()).toEqual([]);
});

// A deploy-window word names the role its caller read from the install (windowDeployRoleName): wherever a function or a
// class takes a `role`, no call hands it the legacy name and no parameter defaults to it, so a stop or a by-hand step
// can never name Wardensec-Deploy on a Wardensec-DeployV2 install.
function legacyRoleArguments(files: readonly { readonly file: string; readonly source: string }[]): string[] {
  const trees = files.map(({ file, source }) => ({
    file,
    tree: ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true),
  }));
  const legacy = (node: ts.Node | undefined) =>
    node !== undefined &&
    ((ts.isIdentifier(node) && node.text === "DEPLOY_ROLE_NAME") ||
      (ts.isStringLiteralLike(node) && node.text === "Wardensec-Deploy"));
  const where = (file: string, tree: ts.SourceFile, node: ts.Node) =>
    `${file}:${tree.getLineAndCharacterOfPosition(node.getStart(tree)).line + 1}`;
  const nameOf = (node: ts.SignatureDeclaration): string | undefined => {
    if (ts.isConstructorDeclaration(node)) return ts.isClassLike(node.parent) ? node.parent.name?.text : undefined;
    if (node.name !== undefined && ts.isIdentifier(node.name)) return node.name.text;
    const holder = node.parent;
    return ts.isVariableDeclaration(holder) && ts.isIdentifier(holder.name) ? holder.name.text : undefined;
  };
  const roleAt = new Map<string, number[]>();
  const bad: string[] = [];
  for (const { file, tree } of trees) {
    const visit = (node: ts.Node) => {
      if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.name.text === "role")
        if (legacy(node.initializer)) bad.push(where(file, tree, node));
      const name = ts.isFunctionLike(node) ? nameOf(node) : undefined;
      if (name !== undefined && ts.isFunctionLike(node))
        node.parameters.forEach((parameter, index) => {
          if (!ts.isIdentifier(parameter.name) || parameter.name.text !== "role") return;
          roleAt.set(name, [...(roleAt.get(name) ?? []), index]);
          if (legacy(parameter.initializer)) bad.push(where(file, tree, parameter));
        });
      ts.forEachChild(node, visit);
    };
    visit(tree);
  }
  for (const { file, tree } of trees) {
    const visit = (node: ts.Node) => {
      if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
        const callee = node.expression;
        const name = ts.isIdentifier(callee)
          ? callee.text
          : ts.isPropertyAccessExpression(callee)
            ? callee.name.text
            : undefined;
        for (const index of (name === undefined ? undefined : roleAt.get(name)) ?? [])
          if (legacy(node.arguments?.[index])) bad.push(where(file, tree, node));
      }
      ts.forEachChild(node, visit);
    };
    visit(tree);
  }
  return bad;
}

it.each([
  "function words(left: string, role: string) { return role; }\nwords(x, DEPLOY_ROLE_NAME);",
  'class Stop { constructor(readonly c: string, readonly role: string) {} }\nnew Stop(c, "Wardensec-Deploy");',
  "export function recovery(role: string = DEPLOY_ROLE_NAME) { return role; }",
  "const lines = (r: R, role = DEPLOY_ROLE_NAME) => [r, role];",
  "const role = DEPLOY_ROLE_NAME;",
  "const ports = { refusal(r: R, again: string, role: string) { return role; } };\nports.refusal(r, a, DEPLOY_ROLE_NAME);",
])("recognizes the legacy role handed to a deploy-window word in %s", (source) => {
  expect(legacyRoleArguments([{ file: "probe.ts", source }])).toEqual(["probe.ts:" + (source.includes("\n") ? 2 : 1)]);
});

it("hands every deploy-window word the installed role, never the legacy name", () => {
  const files: { file: string; source: string }[] = [];
  for (const file of readdirSync("src", { recursive: true, encoding: "utf8" })) {
    if (!/\.[cm]?tsx?$/.test(file) || /\.test\.|__fixtures__\//.test(file)) continue;
    files.push({ file, source: readFileSync(join("src", file), "utf8") });
  }
  expect(legacyRoleArguments(files).sort()).toEqual([]);
});

it("keeps the home base reader when setup carries a regional runtime source", () => {
  const file = "src/setup/dispatch.ts";
  const tree = ts.createSourceFile(file, readFileSync(file, "utf8"), ts.ScriptTarget.Latest, true);
  const readers: string[][] = [];
  function visit(node: ts.Node) {
    if (
      ts.isCallExpression(node) &&
      node.expression.getText(tree) === "runtimeSource" &&
      node.arguments[4]?.getText(tree) === "stack.region"
    ) {
      readers.push([node.arguments[0]?.getText(tree) ?? "", node.arguments[6]?.getText(tree) ?? ""]);
    }
    ts.forEachChild(node, visit);
  }
  visit(tree);
  expect(readers).toEqual([["aws", "g.aws"]]);
});
