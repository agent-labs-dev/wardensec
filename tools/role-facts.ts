import { readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";
import { ROLE_FACTS } from "../src/footprint/role-facts.generated.js";
import { type CfnObject, type CfnValue, findResource, parseTemplate } from "./cfn.js";
import { loadTemplate, ROOT, TEMPLATES } from "./policy-docs.js";

// The policy facts Where it lives states about its identity and stack rows, read off the released templates through
// tools/policy-docs.ts's template list, so no row can say more or less than the policies do. The generated module is
// what src/footprint/identities.ts and where.ts write their rows from; tools/role-facts.test.ts holds it fresh.

export const ROLE_FACTS_FILE = "src/footprint/role-facts.generated.ts";

interface Statement {
  Sid?: string;
  Effect?: string;
  Action?: CfnValue;
  Resource?: CfnValue;
  Condition?: CfnValue;
}

const list = (v: CfnValue | undefined): CfnValue[] => (v === undefined ? [] : Array.isArray(v) ? v : [v]);
const strings = (v: CfnValue | undefined): string[] => list(v).filter((x): x is string => typeof x === "string");
const byteOrder = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
const sorted = (xs: Iterable<string>): string[] => [...new Set(xs)].sort(byteOrder);

/** The read verbs: a call that answers about a resource and changes nothing. */
const READ_VERB =
  /^(Get|GET|HEAD|List|Describe|BatchGet|Head|Filter|Lookup|Search|Check|Simulate|StartQuery|StopQuery)/;
export const isReadAction = (action: string): boolean => READ_VERB.test(action.split(":")[1] ?? "");

/** A resource written as a template string, by the name a person reads: the last segment of its ARN. */
function resourceWords(r: CfnValue): string {
  if (r === "*") return "any resource";
  const text =
    typeof r === "string"
      ? r
      : r !== null && typeof r === "object" && !Array.isArray(r) && "Fn::Sub" in r
        ? String(Array.isArray(r["Fn::Sub"]) ? r["Fn::Sub"][0] : r["Fn::Sub"])
        : JSON.stringify(r);
  const tail = text.replace(/\$\{[^}]+\}/g, "*").replace(/^arn:[^:]*:[^:]*:[^:]*:[^:]*:/, "");
  return tail.replace(/^(role|policy|user)\//, "").replace(/\*+/g, "*");
}

function statementsOf(doc: CfnValue | undefined): Statement[] {
  if (doc === undefined || doc === null || typeof doc !== "object" || Array.isArray(doc)) return [];
  return list((doc as CfnObject).Statement).flatMap((s) => {
    if (s === null || typeof s !== "object" || Array.isArray(s)) return [];
    // A conditional statement (`!If`) counts by its true branch: the release carries it when its feature is on.
    if ("Fn::If" in s) {
      const branch = (s["Fn::If"] as CfnValue[])[1];
      return branch !== null && typeof branch === "object" && !Array.isArray(branch) ? [branch as Statement] : [];
    }
    return [s as Statement];
  });
}

const templateNamed = (name: string, root: string): CfnObject => {
  const t = TEMPLATES.find((x) => x.name === name);
  if (t === undefined) throw new Error(`role-facts: no template ${name}`);
  return loadTemplate(t, root);
};

function managedPolicy(template: CfnObject, name: string): Statement[] {
  for (const r of Object.values(template.Resources as Record<string, CfnObject>)) {
    const p = r.Properties as CfnObject | undefined;
    if (r.Type === "AWS::IAM::ManagedPolicy" && p?.ManagedPolicyName === name) return statementsOf(p.PolicyDocument);
  }
  throw new Error(`role-facts: no managed policy ${name}`);
}

/** One deny as a person reads it: its actions, on what, and whether a condition narrows it. */
function denyWords(s: Statement): string {
  const actions = strings(s.Action);
  const shown =
    actions.length > 4 ? `${actions.slice(0, 4).join(", ")} and ${actions.length - 4} more` : actions.join(", ");
  const on = sorted(
    list(s.Resource).flatMap((r) => {
      const conditional = r !== null && typeof r === "object" && !Array.isArray(r) ? r["Fn::If"] : undefined;
      if (!Array.isArray(conditional) || conditional.length !== 3) return [resourceWords(r)];
      return [resourceWords(conditional[1] as CfnValue), resourceWords(conditional[2] as CfnValue)];
    }),
  ).join(", ");
  return `${shown} on ${on}${s.Condition === undefined ? "" : ", under a condition"}`;
}

function deployFacts(root: string, name: "base-deploy" | "base-deploy-ecs") {
  const template = templateNamed(name, root);
  const statements = Object.entries(template.Resources as Record<string, CfnObject>)
    .filter(([id, r]) => id !== "EcsPreviewBoundary" && r.Type === "AWS::IAM::ManagedPolicy")
    .map(([, r]) => r)
    .flatMap((r) => statementsOf((r.Properties as CfnObject).PolicyDocument));
  const anywhere = statements.filter(
    (s) =>
      s.Effect === "Allow" && list(s.Resource).length === 1 && list(s.Resource)[0] === "*" && s.Condition === undefined,
  );
  const actions = anywhere.flatMap((s) => strings(s.Action));
  return {
    unconditioned_reads: sorted(actions.filter(isReadAction)),
    unconditioned_writes: sorted(actions.filter((a) => !isReadAction(a))),
    passes: sorted(
      statements
        .filter((s) => s.Effect === "Allow" && strings(s.Action).includes("iam:PassRole"))
        .flatMap((s) => list(s.Resource).map(resourceWords)),
    ),
  };
}

export function generateRoleFacts(root = ROOT) {
  const base = templateNamed("base", root);
  const boundary = statementsOf((findResource(base, "DeployBoundary").Properties as CfnObject).PolicyDocument);
  const installer = findResource(base, "InstallerRole").Properties as CfnObject;
  const installerAllows = statementsOf((findResource(base, "InstallerBoundary").Properties as CfnObject).PolicyDocument)
    .filter((s) => s.Effect === "Allow")
    .filter((s) => list(s.Resource).some((r) => resourceWords(r) === "Wardensec-Hub-ReadOnly"))
    .flatMap((s) => strings(s.Action).filter((a) => a.startsWith("iam:")));
  const installerDenies = list(installer.Policies).flatMap((p) => statementsOf((p as CfnObject).PolicyDocument));
  const deniedIam = installerDenies.filter((s) => s.Effect === "Deny").flatMap((s) => strings(s.Action));

  const hub = templateNamed("hub", root);
  const extras = managedPolicy(hub, "Wardensec-ReadExtras");
  const hubRole = findResource(hub, "HubRole").Properties as CfnObject;
  const spoke = findResource(hub, "HubSpoke").Properties as CfnObject;
  const ecs = parseTemplate(readFileSync(join(root, "infra/cloudformation/wardensec-ecs.yaml"), "utf8"));
  const tasksAs = (role: string) =>
    sorted(
      Object.values(ecs.Resources as Record<string, CfnObject>)
        .filter((r) => r.Type === "AWS::ECS::TaskDefinition")
        .filter((r) => resourceWords((r.Properties as CfnObject).TaskRoleArn as CfnValue) === role)
        .map((r) => String((r.Properties as CfnObject).Family)),
    );

  const release = templateNamed("release", root);
  const bucketPolicy = Object.values(release.Resources as Record<string, CfnObject>).find(
    (r) => r.Type === "AWS::S3::BucketPolicy",
  );
  const releaseStatements = statementsOf((bucketPolicy?.Properties as CfnObject | undefined)?.PolicyDocument);
  const onlyDeploy = releaseStatements.find((s) => s.Sid === "OnlyDeployManages");
  if (onlyDeploy === undefined) throw new Error("role-facts: the release bucket has no OnlyDeployManages");
  const objectDeletes = releaseStatements.filter(
    (s) => s.Effect === "Deny" && strings(s.Action).some((a) => /^s3:DeleteObject/.test(a)),
  );

  return {
    deploy: { ecs: deployFacts(root, "base-deploy-ecs"), eks: deployFacts(root, "base-deploy") },
    deploy_boundary: {
      name: String((findResource(base, "DeployBoundary").Properties as CfnObject).ManagedPolicyName),
      allows_every_action: boundary.some(
        (s) => s.Effect === "Allow" && list(s.Action)[0] === "*" && list(s.Resource)[0] === "*",
      ),
      denies: boundary.filter((s) => s.Effect === "Deny").map(denyWords),
    },
    installer: {
      hub_read_role_actions: sorted(installerAllows),
      tag_writes_denied: ["iam:TagRole", "iam:Untag*"].every((a) => deniedIam.includes(a)),
    },
    read_extras: {
      name: "Wardensec-ReadExtras",
      reads: sorted(extras.filter((s) => s.Effect === "Allow").flatMap((s) => strings(s.Action).filter(isReadAction))),
      writes: sorted(
        extras.filter((s) => s.Effect === "Allow").flatMap((s) => strings(s.Action).filter((a) => !isReadAction(a))),
      ),
    },
    hub_readonly: {
      inline_denies: statementsOf(list(hubRole.Policies).map((p) => (p as CfnObject).PolicyDocument)[0])
        .filter((s) => s.Effect === "Deny")
        .map(denyWords),
      attaches_read_extras: list(hubRole.ManagedPolicyArns).some((a) => JSON.stringify(a).includes('"ReadExtras"')),
      ecs_tasks: tasksAs("Wardensec-Hub-ReadOnly"),
    },
    hub_spoke: {
      attaches_read_extras: list(spoke.ManagedPolicyArns).some((a) => resourceWords(a) === "Wardensec-ReadExtras"),
    },
    release_bucket: {
      deploy_only_actions: sorted(strings(onlyDeploy.Action)),
      object_delete_denied: sorted(objectDeletes.flatMap((s) => list(s.Resource).map(resourceWords))),
    },
  };
}

export type RoleFacts = ReturnType<typeof generateRoleFacts>;

export function roleFactsSource(root = ROOT): string {
  const body = JSON.stringify(generateRoleFacts(root), null, 2);
  return `// Generated by tools/role-facts.ts from the released CloudFormation templates. Do not edit.\nexport const ROLE_FACTS = ${body} as const;\n`;
}

export function main(argv: readonly string[], out: (s: string) => void): number {
  if (argv.includes("--write")) {
    writeFileSync(join(ROOT, ROLE_FACTS_FILE), roleFactsSource());
    out(`wrote ${ROLE_FACTS_FILE}; run biome format --write on it\n`);
    return 0;
  }
  if (isDeepStrictEqual(JSON.parse(JSON.stringify(ROLE_FACTS)), generateRoleFacts())) return 0;
  out(`stale: ${ROLE_FACTS_FILE} (run npx tsx tools/role-facts.ts --write)\n`);
  return 1;
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2), (s) => process.stdout.write(s));
}
