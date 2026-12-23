import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { DEPLOYMENT_TEMPLATE_FILES, HUB_DEPLOYMENT_ARCHIVES } from "../src/install/deployment-intent.js";
import { type CfnObject, type CfnValue, parseTemplate } from "./cfn.js";
import { paramsJson } from "./param-class.js";
import { releaseFoundationTemplate, signedReleaseTemplates } from "./release/tree.js";

const AUTHORITY_FIELDS = new Set([
  "AssumeRolePolicyDocument",
  "Boundary",
  "Code",
  "CodeSigningConfigArn",
  "Content",
  "DeploymentTargets",
  "GroupId",
  "KeyPolicy",
  "PermissionsBoundary",
  "Policy",
  "PolicyDocument",
  "Principal",
  "PrincipalArn",
  "RepositoryPolicyText",
  "ResourcePolicy",
  "Role",
  "RoleArn",
  "RoleName",
  "SecurityGroupEgress",
  "SecurityGroupIngress",
  "SecurityGroupIds",
  "StackInstancesGroup",
  "TargetIds",
  "TemplateURL",
  "VpcId",
]);

const PSEUDO_PARAMETERS = new Set([
  "AWS::AccountId",
  "AWS::NotificationARNs",
  "AWS::NoValue",
  "AWS::Partition",
  "AWS::Region",
  "AWS::StackId",
  "AWS::StackName",
  "AWS::URLSuffix",
]);

function mapping(value: CfnValue | undefined): CfnObject {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? value : {};
}

export interface DeploymentParameterFinding {
  readonly sink: string;
  readonly input: string;
}

/** ARN exports whose producer is an administrator-owned KMS key in the verified base template. */
export function administratorKeyExports(base: CfnObject): ReadonlySet<string> {
  const resources = mapping(base.Resources);
  const out = new Set<string>();
  for (const output of Object.values(mapping(base.Outputs))) {
    const row = mapping(output);
    const name = mapping(row.Export).Name;
    const attribute = mapping(row.Value)["Fn::GetAtt"];
    if (
      typeof name === "string" &&
      /^wardensec-base-[a-z0-9-]+$/.test(name) &&
      Array.isArray(attribute) &&
      attribute.length === 2 &&
      typeof attribute[0] === "string" &&
      attribute[1] === "Arn" &&
      mapping(resources[attribute[0]]).Type === "AWS::KMS::Key"
    )
      out.add(name);
  }
  return out;
}

/** Trace the inputs of each authority field through substitutions, conditions and resource references. */
export function deploymentParameterFindings(
  template: CfnObject,
  committed: ReadonlySet<string>,
  protectedExports: ReadonlySet<string> = new Set(),
): DeploymentParameterFinding[] {
  const resources = mapping(template.Resources);
  const parameters = mapping(template.Parameters);
  const conditions = mapping(template.Conditions);
  const findings: DeploymentParameterFinding[] = [];
  if (template.Transform !== undefined) findings.push({ sink: "Transform", input: "Fn::Transform" });

  function inspect(sink: string, value: CfnValue, guards: readonly CfnValue[]) {
    const inputs = new Set<string>();
    const visited = new Set<string>();

    function visitCondition(name: CfnValue) {
      if (typeof name !== "string" || !Object.hasOwn(conditions, name)) {
        inputs.add("unresolved condition");
      } else if (!visited.has(`condition:${name}`)) {
        visited.add(`condition:${name}`);
        visit(conditions[name] ?? null);
      }
    }

    function visitReference(name: string) {
      const logicalId = name.split(".", 1)[0] ?? "";
      if (Object.hasOwn(parameters, name)) {
        const type = mapping(parameters[name]).Type;
        if (!committed.has(name)) inputs.add(name);
        if (typeof type === "string" && type.startsWith("AWS::SSM::Parameter::Value")) inputs.add(`${name} SSM value`);
      } else if (Object.hasOwn(resources, logicalId)) {
        if (visited.has(`resource:${logicalId}`)) return;
        visited.add(`resource:${logicalId}`);
        const resource = mapping(resources[logicalId]);
        if (
          typeof resource.Type === "string" &&
          /^(?:Custom::|AWS::CloudFormation::CustomResource$)/.test(resource.Type)
        ) {
          inputs.add(`custom resource output ${name}`);
        }
        visit(resource.Properties ?? null);
        if (resource.Condition !== undefined) visitCondition(resource.Condition);
      } else if (!PSEUDO_PARAMETERS.has(name)) {
        inputs.add(`unresolved reference ${name}`);
      }
    }

    function visit(node: CfnValue) {
      if (typeof node === "string") {
        if (node.includes("{{resolve:")) inputs.add("dynamic reference");
        return;
      }
      if (Array.isArray(node)) {
        for (const item of node) visit(item);
        return;
      }
      for (const [key, item] of Object.entries(mapping(node))) {
        if (key === "Ref" && typeof item === "string") {
          visitReference(item);
        } else if (key === "Fn::GetAtt") {
          const name = typeof item === "string" ? item : Array.isArray(item) ? item[0] : null;
          if (typeof name === "string") visitReference(name);
          else inputs.add("unresolved resource attribute");
        } else if (key === "Fn::Sub") {
          const text = Array.isArray(item) ? item[0] : item;
          const bindings = Array.isArray(item) ? mapping(item[1]) : {};
          if (typeof text !== "string") {
            inputs.add("unresolved substitution");
            continue;
          }
          visit(text);
          for (const match of text.matchAll(/\$\{([^}]+)\}/g)) {
            const name = match[1] ?? "";
            if (name.startsWith("!")) continue;
            if (Object.hasOwn(bindings, name)) visit(bindings[name] ?? null);
            else visitReference(name);
          }
        } else if (key === "Fn::If" && Array.isArray(item)) {
          visitCondition(item[0] ?? null);
          for (const branch of item.slice(1)) visit(branch);
        } else if (key === "Fn::Condition" || (key === "Condition" && typeof item === "string")) {
          visitCondition(item);
        } else if (key === "Fn::ImportValue" || key === "Fn::Transform") {
          // The member administrator owns this specific Lambda signing configuration in the target account.
          const memberSigningConfig =
            key === "Fn::ImportValue" &&
            sink === "Resources.FenceWriterFunction.Properties.CodeSigningConfigArn" &&
            mapping(item)["Fn::Sub"] === "wardensec-member-fence-admin-signing-config-arn-${InstallId}" &&
            Object.keys(mapping(item)).length === 1;
          const baseKey = key === "Fn::ImportValue" && typeof item === "string" && protectedExports.has(item);
          if (!memberSigningConfig && !baseKey) inputs.add(key);
          visit(item);
        } else {
          visit(item);
        }
      }
    }

    visit(value);
    for (const guard of guards) visitCondition(guard);
    for (const input of inputs) findings.push({ sink, input });
  }

  function walk(value: CfnValue, path: string, guards: readonly CfnValue[]) {
    if (Array.isArray(value)) {
      for (const [index, item] of value.entries()) walk(item, `${path}[${index}]`, guards);
      return;
    }
    for (const [key, child] of Object.entries(mapping(value))) {
      const next = `${path}.${key}`;
      if (AUTHORITY_FIELDS.has(key) || /Arns?$/.test(key)) inspect(next, child, guards);
      else if (key === "Fn::If" && Array.isArray(child)) {
        walk(child.slice(1), next, [...guards, child[0] ?? null]);
      } else {
        walk(child, next, guards);
      }
    }
  }

  for (const [id, value] of Object.entries(resources)) {
    const resource = mapping(value);
    const properties = mapping(resource.Properties);
    const path = `Resources.${id}.Properties`;
    const guards = resource.Condition === undefined ? [] : [resource.Condition];
    if (resource.Type === "AWS::EC2::SecurityGroupIngress" || resource.Type === "AWS::EC2::SecurityGroupEgress") {
      inspect(path, properties, guards);
    } else {
      walk(properties, path, guards);
    }
    if (resource.Type === "AWS::CloudFormation::StackSet" || resource.Type === "AWS::CloudFormation::Stack") {
      if (typeof properties.TemplateBody !== "string") {
        findings.push({ sink: `${path}.TemplateBody`, input: "external nested template" });
        continue;
      }
      const nested = parseTemplate(properties.TemplateBody);
      const supplied = new Set<string>();
      if (Array.isArray(properties.Parameters)) {
        for (const entry of properties.Parameters) {
          const parameter = mapping(entry);
          if (typeof parameter.ParameterKey !== "string" || !Object.hasOwn(parameter, "ParameterValue")) continue;
          supplied.add(parameter.ParameterKey);
          inspect(`${path}.Parameters.${parameter.ParameterKey}`, parameter.ParameterValue ?? null, guards);
        }
      }
      for (const [name, parameter] of Object.entries(mapping(nested.Parameters))) {
        if (Object.hasOwn(mapping(parameter), "Default")) supplied.add(name);
      }
      for (const { sink, input } of deploymentParameterFindings(nested, supplied, protectedExports)) {
        findings.push({ sink: `${path}.TemplateBody.${sink}`, input });
      }
    }
  }
  return findings;
}

export function shippedDeploymentParameterFindings(root = fileURLToPath(new URL("..", import.meta.url))) {
  const digest = "a".repeat(64);
  const hubArchives = Object.fromEntries(Object.values(HUB_DEPLOYMENT_ARCHIVES).map((name) => [name, digest]));
  const templates = signedReleaseTemplates(root, digest, hubArchives);
  paramsJson([...templates, releaseFoundationTemplate(root)]);
  const shipped = new Map(templates.map(({ name, bytes }) => [name, bytes]));
  const base = shipped.get("wardensec-base.yaml");
  if (base === undefined) throw new Error("No signed base release template");
  const protectedExports = administratorKeyExports(parseTemplate(base.toString("utf8")));
  const findings: { template: string; sink: string; input: string }[] = [];
  for (const name of DEPLOYMENT_TEMPLATE_FILES) {
    const bytes = shipped.get(name);
    if (bytes === undefined) throw new Error(`No signed release template for ${name}`);
    const template = parseTemplate(bytes.toString("utf8"));
    // The applier requires the signed intent to carry every declaration.
    const committed = new Set(Object.keys(mapping(template.Parameters)));
    for (const { sink, input } of deploymentParameterFindings(template, committed, protectedExports)) {
      findings.push({ template: name, sink, input });
    }
  }
  return findings;
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const findings = shippedDeploymentParameterFindings();
  for (const { template, sink, input } of findings) process.stderr.write(`${template} ${sink} depends on ${input}\n`);
  process.stdout.write(
    `${DEPLOYMENT_TEMPLATE_FILES.length} deployment templates checked, ${findings.length} issue(s)\n`,
  );
  process.exitCode = findings.length === 0 ? 0 : 1;
}
