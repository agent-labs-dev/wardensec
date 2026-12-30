import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  cloudFormationTemplates,
  historicalTemplate,
  legacyUpgradeTemplate,
  templateResourceChanges,
  templatesAt,
} from "../../tools/cfn-upgrade-fixture.js";
import { canonicalJson, type Json, parseTemplateStrict } from "../release/canon.js";

const withoutHistory = process.env.WD_NO_GIT_HISTORY === "1";
const templates = cloudFormationTemplates();
const ECS_TEMPLATE = "wardensec-ecs.yaml";
const SCANNER_TASK = "ScannerTaskDefinition";
const LANE_TASK = "LaneTaskDefinition";
const mapping = (value: Json | undefined): Record<string, Json> =>
  value !== null && typeof value === "object" && !Array.isArray(value) ? value : {};
const resources = (bytes: Uint8Array) => mapping(mapping(parseTemplateStrict(bytes)).Resources);
const equal = (a: Json | undefined, b: Json | undefined) => canonicalJson(a ?? null) === canonicalJson(b ?? null);

/** The signed deployment creates a scanner revision in the same family and retains the prior revision. */
function scannerWithPrivateSecrets(previous: Json | undefined): Json {
  const task = mapping(previous);
  const props = mapping(task.Properties);
  expect(task.Type).toBe("AWS::ECS::TaskDefinition");
  expect(task.UpdateReplacePolicy).toBe("Retain");
  expect(props.Family).toBe("wardensec-scanner");
  const containers = props.ContainerDefinitions;
  if (!Array.isArray(containers) || containers.length !== 1) throw new Error("Expected one scanner container");
  const container = mapping(containers[0]);
  expect(container.Name).toBe("container");
  const secrets = container.Secrets;
  if (!Array.isArray(secrets)) throw new Error("Expected the scanner's existing secrets");
  expect(secrets.map((secret) => mapping(secret).Name)).toEqual(["WARDEN_SCANNER_SECRET"]);
  const decoySecret = {
    Name: "WARDEN_EMBERS_SECRET",
    ValueFrom: {
      "Fn::Sub": `arn:\${AWS::Partition}:secretsmanager:\${AWS::Region}:\${AWS::AccountId}:secret:wardensec/\${InstallId}/embers`,
    },
  };
  const stagedPush = { Name: "WARDEN_PUSH_STAGED", ValueFrom: { Ref: "PushStagedSecretArn" } };
  return {
    ...task,
    Properties: { ...props, ContainerDefinitions: [{ ...container, Secrets: [...secrets, decoySecret, stagedPush] }] },
  };
}

/** The lane uses the worker execution role and retains its task role and family. */
function laneWithWorkerRole(previous: Json | undefined): Json {
  const task = mapping(previous);
  const props = mapping(task.Properties);
  expect(task.Type).toBe("AWS::ECS::TaskDefinition");
  expect(task.UpdateReplacePolicy).toBe("Retain");
  expect(props.Family).toBe("wardensec-lane");
  expect(props.ExecutionRoleArn).toEqual({ "Fn::GetAtt": ["ExecScannerRole", "Arn"] });
  return {
    ...task,
    Properties: { ...props, ExecutionRoleArn: { "Fn::GetAtt": ["ExecWorkerRole", "Arn"] } },
  };
}

const privateRuntime = `.bedrock-runtime.\${AWS::Region}.vpce.\${AWS::URLSuffix}`;
const routedTask = (name: string, before: Json | undefined, after: Json | undefined) =>
  /^(Scanner|Lane|Console|Preview)TaskDefinition$/.test(name) &&
  !JSON.stringify(before).includes(privateRuntime) &&
  JSON.stringify(after).includes(privateRuntime);

/** A task stays in its existing family. Only the private endpoint suffix and the scanner's region are new. */
function withNetworkSettings(previous: Json | undefined, name: string): Json {
  const task = mapping(structuredClone(previous));
  expect(task.Type).toBe("AWS::ECS::TaskDefinition");
  expect(task.UpdateReplacePolicy).toBe("Retain");
  const containers = mapping(task.Properties).ContainerDefinitions;
  if (!Array.isArray(containers) || containers.length !== 1) throw new Error("Expected one task container");
  const env = mapping(containers[0]).Environment;
  if (!Array.isArray(env)) throw new Error("Expected a task environment");
  const entries = env.map(mapping).filter((entry) => entry.Name === "NO_PROXY");
  expect(entries).toHaveLength(1);
  const value = mapping(entries[0]?.Value);
  if (typeof value["Fn::Sub"] !== "string") throw new Error("Expected a regional proxy exemption list");
  value["Fn::Sub"] += `,${privateRuntime}`;
  if (name === SCANNER_TASK) {
    expect(env.map(mapping).some((entry) => entry.Name === "AWS_REGION")).toBe(false);
    env.unshift({ Name: "AWS_REGION", Value: { Ref: "AWS::Region" } });
  }
  return task;
}

const healthCheck = (line: string): Json => ({
  Command: ["CMD", "/nodejs/bin/node", "--max-old-space-size=32", "-e", line],
  Interval: 30,
  Timeout: 10,
  Retries: 3,
  StartPeriod: 60,
});
const beatCheck = healthCheck(
  'process.exit(Date.now()-require("node:fs").statSync("/tmp/warden-health").mtimeMs<180000?0:1)',
);
const checkedTasks: Readonly<Record<string, Record<string, Json>>> = {
  ConsoleTaskDefinition: { StopTimeout: 110 },
  EgressTaskDefinition: {
    HealthCheck: healthCheck(
      'const s=require("node:net").connect(3128,"127.0.0.1",()=>process.exit(0));s.on("error",()=>process.exit(1));setTimeout(()=>process.exit(1),3000)',
    ),
  },
  [LANE_TASK]: { HealthCheck: beatCheck },
  PreviewTaskDefinition: { HealthCheck: beatCheck },
};

/** A task stays in its existing family. It gains its health check or stop time, and the preview its larger size. */
function withChecks(previous: Json | undefined, name: string): Json {
  const task = mapping(structuredClone(previous));
  expect(task.Type).toBe("AWS::ECS::TaskDefinition");
  expect(task.UpdateReplacePolicy).toBe("Retain");
  const props = mapping(task.Properties);
  const containers = props.ContainerDefinitions;
  if (!Array.isArray(containers) || containers.length !== 1) throw new Error("Expected one task container");
  const container = Object.assign(mapping(containers[0]), checkedTasks[name]);
  if (name === "PreviewTaskDefinition") {
    expect([props.Cpu, props.Memory]).toEqual(["512", "1024"]);
    props.Memory = "2048";
    const command = container.Command;
    if (!Array.isArray(command)) throw new Error("Expected the preview's command");
    expect(command.filter((word) => word === "--max-old-space-size=384")).toHaveLength(1);
    container.Command = command.map((word) =>
      word === "--max-old-space-size=384" ? "--max-old-space-size=768" : word,
    );
  }
  return task;
}

const checkedTask = (name: string, before: Json | undefined, after: Json | undefined) => {
  const added = Object.entries(checkedTasks[name] ?? {});
  const container = (task: Json | undefined) => {
    const containers = mapping(mapping(task).Properties).ContainerDefinitions;
    return mapping(Array.isArray(containers) ? containers[0] : undefined);
  };
  return added.some(([key, value]) => container(before)[key] === undefined && equal(container(after)[key], value));
};

function expectApprovedUpgrade(file: string, previous: Uint8Array, next: Uint8Array) {
  for (const row of templateResourceChanges(previous, next)) {
    expect(row.action, `${row.id} (${row.type})`).not.toBe("Remove");
    if (row.action !== "Modify") continue;
    expect(row.replacesIdentity, `${row.id} (${row.type})`).toBe(false);
    if (file === ECS_TEMPLATE && row.type === "AWS::ECS::TaskDefinition") {
      const before = resources(previous)[row.id];
      const after = resources(next);
      if (routedTask(row.id, before, after[row.id])) {
        expect(row.properties).toEqual([{ name: "ContainerDefinitions", update: "Immutable" }]);
        expect(after[row.id]).toEqual(withNetworkSettings(before, row.id));
        const service = mapping(mapping(after[row.id.replace("TaskDefinition", "Service")]).Properties);
        const target = mapping(mapping(after.ScannerSchedule).Properties).Target;
        const reference =
          row.id === SCANNER_TASK ? mapping(mapping(target).EcsParameters).TaskDefinitionArn : service.TaskDefinition;
        expect(reference).toEqual({ Ref: row.id });
        continue;
      }
      if (checkedTask(row.id, before, after[row.id])) {
        expect(after[row.id]).toEqual(withChecks(before, row.id));
        const service = mapping(mapping(after[row.id.replace("TaskDefinition", "Service")]).Properties);
        expect(service.TaskDefinition).toEqual({ Ref: row.id });
        continue;
      }
    }
    if (file === "wardensec-hub.yaml" && row.id === "ChecksVersion") {
      expect(row.properties).toEqual([{ name: "Description", update: "Immutable" }]);
      const version = mapping(resources(previous).ChecksVersion);
      const properties = mapping(version.Properties);
      const description = mapping(properties.Description)["Fn::Sub"];
      expect(typeof description).toBe("string");
      const after = resources(next);
      expect(after.ChecksVersion).toEqual({
        ...version,
        Properties: {
          ...properties,
          Description: {
            "Fn::If": ["IsEcs", { "Fn::Sub": `${description} \${EcsChecksSubnetId}` }, properties.Description],
          },
        },
      });
      expect(mapping(mapping(after.ChecksAlias).Properties).FunctionVersion).toEqual({
        "Fn::GetAtt": ["ChecksVersion", "Version"],
      });
      continue;
    }
    if (file === ECS_TEMPLATE && row.id === SCANNER_TASK) {
      expect(row.properties).toEqual([{ name: "ContainerDefinitions", update: "Immutable" }]);
      const after = resources(next);
      expect(after[row.id]).toEqual(scannerWithPrivateSecrets(resources(previous)[row.id]));
      const target = mapping(mapping(after.ScannerSchedule).Properties).Target;
      expect(mapping(mapping(target).EcsParameters).TaskDefinitionArn).toEqual({ Ref: SCANNER_TASK });
      continue;
    }
    if (file === ECS_TEMPLATE && row.id === LANE_TASK) {
      expect(row.properties).toEqual([{ name: "ExecutionRoleArn", update: "Immutable" }]);
      const after = resources(next);
      expect(after[row.id]).toEqual(laneWithWorkerRole(resources(previous)[row.id]));
      expect(mapping(mapping(after.LaneService).Properties).TaskDefinition).toEqual({ Ref: LANE_TASK });
      continue;
    }
    if (file === "wardensec-hub.yaml" && row.id === "NotaryVersion") {
      expect(row.properties).toEqual([{ name: "Description", update: "Immutable" }]);
      const version = mapping(resources(previous).NotaryVersion);
      const properties = mapping(version.Properties);
      const description = mapping(properties.Description)["Fn::Sub"];
      expect(typeof description).toBe("string");
      const after = resources(next);
      expect(after.NotaryVersion).toEqual({
        ...version,
        Properties: { ...properties, Description: { "Fn::Sub": `${description} release` } },
      });
      for (const alias of [after.FoundingAlias, after.NotaryAlias])
        expect(mapping(mapping(alias).Properties).FunctionVersion).toEqual({
          "Fn::GetAtt": ["NotaryVersion", "Version"],
        });
      continue;
    }
    for (const property of row.properties)
      expect(property.update, `${row.id} (${row.type}).${property.name} requires an in-place migration`).toBe(
        "Mutable",
      );
  }
}

describe.skipIf(withoutHistory)("CloudFormation upgrades from origin/main", () => {
  const previous = withoutHistory ? new Set<string>() : templatesAt("origin/main");

  it("keeps all shipped template paths", () => {
    expect(templates).toEqual(expect.arrayContaining([...previous].filter((name) => name.endsWith(".yaml"))));
  });

  it.each(templates)("preserves existing resource identities in %s", (name) => {
    const before = previous.has(name) ? historicalTemplate("origin/main", name) : Buffer.from("{}");
    expectApprovedUpgrade(
      name,
      legacyUpgradeTemplate(before),
      legacyUpgradeTemplate(readFileSync(`infra/cloudformation/${name}`)),
    );
  });
});

const alpha4 = "04a787ae2f0f1d99234ffc663226dd55e1037b3c";

describe.skipIf(withoutHistory)("carried resource changes on published alpha.4", () => {
  const released = withoutHistory ? new Set<string>() : templatesAt(alpha4);
  const main = withoutHistory ? new Set<string>() : templatesAt("origin/main");
  it.each(templates)("preserves existing resource identities in %s", (file) => {
    if (!released.has(file) || !main.has(file)) return;
    const previous = legacyUpgradeTemplate(historicalTemplate(alpha4, file));
    const shipped = resources(previous);
    const baseline = resources(legacyUpgradeTemplate(historicalTemplate("origin/main", file)));
    const next = resources(legacyUpgradeTemplate(readFileSync(`infra/cloudformation/${file}`)));
    const projected = structuredClone(shipped);
    // Compare the resource changes carried here. Main's already-landed changes have their own review.
    for (const name of new Set([...Object.keys(baseline), ...Object.keys(next)])) {
      if (equal(baseline[name], next[name])) continue;
      if (next[name] === undefined) {
        delete projected[name];
        continue;
      }
      if (shipped[name] === undefined) {
        projected[name] = next[name];
        continue;
      }
      const old = mapping(shipped[name]);
      const base = mapping(baseline[name]);
      const candidate = mapping(next[name]);
      expect(base.Type, name).toBe(old.Type);
      expect(base.Condition, name).toEqual(old.Condition);
      if (file === ECS_TEMPLATE && routedTask(name, base, candidate)) {
        expect(candidate).toEqual(withNetworkSettings(base, name));
        projected[name] = withNetworkSettings(old, name);
        continue;
      }
      if (file === ECS_TEMPLATE && checkedTask(name, base, candidate)) {
        expect(candidate).toEqual(withChecks(base, name));
        projected[name] = withChecks(old, name);
        continue;
      }
      if (file === ECS_TEMPLATE && (name === SCANNER_TASK || name === LANE_TASK)) {
        const revision = name === SCANNER_TASK ? scannerWithPrivateSecrets : laneWithWorkerRole;
        expect(candidate).toEqual(revision(base));
        projected[name] = revision(old);
        continue;
      }
      const props = { ...mapping(old.Properties) };
      const after = mapping(candidate.Properties);
      const before = mapping(base.Properties);
      for (const key of new Set([...Object.keys(before), ...Object.keys(after)])) {
        if (equal(before[key], after[key])) continue;
        if (after[key] === undefined) delete props[key];
        else props[key] = after[key];
      }
      projected[name] = { ...old, Type: candidate.Type ?? "", Properties: props };
      if (!equal(candidate.Condition, base.Condition)) {
        const resource = mapping(projected[name]);
        if (candidate.Condition === undefined) delete resource.Condition;
        else resource.Condition = candidate.Condition;
      }
    }
    const update = Buffer.from(JSON.stringify({ Resources: projected }));
    expectApprovedUpgrade(file, previous, update);
  });
});

it("detects a physical role rename and a bucket removal on the installed legacy branch", () => {
  const before = Buffer.from(
    JSON.stringify({
      Resources: {
        DeployRole: { Type: "AWS::IAM::Role", Properties: { RoleName: "Wardensec-Deploy" } },
        ReleaseBucket: { Type: "AWS::S3::Bucket" },
      },
    }),
  );
  const after = Buffer.from(
    JSON.stringify({
      Parameters: { DeployRoleSuffix: { Type: "String", Default: "", AllowedValues: ["", "V2"] } },
      Conditions: { OwnsReleaseBucket: { "Fn::Equals": [{ Ref: "DeployRoleSuffix" }, "V2"] } },
      Resources: {
        DeployRole: { Type: "AWS::IAM::Role", Properties: { RoleName: "Wardensec-DeployV2" } },
        ReleaseBucket: { Type: "AWS::S3::Bucket", Condition: "OwnsReleaseBucket" },
      },
    }),
  );
  expect(templateResourceChanges(legacyUpgradeTemplate(before), legacyUpgradeTemplate(after))).toEqual([
    expect.objectContaining({
      id: "DeployRole",
      action: "Modify",
      properties: [{ name: "RoleName", update: "Immutable" }],
    }),
    expect.objectContaining({ id: "ReleaseBucket", action: "Remove" }),
  ]);
});

it.each([
  ["KeySpec", "HMAC_256", "HMAC_512"],
  ["KeyUsage", "GENERATE_VERIFY_MAC", "SIGN_VERIFY"],
  ["Origin", "AWS_KMS", "EXTERNAL"],
  ["MultiRegion", false, true],
] as const)("rejects an in-place KMS %s change", (name, before, after) => {
  const template = (value: string | boolean) =>
    Buffer.from(
      JSON.stringify({ Resources: { Confirmation: { Type: "AWS::KMS::Key", Properties: { [name]: value } } } }),
    );
  expect(templateResourceChanges(template(before), template(after))[0]?.properties).toEqual([
    { name, update: "Immutable" },
  ]);
});
