import type { TemplateResource } from "../footprint/plan-inventory.js";
import { canonicalJson, parseTemplateStrict } from "../release/canon.js";
import type { ChangeRow } from "./changeset.js";

export {
  applierHostingParameters,
  type TemplateResource,
  templateParameterDefaults,
  templateResources,
} from "../footprint/plan-inventory.js";

export function resourceDifferences(expected: readonly ChangeRow[], actual: readonly ChangeRow[]): string[] {
  const grouped = (rows: readonly ChangeRow[]) => {
    const byId = new Map<string, string[]>();
    for (const row of rows) {
      const values = byId.get(row.logicalId) ?? [];
      values.push(
        canonicalJson({
          logicalId: row.logicalId,
          resourceType: row.resourceType,
          action: row.action,
          replacement: row.replacement || "False",
          ...(row.targets && {
            targets: row.targets
              .map((target) =>
                canonicalJson(
                  Object.fromEntries(Object.entries(target).filter(([, value]) => typeof value === "string")) as Record<
                    string,
                    string
                  >,
                ),
              )
              .sort(),
          }),
          ...(row.causes && { causes: row.causes.map((cause) => canonicalJson(cause)).sort() }),
        }),
      );
      byId.set(row.logicalId, values);
    }
    return byId;
  };
  const before = grouped(expected);
  const after = grouped(actual);
  return [...new Set([...before.keys(), ...after.keys()])]
    .filter((id) => {
      const want = before.get(id) ?? [];
      const got = after.get(id) ?? [];
      return want.length !== 1 || got.length !== 1 || want[0] !== got[0];
    })
    .sort();
}

export function creationDifferences(
  expected: readonly Pick<TemplateResource, "logicalId" | "type">[],
  actual: readonly ChangeRow[],
): string[] {
  return resourceDifferences(
    expected.map((row) => ({ logicalId: row.logicalId, resourceType: row.type, action: "Add", replacement: "" })),
    actual.map(({ logicalId, resourceType, action, replacement }) => ({
      logicalId,
      resourceType,
      action,
      replacement,
    })),
  );
}

export function createMatches(
  expected: readonly Pick<TemplateResource, "logicalId" | "type">[],
  actual: readonly ChangeRow[],
): boolean {
  return creationDifferences(expected, actual).length === 0;
}

export function resourceLines(resources: readonly TemplateResource[]): string[] {
  const lines = resources.map((r) => {
    const fields = Object.entries(r.targets).map(([key, value]) => `${key}=${JSON.stringify(value)}`);
    return `${r.logicalId} (${r.type})${fields.length ? ` ${fields.join(" ")}` : ""}${r.retains ? " [retained]" : ""}`;
  });
  return lines.map((line) => `  ${line}`);
}

export const EXISTING_PROPERTIES = new Set([
  "GroupId",
  "VpcId",
  "ClusterName",
  "NodeRole",
  "HostedZoneId",
  "HostedZoneName",
  "ResourceId",
  "GatewayId",
  "RouteTableId",
  "RouteTableIds",
]);

function referencedIds(node: unknown, out: string[] = []): string[] {
  if (Array.isArray(node)) {
    for (const item of node) referencedIds(item, out);
    return out;
  }
  if (typeof node !== "object" || node === null) return out;
  const obj = node as Record<string, unknown>;
  if (typeof obj.Ref === "string") out.push(obj.Ref);
  else if (Array.isArray(obj["Fn::GetAtt"]) && typeof obj["Fn::GetAtt"][0] === "string") out.push(obj["Fn::GetAtt"][0]);
  else for (const v of Object.values(obj)) referencedIds(v, out);
  return out;
}

// Parameters that always refer to a resource Warden itself creates in an earlier foundation stack.
const OWN_PARAMETERS = new Set(["OwnVpcId"]);

/** References inside a stringified CloudFormation expression that do not name a resource created by this stack. */
export function unresolvedExternalRefs(value: string, ownIds: ReadonlySet<string>): string[] {
  if (!value.includes('{"')) return [];
  try {
    return referencedIds(JSON.parse(value)).filter((id) => !ownIds.has(id) && !OWN_PARAMETERS.has(id));
  } catch {
    return [];
  }
}

/** Whether a resource's property targets an existing customer resource rather than a resource this stack creates. */
function isExistingTargetProperty(key: string, value: string, ownIds: ReadonlySet<string>): boolean {
  if (!EXISTING_PROPERTIES.has(key) || value === "" || value === '[""]') return false;
  if (key === "NodeRole" && ownIds.has("NodeRole")) return false;
  if (!value.includes('{"')) return true;
  return unresolvedExternalRefs(value, ownIds).length > 0;
}

const ATTACHMENT_TARGETS: Readonly<Record<string, string>> = {
  "AWS::EC2::SecurityGroupIngress": "GroupId",
  "AWS::EC2::SecurityGroupEgress": "GroupId",
  "AWS::EC2::Route": "RouteTableId",
};

export function existingTargetEntries(row: TemplateResource, ownIds: ReadonlySet<string>): [string, string][] {
  return Object.entries(row.targets).filter(([key, value]) => {
    if (key === "LogGroupName") return row.customerLogGroup === true && value !== "";
    return isExistingTargetProperty(key, value, ownIds);
  });
}

export function existingTargets(resources: readonly TemplateResource[]): TemplateResource[] {
  const ownIds = new Set(resources.map((row) => row.logicalId));
  return resources.filter((row) => {
    const attachment = ATTACHMENT_TARGETS[row.type];
    return attachment === undefined
      ? existingTargetEntries(row, ownIds).length > 0
      : isExistingTargetProperty(attachment, row.targets[attachment] ?? "", ownIds);
  });
}

const UNTAGGABLE_CFN_TYPES = new Set([
  "AWS::Cognito::ManagedLoginBranding",
  "AWS::Cognito::UserPoolClient",
  "AWS::Cognito::UserPoolDomain",
  "AWS::Events::EventBusPolicy",
  "AWS::Events::Rule",
  "AWS::IAM::ManagedPolicy",
  "AWS::KMS::Alias",
  "AWS::Lambda::Alias",
  "AWS::Lambda::Permission",
  "AWS::Lambda::Version",
  "AWS::Logs::QueryDefinition",
  "AWS::Logs::ResourcePolicy",
  "AWS::S3::BucketPolicy",
  "AWS::Scheduler::Schedule",
  "AWS::SNS::Subscription",
  "AWS::SNS::TopicPolicy",
  "AWS::WAFv2::LoggingConfiguration",
  "AWS::WAFv2::WebACLAssociation",
]);

export interface StackTagCoverage {
  readonly stack: string;
  readonly tagged: number;
  readonly untaggable: number;
  readonly untagged: readonly string[];
}

function dictionary(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
}

function carriesInstallTag(properties: Record<string, unknown>): boolean {
  const tags = properties.Tags;
  if (Array.isArray(tags)) {
    return tags.some((entry) => {
      const item = dictionary(entry);
      if (item.Key === "wardensec:install") return true;
      const branch = item["Fn::If"];
      return Array.isArray(branch) && branch.slice(1).some((b) => dictionary(b).Key === "wardensec:install");
    });
  }
  const poolTags = dictionary(properties.UserPoolTags);
  return Object.hasOwn(poolTags, "wardensec:install");
}

/** Summarises wardensec:install tag coverage for the active resources of one template. */
export function templateTagCoverage(
  stack: string,
  bytes: Uint8Array,
  active: readonly Pick<TemplateResource, "logicalId" | "type">[],
): StackTagCoverage {
  const template = dictionary(parseTemplateStrict(bytes));
  const resources = dictionary(template.Resources);
  let tagged = 0;
  let untaggable = 0;
  const untagged: string[] = [];
  for (const row of active) {
    const props = dictionary(dictionary(resources[row.logicalId]).Properties);
    if (carriesInstallTag(props)) tagged++;
    else if (UNTAGGABLE_CFN_TYPES.has(row.type)) untaggable++;
    else untagged.push(row.logicalId);
  }
  return { stack, tagged, untaggable, untagged };
}

export function tagCoverageLines(rows: readonly StackTagCoverage[]): string[] {
  if (rows.length === 0) return [];
  return [
    "Install tag coverage (wardensec:install):",
    ...rows.map((r) => {
      const parts = [`${r.tagged} tagged`];
      if (r.untaggable > 0) parts.push(`${r.untaggable} not taggable in CloudFormation`);
      if (r.untagged.length > 0) parts.push(`${r.untagged.length} untagged (${r.untagged.join(", ")})`);
      return `  ${r.stack.padEnd(28)} ${parts.join(", ")}`;
    }),
  ];
}
