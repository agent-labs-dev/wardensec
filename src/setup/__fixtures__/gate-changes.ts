import { readFileSync } from "node:fs";
import { parseTemplateStrict } from "../../release/canon.js";

type Resource = { Type: string; Properties?: Record<string, unknown> };
type Cause = { ChangeSource: "ParameterReference" | "ResourceAttribute"; CausingEntity: string; property: string };
const template = parseTemplateStrict(
  readFileSync(new URL("../../../infra/cloudformation/wardensec-gate.yaml", import.meta.url)),
) as { Resources: Record<string, Resource> };

export interface GateChange {
  readonly Type: "Resource";
  readonly ResourceChange: {
    readonly Action: "Modify";
    readonly LogicalResourceId: string;
    readonly ResourceType: string;
    readonly Replacement: "True" | "False";
    readonly PolicyAction?: "ReplaceAndDelete";
    readonly PhysicalResourceId: string;
    readonly Scope: readonly ["Properties"];
    readonly Details: readonly {
      readonly ChangeSource: string;
      readonly CausingEntity: string;
      readonly Evaluation: "Dynamic" | "Static";
      readonly Target: { Attribute: "Properties"; Name: string; RequiresRecreation: "Always" | "Never" };
    }[];
  };
}

export function gateChangesFor(params: readonly string[]): GateChange[] {
  const out = new Map<string, GateChange>();
  const named = (text: string, name: string) => text.includes(`"Ref":"${name}"`) || text.includes(`\${${name}}`);
  const add = (id: string, r: Resource, details: readonly Cause[]) => {
    const replaced = r.Type === "AWS::Lambda::Version";
    out.set(id, {
      Type: "Resource",
      ResourceChange: {
        Action: "Modify",
        LogicalResourceId: id,
        ResourceType: r.Type,
        PhysicalResourceId: `fixture-${id}`,
        Replacement: replaced ? "True" : "False",
        ...(replaced ? { PolicyAction: "ReplaceAndDelete" as const } : {}),
        Scope: ["Properties"],
        Details: details.map(({ property, ...cause }) => ({
          ...cause,
          Evaluation: cause.ChangeSource === "ResourceAttribute" ? "Dynamic" : "Static",
          Target: {
            Attribute: "Properties",
            Name: property,
            RequiresRecreation: replaced ? "Always" : "Never",
          },
        })),
      },
    });
  };
  for (const [id, r] of Object.entries(template.Resources)) {
    const by: Cause[] = Object.entries(r.Properties ?? {}).flatMap(([property, value]) =>
      params
        .filter((name) => named(JSON.stringify(value) ?? "", name))
        .map((name) => ({
          ChangeSource: "ParameterReference",
          CausingEntity: name,
          property,
        })),
    );
    if (by.length > 0) add(id, r, by);
  }
  for (const [id, r] of Object.entries(template.Resources)) {
    if (out.has(id)) continue;
    const replaced = [...out.values()]
      .filter((c) => c.ResourceChange.Replacement === "True")
      .map((c) => c.ResourceChange.LogicalResourceId);
    const by: Cause[] = Object.entries(r.Properties ?? {}).flatMap(([property, value]) =>
      replaced
        .filter((name) => JSON.stringify(value)?.includes(`"Fn::GetAtt":["${name}","Version"]`))
        .map((name) => ({
          ChangeSource: "ResourceAttribute",
          CausingEntity: `${name}.Version`,
          property,
        })),
    );
    if (by.length > 0) add(id, r, by);
  }
  return [...out.values()];
}
