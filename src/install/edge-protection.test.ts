import { assert, describe, expect, it } from "vitest";
import { type Json, parseTemplateStrict } from "../release/canon.js";
import { edgeTemplate, recordedRows } from "./__fixtures__/edge-protection.js";
import { onlyEdgeProtectionChangeSet } from "./edge-protection.js";

const template = parseTemplateStrict(edgeTemplate) as {
  Resources: Record<string, { Type: string; Properties?: Json }>;
};
const check = (rows = recordedRows(), next: string | null = null, bytes = edgeTemplate) =>
  onlyEdgeProtectionChangeSet(rows, next, "wardensec-mggy3pir-e1", false, bytes, bytes);
const placeholder = "{{changeSet:KNOWN_AFTER_APPLY}}";

describe("edge protection evidence", () => {
  it("accepts exactly the resource types and logical ids whose properties read Alb", () => {
    const rows = recordedRows();
    const [alb, dependentRow] = rows;
    assert(alb && dependentRow);
    for (const [id, resource] of Object.entries(template.Resources)) {
      if (id === "Alb") continue;
      const props = JSON.stringify(resource.Properties ?? {});
      const dependent = /"Ref":"Alb"|"Fn::GetAtt":\["Alb",/.test(props);
      const context = JSON.stringify({ Properties: { Name: "same" } });
      const row = {
        ...dependentRow,
        logicalId: id,
        resourceType: resource.Type,
        details: [{ requiresRecreation: "Never", path: "/Properties/Name", beforeValue: "same", afterValue: "same" }],
        beforeContext: context,
        afterContext: context,
      };
      expect(check([row, alb]), id).toBe(dependent);
    }
  });

  it.each(["literal", "parameter", "changed resource"])("refuses a placeholder referring to a %s", (kind) => {
    expect(check(recordedRows(), null, Buffer.from(JSON.stringify(template)))).toBe(true);
    const changed = structuredClone(template);
    assert(changed.Resources.ConsoleAddress);
    const props = changed.Resources.ConsoleAddress.Properties as { AliasTarget: { DNSName: Json } };
    props.AliasTarget.DNSName =
      kind === "literal" ? "literal" : { Ref: kind === "parameter" ? "ConsoleHostname" : "SignerAddress" };
    expect(check(recordedRows(), null, Buffer.from(JSON.stringify(changed)))).toBe(false);
  });

  it.each([
    "replacement",
    "recreation",
    "concrete value",
    "extra add",
    "context",
    "extra placeholder",
    "token",
    "other attribute",
    "extra Alb detail",
    "duplicate",
  ])("refuses %s in a protection change", (mutation) => {
    const rows = recordedRows();
    const [alb, dep] = rows;
    const detail = dep?.details[0];
    assert(alb && dep && detail);
    switch (mutation) {
      case "replacement":
        dep.replacement = "True";
        break;
      case "recreation":
        detail.requiresRecreation = "Conditionally";
        break;
      case "concrete value":
        detail.afterValue = "different";
        break;
      case "extra add":
        rows.push({ ...dep, action: "Add", logicalId: "Other" });
        break;
      case "context":
      case "extra placeholder": {
        const after = JSON.parse(dep.afterContext);
        after.Properties.Type = mutation === "context" ? "AAAA" : placeholder;
        dep.afterContext = JSON.stringify(after);
        break;
      }
      case "extra Alb detail":
        alb.details.push({ ...detail, path: "/Properties/LoadBalancerAttributes/1/Value" });
        break;
      case "other attribute":
        alb.afterContext = alb.afterContext.replace("strictest", "monitor");
        break;
      case "duplicate":
        rows.push(alb);
        break;
    }
    expect(check(rows, mutation === "token" ? "more" : null)).toBe(false);
  });
});
