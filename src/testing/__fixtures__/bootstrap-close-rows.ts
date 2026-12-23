import captured from "../../setup/__fixtures__/change-rows/bootstrap-close-properties.json" with { type: "json" };

export const closeScenarios = [
  "tag only",
  "policy scope",
  "property scope",
  "third path",
  "wrong value",
  "changed boundary",
  "reordered tags",
  "extra tag",
  "second parameter",
  "conditional replacement",
] as const;

export function closeCapture(scenario: (typeof closeScenarios)[number]) {
  const data = structuredClone(captured);
  const row = data.Changes[0]?.ResourceChange;
  if (!row) throw new Error("missing GateRole fixture");
  const detail = row.Details[0];
  if (!detail) throw new Error("missing GateRole detail fixture");
  if (scenario === "policy scope") row.Scope.push("Policies");
  if (scenario === "property scope") row.Scope.push("Properties");
  if (scenario === "third path") {
    row.Details.push({ ...detail, Target: { ...detail.Target, Path: "/Properties/Tags/0/Value" } });
  }
  if (scenario === "wrong value") detail.Target.AfterValue = "yes";
  if (scenario === "changed boundary") {
    row.AfterContext = row.AfterContext.replace("policy/Wardensec-Boundary-Gate", "policy/Other");
  }
  if (scenario === "reordered tags" || scenario === "extra tag") {
    const context = JSON.parse(row.AfterContext);
    if (scenario === "reordered tags") context.Properties.Tags.reverse();
    else context.Properties.Tags.push({ Key: "other", Value: "present" });
    row.AfterContext = JSON.stringify(context);
  }
  if (scenario === "conditional replacement") row.Replacement = "Conditional";
  return data;
}

export function closeResourceXml(field: string, value: unknown): string {
  const content = Array.isArray(value)
    ? value.map((member) => closeResourceXml("member", member)).join("")
    : typeof value === "object" && value !== null
      ? Object.entries(value)
          .map(([key, child]) => closeResourceXml(key, child))
          .join("")
      : String(value).replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
  return `<${field}>${content}</${field}>`;
}

/** Attach the proposal identity and parameters to the scrubbed provider capture. */
export function closeCaptureResponse(
  scenario: (typeof closeScenarios)[number],
  envelope: Record<string, unknown>,
  parameters: readonly { ParameterKey: string; ParameterValue: string }[],
) {
  return {
    ...closeCapture(scenario),
    ...envelope,
    Parameters: parameters.map((p) =>
      scenario === "second parameter" && p.ParameterKey === "OwnerEmail"
        ? { ...p, ParameterValue: "other@example.test" }
        : p,
    ),
  };
}
