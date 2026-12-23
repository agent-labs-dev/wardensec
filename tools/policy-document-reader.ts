import type { CfnObject, CfnValue } from "./cfn.js";

export function policyObject(value: CfnValue | undefined): CfnObject | undefined {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? value : undefined;
}

/** Enumerate both branches, retaining substitutions in the statements for proof hashing. */
export function policyBranches(value: CfnValue): CfnValue[] {
  if (Array.isArray(value)) return value.flatMap(policyBranches);
  const node = policyObject(value);
  if (node === undefined) return [value];
  if (node.Ref === "AWS::NoValue") return [];
  if (Array.isArray(node["Fn::If"])) return node["Fn::If"].slice(1).flatMap(policyBranches);
  if (node["Fn::Sub"] !== undefined) {
    const text = node["Fn::Sub"];
    return [Array.isArray(text) ? (text[0] as CfnValue) : text];
  }
  return [value];
}

export function policyStatementNodes(value: CfnValue): CfnValue[] {
  return policyBranches(value).flatMap((branch) => {
    const doc = policyObject(typeof branch === "string" ? (JSON.parse(branch) as CfnValue) : branch);
    if (doc?.Statement === undefined) throw new Error("Shipped policy document has no readable Statement");
    return Array.isArray(doc.Statement) ? doc.Statement : [doc.Statement];
  });
}

export function policyFieldPatterns(value: CfnValue | undefined): string[] {
  return value === undefined
    ? []
    : policyBranches(value).map((term) =>
        typeof term === "string" ? term.replace(/\$\{[^}]+\}|<[A-Za-z_][A-Za-z_0-9]*>/g, "*") : "*",
      );
}
