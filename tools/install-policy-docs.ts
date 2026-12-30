import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { type CfnObject, parseTemplate } from "./cfn.js";
import { ROOT, readTemplateText, TEMPLATES } from "./policy-docs.js";

export const OUTPUT = "src/footprint/install-policy-docs.generated.json";

// Keep intrinsics intact. The scanner resolves them with the adopted installation's
// parameters. Never include the deny fuse, whose rotation has its own time proof.
export function policySource() {
  const entries: Record<string, unknown> = {};
  let confirmKey: unknown;
  for (const t of TEMPLATES) {
    if (!["base", "boundaries", "base-deploy", "base-deploy-ecs"].includes(t.name)) continue;
    const template = parseTemplate(readTemplateText(t));
    if (t.name === "boundaries")
      confirmKey = ((template.Resources as CfnObject).ConfirmKey as CfnObject | undefined)?.Properties;
    for (const resource of Object.values(template.Resources as CfnObject) as CfnObject[]) {
      if (resource.Type !== "AWS::IAM::ManagedPolicy") continue;
      const p = resource.Properties as CfnObject;
      const name = p.ManagedPolicyName;
      if (
        typeof name !== "string" ||
        !/^Wardensec-(?:Boundary(?:-|$)|Deploy-)/.test(name) ||
        (name.endsWith("-Fuse") && name.startsWith("Wardensec-Deploy-"))
      )
        continue;
      if ((p.Path !== undefined && p.Path !== "/") || !p.PolicyDocument || Object.hasOwn(entries, name))
        throw new Error(name);
      entries[name] = {
        document: p.PolicyDocument,
        condition: resource.Condition,
        hosting: t.name === "base-deploy-ecs" ? "ecs" : t.name === "base-deploy" ? "eks" : undefined,
      };
    }
  }
  if (!confirmKey) throw new Error("ConfirmKey");
  const { KeyPolicy, KeySpec, KeyUsage } = confirmKey as CfnObject;
  return `${JSON.stringify({
    generatedBy: "tools/install-policy-docs.ts",
    confirmKey: { KeyPolicy, KeySpec, KeyUsage },
    policies: entries,
  })}\n`;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const path = resolve(ROOT, OUTPUT);
  if (process.argv.includes("--write")) writeFileSync(path, policySource());
  else if (JSON.stringify(JSON.parse(readFileSync(path, "utf8"))) !== policySource().trim())
    throw new Error("Regenerate install policy documents");
}
