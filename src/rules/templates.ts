import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parse as parseYaml } from "yaml";
import { z } from "zod";
import { addIssue, TemplateId } from "../model/index.js";

// rules/templates/remediation.yaml (table): the one `next:` step per template id. Every step is read-only or
// reversible; a mutating paste-command never ships here.
const Step = z
  .string()
  .min(1)
  .max(400)
  .regex(/^[^<>@`\r\n]+$/, "a step carries no markup, mention or line break");

// "aws iam delete-user", "kubectl delete...": a paste-ready mutation.
export const MUTATING_COMMAND_RE = new RegExp(
  [
    String.raw`\b(aws|kubectl|helm|terraform)\s+[a-z0-9-]+\s+(delete|put|create|update|terminate|apply|patch|edit)\b`,
    String.raw`\baws\b[^;|&]*?\bssm\s+(send-command|start-automation-execution)\b`,
    String.raw`\bhelm\b[^;|&]*?\b(upgrade|install)\b`,
    String.raw`\bkubectl\b[^;|&]*?\bset\s+image\b`,
  ].join("|"),
  "i",
);

export const RemediationTemplate = z
  .strictObject({
    // Rule ids or control tokens this template serves.
    for: z.array(z.string().regex(/^(V-[0-9]{3}[a-z]?|C[0-9]+[a-z]?|receipts)$/)).min(1),
    step: Step,
    read_only: z.boolean(),
    reversible: z.boolean(),
  })
  .check((ctx) => {
    const t = ctx.value;
    if (!t.read_only && !t.reversible) addIssue(ctx, ["reversible"], "a step is read-only or reversible");
    if (MUTATING_COMMAND_RE.test(t.step)) addIssue(ctx, ["step"], "a step is never a mutating paste-command");
  });
export type RemediationTemplate = z.infer<typeof RemediationTemplate>;

export const RemediationFile = z
  .strictObject({
    version: z.literal(1),
    templates: z.record(TemplateId, RemediationTemplate),
  })
  .check((ctx) => {
    for (const id of TemplateId.options) {
      if (ctx.value.templates[id] === undefined) addIssue(ctx, ["templates", id], `template ${id} missing`);
    }
  });
export type RemediationFile = z.infer<typeof RemediationFile>;

export function templatesPath(): string {
  const beside = fileURLToPath(new URL("./templates/remediation.yaml", import.meta.url));
  if (existsSync(beside)) return beside;
  return fileURLToPath(new URL("../../src/rules/templates/remediation.yaml", import.meta.url));
}

export function parseTemplates(text: string): RemediationFile {
  return RemediationFile.parse(parseYaml(text, { uniqueKeys: true }));
}

export function loadTemplates(path: string = templatesPath()): RemediationFile {
  return parseTemplates(readFileSync(path, "utf8"));
}
