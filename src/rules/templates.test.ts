import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { TemplateId } from "../model/index.js";
import { RULES } from "./index.js";
import { loadTemplates, MUTATING_COMMAND_RE, parseTemplates } from "./templates.js";

describe("rules/templates/remediation.yaml", () => {
  const file = loadTemplates();

  it("carries every TemplateId with a read-only or reversible step", () => {
    expect(Object.keys(file.templates).sort()).toEqual([...TemplateId.options].sort());
    for (const t of Object.values(file.templates)) expect(t.read_only || t.reversible).toBe(true);
  });

  // `TemplateId` points at "the table at the end of", so the table is the documentation contract for it: a template
  // this file defines and omits is a contract with a hole in it, which is how R-16 and R-17 shipped with runbooks,
  // prompts and a `next:` line that never named.
  it("has a row in the design's remediation table for every template id", () => {
    const table = JSON.parse(
      readFileSync(new URL("../../data/rules/remediation-templates.json", import.meta.url), "utf8"),
    ) as { rows: Record<string, string> };
    const rows = new Set(Object.keys(table.rows));
    expect(rows.size).toBeGreaterThan(0);
    expect([...TemplateId.options].filter((id) => !rows.has(id))).toEqual([]);
    // The three places a reader meets a removal template — the `next:` line, and the runbook — say the same thing about
    // the delete, or one of them is telling somebody that deleting an identity can be put back.
    for (const id of ["R-16", "R-17"] as const) {
      expect(table.rows[id], id).toMatch(/\*\*not\*\* reversible/);
      const runbook = readFileSync(new URL(`../../runbooks/${id}.md`, import.meta.url), "utf8");
      expect(runbook, id).toMatch(/is not reversible/);
      expect(runbook, id).toMatch(/What deletion cannot undo/);
      expect(runbook, id).not.toMatch(/\(reversible only\)/);
    }
  });

  // The three R-16 paths whose first change removes the role's last way in or its last consumer. R-16's Decide table
  // is where an operator reads what a pull request may carry, and the check prompts are where an agent does: a row
  // that still says "delete the role with a backup when none remain" is a runbook telling a person the opposite of
  // what the prompt tells the agent, over the one change that cannot be rolled back.
  it("R-16 defers the delete for the paths whose first change removes the last trust or consumer", () => {
    const runbook = readFileSync(new URL("../../runbooks/R-16.md", import.meta.url), "utf8");
    const from = runbook.indexOf("## Decide");
    expect(from).toBeGreaterThan(0);
    const decide = runbook.slice(from, runbook.indexOf("\n## ", from));
    for (const check of ["role_external_trust_idle", "role_trusts_missing_provider", "role_idle_consumer_attached"]) {
      const row = decide.split("\n").find((l) => l.startsWith(`| \`${check}\``) && l.includes("second pull request"));
      expect(row, check).toBeDefined();
    }
    // And the one path that does delete in a single pull request still says so, because nothing else changes with it.
    expect(decide).toMatch(/\| `role_idle`, no reference found \| back up, delete by IaC in one pull request/);
  });

  it("names every implemented rule's template", () => {
    for (const rule of RULES) expect(file.templates[rule.remediation]?.for).toContain(rule.id);
  });

  it("rejects a mutating paste-command, a non-reversible step and a missing id", () => {
    const ok = Object.entries(file.templates)
      .map(
        ([id, t]) =>
          `  ${id}:\n    for: [${t.for.join(", ")}]\n    step: "${t.step}"\n    read_only: ${String(t.read_only)}\n    reversible: ${String(t.reversible)}\n`,
      )
      .join("");
    expect(() => parseTemplates(`version: 1\ntemplates:\n${ok}`)).not.toThrow();
    expect(() => parseTemplates(`version: 1\ntemplates:\n${ok.replace("R-04:", "R-04:\n    ignored: 1")}`)).toThrow();
    const mutating = ok.replace(
      /step: "GetAccessKeyLastUsed per key[^"]*"/,
      'step: "aws iam delete-access-key --access-key-id X"',
    );
    expect(() => parseTemplates(`version: 1\ntemplates:\n${mutating}`)).toThrow(/paste-command/);
    const irreversible = ok.replace(
      "read_only: false\n    reversible: true",
      "read_only: false\n    reversible: false",
    );
    expect(() => parseTemplates(`version: 1\ntemplates:\n${irreversible}`)).toThrow(/reversible/);
    expect(() => parseTemplates(`version: 1\ntemplates:\n${ok.replace(/ {2}R-14:[\s\S]*$/, "")}`)).toThrow(/R-14/);
  });
});

describe("the mutating-command guard", () => {
  it.each([
    "aws ssm send-command --document-name AWS-RunPatchBaseline",
    "aws --region us-east-1 ssm start-automation-execution --document-name X",
    "AWS SSM SEND-COMMAND",
    "helm upgrade web ./chart --set image.tag=1.2.3",
    "helm --namespace prod install web ./chart",
    "kubectl set image deployment/web web=img:1.2.3",
    "kubectl -n prod set image deployment/web web=img:1.2.3",
    "aws iam delete-user --user-name x",
  ])("refuses %s", (step) => {
    expect(MUTATING_COMMAND_RE.test(step)).toBe(true);
    expect(() =>
      parseTemplates(
        JSON.stringify({
          version: 1,
          templates: Object.fromEntries(
            Object.entries(loadTemplates().templates).map(([id, t], i) => [id, i === 0 ? { ...t, step } : t]),
          ),
        }),
      ),
    ).toThrow();
  });

  it.each([
    "aws ssm describe-instance-information",
    "aws ssm list-command-invocations",
    "helm list",
    "helm get values web",
    "kubectl get pods",
    "kubectl describe deployment web",
  ])("allows the read-only %s", (step) => {
    expect(MUTATING_COMMAND_RE.test(step)).toBe(false);
  });

  it("holds no shipped step to the guard that it already fails", () => {
    for (const t of Object.values(loadTemplates().templates)) expect(MUTATING_COMMAND_RE.test(t.step)).toBe(false);
  });
});
