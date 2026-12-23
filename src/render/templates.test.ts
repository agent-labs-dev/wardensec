import { describe, expect, it } from "vitest";
import { TemplateId } from "../model/finding.js";
import { loadTemplates } from "../rules/templates.js";
import { CONTROL_NOTES, REPLY_COPY, TEMPLATE_STEPS } from "./templates.js";

// names one source for remediation steps, rules/templates/remediation.yaml; the renderer reads it and keeps only the
// compact one-liners of its own.
describe("render/templates", () => {
  const file = loadTemplates();

  it("C1b's note names what to check, not only that the stream was quiet", () => {
    for (const name of [
      "IsLogging",
      "LatestDeliveryTime",
      "StopLogging",
      "UpdateTrail",
      "DeleteTrail",
      "PutEventSelectors",
    ]) {
      expect(CONTROL_NOTES.C1b).toContain(name);
    }
    expect(CONTROL_NOTES.C1b).toContain("25 h window");
  });

  it("renders every template's step verbatim from remediation.yaml", () => {
    for (const id of TemplateId.options) {
      expect(TEMPLATE_STEPS[id].step).toBe(file.templates[id]?.step);
      expect(TEMPLATE_STEPS[id].short.length).toBeGreaterThan(0);
      expect(TEMPLATE_STEPS[id].short.length).toBeLessThan(TEMPLATE_STEPS[id].step.length);
    }
  });

  // A template whose runbook ends in a delete may claim reversibility only of the step it asks for. Quarantine,
  // trust removal and deactivation are undone from the backup; deleting a role, a user or a key is not, and a
  // `next:` line that read "(reversible)" over the whole arc told a reader the removal could be put back.
  it("separates the reversible step from the delete wherever a template removes an identity", () => {
    for (const id of ["R-16", "R-17"] as const) {
      const t = file.templates[id];
      // The step itself stays reversible: the schema admits no other kind (rules/templates.ts).
      expect(t?.reversible, id).toBe(true);
      expect(TEMPLATE_STEPS[id].step, id).toMatch(/is not reversible/);
      expect(TEMPLATE_STEPS[id].step, id).toMatch(/second pull request/);
      expect(TEMPLATE_STEPS[id].short, id).toMatch(/the delete is not/);
      expect(TEMPLATE_STEPS[id].short, id).not.toMatch(/\(reversible\)$/);
    }
  });

  it("R-09 reads the binding with kubectl get, never a mutating verb, and R-04 is the digest literal", () => {
    expect(TEMPLATE_STEPS["R-09"].step).toMatch(/^kubectl get clusterrolebinding -o yaml \/ DescribeAccessEntry/);
    expect(TEMPLATE_STEPS["R-04"].step).toBe(
      "GetAccessKeyLastUsed per key (read-only) → unknown owner: deactivate (not delete), watch 14 d",
    );
    for (const id of TemplateId.options) {
      expect(TEMPLATE_STEPS[id].step).not.toMatch(/[<>@`]/);
      expect(TEMPLATE_STEPS[id].step).not.toMatch(/\bkubectl\s+(delete|apply|patch|edit)\b/);
    }
  });

  it("carries reply prose for every template: a label, plain English, a consequence and an agent prompt", () => {
    for (const id of TemplateId.options) {
      const copy = REPLY_COPY[id];
      expect(copy.label.length).toBeGreaterThan(10);
      // The label is a phrase the parent can name a finding with, not a sentence.
      expect(copy.label).not.toMatch(/\.$/);
      // Lower case except where a name starts it: the parent reads "2 critical — a policy allows everything".
      expect(copy.label).toMatch(/^(?:[a-z]|Warden\b|IAM\b)/);
      for (const s of [copy.what, copy.why, copy.agent]) {
        expect(s.length).toBeGreaterThan(60);
        expect(s).toMatch(/\.$/);
      }
    }
  });

  it("no reply prose carries markup, a mention or a mutating command", () => {
    const mutating = [
      /\baws\s+[a-z0-9-]+\s+(?:delete|put|update|create|attach|detach|modify|remove|revoke|terminate)/i,
      /\bkubectl\s+(?:delete|apply|patch|edit|exec|replace|scale|cp)\b/i,
      /\bterraform\s+(?:apply|destroy)\b/i,
      /\brm\s+-rf\b/i,
      /\bhelm\s+(?:install|upgrade|uninstall|delete)\b/i,
    ];
    for (const id of TemplateId.options) {
      const copy = REPLY_COPY[id];
      for (const s of [copy.label, copy.what, copy.why, copy.agent]) {
        expect(s).not.toMatch(/[<>@`*_~]/);
        expect(s).not.toMatch(/&(?!amp;|lt;|gt;)/);
        for (const re of mutating) expect(s).not.toMatch(re);
      }
      // Every prompt tells the agent what it must not do; a prompt that only says "fix it" is how a
      // read-only product starts writing to production.
      expect(copy.agent).toMatch(/\bDo not\b|\bdo not\b/);
    }
  });
});
