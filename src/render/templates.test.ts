import { describe, expect, it } from "vitest";
import { type Facts, TemplateId } from "../model/finding.js";
import { RULES } from "../rules/index.js";
import { loadTemplates } from "../rules/templates.js";
import { CONTROL_NOTES, copyFor, REPLY_COPY, TEMPLATE_STEPS } from "./templates.js";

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

describe("a reason that several checks share", () => {
  const why = (rule_id: string, title: string, facts?: Facts) => {
    const remediation_template = RULES.find((r) => r.id === rule_id)?.remediation;
    if (remediation_template === undefined) throw new Error(`no rule ${rule_id}`);
    return copyFor({ rule_id, title, remediation_template, ...(facts === undefined ? {} : { facts }) }).why;
  };

  it("stands only on the checks it is true for; any other check says its own sentence and gives no reason", () => {
    // A new role is not an administrator, and a database is not a snapshot.
    expect(why("V-003", "IAM role created")).toBe("A new IAM role was created.");
    expect(why("V-003", "Default policy version changed on an attached policy")).toBe(
      "The default version of an attached policy was changed.",
    );
    expect(why("V-008", "RDS database publicly accessible")).toBe(
      "A database accepts connections from outside the private network.",
    );
    expect(why("V-022", "Console user with a password and no MFA")).toBe(
      "An IAM user has a console password and no second factor.",
    );
    expect(why("V-002", "AWS Config has no customer-managed recorder")).toBe(
      "No customer-managed recorder is configured in this Region.",
    );
    expect(why("V-012", "ClusterRole grants pods/exec")).toBe(
      "A cluster role can open a shell inside any running container.",
    );
    expect(why("V-051", "EKS node has a public address")).toBe("A node group instance has a public address.");
    expect(why("V-051", "No active external-access analyzer was listed")).toBe(
      "No active external-access analyzer in this Region.",
    );
    // A Deny or a boundary may narrow this grant, and the shared reason is about one that nothing narrows.
    expect(why("V-010", "kms:* allowed on Resource *")).toBe(
      "Anyone who takes over this principal can use whatever a Deny or a boundary leaves of the grant, on keys the principal may not need.",
    );
    // These are what the reasons are about.
    for (const [rule, title, runbook] of [
      ["V-008", "EBS snapshot shared publicly", "R-06"],
      ["V-009", "Role trust to an account outside the organization", "R-07"],
      ["V-010", "Standing admin: Allow on any action and any resource without a restricting condition", "R-08"],
      ["V-012", "EKS access entry grants cluster-admin", "R-09"],
      ["V-022", "Root account holds an access key", "R-10"],
      ["V-002", "CloudTrail trail not logging", "R-03"],
    ] as const)
      expect(why(rule, title), title).toBe(REPLY_COPY[runbook].why);
  });

  it("speaks of the old metadata service only when a server of the set still accepts it", () => {
    const set = "Weak-IMDS instance set";
    expect(why("V-013a", set, { imdsv1_instances: 3 })).toContain("IMDSv1");
    expect(why("V-013a", set, { imdsv1_instances: 0 })).toBe(
      "A group of machines in this region still has weak metadata settings.",
    );
  });

  it("never speaks of a thing the check is not about", () => {
    const about: readonly (readonly [reason: RegExp, check: RegExp])[] = [
      [/root user/i, /root/i],
      [/admin grant/i, /admin/i],
      [/cluster-admin/i, /admin|system:masters|every kind of object|wildcard/i],
      [/\bsnapshot\b/i, /snapshot|image|back-?up/i],
      [/those logs/i, /trail|log/i],
      [/aws baselines/i, /baseline/i],
    ];
    const wrong: string[] = [];
    for (const rule of RULES)
      for (const title of new Set([rule.title, ...(rule.titles ?? [])])) {
        const copy = copyFor({ rule_id: rule.id, title, remediation_template: rule.remediation });
        // A reason that a check gives itself is the check's own business.
        if (!Object.values(REPLY_COPY).some((shared) => shared.why === copy.why)) continue;
        for (const [reason, check] of about)
          if (reason.test(copy.why) && !check.test(`${title} ${copy.label}`)) wrong.push(`${rule.id}: ${title}`);
      }
    expect(wrong).toEqual([]);
  });
});
