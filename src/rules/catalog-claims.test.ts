import { expect, it } from "vitest";
import { calibrateAll } from "../calibrate/severity.js";
import { ClassRow, classifyRow } from "../collectors/aws/eks-audit-queries.js";
import { withFindingHasher } from "../fieldpolicy/finding-value.js";
import { sha256Hex } from "../model/index.js";
import { keyedHasher } from "../normalise/__fixtures__/ctx.js";
import { copyFor } from "../render/templates.js";
import { recordedClaims } from "./__fixtures__/catalog-cases.js";
import { catalogClaims } from "./__fixtures__/catalog-claims.js";
import { claimMutations } from "./__fixtures__/catalog-mutations.js";
import { auditObservations } from "./__fixtures__/catalog-observations.js";
import { claimInputs } from "./__fixtures__/catalog-scenarios.js";
import { thresholdExamples } from "./__fixtures__/catalog-thresholds.js";
import { baseInput, plannedReceipts, receipt } from "./__fixtures__/estate.js";
import { knownExploitedPackage } from "./__fixtures__/V-047.js";
import { loadCatalog } from "./catalog.js";
import { buildRuleCtx, RuleCtxInput } from "./ctx.js";
import { runEngine } from "./engine.js";
import { loadRuleFixture, runFixture } from "./fixtures.js";
import { RULES } from "./index.js";
import { isMetaRule, type Rule } from "./types.js";

const rows = loadCatalog().rules;
const claims = rows.flatMap(catalogClaims);
const fields = new Map(claims.map(({ id, field }) => [id, field]));
const scenarios = { ...auditObservations, ...claimInputs };
function ruleFor(id: string) {
  const rule = RULES.find((r) => id.startsWith(`${r.id}.`));
  if (!rule) throw new Error(id);
  return rule;
}
function run(rule: Rule, input: RuleCtxInput) {
  const ctx = buildRuleCtx(RuleCtxInput.parse(input));
  const result = withFindingHasher(keyedHasher(), () => runEngine([rule], ctx, isMetaRule(rule) ? "meta" : "detect"));
  expect(result.errors).toEqual([]);
  expect(result.rejected).toEqual([]);
  return calibrateAll(result.findings, new Map(), ctx.run.packs).findings;
}

it.each(recordedClaims)("%s", (claim, name, check, grade, unobserved) => {
  const id = fields.get(claim);
  if (!id) throw new Error(`Uncovered or changed claim ${claim}`);
  const rule = ruleFor(id);
  const input = scenarios[name] ?? loadRuleFixture(`fixtures/rules/${rule.id}/pos/${name}.json`).input;
  const matches = run(rule, input).filter(
    (f) => String(f.facts[rule.checkFact ?? "check"] ?? f.facts.code ?? f.facts.check ?? "") === check,
  );
  expect(
    matches.some((f) => f.severity.assigned === grade && (f.state === "UNOBSERVED") === unobserved),
    name,
  ).toBe(true);
  if (id.startsWith(`${rule.id}.checks.`)) expect(id).toBe(`${rule.id}.checks.${check}`);
  if (id === "V-030.checks.WORKLOAD_OUTSIDE_GITOPS") {
    const scale = ClassRow.parse({
      "user.username": "operator",
      verb: "patch",
      "objectRef.apiGroup": "apps",
      "objectRef.resource": "deployments",
      "responseStatus.code": "200",
      "annotations.authorization.k8s.io/decision": "allow",
      n: "1",
      first: "2026-09-08 05:00:00",
      last: "2026-09-08 05:00:00",
    });
    expect(classifyRow(scale)).toContain("workload_write");
  }
  if (id === "V-047.checks.EXPLOITED_EXPOSED") {
    const uncertain = run(rule, knownExploitedPackage({ complete: false, reason: "graph_incomplete" })).find(
      (f) => f.facts.check === check,
    );
    if (!uncertain) throw new Error("Expected an exposure finding from the incomplete graph");
    expect(copyFor(uncertain).what).toContain("When the path could not be told");
    expect(
      run(rule, knownExploitedPackage({ complete: true, internet: [] })).some((f) => f.facts.check === check),
    ).toBe(false);
  }
  if (id === "V-011.what") {
    expect([...rule.needs].sort()).toEqual([
      "backup.vault",
      "ecr.repository",
      "kms.key",
      "lambda.function",
      "s3.bucket",
      "secretsmanager.secret",
      "sns.topic",
      "sqs.queue",
    ]);
  }
  if (id === "V-020.what") {
    expect(rule.needs).toEqual(["cognito.pool"]);
    const scope = rows.find((row) => row.id === rule.id)?.what ?? "";
    expect(scope).toContain("user pool");
    expect(scope).toContain("app clients");
    expect(scope).not.toContain("identity pools");
  }
  if (id === "V-020a.what") {
    expect(
      run(rule, {
        ...input,
        events: input.events?.map((e) => ({ ...e, event_source: "cognito-identity.amazonaws.com" })),
      }),
    ).toEqual([]);
  }
  if (id === "V-025.severity.low") {
    const org = (reason: "NoOrganization" | "ReadFailed") =>
      baseInput({
        receipts: [
          ...plannedReceipts().filter((r) => r.collector !== "orgs"),
          receipt("orgs", { status: "SKIPPED", reason }),
        ],
      });
    expect(run(rule, org("NoOrganization"))).toEqual([]);
    expect(run(rule, org("ReadFailed"))).toMatchObject([{ severity: { assigned: "low" } }]);
  }
  if (id === "V-044.what" || id === "V-044.checks.BAIT_PRESENT") {
    const present = run(rule, { ...input, events: [] });
    expect(present).toContainEqual(
      expect.objectContaining({ facts: expect.objectContaining({ code: "BAIT_PRESENT", writer_seen: false }) }),
    );
    for (const f of present) expect(f.facts.writer_h).toBeUndefined();
  }
  if (id === "V-049.checks.SEARCH_SOFTWARE_UPDATE") {
    if (!input.vulns?.updates) throw new Error("missing update");
    const updates = input.vulns.updates.map((u) =>
      u.check === check ? { ...u, automated_update_date: input.clock.now } : u,
    );
    expect(run(rule, { ...input, vulns: { ...input.vulns, updates } })).toContainEqual(
      expect.objectContaining({
        facts: expect.objectContaining({ check, update_scheduled: true }),
        severity: expect.objectContaining({ assigned: "low" }),
      }),
    );
  }
  if (
    (rule.id === "V-030" && id.includes(".checks.")) ||
    (rule.id === "V-029" &&
      /\.checks\.(RBAC_WRITE_BY_NON_DEPLOYER|AWSAUTH_WRITE|TOKEN_FOR_SYSTEM_SA|SELF_NAMESPACE_WRITE_BY_NON_DEPLOYER|DENIED_BURST|DELETE_BURST|SECRET_LIST_BY_NON_CONTROL_PLANE)$/.test(
        id,
      ))
  ) {
    for (const identity of rule.id === "V-030" || check === "DELETE_BURST"
      ? ["node", "control_plane"]
      : ["control_plane"]) {
      const evidence = input.evidence?.map((r) =>
        r.kind.startsWith("eksaudit.") ? { ...r, material: { ...r.material, identity } } : r,
      );
      expect(run(rule, { ...input, evidence }).some((f) => f.facts.code === check)).toBe(false);
    }
  }
  if (id.endsWith(".what")) {
    for (const path of [...rule.fixtures.positive, ...rule.fixtures.negative, ...rule.fixtures.empty]) {
      expect(runFixture(rule, loadRuleFixture(path)).failures, path).toEqual([]);
    }
  }
});

it.each(Object.entries(thresholdExamples))("%s", (claim, [unit, code, grade, build]) => {
  const id = fields.get(claim);
  if (!id) throw new Error(claim);
  const rule = ruleFor(id);
  const name = id.split(".").at(-1) as string;
  const value = rule.thresholds?.[name];
  if (value === undefined) throw new Error(id);
  const stated = rows.find((row) => row.id === rule.id)?.thresholds[name];
  expect(stated?.unit).toBe(unit);
  if (stated?.check !== undefined) expect(stated.check).toBe(code);
  const input = build(value);
  if (id === "V-020a.thresholds.signup_min") {
    const signups = input.events;
    if (signups === undefined) throw new Error("Expected recorded sign-up attempts");
    for (const error_code of ["UsernameExistsException", "LimitExceededException"]) {
      const events = signups.map((event, index) => (index === 0 ? { ...event, error_code } : event));
      const finding = run(rule, { ...input, events }).find((f) => f.facts.code === code);
      expect(finding?.facts).toMatchObject({ failed: 1, signups: value });
      if (!finding) throw new Error(code);
      expect(copyFor(finding).what).toContain("included refused calls");
    }
  }
  expect(run(rule, input)).toContainEqual(
    expect.objectContaining({
      facts: expect.objectContaining({ [rule.checkFact ?? "code"]: code }),
      severity: expect.objectContaining({ assigned: grade }),
    }),
  );
});

const actorClaims = [
  "V-020a.actors@9i3j3e5QKk89MoSN",
  "V-027.actors@Ah-MHZMzpthPoO5n",
  "V-032.actors@4_o7CHfvZE1PuMKc",
];
it.each(actorClaims)("%s", (id) => {
  const rule = ruleFor(id);
  for (const change of ["deployer", "service", "service-linked", "refused"]) {
    const seen = new Set<string>();
    for (const path of rule.fixtures.positive) {
      const input = loadRuleFixture(path).input;
      const events = input.events.map((e) => ({
        ...e,
        principal: {
          ...e.principal,
          ...(change === "deployer"
            ? { is_deployer: true }
            : change === "service"
              ? { type: "AWSService" as const }
              : change === "service-linked"
                ? { slr: true as const }
                : {}),
        },
        ...(change === "refused" ? { error_code: "AccessDenied" } : {}),
      }));
      for (const f of run(rule, { ...input, events })) {
        if (f.state !== "UNOBSERVED" && f.facts.code !== "EGRESS_VOLUME") seen.add(String(f.facts.code));
      }
    }
    if (rule.id === "V-020a") {
      if (change === "service-linked") continue;
      expect(seen.has("POOL_LISTED")).toBe(change !== "refused");
      expect(seen.has("SIGNUP_BURST")).toBe(true);
      expect(seen.has("ADMIN_CREATED")).toBe(false);
      expect(seen.has("POOL_CONFIG_CHANGED")).toBe(false);
    } else expect([...seen]).toEqual([]);
  }
});

it("registers an executable case for every published sentence", () => {
  const ids = [...recordedClaims.map(([id]) => id), ...Object.keys(thresholdExamples), ...actorClaims];
  expect(new Set(ids)).toEqual(new Set(claims.map((c) => c.id)));
});

it("holds each executable case to its reviewed public sentence", async () => {
  // Pin the exact wording without keeping a second copy of the public prose.
  const lines = claims.map(
    ({ field, text }) => `${field}  ${Buffer.from(sha256Hex(text), "hex").toString("base64url")}`,
  );
  await expect(`${lines.join("\n")}\n`).toMatchFileSnapshot("./__fixtures__/catalog-sentence-digests.txt");
});

it("indexes each sentence and list item independently of its position", () => {
  const row = rows[0];
  if (!row) throw new Error("Missing catalog entries");
  const ids = (what: string) =>
    catalogClaims({ ...row, what })
      .filter((c) => c.field.endsWith(".what"))
      .map((c) => c.id);
  const [first, second, third] = ids("Checks sign-ups. Checks clients.\nChecks settings.");
  expect(new Set([first, second, third]).size).toBe(3);
  expect(ids("Checks settings. CHECKS sign-ups. Checks clients.")).toEqual([third, first, second]);
  expect(ids("Checks sign-ups and recovery contacts.")).not.toContain(first);
});

it("rejects semantic edits to every sentence even with an updated prose snapshot", () => {
  const cases = new Set([...recordedClaims.map(([id]) => id), ...Object.keys(thresholdExamples), ...actorClaims]);
  const template = rows[0];
  if (!template) throw new Error("Missing catalog");
  let count = 0;
  for (const { field, text } of claims) {
    for (const drift of claimMutations(text)) {
      const ids = catalogClaims({
        ...template,
        what: drift,
        checks: {},
        severity: {},
        thresholds: {},
        actors: undefined,
      })
        .filter((c) => c.field.endsWith(".what"))
        .map((c) => `${field}@${c.id.split("@")[1]}`);
      expect(
        ids.every((id) => cases.has(id)),
        `${field} ${drift}`,
      ).toBe(false);
      count++;
    }
  }
  expect(count).toBeGreaterThan(claims.length);
});
