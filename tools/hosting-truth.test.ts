import { join } from "node:path";
import { expect, it } from "vitest";
import { EKS_ONLY_SENTENCES, EKS_OPERATOR_STEPS } from "../src/console/__fixtures__/eks-only-sentences.js";
import { consoleHarness, VIEWER } from "../src/console/__fixtures__/signing.js";
import { SignOutcomes } from "../src/console/authority/decide.js";
import { K1, Ledger, newKey, run } from "../src/console/pages/__fixtures__/authority.js";
import { baselineFacts } from "../src/posture/__fixtures__/posture.js";
import { alarmTable } from "./alarms.js";
import { buildRunbooks, ROOT } from "./build-runbooks.js";
import { type CfnObject, conditionReads, evaluateConditions, normalise } from "./cfn.js";
import { loadTemplate, TEMPLATES } from "./policy-docs.js";

function deploymentConditions(template: CfnObject, hosting: "ecs" | "eks") {
  const refs = { Hosting: hosting, ClusterAuditLogGroup: hosting === "ecs" ? "" : "eks-audit" };
  const definitions = template.Conditions as CfnObject | undefined;
  const conditions = Object.fromEntries(
    Object.entries(definitions ?? {}).filter(([name]) => {
      const reads = conditionReads(template, name);
      return !reads.readsMapping && [...reads.refs].every((key) => Object.hasOwn(refs, key));
    }),
  );
  return evaluateConditions({ ...template, Conditions: conditions }, { refs, getAtts: {} });
}

it("no alarm available on ECS sends the operator to EKS", () => {
  const leaks = [];
  const scopes = new Map(TEMPLATES.map((t) => [t.name, deploymentConditions(loadTemplate(t), "ecs")]));
  let checked = 0;
  for (const alarm of alarmTable()) {
    const map = TEMPLATES.find((template) => template.name === alarm.template)?.map;
    if (map === undefined) throw new Error(`No render map for ${alarm.template}`);
    const hostingConditions = scopes.get(alarm.template);
    if (alarm.condition !== undefined && hostingConditions?.[alarm.condition] === false) continue;
    const conditions = { ...map.conditions, ...hostingConditions };
    const value = alarm.properties.AlarmDescription;
    if (value === undefined) continue;
    const description = normalise(value, {
      ...map,
      conditions,
      refs: { ...map.refs, ConsoleHostname: "console.example.test", SigningHostname: "sign.example.test" },
    });
    expect(typeof description, alarm.id).toBe("string");
    if (EKS_OPERATOR_STEPS.test(String(description)) || /\bDeployment\b/.test(String(description))) {
      leaks.push(alarm.id);
    }
    if (alarm.name === "wardensec-lane-stalled") {
      expect(description).toContain("/wardensec/ecs/lane");
      expect(description).toContain("memory-limit restarts");
    }
    checked++;
    if (
      /^(?:hub:(?:Lane(?:Priority)?Stalled|(?:Log)?Deadman)|edge:Console(?:NoHealthy|Unhealthy)Targets)Alarm$/.test(
        `${alarm.template}:${alarm.id}`,
      )
    ) {
      expect(String(description), alarm.id).toMatch(/First read: (?:aws ecs |CloudWatch Logs |in the AWS console)/);
    }
  }
  expect(leaks).toEqual([]);
  expect(checked).toBeGreaterThan(40);
});

it("every runbook route is safe to open on ECS", async () => {
  const h = await consoleHarness();
  h.deps.config = { ...h.deps.config, hosting: "ecs" };
  const book = buildRunbooks(join(ROOT, "runbooks"));
  h.deps.runbooks = () => ({ ...book, pages: [...book.pages] });
  const leaks = [];
  const available = new Set<string>();
  const links: [string, string][] = [];
  for (const { id } of book.pages) {
    const response = await h.get(VIEWER, `/runbooks/${id}`);
    if (response.status === 404) continue;
    expect(response.status, id).toBe(200);
    const article = /<article class="runbook">([\s\S]*?)<\/article>/.exec(response.body)?.[1];
    expect(article, id).toBeDefined();
    available.add(id);
    for (const match of (article ?? "").matchAll(/href="\/runbooks\/([a-z0-9-]+)"/gi)) {
      links.push([id, match[1] ?? ""]);
    }
    // EKS Pod Identity is an AWS API, so a page may name it on either hosting. A bare "pod" is still a cluster step.
    const match = EKS_OPERATOR_STEPS.exec((article ?? "").replace(/\bpod[ -]identity\b/gi, ""));
    if (match !== null) leaks.push(`${id}: ${match[0]}`);
    expect(article, id).not.toMatch(/\.md\b|\$(?:ACCT|INSTALL_ID)\b/);
  }
  expect(leaks).toEqual([]);
  expect(available.size).toBeGreaterThan(40);
  for (const [id, linked] of links) expect(available.has(linked), `${id} links to ${linked}`).toBe(true);

  for (const id of ["R-02", "R-obs-export"]) {
    expect(available.has(id), id).toBe(true);
  }
  for (const id of ["R-cluster-audit", "R-move-instance"]) {
    expect(available.has(id), id).toBe(false);
  }
  const eksAccess = await h.get(VIEWER, "/runbooks/R-09");
  expect(eksAccess.body).toContain("aws eks list-associated-access-policies");
  const lane = await h.get(VIEWER, "/runbooks/R-14");
  expect(lane.body).toContain("/wardensec/ecs/lane");
  expect(lane.body).toContain("aws ecs describe-services");
  const console = await h.get(VIEWER, "/runbooks/R-console-edge");
  expect(console.body).toContain("/wardensec/ecs/console");
  const { hosting: _hosting, ...eksConfig } = h.deps.config;
  h.deps.config = eksConfig;
  for (const [id, command] of [
    ["R-09", "kubectl get clusterrolebinding"],
    ["R-01", "chronyc tracking"],
    ["R-14", "kubectl -n wardensec get deploy"],
  ]) {
    expect((await h.get(VIEWER, `/runbooks/${id}`)).body).toContain(command);
  }
});

it("ECS console keeps its own install and recovery instructions", async () => {
  const h = await consoleHarness();
  h.deps.config = { ...h.deps.config, hosting: "ecs" };
  const ledger = new Ledger();
  ledger.genesis([newKey(K1)]);
  h.clock.now = new Date(ledger.t);
  h.deps.authority = {
    fold: () => Promise.resolve(run(ledger)),
    invoke: () => Promise.reject(new Error("unused")),
    keeperOf: () => null,
    outcomes: new SignOutcomes(),
  };
  h.deps.assurance = () => Promise.resolve(baselineFacts({ hosting: "ecs" }));

  for (const path of [
    "/install",
    "/install/pieces",
    "/install/reference/parameters",
    "/settings",
    "/runs",
    "/recover",
    "/rules",
    "/assurance",
  ]) {
    const response = await h.get(VIEWER, path);
    expect(response.status, path).toBe(200);
    for (const sentence of EKS_ONLY_SENTENCES) expect(response.body, path).not.toContain(sentence);
    expect(response.body, path).not.toMatch(
      /\b(?:kubectl|selfheal|chronyc|ask the cluster administrator|validatingadmissionpolicy)\b/i,
    );
  }
});
