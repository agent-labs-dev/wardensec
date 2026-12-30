import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { chartValues, readChart, renderChart } from "../src/chart/render.js";
import { IDENTITY_ROWS, identityRowFor, WRITES_NOTHING } from "../src/footprint/identities.js";
import { STACK_ROWS, WORKLOAD_ROWS } from "../src/footprint/where.js";
import { parseTemplateStrict } from "../src/release/canon.js";
import { readsOnly } from "../src/release/derive/index.js";
import { ACCOUNT, P, REGION, verdict } from "./installer-session-fixture.js";

// One identity row per IAM role and Kubernetes ServiceAccount the release declares, held to the templates and the chart
// the way tools/footprint-why.test.ts holds every resource to a sentence, and to the capability goldens: a row says it
// writes nothing exactly when its role's golden actions are all reads. The stack and workload rows of Where it lives
// name exactly the identities their template or the chart declares.

type Doc = {
  Parameters?: Record<string, { Default?: unknown }>;
  Resources?: Record<string, { Type: string; Properties?: Record<string, unknown> }>;
};
const DIR = new URL("../infra/cloudformation/", import.meta.url);
const templates = readdirSync(DIR)
  .filter((f) => f.endsWith(".yaml"))
  .sort()
  .map((name) => ({ name, doc: parseTemplateStrict(readFileSync(new URL(name, DIR))) as Doc }));

/** A template's IAM role names, a Ref resolved to its parameter's default. */
function rolesOf(doc: Doc): string[] {
  const out: string[] = [];
  for (const r of Object.values(doc.Resources ?? {})) {
    if (r.Type !== "AWS::IAM::Role") continue;
    const n = r.Properties?.RoleName;
    if (typeof n === "string") out.push(n);
    else if (typeof n === "object" && n !== null && typeof (n as { Ref?: unknown }).Ref === "string") {
      const d = doc.Parameters?.[(n as { Ref: string }).Ref]?.Default;
      if (typeof d === "string") out.push(d);
    } else if (typeof n === "object" && n !== null && "Fn::If" in n && Array.isArray(n["Fn::If"])) {
      const [, first, second] = n["Fn::If"];
      if (typeof first !== "string" || typeof second !== "string") out.push("<unnamed role>");
      else out.push(first, second);
    } else out.push("<unnamed role>");
  }
  return [...new Set(out)].sort();
}

const chart = readChart(new URL("../charts/wardensec", import.meta.url).pathname);
const rendered = renderChart(chart, chartValues(chart)).objects as {
  kind: string;
  metadata: { name: string };
  spec?: Record<string, unknown>;
}[];
const serviceAccounts = rendered.filter((o) => o.kind === "ServiceAccount").map((o) => `k8s:${o.metadata.name}`);

const golden = (path: string) =>
  JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8")) as {
    read: { aws_roles: { role: string; actions?: string[] }[] };
    write: { who: string; where: string }[];
  };
const GOLDEN_ROLES = [
  ...golden("./__fixtures__/capabilities.golden.json").read.aws_roles,
  ...golden("./__fixtures__/capabilities.defend.golden.json").read.aws_roles,
];
// A decrypt reads a secret or an object Warden already may read; it changes nothing.
const writes = (action: string) => !readsOnly(action) && action !== "kms:Decrypt";

describe("identity rows", () => {
  it("gives every IAM role a template declares and every ServiceAccount the chart renders exactly one row", () => {
    const declared = [...new Set([...templates.flatMap((t) => rolesOf(t.doc)), ...serviceAccounts])].sort();
    expect(declared).not.toContain("<unnamed role>");
    for (const name of declared) {
      expect(
        IDENTITY_ROWS.filter((r) => r.names.includes(name)),
        name,
      ).toHaveLength(1);
    }
    // And no row speaks for an identity the release does not declare, except the roles a person names at install.
    for (const r of IDENTITY_ROWS.filter((x) => x.source === "release")) {
      for (const n of r.names) expect(declared, n).toContain(n);
    }
  });

  it("fails the build for a template role without a row", () => {
    expect(identityRowFor("Wardensec-Hub-ReadOnly")).not.toBeNull();
    expect(identityRowFor("Wardensec-Unlisted")).toBeNull();
  });

  it("reports the role's writes in AWS and through the declared Kubernetes group", () => {
    for (const g of GOLDEN_ROLES) {
      const r = identityRowFor(g.role);
      expect(r, g.role).not.toBeNull();
      if (g.actions === undefined) continue; // managed policies only: the golden holds no inline actions to judge
      expect(r?.write === WRITES_NOTHING, `${g.role}: ${g.actions.filter(writes).join(", ")}`).toBe(
        !g.actions.some(writes) &&
          !(
            g.role === "Wardensec-Defend-K8s" &&
            golden("./__fixtures__/capabilities.defend.golden.json").write.some(
              (grant) =>
                grant.who === "defend-k8s" &&
                grant.where === "each Defend cluster: the ClusterRole wardensec-defend, as the group wardensec-defend",
            )
          ),
      );
    }
  });

  it("names the StackSets administration role, an environment role trusted like Wardensec-Deploy, and its pages", () => {
    const r = identityRowFor("AWSCloudFormationStackSetAdministrationRole");
    expect(r?.source).toBe("estate");
    expect(r?.who).toContain("when Warden watches an organization; trusted like Wardensec-Deploy");
    expect(r?.write).toContain(
      "Whoever may drive Warden's self-managed StackSets, or change or assume this role, changes what runs as AWSCloudFormationStackSetExecutionRole in every member account; each such change by anyone but the install service and CloudFormation pages; every StackSet call AWS accepts in Warden's account pages, a customer's own StackSets there included",
    );
  });

  it("names the identities of red team 28: the validation probe, the analyst and operator roles, and the checks claims", () => {
    expect(identityRowFor("Wardensec-Validate")?.write).toBe(WRITES_NOTHING);
    expect(identityRowFor("Your analyst role")?.source).toBe("named_at_install");
    expect(identityRowFor("Wardensec-Checks")?.write).toBe("Its claim objects");
    expect(identityRowFor("Wardensec-Checks")?.never).toContain("Run a model");
  });

  it("says the installer reads its functions' whole configurations, environment included, while its policy lets it", () => {
    // ListVersionsByFunction answers each version's full configuration, its environment variables among them.
    const fn = `arn:${P}:lambda:${REGION}:${ACCOUNT}:function:wardensec-gate`;
    expect(verdict({ action: "lambda:ListVersionsByFunction", resource: fn })).toBe("allow");
    const row = identityRowFor("Wardensec-Installer");
    expect(row?.read).toContain("every version of the install service's four functions with its whole configuration");
    expect(row?.read).toContain("environment");
  });

  it("holds every row to plain words with no environment text", () => {
    for (const r of IDENTITY_ROWS) {
      for (const t of [r.who, r.read, r.write, r.never]) {
        expect(t.length, r.names[0]).toBeGreaterThan(0);
        expect(t, r.names[0]).not.toMatch(/[0-9]{12}|arn:/);
      }
    }
  });
});

describe("the Where it lives rows", () => {
  it("names, for each stack, exactly the roles its template declares", () => {
    const names = new Set(templates.map((t) => t.name));
    for (const s of STACK_ROWS) {
      expect(names.has(s.template), s.template).toBe(true);
      const t = templates.find((x) => x.name === s.template);
      expect([...s.runs_as].sort(), s.template).toEqual(rolesOf(t?.doc ?? {}));
      for (const r of s.runs_as) expect(identityRowFor(r), r).not.toBeNull();
    }
    // Every template that declares a role has a stack row.
    for (const t of templates) {
      if (rolesOf(t.doc).length > 0)
        expect(
          STACK_ROWS.map((s) => s.template),
          t.name,
        ).toContain(t.name);
    }
  });

  it("names each workload the chart renders, with the ServiceAccount it runs as", () => {
    const workloads = rendered
      .filter((o) => o.kind === "Deployment" || o.kind === "CronJob")
      .map((o) => {
        type Pod = { serviceAccountName?: string };
        const spec = o.spec as {
          template?: { spec?: Pod };
          jobTemplate?: { spec?: { template?: { spec?: Pod } } };
        };
        const pod: Pod =
          (o.kind === "Deployment" ? spec?.template?.spec : spec?.jobTemplate?.spec?.template?.spec) ?? {};
        return `${o.kind} ${o.metadata.name} ${pod.serviceAccountName ?? ""}`;
      })
      .sort();
    expect(WORKLOAD_ROWS.map((w) => `${w.kind} ${w.name} ${w.service_account}`).sort()).toEqual(workloads);
    for (const w of WORKLOAD_ROWS) expect(identityRowFor(`k8s:${w.service_account}`), w.name).not.toBeNull();
  });
});
