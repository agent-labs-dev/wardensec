import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { parseTemplateStrict } from "../src/release/canon.js";
import { A02_DERIVED } from "../src/setup/go-commits.js";

// What the provider templates say about themselves to someone reading them in the AWS console: a label never claims a
// narrower scope than the rule or resource enforces.

type Res = { Type: string; Condition?: string; Properties?: Record<string, unknown> };
type Doc = { Resources?: Record<string, Res>; Parameters?: Record<string, { Default?: unknown }> };
const DIR = new URL("../infra/cloudformation/", import.meta.url);
const templates = readdirSync(DIR)
  .filter((f) => f.endsWith(".yaml"))
  .sort()
  .map((name) => ({ name, doc: parseTemplateStrict(readFileSync(new URL(name, DIR))) as Doc }));
const template = (name: string): Doc => {
  const t = templates.find((x) => x.name === `wardensec-${name}.yaml`);
  if (t === undefined) throw new Error(name);
  return t.doc;
};

describe("security group labels", () => {
  it("says the checks security group can reach any IPv4 address over HTTPS", () => {
    const group = template("hub").Resources?.ChecksSecurityGroup;
    const rules = (group?.Properties?.SecurityGroupEgress ?? []) as Record<string, unknown>[];
    const rule = rules.find((candidate) => candidate.CidrIp === "0.0.0.0/0");
    expect(rule).toMatchObject({ IpProtocol: "tcp", FromPort: 443, ToPort: 443 });
    expect(String(rule?.Description)).toMatch(/^HTTPS to any IPv4 address/);
  });
});

describe("the install service's own resources", () => {
  it("states the stale deploy window by the lease's age, paged by a 15-minute period on this install's metric", () => {
    const p = template("gate").Resources?.GateDeployWindowStaleAlarm?.Properties ?? {};
    expect(p.AlarmDescription).toContain("an idle window more than an hour old");
    // The hour is the lease's age; how soon a page follows is the period, and the description claims no latency.
    expect(String(p.AlarmDescription)).not.toMatch(/within (an|one) hour|hourly|every hour/i);
    expect(p.Dimensions).toEqual([{ Name: "InstallId", Value: { Ref: "InstallId" } }]);
    expect(p).toMatchObject({ MetricName: "DeployWindowStale", Period: 900, EvaluationPeriods: 1, Threshold: 1 });
  });

  it("keeps images and charts in the release's two repositories, with no registry cache of the install service's", () => {
    const types = (name: string) => Object.values(template(name).Resources ?? {}).map((r) => r.Type);
    expect(types("gate").filter((t) => t.startsWith("AWS::ECR::"))).toEqual([]);
    const repositories = Object.values(template("release").Resources ?? {}).filter(
      (r) => r.Type === "AWS::ECR::Repository",
    );
    expect(repositories.map((r) => r.Properties?.RepositoryName)).toEqual([
      // biome-ignore lint/suspicious/noTemplateCurlyInString: a CloudFormation Sub, not JavaScript
      { "Fn::Sub": "wardensec/${InstallId}/wardensec" },
      // biome-ignore lint/suspicious/noTemplateCurlyInString: a CloudFormation Sub, not JavaScript
      { "Fn::Sub": "wardensec/${InstallId}/charts/wardensec" },
    ]);
    expect(types("release")).not.toContain("AWS::ECR::PullThroughCacheRule");
  });
});

describe("the security model's keys and deploy boundary", () => {
  const doc = readFileSync(new URL("../docs/security-model.md", import.meta.url), "utf8");
  const rowOf = (label: string): string => doc.split("\n").find((l) => l.startsWith(`| ${label}`)) ?? "";

  it("has one row per customer-managed key, separating account administration from the use it grants by name", () => {
    const keys = templates.flatMap(({ name, doc: d }) =>
      Object.entries(d.Resources ?? {})
        .filter(([, r]) => r.Type === "AWS::KMS::Key")
        .map(([id, r]) => ({ at: `${name} ${id}`, id, policy: JSON.stringify(r.Properties?.KeyPolicy) })),
    );
    const label: Record<string, string> = {
      SecretsKey: "Secrets",
      LedgerKey: "Ledger",
      LogsKey: "Operational logs",
      SbomKey: "SBOM export",
      ConfirmKey: "Defend confirmation",
    };
    expect(keys.map((k) => k.id).sort()).toEqual(Object.keys(label).sort());
    const services: Record<string, string> = { logs: "CloudWatch Logs", inspector2: "Inspector" };
    for (const k of keys) {
      const row = rowOf(label[k.id] ?? k.id);
      expect(row, k.at).not.toBe("");
      // The account is the administrator of every key; only the confirmation key keeps the MAC calls from it.
      expect(row, k.at).toContain(
        k.policy.includes('"NotAction":["kms:GenerateMac","kms:VerifyMac"]')
          ? "Every key action except computing or verifying a MAC"
          : "| Every key action |",
      );
      for (const [, svc] of k.policy.matchAll(/"Service":(?:\{"Fn::Sub":)?"([a-z0-9]+)\./g))
        expect(row, `${k.at} ${svc}`).toContain(services[svc ?? ""] ?? `(${svc})`);
      for (const [, via] of k.policy.matchAll(/"kms:ViaService":(?:\{"Fn::Sub":)?"([a-z0-9]+)\./g))
        expect(row, `${k.at} via ${via}`).toContain(
          via === "secretsmanager" ? "through Secrets Manager" : "through S3",
        );
      for (const [, role] of k.policy.matchAll(/:role\/((?:Wardensec|wardensec)-[A-Za-z-]+)"/g))
        expect(row, `${k.at} ${role}`).toContain(`\`${role}\``);
    }
  });

  it("calls the deploy boundary a ceiling over the generated policies, with Defend grants split into separate documents", () => {
    const boundary = template("base").Resources?.DeployBoundary?.Properties?.PolicyDocument as {
      Statement: { Effect: string; Action: unknown; Resource: unknown }[];
    };
    expect(boundary.Statement[0]).toMatchObject({ Effect: "Allow", Action: "*", Resource: "*" });
    expect(doc).toContain("`Wardensec-Boundary-Deploy` allows every action on every resource and then denies named");
    expect(doc).toContain("It is a ceiling with those holes\ncut, not a list of what the role may do.");
    expect(doc).toContain("Defend's deploy grants live in separate `Wardensec-Deploy-Defend-<n>` documents");
    expect(doc).toContain("attached only while Defend is on.");
  });
});

describe("the flow-log grants at install", () => {
  it("need both the enabled sensor and a bucket", () => {
    for (const name of ["hub", "boundaries"]) {
      const d = template(name) as Doc & { Conditions?: Record<string, unknown> };
      expect(d.Parameters?.FlowLogsSensor?.Default, name).toBe("on");
      expect(d.Parameters?.FlowLogBucket?.Default ?? "", name).toBe("");
      // With no bucket there is no grant, even when the sensor is enabled.
      expect(JSON.stringify(d.Conditions?.HasFlowLogBucket), name).toContain('{"Ref":"FlowLogsSensor"},"on"');
    }
    const rule = A02_DERIVED.find((r) => r.name === "wardensec-boundaries FlowLogsSensor")?.rule;
    expect(rule).toBe("on unless supplied in the approved values");
  });
});

describe("the deploy role's Route 53 writes", () => {
  it("change records only in the approved zone, and create a zone only through Cloud Map, on both hostings", () => {
    for (const name of ["base-deploy", "base-deploy-ecs"]) {
      const writes: string[] = [];
      for (const r of Object.values(template(name).Resources ?? {})) {
        if (r.Type !== "AWS::IAM::ManagedPolicy") continue;
        const doc = r.Properties?.PolicyDocument as { Statement: Record<string, unknown>[] };
        for (const raw of doc.Statement) {
          const branch = raw["Fn::If"] as unknown[] | undefined;
          const s = (branch === undefined ? raw : branch[1]) as Record<string, unknown>;
          const actions = [s.Action].flat().map(String);
          for (const a of actions.filter((x) => x.startsWith("route53:") && !/^route53:(Get|List)/.test(x)))
            writes.push(`${a} ${JSON.stringify(s.Resource)} ${JSON.stringify(s.Condition ?? null)}`);
        }
      }
      // biome-ignore lint/suspicious/noTemplateCurlyInString: a CloudFormation Sub, not JavaScript
      const zone = JSON.stringify({ "Fn::Sub": "arn:aws:route53:::hostedzone/${ApprovedPublicZoneId}" });
      const records = writes.filter((w) => w.startsWith(`route53:ChangeResourceRecordSets ${zone} `));
      expect(records, name).toHaveLength(2);
      const zones = writes.filter((w) => w.startsWith("route53:CreateHostedZone "));
      expect(zones, name).toEqual(
        name === "base-deploy-ecs"
          ? [
              'route53:CreateHostedZone "*" {"ForAnyValue:StringEquals":{"aws:CalledVia":"servicediscovery.amazonaws.com"},"StringEquals":{"aws:RequestedRegion":"us-east-1"}}',
            ]
          : [],
      );
      // Nothing else: no zone deletion, tagging, comment, DNSSEC or query-logging call on any zone.
      expect(writes.length, `${name}: ${writes.join("\n")}`).toBe(records.length + zones.length);
    }
  });
});
