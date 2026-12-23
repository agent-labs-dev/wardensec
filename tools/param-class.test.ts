import { existsSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { MAX_AGENT_MODEL_ARNS } from "../src/gate/derived/agent-models.js";
import { networkInputs } from "../src/install/approved-network.js";
import { KEEPER_CHOICE_PARAMS as SOURCE_PARAMS, TEMPLATE_PARAM_SOURCES } from "../src/install/values.js";
import { parseTemplateStrict } from "../src/release/canon.js";
import { isTemplate, RELEASE_FILES_V2 } from "../src/release/files.js";
import {
  CLASSES,
  carriedOnUpdate,
  classify,
  EFFECTS,
  FOLLOWS,
  KEEPER_CHOICE_PARAMS,
  NEVER_REPLACE,
  ParamClassError,
  paramsJson,
  TIME_BOXED,
  WIDENING,
} from "./param-class.js";

import { pinMemberDefendTemplate, releaseFoundationTemplate } from "./release/tree.js";

// Every parameter of every released
// template has a class, an effect and a `because`; the fixed widening list is never `derived`; `params.json` is
// generated from the one table and agrees with the keeper choices.

const templates = [
  ...RELEASE_FILES_V2.filter(isTemplate)
    .filter((f) => existsSync(new URL(`../infra/cloudformation/${f}`, import.meta.url)))
    .map((name) => ({ name, bytes: readFileSync(new URL(`../infra/cloudformation/${name}`, import.meta.url)) })),
  releaseFoundationTemplate(new URL("../", import.meta.url).pathname),
];

const paramsOf = (bytes: Buffer) =>
  Object.keys(((parseTemplateStrict(bytes) as Record<string, unknown>).Parameters ?? {}) as object);

type Doc = {
  v: number;
  widening: string[];
  time_boxed: string[];
  never_replace: Record<string, string[]>;
  templates: Record<string, Record<string, { class: string; effect: string; because: string; public: boolean }>>;
};
const doc = () => JSON.parse(paramsJson(templates).toString("utf8")) as Doc;

describe("params.json", () => {
  it("classes every parameter of every released template, with an effect and a because", () => {
    const d = doc();
    for (const t of templates) {
      const want = paramsOf(t.bytes).sort();
      expect(Object.keys(d.templates[t.name] ?? {})).toEqual(want);
      for (const [p, c] of Object.entries(d.templates[t.name] ?? {})) {
        expect(["derived", "keeper"], `${t.name} ${p}`).toContain(c.class);
        expect(EFFECTS as readonly string[], `${t.name} ${p}`).toContain(c.effect);
        expect(c.because, `${t.name} ${p}`).toMatch(/^[A-Z`].{15,}\.$/);
        expect(typeof c.public).toBe("boolean");
      }
    }
  });

  it("never classes the fixed widening list as derived, and gives it the widening effect", () => {
    expect(WIDENING).toEqual(
      expect.arrayContaining([
        "InstallerPrincipals",
        "GitopsServiceAccount",
        "BreakglassPrincipals",
        "GateBootstrap",
        "NatEgressCidrs",
        "ClusterAuditLogGroup",
        "AlertEmail",
        "NoticeEmail",
      ]),
    );
    for (const p of WIDENING) {
      expect(classify(p)?.class, p).toBe("keeper");
      expect(classify(p)?.effect, p).toBe("widens");
    }
    for (const params of Object.values(doc().templates)) {
      for (const [p, c] of Object.entries(params)) if (WIDENING.includes(p)) expect(c.class).toBe("keeper");
    }
    expect(doc().widening).toEqual([...WIDENING].sort());
    expect(TIME_BOXED).toEqual(["BreakglassPrincipals", "GateBootstrap"]);
  });

  // params.json covers both Defend stacks' templates, and the cluster stack's FootprintSize is a public keeper choice
  // that changes capacity, never power: neutral both ways.
  it("covers the Defend templates and classes FootprintSize as a public, neutral keeper parameter", () => {
    const d = doc();
    for (const f of ["wardensec-defend.yaml", "wardensec-defend-cluster.yaml"])
      expect(Object.keys(d.templates[f] ?? {}).length, f).toBeGreaterThan(0);
    expect(d.templates["wardensec-cluster.yaml"]?.FootprintSize).toMatchObject({
      class: "keeper",
      effect: "neutral",
      public: true,
    });
    expect(KEEPER_CHOICE_PARAMS).toMatchObject({ footprintSize: "FootprintSize" });
  });

  it("classes every keeper choice as keeper", () => {
    for (const p of Object.values(KEEPER_CHOICE_PARAMS)) expect(classify(p)?.class, p).toBe("keeper");
  });

  // params.json agrees with the value sources (src/install/values.ts): class keeper iff source keeper.
  it("holds every class to the parameter's value source", () => {
    for (const [file, params] of Object.entries(doc().templates)) {
      for (const [p, c] of Object.entries(params)) {
        const s = TEMPLATE_PARAM_SOURCES[p];
        expect(s, p).toBeDefined();
        const transition = file === "wardensec-gate.yaml" && ["GateZipSha256", "GateZipVersion"].includes(p);
        const keeperOverride = s?.from === "derived" && s.inputs.some((i) => i.startsWith("keeper?:"));
        expect(c.class === "keeper", p).toBe(transition || s?.from === "keeper" || keeperOverride);
        if (transition) expect(c).toMatchObject({ effect: "widens", public: true });
      }
    }
    for (const [choice, p] of Object.entries(KEEPER_CHOICE_PARAMS))
      expect(SOURCE_PARAMS[choice as keyof typeof SOURCE_PARAMS], choice).toBe(p);
  });

  // The hub's two invoke lists come from one signed choice: both derived, both read by the gate, never a keeper's own
  // value, and the routed list admits only foundation-model ARNs, within the cap both lists share.
  it("classes AgentRoutedModelArns as AgentModelArns is, foundation models only, within the shared cap", () => {
    const hub = doc().templates["wardensec-hub.yaml"] ?? {};
    for (const p of ["AgentModelArns", "AgentRoutedModelArns"]) {
      expect(hub[p]?.class, p).toBe("derived");
      expect(hub[p]?.effect, p).toBe(hub.AgentModelArns?.effect);
    }
    const source = TEMPLATE_PARAM_SOURCES.AgentRoutedModelArns;
    expect(source).toMatchObject({ from: "estate", read: "authority.agentRoutedModelArns" });
    expect(TEMPLATE_PARAM_SOURCES.AgentModelArns).toMatchObject({ from: "estate", read: "authority.agentModelArns" });
    const schema = (source as { schema: { safeParse(v: unknown): { success: boolean } } }).schema;
    const fm = (i: number, region = "eu-central-1") => `arn:aws:bedrock:${region}::foundation-model/anthropic.m${i}`;
    expect(schema.safeParse([]).success).toBe(true);
    expect(schema.safeParse([fm(0), fm(1, "eu-west-1"), fm(2, "")]).success).toBe(true);
    expect(schema.safeParse(Array.from({ length: MAX_AGENT_MODEL_ARNS }, (_, i) => fm(i))).success).toBe(true);
    expect(schema.safeParse(Array.from({ length: MAX_AGENT_MODEL_ARNS + 1 }, (_, i) => fm(i))).success).toBe(false);
    for (const bad of [
      "arn:aws:bedrock:eu-central-1:111122223333:inference-profile/eu.anthropic.m1",
      "arn:aws:bedrock:eu-central-1:111122223333:application-inference-profile/x",
      "arn:aws:bedrock:eu-central-1::foundation-model/*",
      "",
    ])
      expect(schema.safeParse([bad]).success, bad).toBe(false);
  });

  it("classes the observability parameters", () => {
    for (const p of [
      "NoticeEmail",
      "observability.endpoint",
      "observability.scrapers",
      "observability.otlp.endpoint",
      "observability.otlp.headers",
      "ExportEventBridge",
      "ExportSecurityHub",
      "SpoolTailDays",
      "SpoolOutboxDays",
      "SpoolExportDays",
      "CreateDashboard",
    ]) {
      expect(classify(p)?.class, p).toBe("keeper");
    }
    expect(classify("CoverageEvaluationPeriods")?.class).toBe("derived");
    expect(classify("observability")).toBeNull();
    expect(classify("observability.other")).toBeNull();
  });

  it("carries on update what an approver chose and the derived ones setup also keeps, never a one-shot", () => {
    for (const p of [
      "SessionHours",
      "EdgeEnabled",
      "PasskeySignIn",
      "ControllerDenyWaiver",
      "SpoolTailDays",
      "DnsAlarmsPage",
      "FirstOperatorDisplayName",
    ])
      expect(carriedOnUpdate(p), p).toBe(true);
    for (const p of ["SigningHostnameChange", "DeadmanEvaluationPeriods", "CoverageEvaluationPeriods", "ManagedBy"])
      expect(carriedOnUpdate(p), p).toBe(false);
    expect(classify("DnsAlarmsPage")?.class).toBe("keeper");
    expect(classify("DnsAlarmsPage")?.effect).toBe("quiets");
  });

  it("names never-replace resources that the templates declare", () => {
    const d = doc();
    expect(d.never_replace).toEqual(NEVER_REPLACE);
    for (const [name, ids] of Object.entries(NEVER_REPLACE)) {
      const t = templates.find((x) => x.name === name);
      expect(t, name).toBeDefined();
      const res = (parseTemplateStrict(t?.bytes as Buffer) as { Resources: Record<string, unknown> }).Resources;
      for (const id of ids) expect(Object.keys(res), `${name} ${id}`).toContain(id);
    }
  });

  it("carries no class the templates do not use, except the declared-ahead ones", () => {
    const used = new Set(
      templates.flatMap((t) =>
        paramsOf(t.name === "wardensec-member-defend.yaml" ? pinMemberDefendTemplate(t.bytes) : t.bytes),
      ),
    );
    for (const name of Object.keys(CLASSES)) {
      if (used.has(name)) continue;
      expect(CLASSES[name]?.ahead, name).toBe(true);
    }
  });

  // wardensec-ecs.yaml is a release file: every parameter only it uses is the install service's to set, so none may be a
  // keeper's, and none is declared ahead any longer. The classes cover exactly what the template declares.
  it("classes every parameter of the ECS template, the ones only it uses as derived and released", () => {
    expect(RELEASE_FILES_V2 as readonly string[]).toContain("wardensec-ecs.yaml");
    const ecs = templates.find((t) => t.name === "wardensec-ecs.yaml");
    expect(ecs).toBeDefined();
    const bytes = ecs?.bytes as Buffer;
    const declared = paramsOf(bytes).sort();
    expect(Object.keys(doc().templates["wardensec-ecs.yaml"] ?? {})).toEqual(declared);
    const onlyEcs = declared.filter(
      (p) => !templates.some((t) => t.name !== ecs?.name && paramsOf(t.bytes).includes(p)),
    );
    expect(onlyEcs.length).toBeGreaterThan(10);
    for (const p of onlyEcs) {
      expect(classify(p)?.class, p).toBe("derived");
      expect(classify(p)?.ahead, p).toBeUndefined();
    }
  });

  it("refuses a template parameter with no class, naming it", () => {
    const bytes = Buffer.from(
      'AWSTemplateFormatVersion: "2010-09-09"\nParameters:\n  Mystery:\n    Type: String\nResources:\n  Q:\n    Type: AWS::SQS::Queue\n',
    );
    expect(() => paramsJson([{ name: "wardensec-hub.yaml", bytes }])).toThrow(ParamClassError);
    expect(() => paramsJson([{ name: "wardensec-hub.yaml", bytes }])).toThrow(/Mystery/);
  });

  // wardensec-base-deploy takes nothing of its own: A02 gives it the base's live values, and no keeper signs it apart.
  it("classes the deploy role's policies' parameters exactly as the base's, which they follow", () => {
    expect(FOLLOWS).toEqual({
      "wardensec-base-deploy.yaml": "wardensec-base.yaml",
      "wardensec-base-deploy-ecs.yaml": "wardensec-base.yaml",
    });
    const d = doc();
    const deploy = d.templates["wardensec-base-deploy.yaml"] ?? {};
    const base = d.templates["wardensec-base.yaml"] ?? {};
    const outputs = ["OwnVpcId", "ApprovedPublicZoneId", "EdgeUserPoolArn", "EdgeWebAclArn"];
    expect(Object.keys(deploy).sort()).toEqual(
      [
        ...networkInputs,
        "EdgeUserPoolArn",
        "EdgeWebAclArn",
        "ApprovedEksAuditLogGroupArn",
        "ApprovedPublicZoneId",
        "ApprovedTrailLogGroupArn",
        "Hosting",
        "InstallId",
        "InstallerClusterName",
        "NodeRoleArn",
        "OwnVpcId",
      ].sort(),
    );
    for (const [p, c] of Object.entries(deploy)) {
      if (outputs.includes(p) || networkInputs.some((name) => name === p)) expect(c.class, p).toBe("derived");
      else expect(c, p).toEqual(base[p]);
    }
  });

  it("refuses a parameter of a following template that the template it follows does not declare, naming it", () => {
    const t = (params: string[]) =>
      Buffer.from(
        `AWSTemplateFormatVersion: "2010-09-09"\nParameters:\n${params.map((p) => `  ${p}:\n    Type: String\n`).join("")}Resources:\n  Q:\n    Type: AWS::SQS::Queue\n`,
      );
    const base = { name: "wardensec-base.yaml", bytes: t(["InstallId"]) };
    const deploy = { name: "wardensec-base-deploy.yaml", bytes: t(["InstallId", "NodeRoleArn"]) };
    expect(() => paramsJson([base, deploy])).toThrow(/wardensec-base-deploy\.yaml NodeRoleArn/);
    expect(() => paramsJson([deploy])).toThrow(/wardensec-base\.yaml/);
    const network = { ...deploy, bytes: t(["ApprovedEksNetwork1"]) };
    expect(() => paramsJson([base, network])).toThrow(/ApprovedEksNetwork1/);
    const approved = { ...base, bytes: t(["ApprovedEksNetwork"]) };
    expect(() => paramsJson([approved, network])).not.toThrow();
    expect(() => paramsJson([approved, { ...network, name: "wardensec-base-deploy-ecs.yaml" }])).toThrow(
      /ApprovedEksNetwork1/,
    );
    expect(() => paramsJson([base, { ...deploy, bytes: t(["EdgeWebAclArn"]) }])).toThrow(/EdgeWebAclArn/);
    expect(() => paramsJson([{ ...base, bytes: t(["InstallId", "NodeRoleArn"]) }, deploy])).not.toThrow();
  });

  it("is deterministic", () => {
    expect(paramsJson(templates).equals(paramsJson([...templates].reverse()))).toBe(true);
  });
});
