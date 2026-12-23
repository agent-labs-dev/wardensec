import { existsSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { FoldState } from "../authority/kernel/fold.js";
import { configSha16, readChart, renderChart } from "../chart/render.js";
import { agentEstateReads } from "../gate/derived/agents.js";
import { PLACEHOLDER_EMAIL, PLACEHOLDER_SHA256, PLACEHOLDER_VERSION } from "../model/genesis-placeholders.js";
import { parseTemplateStrict } from "../release/canon.js";
import { isTemplate, RELEASE_FILES_V2 } from "../release/files.js";
import { STACK_NAMES } from "./contract.js";
import { chartObjectKey, DEFEND_ACCESS } from "./kube/identity.js";
import { installParamsSnapshot, MAX_SNAPSHOT_PARAMS } from "./params-snapshot.js";
import {
  AHEAD_VALUE_SOURCES,
  coveragePeriods,
  deadmanPeriods,
  ESTATE_READS,
  KEEPER_CHOICE_PARAMS,
  KEEPER_CHOICES,
  releaseLines,
  resolveChartValues,
  resolveParam,
  TEMPLATE_PARAM_SOURCES,
  VALUE_SOURCES,
  type ValueEnv,
  type ValueSource,
} from "./values.js";
import {
  agentModelArns,
  agentModelGrant,
  agentRoutedModelArns,
  apiServerClusterIp,
  attestControlPlaneIps,
  attestVpceIps,
  controlPlaneEniFilters,
  endpointSliceAddresses,
  type InterfaceFacts,
  NOT_READ,
  parseVpceIdsOutput,
  s3PrefixCidrs,
  s3PrefixListId,
  witnessKeySpki,
} from "./values-sources.js";

// The Witness key's value source.

const chartDir = new URL("../../charts/wardensec", import.meta.url).pathname;
const schema = JSON.parse(readFileSync(`${chartDir}/values.schema.json`, "utf8")) as Node;
type Node = { properties?: Record<string, Node>; "x-wardensec-source"?: string };

/** Every key of the chart schema, as a dotted path, with the node. */
function schemaKeys(n: Node, at = ""): [string, Node][] {
  return Object.entries(n.properties ?? {}).flatMap(([k, c]) => {
    const p = at === "" ? k : `${at}.${k}`;
    return [[p, c] as [string, Node], ...schemaKeys(c, p)];
  });
}
const leaves = schemaKeys(schema).filter(([, n]) => n.properties === undefined);

const templates = RELEASE_FILES_V2.filter(isTemplate)
  .filter((f) => existsSync(new URL(`../../infra/cloudformation/${f}`, import.meta.url)))
  .map((name) => ({
    name,
    doc: parseTemplateStrict(readFileSync(new URL(`../../infra/cloudformation/${name}`, import.meta.url))) as {
      Parameters?: Record<string, unknown>;
      Outputs?: Record<string, unknown>;
    },
  }));

import {
  ACCOUNT,
  CLUSTER,
  cpEni,
  endpoints,
  fullEnv,
  INDEX,
  REGION,
  SPKI,
  slices,
  VPCE_GW,
  VPCE_IF,
  valuesForRender,
  vpceEni,
  vpceEnis,
} from "./__fixtures__/value-env.js";

const reasonsOf = (env: ValueEnv): string[] => {
  const r = resolveChartValues(env);
  return r.ok ? [] : r.reasons;
};

// ---- one source per value ------------------------------------------------------------------------------------------

describe("one source per value", () => {
  it("gives every chart key exactly one source, the one the schema names", () => {
    expect(Object.keys(VALUE_SOURCES).sort()).toEqual(leaves.map(([p]) => p).sort());
    for (const [p, n] of leaves) expect(VALUE_SOURCES[p]?.from, p).toBe(n["x-wardensec-source"]);
  });

  it("names a source on every schema object as well as every leaf", () => {
    for (const [p, n] of schemaKeys(schema)) expect(n["x-wardensec-source"], p).toBeDefined();
  });

  it("derives only from values the table has, so a waiting value always has a named root cause", () => {
    for (const s of [...Object.values(VALUE_SOURCES), ...Object.values(TEMPLATE_PARAM_SOURCES)]) {
      if (s.from !== "derived") continue;
      for (const i of s.inputs) if (i.startsWith("values:")) expect(Object.keys(VALUE_SOURCES)).toContain(i.slice(7));
    }
  });

  it("gives every parameter of every released template a source", () => {
    for (const t of templates)
      for (const p of Object.keys(t.doc.Parameters ?? {}))
        expect(TEMPLATE_PARAM_SOURCES[p], `${t.name} ${p}`).toBeDefined();
  });

  it("holds every approver source to KEEPER_CHOICES, and every approver choice to one parameter", () => {
    const all: [string, ValueSource][] = [
      ...Object.entries(VALUE_SOURCES),
      ...Object.entries(AHEAD_VALUE_SOURCES),
      ...Object.entries(TEMPLATE_PARAM_SOURCES),
    ];
    for (const [p, s] of all)
      if (s.from === "keeper") expect(KEEPER_CHOICES as readonly string[], p).toContain(s.field);
    for (const [p, s] of Object.entries(TEMPLATE_PARAM_SOURCES))
      if (s.from === "keeper") expect(KEEPER_CHOICE_PARAMS[s.field], p).toBe(p);
    // The design's fifteen are all there, the six asked first.
    expect(KEEPER_CHOICES.slice(0, 6)).toEqual([
      "alertEmail",
      "firstKeeperEmail",
      "zone",
      "clusterName",
      "witnessAccountId",
      "targetOus",
    ]);
    for (const c of [
      "installerTrust",
      "installerPrincipals",
      "gitopsServiceAccount",
      "breakglassPrincipals",
      "clusterAuditLogGroup",
      "natEgressCidrs",
      "analystRoleName",
      "operatorRoleName",
      "gateBootstrap",
    ])
      expect(KEEPER_CHOICES as readonly string[]).toContain(c);
  });

  it("names only outputs the stack's own template declares", () => {
    const all = [...Object.values(VALUE_SOURCES), ...Object.values(TEMPLATE_PARAM_SOURCES)];
    for (const s of all) {
      if (s.from !== "output") continue;
      const t = templates.find(
        (x) => x.name === `${s.stack === "base-sign-in" ? "wardensec-base-sign-in" : STACK_NAMES[s.stack]}.yaml`,
      );
      expect(t, s.stack).toBeDefined();
      expect(Object.keys(t?.doc.Outputs ?? {}), `${s.stack} ${s.key}`).toContain(s.key);
    }
  });

  it("names only declared environment reads, and every fixed value says why", () => {
    const all = [
      ...Object.values(VALUE_SOURCES),
      ...Object.values(AHEAD_VALUE_SOURCES),
      ...Object.values(TEMPLATE_PARAM_SOURCES),
    ];
    for (const s of all) {
      if (s.from === "estate") expect(ESTATE_READS as readonly string[]).toContain(s.read);
      if (s.from === "fixed") expect(s.because).toMatch(/^[A-Z].{10,}\.$/);
    }
  });

  it("sources the bound Watchdog key for ConfigMap wardensec-witness-key from the install service's kernel fold", () => {
    expect(AHEAD_VALUE_SOURCES["witnessKey.checkpointSpki"]).toMatchObject({
      from: "estate",
      read: "witness.checkpointSpki",
    });
  });
});

// ---- resolving the chart's values ----------------------------------------------------------------------------------

describe("resolveChartValues", () => {
  it("renders only the resident cluster's planned or administrator-seeded Defend objects", () => {
    const render = (stack: string, name: string, shown: string, residentDefend = false) => {
      const base = fullEnv();
      const env = { ...base, context: { ...base.context, residentDefend } };
      env.params = [...(env.params ?? []), { stack, name, shown, class: "derived", value_sha256: "1".repeat(64) }];
      const result = resolveChartValues(env);
      if (!result.ok) return null;
      return renderChart(readChart(chartDir), result.values)
        .objects.filter((o) => String((o.metadata as { name: string }).name).startsWith("wardensec-defend"))
        .map((o) => o.kind);
    };
    expect(render("cluster", "DefendEnabled", "no")).toEqual([]);
    expect(render("cluster", "DefendEnabled", "no", true)).toHaveLength(4);
    expect(render("hub", "DefendEnabled", "yes")).toEqual([]);
    expect(render("cluster", "DefendEnabled", "yes")).toEqual(DEFEND_ACCESS.map((r) => r.kind));
    expect(render("cluster", "DefendEnabled", "maybe")).toBeNull();
    const pins = DEFEND_ACCESS.map((r, i) => [chartObjectKey(r), `uid-${i}`]);
    expect(render("gate", "BootstrapObjectUIDs", JSON.stringify(Object.fromEntries(pins)))).toHaveLength(4);
    expect(render("gate", "BootstrapObjectUIDs", JSON.stringify(Object.fromEntries(pins.slice(1))))).toBeNull();
  });
  it("renders the chart from a whole environment, with every content address its own digest", () => {
    const r = resolveChartValues(fullEnv());
    expect(r.ok ? [] : r.reasons).toEqual([]);
    if (!r.ok) return;
    const v = r.values as Record<string, Record<string, unknown>>;
    // by digest from the pull-through cache the gate stack owns.
    expect(v.image?.ref).toBe(
      `${ACCOUNT}.dkr.ecr.${REGION}.amazonaws.com/wardensec-cache/wardensec/wardensec@${INDEX}`,
    );
    expect(v.network?.controlPlaneIps).toEqual(["10.0.0.10/32", "10.0.0.11/32"]);
    expect(v.network?.vpceIps).toEqual(["10.0.1.20/32", "10.0.2.20/32"]);
    expect(v.install?.delivery).toBe("setup");
    const release = v.release as { sha16: string; data: Record<string, string> };
    expect(release.sha16).toBe(configSha16(release.data));
    expect(() => renderChart(readChart(chartDir), r.values)).not.toThrow();
  });

  it("uses only the exact base repository for a release whose launcher carries both layouts", () => {
    const e = fullEnv();
    e.release["min launcher"] = 3;
    const repo = `${ACCOUNT}.dkr.ecr.${REGION}.amazonaws.com/wardensec/abcdefgh/wardensec`;
    e.outputs.base = { InstallId: "abcdefgh", ImageRepositoryUri: repo };
    delete e.outputs.gate;
    expect(resolveChartValues(e)).toMatchObject({
      ok: true,
      values: { image: { ref: `${repo}@${INDEX}` } },
    });
    e.outputs.base = { ...e.outputs.base, ImageRepositoryUri: `${repo}-other` };
    expect(resolveChartValues(e)).toMatchObject({ ok: false, reasons: ["not read: image.repository"] });
  });

  // footprint.size is the cluster stack's FootprintSize as the stack reports it, so a signed small footprint (Install ›
  // Placement) renders one console and one egress replica; any other value is refused.
  it("reads footprint.size from the cluster stack's FootprintSize", () => {
    const sized = (v: string | undefined) => {
      const env = fullEnv();
      const { FootprintSize: _drop, ...rest } = env.outputs.cluster ?? {};
      env.outputs.cluster = v === undefined ? rest : { ...rest, FootprintSize: v };
      return resolveChartValues(env);
    };
    const small = sized("small");
    expect(small.ok && (small.values as { footprint: { size: string } }).footprint.size).toBe("small");
    const standard = sized("standard");
    expect(standard.ok && (standard.values as { footprint: { size: string } }).footprint.size).toBe("standard");
    expect(sized("tiny")).toEqual({ ok: false, reasons: ["refused: footprint.size"] });
    // A cluster stack of a template before FootprintSize runs the standard footprint; an unread stack is not read.
    const older = sized(undefined);
    expect(older.ok && (older.values as { footprint: { size: string } }).footprint.size).toBe("standard");
    const unread = fullEnv();
    delete unread.outputs.cluster;
    expect(reasonsOf(unread)).toContain("not read: output cluster FootprintSize");
  });

  it("derives gitops delivery from the approver's GitOps service account", () => {
    const env = fullEnv();
    env.keeper.gitopsServiceAccount = "argocd:argocd-application-controller";
    const r = resolveChartValues(env);
    expect(r.ok && (r.values as { install: { delivery: string } }).install.delivery).toBe("gitops");
  });

  it("turns every missing input into `not read: <what>`, and only that", () => {
    const cases: [string, (e: ValueEnv) => void, string][] = [
      [
        "output",
        (e) => (e.outputs.base = { ImageRepositoryUri: e.outputs.base?.ImageRepositoryUri ?? "" }),
        "not read: output base InstallId",
      ],
      ["stack", (e) => delete e.outputs.hub, "not read: output hub SecretsReaderRoleArn"],
      ["edge", (e) => delete e.outputs.edge, "not read: output edge ValuesForRender"],
      ["estate", (e) => delete e.estate["eks.kubernetesMinor"], "not read: eks.kubernetesMinor"],
      ["release", (e) => delete e.release["image index"], "not read: release image index"],
      ["bundle", (e) => delete e.release.bundle, "not read: release bundle"],
      ["keeper", (e) => delete e.keeper.gitopsServiceAccount, "not read: approver choice gitopsServiceAccount"],
      ["doc", (e) => delete e.docs.shapes, "not read: gate document shapes"],
      [
        "read failed",
        (e) =>
          (e.estate["network.controlPlaneIps"] = {
            ok: false,
            notRead: "not read: control-plane address 10.0.0.9 unproven",
          }),
        "not read: control-plane address 10.0.0.9 unproven",
      ],
    ];
    for (const [name, drop, want] of cases) {
      const env = fullEnv();
      drop(env);
      const reasons = reasonsOf(env);
      expect(reasons, name).toContain(want);
      for (const r of reasons) expect(r, name).toMatch(NOT_READ);
    }
  });

  it("refuses a value that fails its own schema, naming the path and never the value", () => {
    const env = fullEnv();
    env.outputs.base = { ...env.outputs.base, InstallId: 'x"\nevil' };
    const reasons = reasonsOf(env);
    expect(reasons).toEqual(["refused: aws.installId"]);
  });

  it("refuses console values from an edge output written for another account or region", () => {
    const env = fullEnv();
    env.outputs.edge = { ValuesForRender: JSON.stringify({ ...valuesForRender, account: "222222222222" }) };
    expect(reasonsOf(env)).toContain("refused: console.edgeSubnetCidrs");
  });
});

describe("resolveParam", () => {
  it("derives the console and signing hostnames from the signed zone", () => {
    const env = fullEnv();
    env.keeper.zone = "wardensec.example.com";
    expect(resolveParam("ConsoleHostname", env)).toEqual({ ok: true, value: "console.wardensec.example.com" });
    expect(resolveParam("SigningHostname", env)).toEqual({ ok: true, value: "sign.wardensec.example.com" });
    delete env.keeper.zone;
    expect(resolveParam("SigningHostname", env)).toEqual({ ok: false, notRead: "not read: approver choice zone" });
  });

  // Lambda allows a reservation only with 100 or more left unreserved after it, so the verifier reserves 1 only from
  // 101 unreserved; a new account's 10 reserves nothing.
  it("reserves the verifier's concurrency only where the account keeps 100 unreserved after it", () => {
    const env = fullEnv();
    for (const [n, want] of [
      [10, "no"],
      [11, "no"],
      [100, "no"],
      [101, "yes"],
      [1000, "yes"],
    ] as const) {
      env.estate["lambda.unreservedConcurrency"] = { ok: true, value: n };
      expect(resolveParam("ReserveConcurrency", env), String(n)).toEqual({ ok: true, value: want });
    }
  });

  it("resolves the protected member key and pinned version without defaulting", () => {
    const env = fullEnv();
    const key = `member-code/${"a".repeat(64)}`;
    env.estate["gate.fenceWriterSignedKey"] = { ok: true, value: key };
    env.estate["gate.fenceWriterSignedVersion"] = { ok: true, value: "v+1/x=" };
    expect(resolveParam("FenceWriterSignedKey", env)).toEqual({ ok: true, value: key });
    expect(resolveParam("FenceWriterSignedVersion", env)).toEqual({ ok: true, value: "v+1/x=" });
    for (const value of ["null", "", "x".repeat(1025)]) {
      env.estate["gate.fenceWriterSignedVersion"] = { ok: true, value };
      expect(resolveParam("FenceWriterSignedVersion", env).ok).toBe(false);
    }
    for (const value of [key + "0", key.slice(1), key.slice(0, -1), "member-code/../other"]) {
      env.estate["gate.fenceWriterSignedKey"] = { ok: true, value };
      expect(resolveParam("FenceWriterSignedKey", env).ok).toBe(false);
    }
  });

  // the verifier's code signing comes from the hub's outputs; the signed key and digest are the signing step's.
  it("reads the code signing config and the signed-code bucket from the hub", () => {
    const env = fullEnv();
    env.outputs.hub = {
      ...env.outputs.hub,
      CodeSigningConfigArn: `arn:aws:lambda:${REGION}:${ACCOUNT}:code-signing-config:csc-0123456789abcdef0`,
      SignedCodeBucketName: `wardensec-signed-${ACCOUNT}-abcdefgh`,
    };
    // The planned value is the hub's output and nothing else (shape.ts refuses a config taken any other way).
    expect(resolveParam("CodeSigningConfigArn", env)).toEqual({
      ok: true,
      value: `arn:aws:lambda:${REGION}:${ACCOUNT}:code-signing-config:csc-0123456789abcdef0`,
    });
    expect(resolveParam("SignedCodeBucket", env)).toEqual({ ok: true, value: `wardensec-signed-${ACCOUNT}-abcdefgh` });
    expect(resolveParam("VerifierSignedKey", env)).toMatchObject({ ok: false });
  });

  it("reads the organization id, and refuses one out of shape", () => {
    const env = fullEnv();
    expect(resolveParam("OrgId", env)).toEqual({ ok: false, notRead: "not read: organizations.orgId" });
    env.estate["organizations.orgId"] = { ok: true, value: "o-abcdef1234" };
    expect(resolveParam("OrgId", env)).toEqual({ ok: true, value: "o-abcdef1234" });
    env.estate["organizations.orgId"] = { ok: true, value: "o-x\nevil" };
    expect(resolveParam("OrgId", env)).toEqual({ ok: false, refused: "refused: OrgId" });
  });

  it("computes the dead-man periods from the scan schedule, and nothing else", () => {
    expect(resolveParam("DeadmanEvaluationPeriods", fullEnv())).toEqual({ ok: true, value: "2" });
    expect(deadmanPeriods("15 3 * * *")).toBe("25");
    // The shipped 5-minute tick's sweep is hourly; any other sub-hour schedule has no derivation.
    expect(deadmanPeriods("*/5 * * * *")).toBe("2");
    expect(deadmanPeriods("*/10 * * * *")).toBeUndefined();
  });

  it("computes the coverage alarm's periods from the scan schedule: the interval plus the late grace, in hours", () => {
    expect(resolveParam("CoverageEvaluationPeriods", fullEnv())).toEqual({ ok: true, value: "2" });
    expect(coveragePeriods("0 * * * *")).toBe("2");
    expect(coveragePeriods("15 3 * * *")).toBe("25");
    expect(coveragePeriods("*/5 * * * *")).toBe("2");
    expect(coveragePeriods("*/10 * * * *")).toBeUndefined();
    expect(coveragePeriods("0 0 * * 1")).toBeUndefined();
  });

  it("takes release lines from the verified release text", () => {
    const text = {
      release: "1.0.0",
      image: { index: INDEX },
      files: [
        { name: "capabilities.json", sha256: "c".repeat(64), bytes: 1 },
        { name: "wardensec-gate.zip", sha256: "d".repeat(64), bytes: 1 },
      ],
    } as unknown as Parameters<typeof releaseLines>[0];
    const env = fullEnv();
    env.release = releaseLines(text, { "release.txt": "x" });
    expect(resolveParam("Release", env)).toEqual({ ok: true, value: "1.0.0" });
    expect(resolveParam("GateZipSha256", env)).toEqual({ ok: true, value: "d".repeat(64) });
    expect(resolveParam("ReviewedCapabilities", env)).toEqual({ ok: true, value: "c".repeat(64) });
  });

  it("refuses a parameter with no source", () => {
    expect(resolveParam("Nope", fullEnv())).toEqual({ ok: false, refused: "refused: Nope" });
  });
});

// ---- 3.10.6: control-plane addresses come from attested facts ------------------------------------------------------

describe("control-plane pin", () => {
  const two = ["10.0.0.10", "10.0.0.11"];
  const proven = () =>
    new Map<string, InterfaceFacts[]>([
      ["10.0.0.10", [cpEni("10.0.0.10")]],
      ["10.0.0.11", [cpEni("10.0.0.11")]],
    ]);

  it("reads the API server's own endpoint list for the kubernetes Service", () => {
    expect(endpointSliceAddresses(slices("10.0.0.11", "10.0.0.10", "10.0.0.11"))).toEqual({
      ok: true,
      value: ["10.0.0.10", "10.0.0.11"],
    });
    const other = slices("10.0.0.10");
    for (const item of other.items) item.metadata.labels["kubernetes.io/service-name"] = "web";
    expect(endpointSliceAddresses(other)).toEqual({ ok: false, notRead: "not read: control-plane endpoint list" });
    expect(endpointSliceAddresses(slices())).toEqual({ ok: false, notRead: "not read: control-plane endpoint list" });
    expect(endpointSliceAddresses(slices("not-an-ip"))).toEqual({
      ok: false,
      notRead: "not read: control-plane address unproven",
    });
  });

  it("asks AWS about each address inside the cluster's VPC only", () => {
    expect(controlPlaneEniFilters("10.0.0.10", CLUSTER.vpcId)).toEqual([
      { Name: "addresses.private-ip-address", Values: ["10.0.0.10"] },
      { Name: "vpc-id", Values: [CLUSTER.vpcId] },
    ]);
  });

  it("pins the endpoint list when every address is a proven control-plane interface", () => {
    expect(attestControlPlaneIps(CLUSTER, two, proven())).toEqual({
      ok: true,
      value: ["10.0.0.10/32", "10.0.0.11/32"],
    });
  });

  it("excludes a forged interface: the whole pin is not read, naming the address", () => {
    const forgeries: [string, Partial<InterfaceFacts>][] = [
      ["not service-managed", { RequesterManaged: false }],
      ["requester unknown", { RequesterManaged: undefined }],
      ["another cluster", { Description: "Amazon EKS prod-eks-2" }],
      ["no prefix", { Description: "Amazon EKS" }],
      ["subnet outside the cluster", { SubnetId: "subnet-0bbbbbbbbbbbbbbb1" }],
      ["no cluster security group", { Groups: [{ GroupId: "sg-0ddddddddddddddd1" }] }],
      ["another VPC", { VpcId: "vpc-0fffffffffffffff0" }],
      ["does not hold the address", { PrivateIpAddresses: [{ PrivateIpAddress: "10.0.0.99" }] }],
    ];
    for (const [why, over] of forgeries) {
      const m = proven();
      m.set("10.0.0.11", [cpEni("10.0.0.11", over)]);
      expect(attestControlPlaneIps(CLUSTER, two, m), why).toEqual({
        ok: false,
        notRead: "not read: control-plane address 10.0.0.11 unproven",
      });
    }
  });

  it("refuses an address no interface answers for, or that two interfaces claim", () => {
    const none = proven();
    none.delete("10.0.0.11");
    expect(attestControlPlaneIps(CLUSTER, two, none).ok).toBe(false);
    const twice = proven();
    twice.set("10.0.0.11", [cpEni("10.0.0.11"), cpEni("10.0.0.11", { NetworkInterfaceId: "eni-0aaaaaaaaaaaaaaa9" })]);
    expect(attestControlPlaneIps(CLUSTER, two, twice)).toEqual({
      ok: false,
      notRead: "not read: control-plane address 10.0.0.11 unproven",
    });
  });

  it("pins only the intersection with the endpoint list: a proven standby interface is not pinned", () => {
    const m = proven();
    m.set("10.0.0.10", [
      cpEni("10.0.0.10", {
        PrivateIpAddresses: [{ PrivateIpAddress: "10.0.0.10" }, { PrivateIpAddress: "10.0.0.12" }],
      }),
    ]);
    m.set("10.0.0.13", [cpEni("10.0.0.13")]);
    expect(attestControlPlaneIps(CLUSTER, two, m)).toEqual({ ok: true, value: ["10.0.0.10/32", "10.0.0.11/32"] });
  });

  it("is not read with an empty endpoint list", () => {
    expect(attestControlPlaneIps(CLUSTER, [], proven())).toEqual({
      ok: false,
      notRead: "not read: control-plane endpoint list",
    });
  });
});

// ---- VPC endpoint interfaces and the S3 prefix list ----------------------------------------------------------------

describe("endpoint pins", () => {
  it("parses the hub's VpceIds output", () => {
    expect(parseVpceIdsOutput(`${VPCE_IF},${VPCE_GW}`)).toEqual({ ok: true, value: [VPCE_IF, VPCE_GW] });
    expect(parseVpceIdsOutput("")).toEqual({ ok: false, notRead: "not read: output hub VpceIds" });
    expect(parseVpceIdsOutput("vpce-1,evil")).toEqual({ ok: false, notRead: "not read: output hub VpceIds" });
  });

  it("pins each listed endpoint's own interfaces, sorted, and names the services they serve", () => {
    expect(attestVpceIps(REGION, [VPCE_IF, VPCE_GW], endpoints, vpceEnis)).toEqual({
      ok: true,
      value: { ips: ["10.0.1.20/32", "10.0.2.20/32"], services: ["sts"] },
    });
  });

  // Live: the hub's iam endpoint is com.amazonaws.iam; its pin read as not read and refused the A11 plan.
  it("pins the hub's global iam endpoint, named without a region", () => {
    const IAM = "vpce-066337012b46537ba";
    const iam = [
      {
        VpcEndpointId: IAM,
        VpcEndpointType: "Interface",
        ServiceName: "com.amazonaws.iam",
        NetworkInterfaceIds: ["eni-0eeeeeeeeeeeeeee1"],
      },
    ];
    const enis = new Map([["eni-0eeeeeeeeeeeeeee1", vpceEni("eni-0eeeeeeeeeeeeeee1", "10.0.1.30")]]);
    expect(attestVpceIps(REGION, [IAM], iam, enis)).toEqual({
      ok: true,
      value: { ips: ["10.0.1.30/32"], services: ["iam"] },
    });
    const both = [...endpoints, ...iam];
    const r = attestVpceIps(REGION, [VPCE_IF, VPCE_GW, IAM], both, new Map([...vpceEnis, ...enis]));
    expect(r.ok && r.value.services).toEqual(["iam", "sts"]);
    // Only the real names: another region's service, or a longer name, is not the hub's endpoint.
    for (const name of [
      "com.amazonaws.other-region-1.sts",
      "com.amazonaws.other-region-1.iam",
      "com.amazonaws.iam.x",
    ]) {
      expect(attestVpceIps(REGION, [IAM], [{ ...iam[0], ServiceName: name }], enis), name).toEqual({
        ok: false,
        notRead: `not read: vpc endpoint ${IAM}`,
      });
    }
  });

  it("refuses an endpoint the hub created that AWS no longer lists", () => {
    expect(attestVpceIps(REGION, [VPCE_IF, "vpce-0999999999999999a"], endpoints, vpceEnis)).toEqual({
      ok: false,
      notRead: "not read: vpc endpoint vpce-0999999999999999a",
    });
  });

  it("refuses an interface endpoint with no interfaces, and an interface that is not service-managed", () => {
    const empty = [{ ...endpoints[0], NetworkInterfaceIds: [] }];
    expect(attestVpceIps(REGION, [VPCE_IF], empty, vpceEnis).ok).toBe(false);
    const forged = new Map(vpceEnis);
    forged.set("eni-0eeeeeeeeeeeeeee2", vpceEni("eni-0eeeeeeeeeeeeeee2", "10.0.2.20", { RequesterManaged: false }));
    expect(attestVpceIps(REGION, [VPCE_IF], endpoints, forged)).toEqual({
      ok: false,
      notRead: "not read: endpoint interface eni-0eeeeeeeeeeeeeee2 unproven",
    });
    const missing = new Map(vpceEnis);
    missing.delete("eni-0eeeeeeeeeeeeeee1");
    expect(attestVpceIps(REGION, [VPCE_IF], endpoints, missing).ok).toBe(false);
  });

  it("never pins an interface that is not on the endpoint's own list", () => {
    const extra = new Map(vpceEnis);
    extra.set("eni-0eeeeeeeeeeeeeee3", vpceEni("eni-0eeeeeeeeeeeeeee3", "10.0.3.20"));
    const r = attestVpceIps(REGION, [VPCE_IF], endpoints, extra);
    expect(r.ok && r.value.ips).toEqual(["10.0.1.20/32", "10.0.2.20/32"]);
  });

  it("reads the AWS-owned S3 prefix list only", () => {
    const name = `com.amazonaws.${REGION}.s3`;
    expect(
      s3PrefixListId(REGION, [
        { PrefixListId: "pl-0123456789abcdef0", PrefixListName: name, OwnerId: ACCOUNT },
        { PrefixListId: "pl-6ea54007", PrefixListName: name, OwnerId: "AWS" },
      ]),
    ).toEqual({ ok: true, value: "pl-6ea54007" });
    expect(
      s3PrefixListId(REGION, [{ PrefixListId: "pl-0123456789abcdef0", PrefixListName: name, OwnerId: ACCOUNT }]),
    ).toEqual({
      ok: false,
      notRead: "not read: s3 prefix list",
    });
    expect(s3PrefixCidrs([])).toEqual({ ok: false, notRead: "not read: s3 prefix list entries" });
    expect(s3PrefixCidrs([{ Cidr: "0.0.0.0/0 evil" }]).ok).toBe(false);
  });

  it("reads the kubernetes Service's clusterIP", () => {
    expect(apiServerClusterIp({ spec: { clusterIP: "172.20.0.1" } })).toEqual({ ok: true, value: "172.20.0.1" });
    expect(apiServerClusterIp({ spec: { clusterIP: "None" } })).toEqual({
      ok: false,
      notRead: "not read: kubernetes service clusterIP",
    });
  });
});

// ---- the Witness key -----------------------------------------------------------------------------------------------

describe("witnessKeySpki", () => {
  const binding = {
    account_id: "222222222222",
    region: REGION,
    checkpoint_spki: SPKI,
    notice_policy_sha256: "0".repeat(64),
  };
  it("reads the bound key from the fold of the effective witness.bind", () => {
    expect(witnessKeySpki({ witness: binding } as Pick<FoldState, "witness">)).toEqual({ ok: true, value: SPKI });
  });
  it("is not read before binding", () => {
    expect(witnessKeySpki({ witness: null })).toEqual({ ok: false, notRead: "not read: watchdog not bound" });
  });
});

// ---- the agents' pinned models ------------------------------------------------------------------------

describe("agentModelArns", () => {
  const WHERE = { partition: "aws", region: REGION, account: ACCOUNT };
  const folded = (policy: Record<string, unknown>) =>
    ({ status: "folded", policy }) as unknown as Pick<FoldState, "status" | "policy">;
  const arn = (id: string) => `arn:aws:bedrock:${REGION}::foundation-model/${id}`;
  const OPUS = "anthropic.claude-opus-5-5";
  const HAIKU = "anthropic.claude-haiku-5-5";
  const SONNET = "anthropic.claude-sonnet-5-5";
  const GPT = "openai.gpt-oss-120b-1:0";
  // The Claude models are served only through inference profiles; from this region, the EU profile (called directly),
  // which routes to six regions (each reached only through it). The refuter's model is served on demand here.
  const EU = ["eu-central-1", "eu-north-1", "eu-south-1", "eu-south-2", "eu-west-1", "eu-west-3"];
  const viaEu = (id: string) => [`arn:aws:bedrock:${REGION}:${ACCOUNT}:inference-profile/eu.${id}`];
  const toEu = (id: string) => EU.map((r) => `arn:aws:bedrock:${r}::foundation-model/${id}`);
  const preferred = [...viaEu(HAIKU), ...viaEu(OPUS), ...viaEu(SONNET), arn(GPT)].sort();
  const preferredRouted = [...toEu(HAIKU), ...toEu(OPUS), ...toEu(SONNET)].sort();

  it("is the hub's AgentModelArns, read by the install service rather than fixed empty", () => {
    expect(TEMPLATE_PARAM_SOURCES.AgentModelArns).toMatchObject({ from: "estate", read: "authority.agentModelArns" });
    const env = fullEnv();
    env.estate["authority.agentModelArns"] = agentModelArns(folded({}), WHERE);
    expect(resolveParam("AgentModelArns", env)).toEqual({ ok: true, value: preferred });
    env.estate["authority.agentModelArns"] = agentModelArns(folded({ "llm.enabled": false }), WHERE);
    expect(resolveParam("AgentModelArns", env)).toEqual({ ok: true, value: [] });
  });

  it("pins each role's preferred model when no approver chose one, since the agents are on by default", () => {
    expect(agentModelArns(folded({}), WHERE)).toEqual({ ok: true, value: preferred });
    expect(agentRoutedModelArns(folded({}), WHERE)).toEqual({ ok: true, value: preferredRouted });
    expect(agentModelGrant(folded({}), WHERE)).toEqual({
      ok: true,
      value: { models: preferred, routed: preferredRouted },
    });
  });

  it("pins the signed choice, once per model, and nothing for a role switched off", () => {
    const choice = folded({ "agents.models": { hunt: `eu.${OPUS}`, refuter: "off" } });
    expect(agentModelArns(choice, WHERE)).toEqual({ ok: true, value: [...viaEu(HAIKU), ...viaEu(OPUS)].sort() });
    expect(agentRoutedModelArns(choice, WHERE)).toEqual({ ok: true, value: [...toEu(HAIKU), ...toEu(OPUS)].sort() });
  });

  it("pins nothing while llm.enabled is off or every role is off, which turns the role and endpoint off", () => {
    expect(agentModelArns(folded({ "llm.enabled": false }), WHERE)).toEqual({ ok: true, value: [] });
    expect(agentRoutedModelArns(folded({ "llm.enabled": false }), WHERE)).toEqual({ ok: true, value: [] });
    const off = { lead: "off", triage: "off", hunt: "off", refuter: "off" };
    expect(agentModelArns(folded({ "agents.models": off }), WHERE)).toEqual({ ok: true, value: [] });
    expect(agentRoutedModelArns(folded({ "agents.models": off }), WHERE)).toEqual({ ok: true, value: [] });
  });

  // the gate's own read (gate/derived/agents.ts) is what fills this estate read for the plan, from its fold.
  it("is filled by the install service's own read of its fold, the value the reconcile trigger derives", () => {
    const env = fullEnv();
    const fold = folded({ "agents.models": { refuter: "off" } });
    env.estate["authority.agentModelArns"] = agentEstateReads(fold, REGION, ACCOUNT)["authority.agentModelArns"];
    expect(resolveParam("AgentModelArns", env)).toEqual({
      ok: true,
      value: [],
    });
  });

  it("never pins a model the release does not allow for that role, nor anything before the first signature", () => {
    const stray = agentModelArns(folded({ "agents.models": { triage: OPUS } }), WHERE);
    expect(stray).toEqual({ ok: false, notRead: "not read: agents.models" });
    // A profile is pinned only from a region it is called from, and the refusal names the one to use.
    const profile = agentModelArns(folded({ "agents.models": { lead: `us.${OPUS}` } }), WHERE);
    expect(profile).toEqual({
      ok: false,
      notRead: `not read: agents.models: lead: us.${OPUS} cannot be called from ${REGION}: use eu.${OPUS}.`,
    });
    const early = { status: "awaiting_genesis", policy: {} } as unknown as Pick<FoldState, "status" | "policy">;
    expect(agentModelArns(early, WHERE)).toEqual({ ok: false, notRead: "not read: authority not founded" });
    expect(agentRoutedModelArns(early, WHERE)).toEqual({ ok: false, notRead: "not read: authority not founded" });
    expect(agentRoutedModelArns(folded({ "agents.models": { triage: OPUS } }), WHERE)).toEqual(stray);
  });
});

// ----: the genesis facts the console Deployment carries ------------------------------------------------------

it("keeps genesis within its parameter limit without signing bootstrap model grants", () => {
  const hash = "a".repeat(64);
  const planned = Array.from({ length: MAX_SNAPSHOT_PARAMS }, (_, index) => ({
    stack: "hub",
    name: `ExistingValue${index}`,
    class: "keeper",
    value_sha256: hash,
    shown: null,
  }));
  const lane = { stack: "hub", name: "ModelLaneTriageRole", class: "derived", value_sha256: hash, shown: null };
  expect(installParamsSnapshot([...planned, lane])).toBe(installParamsSnapshot(planned));
  expect(installParamsSnapshot([...planned, { ...lane, class: "keeper" }])).toBeUndefined();
});

describe("the console's first signature facts", () => {
  const consoleEnv = (values: Record<string, unknown>): Record<string, string> => {
    const chart = readChart(chartDir);
    const objects = renderChart(chart, values).objects as {
      kind: string;
      metadata: { name: string };
      spec: { template: { spec: { containers: { env: { name: string; value: string }[] }[] } } };
    }[];
    const d = objects.find((o) => o.kind === "Deployment" && o.metadata.name === "wardensec-console");
    return Object.fromEntries((d?.spec.template.spec.containers[0]?.env ?? []).map((e) => [e.name, e.value]));
  };

  it("takes each from its one source: the owner choice, the verified release and the approver parameters", () => {
    const r = resolveChartValues(fullEnv());
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    const g = r.values.genesis as Record<string, string>;
    expect(g.founderEmail).toBe("owner@example.com");
    expect(g.releaseVersion).toBe("1.4.2");
    expect(g.releaseSha256).toBe("e".repeat(64));
    expect(g.releaseSeq).toBe("15");
    expect(g.kernelSha256).toBe("f".repeat(64));
    expect(g.acceptedGaps).toBe("");
    // every planned parameter, keeper and derived, in stack then name order, the clear value where shown.
    expect(JSON.parse(g.installParams as string)).toEqual([
      { stack: "hub", name: "AlertEmail", value_sha256: "1".repeat(64), shown: "alarms@example.com" },
      { stack: "hub", name: "InstallId", value_sha256: "3".repeat(64), shown: "abcdefgh" },
      { stack: "hub", name: "OwnerEmail", value_sha256: "2".repeat(64), shown: "" },
    ]);
  });

  it("blocks the render when a fact is not read, never falling back", () => {
    for (const [what, edit] of [
      ["approver choice ownerEmail", (e: ValueEnv) => delete e.keeper.ownerEmail],
      ["release release sha256", (e: ValueEnv) => delete e.release["release sha256"]],
      ["release release seq", (e: ValueEnv) => delete e.release["release seq"]],
      ["release file authority-kernel.js", (e: ValueEnv) => delete e.release["file authority-kernel.js"]],
      ["install parameters: the install service planned none for any stack", (e: ValueEnv) => delete e.params],
    ] as const) {
      const env = fullEnv();
      edit(env);
      expect(reasonsOf(env), what).toContain(`not read: ${what}`);
    }
    // When the gate could not read them, the reason names the stack or file.
    const named = fullEnv();
    delete named.params;
    named.paramsUnread = "parameters of wardensec-edge: params.json has no wardensec-edge.yaml";
    expect(reasonsOf(named)).toContain(
      "not read: parameters of wardensec-edge: params.json has no wardensec-edge.yaml",
    );
    expect(reasonsOf(named).join("\n")).not.toContain("not read: install parameters");
    const bad = fullEnv();
    bad.keeper.ownerEmail = "not an address";
    expect(reasonsOf(bad)).toContain("refused: genesis.founderEmail");
    const dup = fullEnv();
    dup.params = [...(dup.params ?? []), ...(dup.params ?? [])];
    expect(reasonsOf(dup)).toContain("refused: genesis.installParams");
  });

  it("refuses the chart's placeholder first signature facts, never resolving them", () => {
    for (const [path, edit] of [
      ["genesis.founderEmail", (e: ValueEnv) => (e.keeper.ownerEmail = "owner@example.invalid")],
      ["genesis.releaseSha256", (e: ValueEnv) => (e.release["release sha256"] = "0".repeat(64))],
      ["genesis.kernelSha256", (e: ValueEnv) => (e.release["file authority-kernel.js"] = "0".repeat(64))],
      ["genesis.releaseVersion", (e: ValueEnv) => (e.release.release = "v0.0.0")],
    ] as const) {
      const env = fullEnv();
      edit(env);
      expect(reasonsOf(env), path).toContain(`refused: ${path}`);
    }
    // The resolver's forms and the console's (model/genesis-placeholders.ts) refuse the same placeholders.
    expect(PLACEHOLDER_EMAIL.test("owner@example.invalid")).toBe(true);
    expect(PLACEHOLDER_SHA256.test("0".repeat(64))).toBe(true);
    expect(PLACEHOLDER_VERSION.test("0.0.0")).toBe(true);
    expect(PLACEHOLDER_VERSION.test("10.0.0")).toBe(false);
    expect(reasonsOf(fullEnv())).toEqual([]);
  });

  // Candidates are named v0.0.0-beta.N (release-build.yml); only the bare 0.0.0 is the placeholder.
  it("takes a release candidate's version from the verified release, before and after genesis", () => {
    for (const [name, version] of [
      ["v0.0.0-beta.28", "0.0.0-beta.28"],
      ["v0.1.0-beta.2", "0.1.0-beta.2"],
      ["v1.4.2", "1.4.2"],
    ] as const) {
      const env = fullEnv();
      env.release.release = name;
      const r = resolveChartValues(env);
      if (!r.ok) throw new Error(r.reasons.join("; "));
      expect((r.values.genesis as { releaseVersion: string }).releaseVersion, name).toBe(version);
    }
    expect(PLACEHOLDER_VERSION.test("0.0.0-beta.28")).toBe(false);
    const bare = fullEnv();
    bare.release.release = "v0.0.0";
    expect(reasonsOf(bare)).toContain("refused: genesis.releaseVersion");
  });

  it("is set on the console Deployment as the env the console reads, with accepted gaps only when there are any", () => {
    const r = resolveChartValues(fullEnv());
    if (!r.ok) throw new Error(r.reasons.join("; "));
    const env = consoleEnv(r.values);
    expect(env.WARDEN_FOUNDER_EMAIL).toBe("owner@example.com");
    expect(env.WARDEN_RELEASE_VERSION).toBe("1.4.2");
    expect(env.WARDEN_RELEASE_SHA256).toBe("e".repeat(64));
    expect(env.WARDEN_RELEASE_SEQ).toBe("15");
    expect(env.WARDEN_KERNEL_SHA256).toBe("f".repeat(64));
    expect(JSON.parse(env.WARDEN_INSTALL_PARAMS ?? "")).toHaveLength(3);
    expect(Object.hasOwn(env, "WARDEN_ACCEPTED_GAPS")).toBe(false);
    const withGaps = structuredClone(r.values) as { genesis: Record<string, string> };
    withGaps.genesis.acceptedGaps = "NO_TRAIL,NO_FLOW_LOGS";
    expect(consoleEnv(withGaps).WARDEN_ACCEPTED_GAPS).toBe("NO_TRAIL,NO_FLOW_LOGS");
  });
});
