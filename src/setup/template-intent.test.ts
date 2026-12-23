import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { readChart } from "../chart/render.js";
import { FakeCluster } from "../gate/kube/__fixtures__/apiserver-defaults.js";
import { adoptableNewborn, CONTENT_ADDRESSED_CONFIG } from "../gate/kube/plan.js";
import { refOf } from "../install/kube/client.js";
import type { ChangeRow } from "./changeset.js";
import {
  renderSetupChart,
  setupChartDifference,
  setupChartLines,
  setupChartMatches,
  setupChartNewborns,
  setupChartObjects,
} from "./kube-apply.js";
import {
  createMatches,
  existingTargets,
  resourceDifferences,
  resourceLines,
  templateResources,
} from "./template-intent.js";

const scope = { account: "111122223333", region: "us-east-1", partition: "aws" };
const template = (name: string) => readFileSync(`infra/cloudformation/wardensec-${name}.yaml`);
const sg = "sg-0123456789abcdef0";

describe("approval follows the resources in the verified input", () => {
  it("binds all three measurement resources to the administrator's base approval", () => {
    const base = templateResources(template("base"), { InstallerTrust: "role", OperatorRoles: "existing" }, scope);
    expect(
      base
        .filter((row) => row.logicalId.startsWith("GateMeasurement"))
        .map((row) => row.logicalId)
        .sort(),
    ).toEqual(["GateMeasurementBoundary", "GateMeasurementPolicy", "GateMeasurementRole"]);
    for (const Hosting of ["eks", "ecs"]) {
      const gate = templateResources(template("gate"), { Hosting, GateBootstrap: "yes", GateZipKey: "stock" }, scope);
      expect(gate.filter((row) => row.logicalId.startsWith("GateMeasurement")).map((row) => row.logicalId)).toEqual([
        "GateMeasurementAccess",
      ]);
    }
  });
  it("discloses the conditional access grants and the exact cluster security group", () => {
    const gate = template("gate");
    const eks = templateResources(
      gate,
      {
        Hosting: "eks",
        ClusterName: "shared-production",
        ClusterSecurityGroupId: sg,
        GateBootstrap: "yes",
        GateZipKey: "stock",
      },
      scope,
    );
    const ecs = templateResources(gate, { Hosting: "ecs", GateBootstrap: "yes", GateZipKey: "stock" }, scope);
    const writes = resourceLines(existingTargets(eks)).join("\n");
    expect(writes).not.toContain(`GroupId="${sg}"`);
    expect(writes).toContain('ClusterName="shared-production"');
    expect(writes).not.toContain("AmazonEKSClusterAdminPolicy");
    expect(writes).toContain("wardensec-gate");
    expect(writes).toContain("arn:aws:iam::111122223333:role/Wardensec-Gate-Kube");
    expect(eks.map((row) => row.logicalId)).not.toContain("ClusterAdmitsHands");
    expect(ecs.map((row) => row.logicalId)).not.toContain("ClusterAdmitsHands");
    expect(ecs.map((row) => row.logicalId)).not.toContain("HandsAccessEntry");

    const signIn = templateResources(
      template("base-sign-in"),
      { Hosting: "eks", ClusterName: "shared-production" },
      scope,
    );
    expect(signIn.filter((row) => row.type === "AWS::EKS::PodIdentityAssociation")).toEqual([
      {
        logicalId: "ConsolePodIdentity",
        type: "AWS::EKS::PodIdentityAssociation",
        retains: false,
        targets: {
          ClusterName: "shared-production",
          Namespace: "wardensec",
          ServiceAccount: "wardensec-console",
          RoleArn: "arn:aws:iam::111122223333:role/wardensec-pod-console",
          TargetRoleArn: "arn:aws:iam::111122223333:role/Wardensec-Console",
        },
      },
      {
        logicalId: "ScannerPodIdentity",
        type: "AWS::EKS::PodIdentityAssociation",
        retains: false,
        targets: {
          ClusterName: "shared-production",
          Namespace: "wardensec",
          ServiceAccount: "wardensec",
          RoleArn: "arn:aws:iam::111122223333:role/wardensec-pod-scanner",
          TargetRoleArn: "arn:aws:iam::111122223333:role/Wardensec-Hub-ReadOnly",
        },
      },
    ]);
  });

  it("carries the route destination and the add-on permissions from the template to the existing-resource disclosure", () => {
    const rows = templateResources(
      Buffer.from(`
Resources:
  CustomerRoute:
    Type: AWS::EC2::Route
    Properties:
      RouteTableId: rtb-existing
      DestinationIpv6CidrBlock: 2001:db8::/64
      TransitGatewayId: tgw-existing
  CustomerAddon:
    Type: AWS::EKS::Addon
    Properties:
      ClusterName: shared-production
      AddonName: vpc-cni
      AddonVersion: v1.20.0-eksbuild.1
      ResolveConflicts: PRESERVE
      ServiceAccountRoleArn: arn:aws:iam::111122223333:role/vpc-cni
`),
      {},
      scope,
    );
    const shown = resourceLines(existingTargets(rows)).join("\n");
    expect(shown).toContain('DestinationIpv6CidrBlock="2001:db8::/64" TransitGatewayId="tgw-existing"');
    expect(shown).toContain('AddonVersion="v1.20.0-eksbuild.1" ResolveConflicts="PRESERVE"');
    expect(shown).toContain('ServiceAccountRoleArn="arn:aws:iam::111122223333:role/vpc-cni"');
  });

  it("refuses an unexpected, missing, duplicated or replaced CloudFormation row", () => {
    const rows = templateResources(template("address"), { WhereDnsLives: "elsewhere" }, scope);
    expect(rows.length).toBeGreaterThan(0);
    const actual = rows.map(
      (r): ChangeRow => ({
        action: "Add",
        logicalId: r.logicalId,
        resourceType: r.type,
        replacement: "",
      }),
    );
    const first = actual[0] as ChangeRow;
    expect(createMatches(rows, [...actual].reverse())).toBe(true);
    for (const drift of [
      actual.slice(1),
      [...actual, first],
      [{ ...first, logicalId: "Surprise" }, ...actual.slice(1)],
      [{ ...first, replacement: "Conditional" as const }, ...actual.slice(1)],
      [{ ...first, action: "Modify" }, ...actual.slice(1)],
    ])
      expect(createMatches(rows, drift)).toBe(false);
  });

  it("computes stack inventory for actual conditional Watch resources", () => {
    const hub = template("hub");
    const params = {
      Hosting: "ecs",
      ClusterAuditLogGroup: "",
      LogProfile: "true",
      TrailLogGroupInAccount: "false",
      EndpointIngressCidr: "10.0.0.0/16",
      RouteTableIds: "",
      ReuseS3EndpointId: "vpce-12345678",
      ChecksCodeVersion: "version1",
      ManagementAccount: "false",
    };
    const none = templateResources(hub, params, scope).map((r) => r.logicalId);
    const withTrail = templateResources(hub, { ...params, TrailLogGroupInAccount: "true" }, scope);
    expect(none).toContain("NoticeTopic");
    expect(none).not.toContain("PagerTopic");
    expect(none).not.toContain("S3Endpoint");
    const gate = template("gate");
    const bootstrap = { Hosting: "ecs", GateBootstrap: "yes", GateZipKey: "stock" };
    const pager = templateResources(gate, bootstrap, scope).map((r) => r.logicalId);
    expect(pager).toContain("PagerTopic");
    expect(pager).not.toContain("PagerSubscription");
    const subscribed = templateResources(gate, { ...bootstrap, PagerEmail: "ops@example.com" }, scope);
    expect(subscribed.map((r) => r.logicalId)).toContain("PagerSubscription");
    expect(withTrail.length).toBeGreaterThan(none.length);
  });

  it("includes cluster-scoped policies before namespaced objects and refuses extra writes", () => {
    const expected = setupChartObjects(readChart("charts/wardensec"), "standard");
    const lines = setupChartLines(expected);
    expect(lines[0]).toContain("cluster scope");
    expect(lines.find((line) => line.includes("ValidatingAdmissionPolicy wardensec-images"))).toContain(
      "admission selector",
    );
    expect(lines.join("\n")).toContain("TargetGroupBinding wardensec-console");
    const actual = expected.map((o) => ({
      ...o,
      name: o.name.replace("<content digest>", "f".repeat(16)),
      action: "create" as const,
    }));
    const first = actual[0];
    if (first === undefined) throw new Error("Chart produced no objects");
    expect(setupChartMatches(expected, actual)).toBe(true);
    expect(setupChartMatches(expected, [{ ...first, action: "modify" }, ...actual.slice(1)])).toBe(false);
    expect(setupChartMatches(expected, [...actual, { ...first, name: "customer-policy" }])).toBe(false);
  });
});

it("shows an unrecorded newborn as an adoption of exactly its UID and holds the install service's plan to it", async () => {
  const chart = readChart("charts/wardensec");
  const objects = renderSetupChart(chart, "standard");
  const namespace = objects.find((o) => o.kind === "Namespace");
  const service = objects.find((o) => o.kind === "Service");
  if (!namespace || !service) throw new Error("Chart produced no Service");
  const cluster = new FakeCluster();
  cluster.put(namespace);
  const read = (ref: Parameters<FakeCluster["get"]>[0]) => cluster.get(ref);
  const name = refOf(service).name;
  cluster.put(service);
  expect(await setupChartNewborns(chart, "standard", read)).toEqual({});
  const fresh = new FakeCluster();
  fresh.put(namespace);
  const created = await fresh.create(service);
  if (!created.ok) throw new Error("fixture create failed");
  const uid = String((created.object.metadata as Record<string, unknown>).uid);
  const newborns = await setupChartNewborns(chart, "standard", (ref) => fresh.get(ref));
  expect(newborns).toEqual({ [`Service/wardensec/${name}`]: uid });
  const defaultAccount = {
    uid: "55555555-5555-4555-8555-555555555555",
    fields: { automountServiceAccountToken: false as const, labels: {} },
    paths: [],
  };
  const expected = setupChartObjects(chart, "standard", {
    uids: {},
    releaseSha256: "a".repeat(64),
    defaultAccount,
    newborns,
  });
  const row = expected.find((o) => o.kind === "Service" && o.name === name);
  if (!row) throw new Error("missing Service row");
  expect(row).toMatchObject({ action: "adopt", liveUid: uid });
  expect(setupChartLines([row]).join("\n")).toContain(`adopt · UID ${uid}`);
  const planned = { kind: row.kind, namespace: row.namespace, name, action: "adopt" as const, live_uid: uid };
  expect(setupChartDifference([row], [planned])).toBeNull();
  expect(setupChartDifference([row], [{ ...planned, live_uid: "66666666-6666-4666-8666-666666666666" }])).toContain(
    "UID differs",
  );
  expect(setupChartDifference([row], [{ ...planned, action: "create" }])).toContain("action differs");
  expect(setupChartObjects(chart, "standard").find((o) => o.name === name)?.action).toBeUndefined();
});

it.each([
  ["Deployment", true],
  ["Service", true],
  ["ConfigMap", false],
] as const)("answers as the install service does for an unrecorded %s newborn (adopt: %s)", async (kind, adopt) => {
  const chart = readChart("charts/wardensec");
  const objects = renderSetupChart(chart, "standard");
  const namespace = objects.find((o) => o.kind === "Namespace");
  // The content-addressed ConfigMaps are the ones never adopted.
  const object = objects.find(
    (o) => o.kind === kind && (kind !== "ConfigMap" || CONTENT_ADDRESSED_CONFIG.test(refOf(o).name)),
  );
  if (!namespace || !object) throw new Error(`Chart produced no ${kind}`);
  expect(adoptableNewborn(refOf(object))).toBe(adopt);
  const cluster = new FakeCluster();
  cluster.put(namespace);
  const created = await cluster.create(object);
  if (!created.ok) throw new Error("fixture create failed");
  const uid = String((created.object.metadata as Record<string, unknown>).uid);
  const newborns = await setupChartNewborns(chart, "standard", (ref) => cluster.get(ref));
  const key = `${kind}/wardensec/${refOf(object).name}`;
  expect(Object.hasOwn(newborns, key)).toBe(adopt);
  if (!adopt) return;
  const row = setupChartObjects(chart, "standard", {
    uids: {},
    releaseSha256: "a".repeat(64),
    defaultAccount: {
      uid: "55555555-5555-4555-8555-555555555555",
      fields: { automountServiceAccountToken: false, labels: {} },
      paths: [],
    },
    newborns,
  }).find((o) => o.kind === kind && o.name === refOf(object).name);
  if (!row) throw new Error(`missing ${kind} row`);
  // The install service plans the same object as adopt with the same UID: a rerun never ends in "action differs".
  const planned = { kind, namespace: row.namespace, name: row.name, action: "adopt" as const, live_uid: uid };
  expect(setupChartDifference([row], [planned])).toBeNull();
});

it("plans no template whose writes a change set cannot name: nested stacks, custom resources, transforms", () => {
  const enc = (body: string) => new TextEncoder().encode(`AWSTemplateFormatVersion: '2010-09-09'\n${body}`);
  for (const body of [
    "Resources:\n  Child:\n    Type: AWS::CloudFormation::Stack\n",
    "Resources:\n  Hook:\n    Type: Custom::Anything\n",
    "Resources:\n  Hook:\n    Type: AWS::CloudFormation::CustomResource\n",
    "Transform: AWS::Serverless-2016-10-31\nResources:\n  Fn:\n    Type: AWS::Serverless::Function\n",
  ])
    expect(() => templateResources(enc(body), {}, scope)).toThrow();
  expect(templateResources(enc("Resources:\n  Topic:\n    Type: AWS::SNS::Topic\n"), {}, scope)).toEqual([
    { logicalId: "Topic", type: "AWS::SNS::Topic", retains: false, targets: {} },
  ]);
});

it("names changes to approved update targets before they can execute", () => {
  const row: ChangeRow = {
    action: "Modify",
    logicalId: "GateRole",
    resourceType: "AWS::IAM::Role",
    replacement: "False",
    targets: [{ Name: "Path", AfterValue: "/" }],
  };
  expect(resourceDifferences([row], [{ ...row, targets: [{ Name: "Path", AfterValue: "/other/" }] }])).toEqual([
    "GateRole",
  ]);
  expect(resourceDifferences([row], [row])).toEqual([]);
});

it("names the moved resource in a refreshed upgrade change set", async () => {
  const { upgradeStackDrift } = await import("./upgrade.js");
  const binding = {
    release: "release",
    template: "template",
    parameters: {},
    changesDigest: "old",
    changes: ["Modify GateRole (AWS::IAM::Role), replacement False"],
  };
  const approved = {
    plan_sha256: "plan",
    changed: true,
    executable: true,
    needs: [],
    blockers: [],
    grants: "none" as const,
    scanner_only: false,
    card: [],
    stackBinding: binding,
  };
  expect(upgradeStackDrift(approved, { ok: true, plan: approved })).toEqual([]);
  expect(
    upgradeStackDrift(approved, {
      ok: true,
      plan: { ...approved, stackBinding: { ...binding, changesDigest: "new" } },
    }),
  ).toEqual(binding.changes);
});

it("shows the A07 forwarding target and role when the signed template supplies the rule", () => {
  const bytes = Buffer.from(`
Parameters:
  HubRegion:
    Type: String
Resources:
  HubTrailGlobalAudit:
    Type: AWS::Events::Rule
    Properties:
      Name: wardensec-trail-hub-global-audit
      Targets:
        - Id: hub
          Arn: !Sub "arn:\${AWS::Partition}:events:\${HubRegion}:\${AWS::AccountId}:event-bus/wardensec-trail"
          RoleArn: !Sub "arn:\${AWS::Partition}:iam::\${AWS::AccountId}:role/Wardensec-Trail-Forward"
`);
  const rows = templateResources(bytes, { HubRegion: "eu-central-1" }, scope);
  expect(rows.map((row) => row.logicalId)).toEqual(["HubTrailGlobalAudit"]);
  expect(rows[0]?.targets.Targets).toContain("arn:aws:events:eu-central-1:111122223333:event-bus/wardensec-trail");
  expect(rows[0]?.targets.Targets).toContain("arn:aws:iam::111122223333:role/Wardensec-Trail-Forward");
});
