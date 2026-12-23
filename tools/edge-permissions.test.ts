import { expect, it } from "vitest";
import { parseEgressConfig } from "../src/egress/config.js";
import { SCAN_REGIONS } from "../src/footprint/__fixtures__/uninstall.js";
import { assumeUninstallInstaller } from "../src/install/__fixtures__/uninstall-policy.js";
import { ecsValuesForRender, fullEnv } from "../src/install/__fixtures__/value-env.js";
import { gateDocs, gateRuntimeDocs } from "../src/install/gate-docs.js";
import { ecsDirectHosts } from "../src/runtime/ecs-workload-render.js";
import { uninstallGate } from "../src/setup/uninstall-gate.js";
import type { CfnValue } from "./cfn.js";
import { orgRefusalsFor } from "./edge-admin-fixture.js";
import { installerReaderActions } from "./handler-actions.js";
import {
  ACCOUNT,
  AUTHORITY,
  bucketPolicyOf,
  INSTALL,
  installedAnalyst,
  REGION,
  RELEASE,
  renderHub,
  role,
  STATE,
  s3,
  verdict,
} from "./installer-session-fixture.js";
import { INSTALL_VALUES, loadTemplate, placeholderDoc, scpDeniedBy, TEMPLATES } from "./policy-docs.js";
import { evaluate, type Policy } from "./policy-eval.js";
import { renderJson } from "./render-placeholders.js";
import { scannerDestinations } from "./scanner-destinations.js";

const values = {
  ...INSTALL_VALUES,
  HUB_ACCT: ACCOUNT,
  INSTALL_ID: INSTALL,
  REGION,
  IAC_DEPLOY_ROLE: "Wardensec-Deploy",
};
const orgRefusals = orgRefusalsFor(ACCOUNT, INSTALL, REGION, "1970-01-01T00:00:00Z");
const gate = TEMPLATES.find((t) => t.name === "gate");
if (!gate) throw new Error("missing gate template");
const gateMap = gate.map;
const resources = loadTemplate(gate).Resources as Record<
  string,
  { Properties: { Policies: { PolicyDocument: CfnValue }[]; PolicyDocument: CfnValue } }
>;
const policy = (doc: CfnValue) => renderJson(placeholderDoc(doc, gateMap), values, { strict: true }) as Policy;
const foundation = TEMPLATES.find((t) => t.name === "boundaries");
if (!foundation || !resources.RetireRole) throw new Error("missing retire policies");
const ceilings = loadTemplate(foundation).Resources as typeof resources;
const retireCeiling = ceilings.RetireBoundary;
if (!retireCeiling) throw new Error("missing administrator retirement boundary");
const retire = resources.RetireRole.Properties.Policies.map((p) => policy(p.PolicyDocument));
const boundary = renderJson(placeholderDoc(retireCeiling.Properties.PolicyDocument, foundation.map), values, {
  strict: true,
}) as Policy;
const nothing: Policy = { Version: "2012-10-17", Statement: [] };
const admin: Policy = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] };
const prefix = `wardensec/${INSTALL}/`;
const fn = `arn:aws:lambda:${REGION}:${ACCOUNT}:function:wardensec-gate-retire`;

async function sessionFor(operation: "plan" | "inventory" | "handoff" | "uninstall" | "snapshot" | "undo") {
  let sessionPolicy: Policy = nothing;
  const gate = uninstallGate(
    {
      account: ACCOUNT,
      region: REGION,
      partition: "aws",
      caller: `arn:aws:sts::${ACCOUNT}:assumed-role/Admin/you`,
      credentials: { accessKeyId: "ASIAEXAMPLE", secretAccessKey: "example-secret" },
      now: () => Date.parse("2026-11-21T00:00:00Z"),
      transport: (req) => {
        const request = new URLSearchParams(req.body.toString());
        sessionPolicy = JSON.parse(request.get("Policy") ?? "null") as Policy;
        return Promise.resolve(assumeUninstallInstaller(ACCOUNT, request));
      },
    },
    INSTALL,
    operation,
    operation === "plan" ? AUTHORITY : undefined,
  );
  await gate.authority.credentials();
  return sessionPolicy;
}

it.each([
  ["s3:ListBucket", s3(STATE), `${prefix}footprint/`],
  ["s3:GetObject", s3(STATE, `${prefix}footprint/01JA0000000000000000000000.json`), ""],
  ["s3:ListBucketVersions", s3(STATE), `${prefix}defend/ledger/`],
  ["s3:GetObjectVersion", s3(STATE, `${prefix}defend/head.json`), ""],
])("state read %s %s %s is refused for Admin and allowed through retire", (action, resource, prefix) => {
  const req = {
    action,
    resource,
    principal: role("Admin"),
    context: { "aws:SecureTransport": "true", "s3:prefix": prefix },
  };
  expect(evaluate(bucketPolicyOf(resource), admin, req, ACCOUNT).deniedBy).toContain("DenyEveryoneElse");
  const inside = {
    ...req,
    principal: role("Wardensec-Gate-Retire"),
    context: { ...req.context, "lambda:SourceFunctionArn": fn },
  };
  for (const layer of [{ ...nothing, Statement: retire.flatMap((p) => p.Statement) }, boundary]) {
    expect(evaluate(nothing, layer, inside, ACCOUNT).verdict).toBe("allow");
    expect(evaluate(bucketPolicyOf(resource), layer, inside, ACCOUNT).verdict).toBe("allow");
  }
  expect(orgRefusals(inside)).toEqual([]);
});
it.each(["plan", "inventory", "handoff", "uninstall", "snapshot", "undo"] as const)(
  "%s receives only the installer permissions its operation consumes",
  async (operation) => {
    const policy = await sessionFor(operation);
    if (operation === "plan" || operation === "uninstall") {
      const needed = new Set([
        "lambda:InvokeFunction",
        ...installerReaderActions("src/setup/a17-walk.ts", "setupLedgerSources"),
      ]);
      if (operation === "uninstall")
        for (const a of installerReaderActions("src/setup/uninstall/window-stop.ts", "pinnedManifest")) needed.add(a);
      expect(new Set(policy.Statement.flatMap((s) => s.Action ?? []))).toEqual(needed);
    }
    expect(Buffer.byteLength(JSON.stringify(policy))).toBeLessThanOrEqual(2048);
    if (operation === "plan")
      expect(
        evaluate(
          nothing,
          policy,
          {
            action: "s3:ListBucketVersions",
            resource: s3(AUTHORITY.replace(/g01$/, "g02")),
            principal: role("Wardensec-Installer"),
          },
          ACCOUNT,
        ).verdict,
      ).not.toBe("allow");
    for (const [action, resource, allowed] of [
      ["s3:ListBucketVersions", s3(AUTHORITY), operation !== "inventory"],
      ["s3:GetObjectVersion", s3(AUTHORITY, "r/000000000000.json"), operation !== "inventory"],
      ["s3:GetObjectVersion", s3(AUTHORITY, `uninstall/manifests/${"a".repeat(64)}`), operation === "uninstall"],
      ["s3:GetObjectVersion", s3(AUTHORITY, "uninstall/genesis-claim.json"), false],
      ["s3:GetObjectVersion", s3(AUTHORITY, "r/unrelated.json"), false],
      ["lambda:InvokeFunction", `${fn}:uninstall`, ["uninstall", "inventory", "plan", "undo"].includes(operation)],
      [
        "iam:ListRoleTags",
        role("Wardensec-Hub-ReadOnly"),
        ["uninstall", "plan", "snapshot", "undo"].includes(operation),
      ],
    ] as const) {
      const req = {
        action,
        resource,
        principal: role("Wardensec-Installer"),
        context: { "aws:userid": "AROAEXAMPLE:wardensec-install-uninstall-123" },
      };
      expect.soft(evaluate(nothing, policy, req, ACCOUNT).verdict === "allow", `${action} ${resource}`).toBe(allowed);
      if (allowed) {
        expect(verdict(req)).toBe("allow");
        expect(orgRefusals(req)).toEqual([]);
      }
      if (resource.endsWith("genesis-claim.json") || resource.endsWith("unrelated.json"))
        expect.soft(verdict(req)).not.toBe("allow");
      if (resource === s3(AUTHORITY) || resource.startsWith(`${s3(AUTHORITY)}/`))
        expect(
          evaluate(bucketPolicyOf(resource), admin, { ...req, principal: role("Admin") }, ACCOUNT).deniedBy,
        ).toContain("DenyEveryoneElse");
    }
  },
);
it.each(["eks", "ecs"] as const)(
  "the scanner's %s role and boundary permit the stored footprint's reads",
  (hosting) => {
    const identity = renderHub("ReadExtras", "StateBucket", STATE, "", { hosting });
    const denies = ["DenySecrets", "DenyDataPlane"].map((id) => renderHub(id, "StateBucket", STATE, "", { hosting }));
    const cap = renderJson(
      placeholderDoc(ceilings.Boundary?.Properties.PolicyDocument as CfnValue, {
        ...foundation.map,
        conditions: { ...foundation.map.conditions, IsEks: hosting === "eks", IsEcs: hosting === "ecs" },
      }),
      values,
      { strict: true },
    ) as Policy;
    for (const [action, resource] of [
      ["cloudformation:ListStacks", "*"],
      ["tag:GetResources", "*"],
      ["cloudformation:ListStackResources", `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-address/uuid`],
    ] as const) {
      const req = {
        action,
        resource,
        principal: role("Wardensec-Hub-ReadOnly"),
        context: { "aws:SourceIp": "198.51.100.1", "aws:ViaAWSService": "false" },
      };
      for (const deny of denies) expect(scpDeniedBy(deny, req)).toEqual([]);
      for (const layer of [identity, cap]) expect(evaluate(nothing, layer, req, ACCOUNT).verdict).toBe("allow");
    }
  },
);
const analyst = "wardensec-analyst";
const readerState = renderHub("StateBucketPolicy", "StateBucket", STATE, analyst);
const readerAuthority = renderHub("AuthorityBucketPolicy", "AuthorityBucket", AUTHORITY, analyst);
const hash = "a".repeat(64);

const { identity: analystGrants } = installedAnalyst();
it.each([
  ["show, cluster and verify --chain/--ledger/--expect-seal", "ListBucket", s3(STATE), readerState, "deny", "allow"],
  [
    "show, cluster and verify manifests",
    "GetObject",
    s3(STATE, `${prefix}runs/01JA0000000000000000000000.manifest.json`),
    readerState,
    "deny",
    "allow",
  ],
  ["assurance", "GetObject", s3(STATE, `${prefix}posture/assurance.json`), readerState, "deny", "allow"],
  ["verify --defend and version listings", "ListBucketVersions", s3(STATE), readerState, "deny", "implicit deny"],
  ["verify --defend head", "GetObjectVersion", s3(STATE, `${prefix}defend/head.json`), readerState, "deny", "allow"],
  [
    "authority, license and verify --defend anchors",
    "ListBucketVersions",
    s3(AUTHORITY),
    readerAuthority,
    "deny",
    "implicit deny",
  ],
  [
    "authority, license and verify --defend record",
    "GetObjectVersion",
    s3(AUTHORITY, "r/000000000000.json"),
    readerAuthority,
    "deny",
    "implicit deny",
  ],
  [
    "release derivation",
    "GetObject",
    s3(RELEASE, `gate/derived/${hash}.json`),
    bucketPolicyOf(s3(RELEASE)),
    "allow",
    "implicit deny",
  ],
  [
    "release manifest",
    "GetObject",
    s3(RELEASE, `sha256/${hash}`),
    bucketPolicyOf(s3(RELEASE)),
    "allow",
    "implicit deny",
  ],
] as const)("%s: %s with each workstation session", (_, verb, resource, bucket, ownerVerdict, analystVerdict) => {
  for (const [name, grants, expected] of [
    ["Admin", admin, ownerVerdict],
    [analyst, analystGrants, analystVerdict],
  ] as const) {
    const req = {
      principal: role(name),
      action: `s3:${verb}`,
      resource,
      context: { "aws:SecureTransport": "true", "aws:PrincipalAccount": ACCOUNT },
    };
    expect(evaluate(bucket, grants, req, ACCOUNT).verdict).toBe(expected);
    expect(orgRefusals(req)).toEqual([]);
  }
});

it("admits the footprint tagging client's destination only in the requested regions", async () => {
  const { egressHosts } = await import("../src/install/gate-docs.js");
  const hosts = egressHosts({
    region: REGION,
    proxiedRegions: ["eu-west-1"],
    endpointServices: [],
    workloadHosts: [],
    console: false,
    s3ControlAccounts: [],
  });
  for (const region of [REGION, "eu-west-1"]) expect(hosts.includes(`tagging.${region}.amazonaws.com`)).toBe(true);
  expect(hosts).not.toContain("tagging.us-west-1.amazonaws.com");
});

const scannerRoutes = SCAN_REGIONS.map((region) => scannerDestinations(REGION, region, ACCOUNT));
it.each(["eks", "ecs"] as const)(
  "serves every installed full, hourly and tick scanner destination on %s",
  (hosting) => {
    const env = fullEnv(ACCOUNT);
    if (!env.outputs.hub) throw new Error("missing hub outputs");
    (env.outputs.hub as Record<string, string>).ProxiedRegions = SCAN_REGIONS.join(",");
    if (hosting === "ecs") {
      env.estate["network.endpointServices"] = { ok: true, value: [] };
      env.outputs.edge = {
        ValuesForRender: JSON.stringify(ecsValuesForRender).replaceAll(ecsValuesForRender.account, ACCOUNT),
      };
      env.outputs.runtime = { EdgeSubnetCidrs: ecsValuesForRender.edge_subnet_cidrs.join(",") };
    }
    const docs = hosting === "eks" ? gateDocs(env) : gateRuntimeDocs({ ...env, context: { ...env.context, hosting } });
    if (!docs.ok) throw new Error(docs.reasons.join(", "));
    const parsed = parseEgressConfig(docs.docs.egressConfig["egress.json"] ?? "");
    if (!parsed.ok) throw new Error(parsed.reason);
    const direct = new Set([
      `s3.${REGION}.amazonaws.com`,
      ...(hosting === "eks" ? [`sts.${REGION}.amazonaws.com`] : []),
      ...(hosting === "ecs" ? ecsDirectHosts(REGION) : []),
    ]);
    expect([...parsed.config.hosts.keys()].filter((host) => host.startsWith("bedrock."))).toEqual([
      `bedrock.${REGION}.amazonaws.com`,
    ]);
    for (const destinations of scannerRoutes)
      for (const [source, host] of destinations) {
        // Signed invocations use the private endpoint. The flow-log sensor is off in this installation.
        if (/^(bedrock-runtime|athena)\./.test(host)) {
          expect(parsed.config.hosts.has(host), `${source}: ${host}`).toBe(false);
        } else expect.soft(direct.has(host) || parsed.config.hosts.has(host), `${source}: ${host}`).toBe(true);
      }
  },
);
