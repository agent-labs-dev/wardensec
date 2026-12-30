import { cpSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { sessionPolicy } from "../src/agent/credentials.js";
import { RELEASE_MODELS_LOCK } from "../src/checks/models.js";
import { INSTALL_CHECK_RETENTION_DAYS } from "../src/console/model/install-checks.js";
import { HUB_PARAMETERS_ADDED } from "../src/install/contract.js";
import { COUNTED_HITS_RETENTION_DAYS } from "../src/lane/counted-hits.js";
import { type Route, routeArns, routeOf } from "../src/model/bedrock-serving.js";
import { ACCEPTED_PARTITIONS, WardenConfig } from "../src/model/config.js";
import { STATE_KEY_CLASS, stateKeyClass, stateKeys, WRITE_ONCE_PREFIXES } from "../src/model/manifest.js";
import { RunProfile } from "../src/model/profile.js";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";
import { HEARTBEAT_REL } from "../src/verifier/heartbeat.js";
import { CURSOR_KEY } from "../src/verifier/intake/event-index.js";
import { referenceParallelStatements } from "./__fixtures__/policy-overlap-reference.js";
import { scannerReadActions } from "./capabilities/scanner.js";
import {
  type CfnObject,
  type CfnValue,
  extractPolicyDocuments,
  findPolicyDoc,
  findResource,
  iamSize,
  normalise,
  orgSizeBytes,
  parseTemplate,
} from "./cfn.js";
import { main } from "./check-iam-size.js";
import { type Policy as IamPolicy, evaluate as iamEvaluate } from "./defend-iam.js";
import { IAM_DOCUMENT_IDS, IAM_DOCUMENTS, iamDocument } from "./design.js";
import { DEFAULT_STACK_ID, templateNames } from "./estate-names.js";
import { type Statement as GrantStatement, evaluate as grantEvaluate } from "./lambda-grants.js";
import { sizedModelLaneDocs } from "./model-lane-sizes.js";
import {
  atLongest,
  BASE_MAP,
  CAPS,
  conditionCombinations,
  documentConditions,
  endpointParityIssues,
  GATE_PARTITIONS,
  HUB_TEMPLATE_MAP,
  INSTALL_VALUES,
  inPartition,
  loadOrgJson,
  loadTemplate,
  NOT_ESTATE_PINNED_ENDPOINTS,
  ORG_FILES,
  parityIssues,
  placeholderDoc,
  ROOT,
  readTemplateText,
  type SizedDoc,
  scpDeniedBy,
  sizedOrgDoc,
  sizedOrgDocs,
  sizedTemplateDocs,
  sizeIssues,
  TEMPLATE_LIMITS,
  TEMPLATES,
  type Template,
  templateQuotaIssues,
  templateSizes,
} from "./policy-docs.js";
import {
  accountOf,
  asList,
  type Policy as EvalPolicy,
  type Statement as EvalStatement,
  evaluate,
  evaluateEndpoint,
  glob,
  globsOverlap,
  parallelStatements,
} from "./policy-eval.js";
import { REPRESENTATIVE_VALUES, SPOKE_MAP as SPOKE_TEMPLATE_MAP } from "./policy-maps.js";
import { renderJson } from "./render-placeholders.js";
import {
  admittedArns,
  INSTALL_PLACEHOLDER,
  MEMBER_PLAN_KEY_PATTERN,
  WITNESS_KEY_PATTERN,
  WITNESS_ROLE_NAMES,
  writeOnceKeyPatterns,
} from "./state-bucket.js";

// Hub roles use the exact ceilings created by the administrator. Read those documents from their owner.
const foundationPolicies = [
  ...extractPolicyDocuments(loadTemplate(TEMPLATES.find((t) => t.name === "boundaries") as Template)),
  ...extractPolicyDocuments(loadTemplate(TEMPLATES.find((t) => t.name === "base") as Template)).filter((d) =>
    ["K8sBoundary", "SbomReadPolicy"].includes(d.logicalId),
  ),
];
const foundationKeys = extractPolicyDocuments(
  loadTemplate(TEMPLATES.find((t) => t.name === "base") as Template),
).filter((d) => d.logicalId === "SecretsKey" || d.logicalId === "SbomKey");
describe("infra policy documents (the design's IAM documents)", () => {
  const docs = [...sizedTemplateDocs(), ...sizedOrgDocs()];

  it("limits the hub Defend Kubernetes ceiling to cluster and private interface discovery", () => {
    const ceiling = docs.find((d) => d.template === "base" && d.logicalId === "K8sBoundary");
    expect(ceiling?.doc).toEqual({
      Version: "2012-10-17",
      Statement: [
        {
          Sid: "DefendK8sCeiling",
          Effect: "Allow",
          Action: ["eks:DescribeCluster", "ec2:DescribeNetworkInterfaces"],
          Resource: "*",
        },
      ],
    });
  });

  // A document that fits only with a sensor off fails the day the sensor is turned on: the size gate measures every
  // assignment of the conditions a document reads (the flow-log sensor's, among them).
  it("sizes each document at the largest rendering any assignment of its conditions gives", () => {
    const hub = TEMPLATES.find((t) => t.name === "hub") as (typeof TEMPLATES)[number];
    const t = loadTemplate(hub);
    for (const id of ["Boundary", "ReadExtras", "ReadFlowLogs"]) {
      const d = [...extractPolicyDocuments(t), ...foundationPolicies].find(
        (x) => x.logicalId === id && x.path === "PolicyDocument",
      );
      const on = renderJson(
        placeholderDoc(d?.doc as CfnValue, {
          ...hub.map,
          conditions: { ...hub.map.conditions, HasFlowLogBucket: true },
        }),
        INSTALL_VALUES,
        { strict: true },
      );
      const sized = docs.find((x) => x.template === (id === "Boundary" ? "boundaries" : "hub") && x.logicalId === id);
      expect(sized?.size, id).toBeGreaterThanOrEqual(iamSize(on));
      expect(iamSize(on), `${id} with the flow-log sensor on`).toBeLessThanOrEqual(CAPS.managedPolicy);
    }
    expect(documentConditions(findPolicyDoc(foundationPolicies, "Boundary"))).toContain("HasFlowLogBucket");
    // A document whose one branch overflows is caught whichever branch the map renders.
    const big = {
      "Fn::If": [
        "Wide",
        { Version: "2012-10-17", Statement: [{ Sid: "x".repeat(7000) }] },
        { Version: "2012-10-17", Statement: [] },
      ],
    };
    const combos = conditionCombinations(
      { refs: {}, getAtts: {}, conditions: { Wide: false } },
      documentConditions(big as CfnValue),
    );
    expect(combos.map((m) => m.conditions.Wide)).toEqual([false, true]);
    expect(Math.max(...combos.map((m) => iamSize(placeholderDoc(big as CfnValue, m))))).toBeGreaterThan(
      CAPS.managedPolicy,
    );
  });

  it("every document parses as a policy and fits its cap at representative size", () => {
    expect(docs.length).toBeGreaterThan(40);
    expect(sizeIssues(docs)).toEqual([]);
    const managed = docs.filter((d) => d.type === "AWS::IAM::ManagedPolicy");
    expect(managed.map((d) => `${d.template}/${d.logicalId}`).sort()).toEqual(
      [
        "applier/ApplierArtifactPins",
        "applier/ApplierBoundary",
        "applier/ApplierGrants",
        "applier/ApplierReadBoundary",
        "applier/ApplierReadGrants",
        "applier/BootstrapDeploymentBoundary",
        "applier/FuseClockBoundary",
        // Wardensec-Deploy's grants and timed Deny fuse, generated by tools/deploy-policy.ts into their own inline template.
        "base-deploy-ecs/DeployFusePolicy",
        "base-deploy-ecs/DeployPolicy1",
        "base-deploy-ecs/DeployPolicy2",
        "base-deploy-ecs/DeployPolicy3",
        "base-deploy-ecs/DeployPolicy4",
        "base-deploy-ecs/DeployPolicy5",
        "base-deploy-ecs/DeployPolicy6",
        "base-deploy-ecs/DeployPolicyDefend1",
        "base-deploy-ecs/EcsPreviewBoundary",
        "base-deploy/DeployFusePolicy",
        "base-deploy/DeployPolicy1",
        "base-deploy/DeployPolicy2",
        "base-deploy/DeployPolicy3",
        "base-deploy/DeployPolicy4",
        "base-deploy/DeployPolicy5",
        "base-deploy/DeployPolicy6",
        "base-deploy/DeployPolicyDefend1",
        "base-deploy/DeployPolicyDefend2",
        "base-sign-in/ConsolePodBoundary",
        "base-sign-in/ScannerPodBoundary",
        "base/ModelLaneBoundary",
        "base/DeployBoundary",
        "base/InstallerBoundary",
        "base/NodeBoundary",
        "base/SecretsReaderBoundary",
        "base-sign-in/SignerBoundary",
        "base/TrailForwardBoundary",
        "boundaries/VerifierBoundary",
        // the gate roles' ceiling.
        "base/FenceDenyPolicy",
        "base/GateMeasurementBoundary",
        "base/GateMeasurementPolicy",
        "base/MemberAdminBoundary",
        "gate/GateMeasurementAccess",
        "member-fence-admin/ExecutionBoundary",
        "member-fence-admin/FenceDenyPolicy",
        "member-fence-admin/MemberActBoundary",
        "member-fence-admin/MemberK8sBoundary",
        "member-fence-admin/MemberWriterBoundary",
        "gate/GateRegionalAuditPolicy",
        "boundaries/GateBoundary",
        "boundaries/RetireBoundary",
        // the advisory fetch function's ceiling.
        "boundaries/AdvisoriesBoundary",
        "boundaries/AgentInvokeBoundary",
        "boundaries/Boundary",
        // the checks function's own ceiling.
        "boundaries/ChecksBoundary",
        "boundaries/ConsoleBoundary",
        "hub/DenyDataPlane",
        "hub/DenySecrets",
        // on ECS only: the config Warden's tasks read at start.
        "hub/EcsBootRead",
        "boundaries/NotaryBoundary",
        "hub/ReadExtras",
        // the flow-log sensor's Athena queries, only while the install names a flow-log bucket.
        "hub/ReadFlowLogs",
        // the scanner's ledger key and undo ledger listing, beside ReadExtras at its cap.
        "hub/ReadLedger",
        // the SBOM export's ceiling, in the hub and in the member that administers Inspector.
        "boundaries/SbomBoundary",
        "base/SbomReadPolicy",
        // the forward role's ceiling, in the hub and in each member's global region.
        "member-defend/ActActions1",
        "member-defend/ActActions2",
        "member-defend/ActActions3",
        "member-defend/ActActions4",
        "member-defend/ActActions5",
        "boundaries/ActBoundary",
        "member-defend/ActBoundary",
        "member-defend/ActGuard",
        "member-defend/DenyAll",
        "member-defend/DenyAllBoundary",
        "boundaries/FenceWriterBoundary",
        "boundaries/EcsBoundary",
        "base/K8sBoundary",
        "member-defend/K8sBoundary",
        "member-defend/Perimeter",
        "member/Boundary",
        "member/DenyDataPlane",
        "member/DenySecrets",
        "member/ReadExtras",
        "member/SbomBoundary",
        "member/TrailForwardBoundary",
      ].sort(),
    );
    for (const d of managed) expect(d.size).toBeLessThanOrEqual(CAPS.managedPolicy);
    for (const d of docs.filter((x) => x.template === "org")) expect(d.size, d.logicalId).toBeLessThanOrEqual(d.cap);
  });

  // the fence writer's role is generated with the act role (tools/gen-defend-spoke.ts), so its trust and its policy are
  // sized with the rest, and the policy is the generator's, byte for byte once rendered.
  it("sizes the fence writer's generated role documents, and holds them to the generator", () => {
    const writer = docs.filter((d) => d.template === "member-defend" && d.logicalId === "FenceWriterRole");
    // review: the second policy denies the stack's named protected principals by their real ARNs.
    expect(writer.map((d) => d.path).sort()).toEqual([
      "AssumeRolePolicyDocument",
      "Policies[0].PolicyDocument",
      "Policies[1].PolicyDocument",
    ]);
    for (const d of writer) expect(sizeIssues([d])).toEqual([]);
    const text = JSON.stringify(writer.find((d) => d.path === "Policies[0].PolicyDocument")?.doc);
    for (const sid of ["Fence", "NeverProtected", "Log", "DecryptOwnEnvironment"])
      expect(text).toContain(`"Sid":"${sid}"`);
    expect(text).toContain("role/aws-reserved/*");
  });

  it("registers every IAM document of the install templates", () => {
    const ids = (template: string) =>
      docs
        .filter((d) => d.template === template)
        .map((d) => `${d.logicalId}.${d.path}`)
        .sort();
    // the address stack is the zone alone and carries no IAM document.
    expect(ids("address")).toEqual([]);
    expect(ids("edge")).toEqual(
      [
        "EdgeCertificateWatcherRule.EventPattern",
        "EdgeFirewallWatcherRule.EventPattern",
        "EdgeLoadBalancerWatcherRule.EventPattern",
        "EdgeLogBucketPolicy.PolicyDocument",
        "EdgePoolWatcherRule.EventPattern",
        "EdgeRegistrationNoSessionWatcherRule.EventPattern",
        "EdgeRegistrationWatcherRule.EventPattern",
        "EdgeRouteWatcherRule.EventPattern",
        "EdgeSecurityGroupWatcherRule.EventPattern",
        "EdgeTopicPolicy.PolicyDocument",
        // the signer function's role, and the watcher that pages on any change to the function.
        "EdgeSignerWatcherRule.EventPattern",
        "SignerRole.AssumeRolePolicyDocument",
        "SignerRole.Policies[0].PolicyDocument",
      ].sort(),
    );
    expect(ids("hub-global")).toContain("EdgeZoneWatcherRule.EventPattern");
    expect(ids("hub-global")).toContain("EdgeDomainWatcherRule.EventPattern");
  });

  it("carries the policy JSON verbatim (hub, spoke, SCP, RCP, bucket policy, global watcher, endpoint policies)", () => {
    expect(parityIssues()).toEqual([]);
  });

  it("interprets a literal commercial ARN symbolically only when the template unconditionally requires aws", () => {
    const root = makeTempDir("warden-partition-");
    try {
      const t = TEMPLATES.find((entry) => entry.name === "boundaries") as Template;
      mkdirSync(join(root, "infra", "cloudformation"), { recursive: true });
      const resource = {
        Type: "AWS::IAM::ManagedPolicy",
        Properties: {
          PolicyDocument: {
            Statement: [
              {
                Effect: "Allow",
                Action: "logs:PutLogEvents",
                Resource: { "Fn::Sub": "arn:aws:logs:${AWS::Region}:${AWS::AccountId}:log-group:own" },
              },
            ],
          },
        },
      };
      for (const [rule, prefix] of [
        [{}, "arn:aws:"],
        [
          { Assertions: [{ Assert: { "Fn::Contains": [["aws", "aws-us-gov"], { Ref: "AWS::Partition" }] } }] },
          "arn:aws:",
        ],
        [
          { RuleCondition: false, Assertions: [{ Assert: { "Fn::Contains": [["aws"], { Ref: "AWS::Partition" }] } }] },
          "arn:aws:",
        ],
        [
          { Assertions: [{ Assert: { "Fn::Contains": [["aws"], { Ref: "AWS::Partition" }] } }] },
          "arn:${AWS::Partition}:",
        ],
      ] as const) {
        writeFileSync(
          join(root, t.file),
          JSON.stringify({ Rules: { PartitionSupported: rule }, Resources: { Own: resource } }),
        );
        expect(JSON.stringify(loadTemplate(t, root).Resources)).toContain(prefix);
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("holds the templates to data/iam/documents.json: a document changed there is a parity issue", () => {
    const root = makeTempDir("warden-iam-oracle-");
    try {
      symlinkSync(join(ROOT, "infra"), join(root, "infra"));
      mkdirSync(join(root, "data", "iam"), { recursive: true });
      const docs = JSON.parse(readFileSync(join(ROOT, IAM_DOCUMENTS), "utf8")) as Record<string, unknown>;
      expect(Object.keys(docs)).toEqual([...IAM_DOCUMENT_IDS]);
      writeFileSync(join(root, IAM_DOCUMENTS), JSON.stringify(docs));
      expect(parityIssues(root)).toEqual([]);
      const rcp = docs["rcp-no-data"] as { Statement: unknown[] };
      writeFileSync(join(root, IAM_DOCUMENTS), JSON.stringify({ ...docs, "rcp-no-data": { ...rcp, Statement: [] } }));
      expect(parityIssues(root)).toEqual(["RCP Wardensec-NoData (§8.6): differs from data/iam/documents.json"]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("Deny G / ConfineToEstate render the endpoint and NAT pins as lists", () => {
    const denyG = docs.find((d) => d.logicalId === "DenySecrets" && d.template === "hub")?.doc as {
      Statement: {
        Sid: string;
        Condition?: {
          StringNotEqualsIfExists?: Record<string, string[]>;
          NotIpAddressIfExists?: Record<string, string[]>;
        };
      }[];
    };
    const g = denyG.Statement.find((s) => s.Sid === "GDenyOffEstateUse");
    expect(g?.Condition?.StringNotEqualsIfExists?.["aws:SourceVpce"]).toEqual(REPRESENTATIVE_VALUES.VPCE_IDS);
    expect(g?.Condition?.NotIpAddressIfExists?.["aws:SourceIp"]).toEqual(
      (REPRESENTATIVE_VALUES.NAT_EIP as string[]).map((ip) => `${ip}/32`),
    );
    const scp = docs.find((d) => d.logicalId === "scp")?.doc as {
      Statement: { Sid: string; Condition?: { StringNotEqualsIfExists?: Record<string, string[]> } }[];
    };
    const confine = scp.Statement.find((s) => s.Sid === "ConfineToEstate");
    expect(confine?.Condition?.StringNotEqualsIfExists?.["aws:SourceVpce"]).toHaveLength(17);
  });

  it("the size check is a real gate: an oversized or off-design document fails", () => {
    const fat = docs.map((d) => (d.logicalId === "Boundary" ? { ...d, size: CAPS.managedPolicy + 1 } : d));
    expect(sizeIssues(fat).some((i) => i.includes("Boundary") && i.includes("> cap"))).toBe(true);
    const notPolicy = [{ ...(docs[0] as (typeof docs)[number]), doc: { hello: "world" } }];
    expect(sizeIssues(notPolicy)[0]).toMatch(/not a policy document/);
    const scp = iamDocument<{ Statement: unknown[] }>("scp-guard");
    const shipped = loadOrgJson("scp") as { Statement: unknown[] };
    expect(shipped.Statement).toHaveLength(scp.Statement.length);
  });

  // https://docs.aws.amazon.com/organizations/latest/userguide/orgs_reference_limits.html: an SCP holds 10,240
  // characters, an RCP 5,120 and the resource-based delegation policy 40,000; IAM's managed policy stays 6,144.
  it("caps each organization policy at its own type's quota, and managed policies at 6,144", () => {
    expect(CAPS.serviceControlPolicy).toBe(10240);
    expect(CAPS.resourceControlPolicy).toBe(5120);
    expect(CAPS.delegationPolicy).toBe(40000);
    expect(CAPS.managedPolicy).toBe(6144);
    expect("organizations" in CAPS).toBe(false);
    const org = sizedOrgDocs();
    const capOf = (id: string) => org.find((d) => d.logicalId === id);
    for (const id of ["scp", "install", "scp-hub", "scp-member"]) {
      expect(capOf(id)?.type, id).toBe("SERVICE_CONTROL_POLICY");
      expect(capOf(id)?.cap, id).toBe(10240);
    }
    expect(capOf("rcp")?.type).toBe("RESOURCE_CONTROL_POLICY");
    expect(capOf("rcp")?.cap).toBe(5120);
    expect(capOf("delegation")?.type).toBe("DELEGATION_POLICY");
    expect(capOf("delegation")?.cap).toBe(40000);
    expect(org.map((d) => d.logicalId).sort()).toEqual([...Object.keys(ORG_FILES), "scp-hub", "scp-member"].sort());
  });

  it.each(["", "V2"])("catches an SCP overrun at deploy suffix %j with either parameter set", (suffix) => {
    const values = { ...INSTALL_VALUES, CLUSTER: "example" };
    const longest = atLongest(values).CLUSTER;
    const cluster = suffix === "" ? longest : values.CLUSTER;
    const resources = Array.from(
      { length: 128 },
      (_, i) => `arn:aws:s3:::example-bucket/padding-${i}/${"x".repeat(64)}`,
    );
    const sized = sizedOrgDoc(
      { logicalId: "guard", path: "guard.json", type: "SERVICE_CONTROL_POLICY" },
      values,
      (v) => ({
        Version: "2012-10-17",
        Statement: [
          {
            Sid: "Guard",
            Effect: "Deny",
            Action: "s3:GetObject",
            Resource: v.CLUSTER === cluster && v.DEPLOY_ROLE_SUFFIX === suffix ? resources : "*",
          },
        ],
      }),
    );
    expect(sized.size).toBeGreaterThan(CAPS.serviceControlPolicy);
    expect(sizeIssues([sized])).toEqual([`org/guard.guard.json: ${sized.size} > cap ${CAPS.serviceControlPolicy}`]);
  });

  // Every partition AWS names. The gate's set is read from the config schema, never written beside it: a partition the
  // schema accepts is one the product installs into, so every document must be measured there.
  const KNOWN_PARTITIONS = [
    "aws",
    "aws-cn",
    "aws-us-gov",
    "aws-iso",
    "aws-iso-b",
    "aws-iso-e",
    "aws-iso-f",
    "aws-eusc",
  ];
  const schemaAccepts = (p: string) => WardenConfig.shape.partition.safeParse(p).success;
  const arnsIn = (doc: unknown) => JSON.stringify(doc).split("arn:aws:").length - 1;
  // A partition's ARNs are longer than aws's by the difference in the partition names.
  const longerBy = (p: string) => p.length - "aws".length;

  it("measures every document in exactly the partitions the config schema accepts", () => {
    expect([...GATE_PARTITIONS].sort()).toEqual(KNOWN_PARTITIONS.filter(schemaAccepts).sort());
    expect([...GATE_PARTITIONS].sort()).toEqual([...ACCEPTED_PARTITIONS].sort());
    for (const p of ACCEPTED_PARTITIONS) expect(schemaAccepts(p), p).toBe(true);
    expect(schemaAccepts("aws-us-gov")).toBe(false);
    // An organisation document is measured with the given values and with the organisation stack's at their longest.
    const longest = new Map(sizedOrgDocs(atLongest(INSTALL_VALUES)).map((d) => [d.logicalId, d.doc]));
    for (const d of docs.filter((x) => x.template === "org"))
      expect(d.size, d.logicalId).toBe(
        Math.max(
          ...[d.doc, longest.get(d.logicalId)].flatMap((doc) =>
            GATE_PARTITIONS.map((p) => orgSizeBytes(doc) + longerBy(p) * arnsIn(doc)),
          ),
        ),
      );
    for (const d of docs.filter((x) => x.template !== "org"))
      for (const p of GATE_PARTITIONS)
        expect(d.size, `${d.template}/${d.logicalId}.${d.path} ${p}`).toBeGreaterThanOrEqual(
          iamSize(d.doc) + longerBy(p) * arnsIn(d.doc),
        );
  });

  it("measures a partition added to the set it is given, in the templates' and the organization documents", () => {
    const gov = inPartition(INSTALL_VALUES, "aws-us-gov");
    expect(gov.P).toBe("aws-us-gov");
    expect(JSON.stringify(gov)).not.toContain("arn:aws:");
    expect(Object.keys(gov).sort()).toEqual(Object.keys(INSTALL_VALUES).sort());
    expect(inPartition(INSTALL_VALUES, "aws")).toEqual(INSTALL_VALUES);
    const wider = [...GATE_PARTITIONS, "aws-us-gov"];
    const key = (d: SizedDoc) => `${d.template}/${d.logicalId}.${d.path}` as const;
    const inGateSet = new Map(docs.map((d) => [key(d), d.size]));
    const added = [...sizedTemplateDocs(INSTALL_VALUES, ROOT, wider), ...sizedOrgDocs(INSTALL_VALUES, ROOT, wider)];
    const longest = new Map(sizedOrgDocs(atLongest(INSTALL_VALUES), ROOT, wider).map((d) => [d.logicalId, d.doc]));
    expect(added.map(key).sort()).toEqual([...inGateSet.keys()].sort());
    const govDocs = new Map(
      TEMPLATES.flatMap((t) =>
        extractPolicyDocuments(loadTemplate(t)).map(
          (d) =>
            [
              `${t.name}/${d.logicalId}.${d.path}`,
              renderJson(placeholderDoc(d.doc, t.map), gov, { strict: true }),
            ] as const,
        ),
      ),
    );
    let grew = 0;
    for (const d of added) {
      const before = inGateSet.get(key(d)) as number;
      expect(d.size, key(d)).toBeGreaterThanOrEqual(before);
      if (d.template === "org") {
        const long = longest.get(d.logicalId);
        const each = [d.doc, long].map((doc) => orgSizeBytes(doc) + 7 * arnsIn(doc));
        expect(d.size, key(d)).toBe(Math.max(...each));
      } else {
        // Literal commercial ARNs do not expand when the template is rendered in another partition.
        expect(govDocs.has(key(d)), key(d)).toBe(true);
        expect(d.size, key(d)).toBeGreaterThanOrEqual(iamSize(govDocs.get(key(d))));
      }
      if (d.size > before) grew++;
    }
    expect(grew).toBeGreaterThan(0);
    expect(() => sizedTemplateDocs(INSTALL_VALUES, ROOT, [])).toThrow(/no partition/);
    expect(() => sizedOrgDocs(INSTALL_VALUES, ROOT, [])).toThrow(/no partition/);
  });

  it("the organization caps are a real gate, in every partition of the set it measures", () => {
    const root = makeTempDir("wd-org-caps-");
    try {
      cpSync(join(ROOT, "infra/org"), join(root, "infra/org"), { recursive: true });
      // n Deny statements, each naming one ARN in the placeholder partition.
      const padded = (n: number, rcp: boolean) => ({
        Version: "2012-10-17",
        Statement: Array.from({ length: n }, (_, i) => ({
          Sid: `P${i}`,
          Effect: "Deny",
          ...(rcp ? { Principal: "*" } : {}),
          Action: "s3:GetObject",
          Resource: `arn:<P>:s3:::padding-${String(i).padStart(4, "0")}/*`,
        })),
      });
      const sizeIn = (doc: unknown, partitions: readonly string[]) =>
        Math.max(
          ...partitions.map((p) => orgSizeBytes(renderJson(doc, inPartition(INSTALL_VALUES, p), { strict: true }))),
        );
      const inAws = (doc: unknown) => sizeIn(doc, ["aws"]);
      const smallest = (rcp: boolean, over: number, partitions: readonly string[]) => {
        let n = 1;
        while (sizeIn(padded(n, rcp), partitions) <= over) n++;
        return padded(n, rcp);
      };
      const write = (name: keyof typeof ORG_FILES, doc: unknown) =>
        writeFileSync(join(root, ORG_FILES[name]), JSON.stringify(doc));
      const issuesFor = (id: string, partitions: readonly string[] = GATE_PARTITIONS) =>
        sizeIssues(sizedOrgDocs(INSTALL_VALUES, root, partitions)).filter((i) => i.startsWith(`org/${id}.`));

      // In the gate's own set: an RCP past 5,120 fails, and one statement fewer passes.
      const rcpOver = smallest(true, 5120, GATE_PARTITIONS);
      write("rcp", rcpOver);
      expect(issuesFor("rcp")).toEqual([`org/rcp.${ORG_FILES.rcp}: ${sizeIn(rcpOver, GATE_PARTITIONS)} > cap 5120`]);
      write("rcp", padded(rcpOver.Statement.length - 1, true));
      expect(issuesFor("rcp")).toEqual([]);

      // A set given aws-us-gov measures it: an RCP that fits 5,120 in aws fails there, and passes in the gate's set.
      const wider = [...GATE_PARTITIONS, "aws-us-gov"];
      const govOver = smallest(true, 5120, wider);
      expect(inAws(govOver)).toBeLessThanOrEqual(5120);
      write("rcp", govOver);
      expect(issuesFor("rcp", wider)).toEqual([`org/rcp.${ORG_FILES.rcp}: ${sizeIn(govOver, wider)} > cap 5120`]);
      if (!GATE_PARTITIONS.includes("aws-us-gov")) expect(issuesFor("rcp")).toEqual([]);

      // An SCP past 5,120 passes up to 10,240, and fails past it in the set given.
      const scpFits = smallest(false, 5120, GATE_PARTITIONS);
      write("install", scpFits);
      expect(issuesFor("install")).toEqual([]);
      const scpOver = smallest(false, 10240, GATE_PARTITIONS);
      write("install", scpOver);
      expect(issuesFor("install")).toEqual([
        `org/install.${ORG_FILES.install}: ${sizeIn(scpOver, GATE_PARTITIONS)} > cap 10240`,
      ]);
      const scpGovOver = smallest(false, 10240, wider);
      expect(inAws(scpGovOver)).toBeLessThanOrEqual(10240);
      write("install", scpGovOver);
      expect(issuesFor("install", wider)).toEqual([
        `org/install.${ORG_FILES.install}: ${sizeIn(scpGovOver, wider)} > cap 10240`,
      ]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("every template fits CloudFormation's quotas, and the quota check is a real gate", () => {
    const sizes = templateSizes();
    expect(sizes.map((s) => s.template)).toEqual([
      "hub",
      "hub-global",
      "member",
      "address",
      "edge",
      "base",
      "applier",
      "release",
      "release-foundation",
      "gate",
      "defend",
      "member-defend",
      "base-deploy",
      "base-deploy-ecs",
      "base-sign-in",
      "boundaries",
      "member-fence-admin",
    ]);
    expect(templateQuotaIssues(sizes)).toEqual([]);
    const edge = sizes.find((s) => s.template === "edge");
    expect(edge?.bytes, `edge template ${edge?.bytes} bytes`).toBeLessThanOrEqual(TEMPLATE_LIMITS.s3Bytes);
    const over = sizes.map((s) =>
      s.template === "edge" ? { ...s, bytes: TEMPLATE_LIMITS.s3Bytes + 1, resources: 501, longestDefault: 4097 } : s,
    );
    expect(templateQuotaIssues(over)).toEqual([
      "edge: 1000001 bytes > 1000000",
      "edge: 501 resources > 500",
      "edge: a parameter default of 4097 bytes > 4096",
    ]);
  });

  // The gate now reads every handler's own code for its grants (tools/lambda-grants.ts rule 3): a TypeScript program.
  // Under load this took 219.4 s. The CLI checks the complete policy document and CloudFormation template inventory.
  it("the CLI exits 0 on the shipped repo and prints each template's size", { timeout: 660_000 }, () => {
    let out = "";
    expect(main(["--verbose"], (s) => (out += s))).toBe(0);
    expect(out).toMatch(/documents and 17 templates checked, 0 issue/);
    expect(out).toMatch(/ \/ 1000000 bytes {2}edge template: \d+ resources, 47 parameters, 18 outputs/);
    expect(out).toMatch(/ \/ 1000000 bytes {2}address template: \d+ resources, 4 parameters, 5 outputs/);
  });
});

describe("the console behind ConsoleEnabled", () => {
  type Statement = {
    Sid?: string;
    Effect: string;
    Principal?: unknown;
    Action?: unknown;
    Resource?: unknown;
    NotResource?: unknown;
    Condition?: Record<string, Record<string, unknown>>;
  };
  type Policy = { Version: string; Statement: Statement[] };
  const template = loadTemplate(TEMPLATES[0] as Template);
  const hub = [...extractPolicyDocuments(template), ...foundationPolicies, ...foundationKeys];
  const on: typeof HUB_TEMPLATE_MAP = {
    ...HUB_TEMPLATE_MAP,
    conditions: { ...HUB_TEMPLATE_MAP.conditions, CreateConsole: true, HasFlowLogBucket: true },
  };
  const doc = (id: string, path = "PolicyDocument", map: typeof HUB_TEMPLATE_MAP = on): Policy =>
    placeholderDoc(findPolicyDoc(hub, id, path), map) as Policy;
  const bucket = "arn:<P>:s3:::<STATE_BUCKET>";
  const role = "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Console";

  it("defaults off; on, the role and its Pod Identity association in the wardensec namespace, and no console secret", () => {
    const parameters = template.Parameters as CfnObject;
    expect(parameters.ConsoleEnabled).toMatchObject({ Default: "false", AllowedValues: ["true", "false"] });
    for (const spec of HUB_PARAMETERS_ADDED) {
      expect(parameters[spec.name], spec.name).toMatchObject({ Type: spec.type, Default: spec.default });
      if ("allowed" in spec) expect((parameters[spec.name] as CfnObject).AllowedValues).toEqual(spec.allowed);
    }
    expect((template.Conditions as CfnObject).CreateConsole).toEqual({
      "Fn::Equals": [{ Ref: "ConsoleEnabled" }, "true"],
    });
    expect((template.Conditions as CfnObject).CreateConsoleSecret).toBeUndefined();
    expect(findResource(template, "ConsoleRole").Condition).toBe("CreateConsole");
    // The hub makes no association: on EKS the administrator's sign-in stack links the console's account to the role;
    // on ECS the console's task role is the way to it.
    expect(() => findResource(template, "ConsolePodIdentityAssociation")).toThrow();
    expect((template.Conditions as CfnObject).ConsoleOnEks).toBeUndefined();
    const outputs = template.Outputs as Record<string, CfnObject>;
    expect(outputs.ConsoleRoleArn?.Condition).toBe("CreateConsole");
    for (const id of [
      "ConsoleSecret",
      "ConsoleSecretPolicy",
      "ConsoleSecretsReaderRole",
      "SinkSecret",
      "SinkSecretsReaderRole",
      "SlackTokenSecret",
      "SlackTokenSecretPolicy",
    ])
      expect(() => findResource(template, id), id).toThrow();
    for (const id of ["ConsoleSecretsReaderRoleArn", "ConsoleSecretArn", "SinkSecretsReaderRoleArn", "SinkSecretArn"])
      expect(outputs[id], id).toBeUndefined();
    // One namespace: the console's Pod Identity association, like the scanner's, is in wardensec, made untagged by the
    // administrator's sign-in stack on EKS only.
    const signIn = parseTemplate(readFileSync(join(ROOT, "infra/cloudformation/wardensec-base-sign-in.yaml"), "utf8"));
    expect(findResource(signIn, "ConsolePodIdentity")).toMatchObject({
      Condition: "IsEks",
      Properties: { Namespace: "wardensec", ServiceAccount: "wardensec-console" },
    });
    expect(findResource(signIn, "ScannerPodIdentity")).toMatchObject({
      Condition: "IsEks",
      Properties: { Namespace: "wardensec", ServiceAccount: "wardensec" },
    });
    for (const id of ["ConsolePodIdentity", "ScannerPodIdentity"])
      expect((findResource(signIn, id).Properties as CfnObject).Tags, id).toBeUndefined();
    expect(() => findResource(template, "PodIdentityAssociation")).toThrow();
  });

  it("off, the bucket policy and the secrets key stay as written; on, the role joins DenyEveryoneElse; the key has one reader", () => {
    expect(doc("StateBucketPolicy", "PolicyDocument", HUB_TEMPLATE_MAP).Statement.map((s) => s.Sid)).toEqual([
      "DenyHubControlWrites",
      "AnalystRO",
      "AnalystDefendVersions",
      "DenyReaderIntentKey",
      "AuditorReadsOnly",
      "RetireFootprintList",
      "RetireHoldsList",
      "RetireFootprintRead",
      "RetireHoldsRead",
      "RetireProgress",
      "RetireRecordWriter",
      "GateMemberPlanAction",
      "GateMemberPlanKey",
      // the policy-check runner's read went with PolicyCheckRoleName.
      "DenyEveryoneElse",
      "SignerHeartbeatOnly",
      "SignerHeartbeatObjectOnly",
      "DenyInsecureTransport",
      "DenyLockTamper",
      // the run-object statements and the Witness's, which now carries.
      "RunObjectsWriteOnce",
      "ModelAllowanceConditional",
      "ModelAllowanceNoDelete",
      "NoUnversionedDelete",
      "WitnessPublish",
      "WitnessNoOtherWrite",
      "InstallerOnlyPairs",
      "DenyHeadWithoutCondition",
      // the checks function writes its claims, once each, and nothing else.
      "DenyChecksPutOutsideClaims",
      "DenyClaimOverwrite",
      "VerifierRW",
      "VerifierWriteDefend",
      "DenyDefendWriteExceptVerifier",
      "DenyDefendOverwrite",
      "DenyCreatorHistoryOverwrite",
      "DenyCreatorHistoryPointerWithoutCondition",
      "DenyProposalOverwrite",
      "DenyDefendDelete",
      "DenyDefendPlanRead",
    ]);
    const everyoneElse = doc("StateBucketPolicy").Statement.find((s) => s.Sid === "DenyEveryoneElse");
    expect(everyoneElse?.Condition?.ArnNotLike?.["aws:PrincipalArn"]).toContain(role);
    for (const ecs of [false, true]) {
      const reader = doc("SecretsKey", "KeyPolicy", {
        ...on,
        conditions: { ...on.conditions, IsEcs: ecs },
      }).Statement.find((r) => r.Sid === "ReadersViaSecretsManager");
      expect(reader?.Principal).toEqual({ AWS: "arn:<P>:iam::<HUB_ACCT>:root" });
      expect(reader?.Condition).toEqual({
        ArnEquals: {
          "aws:PrincipalArn": ecs
            ? [
                "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Ecs-Exec-Scanner",
                "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Ecs-Exec-Worker",
              ]
            : "arn:<P>:iam::<HUB_ACCT>:role/wardensec-secrets-reader",
        },
        StringEquals: { "kms:ViaService": "secretsmanager.<REGION>.amazonaws.com" },
      });
    }
    // The console wrote the Slack token through a data-key grant; it writes no secret now, so the key policy grants it
    // no data key.
    expect(doc("SecretsKey", "KeyPolicy").Statement.map((s) => s.Sid)).not.toContain("ConsoleWritesViaSecretsManager");
    expect(JSON.stringify(doc("SecretsKey", "KeyPolicy"))).not.toContain(role);
  });

  it("the bucket policy makes the console's writes conditional and its deletes impossible", () => {
    const byId = new Map(doc("StateBucketPolicy").Statement.map((s) => [s.Sid, s]));
    expect(byId.get("RetireRecordWriter")).toEqual({
      Sid: "RetireRecordWriter",
      Effect: "Deny",
      Principal: "*",
      Action: ["s3:PutObject", "s3:DeleteObject", "s3:DeleteObjectVersion"],
      Resource: [
        `${bucket}/wardensec/<INSTALL_ID>/uninstall/preview.json`,
        `${bucket}/wardensec/<INSTALL_ID>/uninstall/*/progress.json`,
      ],
      Condition: { ArnNotEquals: { "aws:PrincipalArn": "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Gate-Retire" } },
    });
    expect(byId.get("ConsoleRO")).toEqual({
      Sid: "ConsoleRO",
      Effect: "Allow",
      Principal: { AWS: role },
      Action: ["s3:GetObject", "s3:GetObjectVersion", "s3:ListBucket"],
      Resource: [bucket, `${bucket}/wardensec/*`],
    });
    // A decision, enrolment or head is the notary's to write. A pairing candidate can only be completed by setup.
    const pair = `${bucket}/wardensec/<INSTALL_ID>/pair/*`;
    const writable = [
      `${bucket}/wardensec/*/console/runs/*`,
      `${bucket}/wardensec/<INSTALL_ID>/console/install-checks/*/slot-*.json`,
      `${bucket}/wardensec/*/console/intent-key.json`,
      `${bucket}/${MEMBER_PLAN_KEY_PATTERN}`,
      pair,
    ];
    const gate = { ArnEquals: { "aws:PrincipalArn": "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Gate" } };
    expect(byId.get("GateMemberPlanAction")).toEqual({
      Sid: "GateMemberPlanAction",
      Effect: "Deny",
      Principal: "*",
      NotAction: "s3:GetObject",
      Resource: [bucket, `${bucket}/*`],
      Condition: gate,
    });
    expect(byId.get("GateMemberPlanKey")).toEqual({
      Sid: "GateMemberPlanKey",
      Effect: "Deny",
      Principal: "*",
      Action: "s3:GetObject",
      NotResource: `${bucket}/${MEMBER_PLAN_KEY_PATTERN}`,
      Condition: gate,
    });
    expect(byId.get("InstallerOnlyPairs")).toEqual({
      Sid: "InstallerOnlyPairs",
      Effect: "Deny",
      Principal: "*",
      Action: "s3:*",
      NotResource: pair,
      Condition: { ArnEquals: { "aws:PrincipalArn": "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Installer" } },
    });
    expect(byId.get("ConsoleWrite")).toEqual({
      Sid: "ConsoleWrite",
      Effect: "Allow",
      Principal: { AWS: role },
      Action: "s3:PutObject",
      Resource: writable,
    });
    expect(byId.get("DenyConsolePutOutsideConsole")).toEqual({
      Sid: "DenyConsolePutOutsideConsole",
      Effect: "Deny",
      Principal: "*",
      Action: "s3:PutObject",
      NotResource: writable,
      Condition: { ArnLike: { "aws:PrincipalArn": role } },
    });
    expect(byId.get("DenyDecisionOverwrite")).toEqual({
      Sid: "DenyDecisionOverwrite",
      Effect: "Deny",
      Principal: "*",
      Action: "s3:PutObject",
      Resource: `${bucket}/wardensec/*/console/decisions/*`,
      Condition: { StringNotEqualsIfExists: { "s3:if-none-match": "*" } },
    });
    // The intent key lands once and is never rewritten (console/intentkey.ts): rewriting it would refuse every form
    // the other replicas had already issued, and the bucket refuses the write rather than trusting the console not to
    // make it. Rotation is a delete, which no console identity can make (DenyConsoleDelete), followed by a restart.
    expect(byId.get("DenyIntentKeyOverwrite")).toEqual({
      Sid: "DenyIntentKeyOverwrite",
      Effect: "Deny",
      Principal: "*",
      Action: "s3:PutObject",
      Resource: `${bucket}/wardensec/*/console/intent-key.json`,
      Condition: { StringNotEqualsIfExists: { "s3:if-none-match": "*" } },
    });
    // A signed request that a scan start now (src/run/gate.ts) is the same kind of object at the same trust level:
    // written once under its own ULID, read by the scanner's next tick, and never replaceable. Without this a console
    // could rewrite a request a tick had already read and have the same key taken twice.
    expect(byId.get("DenyRunRequestOverwrite")).toEqual({
      Sid: "DenyRunRequestOverwrite",
      Effect: "Deny",
      Principal: "*",
      Action: "s3:PutObject",
      Resource: `${bucket}/wardensec/*/console/runs/*`,
      Condition: { StringNotEqualsIfExists: { "s3:if-none-match": "*" } },
    });
    // The first head write creates it with If-None-Match and every later one carries If-Match (appendDecision):
    // what is refused is a write that carries neither. The passkey enrolment head, the installer's pairing requests and
    // the install check history slots are replaced the same way, so the one statement names them all.
    expect(byId.get("DenyHeadWithoutCondition")).toEqual({
      Sid: "DenyHeadWithoutCondition",
      Effect: "Deny",
      Principal: "*",
      Action: "s3:PutObject",
      Resource: [
        `${bucket}/wardensec/*/console/head.json`,
        `${bucket}/wardensec/*/console/operators/head.json`,
        pair,
        `${bucket}/wardensec/<INSTALL_ID>/console/install-checks/*/slot-*.json`,
        `${bucket}/wardensec/*/defend/head.json`,
      ],
      Condition: { Null: { "s3:if-match": "true", "s3:if-none-match": "true" } },
    });
    for (const sid of ["PairingRequestConditional", "DenyEnrolmentHeadWithoutCondition", "InstallCheckConditional"])
      expect(byId.has(sid), sid).toBe(false);
    expect(byId.get("DenyConsoleDelete")).toEqual({
      Sid: "DenyConsoleDelete",
      Effect: "Deny",
      Principal: "*",
      Action: "s3:DeleteObject*",
      Resource: `${bucket}/*`,
      Condition: { ArnLike: { "aws:PrincipalArn": role } },
    });
  });

  it("the console role: Pod Identity for wardensec/wardensec-console alone, state and authority reads, two writes, the notary, the scanner's Deny G", () => {
    const trust = doc("ConsoleRole", "AssumeRolePolicyDocument");
    expect(trust.Statement).toHaveLength(1);
    // Only the administrator's pod role, through Pod Identity's hop, with this pod's session tags.
    expect(trust.Statement[0]?.Principal).toEqual({ AWS: "arn:<P>:iam::<HUB_ACCT>:role/wardensec-pod-console" });
    expect(trust.Statement[0]?.Condition?.StringEquals).toEqual({
      "aws:PrincipalTag/eks-cluster-arn": "arn:<P>:eks:<REGION>:<HUB_ACCT>:cluster/<CLUSTER>",
      "aws:PrincipalTag/kubernetes-namespace": "wardensec",
      "aws:PrincipalTag/kubernetes-service-account": "wardensec-console",
    });
    expect(JSON.stringify(trust)).not.toMatch(/aws:RequestTag\/(eks-cluster-arn|kubernetes-)/);
    const policy = doc("ConsoleRole", "Policies[0].PolicyDocument");
    expect(policy.Statement.filter((s) => s.Effect === "Allow")).toEqual([
      {
        Sid: "MemberDeploymentRead",
        Effect: "Allow",
        Action: [
          "cloudformation:DescribeStackSet",
          "cloudformation:ListStackInstances",
          "cloudformation:DescribeStackInstance",
        ],
        Resource: "arn:<P>:cloudformation:<REGION>:<HUB_ACCT>:stackset/wardensec-member-defend:*",
      },
      {
        Sid: "ParameterStackRead",
        Effect: "Allow",
        Action: "cloudformation:DescribeStacks",
        Resource: [
          "arn:<P>:cloudformation:<REGION>:<HUB_ACCT>:stack/wardensec-hub/*",
          "arn:<P>:cloudformation:<REGION>:<HUB_ACCT>:stack/wardensec-edge/*",
          "arn:<P>:cloudformation:<REGION>:<HUB_ACCT>:stack/wardensec-gate/*",
          "arn:<P>:cloudformation:<REGION>:<HUB_ACCT>:stack/wardensec-member-defend/*",
          "arn:<P>:cloudformation:<REGION>:<HUB_ACCT>:stack/wardensec-cluster/*",
        ],
      },
      {
        Sid: "ApplierOutcomeList",
        Effect: "Allow",
        Action: "s3:ListBucket",
        Resource: "arn:<P>:s3:::wardensec-apply-<HUB_ACCT>-<REGION>-<INSTALL_ID>",
        Condition: { StringLike: { "s3:prefix": "claims/applied/outcome/*" } },
      },
      {
        Sid: "ApplierOutcomeRead",
        Effect: "Allow",
        Action: "s3:GetObject",
        Resource: "arn:<P>:s3:::wardensec-apply-<HUB_ACCT>-<REGION>-<INSTALL_ID>/claims/applied/outcome/*",
      },
      {
        Sid: "DeploymentEventRead",
        Effect: "Allow",
        Action: "cloudformation:DescribeStackEvents",
        Resource: [
          "arn:<P>:cloudformation:<REGION>:<HUB_ACCT>:stack/wardensec-hub/*",
          "arn:<P>:cloudformation:<REGION>:<HUB_ACCT>:stack/wardensec-defend/*",
          "arn:<P>:cloudformation:<REGION>:<HUB_ACCT>:stack/wardensec-member-defend/*",
          "arn:<P>:cloudformation:<REGION>:<HUB_ACCT>:stack/wardensec-cluster/*",
          "arn:<P>:cloudformation:<REGION>:<HUB_ACCT>:stack/wardensec-gate/*",
          "arn:<P>:cloudformation:<REGION>:<HUB_ACCT>:stack/wardensec-ecs/*",
          "arn:<P>:cloudformation:<REGION>:<HUB_ACCT>:stack/wardensec-edge/*",
          "arn:<P>:cloudformation:<REGION>:<HUB_ACCT>:stack/wardensec-address/*",
        ],
        Condition: { StringEquals: { "aws:ResourceTag/wardensec:install": "<INSTALL_ID>" } },
      },
      {
        Sid: "StateRead",
        Effect: "Allow",
        Action: ["s3:GetObject", "s3:GetObjectVersion"],
        Resource: `${bucket}/wardensec/*`,
      },
      {
        Sid: "StateList",
        Effect: "Allow",
        Action: "s3:ListBucket",
        Resource: bucket,
        Condition: { StringLike: { "s3:prefix": "wardensec/*" } },
      },
      // Run requests and the intent key. The decision witness stream in the ledger group is gone: any line there can
      // hold the dead-man green (authority-and-license.md 3.4, SC-), so the console writes nothing in that group.
      {
        Sid: "ConsoleWrite",
        Effect: "Allow",
        Action: "s3:PutObject",
        Resource: [
          `${bucket}/wardensec/*/console/runs/*`,
          `${bucket}/wardensec/<INSTALL_ID>/console/install-checks/*/slot-*.json`,
          `${bucket}/wardensec/*/console/intent-key.json`,
          `${bucket}/${MEMBER_PLAN_KEY_PATTERN}`,
          `${bucket}/wardensec/<INSTALL_ID>/pair/*`,
        ],
      },
      // The authority's records, read and listed by version; never written.
      {
        Sid: "AuthorityRead",
        Effect: "Allow",
        Action: ["s3:GetObject", "s3:GetObjectVersion"],
        Resource: "arn:<P>:s3:::<AUTHORITY_BUCKET>/*",
      },
      {
        Sid: "AuthorityList",
        Effect: "Allow",
        Action: ["s3:ListBucket", "s3:ListBucketVersions"],
        Resource: "arn:<P>:s3:::<AUTHORITY_BUCKET>",
      },
      // (item 4): the install gate's reconcile journal, the one source of a gate row's state, and nothing else of the
      // release bucket.
      {
        Sid: "GateJournalRead",
        Effect: "Allow",
        Action: "s3:GetObject",
        Resource: "arn:<P>:s3:::wardensec-release-<HUB_ACCT>-<INSTALL_ID>/gate/reconcile/*",
      },
      // Install › Version: the loaded releases, verified in the console as the gate verifies them, and the gate's
      // derived release facts. Reads only.
      {
        Sid: "StockRead",
        Effect: "Allow",
        Action: "s3:GetObject",
        Resource: [
          "arn:<P>:s3:::wardensec-release-<HUB_ACCT>-<INSTALL_ID>/sha256/*",
          "arn:<P>:s3:::wardensec-release-<HUB_ACCT>-<INSTALL_ID>/stock/*",
          "arn:<P>:s3:::wardensec-release-<HUB_ACCT>-<INSTALL_ID>/index/*",
          "arn:<P>:s3:::wardensec-release-<HUB_ACCT>-<INSTALL_ID>/gate/derived/*",
        ],
      },
      {
        Sid: "GateJournalList",
        Effect: "Allow",
        Action: "s3:ListBucket",
        Resource: "arn:<P>:s3:::wardensec-release-<HUB_ACCT>-<INSTALL_ID>",
        Condition: { StringLike: { "s3:prefix": ["gate/reconcile/*", "gate/derived/*", "stock/*", "index/*"] } },
      },
      // The notary, through its live alias and this stack's version of it (Lambda authorises the version).
      {
        Sid: "NotaryInvoke",
        Effect: "Allow",
        Action: "lambda:InvokeFunction",
        Resource: [
          "arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-authority-notary:live",
          "arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-authority-notary:1",
        ],
      },
      // and 6: the console's one new row, the checks function's live alias and version.
      {
        Sid: "ChecksInvoke",
        Effect: "Allow",
        Action: "lambda:InvokeFunction",
        Resource: [
          "arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-checks:live",
          "arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-checks:1",
        ],
      },
      // Check now, the advisory fetch function's live alias and version.
      {
        Sid: "AdvisoriesInvoke",
        Effect: "Allow",
        Action: "lambda:InvokeFunction",
        Resource: [
          "arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-advisories:live",
          "arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-advisories:1",
        ],
      },
      {
        Sid: "InstallAlarmsRead",
        Effect: "Allow",
        Action: "cloudwatch:DescribeAlarms",
        Resource: "arn:<P>:cloudwatch:<REGION>:<HUB_ACCT>:alarm:wardensec-*",
      },
      {
        Sid: "InstallTopicCounts",
        Effect: "Allow",
        Action: "sns:GetTopicAttributes",
        Resource: [
          "arn:<P>:sns:<REGION>:<HUB_ACCT>:wardensec-pager",
          "arn:<P>:sns:<REGION>:<HUB_ACCT>:wardensec-notice",
        ],
      },
      // Settings › Advisory knowledge reads the fetch function's status object, that one key and no other.
      {
        Sid: "AdvisoriesStatusList",
        Effect: "Allow",
        Action: "s3:ListBucket",
        Resource: "arn:<P>:s3:::wardensec-advisories-<HUB_ACCT>-<INSTALL_ID>",
        Condition: { StringEquals: { "s3:prefix": "status/fetch" } },
      },
      {
        Sid: "AdvisoriesStatusRead",
        Effect: "Allow",
        Action: "s3:GetObject",
        Resource: "arn:<P>:s3:::wardensec-advisories-<HUB_ACCT>-<INSTALL_ID>/status/fetch",
      },
      // No secret write. The console staged the Slack token, and the bot is gone; the one GetSecretValue is the
      // people key's.
      // the door's reads. The people key, its one secret value, decrypted through Secrets Manager only, and the hub
      // role's commitment tags the ledger reader checks genesis against. Reads, all three; no write.
      {
        Sid: "PeopleKeyRead",
        Effect: "Allow",
        Action: "secretsmanager:GetSecretValue",
        Resource: "arn:<P>:secretsmanager:<REGION>:<HUB_ACCT>:secret:wardensec/<INSTALL_ID>/people-key-??????",
      },
      {
        Sid: "PeopleKeyDecrypt",
        Effect: "Allow",
        Action: "kms:Decrypt",
        Resource: "arn:<P>:kms:<REGION>:<HUB_ACCT>:key/<SECRETS_KEY_ID>",
        Condition: { StringEquals: { "kms:ViaService": "secretsmanager.<REGION>.amazonaws.com" } },
      },
      {
        Sid: "HubRoleTags",
        Effect: "Allow",
        Action: "iam:ListRoleTags",
        Resource: "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Hub-ReadOnly",
      },
      // the run facts for the first-week baseline, read from the run ledger as every folder reads them.
      {
        Sid: "RunLedgerRead",
        Effect: "Allow",
        Action: ["logs:DescribeLogStreams", "logs:GetLogEvents"],
        Resource: "arn:<P>:logs:<REGION>:<HUB_ACCT>:log-group:/wardensec/ledger/<INSTALL_ID>:*",
      },
      // the ledger group is encrypted: CloudWatch Logs decrypts it as the reader, for that group alone.
      {
        Sid: "LedgerKey",
        Effect: "Allow",
        Action: "kms:Decrypt",
        Resource: "arn:<P>:kms:<REGION>:<HUB_ACCT>:key/<LEDGER_KEY_ID>",
        Condition: {
          StringEquals: {
            "kms:ViaService": "logs.<REGION>.amazonaws.com",
            "kms:EncryptionContext:aws:logs:arn":
              "arn:<P>:logs:<REGION>:<HUB_ACCT>:log-group:/wardensec/ledger/<INSTALL_ID>",
          },
        },
      },
      {
        Sid: "UndoLedgerVersions",
        Effect: "Allow",
        Action: "s3:ListBucketVersions",
        Resource: bucket,
        Condition: {
          StringLike: {
            "s3:prefix": ["wardensec/<INSTALL_ID>/defend/ledger/*", "wardensec/<INSTALL_ID>/defend/head.json"],
          },
        },
      },
    ]);
    const denyG = doc("DenySecrets", "PolicyDocument", HUB_TEMPLATE_MAP).Statement.find(
      (s) => s.Sid === "GDenyOffEstateUse",
    );
    expect(denyG).toBeDefined();
    // Never unpublished code: $LATEST and the unqualified ARNs.
    const unpublished = {
      Sid: "UnpublishedDeny",
      Effect: "Deny",
      Action: "lambda:Invoke*",
      Resource: [
        "arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-*:$LATEST",
        "arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-authority-notary",
        "arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-checks",
        "arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-advisories",
      ],
    };
    expect(policy.Statement.filter((s) => s.Effect === "Deny")).toEqual([unpublished, denyG]);
    expect(
      normalise((findResource(template, "ConsoleRole").Properties as CfnObject).RoleName as CfnValue, HUB_TEMPLATE_MAP),
    ).toBe("Wardensec-Console");
    // The one ESO reader: the scanner's secret, from the wardensec namespace. The Slack token's went with the bot.
    const reader = doc("SecretsReaderRole", "Policies[0].PolicyDocument", HUB_TEMPLATE_MAP);
    expect(reader.Statement[0]?.Resource).toEqual([
      "arn:<P>:secretsmanager:<REGION>:<HUB_ACCT>:secret:wardensec/<INSTALL_ID>/scanner-*",
    ]);
    expect(JSON.stringify(doc("SecretsReaderRole", "AssumeRolePolicyDocument", HUB_TEMPLATE_MAP))).toContain(
      "system:serviceaccount:wardensec:wardensec-secrets-reader",
    );
    expect(JSON.stringify(doc("ConsoleRole", "AssumeRolePolicyDocument"))).toContain(
      '"aws:PrincipalTag/kubernetes-namespace":"wardensec"',
    );
    // The subject changed: the console-settable secret, the Slack token's, went with the bot. No secret's
    // resource policy lets the console write any more; the people key's admits it to read only.
    const secretPolicies = Object.entries(template.Resources as Record<string, CfnObject>)
      .filter(([, r]) => r.Type === "AWS::SecretsManager::ResourcePolicy")
      .map(([id]) => id);
    expect(secretPolicies.length).toBeGreaterThan(0);
    for (const id of secretPolicies) {
      const text = JSON.stringify(doc(id, "ResourcePolicy"));
      expect(text, id).not.toMatch(/ConsoleWriteOnly/);
      if (id !== "PeopleKeySecretPolicy") expect(text, id).not.toContain(role);
    }
    expect(JSON.stringify(doc("PeopleKeySecretPolicy", "ResourcePolicy"))).toContain(role);
  });

  it("every document the console adds or widens fits its cap at representative size with the console on", () => {
    const touched = hub.filter(
      (d) => d.logicalId.startsWith("Console") || d.logicalId === "StateBucketPolicy" || d.logicalId === "SecretsKey",
    );
    expect(touched.length).toBe(6);
    for (const d of touched) {
      const size = iamSize(renderJson(placeholderDoc(d.doc, on), REPRESENTATIVE_VALUES, { strict: true }));
      const cap =
        d.type === "AWS::S3::BucketPolicy"
          ? CAPS.bucketPolicy
          : d.type === "AWS::KMS::Key"
            ? CAPS.keyPolicy
            : d.type === "AWS::SecretsManager::ResourcePolicy"
              ? CAPS.secretResourcePolicy
              : d.path === "AssumeRolePolicyDocument"
                ? CAPS.trustPolicy
                : CAPS.inlineRolePolicy;
      expect(size, `${d.logicalId}.${d.path}`).toBeLessThanOrEqual(cap);
    }
  });
});

// The guard's wildcards, and the one statement where a wildcard may not go.
//
// With one install per estate every name the hub and spoke templates give an IAM principal or a managed policy is
// fixed, so the org documents need no wildcard to follow a suffix. The `*`s that remain sit on the DENY side: a Deny's
// `Resource`, and the `ArnLike` on `aws:PrincipalArn` that decides which callers a Deny binds. A wider pattern there
// binds MORE resources and MORE callers, so it is strictly more restrictive; narrowing it would be the bypass -
// `Wardensec-Hub-ReadOnlyEscalation` would stop being confined, protected and denied data reads.
//
// An `ArnNotLike` is an EXEMPTION, and a wider pattern there is a hole unless something else closes it.
// `RequireBoundary` is the one exemption that names a Warden policy. It admits `Wardensec-Boundary` and
// `Wardensec-Boundary-*`, because the designs give later roles their own named boundaries: `-Notary`, `-Gate` and
// `-Installer` (distribution), `-Forwarder`, `-ForwardBeat` and `-ClusterReader` (3.9, 3.12, M3).
// Listing all eight exactly would spend room the guard needs. The wildcard admits `Wardensec-Boundary-Bypass` too, and
// one statement makes that inert: `ProtectRoles` denies CreatePolicy at the `Wardensec-Boundary*` prefix and
// CreateRole on `Wardensec-*`, both to everyone but the deploy roles (folded `ProtectPolicies` into it). So the only
// callers the exemption ever serves are the deploy roles, and the only policies it can name are ones they made.
describe("the org guard's wildcards point at the deny side, never at an exemption", () => {
  const scp = loadOrgJson("scp") as { Statement: Record<string, CfnValue>[] };
  const rcp = loadOrgJson("rcp") as { Statement: Record<string, CfnValue>[] };
  const sid = (s: string): Record<string, CfnValue> =>
    [...scp.Statement, ...rcp.Statement].find((x) => x.Sid === s) as Record<string, CfnValue>;
  const strings = (v: CfnValue | undefined): string[] =>
    v === undefined ? [] : (Array.isArray(v) ? v : [v]).map(String);
  // IAM's own matching: `*` is any run of characters, `?` is exactly one, everything else is literal and cased.
  const matches = (pattern: string, arn: string): boolean => {
    const body = [...pattern.replace("<P>", "aws")]
      .map((c) => (c === "*" ? ".*" : c === "?" ? "." : /[a-z0-9:/_-]/i.test(c) ? c : `\\${c}`))
      .join("");
    return new RegExp(`^${body}$`).test(arn);
  };
  const policyArn = (name: string) => `arn:aws:iam::000000000000:policy/${name}`;
  const roleArn = (name: string) => `arn:aws:iam::000000000000:role/${name}`;

  // The boundary name the templates actually produce, read off wardensec-hub.yaml and wardensec-spoke.yaml rather
  // than written here, for two different installs.
  const boundaryOf = (template: string, installId: string): string =>
    templateNames(TEMPLATES.find((t) => t.name === template) as Template, {
      installId,
      account: "000000000000",
      region: "us-west-1",
      stackId: DEFAULT_STACK_ID,
    }).find((n) => n.logicalId === "Boundary")?.name as string;

  // The named boundaries the designs give their roles. Each must be admitted, or that role's stack fails at CreateRole
  // in every account under the guard.
  const NAMED_BOUNDARIES = [
    "Wardensec-Boundary",
    "Wardensec-Boundary-Notary",
    "Wardensec-Boundary-ModelLane",
    "Wardensec-Boundary-Gate",
    "Wardensec-Boundary-Gate-Retire",
    "Wardensec-Boundary-Installer",
    "Wardensec-Boundary-Forwarder",
    "Wardensec-Boundary-ForwardBeat",
    "Wardensec-Boundary-ClusterReader",
  ];

  it("exempts the boundary every install creates and the named boundaries the designs need, and no other prefix", () => {
    const exempt = strings(
      (sid("RequireBoundary").Condition as Record<string, Record<string, CfnValue>>).ArnNotLikeIfExists?.[
        "iam:PermissionsBoundary"
      ],
    );
    const exempted = (name: string): boolean => exempt.some((p) => matches(p, policyArn(name)));
    for (const template of ["boundaries", "member"])
      for (const installId of ["abcdefgh", "stuvwxyz"]) {
        expect(boundaryOf(template, installId), `${template} ${installId}`).toBe("Wardensec-Boundary");
      }
    expect(exempt).toEqual(["arn:<P>:iam::*:policy/Wardensec-Boundary", "arn:<P>:iam::*:policy/Wardensec-Boundary-*"]);
    for (const name of NAMED_BOUNDARIES) expect(exempted(name), name).toBe(true);
    // The dash is part of the prefix: a name that merely starts with the boundary's is not admitted.
    for (const lookalike of ["Wardensec-BoundaryBypass", "Wardensec-Boundary2", "Wardensec-Boundaries"])
      expect(exempted(lookalike), lookalike).toBe(false);
    // A role in Warden's namespace with no boundary, or another policy as its boundary, is still refused.
    expect(exempted("Wardensec-ReadExtras"), "another Warden policy").toBe(false);
    expect(exempted("AdministratorAccess"), "a policy outside the namespace").toBe(false);
  });

  it("restricts writes at the protected policy prefix to the SCP exemption", () => {
    const protect = sid("ProtectRoles");
    // This exemption still requires an identity grant. The deploy containment guard separately checks its grants.
    expect(strings(protect.Action)).toContain("iam:CreatePolicy");
    expect(strings(protect.Resource).some((r) => matches(r, policyArn("Wardensec-Boundary-Bypass")))).toBe(true);
    expect(strings(protect.Resource).some((r) => matches(r, policyArn("Wardensec-BoundaryBypass")))).toBe(true);
    const exempt = strings(
      (protect.Condition as Record<string, Record<string, CfnValue>>).ArnNotLike?.["aws:PrincipalArn"],
    );
    expect(exempt).toContain("arn:<P>:iam::*:role/<IAC_DEPLOY_ROLE>");
  });

  // The half `iam:CreatePolicy` cannot reach: a policy named `Wardensec-Boundary-Bypass` that already existed when this
  // guard was attached. Denying its creation closes the forward path only — an SCP cannot un-create a policy and
  // cannot invalidate one, so on an upgrade it is still there, and it still satisfies the exemption above. What makes
  // it inert is the other side of the same act: `iam:CreateRole` on `Wardensec-*` is deploy-role-only, so the role the
  // boundary would be named on cannot be created by any principal that would want to name it.
  it("makes a boundary policy that predates the guard inert: only the deploy roles create a Wardensec-* role", () => {
    const rendered = renderJson(loadOrgJson("scp"), REPRESENTATIVE_VALUES, { strict: true }) as {
      Statement: Record<string, CfnValue>[];
    };
    const at = (s: string): Record<string, CfnValue> =>
      rendered.Statement.find((x) => x.Sid === s) as Record<string, CfnValue>;
    const notLike = (s: Record<string, CfnValue>, key: string): string[] =>
      strings(
        (s.Condition as Record<string, Record<string, CfnValue>>)[
          key === "iam:PermissionsBoundary" ? "ArnNotLikeIfExists" : "ArnNotLike"
        ]?.[key],
      );

    // The exemption admits it: the designs' named boundaries need the `Wardensec-Boundary-*` form. What follows is
    // what makes that harmless.
    const predating = policyArn("Wardensec-Boundary-Bypass");
    expect(
      notLike(at("RequireBoundary"), "iam:PermissionsBoundary").some((p) => matches(p, predating)),
      "a policy that predates the guard satisfies the boundary exemption",
    ).toBe(true);

    const protect = at("ProtectRoles");
    expect(strings(protect.Action)).toContain("iam:CreateRole");
    // Every role name that exemption could be spent on is inside the deny, including the two the hub stack creates.
    for (const name of ["Wardensec-Evil", "Wardensec-Hub-ReadOnly", "Wardensec-Validate"])
      expect(
        strings(protect.Resource).some((r) => matches(r, roleArn(name))),
        name,
      ).toBe(true);
    // And these are the only callers outside it: the principals that create the boundary in the first place.
    const mayCreate = (caller: string): boolean => notLike(protect, "aws:PrincipalArn").some((p) => matches(p, caller));
    expect(mayCreate(roleArn(REPRESENTATIVE_VALUES.IAC_DEPLOY_ROLE as string)), "the deploy role").toBe(true);
    expect(mayCreate(roleArn("stacksets-exec-0123456789ab")), "a StackSet execution role").toBe(true);
    // The self-managed StackSet role is not exempt. Its trust is whatever the account's administrator wrote, so
    // exempting it would exempt anyone who could edit that trust.
    expect(mayCreate(roleArn("AWSCloudFormationStackSetExecutionRole")), "the legacy StackSet role").toBe(false);
    expect(mayCreate(roleArn("OrganizationAccountAccessRole")), "an account admin").toBe(false);
    expect(mayCreate(roleArn("Wardensec-Boundary-Bypass-User")), "a role named after the look-alike").toBe(false);

    // The limit of that pattern, stated so it is not mistaken for closed: `role/Wardensec-*` is a root-path pattern,
    // and a role of the same name created under a path is outside it — as it is outside every other `role/Wardensec-…`
    // pattern in this document, and has been since the guard shipped.
    expect(strings(protect.Resource).some((r) => matches(r, "arn:aws:iam::000000000000:role/x/Wardensec-Evil"))).toBe(
      false,
    );
  });

  // Narrowing any of these back to the exact legacy name is the change that would introduce a bypass, so it is held
  // the other way round: a role whose name merely starts with the hub role's is still caught by every one of them.
  it("keeps a look-alike hub role inside every deny the hub role is inside", () => {
    const lookalike = roleArn("Wardensec-Hub-ReadOnlyEscalation");
    const bound = (s: Record<string, CfnValue>): boolean => {
      const arnLike = (s.Condition as Record<string, Record<string, CfnValue>> | undefined)?.ArnLike?.[
        "aws:PrincipalArn"
      ];
      return strings(arnLike).some((p) => matches(p, lookalike));
    };
    for (const name of ["ConfinePrincipals", "ConfineToEstate", "ConfineS3AndChain"])
      expect(bound(sid(name)), name).toBe(true);
    expect(bound(sid("WardensecNeverReadsData")), "the RCP's data-read deny").toBe(true);
    expect(
      strings(sid("ProtectRoles").Resource).some((r) => matches(r, lookalike)),
      "ProtectRoles",
    ).toBe(true);
  });

  // A Warden name followed by a wildcard is an exemption anyone can name their way into, unless the guard itself
  // keeps that name from being made. There is one: the boundary prefix on RequireBoundary, and only because
  // ProtectRoles denies CreatePolicy (and every other policy write) at that same prefix. A wildcard anywhere else,
  // or one there without that cover, fails.
  it("puts no Warden wildcard in any exemption the guard does not also keep from being minted", () => {
    const protect = sid("ProtectRoles");
    const minted = (pattern: string): boolean => {
      const sample = policyArn(pattern.replace(/^.*:policy\//, "").replace(/[*?]/g, "Zz"));
      return (
        strings(protect.Action).includes("iam:CreatePolicy") &&
        strings(protect.Action).includes("iam:CreatePolicyVersion") &&
        strings(protect.Resource).some((r) => matches(r, sample))
      );
    };
    const found: string[] = [];
    for (const s of [...scp.Statement, ...rcp.Statement]) {
      const condition = s.Condition as Record<string, Record<string, CfnValue>> | undefined;
      const not = { ...condition?.ArnNotLike, ...condition?.ArnNotLikeIfExists };
      for (const [key, value] of Object.entries(not)) {
        for (const pattern of strings(value)) {
          if (!/Wardensec-[^*?]*[*?]/.test(pattern)) continue;
          const covered = s.Sid === "RequireBoundary" && key === "iam:PermissionsBoundary" && minted(pattern);
          if (!covered) found.push([s.Sid, key, pattern].join(" "));
        }
      }
    }
    expect(found).toEqual([]);
    // The rule bites: the same wildcard on a principal exemption, or without ProtectRoles' cover, is refused.
    expect(minted("arn:<P>:iam::*:policy/Wardensec-Boundary-*")).toBe(true);
    expect(minted("arn:<P>:iam::*:policy/Wardensec-Other-*")).toBe(true);
    expect(minted("arn:<P>:iam::*:policy/Other-*")).toBe(false);
  });
});

// One install per estate, read through the policy documents. Every policy that names one of the hub's
// survivors names it with this install's id, so a reinstall's roles cannot reach the last install's retained secrets,
// ledger or results; and the guard protects the survivors whatever their id, so a retained bucket stays protected after
// the stack that made it is gone.
describe("the documents name the hub's survivors by this install's id", () => {
  const INSTALL = INSTALL_VALUES.INSTALL_ID as string;
  const strings = (v: unknown, out: string[] = []): string[] => {
    if (typeof v === "string") out.push(v);
    else if (Array.isArray(v)) for (const x of v) strings(x, out);
    else if (v !== null && typeof v === "object") for (const x of Object.values(v)) strings(x, out);
    return out;
  };
  // IAM's own matching, as above.
  const matches = (pattern: string, arn: string): boolean => {
    const body = [...pattern]
      .map((c) => (c === "*" ? ".*" : c === "?" ? "." : /[a-z0-9:/_-]/i.test(c) ? c : `\\${c}`))
      .join("");
    return new RegExp(`^${body}$`).test(arn);
  };
  const survivorName = (logicalId: string, installId = INSTALL): string =>
    templateNames(TEMPLATES[0] as Template, {
      installId,
      account: INSTALL_VALUES.HUB_ACCT as string,
      region: INSTALL_VALUES.REGION as string,
      stackId: DEFAULT_STACK_ID,
    }).find((n) => n.logicalId === logicalId)?.name as string;

  it("every template ARN for a secret, the ledger or a results bucket carries the install id", () => {
    const docs = sizedTemplateDocs();
    const wrong: string[] = [];
    let seen = 0;
    for (const d of docs) {
      // A watcher's pattern is detection, not access: wider is the safer side, so it matches every install's secrets.
      if (d.path === "EventPattern") continue;
      for (const s of strings(d.doc)) {
        // /wardensec/ledger-defend is not a survivor: it goes with the Defend stack, under the fixed name SCP
        // Wardensec-Defend-Hub protects.
        if (!/secret:wardensec\/|log-group:\/wardensec\/ledger(?!-defend)|s3:::wardensec-athena-/.test(s)) continue;
        seen += 1;
        if (!s.includes(INSTALL)) wrong.push(`${d.template}/${d.logicalId}.${d.path}: ${s}`);
      }
    }
    // took three: the model key's secret statements in the boundary, the reader and the console role.
    expect(seen).toBeGreaterThan(12);
    expect(wrong).toEqual([]);
  });

  it("the hub role reads exactly this install's ledger group, and the ledger key serves no other group", () => {
    const docs = sizedTemplateDocs();
    const ledger = survivorName("LedgerLogGroup");
    expect(ledger).toBe(`/wardensec/ledger/${INSTALL}`);
    const key = docs.find((d) => d.logicalId === "LedgerKey") as { doc: unknown };
    const context = strings(key.doc).filter((s) => s.includes(":log-group:"));
    expect(context).toEqual([
      `arn:${INSTALL_VALUES.P}:logs:${INSTALL_VALUES.REGION}:${INSTALL_VALUES.HUB_ACCT}:log-group:${ledger}`,
    ]);
    expect(
      context.some((p) =>
        matches(p, `arn:aws:logs:${INSTALL_VALUES.REGION}:000000000000:log-group:/wardensec/ledger/stuvwxyz`),
      ),
    ).toBe(false);
  });

  it("the guard protects this install's survivors, and an earlier install's retained bucket and ledger too", () => {
    const org = sizedOrgDocs().find((d) => d.logicalId === "scp") as { doc: { Statement: Record<string, unknown>[] } };
    const protect = org.doc.Statement.find((s) => s.Sid === "ProtectStateLedgerAndAlarms") as Record<string, unknown>;
    const resources = strings(protect.Resource);
    const covered = (arn: string): boolean => resources.some((p) => matches(p, arn));
    for (const installId of [INSTALL, "stuvwxyz"]) {
      const bucket = survivorName("StateBucket", installId);
      expect(covered(`arn:aws:s3:::${bucket}`), bucket).toBe(true);
      expect(covered(`arn:aws:s3:::${bucket}/wardensec/x`), `${bucket}/*`).toBe(true);
      const group = survivorName("LedgerLogGroup", installId);
      expect(covered(`arn:aws:logs:${INSTALL_VALUES.REGION}:000000000000:log-group:${group}`), group).toBe(true);
    }
    // Fixed names: the dead-man alarm, the hub's watchers and its pager.
    for (const logicalId of ["DeadmanAlarm", "LogDeadmanAlarm"]) {
      const alarm = survivorName(logicalId);
      expect(covered(`arn:aws:cloudwatch:${INSTALL_VALUES.REGION}:000000000000:alarm:${alarm}`), alarm).toBe(true);
    }
    expect(
      covered(
        `arn:aws:sns:${INSTALL_VALUES.REGION}:000000000000:${templateNames(TEMPLATES.find((t) => t.name === "gate") as Template, { installId: INSTALL, account: INSTALL_VALUES.HUB_ACCT as string, region: INSTALL_VALUES.REGION as string, stackId: DEFAULT_STACK_ID }).find((n) => n.logicalId === "PagerTopic")?.name}`,
      ),
    ).toBe(true);
    // The authority bucket, at this install's generation and at a later one: history the COMPLIANCE lock keeps must not
    // have its policy or lifecycle changed by the account root either.
    for (const installId of [INSTALL, "stuvwxyz"]) {
      const authority = survivorName("AuthorityBucket", installId);
      expect(authority, "the authority bucket renders").toMatch(/^wardensec-authority-[0-9]{12}-[a-z2-7]{8}-g01$/);
      for (const bucket of [authority, authority.replace(/-g01$/, "-g02")]) {
        expect(covered(`arn:aws:s3:::${bucket}`), bucket).toBe(true);
        expect(covered(`arn:aws:s3:::${bucket}/r/x`), `${bucket}/*`).toBe(true);
      }
    }
    // Every bucket pattern the statement names is one of the hub's own buckets or the release store's bucket. None
    // is stray, none is missing.
    const releaseBucket = templateNames(TEMPLATES.find((t) => t.name === "release") as Template, {
      installId: INSTALL,
      account: INSTALL_VALUES.HUB_ACCT as string,
      region: INSTALL_VALUES.REGION as string,
      stackId: DEFAULT_STACK_ID,
    }).find((n) => n.logicalId === "ReleaseBucket")?.name as string;
    expect(releaseBucket).toBe(`wardensec-release-000000000000-${INSTALL}`);
    expect(covered(`arn:aws:s3:::${releaseBucket}`), releaseBucket).toBe(true);
    const s3Patterns = resources.filter((p) => p.startsWith("arn:aws:s3:::"));
    for (const p of s3Patterns) {
      const names = [
        ...["StateBucket", "AuthorityBucket", "SpoolBucket"].map((id) => `arn:aws:s3:::${survivorName(id)}`),
        `arn:aws:s3:::${releaseBucket}`,
      ];
      expect(
        names.some((arn) => matches(p, arn)),
        p,
      ).toBe(true);
    }
    // The spool bucket, this install's and an earlier one's: its policy and lifecycle are what bound the retention of
    // estate text, so only the deploy roles may change them.
    for (const installId of [INSTALL, "stuvwxyz"]) {
      const spool = survivorName("SpoolBucket", installId);
      expect(spool).toBe(`wardensec-spool-000000000000-${installId}`);
      expect(covered(`arn:aws:s3:::${spool}`), spool).toBe(true);
      expect(covered(`arn:aws:s3:::${spool}/tails/x`), `${spool}/*`).toBe(true);
    }
    // Somebody else's bucket is not Warden's to protect.
    expect(covered("arn:aws:s3:::example-state-000000000000")).toBe(false);
    expect(covered("arn:aws:s3:::example-authority-000000000000")).toBe(false);
  });
});

// ---- the authority bucket (authority-and-license.md 3.4) ---------------------------------------------------------
//
// Every statement of the bucket policy is held here with its exact keys, in the design's order. The evaluator in
// tools/authority-write-path.test.ts proves what they do together; this block proves they are the design's words.
describe("the authority bucket and its policy (authority 3.4)", () => {
  type Statement = {
    Sid?: string;
    Effect: string;
    Principal?: unknown;
    Action?: unknown;
    NotAction?: unknown;
    Resource?: unknown;
    NotResource?: unknown;
    Condition?: Record<string, Record<string, unknown>>;
  };
  type Policy = { Version: string; Statement: Statement[] };
  const hubTemplate = TEMPLATES[0] as Template;
  const template = loadTemplate(hubTemplate);
  const bucket = findResource(template, "AuthorityBucket");
  const properties = bucket.Properties as CfnObject;
  const policy = placeholderDoc(findPolicyDoc(extractPolicyDocuments(template), "AuthorityBucketPolicy"), {
    ...HUB_TEMPLATE_MAP,
    conditions: { ...HUB_TEMPLATE_MAP.conditions, CreateConsole: true, DefendOn: true },
  }) as Policy;

  const BUCKET = "arn:<P>:s3:::<AUTHORITY_BUCKET>";
  const OBJECTS = `${BUCKET}/*`;
  const role = (name: string) => `arn:<P>:iam::<HUB_ACCT>:role/${name}`;
  const NOTARY = role("Wardensec-Authority-Notary");
  const DEPLOY = role("Wardensec-Deploy");
  const WITNESS = role("Wardensec-Witness-Reader");
  const INSTALLER = role("Wardensec-Installer");
  const APPLIER = role("Wardensec-Applier");
  // The design's Readers, in its order: hub, console, analyst, notary, Defend verifier, deploy, Witness; then the
  // install gate's head, which folds the ledger itself and was missing from the list; then the two retire roles, whose
  // fold proves an in-force decommission and which DenyEveryoneElse must not refuse.
  const READERS = [
    role("Wardensec-Hub-ReadOnly"),
    role("Wardensec-Console"),
    role("<ANALYST_ROLE>"),
    role("<AUDITOR_ROLE>"),
    NOTARY,
    role("Wardensec-Defend-Verifier"),
    DEPLOY,
    WITNESS,
    role("Wardensec-Gate"),
    role("Wardensec-Gate-Retire"),
    role("Wardensec-Gate-Retire-Kube"),
  ];
  const ACCOUNT = { AWS: "arn:<P>:iam::<HUB_ACCT>:root" };
  const putDeny = (Sid: string, Condition: Statement["Condition"]): Statement => ({
    Sid,
    Effect: "Deny",
    Principal: "*",
    Action: "s3:PutObject",
    Resource: OBJECTS,
    Condition,
  });

  const RETIRE = role("Wardensec-Gate-Retire");
  const SNAPSHOT = `${BUCKET}/uninstall/manifests/*`;
  const OUTSIDER = { ArnNotEquals: { "aws:PrincipalArn": [...READERS, INSTALLER, APPLIER] } };
  const EXPECTED: Statement[] = [
    putDeny("NotaryOnlyWrites", { ArnNotEquals: { "aws:PrincipalArn": [NOTARY, RETIRE] } }),
    {
      Sid: "RetireWritesOnlyUninstallRecords",
      Effect: "Deny",
      Principal: "*",
      Action: "s3:PutObject",
      NotResource: [SNAPSHOT, `${BUCKET}/uninstall/genesis-claim.json`],
      Condition: { ArnEquals: { "aws:PrincipalArn": RETIRE } },
    },
    {
      ...putDeny("GenesisUsesClaimAwareWriter", { StringNotEquals: { "s3:x-amz-server-side-encryption": "AES256" } }),
      Resource: `${BUCKET}/r/000000000000.json`,
    },
    { ...putDeny("OnlyRetireWritesSnapshot", { ArnNotEquals: { "aws:PrincipalArn": RETIRE } }), Resource: SNAPSHOT },
    {
      ...putDeny("RetireSnapshotWriteOnce", { StringNotEqualsIfExists: { "s3:if-none-match": "*" } }),
      Resource: SNAPSHOT,
    },
    putDeny("WriteOnce", { Null: { "s3:if-none-match": "true" } }),
    // The design wrote these two as StringNotEqualsIfExists. In a Deny that refuses every put without the header,
    // the notary's own included (tools/authority-write-path.test.ts shows it), so each is "present and different".
    putDeny("StandardClassOnly", {
      StringNotEquals: { "s3:x-amz-storage-class": "STANDARD" },
      Null: { "s3:x-amz-storage-class": "false" },
    }),
    putDeny("NoCustomerKey", { Null: { "s3:x-amz-server-side-encryption-customer-algorithm": "false" } }),
    putDeny("S3ManagedKeyOnly", {
      StringNotEquals: { "s3:x-amz-server-side-encryption": "AES256" },
      Null: { "s3:x-amz-server-side-encryption": "false" },
    }),
    // The design's NoExplicitLockMode and NoExplicitRetainUntil are gone: S3 fills both keys from the default
    // retention on a put that sends neither, so each refused the notary's own write. NoObjectMutation covers them.
    putDeny("NoExplicitLegalHold", { Null: { "s3:object-lock-legal-hold": "false" } }),
    {
      Sid: "NoObjectMutation",
      Effect: "Deny",
      Principal: "*",
      Action: [
        "s3:DeleteObject",
        "s3:DeleteObjectVersion",
        "s3:PutObjectRetention",
        "s3:PutObjectLegalHold",
        "s3:BypassGovernanceRetention",
        "s3:PutObjectAcl",
        "s3:PutObjectVersionAcl",
        "s3:RestoreObject",
      ],
      Resource: OBJECTS,
    },
    {
      Sid: "NoBucketReconfigure",
      Effect: "Deny",
      Principal: "*",
      Action: [
        "s3:PutBucketPolicy",
        "s3:DeleteBucketPolicy",
        "s3:PutBucketObjectLockConfiguration",
        "s3:PutLifecycleConfiguration",
        "s3:PutBucketVersioning",
        "s3:PutEncryptionConfiguration",
        "s3:PutReplicationConfiguration",
        "s3:PutBucketNotification",
        "s3:PutBucketOwnershipControls",
        "s3:DeleteBucket",
      ],
      Resource: [BUCKET, OBJECTS],
      Condition: { ArnNotLike: { "aws:PrincipalArn": DEPLOY } },
    },
    {
      Sid: "Readers",
      Effect: "Allow",
      Principal: ACCOUNT,
      Action: [
        "s3:GetObject",
        "s3:GetObjectVersion",
        "s3:GetObjectAttributes",
        "s3:ListBucket",
        "s3:ListBucketVersions",
      ],
      Resource: [BUCKET, OBJECTS],
      Condition: { ArnEquals: { "aws:PrincipalArn": READERS } },
    },
    {
      Sid: "WitnessInspects",
      Effect: "Allow",
      Principal: ACCOUNT,
      Action: [
        "s3:GetBucketPolicy",
        "s3:GetLifecycleConfiguration",
        "s3:GetBucketObjectLockConfiguration",
        "s3:GetBucketVersioning",
        "s3:GetEncryptionConfiguration",
        "s3:GetObjectRetention",
      ],
      Resource: [BUCKET, OBJECTS],
      Condition: { ArnEquals: { "aws:PrincipalArn": WITNESS } },
    },
    {
      Sid: "DenyEveryoneElse",
      Effect: "Deny",
      Principal: "*",
      Action: "s3:*",
      Resource: [BUCKET, OBJECTS],
      // The installer reads position 0 before every stack act and A17 folds the ledger by version, so it is past the
      // catch-all, and the next statement holds it to those reads there.
      Condition: OUTSIDER,
    },
    {
      Sid: "ApplierLedgerReadsOnly",
      Effect: "Deny",
      Principal: "*",
      NotAction: ["s3:ListBucketVersions", "s3:GetObjectVersion", "s3:GetObjectRetention"],
      Resource: [BUCKET, OBJECTS],
      Condition: { ArnEquals: { "aws:PrincipalArn": APPLIER } },
    },
    {
      Sid: "ApplierRecordsOnly",
      Effect: "Deny",
      Principal: "*",
      Action: ["s3:GetObjectVersion", "s3:GetObjectRetention"],
      NotResource: `${BUCKET}/r/*`,
      Condition: { ArnEquals: { "aws:PrincipalArn": APPLIER } },
    },
    {
      Sid: "AuditorReadsOnly",
      Effect: "Deny",
      Principal: "*",
      NotAction: ["s3:GetObject", "s3:GetObjectVersion", "s3:ListBucket", "s3:ListBucketVersions"],
      Resource: [BUCKET, OBJECTS],
      Condition: { ArnEquals: { "aws:PrincipalArn": role("<AUDITOR_ROLE>") } },
    },
    {
      Sid: "InstallerReadsOnly",
      Effect: "Deny",
      Principal: "*",
      NotAction: ["s3:GetObject", "s3:GetObjectVersion", "s3:ListBucket", "s3:ListBucketVersions"],
      Resource: [BUCKET, OBJECTS],
      Condition: { ArnEquals: { "aws:PrincipalArn": INSTALLER } },
    },
    {
      Sid: "DenyInsecureTransport",
      Effect: "Deny",
      Principal: "*",
      Action: "s3:*",
      Resource: [BUCKET, OBJECTS],
      Condition: { Bool: { "aws:SecureTransport": "false" } },
    },
  ];

  it("is named by account, install and generation, and fits S3's name rule at representative size", () => {
    expect(properties.BucketName).toEqual({
      // A Sub string, spelled with the dollar outside the template literal rule's reach.
      "Fn::Sub": ["wardensec-authority-", "{AWS::AccountId}-", "{InstallId}-g", "{AuthorityGeneration}"].join("$"),
    });
    expect(normalise(properties.BucketName as CfnValue, HUB_TEMPLATE_MAP)).toBe(
      "wardensec-authority-<HUB_ACCT>-<INSTALL_ID>-g<AUTHORITY_GENERATION>",
    );
    const rendered = renderJson(normalise(properties.BucketName as CfnValue, HUB_TEMPLATE_MAP), INSTALL_VALUES, {
      strict: true,
    }) as string;
    expect(rendered).toBe(INSTALL_VALUES.AUTHORITY_BUCKET);
    // The design's ceiling of 54 characters, well inside S3's 63, in lower case and digits and hyphens only.
    expect(rendered.length).toBeLessThanOrEqual(54);
    expect(rendered).toMatch(/^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/);
  });

  it("takes AuthorityGeneration as two digits from 01 to 99, default 01", () => {
    const parameter = (template.Parameters as CfnObject).AuthorityGeneration as CfnObject;
    expect(parameter).toMatchObject({ Type: "String", Default: "01" });
    const pattern = new RegExp(String(parameter.AllowedPattern));
    for (const ok of ["01", "02", "09", "10", "42", "99"]) expect(pattern.test(ok), ok).toBe(true);
    for (const bad of ["00", "1", "001", "100", "", "1a", "-1", "01 "]) expect(pattern.test(bad), bad).toBe(false);
  });

  it("is versioned, locked ten years in COMPLIANCE by default, S3-encrypted, private, owner-enforced and kept", () => {
    expect(bucket.DeletionPolicy).toBe("RetainExceptOnCreate");
    expect(bucket.UpdateReplacePolicy).toBe("Retain");
    expect(properties.ObjectLockEnabled).toBe(true);
    expect(properties.ObjectLockConfiguration).toEqual({
      ObjectLockEnabled: "Enabled",
      Rule: { DefaultRetention: { Mode: "COMPLIANCE", Years: 10 } },
    });
    expect(properties.VersioningConfiguration).toEqual({ Status: "Enabled" });
    expect(properties.BucketEncryption).toEqual({
      ServerSideEncryptionConfiguration: [
        { ServerSideEncryptionByDefault: { SSEAlgorithm: "AES256" }, BucketKeyEnabled: false },
      ],
    });
    expect(properties.PublicAccessBlockConfiguration).toEqual({
      BlockPublicAcls: true,
      BlockPublicPolicy: true,
      IgnorePublicAcls: true,
      RestrictPublicBuckets: true,
    });
    expect(properties.OwnershipControls).toEqual({ Rules: [{ ObjectOwnership: "BucketOwnerEnforced" }] });
  });

  // This test's subject changed: the bucket now tells EventBridge of each record so the gate's bell rings. That is its
  // one notification, with no Lambda, queue or topic target a writer could lean on.
  it("has no lifecycle, no replication, no notification target but EventBridge, and no other configuration", () => {
    expect(properties.NotificationConfiguration).toEqual({ EventBridgeConfiguration: { EventBridgeEnabled: true } });
    expect(Object.keys(properties).sort()).toEqual(
      [
        "BucketName",
        "NotificationConfiguration",
        "ObjectLockEnabled",
        "ObjectLockConfiguration",
        "VersioningConfiguration",
        "BucketEncryption",
        "PublicAccessBlockConfiguration",
        "OwnershipControls",
        "LoggingConfiguration",
        "Tags",
      ].sort(),
    );
  });

  it("logs access to the existing access-log bucket when there is one, and nowhere when there is not", () => {
    const on = normalise(properties.LoggingConfiguration as CfnValue, {
      ...HUB_TEMPLATE_MAP,
      refs: { ...HUB_TEMPLATE_MAP.refs, AccessLogBucket: "<ACCESS_LOG_BUCKET>" },
      conditions: { ...HUB_TEMPLATE_MAP.conditions, HasAccessLogBucket: true },
    });
    expect(on).toEqual({
      DestinationBucketName: "<ACCESS_LOG_BUCKET>",
      LogFilePrefix: "wardensec-authority-<HUB_ACCT>-<INSTALL_ID>-g<AUTHORITY_GENERATION>/",
    });
    const off = normalise(
      { x: properties.LoggingConfiguration as CfnValue },
      {
        ...HUB_TEMPLATE_MAP,
        conditions: { ...HUB_TEMPLATE_MAP.conditions, HasAccessLogBucket: false },
      },
    );
    expect(off).toEqual({});
  });

  it("carries the design's statements, the retire role's write-once uninstall files and the installer deny, each with its exact keys, in order", () => {
    expect(policy.Version).toBe("2012-10-17");
    expect(policy.Statement.map((s) => s.Sid)).toEqual(EXPECTED.map((s) => s.Sid));
    for (const [i, want] of EXPECTED.entries()) expect(policy.Statement[i], want.Sid).toEqual(want);
  });

  it("names the notary as the only writer: no statement anywhere allows a put or a retention change on it", () => {
    const docs = sizedTemplateDocs();
    const name = INSTALL_VALUES.AUTHORITY_BUCKET as string;
    const strings = (v: unknown): string[] => (v === undefined ? [] : (Array.isArray(v) ? v : [v]).map(String));
    const glob = (pattern: string, value: string, ignoreCase: boolean) =>
      new RegExp(
        `^${[...pattern].map((c) => (c === "*" ? ".*" : c === "?" ? "." : c.replace(/[.+^${}()|[\]\\]/g, "\\$&"))).join("")}$`,
        ignoreCase ? "i" : "",
      ).test(value);
    const reaching: string[] = [];
    for (const d of docs) {
      // A watcher's pattern and an endpoint's policy grant nothing: one matches events, the other only bounds.
      if (d.type === "AWS::Events::Rule" || d.type === "AWS::EC2::VPCEndpoint") continue;
      for (const s of (d.doc as { Statement?: Statement[] }).Statement ?? []) {
        if (s.Effect !== "Allow") continue;
        const resources = strings(s.Resource);
        if (!resources.some((r) => glob(r, `arn:aws:s3:::${name}/r/000000000001.json`, false))) continue;
        for (const action of ["s3:PutObject", "s3:PutObjectRetention", "s3:PutObjectLegalHold"]) {
          if (strings(s.Action).some((a) => glob(a, action, true)))
            reaching.push(`${d.template}/${d.logicalId}/${s.Sid}: ${action}`);
        }
      }
    }
    // The boundary's Ceiling names s3:PutObject on "*", and its own DenyS3Put takes the authority bucket
    // back out for every role that carries it. The notary's own role is the one grant of a put on this bucket by name,
    // under its own boundary, which allows the same and no more. The deploy role's boundary allows "*" and its own
    // NoStateOrAuthorityWrites takes every object write on this bucket back out (tested below).
    expect(reaching).toEqual([
      "hub/NotaryRole/AuthorityRecords: s3:PutObject",
      "member/Boundary/Ceiling: s3:PutObject",
      "base/DeployBoundary/Deploy: s3:PutObject",
      "base/DeployBoundary/Deploy: s3:PutObjectRetention",
      "base/DeployBoundary/Deploy: s3:PutObjectLegalHold",
      "boundaries/Boundary/Ceiling: s3:PutObject",
      "boundaries/NotaryBoundary/AuthorityRecords: s3:PutObject",
    ]);
  });

  it("fits the bucket-policy cap at representative size", () => {
    const sized = sizedTemplateDocs().find((d) => d.logicalId === "AuthorityBucketPolicy");
    expect(sized?.cap).toBe(CAPS.bucketPolicy);
    expect(sized?.size).toBeLessThan(CAPS.bucketPolicy);
  });

  it("is the bucket the policy, the watcher and the output all name", () => {
    expect((findResource(template, "AuthorityBucketPolicy").Properties as CfnObject).Bucket).toEqual({
      Ref: "AuthorityBucket",
    });
    const outputs = template.Outputs as Record<string, CfnObject>;
    expect(outputs.AuthorityBucketName?.Value).toEqual({ Ref: "AuthorityBucket" });
    const watcher = findResource(template, "AuthorityBucketWatcherRule").Properties as CfnObject;
    const pattern = watcher.EventPattern as { detail: { requestParameters: { bucketName: unknown } } };
    expect(pattern.detail.requestParameters.bucketName).toEqual([{ Ref: "AuthorityBucket" }]);
  });
});

// ---- the state bucket's run objects and the Witness ------------------------------------------
//
// The statement family with one author: RunObjectsWriteOnce, NoUnversionedDelete, the two Witness statements and
// DenyEveryoneElse's exemptions. The prefixes come from WRITE_ONCE_PREFIXES and the exemptions from
// STATE_BUCKET_ADMITTED (tools/state-bucket.ts), one constant each; a new prefix or exemption extends a constant and
// never adds a parallel statement, which the per-principal check below refuses. The evaluator then proves what the statements
// do together, for the rendered policy of one install.
describe("the state bucket's run objects and the Witness", () => {
  const template = loadTemplate(TEMPLATES[0] as Template);
  const hubDocs = [...extractPolicyDocuments(template), ...foundationPolicies];
  type Switches = { CreateConsole: boolean; HasWitness: boolean };
  const mapFor = (s: Switches): typeof HUB_TEMPLATE_MAP => ({
    ...HUB_TEMPLATE_MAP,
    conditions: { ...HUB_TEMPLATE_MAP.conditions, ...s },
  });
  const placeholders = (s: Switches): EvalPolicy =>
    placeholderDoc(findPolicyDoc(hubDocs, "StateBucketPolicy"), mapFor(s)) as EvalPolicy;
  const rendered = (s: Switches): EvalPolicy => renderJson(placeholders(s), INSTALL_VALUES, { strict: true });
  const SWITCHES: Switches[] = [
    { CreateConsole: false, HasWitness: false },
    { CreateConsole: true, HasWitness: false },
    { CreateConsole: false, HasWitness: true },
    { CreateConsole: true, HasWitness: true },
  ];
  const sid = (p: EvalPolicy, id: string) => p.Statement.find((s) => s.Sid === id);

  const BUCKET = "arn:<P>:s3:::<STATE_BUCKET>";
  const WRITE_ONCE = writeOnceKeyPatterns().map((k) => `${BUCKET}/${k}`);
  const WITNESS_ROLES = WITNESS_ROLE_NAMES.map((n) => `arn:<P>:iam::<WITNESS_ACCT>:role/${n}`);

  it("takes WitnessAccountId, empty by default: no Witness is required, and an empty one admits nobody", () => {
    expect((template.Parameters as CfnObject).WitnessAccountId).toMatchObject({
      Type: "String",
      Default: "",
      AllowedPattern: "^([0-9]{12})?$",
    });
    expect((template.Conditions as CfnObject).HasWitness).toEqual({
      "Fn::Not": [{ "Fn::Equals": [{ Ref: "WitnessAccountId" }, ""] }],
    });
  });

  it("covers every write-once prefix under the instance and each profile, from WRITE_ONCE_PREFIXES, and nothing else", () => {
    expect(writeOnceKeyPatterns()).toEqual([
      ...WRITE_ONCE_PREFIXES.map((p) => `wardensec/<INSTALL_ID>/${p}*`),
      MEMBER_PLAN_KEY_PATTERN,
      ...WRITE_ONCE_PREFIXES.map((p) => `wardensec/<INSTALL_ID>/profiles/log/${p}*`),
    ]);
    // Every key the layout names, in each profile: covered exactly when the store writes it once. An IAM `*` matches
    // `/`, so `wardensec/*/runs/*` would also catch the board's run pages and the console's run requests.
    const RUN = "01J9Z8Y7X6W5V4T3S2R1Q0P9N8";
    const runObjects = sid(rendered(SWITCHES[3] as Switches), "RunObjectsWriteOnce");
    const bucket = renderJson<string>(BUCKET, INSTALL_VALUES);
    const covered = (key: string) => asList(runObjects?.Resource).some((p) => glob(p, `${bucket}/${key}`, false));
    const keys: string[] = [];
    for (const profile of RunProfile.options) {
      const scope = { instance_id: INSTALL_VALUES.INSTALL_ID as string, profile };
      for (const name of Object.keys(STATE_KEY_CLASS) as (keyof typeof stateKeys)[]) {
        const make = stateKeys[name] as unknown as (...args: unknown[]) => string;
        keys.push(make(scope, RUN, RUN));
      }
    }
    expect(keys.length).toBe(2 * Object.keys(STATE_KEY_CLASS).length);
    for (const key of keys) expect(covered(key), key).toBe(stateKeyClass(key) === "write_once");
    expect(covered("wardensec/abcdefgh/dashboard/runs/x.html")).toBe(false);
    expect(covered("wardensec/abcdefgh/console/runs/x.json")).toBe(false);
    // Bound to this install: another instance prefix in the bucket is not this install's run state.
    expect(covered("wardensec/wardensec/runs/x.manifest.json")).toBe(false);
  });

  it("RunObjectsWriteOnce and NoUnversionedDelete carry their exact condition keys, and no exemption on unversioned deletes", () => {
    for (const s of SWITCHES) {
      const p = placeholders(s);
      expect(sid(p, "RunObjectsWriteOnce"), JSON.stringify(s)).toEqual({
        Sid: "RunObjectsWriteOnce",
        Effect: "Deny",
        Principal: "*",
        Action: "s3:PutObject",
        Resource: WRITE_ONCE,
        Condition: { Null: { "s3:if-none-match": "true" } },
      });
      // M9: a delete marker then an If-None-Match put would rewrite a write-once object. Nobody may place one, the
      // deploy role and the Witness included. A versioned delete is DeleteObjectVersion, which retention refuses.
      expect(sid(p, "NoUnversionedDelete"), JSON.stringify(s)).toEqual({
        Sid: "NoUnversionedDelete",
        Effect: "Deny",
        Principal: "*",
        Action: "s3:DeleteObject",
        Resource: WRITE_ONCE,
      });
    }
  });

  it("lets the three Witness roles, by full ARN in the Witness account, publish under witness/ and nobody else write there", () => {
    const on = placeholders({ CreateConsole: true, HasWitness: true });
    expect(sid(on, "WitnessPublish")).toEqual({
      Sid: "WitnessPublish",
      Effect: "Allow",
      // The account root with the roles in a condition, never a role ARN as the principal: S3 refuses a policy whose
      // principal does not exist yet, and a principal ARN stops matching if the role is ever made again (M1).
      Principal: { AWS: "arn:<P>:iam::<WITNESS_ACCT>:root" },
      Action: "s3:PutObject",
      Resource: `${BUCKET}/${WITNESS_KEY_PATTERN}`,
      Condition: { ArnEquals: { "aws:PrincipalArn": WITNESS_ROLES } },
    });
    expect(sid(on, "WitnessNoOtherWrite")).toEqual({
      Sid: "WitnessNoOtherWrite",
      Effect: "Deny",
      Principal: "*",
      Action: "s3:PutObject",
      Resource: `${BUCKET}/wardensec/*/witness/*`,
      Condition: { ArnNotEquals: { "aws:PrincipalArn": WITNESS_ROLES } },
    });
    // With no Witness there is no publisher, and the prefix is closed to everyone.
    const off = placeholders({ CreateConsole: true, HasWitness: false });
    expect(sid(off, "WitnessPublish")).toBeUndefined();
    expect(sid(off, "WitnessNoOtherWrite")).toEqual({
      Sid: "WitnessNoOtherWrite",
      Effect: "Deny",
      Principal: "*",
      Action: "s3:PutObject",
      Resource: `${BUCKET}/wardensec/*/witness/*`,
    });
  });

  it("takes DenyEveryoneElse's exemptions from STATE_BUCKET_ADMITTED, in order, under every setting", () => {
    for (const s of SWITCHES) {
      const deny = sid(placeholders(s), "DenyEveryoneElse");
      expect(deny?.Condition?.ArnNotLike?.["aws:PrincipalArn"], JSON.stringify(s)).toEqual(admittedArns(s));
      expect(Object.keys(deny?.Condition ?? {}), JSON.stringify(s)).toEqual(["ArnNotLike"]);
    }
    expect(admittedArns({ CreateConsole: true, HasWitness: true })).toEqual([
      "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Hub-ReadOnly",
      "arn:<P>:iam::<HUB_ACCT>:role/<ANALYST_ROLE>",
      "arn:<P>:iam::<HUB_ACCT>:role/<AUDITOR_ROLE>",
      "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Deploy",
      "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Installer",
      "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Console",
      "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Gate",
      "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Witness-Reader",
      ...WITNESS_ROLES,
      "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Defend-Verifier",
      // the checks function, with a release that names its code.
      "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Checks",
      "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Gate-Retire",
      "arn:<P>:iam::<HUB_ACCT>:role/wardensec-signer",
    ]);
    expect(admittedArns({ CreateConsole: true, HasWitness: true, HasChecks: false })).not.toContain(
      "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Checks",
    );
  });

  function stateLayout(): string[] {
    // Every key the layout writes, for each profile, as the bucket's object ARNs.
    const layout: string[] = [];
    for (const profile of RunProfile.options) {
      const scope = { instance_id: INSTALL_PLACEHOLDER, profile };
      for (const name of Object.keys(STATE_KEY_CLASS) as (keyof typeof stateKeys)[]) {
        const make = stateKeys[name] as unknown as (...args: unknown[]) => string;
        layout.push(
          renderJson<string>(`${BUCKET}/${make(scope, "01J9Z8Y7X6W5V4T3S2R1Q0P9N8", "E-1")}`, INSTALL_VALUES),
        );
      }
    }
    return layout;
  }

  const hub = renderJson<string>("arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Hub-ReadOnly", INSTALL_VALUES);
  const strangers = ["Wardensec-Something-New", "wardensec-witness-cycle"].map(
    (n) => `arn:${INSTALL_VALUES.P as string}:iam::${INSTALL_VALUES.HUB_ACCT as string}:role/${n}`,
  );

  function familyFindings(policy: EvalPolicy, principals: readonly string[]): string[] {
    const findings = parallelStatements(policy, principals, stateLayout());
    const writers = policy.Statement.filter((statement) => statement.Sid === "DenyHubControlWrites");
    if (writers.length !== 1) findings.push("DenyHubControlWrites must appear exactly once");
    if (
      writers.some(({ Principal }) => {
        const names = Principal === "*" ? [] : asList(Principal?.AWS);
        return names.length !== 1 || names[0] !== hub;
      })
    )
      findings.push("DenyHubControlWrites must name only the hub principal");
    return findings;
  }

  it("holds the family to one statement per rule, one principal at a time, and the check is a real gate", () => {
    for (const s of SWITCHES) {
      const principals = [...renderJson<string[]>(admittedArns(s), INSTALL_VALUES, { strict: true }), ...strangers];
      expect(familyFindings(rendered(s), principals), JSON.stringify(s)).toEqual([]);
    }
  });

  it.each([
    {
      mutation: "duplicate DenyHubControlWrites",
      rewrite: (statements: readonly EvalStatement[], writer: EvalStatement) => [...statements, { ...writer }],
      finding: "DenyHubControlWrites must appear exactly once",
    },
    {
      mutation: "two DenyHubControlWrites principals",
      rewrite: (statements: readonly EvalStatement[], writer: EvalStatement) =>
        statements.map((statement) =>
          statement === writer ? { ...writer, Principal: { AWS: [hub, ...strangers.slice(0, 1)] } } : statement,
        ),
      finding: "DenyHubControlWrites must name only the hub principal",
    },
    {
      mutation: "missing DenyHubControlWrites",
      rewrite: (statements: readonly EvalStatement[], writer: EvalStatement) =>
        statements.filter((statement) => statement !== writer),
      finding: "DenyHubControlWrites must appear exactly once",
    },
  ])("rejects $mutation in the state policy", ({ rewrite, finding }) => {
    const policy = rendered({ CreateConsole: true, HasWitness: true });
    const writer = sid(policy, "DenyHubControlWrites");
    if (writer === undefined) throw new Error("missing DenyHubControlWrites in the original policy");
    const mutated = { ...policy, Statement: rewrite(policy.Statement, writer) };
    expect(familyFindings(mutated, [hub, ...strangers])).toContain(finding);
  });

  it("keeps unknown statements subject to the overlap check", () => {
    const policy = rendered({ CreateConsole: true, HasWitness: true });
    const writer = sid(policy, "DenyHubControlWrites");
    const reader = sid(policy, "AnalystRO");
    if (!writer || !reader) throw new Error("missing state policy entry");
    const analyst = asList(reader.Principal !== "*" ? reader.Principal?.AWS : undefined)[0] as string;
    const withStatement = (statement: EvalStatement): EvalPolicy => ({
      ...policy,
      Statement: [...policy.Statement, statement],
    });
    expect(familyFindings(withStatement({ ...reader, Sid: "AdditionalReader" }), [analyst])).toEqual([
      `${analyst}: AnalystRO and AdditionalReader are one rule written twice`,
    ]);
    expect(
      familyFindings(withStatement({ ...writer, Sid: "Independent", Action: "iam:GetRole", Resource: hub }), [hub]),
    ).toEqual([]);
    const wildcard: EvalPolicy = {
      ...policy,
      Statement: policy.Statement.map((statement) =>
        statement === writer ? { ...statement, Principal: "*" } : statement,
      ),
    };
    expect(familyFindings(wildcard, [hub, ...strangers])).toContain(
      "DenyHubControlWrites must name only the hub principal",
    );
  });

  it("preserves overlap findings for mutated rendered statements", () => {
    const corpus = [
      ...SWITCHES.map(rendered),
      ...["AuthorityBucketPolicy", "SignedCodeBucketPolicy"].map((name) =>
        renderJson<EvalPolicy>(placeholderDoc(findPolicyDoc(hubDocs, name), HUB_TEMPLATE_MAP), INSTALL_VALUES),
      ),
    ];
    const principals = [
      ...renderJson<string[]>(admittedArns({ CreateConsole: true, HasWitness: true }), INSTALL_VALUES),
      ...strangers,
    ];
    const samples = stateLayout().slice(0, 4);
    let compared = 0;
    for (const [docIndex, policy] of corpus.entries()) {
      const callers = [
        ...new Set([
          ...principals,
          ...policy.Statement.flatMap(({ Principal }) =>
            Principal === "*" ? [] : asList(Principal?.AWS).filter((principal) => principal.startsWith("arn:")),
          ),
        ]),
      ];
      for (const [index, statement] of policy.Statement.entries()) {
        // Small windows exercise every statement without re-running the slow reference over the whole document.
        const peer = policy.Statement[(index + 1) % policy.Statement.length] as EvalStatement;
        const other = policy.Statement[(index + 2) % policy.Statement.length] as EvalStatement;
        const action = asList(statement.Action)[0] ?? "s3:GetObject";
        const resource = asList(statement.Resource)[0] ?? "*";
        const common = { ...statement, Sid: "Mutated" };
        const deny: EvalStatement = {
          ...common,
          Effect: "Deny",
          Principal: "*",
          Action: action,
          NotAction: undefined,
          Resource: resource,
          NotResource: undefined,
        };
        const noKeys = { ...deny, Sid: "NoKeys", Condition: undefined };
        const emptyKey = { ...deny, Sid: "EmptyKey", Condition: { Null: { "": "true" } } };
        const changes: Record<string, EvalStatement[]> = {
          duplicate: [statement, peer, statement],
          remove: [peer, other],
          wildcard: [statement, { ...common, Principal: "*" }],
          missingPrincipal: [statement, { ...common, Principal: undefined }],
          twoPrincipals: [statement, { ...common, Principal: { AWS: [hub, ...strangers] } }],
          actionOverlap: [statement, { ...common, Action: action.toUpperCase(), NotAction: undefined }],
          actionDisjoint: [statement, { ...common, Action: "example:IndependentAction", NotAction: undefined }],
          actionComplement: [statement, { ...common, Action: undefined, NotAction: action }],
          resourceOverlap: [statement, { ...common, Resource: resource.replace(/[*?]/g, "x"), NotResource: undefined }],
          resourceDisjoint: [statement, { ...common, Resource: "unrelated-resource", NotResource: undefined }],
          resourceComplement: [statement, { ...common, Resource: undefined, NotResource: resource }],
          emptyKey: [emptyKey, { ...emptyKey, Sid: "SecondEmptyKey" }],
          missingCondition: [emptyKey, noKeys],
          missingConditionFirst: [noKeys, emptyKey],
          emptyCondition: [{ ...noKeys, Condition: {} }, emptyKey],
          emptyConditionBlock: [{ ...noKeys, Condition: { Null: {} } }, emptyKey],
        };
        for (const [mutation, Statement] of Object.entries(changes)) {
          const input = { ...policy, Statement };
          expect(parallelStatements(input, callers, samples), `${docIndex}/${index}: ${mutation}`).toEqual(
            referenceParallelStatements(input, callers, samples),
          );
          compared++;
        }
      }
    }
    expect(compared).toBeGreaterThan(1_000);
    // Under load this took 13.2 s. It compares mutated statements across the complete rendered policy corpus.
  }, 40_000);

  it("counts an empty request key as present in overlapping Deny statements", () => {
    const deny: EvalStatement = {
      Sid: "First",
      Effect: "Deny",
      Principal: "*",
      Action: "s3:GetObject",
      Resource: renderJson<string>(`${BUCKET}/example`, INSTALL_VALUES),
      Condition: { Null: { "": "true" } },
    };
    expect(parallelStatements({ Version: "2012-10-17", Statement: [deny, { ...deny, Sid: "Second" }] }, [hub])).toEqual(
      [`${hub}: First and Second are one rule written twice`],
    );
  });

  it("rejects overlapping Deny and Allow statements", () => {
    const layout = stateLayout();
    const p = rendered({ CreateConsole: true, HasWitness: true });
    const state = renderJson<string>(BUCKET, INSTALL_VALUES);
    // A second write-once statement over a prefix the family already covers, the shape forbids.
    const parallelDeny: EvalPolicy = {
      ...p,
      Statement: [
        ...p.Statement,
        {
          Sid: "DenyIntelOverwrite",
          Effect: "Deny",
          Principal: "*",
          Action: "s3:PutObject",
          Resource: `${state}/wardensec/abcdefgh/findings/*`,
          Condition: { Null: { "s3:if-none-match": "true" } },
        },
      ],
    };
    expect(parallelStatements(parallelDeny, [hub], layout)).toEqual([
      `${hub}: RunObjectsWriteOnce and DenyIntelOverwrite are one rule written twice`,
    ]);
    // A second Allow for a role the bucket already grants the same action.
    const analyst = renderJson<string>("arn:<P>:iam::<HUB_ACCT>:role/<ANALYST_ROLE>", INSTALL_VALUES);
    const parallelAllow: EvalPolicy = {
      ...p,
      Statement: [
        ...p.Statement,
        {
          Sid: "ReadAgain",
          Effect: "Allow",
          Principal: { AWS: analyst },
          Action: "s3:GetObject",
          Resource: `${state}/*`,
        },
      ],
    };
    expect(parallelStatements(parallelAllow, [analyst], layout)).toEqual([
      `${analyst}: AnalystRO and ReadAgain are one rule written twice`,
    ]);
  });

  it("fits the bucket-policy cap at representative size with the console and the Witness on", () => {
    const p = rendered({ CreateConsole: true, HasWitness: true });
    expect(JSON.stringify(p).length).toBeLessThan(CAPS.bucketPolicy);
    const sized = sizedTemplateDocs().find((d) => d.logicalId === "StateBucketPolicy");
    expect(sized?.size).toBeLessThan(CAPS.bucketPolicy);
  });

  // ---- what the statements do together, for one install ----

  const values = INSTALL_VALUES;
  const P = values.P as string;
  const HUB_ACCT = values.HUB_ACCT as string;
  const WITNESS_ACCT = values.WITNESS_ACCT as string;
  const STATE = `arn:${P}:s3:::${values.STATE_BUCKET as string}`;
  const role = (account: string, name: string) => `arn:${P}:iam::${account}:role/${name}`;
  const HUB = role(HUB_ACCT, "Wardensec-Hub-ReadOnly");
  const DEPLOY = role(HUB_ACCT, "Wardensec-Deploy");
  const CONSOLE = role(HUB_ACCT, "Wardensec-Console");
  const READER = role(HUB_ACCT, "Wardensec-Witness-Reader");
  const CYCLE = role(WITNESS_ACCT, "wardensec-witness-cycle");
  const FEED = role(WITNESS_ACCT, "wardensec-witness-feed");
  const UPDATER = role(WITNESS_ACCT, "wardensec-witness-updater");
  const EVERYTHING: EvalPolicy = {
    Version: "2012-10-17",
    Statement: [{ Effect: "Allow", Action: "s3:*", Resource: "*" }],
  };
  const TLS = { "aws:SecureTransport": "true" } as const;
  const ONCE = { ...TLS, "s3:if-none-match": "*" } as const;
  const ask = (
    policy: EvalPolicy,
    principal: string,
    action: string,
    key: string,
    context: Readonly<Record<string, string>> = TLS,
  ) => evaluate(policy, EVERYTHING, { principal, action, resource: `${STATE}/${key}`, context }, HUB_ACCT);
  const ALL_ON = rendered({ CreateConsole: true, HasWitness: true });
  const WRITE_ONCE_KEYS = [
    "wardensec/abcdefgh/runs/01J9Z8Y7X6W5V4T3S2R1Q0P9N8.manifest.json",
    "wardensec/abcdefgh/snapshots/01J9Z8Y7X6W5V4T3S2R1Q0P9N8.json.gz",
    "wardensec/abcdefgh/findings/01J9Z8Y7X6W5V4T3S2R1Q0P9N8.json.gz",
    "wardensec/abcdefgh/evidence/01J9Z8Y7X6W5V4T3S2R1Q0P9N8/e1.json",
    "wardensec/abcdefgh/profiles/log/runs/01J9Z8Y7X6W5V4T3S2R1Q0P9N8.objects.json",
    "wardensec/abcdefgh/inbox/E01/01J9Z8Y7X6W5V4T3S2R1Q0P9N8.wdb",
  ];

  it("reserves removal run reports for the retirement service while the hub stands", () => {
    const key = `wardensec/${values.INSTALL_ID}/uninstall/01J9Z8Y7X6W5V4T3S2R1Q0P9N8/progress.json`;
    for (const writer of [HUB, CONSOLE, DEPLOY, role(HUB_ACCT, "Wardensec-Installer")]) {
      for (const action of ["s3:PutObject", "s3:DeleteObject", "s3:DeleteObjectVersion"])
        expect(ask(ALL_ON, writer, action, key).deniedBy).toContain("RetireRecordWriter");
    }
    expect(ask(ALL_ON, role(HUB_ACCT, "Wardensec-Gate-Retire"), "s3:PutObject", key).verdict).toBe("allow");
  });

  it("refuses every put under a write-once prefix that does not carry If-None-Match, and admits the one that does", () => {
    for (const key of WRITE_ONCE_KEYS) {
      expect(ask(ALL_ON, HUB, "s3:PutObject", key), key).toEqual({
        verdict: "deny",
        deniedBy: ["RunObjectsWriteOnce"],
      });
      expect(ask(ALL_ON, HUB, "s3:PutObject", key, ONCE).verdict, key).toBe("allow");
    }
    // The overwritable keys stay overwritable: rewritten every run, never trusted.
    for (const key of [
      "wardensec/abcdefgh/aggregates/current.json",
      "wardensec/abcdefgh/resolved/index.json",
      "wardensec/abcdefgh/ledger/head.json",
      "wardensec/abcdefgh/dashboard/index.html",
      "wardensec/abcdefgh/dashboard/runs/01J9Z8Y7X6W5V4T3S2R1Q0P9N8.html",
      "wardensec/abcdefgh/profiles/log/dashboard/runs/01J9Z8Y7X6W5V4T3S2R1Q0P9N8.json",
    ]) {
      expect(ask(ALL_ON, HUB, "s3:PutObject", key).verdict, key).toBe("allow");
    }
  });

  it("refuses an unversioned delete under a write-once prefix to every principal, and only that (M9)", () => {
    for (const key of WRITE_ONCE_KEYS) {
      for (const who of [HUB, DEPLOY, CONSOLE, READER, CYCLE]) {
        expect(ask(ALL_ON, who, "s3:DeleteObject", key).deniedBy, `${who} ${key}`).toContain("NoUnversionedDelete");
      }
      // A delete that names a version is s3:DeleteObjectVersion, Object Lock's to refuse while the retention lasts and
      // the one way to take a delete marker off again. It is not this statement's.
      const versioned = ask(ALL_ON, DEPLOY, "s3:DeleteObjectVersion", key, { ...TLS, "s3:versionid": "v1" });
      expect(versioned.deniedBy, key).not.toContain("NoUnversionedDelete");
    }
    expect(ask(ALL_ON, DEPLOY, "s3:DeleteObject", "wardensec/abcdefgh/dashboard/index.html").verdict).toBe("allow");
  });

  it("lets each Witness role publish a checkpoint once, from its own account, and nowhere else", () => {
    const checkpoint = "wardensec/abcdefgh/witness/checkpoint/01J9Z8Y7X6W5V4T3S2R1Q0P9N8.json";
    for (const who of [CYCLE, FEED, UPDATER]) {
      expect(ask(ALL_ON, who, "s3:PutObject", checkpoint, ONCE), who).toEqual({ verdict: "allow", deniedBy: [] });
      expect(ask(ALL_ON, who, "s3:PutObject", checkpoint).deniedBy, who).toEqual(["RunObjectsWriteOnce"]);
      // Admitted past DenyEveryoneElse, but granted nothing else: across accounts the bucket must allow too.
      expect(ask(ALL_ON, who, "s3:PutObject", WRITE_ONCE_KEYS[0] as string, ONCE).verdict, who).toBe("implicit deny");
      expect(ask(ALL_ON, who, "s3:GetObject", WRITE_ONCE_KEYS[0] as string).verdict, who).toBe("implicit deny");
    }
  });

  it("refuses a write under witness/ to every other principal, the hub, the deploy role and look-alikes included", () => {
    const checkpoint = "wardensec/abcdefgh/witness/checkpoint/01J9Z8Y7X6W5V4T3S2R1Q0P9N8.json";
    for (const who of [HUB, DEPLOY, CONSOLE, READER]) {
      expect(ask(ALL_ON, who, "s3:PutObject", checkpoint, ONCE).deniedBy, who).toContain("WitnessNoOtherWrite");
    }
    // The same role name in the hub's account, and a fourth role in the Witness account, are nobody.
    const lookAlike = ask(ALL_ON, role(HUB_ACCT, "wardensec-witness-cycle"), "s3:PutObject", checkpoint, ONCE);
    expect(lookAlike.deniedBy).toEqual(["DenyEveryoneElse", "WitnessNoOtherWrite"]);
    const courier = ask(ALL_ON, role(WITNESS_ACCT, "wardensec-witness-courier"), "s3:PutObject", checkpoint, ONCE);
    expect(courier.deniedBy).toEqual(["DenyEveryoneElse", "WitnessNoOtherWrite"]);
    // Under a profile's prefix too: the deny covers every instance path, the publish grant only the one it reads.
    const profiled = "wardensec/abcdefgh/profiles/log/witness/checkpoint/x.json";
    expect(ask(ALL_ON, HUB, "s3:PutObject", profiled, ONCE).deniedBy).toContain("WitnessNoOtherWrite");
    expect(ask(ALL_ON, CYCLE, "s3:PutObject", profiled, ONCE).verdict).toBe("implicit deny");
  });

  it("admits the Witness reader to read run records, and with no Witness admits none of the four", () => {
    expect(ask(ALL_ON, READER, "s3:GetObject", WRITE_ONCE_KEYS[0] as string).verdict).toBe("allow");
    const noWitness = rendered({ CreateConsole: true, HasWitness: false });
    const checkpoint = "wardensec/abcdefgh/witness/checkpoint/x.json";
    expect(ask(noWitness, READER, "s3:GetObject", WRITE_ONCE_KEYS[0] as string).deniedBy).toEqual(["DenyEveryoneElse"]);
    for (const who of [CYCLE, FEED, UPDATER]) {
      expect(ask(noWitness, who, "s3:PutObject", checkpoint, ONCE).deniedBy, who).toEqual([
        "DenyEveryoneElse",
        "WitnessNoOtherWrite",
      ]);
    }
    expect(ask(noWitness, HUB, "s3:PutObject", checkpoint, ONCE).deniedBy).toEqual(["WitnessNoOtherWrite"]);
  });

  it("leaves the console's writes as they were: run requests once, nothing outside console/", () => {
    const request = "wardensec/abcdefgh/console/runs/01J9Z8Y7X6W5V4T3S2R1Q0P9N8.json";
    expect(ask(ALL_ON, CONSOLE, "s3:PutObject", request, ONCE).verdict).toBe("allow");
    expect(ask(ALL_ON, CONSOLE, "s3:PutObject", request).deniedBy).toEqual(["DenyRunRequestOverwrite"]);
    expect(ask(ALL_ON, CONSOLE, "s3:PutObject", WRITE_ONCE_KEYS[0] as string, ONCE).deniedBy).toEqual([
      "DenyConsolePutOutsideConsole",
    ]);
  });
});

describe("the policy evaluator is strict about what it models", () => {
  const HUB = "arn:aws:iam::000000000000:role/Wardensec-Hub-ReadOnly";
  const KEY = "arn:aws:s3:::b/k";
  const policy = (Condition: EvalStatement["Condition"]): EvalPolicy => ({
    Version: "2012-10-17",
    Statement: [{ Sid: "S", Effect: "Deny", Principal: "*", Action: "s3:PutObject", Resource: "*", Condition }],
  });
  const all: EvalPolicy = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "s3:*", Resource: "*" }] };
  const none: EvalPolicy = { Version: "2012-10-17", Statement: [] };
  const verdict = (p: EvalPolicy, context: Record<string, string>) =>
    evaluate(p, all, { principal: HUB, action: "s3:PutObject", resource: KEY, context }, "000000000000").verdict;

  it("throws on an operator it does not model, and reads Null as absence and presence", () => {
    expect(() => verdict(policy({ IpAddress: { "aws:SourceIp": "10.0.0.0/8" } }), {})).toThrow(/does not model/);
    expect(verdict(policy({ Null: { "s3:versionid": "true" } }), {})).toBe("deny");
    expect(verdict(policy({ Null: { "s3:versionid": "true" } }), { "s3:versionid": "v" })).toBe("allow");
  });

  it("needs both sides across accounts, and either side within one", () => {
    const grant = (AWS: string): EvalPolicy => ({
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", Principal: { AWS }, Action: "s3:GetObject", Resource: "*" }],
    });
    const other = "arn:aws:iam::222222222222:role/r";
    const req = (principal: string) => ({ principal, action: "s3:GetObject", resource: KEY });
    expect(evaluate(grant("arn:aws:iam::222222222222:root"), all, req(other), "000000000000").verdict).toBe("allow");
    expect(evaluate(grant("arn:aws:iam::222222222222:root"), none, req(other), "000000000000").verdict).toBe(
      "implicit deny",
    );
    expect(evaluate(none, all, req(other), "000000000000").verdict).toBe("implicit deny");
    expect(evaluate(grant("arn:aws:iam::000000000000:root"), none, req(HUB), "000000000000").verdict).toBe(
      "implicit deny",
    );
    expect(evaluate(grant(HUB), none, req(HUB), "000000000000").verdict).toBe("allow");
  });

  it("finds overlap between two patterns exactly when one string matches both", () => {
    expect(globsOverlap("a/*/runs/*", "a/b/dashboard/runs/x")).toBe(true);
    expect(globsOverlap("a/b/runs/*", "a/b/dashboard/*")).toBe(false);
    expect(globsOverlap("a/*", "*/b")).toBe(true);
    expect(globsOverlap("a?c", "abd")).toBe(false);
    expect(globsOverlap("s3:Get*", "S3:GETOBJECT", true)).toBe(true);
  });
});

// ----, 12: a single account with no organisation -------------------------------------------

describe("the hub's endpoint policies with and without an organization", () => {
  const template = loadTemplate(TEMPLATES[0] as Template);
  const hubDocs = [...extractPolicyDocuments(template), ...foundationPolicies];
  // The model endpoint is not estate-pinned: it admits one role and the pinned models (evaluated below).
  const endpoints = hubDocs.filter(
    (d) => d.type === "AWS::EC2::VPCEndpoint" && !NOT_ESTATE_PINNED_ENDPOINTS.includes(d.logicalId),
  );
  type Switches = { HasOrg: boolean; HasWitness: boolean };
  const SWITCHES: Switches[] = [
    { HasOrg: true, HasWitness: false },
    { HasOrg: true, HasWitness: true },
    { HasOrg: false, HasWitness: false },
    { HasOrg: false, HasWitness: true },
  ];
  const mapFor = (s: Switches): typeof HUB_TEMPLATE_MAP => ({
    ...HUB_TEMPLATE_MAP,
    conditions: { ...HUB_TEMPLATE_MAP.conditions, ...s },
  });
  const rendered = (logicalId: string, s: Switches): EvalPolicy =>
    renderJson(placeholderDoc(findPolicyDoc(hubDocs, logicalId), mapFor(s)), INSTALL_VALUES, {
      strict: true,
    }) as EvalPolicy;

  const P = INSTALL_VALUES.P as string;
  const REGION = INSTALL_VALUES.REGION as string;
  const HUB_ACCT = INSTALL_VALUES.HUB_ACCT as string;
  const WITNESS_ACCT = INSTALL_VALUES.WITNESS_ACCT as string;
  const ORG = INSTALL_VALUES.ORG_ID as string;
  const OUTSIDER = "999999999999";
  const OTHER_ORG = "o-zzzzzzzzzzzzzzzz";

  it("takes OrgId as optional: empty by default, an organization id when there is one, and HasOrg reads it", () => {
    expect((template.Parameters as CfnObject).OrgId).toMatchObject({
      Type: "String",
      Default: "",
      AllowedPattern: "^(o-[a-z0-9]{10,32})?$",
    });
    const pattern = new RegExp(String(((template.Parameters as CfnObject).OrgId as CfnObject).AllowedPattern));
    expect(pattern.test("")).toBe(true);
    expect(pattern.test(ORG)).toBe(true);
    expect(pattern.test("o-short")).toBe(false);
    expect(pattern.test("111122223333")).toBe(false);
    expect((template.Conditions as CfnObject).HasOrg).toEqual({
      "Fn::Not": [{ "Fn::Equals": [{ Ref: "OrgId" }, ""] }],
    });
  });

  it("covers all seventeen endpoint policies (sixteen interface endpoints and the S3 gateway)", () => {
    expect(endpoints).toHaveLength(18);
    expect(endpoints.some((entry) => entry.logicalId === "SignedModelEndpoint")).toBe(true);
    expect(NOT_ESTATE_PINNED_ENDPOINTS).toEqual(["BedrockRuntimeEndpoint"]);
  });

  it("with an organization, every endpoint policy is today's, pinned by organization and never by account", () => {
    for (const s of SWITCHES.filter((x) => x.HasOrg)) {
      for (const d of endpoints.filter((entry) => entry.logicalId !== "SignedModelEndpoint")) {
        const text = JSON.stringify(rendered(d.logicalId, s));
        expect(text, d.logicalId).toContain(`"aws:PrincipalOrgID":"${ORG}"`);
        expect(text, d.logicalId).not.toMatch(/aws:(Principal|Resource)Account/);
      }
    }
  });

  it("without one, each statement keeps its shape and pins the estate's accounts instead of the organization", () => {
    for (const s of SWITCHES.filter((x) => !x.HasOrg)) {
      const estate = s.HasWitness ? [HUB_ACCT, WITNESS_ACCT] : [HUB_ACCT];
      for (const d of endpoints.filter((entry) => entry.logicalId !== "SignedModelEndpoint")) {
        const withOrg = rendered(d.logicalId, { ...s, HasOrg: true });
        const without = rendered(d.logicalId, s);
        const text = JSON.stringify(without);
        expect(text, d.logicalId).not.toMatch(/OrgID|o-[a-z0-9]{10,32}/);
        // The same statements, Sid for Sid, with each organisation key swapped for its account key.
        const swapped = JSON.parse(
          JSON.stringify(withOrg)
            .replaceAll(`"aws:PrincipalOrgID":"${ORG}"`, `"aws:PrincipalAccount":${JSON.stringify(estate)}`)
            .replaceAll(`"aws:ResourceOrgID":"${ORG}"`, `"aws:ResourceAccount":${JSON.stringify(estate)}`),
        );
        expect(without, d.logicalId).toEqual(swapped);
      }
    }
  });

  it("keeps the STS web-identity statement on the resource pin alone in both forms", () => {
    for (const s of SWITCHES) {
      const sts = rendered("StsEndpoint", s);
      const web = sts.Statement.find((x) => x.Sid === "WebIdentityIntoOrgRoles");
      expect(web?.Action).toBe("sts:AssumeRoleWithWebIdentity");
      const keys = Object.keys(web?.Condition?.StringEquals ?? {});
      expect(keys).toEqual([s.HasOrg ? "aws:ResourceOrgID" : "aws:ResourceAccount"]);
    }
  });

  it("fits the endpoint-policy cap in every form", () => {
    for (const s of SWITCHES) {
      for (const d of endpoints) {
        expect(iamSize(rendered(d.logicalId, s)), d.logicalId).toBeLessThan(CAPS.endpointPolicy);
      }
    }
  });

  // ---- what the endpoints admit, asked of the evaluator ----

  const role = (account: string) => `arn:${P}:iam::${account}:role/Wardensec-Hub-ReadOnly`;
  const serviceOf = (logicalId: string): string => {
    const props = (findResource(template, logicalId) as CfnObject).Properties as CfnObject;
    const name = normalise(props.ServiceName as CfnValue, mapFor({ HasOrg: true, HasWitness: false })) as string;
    return name.replace("com.amazonaws.<REGION>.", "");
  };
  const context = (principalAccount: string, resourceAccount: string | null, org: string) => ({
    "aws:PrincipalAccount": principalAccount,
    "aws:PrincipalOrgID": org,
    ...(resourceAccount === null ? {} : { "aws:ResourceAccount": resourceAccount, "aws:ResourceOrgID": org }),
  });
  const call = (logicalId: string, principalAccount: string, resourceAccount: string | null, org = ORG) => ({
    principal: role(principalAccount),
    action: `${serviceOf(logicalId)}:Describe`,
    resource: `arn:${P}:${serviceOf(logicalId)}:${REGION}:${resourceAccount ?? HUB_ACCT}:thing/x`,
    context: context(principalAccount, resourceAccount, org),
  });

  it("admits every endpoint call for the estate's accounts and refuses every other caller", () => {
    for (const s of SWITCHES) {
      for (const d of endpoints.filter((entry) => entry.logicalId !== "SignedModelEndpoint")) {
        const policy = rendered(d.logicalId, s);
        const ask = (principal: string, resource: string | null, org = ORG) =>
          evaluateEndpoint(policy, call(d.logicalId, principal, resource, org)).verdict;
        expect(ask(HUB_ACCT, HUB_ACCT), `${d.logicalId} ${JSON.stringify(s)}`).toBe("allow");
        // An outsider in another organisation is refused in both forms.
        expect(ask(OUTSIDER, HUB_ACCT, OTHER_ORG), d.logicalId).toBe("implicit deny");
        if (!s.HasOrg) {
          // Without an organisation, an account outside the estate is refused even if a key said otherwise.
          expect(ask(OUTSIDER, HUB_ACCT), d.logicalId).toBe("implicit deny");
          expect(ask(WITNESS_ACCT, HUB_ACCT), d.logicalId).toBe(s.HasWitness ? "allow" : "implicit deny");
        }
      }
    }
  });

  it("the S3 gateway refuses a bucket outside the estate and still admits ListAllMyBuckets, which names no owner", () => {
    for (const s of SWITCHES) {
      const policy = rendered("S3Endpoint", s);
      const list = {
        principal: role(HUB_ACCT),
        action: "s3:ListAllMyBuckets",
        resource: "*",
        context: context(HUB_ACCT, null, ORG),
      };
      expect(evaluateEndpoint(policy, list).verdict).toBe("allow");
      expect(evaluateEndpoint(policy, call("S3Endpoint", HUB_ACCT, OUTSIDER, OTHER_ORG)).verdict).toBe("implicit deny");
      if (!s.HasOrg) {
        expect(evaluateEndpoint(policy, call("S3Endpoint", HUB_ACCT, OUTSIDER)).verdict).toBe("implicit deny");
      }
    }
  });

  it("the STS endpoint admits an unsigned web-identity call into the estate's roles and nowhere else", () => {
    for (const s of SWITCHES) {
      const policy = rendered("StsEndpoint", s);
      // A web-identity call carries no principal keys at all: only the role it assumes has an owner.
      const web = (account: string, org: string) => ({
        principal: "web-identity",
        action: "sts:AssumeRoleWithWebIdentity",
        resource: role(account),
        context: { "aws:ResourceAccount": account, "aws:ResourceOrgID": org },
      });
      expect(evaluateEndpoint(policy, web(HUB_ACCT, ORG)).verdict).toBe("allow");
      expect(evaluateEndpoint(policy, web(OUTSIDER, OTHER_ORG)).verdict).toBe("implicit deny");
      if (!s.HasOrg) expect(evaluateEndpoint(policy, web(OUTSIDER, ORG)).verdict).toBe("implicit deny");
    }
  });

  it("the parity check reads both forms, and fails a no-organization render that still pins an organization", () => {
    expect(parityIssues()).toEqual([]);
    const broken = readTemplateText(TEMPLATES[0] as Template).replace(
      /"aws:PrincipalAccount": \[/,
      '"aws:PrincipalOrgID": [',
    );
    const issues = endpointParityIssues(parseTemplate(broken));
    expect(issues.length).toBeGreaterThan(0);
    expect(issues.join("\n")).toMatch(/without an organization/);
  });
});

// the guard gains ProtectNotary and still fits its cap. Every claim is evaluated against the guard's own
// statements, as IAM reads them, for an account admin and for the principals the guard exempts.
describe("the guard keeps the notary as the deploy roles built it, and fits", () => {
  const scp = loadOrgJson("scp") as { Statement: GrantStatement[] };
  const ACCT = "111122223333";
  const role = (name: string) => `arn:<P>:iam::${ACCT}:role/${name}`;
  const ADMIN = role("OrganizationAccountAccessRole");
  const EXEMPT = [role("<IAC_DEPLOY_ROLE>"), role("stacksets-exec-0123456789ab")];
  const denied = (action: string, resource: string, principal: string): string[] =>
    grantEvaluate(scp.Statement, {
      action,
      resource,
      context: { "aws:PrincipalArn": principal },
      unproven: "ignore",
    }).blockedBy;
  const fn = (suffix = "") => `arn:<P>:lambda:us-east-1:${ACCT}:function:wardensec-authority-notary${suffix}`;
  const NOTARY_ARNS = [fn(), fn(":live"), fn(":7")];
  // The design's list, and the rest of the family a change could come through.
  const CHANGES = [
    "lambda:UpdateFunctionCode",
    "lambda:UpdateFunctionConfiguration",
    "lambda:DeleteFunction",
    "lambda:AddPermission",
    "lambda:RemovePermission",
    "lambda:PutFunctionConcurrency",
    "lambda:DeleteFunctionConcurrency",
    "lambda:PublishVersion",
    "lambda:CreateAlias",
    "lambda:UpdateAlias",
    "lambda:DeleteAlias",
    "lambda:PutFunctionCodeSigningConfig",
    "lambda:CreateFunction",
    "lambda:CreateFunctionUrlConfig",
    "lambda:PutProvisionedConcurrencyConfig",
    "lambda:PutRuntimeManagementConfig",
    "lambda:TagResource",
    "lambda:UntagResource",
  ];

  it("is the statement named ProtectNotary", () => {
    expect(scp.Statement.map((s) => s.Sid)).toContain("ProtectNotary");
  });

  it("denies every change to the function, its versions and its alias to an account admin", () => {
    for (const action of CHANGES)
      for (const arn of NOTARY_ARNS) expect(denied(action, arn, ADMIN), `${action} ${arn}`).toContain("ProtectNotary");
  });

  it("leaves the deploy role and the StackSet roles able to apply the template that builds it", () => {
    for (const principal of EXEMPT)
      for (const action of CHANGES) expect(denied(action, fn(), principal), `${principal} ${action}`).toEqual([]);
  });

  it("leaves reading and invoking it open, and other functions alone", () => {
    for (const action of [
      "lambda:InvokeFunction",
      "lambda:GetFunction",
      "lambda:GetPolicy",
      "lambda:ListVersionsByFunction",
    ])
      expect(denied(action, fn(":live"), ADMIN), action).toEqual([]);
    const other = `arn:<P>:lambda:us-east-1:${ACCT}:function:wardensec-edge-helper`;
    expect(denied("lambda:UpdateFunctionCode", other, ADMIN)).toEqual([]);
  });

  it("names the notary function the hub template creates", () => {
    const hub = loadTemplate(TEMPLATES[0] as Template);
    const notary = findResource(hub, "NotaryFunction").Properties as CfnObject;
    expect(notary.FunctionName).toBe("wardensec-authority-notary");
    const protect = scp.Statement.find((s) => s.Sid === "ProtectNotary") as GrantStatement;
    // The signer function stands beside it: one statement keeps both trust-path functions.
    expect(protect.Resource).toEqual([
      "arn:<P>:lambda:*:*:function:wardensec-authority-notary*",
      "arn:<P>:lambda:*:*:function:wardensec-signer*",
    ]);
  });

  // ProtectSigner moves from the Defend-only policy into the always-on guard, or the signer would be unprotected
  // whenever Defend is off. It rides ProtectNotary's statement: the same family of Lambda actions, the same exemptions,
  // and the guard has no room for a second copy of them.
  describe("and keeps the signer function as the deploy roles built it", () => {
    const sig = (suffix = "") => `arn:<P>:lambda:us-east-1:${ACCT}:function:wardensec-signer${suffix}`;
    const SIGNER_ARNS = [sig(), sig(":live"), sig(":3")];

    it("denies every change to the function, its versions and its alias to an account admin", () => {
      for (const action of CHANGES)
        for (const arn of SIGNER_ARNS)
          expect(denied(action, arn, ADMIN), `${action} ${arn}`).toContain("ProtectNotary");
    });

    it("leaves the deploy role and the StackSet roles able to apply the edge template, and reading it open", () => {
      for (const principal of EXEMPT)
        for (const action of CHANGES) expect(denied(action, sig(), principal), `${principal} ${action}`).toEqual([]);
      for (const action of ["lambda:InvokeFunction", "lambda:GetFunction", "lambda:GetPolicy", "lambda:GetAlias"])
        expect(denied(action, sig(":live"), ADMIN), action).toEqual([]);
    });

    it("names the signer function the edge template creates, and the guard still fits", () => {
      const edge = loadTemplate(TEMPLATES.find((t) => t.name === "edge") as Template);
      expect((findResource(edge, "SignerFunction").Properties as CfnObject).FunctionName).toBe("wardensec-signer");
      const guard = sizedOrgDocs().find((d) => d.logicalId === "scp");
      expect(guard?.size).toBeLessThanOrEqual(CAPS.serviceControlPolicy);
    });
  });

  // The guard was paid for by repacking two statements, never by narrowing one. Each name the guard denied before is
  // still denied, on the same resources, to the same callers.
  it("still denies every action the guard named before it was repacked", () => {
    const before: [string[], string[]][] = [
      [
        [
          "iam:CreatePolicy",
          "iam:CreatePolicyVersion",
          "iam:DeletePolicy",
          "iam:DeletePolicyVersion",
          "iam:SetDefaultPolicyVersion",
        ],
        [
          "Wardensec-Boundary",
          "Wardensec-Boundary-Notary",
          "Wardensec-Deny-Secrets",
          "Wardensec-Deny-DataPlane",
          "Wardensec-ReadExtras",
        ].map((n) => `arn:<P>:iam::${ACCT}:policy/${n}`),
      ],
      [
        [
          "s3:PutBucketPolicy",
          "s3:DeleteBucketPolicy",
          "s3:PutBucketObjectLockConfiguration",
          "s3:PutLifecycleConfiguration",
          "s3:PutBucketVersioning",
          "s3:DeleteBucket",
        ],
        ["arn:<P>:s3:::wardensec-state-abcdefgh", "arn:<P>:s3:::wardensec-authority-111122223333-abcdefgh-g01"],
      ],
      [
        [
          "logs:DeleteLogGroup",
          "logs:DeleteLogStream",
          "logs:PutRetentionPolicy",
          "logs:DeleteRetentionPolicy",
          "logs:DeleteMetricFilter",
          "logs:PutMetricFilter",
        ],
        [`arn:<P>:logs:us-east-1:${ACCT}:log-group:/wardensec/ledger/abcdefgh`],
      ],
    ];
    for (const [actions, resources] of before)
      for (const action of actions)
        for (const resource of resources) {
          expect(denied(action, resource, ADMIN).length, `${action} ${resource}`).toBeGreaterThan(0);
          for (const principal of EXEMPT)
            expect(denied(action, resource, principal), `${principal} ${action}`).toEqual([]);
        }
    // The families did not reach what the hub role must keep doing: writing its ledger and reading its bucket.
    const hubRole = role("Wardensec-Hub-ReadOnly");
    const ledger = `arn:<P>:logs:us-east-1:${ACCT}:log-group:/wardensec/ledger/abcdefgh:log-stream:run`;
    for (const action of ["logs:PutLogEvents", "logs:CreateLogStream"])
      expect(
        denied(action, ledger, hubRole).filter((s) => s.startsWith("Protect")),
        action,
      ).toEqual([]);
  });

  it("fits the SCP cap rendered at representative size, with room for four more endpoint ids", () => {
    const sized = sizedOrgDocs().find((d) => d.logicalId === "scp") as { size: number };
    expect(sized.size).toBeLessThanOrEqual(CAPS.serviceControlPolicy - 4 * 25);
  });
});

// ---- the spool bucket -----------------------------------------------------------
//
// Where tails, push batches and file exports live for a bounded time. What the bucket, its policy, the scanner's own
// grants and the guard do together is evaluated here, for the rendered policy of one install.
describe("the spool bucket, its policy and lifecycle, and the guard's spool ARNs", () => {
  const template = loadTemplate(TEMPLATES[0] as Template);
  const hubDocs = [...extractPolicyDocuments(template), ...foundationPolicies];
  const values = INSTALL_VALUES;
  const P = values.P as string;
  const ACCT = values.HUB_ACCT as string;
  const SPOOL = `arn:${P}:s3:::${values.SPOOL_BUCKET as string}`;
  const role = (name: string) => `arn:${P}:iam::${ACCT}:role/${name}`;
  const HUB = role("Wardensec-Hub-ReadOnly");
  const DEPLOY = role("Wardensec-Deploy");
  const ANALYST = role(values.ANALYST_ROLE as string);
  const OBS_READ = role("Wardensec-Obs-Read");
  const RELAY = role("Wardensec-Export");
  const WITNESS = role("Wardensec-Witness-Reader");
  const ADMIN = role("OrganizationAccountAccessRole");
  const CONSOLE = role("Wardensec-Console");
  const EVERYONE = [HUB, DEPLOY, ANALYST, OBS_READ, RELAY, WITNESS, ADMIN, CONSOLE];
  const EVERYTHING: EvalPolicy = {
    Version: "2012-10-17",
    Statement: [{ Effect: "Allow", Action: "s3:*", Resource: "*" }],
  };
  const NOTHING: EvalPolicy = { Version: "2012-10-17", Statement: [] };
  const TLS = { "aws:SecureTransport": "true" } as const;
  const ONCE = { ...TLS, "s3:if-none-match": "*" } as const;
  const RUN = "01J9Z8Y7X6W5V4T3S2R1Q0P9N8";
  const KEYS = {
    tails: `tails/${RUN}-${RUN}.json.gz`,
    outbox: `outbox/x-01/2026-10-09/${RUN}.ndjson.gz`,
    exports: `exports/v1/ocsf/dt=2026-10-09/${RUN}.ndjson.gz`,
  } as const;
  const policy = renderJson(
    placeholderDoc(findPolicyDoc(hubDocs, "SpoolBucketPolicy"), HUB_TEMPLATE_MAP) as EvalPolicy,
    values,
    { strict: true },
  ) as EvalPolicy;
  const ask = (principal: string, action: string, resource: string, context: Readonly<Record<string, string>> = TLS) =>
    evaluate(policy, EVERYTHING, { principal, action, resource, context }, ACCT);
  const obj = (key: string) => `${SPOOL}/${key}`;

  describe("the bucket", () => {
    const bucket = findResource(template, "SpoolBucket");
    const properties = bucket.Properties as CfnObject;

    it("is named for this install, kept on delete and on replacement, and has no lock and no versions", () => {
      // biome-ignore lint/suspicious/noTemplateCurlyInString: a CloudFormation Sub, not JavaScript
      expect(properties.BucketName).toEqual({ "Fn::Sub": "wardensec-spool-${AWS::AccountId}-${InstallId}" });
      expect(bucket.DeletionPolicy).toBe("RetainExceptOnCreate");
      expect(bucket.UpdateReplacePolicy).toBe("Retain");
      expect(properties.ObjectLockEnabled).toBeUndefined();
      expect(properties.ObjectLockConfiguration).toBeUndefined();
      expect(properties.VersioningConfiguration).toBeUndefined();
    });

    it("encrypts with S3's own key, blocks public access and disables ACLs", () => {
      expect(properties.BucketEncryption).toEqual({
        ServerSideEncryptionConfiguration: [
          { ServerSideEncryptionByDefault: { SSEAlgorithm: "AES256" }, BucketKeyEnabled: false },
        ],
      });
      expect(properties.PublicAccessBlockConfiguration).toEqual({
        BlockPublicAcls: true,
        BlockPublicPolicy: true,
        IgnorePublicAcls: true,
        RestrictPublicBuckets: true,
      });
      expect(properties.OwnershipControls).toEqual({ Rules: [{ ObjectOwnership: "BucketOwnerEnforced" }] });
    });

    it("expires each prefix after its own parameter's days, with the design's defaults and bounds", () => {
      const rules = (properties.LifecycleConfiguration as CfnObject).Rules as CfnObject[];
      expect(rules).toEqual(
        (
          [
            ["tails", "SpoolTailDays"],
            ["outbox", "SpoolOutboxDays"],
            ["exports", "SpoolExportDays"],
          ] as const
        ).map(([prefix, parameter]) => ({
          Id: prefix,
          Status: "Enabled",
          Prefix: `${prefix}/`,
          ExpirationInDays: { Ref: parameter },
          AbortIncompleteMultipartUpload: { DaysAfterInitiation: 1 },
        })),
      );
      const parameters = template.Parameters as CfnObject;
      expect(parameters.SpoolTailDays).toMatchObject({ Type: "Number", Default: 30, MinValue: 7, MaxValue: 90 });
      expect(parameters.SpoolOutboxDays).toMatchObject({ Type: "Number", Default: 14, MinValue: 3, MaxValue: 30 });
      expect(parameters.SpoolExportDays).toMatchObject({ Type: "Number", Default: 90, MinValue: 7, MaxValue: 400 });
    });

    it("is a lifecycle the bucket policy agrees with: every prefix a put may reach is one a rule expires", () => {
      const rules = (properties.LifecycleConfiguration as CfnObject).Rules as CfnObject[];
      const expired = rules.map((r) => r.Prefix as string);
      for (const key of Object.values(KEYS)) {
        expect(
          expired.some((p) => key.startsWith(p)),
          key,
        ).toBe(true);
        expect(ask(HUB, "s3:PutObject", obj(key), ONCE).verdict, key).toBe("allow");
      }
      for (const key of ["other/x", "tails", "Tails/x", `x/${KEYS.tails}`]) {
        expect(
          expired.some((p) => key.startsWith(p)),
          key,
        ).toBe(false);
        expect(ask(HUB, "s3:PutObject", obj(key), ONCE).deniedBy, key).toContain("SpoolPrefixesOnly");
      }
    });
  });

  describe("the bucket policy", () => {
    it("writes once: every put without If-None-Match is refused, the hub's included", () => {
      for (const key of Object.values(KEYS)) {
        expect(ask(HUB, "s3:PutObject", obj(key)), key).toEqual({ verdict: "deny", deniedBy: ["SpoolWriteOnce"] });
        expect(ask(HUB, "s3:PutObject", obj(key), ONCE), key).toEqual({ verdict: "allow", deniedBy: [] });
      }
    });

    it("lets the hub role write and nobody else, the deploy role and an administrator included", () => {
      for (const who of EVERYONE.filter((p) => p !== HUB))
        for (const key of Object.values(KEYS))
          expect(ask(who, "s3:PutObject", obj(key), ONCE).deniedBy, `${who} ${key}`).toContain("HubOnlyWrites");
    });

    it("refuses every delete to every principal: lifecycle is the only thing that removes an object", () => {
      for (const who of EVERYONE)
        for (const action of ["s3:DeleteObject", "s3:DeleteObjectVersion", "s3:DeleteObjectTagging"])
          for (const key of Object.values(KEYS))
            expect(ask(who, action, obj(key), { ...TLS, "s3:versionid": "v1" }).deniedBy, `${who} ${action}`).toContain(
              "DenyDelete",
            );
    });

    it("leaves its policy, lifecycle, versioning and the bucket itself to the deploy role alone", () => {
      const CHANGES = [
        "s3:PutBucketPolicy",
        "s3:DeleteBucketPolicy",
        "s3:PutLifecycleConfiguration",
        "s3:PutBucketVersioning",
        "s3:PutBucketObjectLockConfiguration",
        "s3:PutEncryptionConfiguration",
        "s3:PutReplicationConfiguration",
        "s3:DeleteBucket",
      ];
      for (const action of CHANGES) {
        for (const who of EVERYONE.filter((p) => p !== DEPLOY))
          expect(ask(who, action, SPOOL).deniedBy, `${who} ${action}`).toContain("NoBucketReconfigure");
        expect(ask(DEPLOY, action, SPOOL), action).toEqual({ verdict: "allow", deniedBy: [] });
      }
    });

    it("keeps each reader to its own prefix: metrics pod tails, relay outbox, analyst exports", () => {
      const readers: [string, keyof typeof KEYS][] = [
        [OBS_READ, "tails"],
        [RELAY, "outbox"],
        [ANALYST, "exports"],
      ];
      for (const [who, own] of readers)
        for (const [prefix, key] of Object.entries(KEYS)) {
          const decision = ask(who, "s3:GetObject", obj(key));
          expect(decision.verdict, `${who} ${prefix}`).toBe(prefix === own ? "allow" : "deny");
        }
      // The Witness reader inspects the bucket's configuration; neither it nor the deploy role reads an object.
      for (const who of [WITNESS, DEPLOY])
        for (const key of Object.values(KEYS))
          expect(ask(who, "s3:GetObject", obj(key)).deniedBy, who).toContain("InspectorsReadNoObject");
      for (const action of ["s3:GetBucketPolicy", "s3:GetLifecycleConfiguration"])
        expect(ask(WITNESS, action, SPOOL).verdict, action).toBe("allow");
    });

    it("refuses everyone it does not name, whatever their own policy allows, and any call without TLS", () => {
      for (const who of [ADMIN, CONSOLE, role("Wardensec-Hub-ReadOnly-Shadow"), `arn:${P}:iam::${ACCT}:root`]) {
        for (const [action, resource] of [
          ["s3:GetObject", obj(KEYS.tails)],
          ["s3:ListBucket", SPOOL],
          ["s3:GetBucketPolicy", SPOOL],
        ] as const)
          expect(ask(who, action, resource).deniedBy, `${who} ${action}`).toContain("DenyEveryoneElse");
      }
      expect(
        ask(HUB, "s3:PutObject", obj(KEYS.tails), { "aws:SecureTransport": "false", "s3:if-none-match": "*" }).deniedBy,
      ).toContain("DenyInsecureTransport");
    });

    it("allows the hub role's put and Retirement's lock read, with principals that exist before the hub", () => {
      const allows = policy.Statement.filter((s) => s.Effect === "Allow");
      expect(allows.map((s) => [s.Sid, s.Principal, s.Action])).toEqual([
        ["HubWrite", { AWS: HUB }, ["s3:PutObject"]],
        ["RetireSpoolLock", { AWS: `arn:${P}:iam::${ACCT}:root` }, "s3:GetBucketObjectLockConfiguration"],
      ]);
      expect(allows.find((s) => s.Sid === "RetireSpoolLock")).toMatchObject({
        Resource: SPOOL,
        Condition: { ArnEquals: { "aws:PrincipalArn": role("Wardensec-Gate-Retire") } },
      });
      for (const s of policy.Statement.filter((x) => x.Effect === "Deny")) expect(s.Principal, s.Sid).toBe("*");
    });
  });

  describe("the scanner's own grants", () => {
    const identity = (ids: string[], flowLogs: boolean): EvalPolicy => {
      const map = { ...HUB_TEMPLATE_MAP, conditions: { ...HUB_TEMPLATE_MAP.conditions, HasFlowLogBucket: flowLogs } };
      const statements = ids.flatMap((id) => {
        const path = id === "HubRole" ? "Policies[1].PolicyDocument" : "PolicyDocument";
        return (
          renderJson(placeholderDoc(findPolicyDoc(hubDocs, id, path), map), values, { strict: true }) as EvalPolicy
        ).Statement;
      });
      // Where a call may come from (G: the estate's endpoints and NAT) is a network question the endpoint tests answer;
      // this one asks only which keys the scanner may touch.
      return {
        Version: "2012-10-17",
        Statement: statements
          .filter((s) => s.Sid !== "GDenyOffEstateUse")
          .map((s) => {
            if (s.Sid !== undefined || s.Effect !== "Deny" || s.NotResource === undefined) return s;
            if (Array.isArray(s.Action) && s.Action.includes("s3:GetObject*")) return { ...s, Sid: "DenyS3Data" };
            if (s.Action === "s3:PutObject") return { ...s, Sid: "DenyS3Put" };
            if (Array.isArray(s.Action) && s.Action.includes("logs:FilterLogEvents"))
              return { ...s, Sid: "DenyLogReads" };
            return s;
          }),
      };
    };
    const through = (p: EvalPolicy, action: string, resource: string) =>
      evaluate(NOTHING, p, { principal: HUB, action, resource, context: ONCE }, ACCT);

    it("reads the install's release objects and denies sibling buckets", () => {
      const release = `arn:${P}:s3:::wardensec-release-${ACCT}-${values.INSTALL_ID}`;
      for (const flow of [false, true]) {
        for (const [id, principal, deny] of [
          ["Boundary", HUB, "identity DenyS3Data"],
          ["ConsoleBoundary", CONSOLE, "identity ConsoleDenyS3Data"],
        ] as const) {
          const boundary = identity([id], flow);
          const decision = (action: string, resource: string) =>
            evaluate(NOTHING, boundary, { principal, action, resource, context: ONCE }, ACCT);
          expect(decision("s3:GetObject", `${release}/gate/runtime/settings`).verdict).toBe("allow");
          expect(decision("s3:GetObject", `${release}-archive/gate/runtime/settings`).deniedBy).toContain(deny);
          expect(decision("s3:ListBucket", `${release}-archive`).deniedBy).toContain(deny);
          expect(decision("s3:ListBucket", release).deniedBy.includes(deny)).toBe(id === "Boundary");
          const bucket = `arn:${P}:s3:::`;
          for (const [key, excepted] of [
            [`${values.STATE_BUCKET}/wardensec/read`, true],
            [`wardensec-authority-${ACCT}-${values.INSTALL_ID}-g1/read`, true],
            [`wardensec-advisories-${ACCT}-${values.INSTALL_ID}/read`, true],
            [`${values.FLOWLOG_BUCKET}/read`, flow],
            [`wardensec-athena-${ACCT}-${values.REGION}-${values.INSTALL_ID}/read`, flow],
            [`${values.STATE_BUCKET}/elsewhere/read`, false],
          ] as const)
            expect(decision("s3:GetObject", bucket + key).deniedBy.includes(deny), key).toBe(!excepted);
        }
      }
    });

    it("let it put under the three prefixes, through its boundary and its own policies, with or without flow logs", () => {
      for (const flowLogs of [false, true])
        for (const ids of [["Boundary"], ["HubRole", "ReadExtras", "DenySecrets", "DenyDataPlane"]])
          for (const key of Object.values(KEYS))
            expect(through(identity(ids, flowLogs), "s3:PutObject", obj(key)).verdict, `${ids} ${key}`).toBe("allow");
    });

    // Defend's proof reads the verifier's healthy ticks from its echo group with the hub session; the boundary and the
    // role's own denies left that group out, so every read was AccessDenied.
    it("let it read the Defend verifier's echo group, and no log group it did not read before", () => {
      const REGION = values.REGION as string;
      const group = (name: string) => `arn:${P}:logs:${REGION}:${ACCT}:log-group:${name}:*`;
      const echo = group("/wardensec/ledger-defend");
      for (const flowLogs of [false, true]) {
        const boundary = identity(["Boundary"], flowLogs);
        const own = identity(["ReadExtras", "DenySecrets", "DenyDataPlane"], flowLogs);
        for (const action of ["logs:FilterLogEvents", "logs:GetLogEvents"]) {
          expect(through(boundary, action, echo).verdict, `boundary ${action}`).toBe("allow");
          expect(through(own, action, echo).verdict, `own ${action}`).toBe("allow");
          for (const other of [group("/wardensec/ledger-other"), group("/aws/lambda/wardensec-defend-verifier")]) {
            expect(through(boundary, action, other).deniedBy, `${action} ${other}`).toContain("identity DenyLogReads");
            expect(through(own, action, other).verdict, `${action} ${other}`).not.toBe("allow");
          }
        }
        // logs:Get* in the boundary's deny is the two reads the Ceiling allows: GetQueryResults is still denied too.
        expect(through(boundary, "logs:GetQueryResults", group("/aws/lambda/x")).deniedBy).toContain(
          "identity DenyLogReads",
        );
        // ListBucket* denies what ListBucket and ListBucketVersions denied.
        const data = `arn:${P}:s3:::customer-data`;
        for (const action of ["s3:ListBucket", "s3:ListBucketVersions"])
          expect(through(boundary, action, data).deniedBy, action).toContain("identity DenyS3Data");
      }
    });

    it("let it read nothing back, and write into no other install's spool", () => {
      for (const flowLogs of [false, true]) {
        const boundary = identity(["Boundary"], flowLogs);
        for (const key of Object.values(KEYS))
          expect(through(boundary, "s3:GetObject", obj(key)).deniedBy).toContain("identity DenyS3Data");
        expect(through(boundary, "s3:ListBucket", SPOOL).deniedBy).toContain("identity DenyS3Data");
        const other = `arn:${P}:s3:::wardensec-spool-${ACCT}-stuvwxyz/${KEYS.tails}`;
        expect(through(boundary, "s3:PutObject", other).deniedBy).toContain("identity DenyS3Put");
        expect(through(identity(["HubRole", "ReadExtras"], flowLogs), "s3:PutObject", other).verdict).toBe(
          "implicit deny",
        );
      }
    });
  });

  describe("the guard", () => {
    const scp = loadOrgJson("scp") as { Statement: GrantStatement[] };
    const GUARD_ACCT = "111122223333";
    const at = (name: string) => `arn:<P>:iam::${GUARD_ACCT}:role/${name}`;
    const EXEMPT = [at("<IAC_DEPLOY_ROLE>"), at("stacksets-exec-0123456789ab")];
    const denied = (action: string, resource: string, principal: string): string[] =>
      grantEvaluate(scp.Statement, {
        action,
        resource,
        context: { "aws:PrincipalArn": principal },
        unproven: "ignore",
      }).blockedBy;
    const BUCKETS = [
      "arn:<P>:s3:::wardensec-spool-111122223333-abcdefgh",
      "arn:<P>:s3:::wardensec-spool-111122223333-stuvwxyz",
    ];

    it("denies an administrator every change to the bucket's policy, lifecycle, versioning and existence", () => {
      for (const action of [
        "s3:PutBucketPolicy",
        "s3:DeleteBucketPolicy",
        "s3:PutLifecycleConfiguration",
        "s3:PutBucketVersioning",
        "s3:PutBucketPublicAccessBlock",
        "s3:DeleteBucket",
      ])
        for (const bucket of BUCKETS) {
          expect(denied(action, bucket, at("OrganizationAccountAccessRole")), `${action} ${bucket}`).toContain(
            "ProtectStateLedgerAndAlarms",
          );
          for (const principal of EXEMPT) expect(denied(action, bucket, principal), principal).toEqual([]);
        }
    });

    it("names the spool with one pattern that covers the bucket and its objects, and still fits with its headroom", () => {
      const protect = scp.Statement.find((s) => s.Sid === "ProtectStateLedgerAndAlarms") as GrantStatement;
      expect(protect.Resource).toContain("arn:<P>:s3:::wardensec-spool-*");
      expect(denied("s3:PutObject", `${BUCKETS[0]}/tails/x`, at("Wardensec-Hub-ReadOnly"))).not.toContain(
        "ProtectStateLedgerAndAlarms",
      );
      const sized = sizedOrgDocs().find((d) => d.logicalId === "scp") as { size: number };
      expect(sized.size).toBeLessThanOrEqual(CAPS.serviceControlPolicy - 4 * 25);
    });
  });
});

// in a single account no service control policy can bind Warden, so the base stack installs every fence that can
// exist inside it. Each case renders the base template the way a stack with no organisation and no Witness would, and
// asks the evaluator what AWS would answer.
describe("the base stack's single-account fences", () => {
  const base = TEMPLATES.find((t) => t.name === "base") as Template;
  const template = loadTemplate(base);
  // The release store's policies are in their own stack, rendered with the base's values.
  const docs = [
    ...extractPolicyDocuments(template),
    ...extractPolicyDocuments(loadTemplate(TEMPLATES.find((t) => t.name === "release") as Template)),
  ];
  const single = {
    ...base.map,
    refs: { ...base.map.refs, OrgId: "", WitnessAccountId: "" },
    conditions: { ...base.map.conditions, HasWitness: false },
  };
  const rendered = (logicalId: string, path = "PolicyDocument"): EvalPolicy =>
    renderJson(placeholderDoc(findPolicyDoc(docs, logicalId, path), single), INSTALL_VALUES, {
      strict: true,
    }) as EvalPolicy;
  const P = INSTALL_VALUES.P as string;
  const ACCT = INSTALL_VALUES.HUB_ACCT as string;
  const role = (name: string) => `arn:${P}:iam::${ACCT}:role/${name}`;
  const policyArn = (name: string) => `arn:${P}:iam::${ACCT}:policy/${name}`;
  const DEPLOY = role("Wardensec-Deploy");
  const ADMIN = role("Admin");
  const ANY: EvalPolicy = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] };
  const NONE: EvalPolicy = { Version: "2012-10-17", Statement: [] };
  const resources = template.Resources as Record<string, CfnObject>;

  it("gives every Warden role in the base stack a Warden permissions boundary", () => {
    const all = Object.entries(resources).filter(([, r]) => r.Type === "AWS::IAM::Role");
    const operators = ["AnalystRole", "IacDeployRole", "OperatorRole", "PolicyCheckRole"];
    expect(all.map(([id]) => id).sort()).toEqual(
      ["DeployRole", "GateMeasurementRole", "InstallerRole", "MemberStackSetAdministrator", ...operators].sort(),
    );
    for (const id of operators) {
      const properties = resources[id]?.Properties as CfnObject;
      expect(String(properties.RoleName).startsWith("Wardensec-"), id).toBe(false);
      expect(properties.ManagedPolicyArns, id).toBeUndefined();
      if (id === "AnalystRole" || id === "OperatorRole") {
        expect(properties.Policies).toHaveLength(1);
        expect(rendered(id, "Policies[0].PolicyDocument")).toEqual({
          Version: "2012-10-17",
          Statement: [
            {
              Sid: "ReaderConfiguration",
              Effect: "Allow",
              Action: "cloudformation:DescribeStacks",
              Resource: ["wardensec-base", "wardensec-hub"].map(
                (name) => `arn:${P}:cloudformation:${INSTALL_VALUES.REGION}:${ACCT}:stack/${name}/*`,
              ),
            },
          ],
        });
      } else expect(properties.Policies, id).toBeUndefined();
    }
    const roles = all.filter(([id]) => !operators.includes(id));
    expect(roles.map(([id]) => id).sort()).toEqual([
      "DeployRole",
      "GateMeasurementRole",
      "InstallerRole",
      "MemberStackSetAdministrator",
    ]);
    for (const [id, r] of roles) {
      const boundary = (r.Properties as CfnObject).PermissionsBoundary as CfnObject | undefined;
      expect(boundary, id).toBeDefined();
      const target = (boundary as { Ref: string }).Ref;
      const name = ((resources[target] as CfnObject).Properties as CfnObject).ManagedPolicyName;
      if (id === "GateMeasurementRole") expect(name).toBe("InventoryBoundary");
      else expect(name, id).toMatch(/^Wardensec-Boundary-[A-Z][A-Za-z]+$/);
    }
    expect(((resources.DeployBoundary as CfnObject).Properties as CfnObject).ManagedPolicyName).toBe(
      "Wardensec-Boundary-Deploy",
    );
  });

  describe("the deploy role's boundary: Warden's roles cannot widen themselves", () => {
    const boundary = rendered("DeployBoundary");
    const asDeploy = (action: string, resource: string, context: Record<string, string> = {}) =>
      evaluate(NONE, boundary, { principal: DEPLOY, action, resource, context }, ACCT).verdict;

    it("leaves the deploy role everything a stack needs", () => {
      for (const [action, resource] of [
        ["lambda:CreateFunction", `arn:${P}:lambda:eu-central-1:${ACCT}:function:wardensec-gate`],
        ["s3:CreateBucket", "arn:aws:s3:::wardensec-state-x"],
        ["iam:CreateRole", role("wardensec-node")],
        ["iam:AttachRolePolicy", role("Wardensec-Hub-ReadOnly")],
      ] as const) {
        const context: Record<string, string> = action.startsWith("iam:")
          ? { "iam:PermissionsBoundary": policyArn("Wardensec-Boundary") }
          : {};
        expect(asDeploy(action, resource, context), action).toBe("allow");
      }
    });

    it("creates or re-bounds a Wardensec- role only under a Warden boundary", () => {
      const withBoundary = (name: string) => ({ "iam:PermissionsBoundary": policyArn(name) });
      for (const action of ["iam:CreateRole", "iam:PutRolePermissionsBoundary"]) {
        expect(asDeploy(action, role("Wardensec-Console")), action).toBe("deny");
        expect(asDeploy(action, role("Wardensec-Console"), withBoundary("AdministratorAccess")), action).toBe("deny");
        expect(asDeploy(action, role("Wardensec-Console"), withBoundary("Wardensec-Boundary")), action).toBe("allow");
        expect(asDeploy(action, role("Wardensec-Notary"), withBoundary("Wardensec-Boundary-Notary")), action).toBe(
          "allow",
        );
        // Another account's policy of the same name is not this install's boundary.
        expect(
          asDeploy(action, role("Wardensec-Console"), {
            "iam:PermissionsBoundary": `arn:${P}:iam::999999999999:policy/Wardensec-Boundary`,
          }),
          action,
        ).toBe("deny");
      }
    });

    it("never writes a run or an authority record: the notary is the one writer", () => {
      for (const bucket of ["state", "authority"]) {
        for (const action of ["s3:PutObject", "s3:PutObjectRetention", "s3:DeleteObjectVersion"]) {
          expect(asDeploy(action, `arn:aws:s3:::wardensec-${bucket}-${ACCT}-abcdefgh/r/1.json`), action).toBe("deny");
        }
      }
    });

    it("never takes a boundary off a Wardensec- role", () => {
      expect(asDeploy("iam:DeleteRolePermissionsBoundary", role("Wardensec-Installer"))).toBe("deny");
      expect(asDeploy("iam:DeleteRolePermissionsBoundary", role("Wardensec-Deploy"))).toBe("deny");
    });

    it("is the boundary the deploy role carries", () => {
      const deploy = (resources.DeployRole as CfnObject).Properties as CfnObject;
      expect(deploy.PermissionsBoundary).toEqual({ Ref: "DeployBoundary" });
    });
  });

  describe("resource-policy locks hold an account administrator with no organization", () => {
    const bucket = rendered("ReleaseBucketPolicy");
    const BUCKET = `arn:${P}:s3:::wardensec-release-${ACCT}-${INSTALL_VALUES.INSTALL_ID as string}`;
    const ask = (principal: string, action: string, resource: string, doc: EvalPolicy) =>
      evaluate(doc, ANY, { principal, action, resource, context: { "aws:SecureTransport": "true" } }, ACCT).verdict;

    it("lets only Wardensec-Deploy change or remove the release bucket's policy", () => {
      for (const action of ["s3:PutBucketPolicy", "s3:DeleteBucketPolicy"]) {
        expect(ask(ADMIN, action, BUCKET, bucket), action).toBe("deny");
        expect(ask(DEPLOY, action, BUCKET, bucket), action).toBe("allow");
      }
    });

    it("lets only Wardensec-Deploy change or remove either repository's policy", () => {
      for (const id of ["ImageRepository", "ChartRepository"]) {
        // A repository policy's statements carry no Resource: each applies to its own repository, which is what the
        // evaluator is told here.
        const raw = rendered(id, "RepositoryPolicyText");
        const doc = { ...raw, Statement: raw.Statement.map((st) => ({ Resource: "*", ...st })) };
        const repo = `arn:${P}:ecr:eu-central-1:${ACCT}:repository/wardensec/x`;
        for (const action of ["ecr:SetRepositoryPolicy", "ecr:DeleteRepositoryPolicy"]) {
          expect(ask(ADMIN, action, repo, doc), `${id} ${action}`).toBe("deny");
          expect(ask(DEPLOY, action, repo, doc), `${id} ${action}`).toBe("allow");
        }
      }
    });
  });
});

// ---- Defend's state-bucket statements and the organisation delegation --------------------
//
// The verifier and signer start before the hub update. Only the console's requests and the
// bucket notification wait for activation to reach the hub.
describe("Defend's state-bucket statements (defend 3.3; DF-S34)", () => {
  const hub = loadTemplate(TEMPLATES[0] as Template);
  const hubDocs = [...extractPolicyDocuments(hub), ...foundationPolicies];
  const mapFor = (DefendOn: boolean): typeof HUB_TEMPLATE_MAP => ({
    ...HUB_TEMPLATE_MAP,
    conditions: { ...HUB_TEMPLATE_MAP.conditions, CreateConsole: true, HasWitness: true, DefendOn },
  });
  const policy = (on: boolean): EvalPolicy =>
    renderJson(placeholderDoc(findPolicyDoc(hubDocs, "StateBucketPolicy"), mapFor(on)), INSTALL_VALUES, {
      strict: true,
    }) as EvalPolicy;
  const ON = policy(true);
  const OFF = policy(false);
  const P = INSTALL_VALUES.P as string;
  const ACCT = INSTALL_VALUES.HUB_ACCT as string;
  const STATE = `arn:${P}:s3:::${INSTALL_VALUES.STATE_BUCKET as string}`;
  const role = (name: string) => `arn:${P}:iam::${ACCT}:role/${name}`;
  const VERIFIER = role("Wardensec-Defend-Verifier");
  const HUB = role("Wardensec-Hub-ReadOnly");
  const CONSOLE = role("Wardensec-Console");
  const DEPLOY = role("Wardensec-Deploy");
  const ANALYST = renderJson<string>("arn:<P>:iam::<HUB_ACCT>:role/<ANALYST_ROLE>", INSTALL_VALUES);
  const EVERYTHING: EvalPolicy = {
    Version: "2012-10-17",
    Statement: [{ Effect: "Allow", Action: "s3:*", Resource: "*" }],
  };
  const TLS = { "aws:SecureTransport": "true" };
  const ONCE = { ...TLS, "s3:if-none-match": "*" };
  const ask = (p: EvalPolicy, principal: string, action: string, key: string, context: Record<string, string> = TLS) =>
    evaluate(p, EVERYTHING, { principal, action, resource: `${STATE}/${key}`, context }, ACCT).verdict;
  const I = "wardensec/abcdefgh";
  const DEFEND_KEYS = [
    `${I}/defend/plans/01J9Z8Y7X6W5V4T3S2R1Q0P9N8.json`,
    `${I}/defend/verdicts/${"a".repeat(64)}.json`,
    `${I}/defend/ledger/000000000001.json`,
    `${I}/defend/slots/act/2026101912/01.json`,
    `${I}/defend/slots/event/ev-1.json`,
    `${I}/defend/probe/2026101912.json`,
  ];
  const HEAD = `${I}/defend/head.json`;
  const CONSOLE_KEYS = [
    `${I}/console/defend/plans/2026101912/01J9Z8Y7X6W5V4T3S2R1Q0P9N8.json`,
    `${I}/console/defend/acts/2026101912/${"b".repeat(64)}.json`,
    `${I}/console/defend/sigs/${"b".repeat(64)}/cred.json`,
  ];
  const PROPOSAL = `${I}/proposals/defend/2026101912/01J9Z8Y7X6W5V4T3S2R1Q0P9N8.json`;

  it.each([
    ["ConsoleRole", "Policies[0].PolicyDocument", "DefendOn"],
    ["ConsoleBoundary", "PolicyDocument", "IncludesDefend"],
  ] as const)("allows only this install's console Defend writes through %s when enabled", (id, path, flag) => {
    for (const enabled of [false, true]) {
      const map = mapFor(enabled);
      const grants = renderJson(
        placeholderDoc(findPolicyDoc(hubDocs, id, path), {
          ...map,
          conditions: { ...map.conditions, [flag]: enabled },
        }),
        INSTALL_VALUES,
        { strict: true },
      ) as EvalPolicy;
      const permits = (key: string) =>
        evaluate(
          { Version: "2012-10-17", Statement: [] },
          { ...grants, Statement: grants.Statement.filter((s) => s.Effect === "Allow") },
          {
            principal: CONSOLE,
            action: "s3:PutObject",
            resource: `${STATE}/${key}`,
            context: ONCE,
          },
          ACCT,
        ).verdict === "allow";
      for (const key of [
        ...CONSOLE_KEYS,
        ...["case-plans", "signed-plans", "plan-sigs"].map((dir) => `${I}/console/defend/${dir}/entry.json`),
      ]) {
        expect(permits(key), key).toBe(enabled);
        expect(permits(key.replace(I, "wardensec/zzzzzzzz"))).toBe(false);
      }
      expect(permits(HEAD)).toBe(false);
    }
  });

  it("takes DefendEnabled, default no, and needs the console to turn it on", () => {
    expect((hub.Parameters as CfnObject).DefendEnabled).toMatchObject({ Default: "no", AllowedValues: ["yes", "no"] });
    expect((hub.Conditions as CfnObject).DefendOn).toEqual({ "Fn::Equals": [{ Ref: "DefendEnabled" }, "yes"] });
    expect(((hub.Rules as CfnObject).DefendNeedsTheConsole as CfnObject).Assertions).toEqual([
      expect.objectContaining({ Assert: { "Fn::Equals": [{ Ref: "ConsoleEnabled" }, "true"] } }),
    ]);
  });

  it("keeps conditional writes and notifications separate from the verifier and signer rollout", () => {
    const uses: string[] = [];
    const walk = (v: CfnValue, at: string): void => {
      if (Array.isArray(v)) {
        for (const [i, x] of v.entries()) walk(x, `${at}[${i}]`);
        return;
      }
      if (v === null || typeof v !== "object") return;
      const ifArgs = (v as CfnObject)["Fn::If"];
      if (Array.isArray(ifArgs) && ifArgs[0] === "DefendOn") {
        uses.push(at);
        const [, on, off] = ifArgs as [string, CfnValue, CfnValue];
        const noValue = JSON.stringify(off) === JSON.stringify({ Ref: "AWS::NoValue" });
        // An off branch that is not NoValue is the value that was there, which the on branch extends.
        if (!noValue) expect(JSON.stringify(on), at).toContain(JSON.stringify(off).slice(1, -1));
        walk(on, `${at}.on`);
        return;
      }
      for (const [k, x] of Object.entries(v)) walk(x as CfnValue, `${at}.${k}`);
    };
    walk(hub.Resources as CfnValue, "Resources");
    expect(uses.length).toBeGreaterThanOrEqual(10);
    // Nothing else reads it: every "DefendOn" in the resources and outputs is one of those branches, no other
    // condition is built on it, and DefendEnabled is read by its condition and its rule alone.
    const named = (v: unknown) => JSON.stringify(v).match(/"DefendOn"/g)?.length ?? 0;
    expect(named({ r: hub.Resources, o: hub.Outputs })).toBe(uses.length);
    expect(named(hub.Conditions)).toBe(1);
    expect(JSON.stringify(hub).match(/"Ref":"DefendEnabled"/g)?.length).toBe(2);
    expect(OFF.Statement).toHaveLength(ON.Statement.length);
    const state = findResource(hub, "StateBucket").Properties as CfnObject;
    expect(state.NotificationConfiguration).toMatchObject({
      "Fn::If": ["DefendOn", expect.anything(), { Ref: "AWS::NoValue" }],
    });
  });

  it.each([false, true])("confines the signer to the heartbeat before and after the hub update (%s)", (on) => {
    const signer = role("wardensec-signer");
    const heartbeat = `${I}/defend/heartbeat.json`;
    const current = policy(on);
    expect(ask(current, signer, "s3:GetObject", heartbeat)).toBe("allow");
    for (const key of [...DEFEND_KEYS, HEAD, ...CONSOLE_KEYS, `${I}/runs/r1.json`])
      expect(ask(current, signer, "s3:GetObject", key), key).toBe("deny");
    for (const action of ["s3:PutObject", "s3:DeleteObject", "s3:GetObjectVersion", "s3:ListBucket"])
      expect(ask(current, signer, action, heartbeat), action).toBe("deny");
  });

  it("puts DenyDefendDelete on every Defend prefix, for every principal, with no exception and no authority/", () => {
    const s = ON.Statement.find((x) => x.Sid === "DenyDefendDelete") as EvalStatement;
    expect(s.Condition).toBeUndefined();
    expect(JSON.stringify(ON.Statement.filter((x) => String(x.Sid).includes("Defend")))).not.toContain("authority/");
    for (const key of [...DEFEND_KEYS, HEAD, ...CONSOLE_KEYS, PROPOSAL])
      for (const who of [DEPLOY, HUB, CONSOLE, VERIFIER])
        for (const action of ["s3:DeleteObject", "s3:DeleteObjectVersion"])
          expect(ask(ON, who, action, key, { ...TLS, "s3:versionid": "v1" }), `${who} ${action} ${key}`).toBe("deny");
  });

  it("denies a pending act's plan and request to everyone but the console and the verifier", () => {
    for (const key of [...CONSOLE_KEYS, DEFEND_KEYS[0] as string]) {
      for (const who of [HUB, ANALYST, DEPLOY]) expect(ask(ON, who, "s3:GetObject", key), `${who} ${key}`).toBe("deny");
      expect(ask(ON, HUB, "s3:GetObjectVersion", key), key).toBe("deny");
      expect(ask(ON, VERIFIER, "s3:GetObject", key), key).toBe("allow");
      expect(ask(ON, CONSOLE, "s3:GetObject", key), key).toBe("allow");
    }
    // The ledger, the head and the verdicts stay readable by the hub role, whose audit needs them.
    for (const key of [HEAD, DEFEND_KEYS[1] as string, DEFEND_KEYS[2] as string])
      expect(ask(ON, HUB, "s3:GetObject", key), key).toBe("allow");
  });

  it("lets the verifier alone write defend/, each key once and the head only conditionally", () => {
    for (const key of DEFEND_KEYS) {
      expect(ask(ON, VERIFIER, "s3:PutObject", key, ONCE), key).toBe("allow");
      expect(ask(ON, VERIFIER, "s3:PutObject", key), key).toBe("deny");
      for (const who of [HUB, CONSOLE, DEPLOY])
        expect(ask(ON, who, "s3:PutObject", key, ONCE), `${who} ${key}`).toBe("deny");
    }
    expect(ask(ON, VERIFIER, "s3:PutObject", HEAD, { ...TLS, "s3:if-match": "etag" })).toBe("allow");
    expect(ask(ON, VERIFIER, "s3:PutObject", HEAD, ONCE)).toBe("allow");
    expect(ask(ON, VERIFIER, "s3:PutObject", HEAD)).toBe("deny");
    // The verifier writes nothing else, under the bucket policy and its own role's policy (wardensec-defend.yaml)
    // together: not a console request, not a run. The bucket grants it no write outside defend/.
    const defendSpec = TEMPLATES.find((t) => t.name === "defend") as Template;
    const own = renderJson(
      placeholderDoc(
        findPolicyDoc(extractPolicyDocuments(loadTemplate(defendSpec)), "VerifierRole", "Policies[0].PolicyDocument"),
        defendSpec.map,
      ),
      INSTALL_VALUES,
      { strict: true },
    ) as EvalPolicy;
    const asVerifier = (key: string) =>
      evaluate(
        ON,
        { ...own, Statement: own.Statement.filter((x) => x.Effect === "Allow") },
        {
          principal: VERIFIER,
          action: "s3:PutObject",
          resource: `${STATE}/${key}`,
          context: ONCE,
        },
        ACCT,
      ).verdict;
    expect(asVerifier(DEFEND_KEYS[2] as string)).toBe("allow");
    expect(asVerifier(CONSOLE_KEYS[1] as string)).not.toBe("allow");
    expect(asVerifier(`${I}/runs/01J9Z8Y7X6W5V4T3S2R1Q0P9N8.manifest.json`)).not.toBe("allow");
    const grants = ON.Statement.filter(
      (x) => x.Effect === "Allow" && JSON.stringify(x).includes("Wardensec-Defend-Verifier"),
    );
    for (const g of grants)
      if (asList(g.Action).includes("s3:PutObject"))
        expect(asList(g.Resource), g.Sid).toEqual([`${STATE}/${I}/defend/*`]);
    // The console writes its Defend requests once each, and the scanner its proposals.
    for (const key of CONSOLE_KEYS) {
      expect(ask(ON, CONSOLE, "s3:PutObject", key, ONCE), key).toBe("allow");
      expect(ask(ON, CONSOLE, "s3:PutObject", key), key).toBe("deny");
    }
    expect(ask(ON, HUB, "s3:PutObject", PROPOSAL, ONCE)).toBe("allow");
    expect(ask(ON, HUB, "s3:PutObject", PROPOSAL)).toBe("deny");
    // the case objects the scanner hands Defend, once each, which the verifier reads and the console does not.
    const CASE = `${I}/proposals/cases/${"a".repeat(64)}.json`;
    expect(ask(ON, HUB, "s3:PutObject", CASE, ONCE)).toBe("allow");
    expect(ask(ON, HUB, "s3:PutObject", CASE)).toBe("deny");
    expect(ask(ON, VERIFIER, "s3:GetObject", CASE)).toBe("allow");
  });

  it("limits lifecycle cleanup to alert, dashboard and lease versions, install checks, lane hits and windows, and Defend history without delete grants", () => {
    const lifecycle = ((hub.Resources as CfnObject).StateBucket as CfnObject).Properties as CfnObject;
    expect(lifecycle.ObjectLockConfiguration).toEqual({
      ObjectLockEnabled: "Enabled",
      Rule: { DefaultRetention: { Mode: "COMPLIANCE", Days: { Ref: "StateRetentionDays" } } },
    });
    expect((hub.Parameters as CfnObject).StateRetentionDays).toMatchObject({ Default: 400 });
    const rawRules = (lifecycle.LifecycleConfiguration as CfnObject).Rules as CfnObject[];
    const expireRules = [
      ["install-ring-expire", "console/install-checks/", INSTALL_CHECK_RETENTION_DAYS],
      ["install-checks-expire", "console/runs/.install-checks/", INSTALL_CHECK_RETENTION_DAYS],
      ["lane-counted-hits-expire", "lane/hits/", COUNTED_HITS_RETENTION_DAYS],
      ["lane-window-expire", "lane/window/", 30],
    ] as const;
    const expectedAlways = expireRules.flatMap(([id, rel, days]): CfnObject[] => [
      {
        Id: id,
        Status: "Enabled",
        Prefix: { "Fn::Sub": `wardensec/\${InstallId}/${rel}` },
        ExpirationInDays: days,
        NoncurrentVersionExpiration: { NoncurrentDays: { Ref: "StateRetentionDays" } },
      },
      {
        Id: id.replace(/-expire$/, "-delete-markers"),
        Status: "Enabled",
        Prefix: { "Fn::Sub": `wardensec/\${InstallId}/${rel}` },
        ExpiredObjectDeleteMarker: true,
      },
    ]);
    const expectedDefend = [
      ["defend-heartbeat-versions", HEARTBEAT_REL],
      ["defend-intake-cursor-versions", CURSOR_KEY],
      ["defend-creator-history-pointer-versions", "defend/history/pointers/"],
      ["defend-creator-history-slice-versions", "defend/history/slices/"],
    ].map(([Id, rel]) => ({
      "Fn::If": [
        "DefendOn",
        {
          Id,
          Status: "Enabled",
          Prefix: { "Fn::Sub": `wardensec/\${InstallId}/${rel}` },
          NoncurrentVersionExpiration: { NoncurrentDays: { Ref: "StateRetentionDays" } },
        },
        { Ref: "AWS::NoValue" },
      ],
    }));
    const noncurrentVersions = [
      ["alert-publish-versions", "notify/alert-publishes"],
      ["dashboard-versions", "dashboard/"],
      ["change-dashboard-versions", "profiles/log/dashboard/"],
      ["lease-versions", "leases/"],
    ].map(([Id, rel]) => ({
      Id,
      Status: "Enabled",
      Prefix: { "Fn::Sub": `wardensec/\${InstallId}/${rel}` },
      NoncurrentVersionExpiration: { NoncurrentDays: { Ref: "StateRetentionDays" } },
    }));
    expect(rawRules).toEqual([...noncurrentVersions, ...expectedAlways, ...expectedDefend]);
    const rules: CfnObject[] = rawRules.map((r) => ("Fn::If" in r ? ((r["Fn::If"] as CfnValue[])[1] as CfnObject) : r));
    // No rule reaches a plan, a verdict, the ledger, a slot, the probe, the head, a console request or a proposal.
    const prefixes = rules.map((r) =>
      ((r.Prefix as CfnObject)["Fn::Sub"] as string).replace(/\$\{InstallId\}/, "abcdefgh"),
    );
    for (const key of [
      ...DEFEND_KEYS,
      HEAD,
      ...CONSOLE_KEYS,
      PROPOSAL,
      `${I}/console/runs/01J9Z8Y7X6W5V4T3S2R1Q0P9N8.json`,
      `${I}/notify/alert-tests/${"a".repeat(64)}/receipt.json`,
      `${I}/notify/advisory-outbox.json`,
      `${I}/lane/receipts/2026/10/20/08/20261020T080500Z-0a1b2c3d.json`,
      `${I}/defend/intake/2026101912.json`,
      `${I}/defend/history/generations/000000000000/1/00000000-0000-4000-8000-000000000000.json`,
    ])
      expect(
        prefixes.some((p) => key.startsWith(p)),
        key,
      ).toBe(false);
    // Growth is bounded by bucket lifecycle alone: no StateBucketPolicy Allow grants delete, HubRole and ConsoleRole
    // grant no s3:DeleteObject* on StateBucket, and DenyConsoleDelete holds.
    for (const st of ON.Statement) {
      if (st.Effect !== "Allow") continue;
      for (const action of asList(st.Action)) {
        expect(action.toLowerCase(), st.Sid).not.toContain("delete");
      }
    }
    for (const roleName of ["HubRole", "ConsoleRole"] as const) {
      const role = (hub.Resources as CfnObject)[roleName] as CfnObject;
      // A policy attached under a condition is read in both branches.
      const policies = (((role.Properties as CfnObject).Policies as CfnObject[] | undefined) ?? []).flatMap((pol) =>
        "Fn::If" in pol
          ? ((pol["Fn::If"] as CfnValue[]).slice(1) as CfnObject[]).filter((b) => "PolicyDocument" in b)
          : [pol],
      );
      for (const pol of policies) {
        const doc = pol.PolicyDocument as { Statement?: { Effect?: string; Action?: string | string[] }[] };
        for (const st of doc.Statement ?? []) {
          if (st.Effect !== "Allow") continue;
          for (const action of asList(st.Action)) {
            expect(action.toLowerCase(), `${roleName}/${String(pol.PolicyName)}`).not.toContain("s3:deleteobject");
          }
        }
      }
    }
    expect(ask(ON, CONSOLE, "s3:DeleteObject", `${I}/console/runs/.install-checks/dns_delegation/x.json`)).toBe("deny");
    const slot = `${I}/console/install-checks/dns_delegation/slot-0.json`;
    expect(ask(ON, CONSOLE, "s3:PutObject", slot, ONCE)).toBe("allow");
    expect(ask(ON, CONSOLE, "s3:PutObject", slot, { ...TLS, "s3:if-match": "etag" })).toBe("allow");
    expect(ask(ON, CONSOLE, "s3:PutObject", slot)).toBe("deny");
    expect(ask(ON, CONSOLE, "s3:DeleteObject", slot)).toBe("deny");
    const countedHit = `${I}/lane/hits/LR-13/98207928599-20261020T080500Z-0a1b2c3d.json`;
    expect(ask(ON, HUB, "s3:PutObject", countedHit, ONCE)).toBe("allow");
    expect(ask(ON, CONSOLE, "s3:GetObject", countedHit)).toBe("allow");
    expect(ask(ON, CONSOLE, "s3:DeleteObject", countedHit)).toBe("deny");
    const noIdentityGrants: EvalPolicy = { Version: "2012-10-17", Statement: [] };
    expect(
      evaluate(
        ON,
        noIdentityGrants,
        {
          principal: HUB,
          action: "s3:DeleteObject",
          resource: `${STATE}/${countedHit}`,
          context: TLS,
        },
        ACCT,
      ).verdict,
    ).not.toBe("allow");
  });

  it("requires create-only slices and generations and conditional history pointers", () => {
    const base = `${I}/defend/history`;
    for (const key of [
      `${base}/slices/000000000000/${"a".repeat(64)}.json`,
      `${base}/generations/000000000000/1/00000000-0000-4000-8000-000000000000.json`,
    ]) {
      expect(ask(ON, VERIFIER, "s3:PutObject", key)).toBe("deny");
      expect(ask(ON, VERIFIER, "s3:PutObject", key, ONCE)).toBe("allow");
      expect(ask(ON, VERIFIER, "s3:PutObject", key, { "s3:if-match": "etag" })).toBe("deny");
    }
    const key = `${base}/pointers/000000000000.json`;
    expect(ask(ON, VERIFIER, "s3:PutObject", key)).toBe("deny");
    expect(ask(ON, VERIFIER, "s3:PutObject", key, ONCE)).toBe("allow");
    expect(ask(ON, VERIFIER, "s3:PutObject", key, { "s3:if-match": "etag" })).toBe("allow");
  });

  it("lets the verifier alone rewrite the heartbeat the signer reads: its ETag read, then a swap or a first put", () => {
    const HEARTBEAT = `${I}/defend/heartbeat.json`;
    const defendSpec = TEMPLATES.find((t) => t.name === "defend") as Template;
    const own = renderJson(
      placeholderDoc(
        findPolicyDoc(extractPolicyDocuments(loadTemplate(defendSpec)), "VerifierRole", "Policies[0].PolicyDocument"),
        defendSpec.map,
      ),
      INSTALL_VALUES,
      { strict: true },
    ) as EvalPolicy;
    const allows = { ...own, Statement: own.Statement.filter((x) => x.Effect === "Allow") };
    const asVerifier = (action: string, context: Record<string, string>) =>
      evaluate(ON, allows, { principal: VERIFIER, action, resource: `${STATE}/${HEARTBEAT}`, context }, ACCT).verdict;
    expect(asVerifier("s3:GetObject", TLS)).toBe("allow");
    expect(asVerifier("s3:PutObject", { ...TLS, "s3:if-match": '"etag"' })).toBe("allow");
    expect(asVerifier("s3:PutObject", ONCE)).toBe("allow");
    // Its versions' instants, which a signed plan's expiry notice reads: a listing of the bucket by that key's prefix.
    const listing = { principal: VERIFIER, action: "s3:ListBucketVersions", resource: STATE, context: TLS };
    expect(evaluate(ON, allows, listing, ACCT).verdict).toBe("allow");
    for (const who of [HUB, CONSOLE, DEPLOY, ANALYST, role("wardensec-signer")])
      for (const context of [ONCE, { ...TLS, "s3:if-match": '"etag"' }])
        expect(ask(ON, who, "s3:PutObject", HEARTBEAT, context), who).toBe("deny");
  });

  it("keeps verifier reads and conditional writes available during hub-last activation", () => {
    expect(ask(ON, VERIFIER, "s3:GetObject", `${I}/findings/x.json.gz`)).toBe("allow");
    expect(ask(OFF, VERIFIER, "s3:GetObject", `${I}/findings/x.json.gz`)).toBe("allow");
    expect(ask(OFF, VERIFIER, "s3:PutObject", HEAD, ONCE)).toBe("allow");
    expect(ask(OFF, VERIFIER, "s3:PutObject", HEAD)).toBe("deny");
    expect(ask(OFF, CONSOLE, "s3:PutObject", HEAD, ONCE)).toBe("deny");
    const authority = renderJson(
      placeholderDoc(findPolicyDoc(hubDocs, "AuthorityBucketPolicy"), mapFor(false)),
      INSTALL_VALUES,
      { strict: true },
    ) as EvalPolicy;
    const resource = `arn:${P}:s3:::${INSTALL_VALUES.AUTHORITY_BUCKET}/r/000000000000.json`;
    for (const action of ["s3:GetObjectVersion", "s3:PutObject"]) {
      const verdict = evaluate(
        authority,
        EVERYTHING,
        { principal: VERIFIER, action, resource, context: ONCE },
        ACCT,
      ).verdict;
      expect(verdict, action).toBe(action === "s3:GetObjectVersion" ? "allow" : "deny");
    }
    expect(admittedArns({ CreateConsole: true, HasWitness: true })).toContain(
      "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Defend-Verifier",
    );
  });

  it("writes no rule twice over a Defend key (C41), and fits the bucket-policy cap on", () => {
    const keys = [...DEFEND_KEYS, HEAD, ...CONSOLE_KEYS, PROPOSAL].map((k) => `${STATE}/${k}`);
    expect(parallelStatements(ON, [VERIFIER, CONSOLE, HUB, DEPLOY, ANALYST], keys)).toEqual([]);
    expect(JSON.stringify(ON).length).toBeLessThan(CAPS.bucketPolicy);
  });

  it("notifies the verifier's live alias of new Defend requests and proposals, and nothing else", () => {
    const n = (((hub.Resources as CfnObject).StateBucket as CfnObject).Properties as CfnObject)
      .NotificationConfiguration as CfnObject;
    const [, on] = n["Fn::If"] as [string, CfnObject, CfnValue];
    const configs = on.LambdaConfigurations as CfnObject[];
    expect(configs.map((c) => (((c.Filter as CfnObject).S3Key as CfnObject).Rules as CfnObject[])[0]?.Value)).toEqual([
      // biome-ignore lint/suspicious/noTemplateCurlyInString: a CloudFormation Sub variable, not JavaScript
      { "Fn::Sub": "wardensec/${InstallId}/console/defend/" },
      // biome-ignore lint/suspicious/noTemplateCurlyInString: a CloudFormation Sub variable, not JavaScript
      { "Fn::Sub": "wardensec/${InstallId}/proposals/defend/" },
    ]);
    for (const c of configs) {
      expect(c.Event).toBe("s3:ObjectCreated:*");
      expect(JSON.stringify(c.Function)).toContain("function:wardensec-defend:live");
    }
  });
});

describe("the organization delegation", () => {
  const doc = loadOrgJson("delegation") as EvalPolicy;
  it("admits the verifier for the guard walk's three reads and nothing else, by its full ARN", () => {
    const s = doc.Statement.find((x) => x.Sid === "WardensecDefendGuardWalk") as EvalStatement;
    expect(asList(s.Action).sort()).toEqual([
      "organizations:DescribeOrganization",
      "organizations:ListParents",
      "organizations:ListPoliciesForTarget",
    ]);
    expect(s.Principal).toEqual({ AWS: "<HUB_ACCT>" });
    expect(s.Condition).toEqual({
      ArnEquals: { "aws:PrincipalArn": "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Defend-Verifier" },
    });
    // The hub role's statement is untouched, and nothing else is admitted.
    expect(doc.Statement.map((x) => x.Sid)).toEqual(["WardensecHubReadsOrganization", "WardensecDefendGuardWalk"]);
  });
});

// ---- in the hub: the simulator and the model-invoke role (A1.2) --------------------
//
// Evaluated with evaluator over the rendered documents of one install: the scanner's role under its boundary, its three
// Warden documents and, where an organisation has it, the guard SCP.
describe("the hub's read role and the model-invoke role", () => {
  const values = INSTALL_VALUES;
  const P = values.P as string;
  const ACCT = values.HUB_ACCT as string;
  const hubDocs = [...extractPolicyDocuments(loadTemplate(TEMPLATES[0] as Template)), ...foundationPolicies];
  const agentsOn: typeof HUB_TEMPLATE_MAP = {
    ...HUB_TEMPLATE_MAP,
    conditions: { ...HUB_TEMPLATE_MAP.conditions, AgentsOn: true, AgentEndpoint: true },
  };
  const doc = (id: string, path = "PolicyDocument"): IamPolicy =>
    renderJson(placeholderDoc(findPolicyDoc(hubDocs, id, path), agentsOn), values, { strict: true }) as IamPolicy;
  const scp = renderJson(loadOrgJson("scp"), values, { strict: true }) as IamPolicy;
  const allowAll: IamPolicy = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] };
  const role = (name: string) => `arn:${P}:iam::${ACCT}:role/${name}`;
  const SCANNER = role("Wardensec-Hub-ReadOnly");
  const AGENT = role("Wardensec-Agent-Invoke");
  const MODELS = values.AGENT_MODEL_ARNS as string[];
  const CLUSTER = `arn:${P}:eks:${values.REGION as string}:${ACCT}:cluster/${values.CLUSTER as string}`;
  const scannerContext = {
    "aws:SourceVpce": (values.VPCE_IDS as string[])[0] as string,
    "aws:ViaAWSService": "false",
    "aws:PrincipalArn": SCANNER,
    "aws:PrincipalTag/eks-cluster-arn": CLUSTER,
    "aws:PrincipalTag/kubernetes-namespace": "wardensec",
    "aws:PrincipalTag/kubernetes-service-account": "wardensec",
  };
  // SecurityAudit and ViewOnlyAccess stand in as an Allow of the action itself; the question is what the ceiling, the
  // three Warden documents and the guard leave of it.
  const asScanner = (action: string, resource: string, withGrant = true) =>
    iamEvaluate(
      {
        identity: [
          ...(withGrant ? [{ ...allowAll, Statement: [{ Effect: "Allow", Action: action, Resource: "*" }] }] : []),
          doc("ReadExtras"),
          doc("DenySecrets"),
          doc("DenyDataPlane"),
        ] as IamPolicy[],
        boundary: doc("Boundary"),
        scps: [[allowAll, scp]],
      },
      { principal: SCANNER, action, resource, context: scannerContext },
    );

  it("lets the scanner simulate a principal's policy and nothing that simulates a custom one", () => {
    expect(asScanner("iam:SimulatePrincipalPolicy", role("Workload")).verdict).toBe("allow");
    expect(asScanner("iam:SimulateCustomPolicy", "*").verdict).toBe("explicit deny");
  });

  it("lets the scanner assume the model-invoke role through its own grant, and no other role but the spoke", () => {
    for (const lane of ["lead", "triage", "hunt", "refuter"]) {
      const arn = `arn:${P}:iam::${ACCT}:role/Wardensec-Model-${lane}-${"a".repeat(39)}`;
      expect(asScanner("sts:AssumeRole", arn, false).verdict).toBe("allow");
      expect(asScanner("sts:AssumeRole", arn.replace(ACCT, "111122223333"), false).verdict).not.toBe("allow");
    }
    expect(asScanner("sts:AssumeRole", AGENT, false).verdict).not.toBe("allow");
    expect(asScanner("sts:AssumeRole", `arn:${P}:iam::${ACCT}:role/Admin`, false).verdict).not.toBe("allow");
    expect(
      asScanner("sts:AssumeRole", `arn:${P}:iam::111122223333:role/Wardensec-Agent-Invoke`, false).verdict,
    ).not.toBe("allow");
    // The scanner itself still cannot call a model.
    expect(asScanner("bedrock:InvokeModel", MODELS[0] as string).verdict).toBe("explicit deny");
  });

  // The run reads the models its model session may call from the invoke role's own policy, the grant IAM evaluates.
  it("lets the scanner read the model-invoke role's grant and describe only the hub and ECS stacks", () => {
    expect(asScanner("iam:GetRolePolicy", AGENT).verdict).toBe("allow");
    const stack = (name: string) => `arn:${P}:cloudformation:${values.REGION as string}:${ACCT}:stack/${name}/x`;
    for (const name of ["wardensec-hub", "wardensec-ecs"])
      expect(asScanner("cloudformation:DescribeStacks", stack(name)).verdict, name).toBe("allow");
    for (const other of ["wardensec-gate", "wardensec-base", "wardensec-ecs-copy", "customer-app"]) {
      expect(asScanner("cloudformation:DescribeStacks", stack(other)).verdict, other).toBe("explicit deny");
    }
  });

  // The trust and the endpoint policy are each a gate of their own, so each is evaluated alone: nothing else allows.
  it("trusts the scanner's own role from the scanner's own pod, and nobody else", () => {
    const trust = doc("AgentInvokeRole", "AssumeRolePolicyDocument");
    const assume = (principal: string, context: Record<string, string>) =>
      iamEvaluate({ identity: [], resource: trust }, { principal, action: "sts:AssumeRole", resource: AGENT, context })
        .verdict;
    expect(assume(SCANNER, scannerContext)).toBe("allow");
    expect(assume(SCANNER, { ...scannerContext, "aws:PrincipalTag/kubernetes-service-account": "other" })).not.toBe(
      "allow",
    );
    expect(
      assume(role("Wardensec-Console"), { ...scannerContext, "aws:PrincipalArn": role("Wardensec-Console") }),
    ).not.toBe("allow");
  });

  it("lets the model-invoke role call InvokeModel on the pinned models and nothing else, by policy and by boundary", () => {
    const asAgent = (
      action: string,
      resource: string,
      identity = [doc("AgentInvokeRole", "Policies[0].PolicyDocument")],
    ) =>
      iamEvaluate({ identity, boundary: doc("AgentInvokeBoundary") }, { principal: AGENT, action, resource }).verdict;
    for (const arn of MODELS) expect(asAgent("bedrock:InvokeModel", arn), arn).toBe("allow");
    const other = `arn:${P}:bedrock:${values.REGION as string}::foundation-model/some.other-model-v1:0`;
    expect(asAgent("bedrock:InvokeModel", other)).not.toBe("allow");
    expect(asAgent("bedrock:InvokeModelWithResponseStream", MODELS[0] as string)).not.toBe("allow");
    // Even a policy someone attached later that allows everything is held to the boundary.
    expect(asAgent("s3:GetObject", "arn:aws:s3:::any/key", [allowAll])).not.toBe("allow");
    expect(asAgent("bedrock:InvokeModel", other, [allowAll])).not.toBe("allow");
  });

  it("admits only the model-invoke role and the pinned models through the model endpoint", () => {
    const endpoint = doc("BedrockRuntimeEndpoint");
    const through = (principal: string, resource: string) =>
      iamEvaluate({ identity: [], resource: endpoint }, { principal, action: "bedrock:InvokeModel", resource }).verdict;
    expect(through(AGENT, MODELS[0] as string)).toBe("allow");
    expect(through(SCANNER, MODELS[0] as string)).not.toBe("allow");
    expect(through(AGENT, `arn:${P}:bedrock:${values.REGION as string}::foundation-model/x`)).not.toBe("allow");
  });
});

// The agents' model calls through every gate at once: the session policy Wardensec-Agent-Invoke is assumed with
// (src/agent/credentials.ts, over both lists), the role's identity policy under its boundary, and the Bedrock Runtime
// endpoint's policy. A call is made only when every one of them allows it. An inference profile call is authorised on
// the profile and on the foundation model in the Region the profile sends it to, with bedrock:InferenceProfileArn set
// to the profile; a direct call carries no profile, so a model reachable only through a profile is refused.
describe("the agents' model grant: routed models only through their profiles, through all three gates", () => {
  const P = "aws";
  const HOME = "eu-west-2";
  const ACCT = INSTALL_VALUES.HUB_ACCT as string;
  const AGENT = `arn:${P}:iam::${ACCT}:role/Wardensec-Agent-Invoke`;
  const SESSION = `arn:${P}:sts::${ACCT}:assumed-role/Wardensec-Agent-Invoke/wardensec-agent-run-1`;
  const hubDocs = [...extractPolicyDocuments(loadTemplate(TEMPLATES[0] as Template)), ...foundationPolicies];
  const serving = RELEASE_MODELS_LOCK.serving;
  const OPUS = "anthropic.claude-opus-5-5";
  const fm = (region: string, base = OPUS) => `arn:${P}:bedrock:${region}::foundation-model/${base}`;
  const profileArn = (id: string) => `arn:${P}:bedrock:${HOME}:${ACCT}:inference-profile/${id}`;

  const route = (id: string): Route => {
    const r = routeOf(serving, id, HOME, true);
    if (!r.ok) throw new Error(r.sentence);
    return r.route;
  };
  // The two lists one signed choice derives: the profiles and the on-demand models, unconditioned; the foundation
  // models reachable only through a chosen profile, conditioned. An ARN that some role calls on demand stays only in
  // the first list, so the lists never overlap.
  const grantOf = (routes: readonly Route[]) => {
    const models = new Set<string>();
    for (const r of routes) {
      if (r.kind === "in_region") models.add(fm(HOME, r.base));
      else models.add(profileArn(r.invoke));
    }
    const routed = new Set<string>();
    for (const r of routes) {
      if (r.kind === "in_region") continue;
      for (const arn of routeArns(r, P, HOME, ACCT).slice(1)) if (!models.has(arn)) routed.add(arn);
    }
    return { models: [...models].sort(), routed: [...routed].sort() };
  };

  // Every gate's verdict for one InvokeModel call; `through` is the profile Bedrock routed it by, when it was.
  const gates = (grant: { models: string[]; routed: string[] }) => {
    const values = {
      ...INSTALL_VALUES,
      REGION: HOME,
      AGENT_MODEL_ARNS: grant.models,
      AGENT_ROUTED_MODEL_ARNS: grant.routed,
    };
    const map: typeof HUB_TEMPLATE_MAP = {
      ...HUB_TEMPLATE_MAP,
      conditions: {
        ...HUB_TEMPLATE_MAP.conditions,
        AgentsOn: true,
        AgentEndpoint: true,
        AgentsRouted: grant.routed.length > 0,
      },
    };
    const doc = <T>(id: string, path = "PolicyDocument"): T =>
      renderJson(placeholderDoc(findPolicyDoc(hubDocs, id, path), map), values, { strict: true }) as T;
    const identity = doc<IamPolicy>("AgentInvokeRole", "Policies[0].PolicyDocument");
    const boundary = doc<IamPolicy>("AgentInvokeBoundary");
    const endpoint = doc<EvalPolicy>("BedrockRuntimeEndpoint");
    const session = JSON.parse(sessionPolicy([...grant.models, ...grant.routed])) as IamPolicy;
    return (resource: string, through?: string) => {
      const context: Record<string, string> = through === undefined ? {} : { "bedrock:InferenceProfileArn": through };
      const request = { principal: AGENT, sessionArn: SESSION, action: "bedrock:InvokeModel", resource, context };
      const id = iamEvaluate({ identity: [identity], boundary, session: [session] }, request).verdict;
      const vpce = evaluateEndpoint(endpoint, { principal: AGENT, action: request.action, resource, context }).verdict;
      return { identity: id, endpoint: vpce, allowed: id === "allow" && vpce === "allow" };
    };
  };

  it("allows a profile call, and refuses a foundation model reachable only through the profile called directly", () => {
    const hunt = route("eu.anthropic.claude-opus-5-5");
    expect(hunt.kind).toBe("geo");
    const grant = grantOf([hunt]);
    const destinations = routeArns(hunt, P, HOME, ACCT).slice(1);
    expect(grant.models).toEqual([profileArn("eu.anthropic.claude-opus-5-5")]);
    expect(grant.routed).toEqual([...destinations].sort());
    const call = gates(grant);
    const profile = profileArn("eu.anthropic.claude-opus-5-5");
    expect(call(profile).allowed).toBe(true);
    for (const arn of destinations) {
      expect(call(arn, profile).allowed, `${arn} through the profile`).toBe(true);
      const direct = call(arn);
      expect(direct.allowed, `${arn} called directly`).toBe(false);
      // Each grant refuses it on its own: the identity policy (or its boundary) and the endpoint.
      expect(direct.identity, arn).not.toBe("allow");
      expect(direct.endpoint, arn).not.toBe("allow");
    }
    // Another profile, even one that routes to the same models, is not the chosen one.
    const other = `arn:${P}:bedrock:${HOME}:${ACCT}:inference-profile/global.anthropic.claude-opus-5-5`;
    expect(call(other).allowed).toBe(false);
    expect(call(fm(HOME), other).allowed).toBe(false);
  });

  it("allows an on-demand model called directly, with no routed list and no conditioned statement", () => {
    const lead = route(OPUS);
    expect(lead.kind).toBe("in_region");
    const grant = grantOf([lead]);
    expect(grant).toEqual({ models: [fm(HOME)], routed: [] });
    const call = gates(grant);
    expect(call(fm(HOME)).allowed).toBe(true);
    expect(call(fm("eu-west-1")).allowed).toBe(false);
  });

  it("in the mixed choice allows the shared home-Region ARN directly and refuses the profile's other destinations", () => {
    // One role on demand, another through the profile of the same base model, in both orders.
    for (const routes of [
      [route(OPUS), route("eu.anthropic.claude-opus-5-5")],
      [route("eu.anthropic.claude-opus-5-5"), route(OPUS)],
    ]) {
      const grant = grantOf(routes);
      const profile = profileArn("eu.anthropic.claude-opus-5-5");
      expect(grant.models).toEqual([fm(HOME), profile].sort());
      expect(grant.routed).not.toContain(fm(HOME));
      expect(grant.routed.filter((a) => grant.models.includes(a))).toEqual([]);
      const call = gates(grant);
      expect(call(fm(HOME)).allowed, "the shared home-Region ARN, directly").toBe(true);
      expect(call(profile).allowed).toBe(true);
      const others = (routes.find((r) => r.kind === "geo") as Extract<Route, { kind: "geo" }>).destinations.filter(
        (r) => r !== HOME,
      );
      expect(others.length).toBeGreaterThan(0);
      expect(grant.routed).toEqual(others.map((r) => fm(r)).sort());
      for (const r of others) {
        expect(call(fm(r)).allowed, `${r} directly`).toBe(false);
        expect(call(fm(r), profile).allowed, `${r} through the profile`).toBe(true);
      }
    }
  });

  it("holds a global profile's home-Region and Region-less models to the profile too", () => {
    const g = route("global.anthropic.claude-opus-5-5");
    const grant = grantOf([g]);
    const profile = profileArn("global.anthropic.claude-opus-5-5");
    expect(grant).toEqual({ models: [profile], routed: [fm(""), fm(HOME)].sort() });
    const call = gates(grant);
    expect(call(profile).allowed).toBe(true);
    for (const arn of grant.routed) {
      expect(call(arn, profile).allowed, arn).toBe(true);
      expect(call(arn).allowed, arn).toBe(false);
    }
  });
});

// Defend in one account. The verifier reserves concurrency only where the account allows it, and the mutation rule
// pages on every change to what runs as the verifier, its code-signing settings included.
describe("Defend in one account", () => {
  const defend = loadTemplate(TEMPLATES.find((t) => t.name === "defend") as Template) as {
    Parameters: Record<string, { Default?: string; Description?: string }>;
    Resources: Record<string, { Properties: Record<string, unknown> }>;
  };

  it("reserves one only when ReserveConcurrency says so, and says when Lambda allows it", () => {
    expect(defend.Resources.VerifierFunction?.Properties.ReservedConcurrentExecutions).toEqual({
      "Fn::If": ["Reserved", 1, { Ref: "AWS::NoValue" }],
    });
    expect(defend.Parameters.ReserveConcurrency?.Default).toBe("no");
    expect(defend.Parameters.ReserveConcurrency?.Description).toMatch(/100 or more unreserved/);
  });

  it("pages on a change to the verifier's code-signing settings as on any other change to its code", () => {
    const pattern = JSON.stringify(defend.Resources.DefendWatcherRule?.Properties.EventPattern);
    const prefixes = [...pattern.matchAll(/\{"prefix":"(\w+Function)"\}/g)].map(([, prefix = ""]) => prefix);
    for (const verb of ["UpdateFunctionCode", "PutFunctionCodeSigningConfig", "DeleteFunctionCodeSigningConfig"])
      expect(
        prefixes.some((prefix) => verb.startsWith(prefix)),
        verb,
      ).toBe(true);
  });
  // Code signing ("ProtectDefend" row): the verifier runs only code the install's own profile
  // signed, the profile is the customer's, and the signed-code bucket takes signed zips and nothing else.
  describe("code signing on the verifier, with the install's own profile", () => {
    const hub = loadTemplate(TEMPLATES[0] as Template);
    const hubResource = (id: string) => findResource(hub, id);
    const fn = defend.Resources.VerifierFunction?.Properties ?? {};

    it("puts the verifier under the hub's code signing config and builds it from the signed zip", () => {
      expect(fn.CodeSigningConfigArn).toEqual({ Ref: "CodeSigningConfigArn" });
      expect(fn.Code).toEqual({
        S3Bucket: { "Fn::Sub": `wardensec-templates-\${AWS::AccountId}-\${AWS::Region}-\${InstallId}` },
        S3Key: { Ref: "VerifierSignedKey" },
        S3ObjectVersion: { Ref: "VerifierSignedVersion" },
      });
      expect(defend.Parameters.CodeSigningConfigArn?.Default).toBeUndefined();
      expect(defend.Parameters.VerifierSignedKey?.Default).toBe("");
      expect(defend.Parameters.VerifierSignedVersion?.Default).toBe("");
      // The version is still pinned to a digest, now the signed zip's.
      expect(defend.Resources.VerifierVersion?.Properties.CodeSha256).toEqual({ Ref: "VerifierCodeSha256" });
    });

    it("enforces: Lambda refuses code that only the install's own profile version did not sign", () => {
      const csc = hubResource("CodeSigningConfig");
      expect(csc.Type).toBe("AWS::Lambda::CodeSigningConfig");
      expect((csc.Properties as CfnObject).CodeSigningPolicies).toEqual({ UntrustedArtifactOnDeployment: "Enforce" });
      expect((csc.Properties as CfnObject).AllowedPublishers).toEqual({
        SigningProfileVersionArns: [{ "Fn::GetAtt": ["CodeSigningProfile", "ProfileVersionArn"] }],
      });
      const profile = hubResource("CodeSigningProfile");
      expect(profile.Type).toBe("AWS::Signer::SigningProfile");
      expect((profile.Properties as CfnObject).PlatformId).toBe("AWSLambda-SHA384-ECDSA");
      // No vendor account anywhere: the profile is this stack's, and no permission shares it.
      expect(Object.values(hub.Resources as Record<string, { Type: string }>).map((r) => r.Type)).not.toContain(
        "AWS::Signer::ProfilePermission",
      );
      const outputs = hub.Outputs as Record<string, { Value: unknown }>;
      expect(outputs.CodeSigningConfigArn?.Value).toEqual({
        "Fn::GetAtt": ["CodeSigningConfig", "CodeSigningConfigArn"],
      });
      expect(outputs.CodeSigningProfileName?.Value).toEqual({ "Fn::GetAtt": ["CodeSigningProfile", "ProfileName"] });
      expect(outputs.SignedCodeBucketName?.Value).toEqual({ Ref: "SignedCodeBucket" });
    });

    describe("the signed-code bucket's policy, evaluated", () => {
      const values = INSTALL_VALUES;
      const P = values.P as string;
      const ACCT = values.HUB_ACCT as string;
      const BUCKET = `arn:${P}:s3:::${values.SIGNED_CODE_BUCKET as string}`;
      const role = (name: string) => `arn:${P}:iam::${ACCT}:role/${name}`;
      const DEPLOY = role("Wardensec-Deploy");
      const ADMIN = role("Admin");
      const OUTSIDER = `arn:${P}:iam::999988887777:role/Admin`;
      const EVERYTHING: EvalPolicy = {
        Version: "2012-10-17",
        Statement: [{ Effect: "Allow", Action: "s3:*", Resource: "*" }],
      };
      const policy = renderJson(
        placeholderDoc(
          findPolicyDoc(extractPolicyDocuments(hub), "SignedCodeBucketPolicy"),
          HUB_TEMPLATE_MAP,
        ) as EvalPolicy,
        values,
        { strict: true },
      ) as EvalPolicy;
      const ask = (principal: string, action: string, resource: string) =>
        evaluate(
          policy,
          EVERYTHING,
          {
            principal,
            action,
            resource,
            context: { "aws:SecureTransport": "true", "aws:PrincipalAccount": accountOf(principal) },
          },
          ACCT,
        );
      const signed = `${BUCKET}/signed/wardensec-verifier/${"a".repeat(64)}/0123-job`;

      it("takes a signing job's zip under signed/ and nothing anywhere else, from anyone", () => {
        expect(ask(ADMIN, "s3:PutObject", signed).verdict).toBe("allow");
        for (const who of [ADMIN, DEPLOY])
          expect(ask(who, "s3:PutObject", `${BUCKET}/releases/v1.0.0/wardensec-verifier.zip`).deniedBy, who).toContain(
            "SignedPrefixOnly",
          );
      });

      it("lets nobody delete a signed zip or a version of one", () => {
        for (const who of [ADMIN, DEPLOY])
          for (const action of ["s3:DeleteObject", "s3:DeleteObjectVersion"])
            expect(ask(who, action, signed).deniedBy, `${who} ${action}`).toContain("DenyDelete");
      });

      it("leaves its policy and versioning to the deploy role, and refuses every other account", () => {
        for (const action of ["s3:PutBucketPolicy", "s3:DeleteBucketPolicy", "s3:PutBucketVersioning"]) {
          expect(ask(ADMIN, action, BUCKET).deniedBy, action).toContain("OnlyDeployReconfigures");
          expect(ask(DEPLOY, action, BUCKET).deniedBy, action).not.toContain("OnlyDeployReconfigures");
        }
        expect(ask(OUTSIDER, "s3:GetObject", signed).deniedBy).toContain("ThisAccountOnly");
        expect(ask(ADMIN, "s3:GetObject", signed).verdict).toBe("allow");
      });

      // review: a member account's Defend stack creates its own fence writer from the signed zip, and Lambda reads a
      // function's code with that account's credentials.
      it("lets the organization's accounts read the signed fence writer, and nothing else, and write nothing", () => {
        const ORG = values.ORG_ID as string;
        const MEMBER = `arn:${P}:iam::444444444444:role/AWSCloudFormationStackSetExecutionRole`;
        const inOrg = (principal: string, action: string, resource: string, org?: string) =>
          evaluate(
            policy,
            EVERYTHING,
            {
              principal,
              action,
              resource,
              context: {
                "aws:SecureTransport": "true",
                "aws:PrincipalAccount": accountOf(principal),
                ...(org === undefined ? {} : { "aws:PrincipalOrgID": org }),
              },
            },
            ACCT,
          );
        const fence = `${BUCKET}/signed/wardensec-fence-writer/${"b".repeat(64)}/0123-job`;
        for (const action of ["s3:GetObject", "s3:GetObjectVersion"])
          expect(inOrg(MEMBER, action, fence, ORG).verdict, action).toBe("allow");
        for (const action of ["s3:PutObject", "s3:DeleteObject", "s3:GetObjectAcl", "s3:PutObjectAcl"])
          expect(inOrg(MEMBER, action, fence, ORG).deniedBy, action).toContain("FenceWriterReadOnly");
        expect(inOrg(MEMBER, "s3:GetObject", signed, ORG).deniedBy).toContain("ThisAccountOnly");
        expect(inOrg(MEMBER, "s3:ListBucket", BUCKET, ORG).deniedBy).toContain("ThisAccountOnly");
        expect(inOrg(OUTSIDER, "s3:GetObject", fence, "o-zzzzzzzzzz").deniedBy).toContain("FenceWriterInOrg");
        expect(inOrg(OUTSIDER, "s3:GetObject", fence).deniedBy).toContain("FenceWriterInOrg");
        expect(inOrg(ADMIN, "s3:GetObject", fence).verdict).toBe("allow");
        // With no organisation the prefix is as closed as the rest of the bucket.
        const single = renderJson(
          placeholderDoc(findPolicyDoc(extractPolicyDocuments(hub), "SignedCodeBucketPolicy"), {
            ...HUB_TEMPLATE_MAP,
            conditions: { ...HUB_TEMPLATE_MAP.conditions, HasOrg: false },
          }) as EvalPolicy,
          values,
          { strict: true },
        ) as EvalPolicy;
        expect(JSON.stringify(single)).not.toContain("FenceWriterOrgRead");
        const alone = evaluate(
          single,
          EVERYTHING,
          {
            principal: MEMBER,
            action: "s3:GetObject",
            resource: fence,
            context: {
              "aws:SecureTransport": "true",
              "aws:PrincipalAccount": "444444444444",
              "aws:PrincipalOrgID": ORG,
            },
          },
          ACCT,
        );
        expect(alone.deniedBy).toContain("FenceWriterInOrg");
      });
    });

    it("pages on any change to the profile, the config or the signed-code bucket's policy", () => {
      const rule = hubResource("CodeSigningWatcherRule").Properties as CfnObject;
      const pattern = JSON.stringify(rule.EventPattern);
      for (const name of ["RevokeSigningProfile", "CancelSigningProfile", "AddProfilePermission", "RevokeSignature"])
        expect(pattern, name).toContain(name);
      for (const verb of ["UpdateCodeSigningConfig", "DeleteCodeSigningConfig"])
        expect(pattern, verb).toContain(`{"prefix":"${verb}"}`);
      expect(pattern).toContain('"profileName":[{"Fn::GetAtt":["CodeSigningProfile","ProfileName"]}]');
      expect(pattern).toContain('"codeSigningConfigArn":[{"Fn::GetAtt":["CodeSigningConfig","CodeSigningConfigArn"]}]');
      expect(pattern).toContain('"bucketName":[{"Ref":"SignedCodeBucket"}]');
      expect(rule.Targets).toMatchObject([
        {
          Arn: { "Fn::Sub": "arn:${AWS::Partition}:sns:${AWS::Region}:${AWS::AccountId}:wardensec-pager" },
          Id: "pager",
        },
      ]);
    });
  });
});

// (NON-GOALS): the guard rewrite. The self-managed StackSet role loses its exemption everywhere;
// ProtectStateLedgerAndAlarms gains the release bucket, the gate's log group and the cluster audit group, and keeps the
// spool bucket added. Every claim is asked of the rendered guard through the organisation evaluator.
describe("the guard rewrite (D-O1)", () => {
  const GUARD = sizedOrgDocs().find((d) => d.logicalId === "scp")?.doc as { Statement: Record<string, CfnValue>[] };
  const ACCT = "111122223333";
  const role = (name: string) => `arn:aws:iam::${ACCT}:role/${name}`;
  const ADMIN = role("OrganizationAccountAccessRole");
  const LEGACY = role("AWSCloudFormationStackSetExecutionRole");
  const DEPLOY = role(INSTALL_VALUES.IAC_DEPLOY_ROLE as string);
  const denied = (principal: string, action: string, resource: string): string[] =>
    scpDeniedBy(GUARD, { principal, action, resource });
  const CLUSTER = INSTALL_VALUES.CLUSTER as string;
  const group = (name: string) => `arn:aws:logs:us-east-1:${ACCT}:log-group:${name}`;

  it("exempts the self-managed StackSet role nowhere", () => {
    expect(JSON.stringify(loadOrgJson("scp"))).not.toContain("AWSCloudFormationStackSetExecutionRole");
    const cases: [string, string, string][] = [
      ["iam:UpdateAssumeRolePolicy", role("Wardensec-Hub-ReadOnly"), "ProtectRoles"],
      ["iam:CreatePolicyVersion", `arn:aws:iam::${ACCT}:policy/Wardensec-Boundary`, "ProtectRoles"],
      ["s3:PutBucketPolicy", `arn:aws:s3:::wardensec-state-${ACCT}-abcdefgh`, "ProtectStateLedgerAndAlarms"],
      ["lambda:UpdateFunctionCode", `arn:aws:lambda:us-east-1:${ACCT}:function:wardensec-signer`, "ProtectNotary"],
    ];
    for (const [action, resource, sid] of cases) {
      expect(denied(LEGACY, action, resource), action).toContain(sid);
      expect(denied(DEPLOY, action, resource), action).toEqual([]);
    }
  });

  it("keeps the spool bucket and adds the release bucket, the gate's log group and the cluster audit group", () => {
    const protect = (loadOrgJson("scp") as { Statement: Record<string, CfnValue>[] }).Statement.find(
      (s) => s.Sid === "ProtectStateLedgerAndAlarms",
    ) as Record<string, CfnValue>;
    expect(protect.Resource).toEqual(
      expect.arrayContaining([
        "arn:<P>:s3:::wardensec-spool-*",
        "arn:<P>:s3:::wardensec-release-*",
        "arn:<P>:logs:*:*:log-group:/wardensec/gate*",
        "arn:<P>:logs:*:*:log-group:/aws/eks/<CLUSTER>/cluster*",
      ]),
    );
    for (const bucket of ["spool", "release"]) {
      const arn = `arn:aws:s3:::wardensec-${bucket}-${ACCT}-abcdefgh`;
      for (const action of ["s3:PutBucketPolicy", "s3:PutBucketReplication", "s3:DeleteBucket"]) {
        expect(denied(ADMIN, action, arn), `${bucket} ${action}`).toContain("ProtectStateLedgerAndAlarms");
        expect(denied(DEPLOY, action, arn), `${bucket} ${action}`).toEqual([]);
      }
    }
  });

  it("lets nobody but the deploy role delete, re-point or neuter a filter on the gate or cluster audit group", () => {
    for (const name of ["/wardensec/gate", `/aws/eks/${CLUSTER}/cluster`])
      for (const action of [
        "logs:DeleteSubscriptionFilter",
        "logs:DeleteMetricFilter",
        "logs:PutMetricFilter",
        "logs:PutRetentionPolicy",
        "logs:DeleteLogGroup",
      ]) {
        expect(denied(ADMIN, action, group(name)), `${name} ${action}`).toContain("ProtectStateLedgerAndAlarms");
        expect(denied(DEPLOY, action, group(name)), `${name} ${action}`).toEqual([]);
      }
    // Another cluster's audit group is the customer's own.
    expect(denied(ADMIN, "logs:PutMetricFilter", group("/aws/eks/another-cluster/cluster"))).toEqual([]);
  });

  it("fits the SCP cap rendered, with a cluster name at EKS's 100-character maximum", () => {
    const long = { ...INSTALL_VALUES, CLUSTER: "c".repeat(100) };
    const sized = sizedOrgDocs(long).find((d) => d.logicalId === "scp") as { size: number };
    expect(sized.size).toBeLessThanOrEqual(CAPS.serviceControlPolicy);
  });
});

// The vulnerability collectors' reads, by the real documents. The identity is the three Warden managed policies
// alone (no stand-in for SecurityAudit: ScannerReads grants each read itself), under the boundary, the guard SCP and
// the data RCP, for the hub's read role, the hub account's spoke role and a member's.
describe("the scanner's reads and denies, by the policy evaluator", () => {
  const values = { ...INSTALL_VALUES, ORG_ID: "o-abcdefghij" };
  const hubAcct = INSTALL_VALUES.HUB_ACCT as string;
  const spokeAcct = INSTALL_VALUES.SPOKE_ACCT as string;
  const render = (doc: unknown): IamPolicy => renderJson(doc, values, { strict: true }) as IamPolicy;
  const docsOf = (file: string) =>
    extractPolicyDocuments(parseTemplate(readFileSync(new URL(`../${file}`, import.meta.url), "utf8")));
  const hubDocs = [...docsOf("infra/cloudformation/wardensec-hub.yaml"), ...foundationPolicies];
  const memberDocs = docsOf("infra/cloudformation/wardensec-member.yaml");
  const hubDoc = (id: string) => render(placeholderDoc(findPolicyDoc(hubDocs, id), HUB_TEMPLATE_MAP));
  const memberDoc = (id: string) => render(placeholderDoc(findPolicyDoc(memberDocs, id), SPOKE_TEMPLATE_MAP));
  const full: IamPolicy = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] };
  const rcpFull: IamPolicy = {
    Version: "2012-10-17",
    Statement: [{ Effect: "Allow", Principal: "*", Action: "*", Resource: "*" }],
  };
  const scp = render(loadOrgJson("scp"));
  const rcp = render(loadOrgJson("rcp"));
  const vpceOf = (denySecrets: IamPolicy): string => {
    const g = (
      denySecrets.Statement as unknown as { Sid?: string; Condition?: Record<string, Record<string, unknown>> }[]
    ).find((s) => s.Sid === "GDenyOffEstateUse");
    const v = g?.Condition?.StringNotEqualsIfExists?.["aws:SourceVpce"];
    return (Array.isArray(v) ? v[0] : v) as string;
  };
  const roles = [
    { name: "the hub's read role", arn: `arn:aws:iam::${hubAcct}:role/Wardensec-Hub-ReadOnly`, doc: hubDoc },
    {
      name: "the hub account's spoke role",
      arn: `arn:aws:iam::${hubAcct}:role/Wardensec-Spoke-ReadOnly`,
      doc: hubDoc,
    },
    { name: "a member's read role", arn: `arn:aws:iam::${spokeAcct}:role/Wardensec-Spoke-ReadOnly`, doc: memberDoc },
  ];
  const apiGatewayArn = (path: string): string => `arn:aws:apigateway:eu-west-1::${path}`;
  const ask = (r: (typeof roles)[number], action: string, identity?: IamPolicy[], resource?: string) => {
    const managed = [r.doc("ReadExtras"), r.doc("DenySecrets"), r.doc("DenyDataPlane")];
    return iamEvaluate(
      {
        identity: identity ?? managed,
        boundary: r.doc("Boundary"),
        scps: [[full, scp]],
        rcps: [[rcpFull, rcp]],
      },
      {
        principal: r.arn,
        sessionArn: `${r.arn.replace(":iam::", ":sts::").replace(":role/", ":assumed-role/")}/wardensec-run-1`,
        action,
        resource:
          resource ??
          (action.startsWith("lambda:GetRuntime")
            ? `arn:aws:lambda:eu-west-1:${r.arn.split(":")[4]}:function:orders`
            : action === "apigateway:GET"
              ? apiGatewayArn("/restapis/abc123/stages")
              : "*"),
        context: { "aws:SourceVpce": vpceOf(r.doc("DenySecrets")), "aws:ViaAWSService": "false" },
      },
    );
  };
  const reads = scannerReadActions();
  const b2 = (
    (hubDoc("DenyDataPlane").Statement as unknown as { Sid?: string; Action?: string[] }[]).find((s) =>
      s.Sid?.startsWith("B2"),
    )?.Action ?? []
  ).filter((a) => !a.includes("*"));

  it("lets the hub verify signed model bindings without granting model invocation or member access", () => {
    const [hub, , member] = roles;
    if (!hub || !member) throw new Error("missing read roles");
    for (const action of ["bedrock:GetInferenceProfile", "bedrock:GetProvisionedModelThroughput"]) {
      expect(ask(hub, action).verdict, action).toBe("allow");
      expect(ask(member, action).verdict, action).not.toBe("allow");
    }
    expect(ask(hub, "bedrock:InvokeModel").verdict).not.toBe("allow");
  });

  for (const r of roles) {
    it(`${r.name}: every collector call is allowed through every layer, by Warden's own grants`, () => {
      // The original 100 reads plus the four TLS inventory operations.
      expect(reads.length).toBe(104);
      for (const a of reads) expect(ask(r, a).verdict, a).toBe("allow");
    });

    // apigateway:GET is the one API Gateway read, and it names no resource kind in its action: the deny statements keep
    // it to the API definitions and the custom domain listing with its mappings, and refuse key values, usage-plan keys,
    // a single domain's own read, routing rules, exports and SDKs.
    it(`${r.name}: reads API definitions and domain mappings and refuses every other API Gateway read`, () => {
      const at = (path: string) => ask(r, "apigateway:GET", undefined, apiGatewayArn(path)).verdict;
      for (const path of [
        "/restapis",
        "/restapis/abc123/stages",
        "/restapis/abc123/resources/r1/methods/GET",
        "/apis",
        "/apis/h1/routes",
        "/domainnames",
        "/domainnames/api.example.invalid/basepathmappings",
        "/domainnames/private.example.invalid+abcd1234/basepathmappings",
        "/domainnames/api.example.invalid/apimappings",
      ])
        expect(at(path), path).toBe("allow");
      for (const path of [
        "/apikeys",
        "/apikeys/k1",
        "/usageplans/u1/keys",
        "/domainnames/example.invalid",
        "/domainnames/example.invalid/basepathmappings/v1",
        "/domainnames/example.invalid/routingrules/r1",
        "/domainnames/example.invalid/apimappings/m1abc2",
        "/domainnameaccessassociations",
        "/restapis/abc123/stages/prod/exports/oas30",
        "/restapis/abc123/stages/prod/sdks/javascript",
        "/apis/h1/exports/OAS30",
      ])
        expect(at(path), path).toBe("explicit deny");
      // The routing rule's own ARN names the account; it stays outside the collection exceptions.
      const rule = `arn:aws:apigateway:eu-west-1:${r.arn.split(":")[4]}:/domainnames/example.invalid/routingrules/r1`;
      expect(ask(r, "apigateway:GET", undefined, rule).verdict).toBe("explicit deny");
    });

    it(`${r.name}: every B2 action is an explicit deny, even with an Allow * beside the managed policies`, () => {
      const managed = [r.doc("ReadExtras"), r.doc("DenySecrets"), r.doc("DenyDataPlane")];
      for (const a of [
        ...b2,
        "inspector2:GetCodeSnippet",
        "inspector2:CreateSbomExport",
        "inspector2:GetSbomExport",
        "inspector2:GetCisScanReport",
        "ssm:ListInventoryEntries",
        "ssm:ListCommandInvocations",
        "es:DescribeDomainConfig",
        "elasticbeanstalk:DescribeConfigurationSettings",
      ])
        expect(ask(r, a, [full, ...managed]).verdict, a).toBe("explicit deny");
    });
  }

  it("denies every content-bearing member of every ceiling wildcard to the read role, admin attached or not", () => {
    const rows = readFileSync(new URL("../data/content-bearing.txt", import.meta.url), "utf8")
      .split("\n")
      .map((l) => l.trim())
      .filter((l) => l !== "" && !l.startsWith("#") && !l.includes("consumed-by:"))
      .map((l) => l.split(/\s+/)[0] as string)
      .filter((a) => !a.includes("*"));
    const ceiling = (hubDoc("Boundary").Statement as unknown as { Sid?: string; Action?: string[] }[]).find(
      (s) => s.Sid === "Ceiling",
    )?.Action;
    const members = rows.filter((a) => (ceiling ?? []).some((w) => w.includes("*") && glob(w, a, true)));
    expect(members).toEqual(expect.arrayContaining(["ssm:ListInventoryEntries", "es:DescribeDomainConfig"]));
    const r = roles[0] as (typeof roles)[number];
    const managed = [r.doc("ReadExtras"), r.doc("DenySecrets"), r.doc("DenyDataPlane")];
    for (const a of members) {
      expect(ask(r, a, [full, ...managed]).verdict, a).toBe("explicit deny");
      // The boundary alone refuses it too: an identity under it without Deny-DataPlane gets nothing either.
      expect(ask(r, a, [full]).verdict, a).toBe("explicit deny");
    }
  });

  it("keeps the two Lambda reads to the read roles: the console is refused them by the boundary, admin or not", () => {
    const admin = TEMPLATES.find((t) => t.name === "boundaries") as Template;
    const consoleBoundary = render(placeholderDoc(findPolicyDoc(foundationPolicies, "ConsoleBoundary"), admin.map));
    const consoleArn = `arn:aws:iam::${hubAcct}:role/Wardensec-Console`;
    for (const action of ["lambda:ListFunctions", "lambda:GetRuntimeManagementConfig", "lambda:GetFunction"]) {
      const d = iamEvaluate(
        { identity: [full], boundary: consoleBoundary },
        { principal: consoleArn, action, resource: "*" },
      );
      expect(d.verdict, action).not.toBe("allow");
    }
    // Only the console ceiling admits the qualified notary, checks and advisory invocations.
    const invoke = (fn: string) =>
      iamEvaluate(
        { identity: [full], boundary: consoleBoundary },
        {
          principal: consoleArn,
          action: "lambda:InvokeFunction",
          resource: `arn:aws:lambda:${INSTALL_VALUES.REGION as string}:${hubAcct}:function:${fn}:live`,
        },
      ).verdict;
    expect(invoke("wardensec-authority-notary")).toBe("allow");
    expect(invoke("wardensec-scanner")).toBe("explicit deny");
    // The read role reads, and never invokes.
    const r = roles[0] as (typeof roles)[number];
    expect(ask(r, "lambda:ListFunctions").verdict).toBe("allow");
    expect(ask(r, "lambda:InvokeFunction").verdict).not.toBe("allow");
  });
});

// the advisory fetch function, its bucket and its schedule, by the real documents.
describe("the advisory fetch function and its bucket", () => {
  const values = { ...INSTALL_VALUES, ORG_ID: "o-abcdefghij" };
  const hubAcct = INSTALL_VALUES.HUB_ACCT as string;
  const install = INSTALL_VALUES.INSTALL_ID as string;
  const bucket = `wardensec-advisories-${hubAcct}-${install}`;
  const render = (doc: unknown): IamPolicy => renderJson(doc, values, { strict: true }) as IamPolicy;
  const hub = loadTemplate(TEMPLATES[0] as Template);
  const docs = [...extractPolicyDocuments(hub), ...foundationPolicies];
  const doc = (id: string, path = "PolicyDocument") =>
    render(placeholderDoc(findPolicyDoc(docs, id, path), HUB_TEMPLATE_MAP));
  const full: IamPolicy = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] };
  const res = (id: string) => findResource(hub, id) as CfnObject;
  const props = (id: string) => res(id).Properties as CfnObject;

  it("runs outside any VPC, under its own fixed role and boundary, only when the release names its code", () => {
    const fn = props("AdvisoriesFunction");
    expect(fn.VpcConfig).toBeUndefined();
    expect(fn.FunctionName).toBe("wardensec-advisories");
    expect(res("AdvisoriesFunction").Condition).toBe("HasAdvisories");
    expect(props("AdvisoriesRole").RoleName).toBe("Wardensec-Advisories-Fetch");
    expect(props("AdvisoriesRole").PermissionsBoundary).toEqual({
      "Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:policy/Wardensec-Boundary-Advisories",
    });
    for (const id of ["AdvisoriesBucket", "AdvisoriesBucketPolicy", "AdvisoriesRole", "AdvisoriesAlias"])
      expect(res(id).Condition, id).toBe("HasAdvisories");
    expect((hub.Conditions as CfnObject).HasAdvisories).toEqual({
      "Fn::Not": [{ "Fn::Equals": [{ Ref: "AdvisoriesCodeVersion" }, ""] }],
    });
  });

  it("runs on the cadence the policy chose, and never on a schedule in on_request mode", () => {
    const rule = res("AdvisoriesScheduleRule");
    expect(rule.Condition).toBe("AdvisoriesScheduled");
    expect((rule.Properties as CfnObject).ScheduleExpression).toEqual({
      "Fn::If": [
        "AdvisoriesLive",
        "rate(15 minutes)",
        { "Fn::If": ["AdvisoriesHourly", "rate(1 hour)", "rate(1 day)"] },
      ],
    });
    const scheduled = JSON.stringify((hub.Conditions as CfnObject).AdvisoriesScheduled);
    expect(scheduled).toContain("HasAdvisories");
    expect(scheduled).toContain('"Fn::Not":[{"Fn::Equals":[{"Ref":"AdvisoriesFetch"},"on_request"]}]');
    expect((hub.Parameters as Record<string, CfnObject>).AdvisoriesFetch?.AllowedValues).toEqual([
      "live",
      "hourly",
      "daily",
      "on_request",
    ]);
    // Check now: the console role, through the live alias, and nothing else.
    expect(props("AdvisoriesInvokeByConsole")).toMatchObject({ Principal: { "Fn::GetAtt": ["ConsoleRole", "Arn"] } });
  });

  it("lets only the fetch role write the bucket, and nobody delete from it", () => {
    const policy = doc("AdvisoriesBucketPolicy");
    const ask = (principal: string, action: string) =>
      iamEvaluate(
        { identity: [full], resource: policy },
        { principal, action, resource: `arn:aws:s3:::${bucket}/head`, context: { "aws:SecureTransport": "true" } },
      ).verdict;
    expect(ask(`arn:aws:iam::${hubAcct}:role/Wardensec-Advisories-Fetch`, "s3:PutObject")).toBe("allow");
    expect(ask(`arn:aws:iam::${hubAcct}:role/Wardensec-Hub-ReadOnly`, "s3:PutObject")).toBe("explicit deny");
    expect(ask(`arn:aws:iam::${hubAcct}:role/Wardensec-Console`, "s3:PutObject")).toBe("explicit deny");
    expect(ask(`arn:aws:iam::${hubAcct}:role/Wardensec-Advisories-Fetch`, "s3:DeleteObject")).toBe("explicit deny");
  });

  it("the fetch role reaches its bucket and the release, and nothing else", () => {
    const ask = (action: string, resource: string) =>
      iamEvaluate(
        { identity: [doc("AdvisoriesRole", "Policies[0].PolicyDocument")], boundary: doc("AdvisoriesBoundary") },
        { principal: `arn:aws:iam::${hubAcct}:role/Wardensec-Advisories-Fetch`, action, resource },
      ).verdict;
    expect(ask("s3:PutObject", `arn:aws:s3:::${bucket}/sha256/ab`)).toBe("allow");
    expect(ask("s3:GetObject", `arn:aws:s3:::${INSTALL_VALUES.RELEASE_BUCKET as string}/stock/ab`)).toBe("allow");
    expect(ask("s3:GetObject", `arn:aws:s3:::${INSTALL_VALUES.STATE_BUCKET as string}/wardensec/x`)).not.toBe("allow");
    expect(ask("s3:PutObject", `arn:aws:s3:::${INSTALL_VALUES.RELEASE_BUCKET as string}/stock/ab`)).not.toBe("allow");
    expect(ask("sts:AssumeRole", "*")).not.toBe("allow");
  });

  it("the scanner reads the bucket through every layer: ReadExtras, the B1 exception, the boundary, the guard and the RCP", () => {
    const managed = [doc("ReadExtras"), doc("DenySecrets"), doc("DenyDataPlane")];
    const scp = render(loadOrgJson("scp"));
    const rcp = render(loadOrgJson("rcp"));
    const rcpFull: IamPolicy = {
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", Principal: "*", Action: "*", Resource: "*" }],
    };
    const g = (
      doc("DenySecrets").Statement as unknown as { Sid?: string; Condition?: Record<string, Record<string, unknown>> }[]
    ).find((s) => s.Sid === "GDenyOffEstateUse");
    const vpce = g?.Condition?.StringNotEqualsIfExists?.["aws:SourceVpce"];
    const ask = (action: string, resource: string) =>
      iamEvaluate(
        { identity: managed, boundary: doc("Boundary"), scps: [[full, scp]], rcps: [[rcpFull, rcp]] },
        {
          principal: `arn:aws:iam::${hubAcct}:role/Wardensec-Hub-ReadOnly`,
          action,
          resource,
          context: { "aws:SourceVpce": (Array.isArray(vpce) ? vpce[0] : vpce) as string, "aws:ViaAWSService": "false" },
        },
      ).verdict;
    expect(ask("s3:GetObject", `arn:aws:s3:::${bucket}/head`)).toBe("allow");
    expect(ask("s3:ListBucket", `arn:aws:s3:::${bucket}`)).toBe("allow");
    // It never writes it, and another bucket of the same shape stays a data bucket.
    expect(ask("s3:PutObject", `arn:aws:s3:::${bucket}/head`)).not.toBe("allow");
    expect(ask("s3:GetObject", `arn:aws:s3:::wardensec-advisories-999999999999-${install}/head`)).not.toBe("allow");
  });
});

// the optional SBOM export, by the real documents: its identity may start and read exports and nothing else; Inspector
// writes the advisories bucket's sbom/raw/ for the one source account, under the export key, which the scanner decrypts
// through S3 for those objects only, through every layer.
describe("the optional SBOM export", () => {
  const values = { ...INSTALL_VALUES, ORG_ID: "o-abcdefghij" };
  const hubAcct = INSTALL_VALUES.HUB_ACCT as string;
  const region = INSTALL_VALUES.REGION as string;
  const install = INSTALL_VALUES.INSTALL_ID as string;
  const bucket = `wardensec-advisories-${hubAcct}-${install}`;
  const render = (doc: unknown): IamPolicy => renderJson(doc, values, { strict: true }) as IamPolicy;
  const hub = loadTemplate(TEMPLATES[0] as Template);
  const docs = [...extractPolicyDocuments(hub), ...foundationPolicies, ...foundationKeys];
  const doc = (id: string, path = "PolicyDocument") =>
    render(placeholderDoc(findPolicyDoc(docs, id, path), HUB_TEMPLATE_MAP));
  const full: IamPolicy = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] };
  const resources = hub.Resources as Record<string, CfnObject>;

  it("is off by default: every resource it adds is conditioned on SbomOn, and SbomExport defaults to no", () => {
    expect((hub.Parameters as Record<string, CfnObject>).SbomExport?.Default).toBe("no");
    const sbom = Object.keys(resources).filter((id) => id.startsWith("Sbom"));
    expect(sbom.sort()).toEqual([
      "SbomFunction",
      "SbomInvokeBySchedule",
      "SbomLogGroup",
      "SbomRole",
      "SbomScheduleRule",
      "SbomWatcherRule",
    ]);
    for (const id of sbom) expect(resources[id]?.Condition, id).toBe("SbomOn");
    const on = JSON.stringify((hub.Conditions as CfnObject).SbomOn);
    expect(on).toContain("HasAdvisories");
    expect(on).toContain('{"Fn::Equals":[{"Ref":"SbomExport"},"yes"]}');
  });

  it("lets its identity start and read exports and nothing else, by policy and by boundary", () => {
    const create = "inspector2:CreateSbomExport";
    const ask = (action: string, resource = "*", owner?: string) =>
      iamEvaluate(
        { identity: [doc("SbomRole", "Policies[0].PolicyDocument")], boundary: doc("SbomBoundary") },
        {
          principal: `arn:aws:iam::${hubAcct}:role/Wardensec-Sbom-Export`,
          action,
          resource,
          context: { "aws:RequestedRegion": region, ...(owner ? { "inspector2:ExpectedBucketOwner": owner } : {}) },
        },
      ).verdict;
    expect(ask(create, "*", hubAcct)).toBe("allow");
    expect(ask(create)).not.toBe("allow");
    expect(ask(create, "*", "999999999999")).not.toBe("allow");
    for (const action of ["s3:GetObject", "s3:PutObject"]) {
      expect(ask(action, `arn:aws:s3:::${bucket}/sbom/report-state.json`)).toBe("allow");
      expect(ask(action, "arn:aws:s3:::foreign/sbom/report-state.json")).not.toBe("allow");
    }
    expect(ask("inspector2:GetSbomExport")).toBe("allow");
    for (const a of [
      "inspector2:ListFindings",
      "s3:PutObject",
      "s3:GetObject",
      "kms:Decrypt",
      "iam:PassRole",
      "lambda:UpdateFunctionCode",
    ])
      expect(ask(a, a.startsWith("s3:") ? `arn:aws:s3:::${bucket}/sbom/raw/x` : "*"), a).not.toBe("allow");
    // It reads no input: the destination is the function's environment, set by the template.
    const fn = resources.SbomFunction as CfnObject;
    const env = ((fn.Properties as CfnObject).Environment as CfnObject).Variables as CfnObject;
    expect(Object.keys(env).sort()).toEqual(["WARDEN_SBOM_ADMIN_ROLE", "WARDEN_SBOM_BUCKET", "WARDEN_SBOM_KEY_ARN"]);
  });

  it("admits Inspector's write to sbom/raw/ for the source account alone, and nobody else's", () => {
    const policy = doc("AdvisoriesBucketPolicy");
    const put = (principal: { service?: string; arn?: string }, ctx: Record<string, string>, key = "sbom/raw/x.json") =>
      iamEvaluate(
        { identity: principal.arn === undefined ? [] : [full], resource: policy },
        {
          principal: principal.arn ?? "inspector2.amazonaws.com",
          action: "s3:PutObject",
          resource: `arn:aws:s3:::${bucket}/${key}`,
          context: { "aws:SecureTransport": "true", ...ctx },
        },
      ).verdict;
    const inspector = { service: "inspector2.amazonaws.com" };
    const ours = {
      "aws:SourceAccount": hubAcct,
      "aws:SourceArn": `arn:aws:inspector2:${region}:${hubAcct}:report/r-1`,
      "aws:PrincipalServiceName": "inspector2.amazonaws.com",
    };
    expect(put(inspector, ours)).toBe("allow");
    expect(put(inspector, { ...ours, "aws:SourceAccount": "999999999999" })).not.toBe("allow");
    expect(put(inspector, ours, "head")).not.toBe("allow");
    expect(put({ arn: `arn:aws:iam::${hubAcct}:role/Wardensec-Advisories-Fetch` }, {})).toBe("explicit deny");
  });

  it("checks the requested hub owner in the delegated role and its ceiling", () => {
    const t = TEMPLATES.find((entry) => entry.name === "member") as Template;
    const docs = extractPolicyDocuments(loadTemplate(t));
    const role = (id: string, path: string) => render(placeholderDoc(findPolicyDoc(docs, id, path), t.map));
    const identity = role("SbomRole", "Policies[0].PolicyDocument");
    const boundary = role("SbomBoundary", "PolicyDocument");
    for (const policy of [identity, boundary]) {
      for (const [owner, requestedRegion, allowed] of [
        [hubAcct, region, true],
        ["222233334444", region, false],
        [hubAcct, "us-west-1", false],
        ["", region, false],
      ] as const) {
        const result = iamEvaluate(
          { identity: [policy] },
          {
            principal: "arn:aws:iam::222233334444:role/Wardensec-Sbom-Export",
            action: "inspector2:CreateSbomExport",
            resource: "*",
            context: {
              "aws:RequestedRegion": requestedRegion,
              ...(owner ? { "inspector2:ExpectedBucketOwner": owner } : {}),
            },
          },
        );
        expect(result.verdict === "allow").toBe(allowed);
      }
    }
  });

  it.each([false, true])(
    "requires the bucket and key to admit the one configured report source (delegated=%s)",
    (delegated) => {
      const member = "222233334444";
      const source = delegated ? member : hubAcct;
      const map = {
        ...HUB_TEMPLATE_MAP,
        refs: { ...HUB_TEMPLATE_MAP.refs, SbomAdminAccount: delegated ? member : "" },
        conditions: { ...HUB_TEMPLATE_MAP.conditions, SbomInMember: delegated },
      };
      const policy = (id: string, path: string) => render(placeholderDoc(findPolicyDoc(docs, id, path), map));
      const bucketPolicy = policy("AdvisoriesBucketPolicy", "PolicyDocument");
      const keyPolicy = render(
        placeholderDoc(findPolicyDoc(foundationKeys, "SbomKey", "KeyPolicy"), {
          ...BASE_MAP,
          refs: { ...BASE_MAP.refs, SbomSourceAccount: source },
        }),
      );
      const authorizes = (
        resource: string,
        action: string,
        account: string,
        sourceRegion: string,
        document?: IamPolicy,
      ) =>
        iamEvaluate(
          { identity: [], ...(document ? { resource: document } : {}) },
          {
            principal: "inspector2.amazonaws.com",
            action,
            resource,
            context: {
              "aws:PrincipalServiceName": "inspector2.amazonaws.com",
              "aws:SecureTransport": "true",
              "aws:SourceAccount": account,
              "aws:SourceArn": `arn:aws:inspector2:${sourceRegion}:${account}:report/report-1`,
            },
          },
        ).verdict;
      for (const [resource, action, document] of [
        [`arn:aws:s3:::${bucket}/sbom/raw/r.json`, "s3:PutObject", bucketPolicy],
        [`arn:aws:kms:${region}:${hubAcct}:key/${INSTALL_VALUES.SBOM_KEY_ID}`, "kms:GenerateDataKey", keyPolicy],
      ] as const) {
        expect(authorizes(resource, action, source, region, document)).toBe("allow");
        expect(authorizes(resource, action, source, region)).not.toBe("allow");
        expect(authorizes(resource, action, delegated ? hubAcct : member, region, document)).not.toBe("allow");
        expect(authorizes(resource, action, source, "us-west-1", document)).not.toBe("allow");
      }
      const identity = policy("SbomRole", "Policies[0].PolicyDocument");
      expect(
        iamEvaluate(
          { identity: [identity] },
          {
            principal: `arn:aws:iam::${hubAcct}:role/Wardensec-Sbom-Export`,
            action: "inspector2:CreateSbomExport",
            resource: "*",
            context: { "aws:RequestedRegion": region, "inspector2:ExpectedBucketOwner": hubAcct },
          },
        ).verdict === "allow",
      ).toBe(!delegated);
    },
  );

  it("lets the scanner decrypt the export's objects through S3, and nothing else, through every layer", () => {
    const key = render(placeholderDoc(findPolicyDoc(foundationKeys, "SbomKey", "KeyPolicy"), BASE_MAP));
    const readPolicy = render(
      placeholderDoc(findPolicyDoc(foundationPolicies, "SbomReadPolicy", "PolicyDocument"), BASE_MAP),
    );
    const role = resources.HubRole as CfnObject;
    const attachments = (role.Properties as CfnObject).ManagedPolicyArns;
    expect(attachments).toContainEqual({
      "Fn::If": [
        "SbomOn",
        { "Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:policy/Wardensec-Sbom-Read" },
        { Ref: "AWS::NoValue" },
      ],
    });
    const managed = [doc("ReadExtras"), doc("DenySecrets"), doc("DenyDataPlane"), readPolicy];
    const scp = render(loadOrgJson("scp"));
    const rcp = render(loadOrgJson("rcp"));
    const rcpFull: IamPolicy = {
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", Principal: "*", Action: "*", Resource: "*" }],
    };
    const g = (
      doc("DenySecrets").Statement as unknown as {
        Sid?: string;
        Condition?: Record<string, Record<string, unknown>>;
      }[]
    ).find((s) => s.Sid === "GDenyOffEstateUse");
    const vpce = g?.Condition?.StringNotEqualsIfExists?.["aws:SourceVpce"];
    const decrypt = (context: string) =>
      iamEvaluate(
        { identity: managed, boundary: doc("Boundary"), resource: key, scps: [[full, scp]], rcps: [[rcpFull, rcp]] },
        {
          principal: `arn:aws:iam::${hubAcct}:role/Wardensec-Hub-ReadOnly`,
          action: "kms:Decrypt",
          resource: `arn:aws:kms:${region}:${hubAcct}:key/${INSTALL_VALUES.SBOM_KEY_ID as string}`,
          context: {
            "aws:SourceVpce": (Array.isArray(vpce) ? vpce[0] : vpce) as string,
            "aws:ViaAWSService": "true",
            "kms:ViaService": `s3.${region}.amazonaws.com`,
            "kms:EncryptionContext:aws:s3:arn": context,
          },
        },
      ).verdict;
    expect(decrypt(`arn:aws:s3:::${bucket}/sbom/raw/report/image.json`)).toBe("allow");
    expect(decrypt(`arn:aws:s3:::${bucket}/head`)).not.toBe("allow");
    expect(decrypt("arn:aws:s3:::customer-data/secrets.json")).not.toBe("allow");
    // Any other key stays refused to the read role, whatever its policy says.
    const other = iamEvaluate(
      { identity: [full, ...managed], boundary: doc("Boundary") },
      {
        principal: `arn:aws:iam::${hubAcct}:role/Wardensec-Hub-ReadOnly`,
        action: "kms:Decrypt",
        resource: `arn:aws:kms:${region}:${hubAcct}:key/other`,
        context: { "aws:SourceVpce": (Array.isArray(vpce) ? vpce[0] : vpce) as string, "aws:ViaAWSService": "false" },
      },
    ).verdict;
    expect(other).toBe("explicit deny");
  });
});

// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html#Conditions_Date
describe("the organization evaluator's DateGreaterThan and DateLessThan on aws:CurrentTime", () => {
  const AT = "2026-10-29T12:00:00Z";
  const boxed = (operator: string, value: string | string[] = AT) => ({
    Version: "2012-10-17",
    Statement: [
      {
        Sid: "Boxed",
        Effect: "Deny",
        Action: "*",
        Resource: "*",
        Condition: { [operator]: { "aws:CurrentTime": value } },
      },
    ],
  });
  const ADMIN = "arn:aws:iam::111122223333:role/Admin";
  const at = (operator: string, now: string | undefined, value: string | string[] = AT) =>
    scpDeniedBy(boxed(operator, value), {
      principal: ADMIN,
      action: "cloudformation:ExecuteChangeSet",
      resource: "*",
      ...(now === undefined ? {} : { context: { "aws:CurrentTime": now } }),
    });

  it("DateGreaterThan binds after the time, and not at it or before it", () => {
    expect(at("DateGreaterThan", "2026-10-29T12:00:01Z")).toEqual(["Boxed"]);
    expect(at("DateGreaterThan", "2026-10-29T12:00:00.001Z")).toEqual(["Boxed"]);
    expect(at("DateGreaterThan", AT)).toEqual([]);
    expect(at("DateGreaterThan", "2026-10-29T11:59:59Z")).toEqual([]);
  });

  it("DateLessThan binds before the time, and not at it or after it", () => {
    expect(at("DateLessThan", "2026-10-29T11:59:59.999Z")).toEqual(["Boxed"]);
    expect(at("DateLessThan", AT)).toEqual([]);
    expect(at("DateLessThan", "2026-10-29T12:00:01Z")).toEqual([]);
  });

  it("compares instants: an offset and the minute form", () => {
    expect(at("DateGreaterThan", "2026-10-29T13:00:01+01:00")).toEqual(["Boxed"]);
    expect(at("DateGreaterThan", "2026-10-29T13:00:00+01:00")).toEqual([]);
    expect(at("DateLessThan", "2026-10-29T11:59Z", "2026-10-29T12:00Z")).toEqual(["Boxed"]);
    expect(at("DateLessThan", "2026-10-29T13:00:00Z", ["2026-10-29T11:00:00Z", "2026-10-29T14:00:00Z"])).toEqual([
      "Boxed",
    ]);
  });

  it("has no current time by default: an absent aws:CurrentTime fails both, and IfExists holds", () => {
    expect(at("DateGreaterThan", undefined, "1970-01-01T00:00:00Z")).toEqual([]);
    expect(at("DateLessThan", undefined, "9999-12-31T23:59:59Z")).toEqual([]);
    expect(at("DateGreaterThanIfExists", undefined)).toEqual(["Boxed"]);
    expect(at("DateGreaterThanIfExists", "2026-10-29T11:00:00Z")).toEqual([]);
  });

  it("refuses what it does not model rather than guessing", () => {
    for (const op of ["BinaryEquals", "DateEquals", "DateNotEquals", "DateLessThanEquals", "DateGreaterThanEquals"])
      expect(() => at(op, AT), op).toThrow(new RegExp(op));
    expect(() => at("ForAnyValue:DateLessThan", AT)).toThrow(/ForAnyValue:DateLessThan/);
    for (const value of [
      "2026-10-29",
      "1798545600",
      "2026-10-29T12:00:00",
      "2026-02-29T00:00:00Z",
      // biome-ignore lint/suspicious/noTemplateCurlyInString: an IAM policy variable, not JavaScript
      "${aws:TokenIssueTime}",
    ]) {
      // A malformed policy value is refused whether or not the request gives a time.
      expect(() => at("DateLessThan", AT, value), value).toThrow(/DateLessThan/);
      expect(() => at("DateLessThan", undefined, value), value).toThrow(/DateLessThan/);
    }
    expect(() => at("DateLessThan", "1798545600")).toThrow(/aws:CurrentTime/);
    expect(() =>
      scpDeniedBy(boxed("DateLessThan"), {
        principal: ADMIN,
        action: "a:b",
        resource: "*",
        context: { "aws:CurrentTime": [AT] },
      }),
    ).toThrow(/single-valued/);
  });
});

it("sizes the longest signed fixed-geography and global model lanes and their shared endpoint", () => {
  const docs = sizedModelLaneDocs();
  expect(docs.map(({ logicalId, size }) => [logicalId, size])).toEqual([
    ["fixed", 2046],
    ["aws-global", 2047],
    ["SignedModelEndpoint", expect.any(Number)],
  ]);
  expect(sizeIssues(docs)).toEqual([]);
});
