import { describe, expect, it } from "vitest";
import { type CfnValue, extractPolicyDocuments, findPolicyDoc, iamSize, orgSizeBytes } from "./cfn.js";
import { longestAccepted, longestMap, type ParameterSpec, unboundedReads } from "./param-longest.js";
import {
  atLongest,
  CAPS,
  GATE_PARTITIONS,
  HUB_TEMPLATE_MAP,
  INSTALL_VALUES,
  loadOrgJson,
  loadTemplate,
  ORG_TEMPLATE_FILE,
  ORG_TEMPLATE_MAP,
  placeholderDoc,
  sizedOrgDocs,
  sizedTemplateDocs,
  TEMPLATES,
  type Template,
} from "./policy-docs.js";
import { SIZED_AS_REPRESENTED } from "./policy-maps.js";
import { renderJson } from "./render-placeholders.js";

const ORG: Template = { name: "org", file: ORG_TEMPLATE_FILE, map: ORG_TEMPLATE_MAP };
const params = (t: Template) => (loadTemplate(t).Parameters ?? {}) as Record<string, ParameterSpec>;
const hub = TEMPLATES.find((t) => t.name === "hub") as Template;

describe("the longest value a parameter accepts", () => {
  it("reads it from the pattern: classes, bounds, optional groups and alternatives", () => {
    expect(longestAccepted({ AllowedPattern: "^Wardensec-[\\w+=,.@-]{1,53}$" })).toHaveLength(63);
    expect(longestAccepted({ AllowedPattern: "^(|[a-z0-9][a-z0-9.-]{1,61}[a-z0-9])$" })).toHaveLength(63);
    expect(longestAccepted({ AllowedPattern: "^$|^[A-Za-z0-9+=,.@_-]{1,32}$" })).toHaveLength(32);
    expect(longestAccepted({ AllowedPattern: "^(0[1-9]|[1-9][0-9])$" })).toHaveLength(2);
    expect(longestAccepted({ AllowedPattern: '^(|[^@\\s",]{1,64}@[a-z0-9.-]{1,3})$' })).toBe(`${"a".repeat(64)}@aaa`);
    expect(longestAccepted({ AllowedPattern: "^[a-z]{2}(-[a-z]+)+-[0-9]$" })).toBeNull();
    expect(longestAccepted({ Type: "String" })).toBeNull();
    expect(longestAccepted({ MaxLength: 5 })).toBe("aaaaa");
    expect(longestAccepted({ AllowedValues: ["yes", "no"] })).toBe("yes");
    expect(longestAccepted({ AllowedValues: ["", "V2", "X"] })).toBe("V2");
    expect(longestAccepted({ AllowedValues: [] })).toBeUndefined();
    expect(longestAccepted({ AllowedValues: ["yes", 1] })).toBeUndefined();
    // The partition is the gate's to measure, in each partition the product installs into.
    expect(longestAccepted({ AllowedPattern: "^arn:aws(-[a-z]+)*:iam::[0-9]{12}:role/Wardensec-Deploy$" })).toBe(
      "arn:<P>:iam::000000000000:role/Wardensec-Deploy",
    );
    expect(() => longestAccepted({ AllowedPattern: "^(?=a)b$" })).toThrow(/group other than/);
  });

  it("is a value every sized template's parameter accepts, in every partition the gate measures", () => {
    let checked = 0;
    for (const t of [...TEMPLATES, ORG]) {
      for (const [name, p] of Object.entries(params(t))) {
        const w = longestAccepted(p);
        if (typeof w !== "string" || p.AllowedPattern === undefined) continue;
        for (const partition of GATE_PARTITIONS) {
          const value = w.replaceAll("<P>", partition);
          expect(new RegExp(String(p.AllowedPattern)).test(value), `${t.name}.${name} ${value}`).toBe(true);
        }
        checked++;
      }
    }
    expect(checked).toBeGreaterThan(80);
  });

  it("bounds every parameter a sized document reads, or says why its represented value is its longest", () => {
    const unbounded = new Set<string>();
    for (const t of TEMPLATES) {
      const template = loadTemplate(t);
      for (const d of extractPolicyDocuments(template))
        for (const u of unboundedReads(t.name, template, d)) unbounded.add(u);
    }
    expect([...unbounded].sort()).toEqual(Object.keys(SIZED_AS_REPRESENTED).sort());
  });

  it("uses only the signed capacity for the document's own network slot", () => {
    const template = {
      Parameters: {
        ApprovedEksNetwork1: { Type: "CommaDelimitedList" },
        ApprovedEksNetwork2: { Type: "CommaDelimitedList" },
      },
      Resources: { DeployPolicy1: { Metadata: { ApprovedNetworkCapacity: 123 } } },
    };
    const approval = { logicalId: "DeployPolicy1", doc: { Ref: "ApprovedEksNetwork1" } };
    expect(unboundedReads("base-deploy", template, approval)).toEqual([]);
    expect(unboundedReads("base-deploy", template, { ...approval, doc: { Ref: "ApprovedEksNetwork2" } })).toEqual([
      "base-deploy.ApprovedEksNetwork2",
    ]);
    expect(unboundedReads("base-deploy", { ...template, Resources: {} }, approval)).toEqual([
      "base-deploy.ApprovedEksNetwork1",
    ]);
  });
});

describe("the size gate at the longest values", () => {
  it("sizes the actual V2 artifact pins in a longest commercial Region with room to spare", () => {
    const applier = TEMPLATES.find((t) => t.name === "applier");
    if (!applier) throw new Error("missing applier");
    const template = loadTemplate(applier);
    const pins = findPolicyDoc(extractPolicyDocuments(template), "ApplierArtifactPins");
    const v2 = { ...applier.map, refs: { ...applier.map.refs, DeployRoleSuffix: "V2" } };
    const size = iamSize(
      renderJson(placeholderDoc(pins, v2), { ...INSTALL_VALUES, REGION: "ap-northeast-1" }, { strict: true }),
    );
    expect(size).toBeLessThanOrEqual(CAPS.managedPolicy - 100);
    expect(sizedTemplateDocs().find((d) => d.logicalId === "ApplierArtifactPins")?.size).toBe(size);
  });

  it("sizes the auditor with the fullest list of exact IAM user ARNs alongside its Identity Center trust", () => {
    const signIn = TEMPLATES.find((t) => t.name === "base-sign-in");
    if (signIn === undefined) throw new Error("missing sign-in template");
    const template = loadTemplate(signIn);
    const spec = params(signIn).AuditorIamUser;
    const long = longestMap(signIn.map, template);
    const users = long.refs.AuditorIamUser;
    expect(users).toHaveLength(spec?.MaxLength as number);
    expect(String(users).split(",")).toHaveLength(16);
    expect(new RegExp(String(spec?.AllowedPattern)).test(String(users))).toBe(true);
    const doc = findPolicyDoc(extractPolicyDocuments(template), "AuditorRole", "AssumeRolePolicyDocument");
    const both = {
      ...long,
      conditions: { ...long.conditions, HasOperatorSets: true, OperatorSetsNamed: true, UseAuditorIamUser: true },
    };
    const size = iamSize(renderJson(placeholderDoc(doc, both), INSTALL_VALUES, { strict: true }));
    const sized = sizedTemplateDocs().find(
      (d) => d.template === "base-sign-in" && d.logicalId === "AuditorRole" && d.path === "AssumeRolePolicyDocument",
    );
    expect(sized?.size).toBeGreaterThanOrEqual(size);
    expect(size).toBeLessThanOrEqual(CAPS.trustPolicy);
  });
  it("sizes approved log groups and the public zone independently of the handler simulation inputs", () => {
    for (const t of TEMPLATES.filter(
      (candidate) => candidate.name === "base-deploy" || candidate.name === "base-deploy-ecs",
    )) {
      const maximum = longestMap(t.map, loadTemplate(t)).refs;
      expect(t.map.refs.ApprovedTrailLogGroupArn).toMatch(/:log-group:\/trail\/approved:\*$/);
      expect(maximum.ApprovedTrailLogGroupArn).toMatch(/:log-group:[a-z]{58}:\*$/);
      expect(t.map.refs.ApprovedEksAuditLogGroupArn).toMatch(/\/reference-cluster\/cluster:\*$/);
      expect(maximum.ApprovedEksAuditLogGroupArn).toMatch(/\/aws\/eks\/[a-z]{100}\/cluster:\*$/);
      expect(t.map.refs.ApprovedPublicZoneId).toBe("Z0123456789ABCDEFGHIJ");
      expect(maximum.ApprovedPublicZoneId).toMatch(/^Z[A-Z0-9]{31}$/);
    }
  });

  it("renders the hub boundary with each name it reads at the longest the hub accepts, and that fits", () => {
    const template = loadTemplate(hub);
    const long = longestMap(HUB_TEMPLATE_MAP, template);
    expect(long.refs.TrailLogGroupName).toHaveLength(58);
    expect(long.refs.SpokeRoleName).toHaveLength(24);
    expect(long.refs.FlowLogBucket).toHaveLength(63);
    const on = { ...long, conditions: { ...long.conditions, HasFlowLogBucket: true } };
    const foundation = TEMPLATES.find((t) => t.name === "boundaries");
    if (!foundation) throw new Error("missing administrator boundaries");
    const doc = findPolicyDoc(extractPolicyDocuments(loadTemplate(foundation)), "Boundary") as CfnValue;
    const size = iamSize(renderJson(placeholderDoc(doc, on), INSTALL_VALUES, { strict: true }));
    const sized = sizedTemplateDocs().find((d) => d.template === "boundaries" && d.logicalId === "Boundary");
    expect(sized?.size).toBeGreaterThanOrEqual(size);
    expect(size).toBeLessThanOrEqual(CAPS.managedPolicy);
  });

  it("refuses at launch the names that would not fit, the review's among them", () => {
    const hubParams = params(hub);
    const trail = new RegExp(String(hubParams.TrailLogGroupName?.AllowedPattern));
    const spoke = new RegExp(String(hubParams.SpokeRoleName?.AllowedPattern));
    const flow = new RegExp(String(hubParams.FlowLogBucket?.AllowedPattern));
    expect(trail.test("a".repeat(58))).toBe(true);
    expect(trail.test("a".repeat(59))).toBe(false);
    expect(trail.test("aws-cloudtrail-logs-000000000000-0a1b2c3d")).toBe(true);
    expect(trail.test("aws-controltower/CloudTrailLogs")).toBe(true);
    expect(spoke.test("Wardensec-Spoke-ReadOnly")).toBe(true);
    expect(spoke.test("Wardensec-Spoke-ReadOnly-Organisation-1")).toBe(false);
    // S3's own maximum stays accepted: a customer's existing flow-log bucket cannot be renamed.
    expect(flow.test("a".repeat(63))).toBe(true);
    const member = TEMPLATES.find((t) => t.name === "member") as Template;
    expect(new RegExp(String(params(member).TrailLogGroupName?.AllowedPattern)).test("a".repeat(59))).toBe(false);
  });

  it("sizes the organization documents with the organization stack's names at their longest", () => {
    const long = atLongest(INSTALL_VALUES);
    expect(long.spoke_role_name).toHaveLength(24);
    expect(long.FLOWLOG_BUCKET).toHaveLength(63);
    expect(long.CLUSTER).toHaveLength(100);
    const atMax = orgSizeBytes(renderJson(loadOrgJson("scp"), long, { strict: true }));
    expect(atMax).toBeGreaterThan(orgSizeBytes(renderJson(loadOrgJson("scp"), INSTALL_VALUES, { strict: true })));
    const guard = sizedOrgDocs().find((d) => d.logicalId === "scp");
    expect(guard?.size).toBeGreaterThanOrEqual(atMax);
    expect(guard?.size).toBeLessThanOrEqual(guard?.cap ?? 0);
  });
});
