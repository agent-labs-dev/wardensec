import { describe, expect, it } from "vitest";
import { HUB, order, RUN } from "../src/proof/__fixtures__/scope.js";
import { renderArena } from "../src/proof/arena.js";
import { PACK } from "../src/proof/cluster/__fixtures__/pack.js";
import { drillNames } from "../src/proof/drill/names.js";
import { callerTrust, decoyTrust } from "../src/proof/drill/render.js";
import { renderModule } from "../src/proof/module/template.js";
import { ecsFoundationResources } from "../src/runtime/ecs-workload-render.js";
import { arnVariableIssues, resourceEntries, variableFault } from "./arn-variables.js";
import {
  asDocument,
  isObj,
  loadSources,
  type Obj,
  policyDocuments,
  policyFiles,
  renderings,
  TEMPLATE_DIRS,
  unlistedPolicyProperties,
} from "./policy-sources.js";

// IAM refuses a Resource whose service field is a wildcard ("Resource vendor must be fully qualified and cannot contain
// regexes"); the evaluator globs, so no other test saw it. Account, Region and the resource part may be wild.
// A policy variable before the resource part: tools/arn-variables.ts.

// What a Ref the fixture cannot name renders to (aws-constraints STAND_IN), alone or before a "/".
const STAND_IN = "x";
const isStandIn = (v: string): boolean => v === STAND_IN || v.startsWith(`${STAND_IN}/`);

/** Why `arn` does not name its service in full, or null. */
function serviceFault(arn: string): string | null {
  if (arn === "*") return null;
  if (isStandIn(arn)) return null;
  const parts = arn.split(":");
  if (parts[0] !== "arn" || parts.length < 6)
    return `not an ARN with partition, service, Region, account and resource: ${arn}`;
  const [, partition = "", service = ""] = parts;
  if (!/^aws(-[a-z]+)*$/.test(partition))
    return `the partition field "${partition}" is not a literal partition: ${arn}`;
  if (!/^[a-z0-9][a-z0-9-]*$/.test(service))
    return `the service field "${service}" is not a literal service name: ${arn}`;
  return null;
}

const SOURCES = loadSources(TEMPLATE_DIRS);

const FILES = policyFiles(TEMPLATE_DIRS);

interface Sweep {
  faults: string[];
  bareTrustPrincipals: Set<string>;
  unread: string[];
  arns: Set<string>;
  documents: number;
  kinds: Set<string>;
}

function hasBarePrincipal(doc: Obj): boolean {
  return [doc.Statement].flat().some((s) => isObj(s) && s.Principal === "*");
}

function sweep(): Sweep {
  const out: Sweep = {
    faults: [],
    bareTrustPrincipals: new Set(),
    unread: [],
    arns: new Set(),
    documents: 0,
    kinds: new Set(),
  };
  const check = (where: string, doc: Obj): void => {
    out.documents++;
    for (const arn of resourceEntries(doc)) {
      out.arns.add(arn);
      const fault = serviceFault(arn);
      if (fault !== null) out.faults.push(`${where}: ${fault}`);
    }
  };
  for (const s of SOURCES) {
    for (const d of policyDocuments(s)) {
      const r = renderings(s, d.raw);
      if (r.unread !== null) out.unread.push(`${d.where}: ${r.unread}`);
      out.kinds.add(d.kind.type);
      for (const v of r.values) {
        const doc = asDocument(v);
        if (doc === null) continue;
        check(d.where, doc);
        if (d.kind.type === "TRUST" && hasBarePrincipal(doc)) {
          out.bareTrustPrincipals.add(d.where);
        }
      }
    }
  }
  for (const f of FILES) check(f.name, f.doc);
  out.faults = [...new Set(out.faults)];
  return out;
}

describe("serviceFault", () => {
  it("refuses a wildcard, empty or missing service field", () => {
    expect(serviceFault("arn:aws:*:ap-southeast-2:111122223333:*")).toMatch(/service field "\*"/);
    expect(serviceFault("arn:aws:s*:us-east-1:111122223333:key/*")).toMatch(/service field "s\*"/);
    expect(serviceFault("arn:aws:?3:::bucket")).toMatch(/service field/);
    expect(serviceFault("arn:aws::us-east-1:111122223333:key/*")).toMatch(/service field ""/);
    expect(serviceFault("arn:*:kms:us-east-1:111122223333:key/*")).toMatch(/partition field/);
    expect(serviceFault("arn:aws:kms")).toMatch(/not an ARN/);
    expect(serviceFault("kms:key/*")).toMatch(/not an ARN/);
  });

  it("allows what IAM allows", () => {
    for (const ok of [
      "*",
      "arn:aws:s3:::wardensec-*",
      "arn:aws:s3:::wardensec-*/*",
      "arn:aws-cn:kms:*:111122223333:key/*",
      "arn:aws:cloudformation:*:*:stack/wardensec-defend-cluster-*/*",
      "arn:aws:iam::*:role/wardensec-*",
      "arn:aws:logs:us-east-1:111122223333:log-group:/wardensec/*",
      "arn:aws:execute-api:us-east-1:111122223333:api/*",
      "arn:aws-us-gov:ecr-public::111122223333:repository/x",
    ]) {
      expect(serviceFault(ok), ok).toBeNull();
    }
  });
});

describe("variableFault", () => {
  it("refuses a policy variable before the resource part", () => {
    expect(variableFault("arn:aws:eks:${aws:PrincipalTag/wd-region}:111122223333:*")).toMatch(/Region field/);
    expect(variableFault("arn:aws:ec2:${aws:PrincipalTag/wd-region}::snapshot/x")).toMatch(/Region field/);
    expect(variableFault("arn:aws:iam::${aws:PrincipalAccount}:role/x")).toMatch(/account field/);
    expect(variableFault("arn:${aws:x}:s3:::b")).toMatch(/partition field/);
  });

  it("allows one in the resource part", () => {
    expect(variableFault("arn:aws:ec2:*:111122223333:instance/${aws:PrincipalTag/wd-target}")).toBeNull();
    expect(variableFault("arn:aws:eks:*:111122223333:access-entry/${aws:PrincipalTag/wd-cluster}/*")).toBeNull();
    expect(variableFault("*")).toBeNull();
  });
});

describe("the Defend member template", () => {
  it("renders every act policy with no policy variable outside an ARN's resource part", () => {
    const source = SOURCES.find((s) => s.name === "wardensec-member-defend.yaml");
    expect(source).toBeDefined();
    const seen: string[] = [];
    const bad: string[] = [];
    for (const d of policyDocuments(source as (typeof SOURCES)[number])) {
      for (const v of renderings(source as (typeof SOURCES)[number], d.raw).values) {
        const doc = asDocument(v);
        if (doc === null) continue;
        seen.push(d.where);
        for (const arn of resourceEntries(doc)) {
          const fault = variableFault(arn);
          if (fault !== null) bad.push(`${d.where}: ${fault}`);
        }
      }
    }
    for (const n of [1, 2, 3, 4]) expect(seen).toContain(`wardensec-member-defend.yaml ActActions${n} PolicyDocument`);
    expect(seen.some((w) => w.startsWith("wardensec-member-defend.yaml K8sRole Policies"))).toBe(true);
    expect([...new Set(bad)]).toEqual([]);
  });
});

describe("every Resource and NotResource ARN of every policy the repo ships", () => {
  const found = sweep();

  it("names its service in full", () => {
    expect(found.faults).toEqual([]);
  });

  it("puts a policy variable only in the resource part", () => {
    expect(arnVariableIssues()).toEqual([]);
  });

  it("renders every document", () => {
    expect(found.unread).toEqual([]);
  });

  it("uses no bare wildcard principals in role trust policies", () => {
    const member = SOURCES.find((s) => s.name === "wardensec-org.yaml#MemberStackSet");
    expect(member && policyDocuments(member).some((d) => d.kind.type === "TRUST")).toBe(true);
    expect([...found.bareTrustPrincipals]).toEqual([]);
  });

  it("checks the role trusts built in TypeScript", () => {
    const arena = renderArena({ ...order(3), bucketRegion: PACK.region, clusters: [PACK] });
    for (const resources of [arena.Resources, renderModule().Resources, ecsFoundationResources()]) {
      if (!isObj(resources)) throw new Error("missing generated resources");
      const roles = Object.entries(resources).filter(([, r]) => isObj(r) && r.Type === "AWS::IAM::Role");
      expect(roles.length).toBeGreaterThan(0);
      for (const [id, r] of roles) {
        if (!isObj(r) || !isObj(r.Properties)) throw new Error(id);
        const doc = asDocument(r.Properties.AssumeRolePolicyDocument);
        if (!doc) throw new Error(id);
        expect(hasBarePrincipal(doc), id).toBe(false);
      }
    }
    const n = drillNames(RUN, { account: HUB, region: PACK.region, partition: "aws" });
    for (const trust of [callerTrust(n, `arn:aws:iam::${HUB}:role/launcher`), decoyTrust(n)]) {
      const doc = asDocument(trust);
      if (!doc) throw new Error("missing drill trust");
      expect(hasBarePrincipal(doc)).toBe(false);
    }
    // The installer's direct CreateRole request is checked in full by src/install/embers.test.ts.
  });

  it("covers every kind of document, in both template directories", () => {
    expect([...found.kinds].sort()).toEqual([
      "IDENTITY_POLICY",
      "RESOURCE_CONTROL_POLICY",
      "RESOURCE_POLICY",
      "SERVICE_CONTROL_POLICY",
      "TRUST",
    ]);
    expect(SOURCES.some((s) => s.name.startsWith("wardensec-feed"))).toBe(true);
    expect(SOURCES.some((s) => s.name === "wardensec-gate.yaml")).toBe(true);
    expect(FILES.length).toBeGreaterThan(0);
    expect(found.documents).toBeGreaterThan(300);
    expect(found.arns.size).toBeGreaterThan(300);
  });

  it("lists every property that carries a policy document", () => {
    expect(SOURCES.flatMap(unlistedPolicyProperties)).toEqual([]);
  });
});
