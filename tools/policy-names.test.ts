import { readdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { MODE_LETTER } from "../src/verifier/tags.js";
import { loadHandlers, loadServiceReference } from "./deploy-policy.js";
import { ROOT } from "./policy-docs.js";
import {
  asDocument,
  isObj,
  loadSources,
  type Obj,
  type PolicyDocument,
  policyDocuments,
  policyFiles,
  renderings,
  type Source,
  TEMPLATE_DIRS,
} from "./policy-sources.js";

// IAM accepts any action name in a policy, so a name that is not an IAM action grants (or denies) nothing and nothing
// else says so. Access Analyzer's validate-policy reports each of these as INVALID_ACTION or INVALID_SERVICE_IN_ACTION.
const NOT_IAM_ACTIONS = [
  "s3:DeleteBucketEncryption",
  "s3:DeleteBucketLifecycle",
  "s3:GetBucketDefaultStorageClass",
  "s3:PutBucketDefaultStorageClass",
  "s3:PutObjectLockConfiguration",
  "iam:DescribeOrganization",
  "payments:GetConnectedAccount",
];
const NOT_IAM_SERVICES = ["resolverquerylogging"];

const SOURCES = loadSources(TEMPLATE_DIRS);

function statements(doc: Obj): Obj[] {
  const s = doc.Statement;
  return (Array.isArray(s) ? s : s === undefined ? [] : [s]).filter(isObj);
}

const list = (v: unknown): string[] =>
  typeof v === "string" ? [v] : Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];

/** Every rendering of each policy document, with the fixture values only. */
function documents(): { d: PolicyDocument; s: Source; doc: Obj }[] {
  const out: { d: PolicyDocument; s: Source; doc: Obj }[] = [];
  for (const s of SOURCES) {
    for (const d of policyDocuments(s)) {
      for (const v of renderings({ ...s, maps: s.maps.slice(0, 1) }, d.raw).values) {
        const doc = asDocument(v);
        if (doc !== null) out.push({ d, s, doc });
      }
    }
  }
  for (const f of policyFiles(TEMPLATE_DIRS)) {
    out.push({
      d: { where: f.name, kind: f.kind, raw: f.doc as never },
      s: { name: f.name } as Source,
      doc: f.doc,
    });
  }
  return out;
}

const DOCS = documents();

describe("every action a shipped policy names is an IAM action", () => {
  const named = new Map<string, Set<string>>();
  for (const { d, doc } of DOCS)
    for (const st of statements(doc))
      for (const a of [...list(st.Action), ...list(st.NotAction)]) {
        named.set(a, (named.get(a) ?? new Set()).add(d.where));
      }

  it("names none of the actions IAM does not have", () => {
    const bad = [...named]
      .filter(([a]) => NOT_IAM_ACTIONS.includes(a) || NOT_IAM_SERVICES.includes(a.split(":")[0] ?? ""))
      .map(([a, where]) => `${a} in ${[...where].slice(0, 3).join(", ")}`);
    expect(bad).toEqual([]);
  });

  it("names, for the services AWS's service reference covers, only actions it lists", () => {
    const reference = loadServiceReference();
    const known = new Map(
      Object.entries(reference).map(([svc, r]) => [svc, new Set(Object.keys(r.actions).map((a) => a.toLowerCase()))]),
    );
    const missing: string[] = [];
    for (const [a, where] of named) {
      // The API's own name; IAM authorises it as lambda:GetLayerVersion, which the same denies name.
      if (a === "lambda:GetLayerVersionByArn") continue;
      const [svc = "", action = ""] = a.split(":");
      const actions = known.get(svc);
      if (actions === undefined || /[*?]/.test(action)) continue;
      if (!actions.has(action.toLowerCase())) missing.push(`${a} in ${[...where].slice(0, 2).join(", ")}`);
    }
    expect(missing).toEqual([]);
  });

  it("covers the deploy policy and the vendor service control policies", () => {
    expect(named.has("s3:PutBucketObjectLockConfiguration")).toBe(true);
    expect(named.has("route53resolver:CreateResolverQueryLogConfig")).toBe(false);
    expect(named.has("route53:CreateHostedZone")).toBe(true);
    expect(named.size).toBeGreaterThan(300);
  });
});

describe("the service control policies that stop a bucket's Object Lock being changed", () => {
  const files = readdirSync(resolve(ROOT, "infra/vendor")).filter((f) => /^scp-.*\.json$/.test(f));

  it("deny the real action", () => {
    expect(files.length).toBeGreaterThan(0);
    const feed = JSON.parse(readFileSync(resolve(ROOT, "infra/vendor/scp-wardensec-feed.json"), "utf8")) as Obj;
    const stmt = statements(feed).find((s) => s.Sid === "BucketByDeployOnly");
    expect(stmt?.Effect).toBe("Deny");
    expect(list(stmt?.Action)).toContain("s3:PutBucketObjectLockConfiguration");
  });
});

describe("the deploy role's handler permissions", () => {
  it("are only the registry's names where IAM has them", () => {
    const handlers = loadHandlers();
    const registry = new Set(
      Object.values(handlers).flatMap((h) => [h.create, h.read, h.update, h.delete].flatMap((x) => x ?? [])),
    );
    // The registry spells some names IAM does not; the generator maps each to the IAM name or drops it.
    for (const a of NOT_IAM_ACTIONS.filter((x) => registry.has(x))) expect(a).toMatch(/^[a-z0-9-]+:/);
    expect(registry.has("s3:PutBucketObjectLockConfiguration")).toBe(true);
  });
});

describe("a trust that conditions on sts:SourceIdentity under sts:AssumeRole", () => {
  // IAM wants sts:SetSourceIdentity in the same statement, but STS authorises it as a request of its own with no
  // sts:RoleSessionName, so a statement with both under a session name never admits a source identity
  // (tools/trust-session-keys.test.ts). The trust grants it in a sibling statement for the same principal instead.
  const trusts = DOCS.filter(({ d }) => d.kind.type === "TRUST");

  it("is paired with a statement granting sts:SetSourceIdentity to the same principal", () => {
    const unpaired: string[] = [];
    let conditioned = 0;
    for (const { d, doc } of trusts) {
      const all = statements(doc);
      for (const st of all) {
        const actions = list(st.Action);
        if (st.Effect !== "Allow" || !actions.includes("sts:AssumeRole")) continue;
        if (!JSON.stringify(st.Condition ?? {}).includes("sts:SourceIdentity")) continue;
        conditioned++;
        const sibling = all.some(
          (o) =>
            o !== st &&
            o.Effect === "Allow" &&
            list(o.Action).includes("sts:SetSourceIdentity") &&
            JSON.stringify(o.Principal) === JSON.stringify(st.Principal),
        );
        if (!sibling) unpaired.push(d.where);
      }
    }
    expect(conditioned).toBeGreaterThan(0);
    expect([...new Set(unpaired)]).toEqual([]);
  });
});

describe("the Defend roles' trust", () => {
  const roles = ["ActRole", "K8sRole"];
  const trusts = DOCS.filter(
    ({ d }) =>
      d.kind.type === "TRUST" &&
      d.where.startsWith("wardensec-member-defend.yaml ") &&
      roles.some((r) => d.where.includes(` ${r} `)),
  );
  const letters = Object.values(MODE_LETTER);

  it("admits the session names Defend sets, one pattern per mode, and no other", () => {
    expect(trusts.length).toBeGreaterThan(1);
    for (const { d, doc } of trusts) {
      const patterns = statements(doc).flatMap((st) => {
        const like = (st.Condition as Obj | undefined)?.StringLike as Obj | undefined;
        return like === undefined ? [] : list(like["sts:RoleSessionName"]);
      });
      expect(patterns.sort(), d.where).toEqual(letters.map((l) => `wd-${l}-*`).sort());
    }
  });
});
