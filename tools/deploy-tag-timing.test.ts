import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { fuseDocument } from "../src/install/deploy-window.js";
import { type CfnObject, type CfnValue, evaluateConditions, extractPolicyDocuments, parseTemplate } from "./cfn.js";
import { INSTALL_TAG } from "./deploy-pins.js";
import { deployResources, loadDeployTemplates, loadHandlers, ROOT, valuesAt } from "./deploy-policy.js";
import {
  CREATE_TAG_TIMING,
  checkSystemRequestTags,
  NOT_ACTION_STATEMENTS,
  SYSTEM_REQUEST_TAG_ACTIONS,
  systemRequestTagKeys,
  TAG_ONLY,
} from "./deploy-tag-timing.js";
import { BASE_MAP, INSTALL_VALUES, placeholderDoc, sizedTemplateDocs } from "./policy-docs.js";
import { evaluate, type Policy } from "./policy-eval.js";
import { renderJson } from "./render-placeholders.js";

// Each create grant asked with the request CloudFormation's handler really sends: no request tags where the tags come
// in a later call. The certificate is the case that stopped a live install: requested untagged, tagged after.

const ACCOUNT = "000000000000";
const INSTALL = String(INSTALL_VALUES.INSTALL_ID);
const OTHER = "zzzzzzzz";
const ROLE = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`;
const NOBODY: Policy = { Version: "2012-10-17", Statement: [] };
const HOSTINGS = ["eks", "ecs"] as const;
type Hosting = (typeof HOSTINGS)[number];
type Context = Record<string, string | readonly string[]>;

const docs = sizedTemplateDocs({ ...INSTALL_VALUES, REGION: "us-east-1" });
const base = parseTemplate(readFileSync(resolve(ROOT, "infra/cloudformation/wardensec-base.yaml"), "utf8"));
const boundaryResource = (base.Resources as Record<string, CfnObject>).DeployBoundary as CfnObject;
const rawBoundary = (boundaryResource.Properties as CfnObject).PolicyDocument as CfnValue;
const boundaryFor = (hosting: Hosting): Policy =>
  renderJson(
    placeholderDoc(rawBoundary, { ...BASE_MAP, conditions: { ...BASE_MAP.conditions, IsEks: hosting === "eks" } }),
    { ...INSTALL_VALUES, REGION: "us-east-1" },
    { strict: true },
  ) as Policy;
// During an open deploy window the opener raises DeployFusePolicy's deadline ahead of now; the template ships with a
// past deadline so an un-opened fuse denies every call.
const WINDOW_NOW_ISO = "2026-10-23T10:00:00Z";
const OPEN_FUSE = fuseDocument(Date.parse("2026-10-23T16:00:00Z") / 1000) as unknown as Policy;
const grantsFor = (hosting: Hosting, openFuse = true): Policy => ({
  Version: "2012-10-17",
  Statement: docs
    .filter((d) => d.template === (hosting === "ecs" ? "base-deploy-ecs" : "base-deploy"))
    .flatMap((d) => (openFuse && d.logicalId === "DeployFusePolicy" ? OPEN_FUSE : (d.doc as Policy)).Statement),
});

function allows(hosting: Hosting, action: string, resource: string, context: Context): boolean {
  const req = {
    principal: ROLE,
    action,
    resource,
    context: { "aws:RequestedRegion": "us-east-1", "aws:CurrentTime": WINDOW_NOW_ISO, ...context },
  };
  return (
    evaluate(NOBODY, grantsFor(hosting), req, ACCOUNT).verdict === "allow" &&
    evaluate(NOBODY, boundaryFor(hosting), req, ACCOUNT).verdict === "allow"
  );
}

const resourceTags = (tags: Record<string, string>): Context =>
  Object.fromEntries(Object.entries(tags).map(([k, v]) => [`aws:ResourceTag/${k}`, v]));

/**
 * Whether a statement needs tags in the request: a request tag compared without IfExists, or aws:TagKeys under any
 * operator a request with no tags fails (ForAllValues holds over no keys, and Null "true" asks for none).
 */
const requiresRequestTag = (condition: unknown): boolean =>
  Object.entries((condition ?? {}) as Record<string, Record<string, unknown>>).some(([op, keys]) =>
    Object.entries(keys).some(([k, v]) =>
      k.startsWith("aws:RequestTag/")
        ? !op.endsWith("IfExists")
        : k === "aws:TagKeys" &&
          !op.endsWith("IfExists") &&
          !op.startsWith("ForAllValues:") &&
          !(op === "Null" && [v].flat().includes("true")),
    ),
  );

/** A NotAction statement grants what it does not name, so no action list here could be checked against it. */
const unlistedNotAction = (statements: Policy["Statement"]): string[] =>
  [statements]
    .flat()
    .filter((s) => s.NotAction !== undefined && NOT_ACTION_STATEMENTS[s.Sid ?? ""] === undefined)
    .map((s) => s.Sid ?? "(no Sid)");

describe("create grants and when CloudFormation sends tags", () => {
  const handlers = loadHandlers();
  const creates = new Set(Object.values(handlers).flatMap((h) => h.create ?? []));

  it.each(HOSTINGS)(
    "%s: every create grant that requires a request tag is one whose handler sends tags in the create",
    (hosting) => {
      const unknown: string[] = [];
      const after: string[] = [];
      const notAction = unlistedNotAction(grantsFor(hosting).Statement);
      for (const s of grantsFor(hosting).Statement) {
        if (!requiresRequestTag(s.Condition)) continue;
        for (const a of [s.Action ?? []].flat() as string[]) {
          if (TAG_ONLY.has(a) || !creates.has(a)) continue;
          const timing = CREATE_TAG_TIMING[a];
          if (timing === undefined) unknown.push(`${s.Sid} ${a}`);
          else if (timing.when === "after") after.push(`${s.Sid} ${a}`);
        }
      }
      expect({ unknown, after, notAction }).toEqual({ unknown: [], after: [], notAction: [] });
    },
  );

  it("counts a TagKeys-only condition as needing tags, unless no tags satisfy it", () => {
    expect(requiresRequestTag({ "ForAnyValue:StringEquals": { "aws:TagKeys": ["wardensec:install"] } })).toBe(true);
    expect(requiresRequestTag({ Null: { "aws:TagKeys": "false" } })).toBe(true);
    expect(requiresRequestTag({ "ForAllValues:StringEquals": { "aws:TagKeys": ["product"] } })).toBe(false);
    expect(requiresRequestTag({ Null: { "aws:TagKeys": "true" } })).toBe(false);
    expect(requiresRequestTag({ StringEqualsIfExists: { "aws:RequestTag/wardensec:install": "x" } })).toBe(false);
  });

  it("fails a NotAction statement not listed by name with its reason", () => {
    for (const [sid, reason] of Object.entries(NOT_ACTION_STATEMENTS)) expect(reason.length, sid).toBeGreaterThan(10);
    const wide = { Sid: "Wide", Effect: "Allow", NotAction: "iam:*", Resource: "*" } as const;
    expect(unlistedNotAction([wide])).toEqual(["Wide"]);
  });

  it("names, for each create tagged after, the tag call that follows it", () => {
    for (const [a, t] of Object.entries(CREATE_TAG_TIMING)) {
      if (t.when === "after") expect(TAG_ONLY.has(t.tagCall ?? ""), a).toBe(true);
      expect(t.evidence.length, a).toBeGreaterThan(10);
    }
  });

  it.each(HOSTINGS)(
    "%s: no generated Deploy statement conditions on aws:RequestTag/aws:* except proven or pending live actions",
    (hosting) => {
      const checked = checkSystemRequestTags(grantsFor(hosting).Statement);
      expect({ disallowed: checked.disallowed, overlap: checked.overlap }).toEqual({ disallowed: [], overlap: [] });
      // EKS's create-time tag write names no stack tag, which EKS drops from aws:RequestTag.
      expect(checked.pending).toEqual([]);
      // The boundary caps every Deploy grant, so a condition there on aws:RequestTag/aws:* would refuse them all.
      const capped = [boundaryFor(hosting).Statement]
        .flat()
        .filter((s) => systemRequestTagKeys(s.Condition).length > 0)
        .map((s) => s.Sid ?? "(no Sid)");
      expect(capped).toEqual([]);
    },
  );

  it("admits aws:RequestTag/aws:* only for the actions live calls proved, each still used by a generated statement", () => {
    // Cloud Map's CreateService and Signer's PutSigningProfile are the two such calls recorded live. A further action
    // joins only with the file that records its live call cited here, never because a statement wants the key.
    expect(Object.keys(SYSTEM_REQUEST_TAG_ACTIONS).sort()).toEqual([
      "servicediscovery:CreateService",
      "signer:PutSigningProfile",
    ]);
    const used = new Set(
      HOSTINGS.flatMap((h) => grantsFor(h).Statement)
        .filter((s) => systemRequestTagKeys(s.Condition).length > 0)
        .flatMap((s) => [s.Action ?? []].flat() as string[]),
    );
    for (const [action, reason] of Object.entries(SYSTEM_REQUEST_TAG_ACTIONS)) {
      expect(used.has(action), action).toBe(true);
      expect(reason.length, action).toBeGreaterThan(10);
    }
  });

  it("refuses an aws:RequestTag/aws:* action in neither map, or a statement with no Action", () => {
    const cond = { StringLike: { "aws:RequestTag/aws:cloudformation:stack-name": "wardensec-*" } };
    expect(
      checkSystemRequestTags([
        { Sid: "UnprovenTag", Action: "eks:UntagResource", Condition: cond },
        { Sid: "MissingAction", Condition: cond },
      ]),
    ).toEqual({
      disallowed: [
        "UnprovenTag (eks:UntagResource): aws:RequestTag/aws:cloudformation:stack-name",
        "MissingAction (no Action): aws:RequestTag/aws:cloudformation:stack-name",
      ],
      overlap: [],
      pending: [],
    });
  });

  it("refuses an action listed in both SYSTEM_REQUEST_TAG_ACTIONS and PENDING_REQUEST_TAG_PROOFS", () => {
    const cond = { StringLike: { "aws:RequestTag/aws:cloudformation:stack-name": "wardensec-*" } };
    expect(
      checkSystemRequestTags(
        [{ Sid: "Pending", Action: "eks:TagResource", Condition: cond }],
        { ...SYSTEM_REQUEST_TAG_ACTIONS, "eks:TagResource": "recorded" },
        { "eks:TagResource": "pending" },
      ),
    ).toEqual({
      disallowed: [],
      overlap: ["eks:TagResource"],
      pending: ["eks:TagResource"],
    });
  });

  it("holds the EKS create-time tag write to the install tag alone, with no aws:RequestTag/aws:* key", () => {
    // EKS drops aws:-prefixed keys from aws:RequestTag, so a stack-name condition there refused every create.
    const created = grantsFor("eks").Statement.filter((s) => s.Sid === "IdEksCreated1");
    expect(created).toHaveLength(1);
    expect(created[0]?.Action).toEqual(["eks:TagResource"]);
    expect(systemRequestTagKeys(created[0]?.Condition)).toEqual([]);
    // The live request shape: aws:TagKeys lists CloudFormation's aws:* keys, aws:RequestTag carries none of them.
    const live = (install: string): Context => ({
      [`aws:RequestTag/${INSTALL_TAG}`]: install,
      "aws:TagKeys": [INSTALL_TAG, "aws:cloudformation:logical-id", "aws:cloudformation:stack-name"],
    });
    for (const path of [
      "nodegroup/reference-cluster/wardensec/0123",
      "addon/reference-cluster/eks-pod-identity-agent/0123",
      `access-entry/reference-cluster/role/${ACCOUNT}/Wardensec-Gate-Kube/0123`,
    ]) {
      const arn = `arn:aws:eks:us-east-1:${ACCOUNT}:${path}`;
      expect(allows("eks", "eks:TagResource", arn, live(INSTALL)), path).toBe(true);
      expect(allows("eks", "eks:TagResource", arn, live(OTHER)), path).toBe(false);
      expect(
        allows("eks", "eks:TagResource", arn, { ...resourceTags({ [INSTALL_TAG]: OTHER }), ...live(INSTALL) }),
      ).toBe(false);
    }
    expect(checkSystemRequestTags(grantsFor("eks").Statement, SYSTEM_REQUEST_TAG_ACTIONS, {})).toEqual({
      disallowed: [],
      overlap: [],
      pending: [],
    });
  });

  it("limits the node group handler's dependent tag write to the approved cluster and request tags", () => {
    const arn = `arn:aws:eks:us-east-1:${ACCOUNT}:cluster/${INSTALL_VALUES.CLUSTER}`;
    const tagKeys = [
      INSTALL_TAG,
      "wardensec:edge",
      "product",
      "aws:cloudformation:logical-id",
      "aws:cloudformation:stack-id",
      "aws:cloudformation:stack-name",
    ];
    const tags = {
      [`aws:RequestTag/${INSTALL_TAG}`]: INSTALL,
      "aws:RequestTag/wardensec:edge": "wardensec-edge",
      "aws:RequestTag/product": "wardensec",
    };
    const request = { ...tags, "aws:TagKeys": tagKeys };
    expect(allows("eks", "eks:TagResource", arn, request)).toBe(true);
    const owned = { [INSTALL_TAG]: INSTALL, product: "wardensec", "wardensec:edge": "wardensec-edge" };
    expect(allows("eks", "eks:TagResource", arn, { ...request, ...resourceTags(owned) })).toBe(true);
    for (const key of Object.keys(owned)) {
      expect(
        allows("eks", "eks:TagResource", arn, { ...request, ...resourceTags({ [key]: OTHER }) }),
        `existing ${key}`,
      ).toBe(false);
    }
    for (const key of ["product", "wardensec:edge"]) {
      const wrong = { ...request, [`aws:RequestTag/${key}`]: OTHER };
      expect(allows("eks", "eks:TagResource", arn, wrong), `wrong ${key}`).toBe(false);
      const missing: Context = { ...request };
      delete missing[`aws:RequestTag/${key}`];
      expect(allows("eks", "eks:TagResource", arn, missing), `missing ${key}`).toBe(false);
    }
    expect(allows("eks", "eks:TagResource", arn.replace(ACCOUNT, "111111111111"), request)).toBe(false);
    expect(allows("eks", "eks:TagResource", arn, { ...tags, "aws:TagKeys": tagKeys.slice(0, 3) })).toBe(true);
    expect(allows("eks", "eks:TagResource", arn.replace(/cluster\/.+$/, "cluster/other"), request)).toBe(false);
    expect(allows("eks", "eks:TagResource", arn.replace("us-east-1", "us-east-2"), request)).toBe(false);
    expect(allows("eks", "eks:TagResource", arn, { ...request, [`aws:RequestTag/${INSTALL_TAG}`]: OTHER })).toBe(false);
    expect(allows("eks", "eks:TagResource", arn, { ...request, "aws:TagKeys": [...tagKeys, "owner"] })).toBe(false);
    expect(allows("eks", "eks:TagResource", arn, tags)).toBe(false);
    expect(allows("eks", "eks:UntagResource", arn, { ...request, ...resourceTags({ [INSTALL_TAG]: INSTALL }) })).toBe(
      false,
    );
    expect(allows("ecs", "eks:TagResource", arn, request)).toBe(false);
  });

  it("omits the EKS cluster tag grant when the cluster name is empty", () => {
    const file = resolve(ROOT, "infra/cloudformation/wardensec-base-deploy.yaml");
    const template = parseTemplate(readFileSync(file, "utf8"));
    const map = { ...BASE_MAP, refs: { ...BASE_MAP.refs, InstallerClusterName: "" } };
    const conditions = evaluateConditions(template, map);
    const statements = extractPolicyDocuments(template).flatMap(
      ({ logicalId, doc }) =>
        (logicalId === "DeployFusePolicy"
          ? OPEN_FUSE
          : (renderJson(placeholderDoc(doc, { ...map, conditions }), INSTALL_VALUES, { strict: true }) as Policy)
        ).Statement,
    );
    expect(statements.some((s) => s.Sid === "TagApprovedNodegroupCluster")).toBe(false);
    const request = {
      [`aws:RequestTag/${INSTALL_TAG}`]: INSTALL,
      "aws:RequestTag/product": "wardensec",
      "aws:RequestTag/wardensec:edge": "wardensec-edge",
      "aws:TagKeys": [INSTALL_TAG, "product", "wardensec:edge"],
    };
    const req = {
      principal: ROLE,
      action: "eks:TagResource",
      resource: `arn:aws:eks:us-east-1:${ACCOUNT}:cluster/${INSTALL_VALUES.CLUSTER}`,
      context: { "aws:RequestedRegion": "us-east-1", "aws:CurrentTime": WINDOW_NOW_ISO, ...request },
    };
    expect(evaluate(NOBODY, boundaryFor("eks"), req, ACCOUNT).verdict).toBe("allow");
    expect(evaluate(NOBODY, { Version: "2012-10-17", Statement: statements }, req, ACCOUNT).verdict).toBe(
      "implicit deny",
    );
  });

  it("finds an aws:RequestTag/aws:* key under any operator and spelling", () => {
    expect(
      systemRequestTagKeys({ StringEquals: { "aws:RequestTag/aws:cloudformation:stack-name": "x" } }),
    ).toHaveLength(1);
    expect(systemRequestTagKeys({ StringLikeIfExists: { "AWS:RequestTag/aws:x": "*" } })).toHaveLength(1);
    expect(systemRequestTagKeys({ StringEquals: { "aws:RequestTag/wardensec:install": "x" } })).toEqual([]);
  });
});

describe("the console certificate, as CloudFormation creates, tags, reads and deletes it", () => {
  const ZONE = "example.com";
  const CERT = `arn:aws:acm:us-east-1:${ACCOUNT}:certificate/01234567-89ab-cdef-0123-456789abcdef`;
  const edge = loadDeployTemplates(ROOT, "ecs").get("wardensec-edge.yaml") as CfnObject;
  const cert = deployResources(new Map([["wardensec-edge.yaml", edge]])).find(
    (r) => r.type === "AWS::CertificateManager::Certificate",
  );
  const declared = Object.fromEntries(
    valuesAt(cert?.resource ?? {}, "Tags[]").map((t) => {
      const o = t as CfnObject;
      return [String(o.Key), typeof o.Value === "string" ? o.Value : INSTALL];
    }),
  );
  const tags = {
    ...declared,
    product: "wardensec",
    "aws:cloudformation:logical-id": cert?.logicalId ?? "",
    "aws:cloudformation:stack-id": `arn:aws:cloudformation:us-east-1:${ACCOUNT}:stack/wardensec-edge/0123`,
    "aws:cloudformation:stack-name": "wardensec-edge",
  };
  // Live ACM AddTagsToCertificate carries CloudFormation's aws:cloudformation:* tags in the request payload,
  // so aws:TagKeys lists all six keys while IAM evaluation omits aws:RequestTag/aws:*.
  const requestWithSystemKeys = (t: Record<string, string>): Context => ({
    ...Object.fromEntries(
      Object.entries(t)
        .filter(([k]) => !k.startsWith("aws:"))
        .map(([k, v]) => [`aws:RequestTag/${k}`, v]),
    ),
    "aws:TagKeys": Object.keys(t),
  });
  const request = (names: readonly string[], extra: Context = {}): Context => ({
    "acm:DomainNames": names,
    "acm:ValidationMethod": "DNS",
    "acm:KeyAlgorithm": "EC_secp384r1",
    ...extra,
  });
  const NAMES = [`console.${ZONE}`, `sign.${ZONE}`];

  it("declares the install tag on the certificate and requests it for the console and signing names", () => {
    expect(declared[INSTALL_TAG]).toBe(INSTALL);
    expect(CREATE_TAG_TIMING["acm:RequestCertificate"]?.when).toBe("after");
  });

  it.each(HOSTINGS)(
    "%s: allows ACM tagging on an untagged certificate with only user tags (no aws:cloudformation:stack-id) and refuses other installs",
    (hosting) => {
      const tag = (context: Context) => allows(hosting, "acm:AddTagsToCertificate", CERT, context);
      const userTagsOnly = requestWithSystemKeys({
        [INSTALL_TAG]: INSTALL,
        "wardensec:edge": "wardensec-edge",
      });
      const own = resourceTags({ [INSTALL_TAG]: INSTALL });
      const other = resourceTags({ [INSTALL_TAG]: OTHER });
      expect(tag(userTagsOnly)).toBe(true);
      expect(tag({ ...userTagsOnly, ...own })).toBe(true);
      expect(tag({ ...userTagsOnly, ...other })).toBe(false);
      expect(tag({ ...requestWithSystemKeys(tags), ...other })).toBe(false);
      expect(tag({ ...requestWithSystemKeys(tags), ...own })).toBe(true);
      expect(tag(requestWithSystemKeys(tags))).toBe(true);
      expect(tag(requestWithSystemKeys({ [INSTALL_TAG]: OTHER, "wardensec:edge": "wardensec-edge" }))).toBe(false);
      expect(tag(requestWithSystemKeys({ "wardensec:edge": "wardensec-edge" }))).toBe(false);
      expect(
        tag(requestWithSystemKeys({ [INSTALL_TAG]: INSTALL, "wardensec:edge": "wardensec-edge", owner: "someone" })),
      ).toBe(false);
      expect(tag({ ...userTagsOnly, "aws:RequestedRegion": "eu-west-1" })).toBe(false);
    },
  );

  it("limits optional Cloud Map tag values even alongside a valid install tag", () => {
    for (const [type, logical] of [
      ["namespace/ns-id", "ProxyNamespace"],
      ["service/srv-id", "ProxyDiscovery"],
    ] as const) {
      const arn = `arn:aws:servicediscovery:us-east-1:${ACCOUNT}:${type}`;
      const tag = (context: Context) => allows("ecs", "servicediscovery:TagResource", arn, context);
      const install = { [INSTALL_TAG]: INSTALL, product: "wardensec" };
      const keys = {
        ...install,
        "aws:cloudformation:stack-id": `arn:aws:cloudformation:us-east-1:${ACCOUNT}:stack/wardensec-ecs/0123`,
        "aws:cloudformation:logical-id": logical,
        "aws:cloudformation:stack-name": "wardensec-ecs",
      };
      expect(tag(requestWithSystemKeys(keys))).toBe(true);
      for (const key of ["product", "managed-by", "wardensec:edge"]) {
        expect(tag(requestWithSystemKeys({ ...keys, [key]: "other" })), key).toBe(false);
      }
      expect(tag(requestWithSystemKeys({ ...keys, [INSTALL_TAG]: OTHER }))).toBe(false);
      expect(tag(requestWithSystemKeys({ "managed-by": "cloudformation" }))).toBe(true);
    }
  });

  it.each(HOSTINGS)("%s: allows the untagged request, the tag call after it, the reads and the delete", (hosting) => {
    expect(allows(hosting, "acm:RequestCertificate", "*", request(NAMES))).toBe(true);
    expect(allows(hosting, "acm:RequestCertificate", "*", request(NAMES, { "acm:Export": "DISABLED" }))).toBe(true);
    expect(allows(hosting, "acm:AddTagsToCertificate", CERT, requestWithSystemKeys(tags))).toBe(true);
    const own = resourceTags({ [INSTALL_TAG]: INSTALL });
    for (const a of ["acm:DescribeCertificate", "acm:ListTagsForCertificate", "acm:DeleteCertificate"])
      expect(allows(hosting, a, CERT, own), a).toBe(true);
    // The delete handler reads the deleted certificate until ACM answers that it is gone; it has no tags by then.
    expect(allows(hosting, "acm:DescribeCertificate", CERT, {})).toBe(true);
  });

  it.each(HOSTINGS)(
    "%s: refuses other names, other validation, export, another Region and another install",
    (hosting) => {
      const refused: [string, Context][] = [
        ["a name of neither form", request([`www.${ZONE}`])],
        ["a second name of neither form", request([...NAMES, `login.${ZONE}`])],
        ["a wildcard name", request([`*.${ZONE}`])],
        ["no names at all", { "acm:ValidationMethod": "DNS" }],
        ["email validation", request(NAMES, { "acm:ValidationMethod": "EMAIL" })],
        ["http validation", request(NAMES, { "acm:ValidationMethod": "HTTP" })],
        ["an exportable certificate", request(NAMES, { "acm:Export": "ENABLED" })],
        ["another Region", request(NAMES, { "aws:RequestedRegion": "eu-west-1" })],
      ];
      for (const [what, context] of refused)
        expect(allows(hosting, "acm:RequestCertificate", "*", context), what).toBe(false);

      const theirs = resourceTags({ [INSTALL_TAG]: OTHER });
      const tagRefused: [string, Context][] = [
        ["another install's tag", requestWithSystemKeys({ ...tags, [INSTALL_TAG]: OTHER })],
        ["no install tag", requestWithSystemKeys({ "wardensec:edge": "wardensec-edge" })],
        ["a key outside the install's set", requestWithSystemKeys({ ...tags, owner: "someone" })],
        ["a certificate of another install", { ...theirs, ...requestWithSystemKeys(tags) }],
        ["another Region", { ...requestWithSystemKeys(tags), "aws:RequestedRegion": "eu-west-1" }],
      ];
      for (const [what, context] of tagRefused)
        expect(allows(hosting, "acm:AddTagsToCertificate", CERT, context), what).toBe(false);
      for (const a of ["acm:DeleteCertificate", "acm:UpdateCertificateOptions"]) {
        expect(allows(hosting, a, CERT, theirs), `${a} of another install`).toBe(false);
        expect(allows(hosting, a, CERT, {}), `${a} of an untagged certificate`).toBe(false);
      }
      expect(
        allows(hosting, "acm:RemoveTagsFromCertificate", CERT, {
          ...resourceTags({ [INSTALL_TAG]: INSTALL }),
          "aws:TagKeys": [INSTALL_TAG],
        }),
      ).toBe(false);
    },
  );
});
