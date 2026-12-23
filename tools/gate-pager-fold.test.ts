import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { type CfnValue, extractPolicyDocuments, findPolicyDoc, iamSize } from "./cfn.js";
import { longestMap } from "./param-longest.js";
import {
  conditionCombinations,
  documentConditions,
  INSTALL_VALUES,
  loadTemplate,
  placeholderDoc,
  TEMPLATES,
} from "./policy-docs.js";
import { renderJson } from "./render-placeholders.js";

interface Grant {
  Effect: string;
  Action: string | string[];
  Resource: string | string[];
}
const list = (v: string | string[]) => (typeof v === "string" ? [v] : v);
const pairs = (s: Grant) => list(s.Action).flatMap((a) => list(s.Resource).map((r) => `${a} ${r}`));
function serviceMatch(pair: string): boolean {
  const match = /^([a-z0-9-]+):[A-Za-z0-9]+ arn:aws:([a-z0-9-]+):/.exec(pair);
  if (!match) throw new Error("Cannot prove resource-service applicability for " + pair);
  return match[1] === match[2];
}

const table = JSON.parse(
  readFileSync(new URL("./__fixtures__/gate-reader-reviewed-adjustments.json", import.meta.url), "utf8"),
) as {
  name: string;
  classification?: string;
  before: CfnValue | CfnValue[];
}[];
const move = table.find((a) => a.name === "Fold the exact pager topic into the disjoint service selectors");
if (!move || move.classification !== "MOVES" || !Array.isArray(move.before) || move.before.length !== 2)
  throw new Error("Missing reviewed pager fold");
const originals = move.before;
const owner = TEMPLATES.find((t) => t.name === "boundaries");
if (!owner) throw new Error("Missing administrator boundary");
const template = loadTemplate(owner);
const boundary = findPolicyDoc(extractPolicyDocuments(template), "GateBoundary");

const FUSE_ACTIONS = ["iam:GetPolicy", "iam:GetPolicyVersion"] as const;
const FUSE_POLICY_RESOURCE = "arn:aws:iam::*:policy/Wardensec-Deploy-*";
const DEPLOY_ROLE_ANY_ACCOUNT = "arn:aws:iam::*:role/Wardensec-Deploy";

describe.each(["eks", "ecs"])("pager fold on %s", (hosting) => {
  it("preserves the allowed pairs after the Deploy pass removal at maximum pool ID length", () => {
    let largest = 0;
    const conditions = documentConditions(boundary);
    for (const base of [owner.map, longestMap(owner.map, template)]) {
      for (const map of conditionCombinations(base, conditions)) {
        if (
          map.conditions.SerialDeploy ||
          map.conditions.IsEcs !== (hosting === "ecs") ||
          (conditions.includes("IsEks") && map.conditions.IsEks !== (hosting === "eks"))
        )
          continue;
        const render = <T>(v: CfnValue) =>
          renderJson<T>(placeholderDoc(v, { ...map, refs: { ...map.refs, DeployRoleSuffix: "" } }), INSTALL_VALUES, {
            strict: true,
          });
        const [originalNamed, originalPager] = originals.map((s) => render<Grant>(s));
        if (!originalNamed || !originalPager) throw new Error("Missing original statement");
        // The separately attested reader retains this list action on the original topic.
        expect(originalPager.Action).toEqual(["sns:Subscribe", "sns:ListSubscriptionsByTopic", "sns:Publish"]);
        const pager = { ...originalPager, Action: ["sns:Subscribe", "sns:Publish"] };
        expect(list(originalNamed.Action)).toContain("iam:PassRole");
        const named = {
          ...originalNamed,
          Action: list(originalNamed.Action).filter((action) => action !== "iam:PassRole"),
          Resource: list(originalNamed.Resource).map((r) =>
            r.endsWith(":role/Wardensec-Deploy") ? DEPLOY_ROLE_ANY_ACCOUNT : r,
          ),
        };
        const doc = render<{ Version: string; Statement: Grant[] }>(boundary);
        const merged = doc.Statement.find((s) => list(s.Action).includes("secretsmanager:PutSecretValue"));
        if (!merged) throw new Error("Missing merged grant");
        for (const s of [named, pager, merged]) {
          expect(Object.keys(s).sort()).toEqual(["Action", "Effect", "Resource"]);
          expect(s.Effect).toBe("Allow");
        }
        expect(new Set(list(merged.Action))).toEqual(
          new Set([...list(named.Action), ...list(pager.Action), ...FUSE_ACTIONS]),
        );
        expect(new Set(list(merged.Resource))).toEqual(
          new Set([...list(named.Resource), ...list(pager.Resource), FUSE_POLICY_RESOURCE]),
        );
        const before = new Set([...pairs(named), ...pairs(pager)]),
          after = new Set(pairs(merged));
        const expectedIam = new Set(
          [...list(named.Action).filter((a) => a.startsWith("iam:")), ...FUSE_ACTIONS].flatMap((a) =>
            [DEPLOY_ROLE_ANY_ACCOUNT, FUSE_POLICY_RESOURCE].map((r) => `${a} ${r}`),
          ),
        );
        expect(new Set([...after].filter(serviceMatch))).toEqual(
          new Set([...[...before].filter(serviceMatch), ...expectedIam]),
        );
        const extra = [...after].filter((pair) => !before.has(pair) && !expectedIam.has(pair));
        expect(before.size).toBe(17);
        expect(after.size).toBe(45);
        expect(expectedIam.size).toBe(10);
        expect([...after].filter(serviceMatch)).toHaveLength(14);
        for (const pair of extra) expect(serviceMatch(pair), pair).toBe(false);
        expect(doc.Statement.some((s) => s.Effect === "Allow" && list(s.Action).includes("iam:PassRole"))).toBe(false);
        const poolGrant = doc.Statement.find((s) => list(s.Action).includes("cognito-idp:UpdateUserPool"));
        const pool = poolGrant && list(poolGrant.Resource).find((r) => r.includes(":userpool/"));
        expect(pool?.split(":userpool/")[1]).toHaveLength(55);
        largest = Math.max(largest, iamSize(doc));
      }
    }
    expect(largest).toBeGreaterThan(0);
    expect(largest).toBeLessThanOrEqual(6144);
  });
});
