import type { DeployHosting, GeneratedCondition, GeneratedStatement, Scope } from "./deploy-policy.js";

// Defend deploy policy subtraction and resource deduplication, separated from tools/deploy-policy.ts so each
// generator module stays below the file-size guard.

type PolicyResource = Exclude<GeneratedStatement["Resource"], "*">[number];

const byteOrder = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
const serviceOf = (action: string): string => action.split(":")[0] ?? "";

// Keep labels used by authorization proofs and reserve inline space for approved network ARNs.
export const shipSid = (statement: GeneratedStatement): boolean =>
  statement.Action.includes("eks:CreateAddon") ||
  /^(?:ApprovedEksNetwork|CreateCloudMapService(?:InOwnNamespace)?|FunctionCode|IamOwnPolicies|IdEksCreated\d+|OwnScheduler\d+|PassNodeRole|PrivateNamespaceZone|TagApprovedNodegroupCluster)$/.test(
    statement.Sid,
  );

const actionMatches = (pattern: string, action: string): boolean => {
  const p = pattern.toLowerCase();
  const a = action.toLowerCase();
  return p === a || (p.endsWith("*") && a.startsWith(p.slice(0, -1)));
};

const resKey = (r: string | { readonly Ref: string }): string => (typeof r === "string" ? r : `Ref:${r.Ref}`);

const arnService = (r: string | { readonly Ref: string }): string | null => {
  if (typeof r !== "string") return null;
  const m = /^arn:(?:\$\{AWS::Partition\}|[^:]+):([a-z0-9-]+):/.exec(r);
  return m?.[1] ?? null;
};

/** Drop narrower ARNs in a statement when a same-service `:*` wildcard already covers them. */
export function deduplicateResources(s: GeneratedStatement): GeneratedStatement {
  if (s.Resource === "*") return s;
  const wildcards = s.Resource.filter((r): r is string => typeof r === "string" && r.endsWith(":*")).map((r) =>
    r.slice(0, -1),
  );
  if (wildcards.length === 0) return s;
  const filtered = s.Resource.filter(
    (r) => !(typeof r === "string" && !r.endsWith(":*") && wildcards.some((w) => r.startsWith(w))),
  );
  return filtered.length === s.Resource.length
    ? s
    : { ...s, Resource: filtered as Exclude<GeneratedStatement["Resource"], "*"> };
}

/** Remove Defend statements or (action, resource) pairs already allowed by the Watch deploy policies. */
export function subtractCovered(
  defend: readonly GeneratedStatement[],
  watch: readonly GeneratedStatement[],
  hosting?: DeployHosting,
): GeneratedStatement[] {
  const out: GeneratedStatement[] = [];
  for (const s of defend) {
    if (
      hosting === "eks" &&
      s.Resource !== "*" &&
      s.Resource.some((r) => typeof r !== "string" && r.Ref.startsWith("ApprovedEks"))
    ) {
      continue;
    }
    const condMatches = (w: GeneratedStatement): boolean => {
      if ((w.condition ?? null) !== (s.condition ?? null)) return false;
      if (JSON.stringify(w.Condition ?? null) === JSON.stringify(s.Condition ?? null)) return true;
      if (w.Condition === undefined || s.Condition === undefined) return false;
      const wOps = Object.keys(w.Condition).sort();
      const sOps = Object.keys(s.Condition).sort();
      if (JSON.stringify(wOps) !== JSON.stringify(sOps)) return false;
      for (const op of wOps) {
        if (op === "StringEquals") {
          const wSe = w.Condition.StringEquals ?? {};
          const sSe = s.Condition.StringEquals ?? {};
          for (const [k, vals] of Object.entries(wSe)) {
            const sVals = sSe[k];
            if (sVals === undefined || !sVals.every((v) => vals.includes(v))) return false;
          }
        } else if (JSON.stringify(w.Condition[op]) !== JSON.stringify(s.Condition[op])) {
          return false;
        }
      }
      return true;
    };
    const sameCond = watch.filter(condMatches);
    if (s.Resource === "*") {
      const remaining = s.Action.filter(
        (a) => !sameCond.some((w) => w.Resource === "*" && w.Action.some((p) => actionMatches(p, a))),
      );
      if (remaining.length > 0) out.push({ ...s, Action: remaining });
      continue;
    }
    const createActions = s.Condition?.StringEquals?.["ec2:CreateAction"];
    if (createActions !== undefined) {
      const restOf = (c: GeneratedCondition | undefined): string => {
        if (c === undefined) return "";
        const se = { ...(c.StringEquals ?? {}) };
        delete se["ec2:CreateAction"];
        return JSON.stringify({ ...c, StringEquals: se });
      };
      const base = restOf(s.Condition);
      const sRes = new Set(s.Resource.map(resKey));
      const coveredCreate = new Set<string>();
      for (const w of watch) {
        if ((w.condition ?? null) !== (s.condition ?? null)) continue;
        if (restOf(w.Condition) !== base) continue;
        const wCoversRes =
          w.Resource === "*" ||
          [...sRes].every((rk) => (w.Resource as readonly (string | { Ref: string })[]).some((r) => resKey(r) === rk));
        if (!wCoversRes) continue;
        if (!s.Action.every((a) => w.Action.some((p) => actionMatches(p, a)))) continue;
        for (const ca of w.Condition?.StringEquals?.["ec2:CreateAction"] ?? []) coveredCreate.add(ca);
      }
      if (coveredCreate.size > 0) {
        const remainingCa = createActions.filter((ca) => !coveredCreate.has(ca));
        if (remainingCa.length === 0) continue;
        out.push({
          ...s,
          Condition: {
            ...s.Condition,
            StringEquals: { ...s.Condition?.StringEquals, "ec2:CreateAction": remainingCa },
          },
        });
        continue;
      }
    }
    const watchCovers = (a: string, r: string | { readonly Ref: string }): boolean => {
      const rk = resKey(r);
      const svc = serviceOf(a);
      const rSvc = arnService(r);
      return sameCond.some((w) => {
        if (!w.Action.some((p) => actionMatches(p, a))) return false;
        if (w.Resource === "*") return s.Sid !== "IamOwnPolicies";
        return w.Resource.some(
          (wr) =>
            resKey(wr) === rk ||
            (typeof wr === "string" &&
              rSvc === svc &&
              wr.endsWith(":*") &&
              arnService(wr) === svc &&
              typeof r === "string" &&
              r.startsWith(wr.slice(0, -1))),
        );
      });
    };
    const byActions = new Map<string, { actions: string[]; resources: PolicyResource[] }>();
    for (const r of s.Resource) {
      const rSvc = arnService(r);
      const actions: string[] = [];
      for (const a of s.Action) {
        if (rSvc !== null && rSvc !== serviceOf(a)) continue;
        if (!watchCovers(a, r)) actions.push(a);
      }
      if (actions.length === 0) continue;
      const key = actions.sort(byteOrder).join(" ");
      const group = byActions.get(key);
      if (group === undefined) byActions.set(key, { actions, resources: [r] });
      else group.resources.push(r);
    }
    for (const { actions, resources } of byActions.values()) out.push({ ...s, Action: actions, Resource: resources });
  }
  return out;
}

/** Scope the first certificate tags and Cloud Map's install tags. */
export function providerTagScopes(
  certificateArn: string,
  request: GeneratedCondition,
  owner: Record<string, string[]>,
): Scope[] {
  // First certificate tags arrive before ownership is readable, and CloudFormation's ACM handler sends
  // user tags without aws:cloudformation:* keys in aws:TagKeys. Cloud Map has no ResourceTag on TagResource.
  return [
    {
      sid: "TagCertificateDuringRequest",
      resources: [certificateArn],
      matches: (a) => a === "acm:AddTagsToCertificate",
      condition: { ...request, StringEqualsIfExists: owner },
    },
    {
      sid: "TagCloudMapDuringRequest",
      resources: ["*"],
      matches: (a) => a === "servicediscovery:TagResource",
      condition: {
        ...request,
        StringEqualsIfExists: {
          "aws:RequestTag/product": ["wardensec"],
          "aws:RequestTag/wardensec:edge": ["wardensec-edge"],
          "aws:RequestTag/managed-by": ["cloudformation"],
        },
      },
    },
  ];
}
