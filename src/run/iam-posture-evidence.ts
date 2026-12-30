import { collectOrgs, type OrgsDeps } from "../collectors/aws/orgs.js";
import type { PageSink, ScopeContext } from "../collectors/aws/types.js";
import { type NormaliseContext, normaliseEvidence } from "../normalise/evidence.js";
import { assertCollecting, type Composition } from "./composition.js";
import type { KindItem } from "./pages.js";
import type { ScopePlan } from "./scope.js";

export function normaliseCollectedEvidence(c: Composition, item: KindItem, ctx: NormaliseContext) {
  const result = normaliseEvidence(item.kind, item.raw, ctx);
  if (result.ok && result.dropped.length > 0 && /^(iam|orgs)\./.test(item.kind)) {
    c.iamPostureLoss ??= new Map();
    c.iamPostureLoss.set(result.record.eid, result.dropped);
  }
  return result;
}

export async function collectPostureOrgs(
  c: Composition,
  scope: ScopeContext,
  deps: OrgsDeps,
  sink: PageSink,
  plan: ScopePlan,
  full: boolean,
) {
  const postureAccounts = full ? plan.accounts.filter((a) => a.in_org).map((a) => a.account) : [];
  const result = await collectOrgs({ ...scope, keyed: c.keyed }, deps, sink, { mode: plan.org.mode, postureAccounts });
  assertCollecting(c);
  if (result.paths) {
    c.orgPaths ??= new Map();
    c.orgPaths.set(scope.account, result.paths);
  }
  return result;
}
