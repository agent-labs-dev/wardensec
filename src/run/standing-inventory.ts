import { defendConfig } from "../authority/kernel/defend-on.js";
import type { FoldState } from "../authority/kernel/fold.js";
import type { EvidenceRecord } from "../model/evidence.js";
import type { SnapshotManifest } from "../model/manifest.js";
import {
  accountFullyCovered,
  HUB_RULES,
  inventoryScope,
  MEMBER_RULES,
  principalPin,
} from "../rules/clauses/standing-inventory.js";
import type { Composition } from "./composition.js";
import type { OrgResolution } from "./scope.js";

/** The coverage a consumer answer stands on: the run's own, as its manifest records it. */
export interface StandingCoverage {
  readonly regions_by_account: Readonly<Record<string, readonly string[]>>;
  readonly receipts: readonly {
    readonly collector: string;
    readonly account: string;
    readonly region?: string | undefined;
    readonly status: string;
    readonly reason?: string | undefined;
  }[];
  readonly unwatched?: { readonly regions: readonly { readonly account: string }[] } | undefined;
}

/** The full run records only signed origins it actually saw in IAM. Unseen and ambiguous identities have no answer. */
export function standingInventory(
  state: FoldState | undefined,
  org: OrgResolution,
  evidence: readonly EvidenceRecord[],
  { keyed, trails }: Pick<Composition, "keyed" | "trails">,
  coverage?: StandingCoverage,
): SnapshotManifest["standing"] {
  if (!state?.install || state.degraded || !org.api_calls) return undefined;
  const cfg = defendConfig(state);
  // Account facts are needed by the first immediate order, even when no origins are signed yet.
  if (!cfg) return undefined;
  const hub = state.install.hub_account_id;
  const accounts = new Set(cfg.scope.accounts);
  if (org.errors.length) {
    // A non-delegated member can identify management but cannot list the directory. Only
    // the first-page denial is immaterial, and only when this hub is the entire signed scope.
    const [error] = org.errors;
    if (
      org.configured !== "none" ||
      org.mode !== "member" ||
      !org.org_id ||
      !org.management_account ||
      !/^[0-9]{12}$/.test(org.management_account) ||
      org.management_account === hub ||
      org.api_calls !== 2 ||
      org.accounts !== null ||
      org.partial_accounts?.length !== 0 ||
      org.issues.length ||
      org.errors.length !== 1 ||
      error?.api !== "organizations:ListAccounts" ||
      error.code !== "AccessDeniedException" ||
      error.count !== 1 ||
      accounts.size !== 1 ||
      !accounts.has(hub) ||
      !accountFullyCovered(coverage, hub)
    )
      return undefined;
  }
  const jewels = new Set<string>();
  const workload = new Set<string>();
  const keys = new Set<string>();
  const identities = new Map<string, EvidenceRecord | null>();
  const rules = new Set<string>();
  const buckets = state.policy["assets.sensitive_buckets"];
  const sensitive = new Set(
    Array.isArray(buckets) ? buckets.flatMap((b) => (typeof b === "string" ? [keyed(b)] : [])) : [],
  );
  for (const r of evidence) {
    const { account, region } = r.source;
    if (!accounts.has(account)) continue;
    const m = r.material;
    // As in graphJewelsOf, a trail is an observation. Its protected store or sealing key is a resource.
    if (
      ((r.kind === "s3.bucket" || r.kind === "kms.key") &&
        ["prod_db", "sensitive_origin", "audit_log", "signing_key"].includes(r.asset_class)) ||
      (r.kind === "s3.bucket" && sensitive.has(r.resource.stable_id_h))
    )
      jewels.add(account);
    if (r.kind === "iam.user" || r.kind === "iam.role") {
      const id = r.resource.stable_id_h;
      identities.set(id, identities.has(id) ? null : r);
      if (
        r.kind === "iam.role" &&
        Array.isArray(m.InstanceProfileList) &&
        m.InstanceProfileList.length &&
        typeof m.Arn_h === "string"
      )
        workload.add(m.Arn_h);
    }
    if (r.kind === "events.rule") {
      for (const name of account === hub ? [...MEMBER_RULES, ...HUB_RULES] : MEMBER_RULES) {
        const arn = `arn:aws:events:${region}:${account}:rule/${name}`;
        if (keyed(arn) === r.resource.stable_id_h) rules.add(arn);
      }
    }
    for (const k of [
      "roleArn_h",
      "RoleArn_h",
      "Role_h",
      "nodeRole_h",
      "serviceAccountRoleArn_h",
      "irsa_role_arn_h",
      "IamRoleArn_h",
      "taskRoleArn_h",
      "executionRoleArn_h",
    ]) {
      const h = m[k];
      if (typeof h === "string") workload.add(h);
    }
    for (const fp of Object.values(r.fingerprints)) if (fp.detector === "aws_access_key_id") keys.add(fp.hmac);
  }
  const userKeys = new Set<string>();
  for (const r of evidence) {
    if (r.kind !== "iam.access_key") continue;
    const { UserId_h, AccessKeyId_h } = r.material;
    if (typeof UserId_h === "string" && typeof AccessKeyId_h === "string" && keys.has(AccessKeyId_h))
      userKeys.add(UserId_h);
  }
  const consumers = new Map<string, boolean>();
  for (const { order } of state.defend_orders) {
    if (order.subtype !== "managed" || order.origin.mode !== "listed") continue;
    for (const { arn, unique_id } of [...order.origin.users, ...order.origin.roles]) {
      // No answer at all for an account the run did not read in full: an omitted pin holds, a wrong unused acts.
      if (!accountFullyCovered(coverage, arn.split(":")[4] ?? "")) continue;
      const r = identities.get(keyed(unique_id));
      if (
        !r ||
        r.material.Arn_h !== keyed(arn) ||
        r.source.account !== arn.split(":")[4] ||
        r.material.IamJoinAmbiguous === true
      )
        continue;
      consumers.set(
        principalPin(arn, unique_id),
        workload.has(keyed(arn)) || userKeys.has(r.resource.stable_id_h) || r.material.AgentClass !== undefined,
      );
    }
  }
  return {
    scope: inventoryScope(state, cfg.scope.accounts),
    management: org.management_account,
    jewels: [...jewels].sort(),
    consumers: [...consumers].map(([pin, used]) => ({ pin, used })),
    trails: Object.values(trails).flatMap((a) =>
      Object.values(a).flatMap((t) => (t.log_group_arn ? [{ arn: t.trail_arn, group: t.log_group_arn }] : [])),
    ),
    rules: [...rules].sort(),
    // No role is Warden's own by a scan's word: the verifier takes its own roles from the signed installation
    // facts alone. The field stays, empty, for the manifest's shape.
    roles: [],
  };
}
