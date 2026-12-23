import { readFileSync } from "node:fs";
import type { BreakGlass, HoldMode } from "../src/authority/kernel/genesiscarry.js";
import type { Policy } from "./defend-iam.js";
import { GATE_PARTITIONS, INSTALL_VALUES, ROOT, type SizedDoc, sizedOrgDoc } from "./policy-docs.js";
import { type PlaceholderValues, renderJson } from "./render-placeholders.js";

// Defend's organisation policies: SCP `Wardensec-Defend-Hold` on the organisation-mode
// accounts, SCP `Wardensec-Defend-Hub` on the hub account, RCP `Wardensec-Defend-Sts` on the organisation-mode
// accounts. They exist only for accounts whose signed hold mode is `organisation`; an account held by re-assertion
// gets none. The hold exempts the self-managed AWSCloudFormationStackSetExecutionRole and leaves its trust to the
// customer, so the RCP, which binds exactly the held accounts and is walked before every act, lets only the hub's
// StackSets administration role become it.

export const DEFEND_ORG_FILES = {
  hold: "infra/org/scp-wardensec-defend-hold.json",
  hub: "infra/org/scp-wardensec-defend-hub.json",
  sts: "infra/org/rcp-wardensec-defend.json",
} as const;
export type DefendOrgName = keyof typeof DEFEND_ORG_FILES;

export const DEFEND_ORG_TYPES: Readonly<Record<DefendOrgName, "SERVICE_CONTROL_POLICY" | "RESOURCE_CONTROL_POLICY">> =
  Object.freeze({ hold: "SERVICE_CONTROL_POLICY", hub: "SERVICE_CONTROL_POLICY", sts: "RESOURCE_CONTROL_POLICY" });

/** Representative values at the sizes that matter: three break-glass identities (MAX_BREAKGLASS), two node groups. */
export const DEFEND_VALUES: PlaceholderValues = {
  ...INSTALL_VALUES,
  DEFEND_VPC_ID: "vpc-0123456789abcdef0",
  BREAKGLASS_USERIDS: ["AROA0123456789ABCDEF0:*", "AROA0123456789ABCDEF1:*", "AIDA0123456789ABCDEF2"],
  WARDEN_NODE_GROUPS: [
    "eks-wardensec-system-0-0ac6f2b5-1d2e-3f40-5a6b-7c8d9e0f1a2b",
    "eks-wardensec-system-1-0ac6f2b5-1d2e-3f40-5a6b-7c8d9e0f1a2b",
  ],
};

const UNIQUE_ID = /^A(ROA|IDA)[A-Z0-9]{16,124}$/;

/**
 * The `aws:userid` values that exempt the signed break-glass identities, by unique id (never by name, so a role
 * recreated under the same name is not exempt): every session of a role (`AROA…:*`), a user exactly (`AIDA…`).
 */
export function breakglassUserids(identities: readonly Pick<BreakGlass, "arn" | "unique_id">[]): string[] {
  return identities.map(({ arn, unique_id }) => {
    const isRole = arn.split(":")[5]?.startsWith("role/") === true;
    if (!UNIQUE_ID.test(unique_id) || isRole !== unique_id.startsWith("AROA")) {
      throw new Error(`break-glass ${arn}: not a ${isRole ? "role" : "user"} unique id`);
    }
    return isRole ? `${unique_id}:*` : unique_id;
  });
}

export function loadDefendOrg(name: DefendOrgName, root = ROOT): Policy {
  return JSON.parse(readFileSync(`${root}/${DEFEND_ORG_FILES[name]}`, "utf8")) as Policy;
}

type Stmt = { Sid?: string; Resource?: unknown; Condition?: Record<string, Record<string, unknown>> };

/** Renders one document; a clause whose list rendered empty is dropped, and a statement left with no resource too. */
export function renderDefendOrg(name: DefendOrgName, values: PlaceholderValues, root = ROOT): Policy {
  const params = { DEPLOY_ROLE_SUFFIX: "", ...values };
  if (params.DEPLOY_ROLE_SUFFIX !== "" && params.DEPLOY_ROLE_SUFFIX !== "V2") {
    throw new Error("deploy role suffix must be empty or V2");
  }
  const doc = renderJson<{ Version: string; Statement: Stmt[] }>(loadDefendOrg(name, root), params, { strict: true });
  const Statement: Stmt[] = [];
  for (const s of doc.Statement) {
    if (Array.isArray(s.Resource) && s.Resource.length === 0) continue;
    if (s.Condition !== undefined) {
      const cond: Record<string, Record<string, unknown>> = {};
      for (const [op, block] of Object.entries(s.Condition)) {
        const kept = Object.fromEntries(Object.entries(block).filter(([, v]) => !(Array.isArray(v) && v.length === 0)));
        if (Object.keys(kept).length > 0) cond[op] = kept;
      }
      Statement.push({ ...s, Condition: cond });
    } else Statement.push(s);
  }
  return { Version: doc.Version, Statement } as unknown as Policy;
}

export interface DefendOrgInput {
  readonly hub_account: string;
  /** The organisation's management account: SCPs and RCPs never bind it. */
  readonly management_account: string;
  /** The signed hold mode per account in scope (`defend.enable` or the genesis `defend` field). */
  readonly hold: readonly HoldMode[];
  readonly deployRoleSuffix?: "" | "V2";
  readonly values: PlaceholderValues;
}

export interface DefendOrgPolicy {
  readonly name: DefendOrgName;
  readonly type: "SERVICE_CONTROL_POLICY" | "RESOURCE_CONTROL_POLICY";
  /** The accounts that must have it on their path to the root. */
  readonly accounts: readonly string[];
  readonly document: Policy;
}

/** The Defend organisation policies an estate needs: none unless some account's hold mode is `organisation`. */
export function defendOrgPolicies(input: DefendOrgInput, root = ROOT): DefendOrgPolicy[] {
  const org = input.hold.filter((h) => h.mode === "organisation").map((h) => h.account_id);
  if (org.length === 0) return [];
  if (org.includes(input.management_account)) {
    throw new Error("hold mode organization names the management account, which no SCP or RCP binds");
  }
  const out: DefendOrgPolicy[] = [];
  const values =
    input.deployRoleSuffix === undefined
      ? input.values
      : { ...input.values, DEPLOY_ROLE_SUFFIX: input.deployRoleSuffix };
  const put = (name: DefendOrgName, accounts: string[]) =>
    out.push({ name, type: DEFEND_ORG_TYPES[name], accounts, document: renderDefendOrg(name, values, root) });
  put("hold", [...org].sort());
  if (input.hub_account !== input.management_account) put("hub", [input.hub_account]);
  put("sts", [...org].sort());
  return out;
}

/**
 * Each document rendered at representative size, against its type's Organizations cap and measured in each of
 * `partitions`, by default every partition the product installs into (for tools/check-iam-size.ts).
 */
export function sizedDefendOrgDocs(
  values: PlaceholderValues = DEFEND_VALUES,
  root = ROOT,
  partitions: readonly string[] = GATE_PARTITIONS,
): SizedDoc[] {
  return (Object.keys(DEFEND_ORG_FILES) as DefendOrgName[]).map((name) =>
    sizedOrgDoc(
      { logicalId: `defend-${name}`, path: DEFEND_ORG_FILES[name], type: DEFEND_ORG_TYPES[name] },
      { DEPLOY_ROLE_SUFFIX: "", ...values },
      (v) => renderDefendOrg(name, v, root),
      partitions,
    ),
  );
}
