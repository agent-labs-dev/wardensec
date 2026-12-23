import { ORGS_APIS, type OrgsApi } from "../../collectors/aws/orgs.js";
import type { RawPage } from "../../collectors/aws/types.js";
import type { EvidenceSource, IsoDateTime, JsonValue } from "../../model/index.js";
import { orgAccountState } from "../../model/org-account.js";
import { parseArn } from "../../normalise/globs.js";
import type { KindItem } from "../pages.js";

// orgs pages → the orgs.* items normalise/kinds.ts describes (stage 2 → 3), keyed by API name for the scope join.

type Obj = Record<string, JsonValue>;
type PageRef = Pick<RawPage, "source" | "observed_at">;

interface Buffered {
  raw: Obj;
  source: EvidenceSource;
  observed_at: IsoDateTime;
}

export interface OrgsJoinState {
  organization: Buffered | undefined;
  roots: Obj[];
  rootListMalformed: boolean;
  rootListComplete: boolean;
  delegatedAdministrators: Obj[];
  enabledServicePrincipals: Set<string>;
  // By policy id: the DescribePolicy page (summary + content) and the targets ListTargetsForPolicy keyed to it.
  policies: Map<string, Buffered>;
  targets: Map<string, Obj[]>;
  incompleteTargets: Set<string>;
  completeTargets: Set<string>;
  listedScps: Set<string>;
  scpListPages: number;
  scpListComplete: boolean;
  scpListMalformed: boolean;
}

export type OrgsPageHandler = (state: OrgsJoinState, body: Obj, page: RawPage) => KindItem[];

const API_SET: ReadonlySet<string> = new Set(ORGS_APIS);

export function isOrgsApi(api: string): api is OrgsApi {
  return API_SET.has(api);
}

export function orgsJoinState(): OrgsJoinState {
  return {
    organization: undefined,
    roots: [],
    rootListMalformed: false,
    rootListComplete: false,
    delegatedAdministrators: [],
    enabledServicePrincipals: new Set(),
    policies: new Map(),
    targets: new Map(),
    incompleteTargets: new Set(),
    completeTargets: new Set(),
    listedScps: new Set(),
    scpListPages: 0,
    scpListComplete: false,
    scpListMalformed: false,
  };
}

function obj(v: JsonValue | undefined): Obj | undefined {
  return typeof v === "object" && v !== null && !Array.isArray(v) ? v : undefined;
}

function list(v: JsonValue | undefined): Obj[] {
  if (!Array.isArray(v)) return [];
  return v.flatMap((x) => {
    const o = obj(x);
    return o === undefined ? [] : [o];
  });
}

function str(v: JsonValue | undefined): string | undefined {
  return typeof v === "string" && v !== "" ? v : undefined;
}

function item(kind: KindItem["kind"], raw: Obj, page: PageRef): KindItem {
  return { kind, raw, source: page.source, observed_at: page.observed_at };
}

function byField(field: string): (a: Obj, b: Obj) => number {
  return (a, b) => {
    const x = str(a[field]) ?? "";
    const y = str(b[field]) ?? "";
    return x < y ? -1 : x > y ? 1 : 0;
  };
}

// Retain the existing evidence field while preferring the current directory value.
function withStatus(a: Obj): Obj {
  return { ...a, Status: orgAccountState({ State: a.State, Status: a.Status }) };
}

const ROOT_ID = /^r-[a-z0-9]{4,32}$/;
const ORG_ID = /^o-[a-z0-9]{10,32}$/;
const ROOT_POLICY_STATUSES = new Set(["ENABLED", "PENDING_ENABLE", "PENDING_DISABLE"]);

function matchesRootArn(arn: JsonValue, org: Obj, rootId: string): boolean {
  const parts = typeof arn === "string" ? parseArn(arn) : null;
  const orgArn = typeof org.Arn === "string" ? parseArn(org.Arn) : null;
  return (
    parts !== null &&
    /^aws(?:-[a-z0-9-]+)?$/.test(parts.partition) &&
    (orgArn === null || parts.partition === orgArn.partition) &&
    parts.service === "organizations" &&
    parts.region === "" &&
    parts.account === org.MasterAccountId &&
    parts.resource === `root/${org.Id}/${rootId}`
  );
}

function rootIdOf(root: Obj | undefined, org: Obj): string | undefined {
  const id = str(root?.Id);
  const orgId = str(org.Id);
  if (
    root === undefined ||
    id === undefined ||
    !ROOT_ID.test(id) ||
    orgId === undefined ||
    !ORG_ID.test(orgId) ||
    (root.Arn !== undefined && !matchesRootArn(root.Arn, org, id))
  )
    return undefined;
  return id;
}

// The enabled policy types: the roots' view (the documented source; DescribeOrganization's list is deprecated and
// SCP-only), falling back to the organization's own list when no ListRoots page arrived.
function policyTypes(roots: Obj[], own: JsonValue | undefined): Obj[] {
  const byType = new Map<string, Obj>();
  const take = (entries: Obj[]): void => {
    for (const t of entries) {
      const type = str(t.Type);
      if (type !== undefined && !byType.has(type)) byType.set(type, t);
    }
  };
  for (const r of roots) take(list(r.PolicyTypes));
  if (byType.size === 0) take(list(own));
  return [...byType.values()].sort(byField("Type"));
}

export const ORGS_PAGE_HANDLERS: Readonly<Record<OrgsApi, OrgsPageHandler>> = {
  "organizations:DescribeOrganization": (state, body, page) => {
    const org = obj(body.Organization);
    if (org !== undefined) state.organization = { raw: org, source: page.source, observed_at: page.observed_at };
    return [];
  },
  "organizations:ListAccounts": (_state, body, page) =>
    list(body.Accounts).flatMap((a) => (str(a.Id) === undefined ? [] : [item("orgs.account", withStatus(a), page)])),
  "organizations:ListRoots": (state, body, page) => {
    const roots = list(body.Roots);
    if (!Array.isArray(body.Roots) || roots.length !== body.Roots.length || roots.length !== page.items)
      state.rootListMalformed = true;
    for (const root of roots) {
      const types = root.PolicyTypes;
      const seen = new Set<string>();
      if (!Array.isArray(types)) state.rootListMalformed = true;
      else
        for (const row of types) {
          const type = str(obj(row)?.Type);
          const status = str(obj(row)?.Status);
          if (type === undefined || status === undefined || !ROOT_POLICY_STATUSES.has(status) || seen.has(type))
            state.rootListMalformed = true;
          else seen.add(type);
        }
    }
    state.rootListComplete = body.NextToken == null;
    state.roots.push(...roots);
    return [];
  },
  // Summaries only: the item is built from DescribePolicy, which repeats the summary beside the content.
  "organizations:ListPolicies": (state, body, page) => {
    if (page.source.request.Filter !== "SERVICE_CONTROL_POLICY") return [];
    state.scpListPages += 1;
    if (state.scpListComplete || page.source.page !== state.scpListPages) state.scpListMalformed = true;
    state.scpListComplete = body.NextToken == null || body.NextToken === "";
    const summaries = list(body.Policies);
    if (!Array.isArray(body.Policies) || summaries.length !== body.Policies.length || summaries.length !== page.items)
      state.scpListMalformed = true;
    for (const summary of summaries) {
      const id = str(summary.Id);
      if (id === undefined || state.listedScps.has(id)) state.scpListMalformed = true;
      else state.listedScps.add(id);
    }
    return [];
  },
  "organizations:DescribePolicy": (state, body, page) => {
    const policy = obj(body.Policy);
    const id = str(obj(policy?.PolicySummary)?.Id);
    if (policy !== undefined && id !== undefined) {
      state.policies.set(id, { raw: policy, source: page.source, observed_at: page.observed_at });
    }
    return [];
  },
  "organizations:ListTargetsForPolicy": (state, body, page) => {
    const id = str(body.PolicyId);
    if (id === undefined) return [];
    const targets = list(body.Targets);
    if (!Array.isArray(body.Targets) || targets.length !== body.Targets.length || targets.length !== page.items)
      state.incompleteTargets.add(id);
    state.targets.set(id, [...(state.targets.get(id) ?? []), ...targets]);
    if (body.NextToken == null) state.completeTargets.add(id);
    return [];
  },
  "organizations:ListAWSServiceAccessForOrganization": (state, body) => {
    for (const e of list(body.EnabledServicePrincipals)) {
      const principal = str(e.ServicePrincipal);
      if (principal !== undefined) state.enabledServicePrincipals.add(principal);
    }
    return [];
  },
  "organizations:ListDelegatedAdministrators": (state, body) => {
    state.delegatedAdministrators.push(...list(body.DelegatedAdministrators));
    return [];
  },
};

// Sorted joins so the material hash does not move with API ordering.
export function finishOrgs(state: OrgsJoinState): KindItem[] {
  const out: KindItem[] = [];
  const org = state.organization;
  const rootId =
    org !== undefined && state.rootListComplete && !state.rootListMalformed && state.roots.length === 1
      ? rootIdOf(state.roots[0], org.raw)
      : undefined;
  // An attachment can be read even when account membership at that target still needs proof.
  const targetsRead = (id: string): boolean =>
    state.completeTargets.has(id) &&
    !state.incompleteTargets.has(id) &&
    (state.targets.get(id) ?? []).every(
      (target) =>
        target.Type !== "ROOT" ||
        (org !== undefined &&
          typeof target.TargetId === "string" &&
          ROOT_ID.test(target.TargetId) &&
          (rootId === undefined || target.TargetId === rootId) &&
          (target.Arn === undefined || matchesRootArn(target.Arn, org.raw, target.TargetId))),
    );
  if (org !== undefined) {
    out.push(
      item(
        "orgs.organization",
        {
          ...org.raw,
          PolicyRootsRead: rootId !== undefined,
          ...(rootId === undefined ? {} : { RootId: rootId }),
          RootPolicyTypes: list(state.roots[0]?.PolicyTypes).sort(byField("Type")),
          ScpInventoryRead:
            state.scpListComplete &&
            !state.scpListMalformed &&
            [...state.listedScps].every(
              (id) =>
                obj(state.policies.get(id)?.raw.PolicySummary)?.Type === "SERVICE_CONTROL_POLICY" && targetsRead(id),
            ),
          ListedScps: state.listedScps.size,
          AvailablePolicyTypes: policyTypes(state.roots, org.raw.AvailablePolicyTypes),
          DelegatedAdministrators: [...state.delegatedAdministrators].sort(byField("Id")),
          EnabledServicePrincipals: [...state.enabledServicePrincipals].sort(),
        },
        org,
      ),
    );
  }
  for (const [id, p] of state.policies) {
    out.push(
      item(
        "orgs.policy",
        {
          ...p.raw,
          TargetsRead:
            targetsRead(id) &&
            (obj(p.raw.PolicySummary)?.Type !== "SERVICE_CONTROL_POLICY" || state.listedScps.has(id)),
          Targets: [...(state.targets.get(id) ?? [])].sort(byField("TargetId")),
        },
        p,
      ),
    );
  }
  state.organization = undefined;
  state.roots.length = 0;
  state.rootListMalformed = false;
  state.rootListComplete = false;
  state.delegatedAdministrators.length = 0;
  state.enabledServicePrincipals.clear();
  state.policies.clear();
  state.targets.clear();
  state.incompleteTargets.clear();
  state.completeTargets.clear();
  state.listedScps.clear();
  state.scpListPages = 0;
  state.scpListComplete = false;
  state.scpListMalformed = false;
  return out;
}
