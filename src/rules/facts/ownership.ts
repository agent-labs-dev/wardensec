// Ownership facts: organization directory membership, account roles, deployer/self/defend
// attribution, and operator-declared allowlists (known external accounts, public-by-design assets,
// dormant-by-design identities, cluster admins, intentionally public or sensitive buckets, custom
// image registries, and weak-IMDS allowances).
// Organization membership is verified `org` for accounts observed in the directory, `known_external`
// for active allowlist entries, and `external` only when the organization directory or standalone
// scope was observed completely. When organization receipts are absent, partial, or declared unread,
// outside accounts return `unknown` rather than assuming external ownership.
// Similarly, event callers flagged with `org_membership_unknown` return `unknown` for
// `callerOutsideOrg`, and unkeyed `public_by_design` entries return `unknown` instead of matching.
import { z } from "zod";
import { AccountId, type EventRecord, type EvidenceRecord, type IsoDateTime, KeyedHash } from "../../model/index.js";
import {
  type ClusterAdmin,
  type DormantByDesign,
  iacShaped,
  type KnownExternal,
  knownExternalAccount,
  clusterAdmin as resolveClusterAdmin,
  dormantByDesign as resolveDormantByDesign,
  weakImdsAllowance as resolveWeakImdsAllowance,
} from "../../policy/allowlists.js";
import { type RuleCtx, stateCoverage, stateSnapshot } from "../types.js";
import { type FactRecorder, unknown, type VerifiedFact, verified } from "./types.js";

export const ACCOUNT_RE = /^[0-9]{12}$/;

const OrgAccountMaterial = z.looseObject({ Id: AccountId });
const OrganizationMaterial = z.looseObject({
  MasterAccountId: AccountId,
  Id_h: KeyedHash.optional().catch(undefined),
});

export type Membership = "org" | "known_external" | "external" | "unknown";
export type VerifiedMembership = "org" | "known_external" | "external";
export type OrgSource = "orgs" | "scope" | "unobserved";
export type OrgRole = "management" | "member" | "none" | "unobserved";
export type VerifiedOrgRole = "management" | "member" | "none";

export interface OrgSet {
  readonly source: OrgSource;
  classify(id: string, local?: string): Membership;
  /** Membership of an account known only by its keyed hash. "unknown" unless the directory was read whole. */
  classifyHash(h: KeyedHash, local: string, keyed: (v: string) => KeyedHash): Membership;
  directoryObserved(local: string): boolean;
  managementOf(local: string): string | undefined;
  idOf(local: string): string | undefined;
  roleOf(account: string): OrgRole;
}

export interface OwnershipFacts {
  orgSet(): OrgSet;
  accountMembership(
    id: string,
    local?: string,
    opts?: { readonly orgOnly?: boolean },
  ): VerifiedFact<VerifiedMembership>;
  orgDirectory(local?: string): VerifiedFact<"orgs" | "scope">;
  orgRole(account: string): VerifiedFact<VerifiedOrgRole>;
  orgId(local?: string): VerifiedFact<KeyedHash>;
  callerOutsideOrg(e: EventRecord): VerifiedFact<boolean>;
  callerIsRoot(e: EventRecord): VerifiedFact<boolean>;
  callerIsDeployer(e: EventRecord): VerifiedFact<boolean>;
  callerKnownExternal(e: EventRecord): VerifiedFact<KnownExternal>;
  publicByDesign(record: EvidenceRecord, overrideHash?: KeyedHash): VerifiedFact<boolean>;
  knownExternal(accountId: AccountId): VerifiedFact<KnownExternal>;
  dormantByDesign(arnH: KeyedHash, entries: RuleCtx["policy"]["dormant_by_design_h"]): VerifiedFact<DormantByDesign>;
  clusterAdmin(arnH: KeyedHash): VerifiedFact<ClusterAdmin>;
  intentionallyPublicBucket(bucketH: KeyedHash): VerifiedFact<boolean>;
  sensitiveBucket(bucketH: KeyedHash): VerifiedFact<boolean>;
  allowedImageRegistry(hostH: KeyedHash): VerifiedFact<boolean>;
  weakImdsAllowance(tag: string): VerifiedFact<number | undefined>;
  isOwnPrincipalHash(arnH: KeyedHash): VerifiedFact<boolean>;
  isOwnNamespaceHash(nsH: KeyedHash): VerifiedFact<boolean>;
}

interface OrgIndex {
  readonly observedAt: IsoDateTime | null;
  readonly source: OrgSource;
  readonly organizations: Map<
    string,
    { data: z.infer<typeof OrganizationMaterial>; observed_at: IsoDateTime; eid: string }
  >;
  readonly memberObserved: Map<string, { observed_at: IsoDateTime; eid: string }>;
  readonly standalone: (account: string) => boolean;
  readonly orgSourceOf: (id: string) => string | undefined;
  readonly includes: (source: string, id: string) => boolean;
  readonly accountsOf: (source: string) => readonly string[];
  readonly directoryObserved: (local: string) => boolean;
}

type CtxData = Omit<RuleCtx, "facts">;

function buildOrgIndex(ctx: CtxData): OrgIndex {
  const hub = ctx.run.hub_account;
  const observedAt = ctx.run.read_end ?? null;
  const receipts = stateCoverage(ctx)
    .receiptsFor("orgs")
    .filter((r) => r.region === "global");
  const usable = (r: (typeof receipts)[number]) => r.status === "OK" || r.status === "PARTIAL";
  const cleanRead = (account: string, api: string) => {
    const own = receipts.filter((r) => r.account === account);
    return own.length > 0 && own.every((r) => usable(r) && !r.errors.some((e) => e.api === api));
  };
  const snapshot = stateSnapshot(ctx);
  const organizations = new Map<
    string,
    { data: z.infer<typeof OrganizationMaterial>; observed_at: IsoDateTime; eid: string }
  >();
  const conflicting = new Set<string>();
  const members = new Map<string, Set<string>>();
  const memberObserved = new Map<string, { observed_at: IsoDateTime; eid: string }>();
  for (const r of snapshot.byKind("orgs.organization")) {
    const { account, api, region } = r.source;
    if (api !== "organizations:DescribeOrganization" || region !== "global" || !cleanRead(account, api)) continue;
    const parsed = OrganizationMaterial.safeParse(r.material);
    if (!parsed.success || conflicting.has(account)) continue;
    const previous = organizations.get(account)?.data;
    if (previous && (previous.MasterAccountId !== parsed.data.MasterAccountId || previous.Id_h !== parsed.data.Id_h)) {
      organizations.delete(account);
      conflicting.add(account);
    } else organizations.set(account, { data: parsed.data, observed_at: r.observed_at, eid: r.eid });
  }
  for (const r of snapshot.byKind("orgs.account")) {
    const { account, api, region } = r.source;
    if (
      api !== "organizations:ListAccounts" ||
      region !== "global" ||
      !receipts.some((x) => x.account === account && usable(x))
    )
      continue;
    const parsed = OrgAccountMaterial.safeParse(r.material);
    if (!parsed.success) continue;
    const list = members.get(account) ?? new Set();
    list.add(parsed.data.Id);
    members.set(account, list);
    memberObserved.set(`${account}|${parsed.data.Id}`, { observed_at: r.observed_at, eid: r.eid });
  }

  const standalone = (account: string) =>
    receipts.some((r) => r.account === account && r.status === "SKIPPED" && r.reason === "NoOrganization") &&
    !receipts.some((r) => r.account === account && usable(r));
  const sources = new Set([...receipts.map((r) => r.account), ...organizations.keys()]);
  const includes = (source: string, id: string) =>
    id === source || id === organizations.get(source)?.data.MasterAccountId || members.get(source)?.has(id) === true;
  const accountsOf = (source: string): string[] => {
    const management = organizations.get(source)?.data.MasterAccountId;
    return [source, ...(management === undefined ? [] : [management]), ...(members.get(source) ?? [])];
  };
  const orgSourceOf = (id: string): string | undefined => {
    if (sources.has(id)) return id;
    return [...sources].find((source) => includes(source, id));
  };
  const complete = (source: string) => {
    if (organizations.has(source) && !members.get(source)?.has(source)) return false;
    const own = receipts.filter((r) => r.account === source);
    return (
      own.length > 0 &&
      own.every(
        (r) =>
          r.status === "OK" &&
          !r.declared?.some((gap) => gap.subject === "org_accounts") &&
          !r.errors.some((e) => e.api === "organizations:ListAccounts"),
      )
    );
  };
  const directoryObserved = (local: string) => {
    const source = orgSourceOf(local);
    return source !== undefined && (standalone(source) || complete(source));
  };

  const source = standalone(hub) ? "scope" : directoryObserved(hub) ? "orgs" : "unobserved";
  return {
    observedAt,
    source,
    organizations,
    memberObserved,
    standalone,
    orgSourceOf,
    includes,
    accountsOf,
    directoryObserved,
  };
}

export function buildOwnershipFacts(ctx: CtxData, recorder: FactRecorder): OwnershipFacts {
  let orgCache: OrgIndex | undefined;
  let ownSet: ReadonlySet<KeyedHash> | undefined;
  let publicByDesignSet: ReadonlySet<KeyedHash> | undefined;
  let sensitiveSet: ReadonlySet<KeyedHash> | undefined;
  let intentionallyPublicSet: ReadonlySet<KeyedHash> | undefined;
  let imageRegistriesSet: ReadonlySet<KeyedHash> | undefined;
  const watchedAccounts = new Set<string>([
    ...Object.keys(ctx.coverage.regions_by_account),
    ...Object.keys(stateCoverage(ctx).regions_by_account),
  ]);

  const org = (): OrgIndex => {
    if (orgCache === undefined) orgCache = buildOrgIndex(ctx);
    return orgCache;
  };
  const track = <T>(f: VerifiedFact<T>): VerifiedFact<T> => {
    recorder.record(f);
    return f;
  };

  const accountMembership = (
    id: string,
    local = ctx.run.hub_account,
    opts?: { readonly orgOnly?: boolean },
  ): VerifiedFact<VerifiedMembership> => {
    const idx = org();
    if (!ACCOUNT_RE.test(id)) {
      return track(
        unknown("ownership", "account_membership", "invalid_account_id", {
          source: "orgs",
          kind: "none",
          observed_at: null,
        }),
      );
    }
    const source = idx.orgSourceOf(local);
    if (id === local || (opts?.orgOnly !== true && watchedAccounts.has(id))) {
      return track(
        verified("ownership", "account_membership", "org", {
          source: "run.account_scope",
          kind: "run",
          observed_at: idx.observedAt,
        }),
      );
    }
    if (source !== undefined && idx.includes(source, id)) {
      const mem =
        idx.memberObserved.get(`${source}|${id}`) ??
        (id === source ? idx.memberObserved.get(`${source}|${local}`) : undefined);
      const entry = mem ?? idx.organizations.get(source);
      if (entry !== undefined) {
        return track(
          verified("ownership", "account_membership", "org", {
            source: mem !== undefined ? "orgs.account" : "orgs.organization",
            kind: "evidence",
            observed_at: entry.observed_at,
            refs: [entry.eid],
          }),
        );
      }
    }
    if (knownExternalAccount(ctx.policy.allowlists, id, ctx.clock.now).known) {
      return track(
        verified("ownership", "account_membership", "known_external", {
          source: "allowlists.known_external_accounts",
          kind: "allowlist",
          observed_at: null,
        }),
      );
    }
    if (idx.directoryObserved(local)) {
      const isStandalone = source !== undefined && idx.standalone(source);
      return track(
        verified("ownership", "account_membership", "external", {
          source: isStandalone ? "orgs.standalone_scope" : "orgs.directory",
          kind: "receipt",
          observed_at: idx.observedAt,
        }),
      );
    }
    return track(
      unknown("ownership", "account_membership", "org_directory_unobserved", {
        source: "orgs.receipt",
        kind: "receipt",
        observed_at: idx.observedAt,
      }),
    );
  };

  const orgDirectory = (local = ctx.run.hub_account): VerifiedFact<"orgs" | "scope"> => {
    const idx = org();
    const source = idx.orgSourceOf(local);
    if (source !== undefined && idx.standalone(source)) {
      return track(
        verified("ownership", "org_directory", "scope", {
          source: "orgs.standalone_scope",
          kind: "receipt",
          observed_at: idx.observedAt,
        }),
      );
    }
    if (idx.directoryObserved(local)) {
      return track(
        verified("ownership", "org_directory", "orgs", {
          source: "orgs.directory",
          kind: "receipt",
          observed_at: idx.observedAt,
        }),
      );
    }
    return track(
      unknown("ownership", "org_directory", "org_directory_unobserved", {
        source: "orgs.receipt",
        kind: "receipt",
        observed_at: idx.observedAt,
      }),
    );
  };

  const orgRole = (account: string): VerifiedFact<VerifiedOrgRole> => {
    const idx = org();
    if (idx.standalone(account)) {
      return track(
        verified("ownership", "org_role", "none", {
          source: "orgs.standalone_scope",
          kind: "receipt",
          observed_at: idx.observedAt,
        }),
      );
    }
    const source = idx.orgSourceOf(account);
    const entry = source === undefined ? undefined : idx.organizations.get(source);
    if (entry === undefined) {
      return track(
        unknown("ownership", "org_role", "organization_unobserved", {
          source: "orgs.organization",
          kind: "receipt",
          observed_at: idx.observedAt,
        }),
      );
    }
    const role: VerifiedOrgRole = entry.data.MasterAccountId === account ? "management" : "member";
    return track(
      verified("ownership", "org_role", role, {
        source: "orgs.organization",
        kind: "evidence",
        observed_at: entry.observed_at,
        refs: [entry.eid],
      }),
    );
  };

  const managementAccount = (local = ctx.run.hub_account): VerifiedFact<AccountId> => {
    const idx = org();
    const entry = idx.organizations.get(idx.orgSourceOf(local) ?? local);
    if (entry === undefined) {
      return track(
        unknown("ownership", "management_account", "organization_unobserved", {
          source: "orgs.organization",
          kind: "receipt",
          observed_at: idx.observedAt,
        }),
      );
    }
    return track(
      verified("ownership", "management_account", entry.data.MasterAccountId, {
        source: "orgs.organization",
        kind: "evidence",
        observed_at: entry.observed_at,
        refs: [entry.eid],
      }),
    );
  };

  const orgId = (local = ctx.run.hub_account): VerifiedFact<KeyedHash> => {
    const idx = org();
    const entry = idx.organizations.get(idx.orgSourceOf(local) ?? local);
    if (entry?.data.Id_h === undefined) {
      return track(
        unknown("ownership", "org_id", "organization_id_unobserved", {
          source: "orgs.organization",
          kind: "receipt",
          observed_at: idx.observedAt,
        }),
      );
    }
    return track(
      verified("ownership", "org_id", entry.data.Id_h, {
        source: "orgs.organization",
        kind: "evidence",
        observed_at: entry.observed_at,
        refs: [entry.eid],
      }),
    );
  };

  const trackedOrgSet = (): OrgSet => {
    const index = org();
    // Every account a condition can be recognised as, by hash. One table per hasher and organization, shared by all the
    // accounts of that organization: a table per account would hold the whole directory once for each of them.
    const tables = new WeakMap<(v: string) => KeyedHash, Map<string | undefined, ReadonlyMap<KeyedHash, string>>>();
    const accountsByHash = (source: string | undefined, keyed: (v: string) => KeyedHash) => {
      const bySource = tables.get(keyed) ?? new Map<string | undefined, ReadonlyMap<KeyedHash, string>>();
      tables.set(keyed, bySource);
      let table = bySource.get(source);
      if (table === undefined) {
        const known = ctx.policy.allowlists.known_external_accounts.map((k) => k.id);
        const ids = [...known, ...(source === undefined ? [] : index.accountsOf(source))];
        table = new Map(ids.map((id) => [keyed(id), id]));
        bySource.set(source, table);
      }
      return table;
    };
    const directoryObserved = (local: string) => orgDirectory(local).status === "verified";
    return {
      get source() {
        orgDirectory();
        return index.source;
      },
      classify(id, local) {
        const res = accountMembership(id, local, { orgOnly: true });
        return res.status === "verified" ? res.value : "unknown";
      },
      classifyHash(h, local, keyed) {
        const source = index.orgSourceOf(local);
        const id = accountsByHash(source, keyed).get(h);
        if (id !== undefined) return this.classify(id, local);
        // An organization's table holds each of its accounts. An account in none is known by its own id alone.
        if (source === undefined && keyed(local) === h) return this.classify(local, local);
        return directoryObserved(local) ? "external" : "unknown";
      },
      directoryObserved,
      managementOf(local) {
        const res = managementAccount(local);
        return res.status === "verified" ? res.value : undefined;
      },
      idOf(local) {
        const res = orgId(local);
        return res.status === "verified" ? res.value : undefined;
      },
      roleOf(account) {
        const res = orgRole(account);
        return res.status === "verified" ? res.value : "unobserved";
      },
    };
  };

  return {
    orgSet: trackedOrgSet,
    accountMembership,
    orgDirectory,
    orgRole,
    orgId,
    callerOutsideOrg(e) {
      const prov = { source: "cloudtrail.event", kind: "event" as const, observed_at: e.time, refs: [e.tid] };
      if (e.principal.org_membership_unknown === true) {
        return track(unknown("ownership", "caller_outside_org", "org_membership_unknown", prov));
      }
      return track(verified("ownership", "caller_outside_org", !e.principal.in_org, prov));
    },
    callerIsRoot(e) {
      return track(
        verified("ownership", "caller_is_root", e.principal.type === "Root", {
          source: "cloudtrail.event",
          kind: "event",
          observed_at: e.time,
          refs: [e.tid],
        }),
      );
    },
    callerIsDeployer(e) {
      return track(
        verified("ownership", "caller_is_deployer", iacShaped(e), {
          source: "cloudtrail.event",
          kind: "event",
          observed_at: e.time,
          refs: [e.tid],
        }),
      );
    },
    callerKnownExternal(e) {
      const res = knownExternalAccount(ctx.policy.allowlists, e.principal.account, ctx.clock.now);
      return track(
        verified("ownership", "caller_known_external", res, {
          source: "allowlists.known_external_accounts",
          kind: "allowlist",
          observed_at: null,
          refs: [e.tid],
        }),
      );
    },
    publicByDesign(record, overrideHash) {
      const entries = ctx.policy.policy.assets.public_by_design.length;
      const prov = {
        source: "policy.assets.public_by_design",
        kind: "policy" as const,
        observed_at: null,
        refs: [record.eid],
      };
      if (entries === 0 && ctx.policy.public_by_design_h.length === 0) {
        return track(verified("ownership", "public_by_design", false, prov));
      }
      if (entries > 0 && ctx.policy.public_by_design_h.length === 0) {
        return track(unknown("ownership", "public_by_design", "public_by_design_unkeyed", prov));
      }
      const target = overrideHash ?? record.resource.stable_id_h;
      if (publicByDesignSet === undefined) publicByDesignSet = new Set(ctx.policy.public_by_design_h);
      return track(verified("ownership", "public_by_design", publicByDesignSet.has(target), prov));
    },
    knownExternal(accountId) {
      return track(
        verified("ownership", "known_external", knownExternalAccount(ctx.policy.allowlists, accountId, ctx.clock.now), {
          source: "allowlists.known_external_accounts",
          kind: "allowlist",
          observed_at: null,
        }),
      );
    },
    dormantByDesign(arnH, entries) {
      return track(
        verified("ownership", "dormant_by_design", resolveDormantByDesign(entries, arnH, ctx.clock.now), {
          source: "allowlists.dormant_by_design",
          kind: "allowlist",
          observed_at: null,
        }),
      );
    },
    clusterAdmin(arnH) {
      return track(
        verified("ownership", "cluster_admin", resolveClusterAdmin(ctx.policy.cluster_admins_h, arnH, ctx.clock.now), {
          source: "allowlists.cluster_admins",
          kind: "allowlist",
          observed_at: null,
        }),
      );
    },
    intentionallyPublicBucket(bucketH) {
      if (intentionallyPublicSet === undefined) {
        intentionallyPublicSet = new Set(ctx.policy.intentionally_public_buckets_h.map((e) => e.h));
      }
      return track(
        verified("ownership", "intentionally_public_bucket", intentionallyPublicSet.has(bucketH), {
          source: "allowlists.intentionally_public_buckets",
          kind: "allowlist",
          observed_at: null,
        }),
      );
    },
    sensitiveBucket(bucketH) {
      if (sensitiveSet === undefined) sensitiveSet = new Set(ctx.policy.sensitive_buckets_h);
      return track(
        verified("ownership", "sensitive_bucket", sensitiveSet.has(bucketH), {
          source: "policy.assets.sensitive_buckets",
          kind: "policy",
          observed_at: null,
        }),
      );
    },
    allowedImageRegistry(hostH) {
      const list = ctx.policy.image_registries_h ?? [];
      if (list.length === 0) {
        return track(
          unknown("ownership", "allowed_image_registry", "no_custom_image_registries", {
            source: "allowlists.image_registries",
            kind: "allowlist",
            observed_at: null,
          }),
        );
      }
      if (imageRegistriesSet === undefined) imageRegistriesSet = new Set(list);
      return track(
        verified("ownership", "allowed_image_registry", imageRegistriesSet.has(hostH), {
          source: "allowlists.image_registries",
          kind: "allowlist",
          observed_at: null,
        }),
      );
    },
    weakImdsAllowance(tag) {
      return track(
        verified("ownership", "weak_imds_allowance", resolveWeakImdsAllowance(ctx.policy.allowlists, tag), {
          source: "allowlists.weak_imds_asgs",
          kind: "allowlist",
          observed_at: null,
        }),
      );
    },
    isOwnPrincipalHash(arnH) {
      if (ownSet === undefined) ownSet = new Set(ctx.run.self_principals_h);
      return track(
        verified("ownership", "own_principal_hash", ownSet.has(arnH), {
          source: "run.self_principals",
          kind: "run",
          observed_at: ctx.run.read_end ?? null,
        }),
      );
    },
    isOwnNamespaceHash(nsH) {
      return track(
        verified(
          "ownership",
          "own_namespace_hash",
          ctx.run.self_namespace_h !== undefined && nsH === ctx.run.self_namespace_h,
          {
            source: "run.self_namespace",
            kind: "run",
            observed_at: ctx.run.read_end ?? null,
          },
        ),
      );
    },
  };
}
