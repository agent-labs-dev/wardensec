import {
  type CloudWatchLogsClient,
  FilterLogEventsCommand,
  type FilterLogEventsCommandOutput,
} from "@aws-sdk/client-cloudwatch-logs";
import {
  DescribeInstancesCommand,
  type DescribeInstancesCommandOutput,
  DescribeNetworkInterfacesCommand,
  type DescribeNetworkInterfacesCommandOutput,
  type EC2Client,
} from "@aws-sdk/client-ec2";
import {
  DescribeAccessEntryCommand,
  type EKSClient,
  ListAccessEntriesCommand,
  type ListAccessEntriesCommandOutput,
} from "@aws-sdk/client-eks";
import {
  GetAccountAuthorizationDetailsCommand,
  type GetAccountAuthorizationDetailsCommandOutput,
  GetRoleCommand,
  type IAMClient,
  SimulatePrincipalPolicyCommand,
} from "@aws-sdk/client-iam";
import {
  ListParentsCommand,
  ListPoliciesForTargetCommand,
  type ListPoliciesForTargetCommandOutput,
  type OrganizationsClient,
} from "@aws-sdk/client-organizations";
import { z } from "zod";
import type { Json } from "../authority/kernel/strictjson.js";
import { type K8sTransport, listAll } from "../collectors/k8s/client.js";
import { whoCanChange } from "../defend/path-simulation.js";
import { signedDeploymentPath, type WhoCanChange } from "../defend/who-can-change.js";
import type { ReadOnlyAws } from "../install/checks/types.js";
import type { AccountId, ClusterName, JsonValue, RegionOrGlobal } from "../model/index.js";
import { IsoDateTime } from "../model/primitives.js";
import { ECHO_GROUP, ECHO_STREAM, type LedgerState, loadLedger } from "../verifier/ledger.js";

import { readEntry } from "../verifier/signed-request.js";
import { DefendStore, ledgerKey, type Read } from "../verifier/store.js";
import type {
  AccessEntryView,
  DefendRead,
  DefendReads,
  DefendTrustingRole,
  Ec2View,
  IamPrincipalView,
  K8sObjectView,
  K8sView,
  OrgLevel,
} from "./defend.js";
import { DEFEND_TRUSTING_ROLES } from "./defend.js";

// The reads the scanner's Defend proof stands on (scanner side): every one read-only, every one already granted to the
// hub's and the spokes' read roles (iam:Get*/List*, iam:SimulatePrincipalPolicy, ec2:Describe*, eks:Describe*/List*,
// organizations:List*, logs:FilterLogEvents, s3:GetObject on the state bucket).

const GAAD_PAGES = 50;
const EC2_PAGES = 50;
const ACCESS_ENTRIES_MAX = 500;
const ORG_LEVELS = 7;
const TICK_PAGES = 20;
/** How far back the tick reader looks: past it, the verifier is silent whatever the age. */
export const TICK_LOOKBACK_MS = 60 * 60_000;

const errorName = (e: unknown): string => {
  const n = (e as { name?: unknown } | null)?.name;
  return typeof n === "string" && n !== "" ? n : "ReadFailed";
};
const createdMs = (d: Date | undefined): number | null => {
  const ms = d?.getTime();
  return ms !== undefined && Number.isFinite(ms) ? ms : null;
};

const refused = <T>(reason: string): DefendRead<T> => ({ status: "refused", reason });
const read = <T>(value: T): DefendRead<T> => ({ status: "read", value });

class Bounded extends Error {
  override name = "Bounded";
}

// ---- IAM ----

export interface IamRead {
  readonly principals: readonly IamPrincipalView[];
  /** The roles' and users' ARNs, as AWS wrote them: who-can-change simulates each. */
  readonly arns: readonly string[];
  /** The trust policy of each Defend role at the root path, as IAM returned it (URL-encoded); null when absent. */
  readonly trust: Readonly<Record<DefendTrustingRole, string | null>>;
  /** When IAM created each role that dates Defend's deployment, at the root path (epoch ms); null when absent. */
  readonly created: Readonly<Record<DeployDatingRole, number | null>>;
}

/**
 * The roles whose creation dates a genesis-carried Defend's deployment: the verifier's, which A17's stack
 * creates first after the readback, and the hub's own, which the install creates before genesis.
 */
export const DEPLOY_DATING_ROLES = ["Wardensec-Defend-Verifier", "Wardensec-Hub-ReadOnly"] as const;
export type DeployDatingRole = (typeof DEPLOY_DATING_ROLES)[number];

const aborted = () => Object.assign(new Error("aborted"), { name: "AbortError" });

/** The SDK's per-call options: the run's abort signal, so a read stops at the step's deadline. */
function abortWith(signal: AbortSignal | undefined): { abortSignal?: AbortSignal } {
  if (signal?.aborted === true) throw aborted();
  return signal === undefined ? {} : { abortSignal: signal };
}

/** A read with no per-call option of its own, ended by the signal: it then rejects with AbortError. */
export async function whileOpen<T>(p: Promise<T>, signal: AbortSignal | undefined): Promise<T> {
  if (signal === undefined) return await p;
  if (signal.aborted) throw aborted();
  let onAbort: (() => void) | undefined;
  try {
    return await Promise.race([
      p,
      new Promise<never>((_, reject) => {
        onAbort = () => reject(aborted());
        signal.addEventListener("abort", onAbort, { once: true });
      }),
    ]);
  } finally {
    if (onAbort !== undefined) signal.removeEventListener("abort", onAbort);
  }
}

const tagKeys = (tags: readonly { Key?: string | undefined }[] | undefined): string[] =>
  (tags ?? []).flatMap((t) => (typeof t.Key === "string" ? [t.Key] : []));

/** One account's roles and users from GetAccountAuthorizationDetails, with the Defend roles' trust policies. */
export async function readIam(iam: IAMClient, signal?: AbortSignal): Promise<DefendRead<IamRead>> {
  try {
    const principals: IamPrincipalView[] = [];
    const arns: string[] = [];
    const trust: Record<DefendTrustingRole, string | null> = {
      "Wardensec-Defend-Act": null,
      "Wardensec-Defend-K8s": null,
    };
    const created: Record<DeployDatingRole, number | null> = {
      "Wardensec-Defend-Verifier": null,
      "Wardensec-Hub-ReadOnly": null,
    };
    let marker: string | undefined;
    for (let page = 0; ; page++) {
      if (page >= GAAD_PAGES) throw new Bounded();
      const out: GetAccountAuthorizationDetailsCommandOutput = await iam.send(
        new GetAccountAuthorizationDetailsCommand({ Filter: ["Role", "User"], ...(marker ? { Marker: marker } : {}) }),
        abortWith(signal),
      );
      for (const r of out.RoleDetailList ?? []) {
        if (r.RoleName === undefined || r.RoleId === undefined) continue;
        principals.push({
          type: "role",
          name: r.RoleName,
          ...(r.Path === undefined ? {} : { path: r.Path }),
          unique_id: r.RoleId,
          attached_policy_arns: (r.AttachedManagedPolicies ?? []).flatMap((p) => (p.PolicyArn ? [p.PolicyArn] : [])),
          boundary_arn: r.PermissionsBoundary?.PermissionsBoundaryArn ?? null,
          tag_keys: tagKeys(r.Tags),
        });
        if (r.Arn !== undefined) arns.push(r.Arn);
        const role = DEFEND_TRUSTING_ROLES.find((n) => n === r.RoleName);
        if (role !== undefined && (r.Path ?? "/") === "/") trust[role] = r.AssumeRolePolicyDocument ?? null;
        const dating = DEPLOY_DATING_ROLES.find((n) => n === r.RoleName);
        if (dating !== undefined && (r.Path ?? "/") === "/") created[dating] = createdMs(r.CreateDate);
      }
      for (const u of out.UserDetailList ?? []) {
        if (u.UserName === undefined || u.UserId === undefined) continue;
        principals.push({
          type: "user",
          name: u.UserName,
          ...(u.Path === undefined ? {} : { path: u.Path }),
          unique_id: u.UserId,
          attached_policy_arns: (u.AttachedManagedPolicies ?? []).flatMap((p) => (p.PolicyArn ? [p.PolicyArn] : [])),
          boundary_arn: u.PermissionsBoundary?.PermissionsBoundaryArn ?? null,
          tag_keys: tagKeys(u.Tags),
        });
        if (u.Arn !== undefined) arns.push(u.Arn);
      }
      if (out.IsTruncated !== true || out.Marker === undefined) break;
      marker = out.Marker;
    }
    return read({ principals, arns: arns.sort(), trust, created });
  } catch (e) {
    return refused(errorName(e));
  }
}

// ---- EC2 ----

/** One account and region's instances and network interfaces, by id with their tag keys. */
export async function readEc2(ec2: EC2Client, signal?: AbortSignal): Promise<DefendRead<Ec2View>> {
  try {
    const instances: { id: string; tag_keys: string[] }[] = [];
    let token: string | undefined;
    for (let page = 0; ; page++) {
      if (page >= EC2_PAGES) throw new Bounded();
      const out: DescribeInstancesCommandOutput = await ec2.send(
        new DescribeInstancesCommand({ MaxResults: 1000, ...(token ? { NextToken: token } : {}) }),
        abortWith(signal),
      );
      for (const r of out.Reservations ?? [])
        for (const i of r.Instances ?? [])
          if (i.InstanceId !== undefined) instances.push({ id: i.InstanceId, tag_keys: tagKeys(i.Tags) });
      token = out.NextToken;
      if (token === undefined || token === "") break;
    }
    const enis: { id: string; tag_keys: string[] }[] = [];
    token = undefined;
    for (let page = 0; ; page++) {
      if (page >= EC2_PAGES) throw new Bounded();
      const out: DescribeNetworkInterfacesCommandOutput = await ec2.send(
        new DescribeNetworkInterfacesCommand({ MaxResults: 1000, ...(token ? { NextToken: token } : {}) }),
        abortWith(signal),
      );
      for (const n of out.NetworkInterfaces ?? [])
        if (n.NetworkInterfaceId !== undefined) enis.push({ id: n.NetworkInterfaceId, tag_keys: tagKeys(n.TagSet) });
      token = out.NextToken;
      if (token === undefined || token === "") break;
    }
    return read({ instances, enis });
  } catch (e) {
    return refused(errorName(e));
  }
}

/**
 * Whether each Defend role is in the account at the root path, one GetRole each: the hourly check's light read while
 * Defend is being deployed. A refused read is null, never absent.
 */
export async function readDefendRoles(
  iam: IAMClient,
  roles: readonly DefendTrustingRole[],
  signal?: AbortSignal,
): Promise<ReadonlyMap<DefendTrustingRole, boolean | null>> {
  const out = new Map<DefendTrustingRole, boolean | null>();
  for (const role of roles) {
    try {
      const r = await iam.send(new GetRoleCommand({ RoleName: role }), abortWith(signal));
      out.set(role, r.Role !== undefined && (r.Role.Path ?? "/") === "/");
    } catch (e) {
      out.set(role, errorName(e) === "NoSuchEntityException" || errorName(e) === "NoSuchEntity" ? false : null);
    }
  }
  return out;
}

/** When IAM created one role at the root path, one GetRole: absent is null; a refused read throws. */
export async function readRoleCreated(iam: IAMClient, role: string, signal?: AbortSignal): Promise<number | null> {
  try {
    const r = await iam.send(new GetRoleCommand({ RoleName: role }), abortWith(signal));
    return r.Role !== undefined && (r.Role.Path ?? "/") === "/" ? createdMs(r.Role.CreateDate) : null;
  } catch (e) {
    if (errorName(e) === "NoSuchEntityException" || errorName(e) === "NoSuchEntity") return null;
    throw e;
  }
}

// ---- EKS access entries ----

/** One cluster's access entries, each described: its principal, Kubernetes username and groups, and tag keys. */
export async function readAccessEntries(
  eks: EKSClient,
  cluster: ClusterName,
  signal?: AbortSignal,
): Promise<DefendRead<readonly AccessEntryView[]>> {
  try {
    const arns: string[] = [];
    let token: string | undefined;
    for (;;) {
      const out: ListAccessEntriesCommandOutput = await eks.send(
        new ListAccessEntriesCommand({ clusterName: cluster, maxResults: 100, ...(token ? { nextToken: token } : {}) }),
        abortWith(signal),
      );
      arns.push(...(out.accessEntries ?? []));
      if (arns.length > ACCESS_ENTRIES_MAX) throw new Bounded();
      token = out.nextToken;
      if (token === undefined || token === "") break;
    }
    const entries: AccessEntryView[] = [];
    for (const principalArn of arns) {
      const out = await eks.send(
        new DescribeAccessEntryCommand({ clusterName: cluster, principalArn }),
        abortWith(signal),
      );
      const e = out.accessEntry;
      entries.push({
        principal_arn: e?.principalArn ?? principalArn,
        username: e?.username ?? "",
        groups: [...(e?.kubernetesGroups ?? [])],
        tag_keys: Object.keys(e?.tags ?? {}),
      });
    }
    return read(entries);
  } catch (e) {
    return refused(errorName(e));
  }
}

// ---- Kubernetes ----

const K8sMeta = z.object({
  metadata: z
    .object({
      name: z.string().optional(),
      uid: z.string().optional(),
      labels: z.record(z.string(), z.unknown()).optional(),
      annotations: z.record(z.string(), z.unknown()).optional(),
    })
    .optional(),
  spec: z.object({ providerID: z.string().optional() }).optional(),
});
const PROVIDER_INSTANCE = /^aws:\/\/\/[a-z0-9-]+\/(i-[0-9a-f]{8,17})$/;

/** The resident cluster's ClusterRole names and its pods, nodes and CronJobs with their marker keys. */
export async function readK8s(transport: K8sTransport, signal?: AbortSignal): Promise<DefendRead<K8sView>> {
  const list = async (path: string): Promise<unknown[]> => {
    const items: unknown[] = [];
    const out = await listAll(transport, path, {
      ...(signal === undefined ? {} : { signal }),
      onPage: (p) => {
        items.push(...p.items);
        return true;
      },
    });
    if (out.error !== undefined) throw out.error;
    if (!out.exhausted) throw new Bounded();
    return items;
  };
  const objects = (kind: K8sObjectView["kind"], items: unknown[]): K8sObjectView[] =>
    items.flatMap((it) => {
      const m = K8sMeta.safeParse(it);
      if (!m.success || m.data.metadata?.uid === undefined) return [];
      const instance = PROVIDER_INSTANCE.exec(m.data.spec?.providerID ?? "")?.[1];
      return [
        {
          kind,
          uid: m.data.metadata.uid,
          label_keys: Object.keys(m.data.metadata.labels ?? {}),
          annotation_keys: Object.keys(m.data.metadata.annotations ?? {}),
          ...(kind === "Node" && instance !== undefined ? { instance_id: instance } : {}),
        },
      ];
    });
  try {
    const roles = await list("/apis/rbac.authorization.k8s.io/v1/clusterroles");
    const cluster_roles = roles.flatMap((r) => {
      const m = K8sMeta.safeParse(r);
      return m.success && m.data.metadata?.name !== undefined ? [m.data.metadata.name] : [];
    });
    return read({
      cluster_roles,
      objects: [
        ...objects("Pod", await list("/api/v1/pods")),
        ...objects("Node", await list("/api/v1/nodes")),
        ...objects("CronJob", await list("/apis/batch/v1/cronjobs")),
      ],
    });
  } catch (e) {
    const reason = (e as { reason?: unknown } | null)?.reason;
    return refused(typeof reason === "string" && reason !== "" ? reason : errorName(e));
  }
}

// ---- Organizations ----

/** The account's path to the root, the account first and the root last, with every SCP and RCP at each level. */
export async function readOrgPath(
  org: OrganizationsClient,
  account: AccountId,
  signal?: AbortSignal,
): Promise<DefendRead<readonly OrgLevel[]>> {
  try {
    const levels: OrgLevel[] = [];
    let target: string = account;
    for (let depth = 0; ; depth++) {
      if (depth > ORG_LEVELS) throw new Bounded();
      const ids: string[] = [];
      for (const Filter of ["SERVICE_CONTROL_POLICY", "RESOURCE_CONTROL_POLICY"] as const) {
        let token: string | undefined;
        do {
          const out: ListPoliciesForTargetCommandOutput = await org.send(
            new ListPoliciesForTargetCommand({ TargetId: target, Filter, ...(token ? { NextToken: token } : {}) }),
            abortWith(signal),
          );
          ids.push(...(out.Policies ?? []).flatMap((p) => (p.Id ? [p.Id] : [])));
          token = out.NextToken;
        } while (token !== undefined && token !== "");
      }
      levels.push({ target_id: target, policy_ids: ids });
      if (target.startsWith("r-")) break;
      const parents = await org.send(new ListParentsCommand({ ChildId: target }), abortWith(signal));
      const next = parents.Parents?.[0]?.Id;
      if (next === undefined) break;
      target = next;
    }
    return read(levels);
  } catch (e) {
    return refused(errorName(e));
  }
}

// ---- the estate, assembled ----

export interface DefendReadPorts {
  iam(account: AccountId): IAMClient | null;
  ec2(account: AccountId, region: string): EC2Client | null;
  eks(account: AccountId, region: string): EKSClient | null;
  /** The organisation, read from the hub; null when the install has none. */
  organizations(): OrganizationsClient | null;
  /** The resident cluster's API server; null when the run has none. */
  k8s(): Promise<K8sTransport | null>;
}

export interface DefendReadPlan {
  readonly accounts: readonly { readonly account: AccountId; readonly regions: readonly string[] }[];
  readonly clusters: readonly {
    readonly account: AccountId;
    readonly region: string;
    readonly cluster: ClusterName;
    readonly resident: boolean;
  }[];
  /** The accounts in hold mode `organisation`: only their guard is walked. */
  readonly org_accounts: readonly AccountId[];
  readonly signal?: AbortSignal;
}

export interface DefendEstateRead {
  readonly reads: DefendReads;
  /** Each account's IAM read, for who-can-change in the hub. */
  readonly iam: ReadonlyMap<AccountId, DefendRead<IamRead>>;
}

/** Every read the self-check stands on, for the accounts, regions and clusters the run's scope plan holds. */
export async function readDefendEstate(ports: DefendReadPorts, plan: DefendReadPlan): Promise<DefendEstateRead> {
  const iam = new Map<AccountId, DefendRead<IamRead>>();
  const out: {
    iam: { account: AccountId; read: DefendRead<{ principals: readonly IamPrincipalView[] }> }[];
    ec2: { account: AccountId; region: RegionOrGlobal; read: DefendRead<Ec2View> }[];
    clusters: DefendReads["clusters"][number][];
    org_paths: { account: AccountId; read: DefendRead<readonly OrgLevel[]> }[];
    trust: { account: AccountId; role: DefendTrustingRole; read: DefendRead<JsonValue | null> }[];
  } = { iam: [], ec2: [], clusters: [], org_paths: [], trust: [] };

  for (const { account, regions } of plan.accounts) {
    const client = ports.iam(account);
    const r = client === null ? refused<IamRead>("no_session") : await readIam(client, plan.signal);
    iam.set(account, r);
    out.iam.push({ account, read: r.status === "read" ? read({ principals: r.value.principals }) : r });
    for (const role of DEFEND_TRUSTING_ROLES) {
      out.trust.push({ account, role, read: r.status === "read" ? read(r.value.trust[role]) : r });
    }
    for (const region of regions) {
      const ec2 = ports.ec2(account, region);
      out.ec2.push({
        account,
        region: region as RegionOrGlobal,
        read: ec2 === null ? refused("no_session") : await readEc2(ec2, plan.signal),
      });
    }
  }
  const transport = plan.clusters.some((c) => c.resident)
    ? await whileOpen(ports.k8s(), plan.signal).catch(() => null)
    : null;
  for (const c of plan.clusters) {
    const eks = ports.eks(c.account, c.region);
    out.clusters.push({
      account: c.account,
      region: c.region as RegionOrGlobal,
      cluster: c.cluster,
      access_entries: eks === null ? refused("no_session") : await readAccessEntries(eks, c.cluster, plan.signal),
      // Only the resident cluster's API server is reachable from the run; another cluster's objects are not read.
      k8s: !c.resident
        ? refused("not_read")
        : transport === null
          ? refused("no_transport")
          : await readK8s(transport, plan.signal),
    });
  }
  if (plan.org_accounts.length > 0) {
    const org = ports.organizations();
    for (const account of plan.org_accounts) {
      out.org_paths.push({
        account,
        read: org === null ? refused("no_organisation") : await readOrgPath(org, account, plan.signal),
      });
    }
  }
  // The release's Defend fingerprints have no source at launch (the self-check records that as a gap), so none is read.
  return { reads: { ...out, fingerprints: [] }, iam };
}

// ---- who can change the write path ----

/** IAM's policy simulation over the hub's own IAM client: the one call who-can-change makes, read-only. */
export function simulateOnly(iam: IAMClient, signal?: AbortSignal): ReadOnlyAws {
  return {
    async call(service, action, input, output) {
      if (service !== "iam" || action !== "SimulatePrincipalPolicy") throw new Error("not a simulation");
      const out = await iam.send(new SimulatePrincipalPolicyCommand(input as never), abortWith(signal));
      return output.parse(out);
    },
  };
}

/** What A17 recorded about who could change the verifier and the signer, in the state bucket (writes it). */
export const A17PathRecord = z.strictObject({
  v: z.literal(1),
  at: IsoDateTime,
  /** The hub's signing profile and code signing config ARNs A17 simulated against; null when the hub had none. */
  signing: z
    .strictObject({
      profile: z.string().regex(/^arn:aws[a-z-]*:signer:[a-z0-9-]+:[0-9]{12}:\/signing-profiles\/[A-Za-z0-9_]{2,64}$/),
      config: z.string().regex(/^arn:aws[a-z-]*:lambda:[a-z0-9-]+:[0-9]{12}:code-signing-config:csc-[a-z0-9]{1,32}$/),
    })
    .nullable(),
  /** Every identity A17 named, by ARN, sorted: those IAM said may change the path and those it would not answer for. */
  named: z.array(z.string().min(1).max(2048)).max(5000),
  targets: z.array(z.string().max(2048)).max(2048).optional(),
});
export type A17PathRecord = z.infer<typeof A17PathRecord>;

/** The record A17 writes after its readback: what `pathChanged` compares every later run with. */
export function a17PathRecord(
  at: string,
  named: readonly string[],
  signing: A17PathRecord["signing"],
  targets?: readonly string[],
): A17PathRecord {
  return { v: 1, at, signing, ...(targets ? { targets: [...targets] } : {}), named: [...new Set(named)].sort() };
}

export type PathNow =
  | { readonly status: "read"; readonly named: readonly string[] }
  | { readonly status: "refused"; readonly reason: string };

/** Who can change the path now, simulated over the hub's principals against the same path A17 simulated. */
export async function pathNow(
  aws: ReadOnlyAws,
  principals: readonly string[],
  at: { partition: string; region: string; account: AccountId; deployRoleSuffix?: "V2" },
  signing: A17PathRecord["signing"],
  targets?: readonly string[],
  install?: string,
): Promise<PathNow> {
  let result: WhoCanChange;
  try {
    if (!targets) return { status: "refused", reason: "concrete_targets_unread" };
    result = await whoCanChange(
      aws,
      principals,
      signedDeploymentPath({ ...at, install }, signing ?? undefined, targets),
    );
  } catch (e) {
    return { status: "refused", reason: errorName(e) };
  }
  if (result.unread.length > 0) return { status: "refused", reason: "simulation_unread" };
  return { status: "read", named: result.identities.map((i) => i.arn).sort() };
}

// ---- the verifier's tick ----

const TickLine = z.object({ kind: z.literal("tick"), healthy: z.literal(true) });

export type TickRead =
  | { readonly status: "read"; readonly last_healthy_ms: number | null }
  | { readonly status: "refused"; readonly reason: string };

/**
 * When the verifier last wrote a healthy tick on its echo stream, within the last hour (or since `from`), by the time
 * CloudWatch Logs ingested it (AWS-written, so a line cannot date itself).
 */
export async function readTick(
  logs: CloudWatchLogsClient,
  now: number,
  signal?: AbortSignal,
  from: number = now - TICK_LOOKBACK_MS,
): Promise<TickRead> {
  try {
    let last: number | null = null;
    let token: string | undefined;
    for (let page = 0; ; page++) {
      if (page >= TICK_PAGES) throw new Bounded();
      const out: FilterLogEventsCommandOutput = await logs.send(
        new FilterLogEventsCommand({
          logGroupName: ECHO_GROUP,
          logStreamNames: [ECHO_STREAM],
          filterPattern: '{ $.kind = "tick" && $.healthy IS TRUE }',
          startTime: from,
          endTime: now,
          ...(token ? { nextToken: token } : {}),
        }),
        abortWith(signal),
      );
      for (const e of out.events ?? []) {
        let parsed: unknown;
        try {
          parsed = JSON.parse(e.message ?? "");
        } catch {
          continue;
        }
        if (!TickLine.safeParse(parsed).success) continue;
        const at = e.ingestionTime ?? e.timestamp;
        if (typeof at === "number" && at <= now && (last === null || at > last)) last = at;
      }
      token = out.nextToken;
      if (token === undefined || token === "") break;
    }
    return { status: "read", last_healthy_ms: last };
  } catch (e) {
    if (errorName(e) === "ResourceNotFoundException") return { status: "read", last_healthy_ms: null };
    return { status: "refused", reason: errorName(e) };
  }
}

// ---- the undo ledger and its head ----

/** A DefendStore that keeps each ledger entry's text as loadLedger reads it, so the chain is read once. */
class Capturing extends DefendStore {
  readonly texts = new Map<string, string>();
  override async read(rel: string): Promise<Read> {
    const r = await super.read(rel);
    if (r.state === "present") this.texts.set(rel, r.text);
    return r;
  }
}

export type LedgerRead =
  | {
      readonly status: "read";
      readonly state: LedgerState;
      /** Every entry, strictly read, oldest first. */
      readonly entries: readonly { readonly [key: string]: Json }[];
    }
  | { readonly status: "refused"; readonly reason: string };

/** The undo ledger, verified as a chain and against its head, with every entry strictly read. */
export async function readDefendLedger(
  opts: ConstructorParameters<typeof DefendStore>[0],
  signal?: AbortSignal,
): Promise<LedgerRead> {
  const store = new Capturing(opts);
  try {
    const loaded = await whileOpen(loadLedger(store), signal);
    if (!loaded.ok) return { status: "refused", reason: loaded.reason };
    const entries: { readonly [key: string]: Json }[] = [];
    const tip = loaded.state.tip?.seq ?? -1;
    for (let seq = 0; seq <= tip; seq++) {
      const text = store.texts.get(ledgerKey(seq));
      if (text === undefined) return { status: "refused", reason: "ledger_broken" };
      entries.push(readEntry(JSON.parse(text) as Json));
    }
    return { status: "read", state: loaded.state, entries };
  } catch (e) {
    return { status: "refused", reason: errorName(e) };
  }
}
