import { type EmberScan, scannerEmberMatch } from "../embers/scan.js";
import { readLaneTrail } from "../lane/rules/lr-01.js";
import { latestEmberScan } from "../state/ember-scan.js";
// `warden lane`: the event lane worker, the entry point of Deployment `wardensec-lane`.

import { randomBytes } from "node:crypto";
import type { FoldState } from "../authority/kernel/fold.js";
import { policyView } from "../authority/project.js";
import { ClientFactory } from "../aws/clients.js";
import { CredentialBroker, type HubSession, type SpokeResult } from "../aws/identity.js";
import { s3Client } from "../awslite/s3.js";
import type { Credentials } from "../awslite/sigv4.js";
import { cloudTrailClient } from "../awslite/svc/cloudtrail.js";
import { ledgerPolicy } from "../config/ledger-policy.js";
import { resolvePaths } from "../config/paths.js";
import { DEFEND_ISSUER_ROLES } from "../defend/audit.js";
import { emberWatch } from "../embers/match.js";
import { readEmberSecret } from "../embers/registry.js";
import { FieldPolicy } from "../fieldpolicy/policy.js";
import { newestInventory } from "../footprint/read.js";
import { parseInventory } from "../footprint/record.js";
import { cloudTrailFetch, laneSqsClient } from "../lane/drain.js";
import type { LaneScope } from "../lane/event.js";
import {
  EKS_LANE_TIMING,
  holderIdentity,
  inClusterLeaseHttp,
  LaneLease,
  type LeaseApi,
  leaseApi,
} from "../lane/lease.js";
import { failureFields, type LaneFailure, outcomeKey } from "../lane/pace.js";
import { dnsName } from "../lane/rules/lr-11.js";
import type { LaneRuleContext } from "../lane/rules/lr-shared.js";
import { type CustomRulesSource, type LaneStore, type LaneWorkerDeps, runLane } from "../lane/run.js";
import { s3LeaseApi } from "../lane/s3-lease.js";
import { BehavioralAggregates } from "../model/aggregates.js";
import type { EmberKind, EmberRegistry, LoadedConfig } from "../model/config.js";
import { UsageError } from "../model/errors.js";
import { EVIDENCE_KINDS } from "../model/evidence.js";
import { ExitCode } from "../model/exit.js";
import type { RunLedgerRecord } from "../model/ledger.js";
import type { AccountId } from "../model/primitives.js";
import { createRequestHandler } from "../net/http.js";
import { loadAwsRanges } from "../normalise/awsranges.js";
import {
  type DeployRoleGeneration,
  type EventContext,
  installContextOf,
  installDeployRoleArn,
} from "../normalise/events.js";
import { HandleTable } from "../normalise/handles.js";
import { IpClassifier } from "../normalise/ipclass.js";
import { roleKey } from "../normalise/lineage.js";
import { loadThreatFeeds } from "../normalise/threatfeeds.js";
import { REGION_LABELS } from "../obs/labels.js";
import type { ObsLog } from "../obs/log.js";
import { WARM_DAYS as NETWORK_DAYS } from "../rules/core/V-017a.js";
import { WARM_DAYS as BEDROCK_DAYS } from "../rules/core/V-026.js";
import { type PrincipalLookup, principalLookup } from "../rules/custom/caller.js";
import { type CustomRulesFold, effectiveCustomRules } from "../rules/custom/effective.js";
import { baselinesFromAggregates } from "../rules/custom/event-eval.js";
import { type Aliases, aliasesOf, pickedRefs } from "../rules/custom/read.js";
import { Wdc1Rule } from "../rules/custom/types.js";
import { deployIdentityOf } from "../rules/shared/deployment.js";
import { deployGenerationOf, hubStackIn } from "../run/agents/ports.js";
import { authorityBucket, heldLkg, readAndFold, sdkSources } from "../run/authority.js";
import { resolveHomeRegion, ulid } from "../run/lifecycle.js";
import { type OrgResolution, orgEventMembership, resolveAccounts, resolveOrg } from "../run/scope.js";
import { keyedDeployRoles, WINDOW_OPENER_ROLES } from "../run/self.js";
import { isStateError } from "../state/errors.js";
import { type HeldRead, readHeldState } from "../state/held.js";
import { currentReadCalls } from "../state/read-calls.js";
import { StateStore } from "../state/s3.js";
import { anchorOf, readTrusted } from "../state/trusted.js";
import { resolveLaneMemoryBudget } from "./lane-budget.js";
import type { CommandHandler } from "./types.js";

export const LANE_QUEUE = "wardensec-lane";
export const LANE_PRIORITY_QUEUE = "wardensec-lane-priority";

/** Resolve the live-event worker's RSS ceiling from container/task memory (never hardcoded). */
export function laneMemoryCeilingBytes(env: NodeJS.ProcessEnv = {}): number {
  return resolveLaneMemoryBudget({ env }).rssCeilingBytes;
}

/** The two queue URLs in the hub's home region. */
export function laneQueues(hubAccount: string, region: string): { priority: string; lane: string } {
  const base = `https://sqs.${region}.amazonaws.com/${hubAccount}`;
  return { priority: `${base}/${LANE_PRIORITY_QUEUE}`, lane: `${base}/${LANE_QUEUE}` };
}

/** The lane's store at the state store's prefix: write-once puts and reads by exact key, nothing else. */
export function laneStore(state: StateStore): LaneStore {
  return {
    async putIfAbsent(key, body) {
      try {
        await state.putBytesOnce(`${state.prefix}/${key}`, body, "application/octet-stream");
        return { ok: true };
      } catch (e) {
        return { ok: false, reason: isStateError(e, "STATE_OVERWRITE_REFUSED") ? "exists" : "conflict" };
      }
    },
    get(key, maxBytes) {
      return state.getBytes(`${state.prefix}/${key}`, maxBytes);
    },
  };
}

/** What refreshSpokeSessions needs of the credential broker. */
export interface SpokeBroker {
  forgetFailedSpokes(): number;
  spokes(accounts: readonly AccountId[]): Promise<Map<AccountId, SpokeResult>>;
}

/**
 * The lane's member sessions, refreshed before each cycle: FAILED answers the broker cached are dropped first, so a
 * member whose AssumeRole failed once (throttled, or before its spoke stack existed) is assumed again; and each
 * member's credentials are fetched on their own, so one that throws loses only its own session.
 */
export async function refreshSpokeSessions(
  broker: SpokeBroker,
  members: readonly string[],
  spokeCreds: Map<string, Credentials>,
): Promise<void> {
  if (members.length === 0) return;
  broker.forgetFailedSpokes();
  let results: Map<AccountId, SpokeResult>;
  try {
    results = await broker.spokes(members as readonly AccountId[]);
  } catch {
    spokeCreds.clear();
    return;
  }
  for (const account of members) {
    const r = results.get(account as AccountId);
    if (r === undefined || r.status !== "OK") {
      spokeCreds.delete(account);
      continue;
    }
    try {
      const c = await r.credentials();
      spokeCreds.set(account, {
        accessKeyId: c.accessKeyId,
        secretAccessKey: c.secretAccessKey,
        sessionToken: c.sessionToken,
      });
    } catch {
      spokeCreds.delete(account);
    }
  }
}

/** The base stack's installer role (infra/cloudformation/wardensec-base.yaml): the one role setup acts as. */
export const INSTALLER_ROLE_NAME = "Wardensec-Installer";

/** what the lane's rules know beyond the estate's accounts, re-read before every cycle. */
export interface LaneRuleExtras {
  readonly baseline?: BehavioralAggregates | null;
  /** The decoys' salt and watched set, salted hashes only (laneEmbersOf); null when none are registered. */
  readonly embers: LaneRuleContext["embers"];
  /** Resource ARNs, network ids and DNS names the newest install inventory lists (footprint/): Warden's own (LR-11). */
  readonly ownResourceArns: ReadonlySet<string>;
  /** Authoritative install hosting (eks or ecs), never inferred from inventory snapshots. */
  readonly hosting?: "eks" | "ecs" | undefined;
  /** When true, `hosting` was already resolved with runtime env signals (including undefined for conflict) and must not be re-derived from config alone. */
  readonly hostingResolved?: boolean;
}

/**
 * Resolves the installation hosting from authoritative runtime/configuration evidence alone.
 * Returns undefined on missing or conflicting evidence so LR-11 fails closed to critical severity.
 */
export function resolveInstallHosting(
  config: { readonly hosting?: "eks" | "ecs" },
  env?: NodeJS.ProcessEnv,
  explicit?: "eks" | "ecs",
): "eks" | "ecs" | undefined {
  const signals = new Set<"eks" | "ecs">();
  if (config.hosting === "ecs" || config.hosting === "eks") signals.add(config.hosting);
  if (env !== undefined) {
    if (env.WARDEN_RUNTIME === "ecs" || env.ECS_CONTAINER_METADATA_URI_V4 !== undefined) signals.add("ecs");
    if (env.KUBERNETES_SERVICE_HOST !== undefined) signals.add("eks");
  }
  if (explicit === "ecs" || explicit === "eks") signals.add(explicit);
  return signals.size === 1 ? [...signals][0] : undefined;
}

export function laneRuleExtrasFor(
  config: { readonly hosting?: "eks" | "ecs" },
  env: NodeJS.ProcessEnv,
  embers: LaneRuleContext["embers"],
  ownResourceArns: ReadonlySet<string>,
): LaneRuleExtras {
  return {
    embers,
    ownResourceArns,
    hostingResolved: true,
    hosting: resolveInstallHosting(config, env),
  };
}

// Follow the full run's recorded baseline links past partial scans. Only its bound aggregate version can teach absence.
export async function laneBaseline(store: StateStore): Promise<BehavioralAggregates | null> {
  const head = await store.getLedgerHead();
  let id = head?.run_id;
  for (let depth = 0; id && depth < 50; depth++) {
    const m = await store.getManifest(id);
    if (!m || m.run_id !== id || m.instance_id !== store.instance_id || m.profile !== "full") return null;
    if (m.state === "COMPLETE") {
      const anchor = anchorOf(m);
      if (anchor.kind !== "bound") return null;
      const read = await readTrusted(store, anchor, "aggregates", store.aggregatesKey(), BehavioralAggregates);
      return read.value?.fingerprint_key_id === m.fingerprint_key_id ? read.value : null;
    }
    if (!m.baseline_run_id || m.baseline_run_id >= id) return null;
    id = m.baseline_run_id;
  }
  return null;
}

function laneBaselines(
  config: LoadedConfig,
  baseline: LaneRuleExtras["baseline"],
  now: number,
): Pick<LaneRuleContext, "networkBaseline" | "bedrockBaseline" | "baselineGaps"> {
  const key = FieldPolicy.fromLoaded(config).keyring;
  const today = new Date(now).toISOString().slice(0, 10);
  const daily =
    baseline?.fingerprint_key_id === key.keyId ? Object.entries(baseline.daily).filter(([date]) => date <= today) : [];
  const depths = new Map<string, number>();
  const known = new Set<string>();
  for (const [date, day] of daily) {
    const networks = Object.keys(day.principal_net);
    for (const p of Object.keys(day.first_seen)) known.add(p);
    for (const k of [...networks, ...Object.keys(day.principal_event)]) known.add(k.slice(0, k.indexOf("|")));
    if (date === today) continue;
    for (const scope of Object.keys(day.drained)) {
      if (scope.endsWith("|write_sample") && networks.length === 0) continue;
      depths.set(scope, (depths.get(scope) ?? 0) + 1);
    }
  }
  const warm = (family: string, min: number) =>
    new Set(
      [...depths].filter(([scope, depth]) => scope.endsWith(`|${family}`) && depth >= min).map(([scope]) => scope),
    );
  const network = warm("write_sample", NETWORK_DAYS);
  const bedrock = warm("compute", BEDROCK_DAYS);
  const gaps: ("first_network_write" | "first_bedrock_use")[] = [];
  if (!network.size) gaps.push("first_network_write");
  if (!bedrock.size) gaps.push("first_bedrock_use");
  return {
    baselineGaps: gaps,
    networkBaseline(_, net, e) {
      const identity = e.userIdentity.arn ?? e.userIdentity.principalId;
      if (!identity) return "unknown";
      const p = key.hash(identity);
      const k = `${p}|${key.hash(net)}`;
      if (daily.some(([, d]) => d.principal_net[k])) return "seen";
      return known.has(p) && network.has(`${e.account}|${e.awsRegion ?? e.region}|write_sample`) ? "new" : "unknown";
    },
    bedrockBaseline(_, e) {
      const identity = e.userIdentity.arn ?? e.userIdentity.principalId;
      if (!identity) return "unknown";
      const p = key.hash(identity);
      if (daily.some(([, d]) => d.bedrock_principals[p])) return "seen";
      return bedrock.has(`${e.account}|${e.awsRegion ?? e.region}|compute`) ? "new" : "unknown";
    },
  };
}

/**
 * Whether the last run listed a VPC endpoint in the estate. Read when the first-network rule asks, once per run (again
 * after a failed read): the lane keeps no inventory of its own.
 */
export function listedEndpoints(
  store: Pick<StateStore, "getLedgerHead">,
  keyed: (id: string) => string,
  read: (head: RunLedgerRecord) => Promise<Pick<HeldRead, "status" | "evidence">>,
): (vpcEndpointId: string) => Promise<boolean> {
  let listed: { readonly run: string; readonly ids: ReadonlySet<string> } | undefined;
  return async (id) => {
    const head = await store.getLedgerHead();
    if (!head) return false;
    if (listed?.run !== head.run_id) {
      const held = await read(head);
      if (held.status !== "read") return false;
      listed = { run: head.run_id, ids: new Set(held.evidence.map((r) => r.resource.stable_id_h)) };
    }
    return listed.ids.has(keyed(id));
  };
}

/** The rules' context from the estate: its accounts and Warden's own role names in each. */
export function laneRuleContext(
  config: LoadedConfig,
  accounts: readonly string[],
  hub: Pick<HubSession, "role_arn"> & { readonly account?: string },
  now: () => number,
  extras: LaneRuleExtras,
  deployRoleGeneration: DeployRoleGeneration | null,
): LaneRuleContext {
  const partition = config.config.partition;
  const role = (a: string, n: string): string => `arn:${partition}:iam::${a}:role/${n}`;
  const defend = accounts.flatMap((a) => DEFEND_ISSUER_ROLES.map((n) => role(a, n)));
  const own = new Set<string>([...accounts.map((a) => role(a, config.config.spoke_role_name)), ...defend]);
  if (hub.role_arn !== null) own.add(hub.role_arn);
  const hosting = extras.hostingResolved ? extras.hosting : resolveInstallHosting(config, undefined, extras.hosting);
  return {
    ...laneBaselines(config, extras.baseline, now()),
    estateAccounts: new Set(accounts),
    ownPrincipalArns: own,
    defendRoleArns: new Set(defend),
    // The install record: setup acts as the base stack's installer role in the hub account, so its own model-access
    // use-case call is the installer's (LR-13), never a stranger's.
    installerArns: new Set(hub.account === undefined ? [] : [role(hub.account, INSTALLER_ROLE_NAME)]),
    ...(hub.account === undefined || deployRoleGeneration === null
      ? {}
      : {
          installDeploy: {
            partition,
            account: hub.account,
            role: new Set([installDeployRoleArn(partition, hub.account, deployRoleGeneration)]),
            openers: new Set(WINDOW_OPENER_ROLES.map((n) => role(hub.account as string, n))),
            fuseClock: new Set([role(hub.account, "Wardensec-Applier-Fuse")]),
            ...(hosting ? { hosting } : {}),
          },
        }),
    ownResourceArns: extras.ownResourceArns,
    embers: extras.embers,
    now,
  };
}

/**
 * (wiring audit 2, A12): the lane's decoys, from the fold's signed `assets.embers` and the mounted Secret
 * wardensec-embers, reconciled and matched exactly as the sweep does (embers/match.ts emberWatch: reconcileEmbers,
 * buildMatchSet).
 */
export function laneEmbersOf(
  signed: EmberRegistry | null,
  secretText: string | null,
  scan?: EmberScan | null,
  controls?: NonNullable<LaneRuleContext["embers"]>["controls"],
): LaneRuleContext["embers"] {
  if (signed === null) return null;
  const set = (scan == null ? null : scannerEmberMatch(signed, scan)) ?? emberWatch(signed, secretText).set;
  const watch = [...(set?.canonical ?? [])].map((k) => {
    const at = k.indexOf(":");
    return { kind: k.slice(0, at) as EmberKind, h: k.slice(at + 1) };
  });
  return {
    salt: signed.salt,
    watch,
    ...(set?.aliases.size ? { match: set } : {}),
    ...(controls === undefined ? {} : { controls, registered: new Set(signed.embers.map((e) => e.h)) }),
  };
}

const ROLE_NAME = /^[\w+=,.@-]{1,64}$/;
const NETWORK_ID = /^(?:vpc|subnet|rtb|rtbassoc|sg|sgr|nat|vpce)-[0-9a-f]{8,17}$/;
const ZONE_ID = /^Z[A-Z0-9]{1,31}$/;
const RECORD_NAME = /^[\w*-]{1,63}(?:\.[\w-]{1,63})+\.?$/;

/**
 * The resource ARNs an install inventory lists; empty for anything that is not one. CloudFormation's id of a role is
 * its name, so the ARN is built from the row's account: without it a change to what the install service or the approved
 * setup may do is no change to anything of Warden's. A path is left out, as an IAM call names the role alone. The other
 * kinds whose id is a name, a URL or a UUID (queues, functions, rules, alarms, buckets) stay out: Warden's own services
 * write to those in ordinary work. An EC2 call names its target by a bare id, and a DNS change by its zone and record
 * names, so those three are listed as they are.
 */
export function inventoryArns(inventory: unknown, partition: string): ReadonlySet<string> {
  const inv = parseInventory(inventory);
  if (inv === null) return new Set();
  const arns = new Set<string>();
  for (const row of inv.rows) {
    if (row.quarantined) continue;
    if (row.id.startsWith("arn:")) arns.add(row.id);
    else if (row.kind === "AWS::IAM::Role" && "account" in row.place && ROLE_NAME.test(row.id))
      arns.add(`arn:${partition}:iam::${row.place.account}:role/${row.id}`);
    else if (
      (row.kind.startsWith("AWS::EC2::") && NETWORK_ID.test(row.id)) ||
      (row.kind === "AWS::Route53::HostedZone" && ZONE_ID.test(row.id))
    )
      arns.add(row.id);
    else if (row.kind === "AWS::Route53::RecordSet" && RECORD_NAME.test(row.id)) arns.add(dnsName(row.id));
  }
  return arns;
}

/** The normalisation context the tick builds, from the field policy's keyring and the shipped address ranges. */
export function laneEventContext(
  config: LoadedConfig,
  hub: string,
  orgAccounts: readonly string[],
  deployRoleGeneration: DeployRoleGeneration | null,
  // Every account the install watches, in its organisation or not: the scan places a VPC endpoint by the same list.
  watched: readonly string[] = orgAccounts,
): EventContext {
  const keyring = FieldPolicy.fromLoaded(config).keyring;
  const ranges = loadAwsRanges();
  const feeds = loadThreatFeeds();
  return {
    keyed: (v) => keyring.hash(v),
    handles: new HandleTable(),
    ipClass: new IpClassifier(config.policy.network.org_egress_cidrs, ranges.cidrs, feeds.tor_exits, feeds.known_bad, [
      hub,
      ...watched,
    ]),
    orgAccounts: new Set(orgAccounts),
    deployerPrincipals: config.allowlists.deployer_principals,
    ...installContextOf(config.config.partition, hub, orgAccounts, deployRoleGeneration, config.hosting),
  };
}

/** What the lane reads for its customer rules each cycle: the held fold and the full sweep's behaviour aggregates. */
export interface LaneCustomDeps {
  /** The fold a keeper's signatures made, or the last known good's while degraded; null when it cannot be read. */
  readonly fold: () => Promise<CustomRulesFold | null>;
  readonly readCalls?: () => Promise<import("../model/read-calls.js").ReadCalls>;
  readonly references?: (
    ids: ReadonlySet<string>,
    version: string,
  ) => Promise<{ run: string; aliases: Aliases } | null>;
  readonly aggregates: () => Promise<BehavioralAggregates | null>;
  readonly principals?: () => Promise<PrincipalLookup | null>;
  readonly log: ObsLog;
  /** Tests: the customer rules' CPU clock, in milliseconds; production reads the process's own. */
  readonly cpu_ms?: () => number;
}

/**
 * (wiring audit 2, A3): the customer event rules the lane runs, re-read before every cycle from the same fold the sweep
 * reads (rules/custom/effective.ts), so a signed change takes effect at the next cycle and an unsigned rule never runs.
 */
export function laneCustomRules(d: LaneCustomDeps): {
  readonly refresh: () => Promise<void>;
  readonly source: () => CustomRulesSource | undefined;
} {
  let current: CustomRulesSource | undefined;
  return {
    refresh: async () => {
      try {
        const fold = await d.fold();
        if (fold === null) throw new Error("the fold was not read");
        const rules = effectiveCustomRules(fold);
        if (rules.entries.length === 0) {
          current = undefined;
          return;
        }
        const needsPrincipal = rules.entries.some(({ body }) => {
          const match = (body as { match?: { over?: unknown; principal?: unknown } } | null)?.match;
          return match?.over === "event" && match.principal !== undefined;
        });
        const principalOf = needsPrincipal ? await d.principals?.().catch(() => null) : null;
        const aggregates = await d.aggregates().catch(() => null);
        const ids = new Set(
          rules.entries.flatMap((e) => {
            const rule = Wdc1Rule.safeParse(e.body).data;
            return rule?.match.over === "event" ? pickedRefs(rule.match) : [];
          }),
        );
        const refs = ids.size ? await d.references?.(ids, rules.version).catch(() => null) : null;
        current = {
          version: refs ? `${rules.version}/${refs.run}` : rules.version,
          aliases: refs?.aliases,
          read_calls_on: (await d.readCalls?.().catch(() => false)) ?? false,
          entries: rules.entries,
          baselines: baselinesFromAggregates(aggregates),
          ...(principalOf ? { principalOf } : {}),
          ...(d.cpu_ms === undefined ? {} : { cpu_ms: d.cpu_ms }),
        };
      } catch {
        if (current?.read_calls_on) current = { ...current, read_calls_on: false };
        d.log.warn("lane.custom.unreadable", {});
      }
    },
    source: () => current,
  };
}

/** The lane's lease: the Kubernetes Lease on EKS; on ECS, where there is none, the same lease in the state bucket. */
export function laneLeaseApi(
  env: NodeJS.ProcessEnv,
  on: { readonly ecs: () => LeaseApi; readonly eks: () => Promise<LeaseApi>; readonly refresh?: () => Promise<void> },
): Promise<LeaseApi> {
  if (env.WARDEN_RUNTIME !== "ecs") return on.eks();
  const api = on.ecs();
  const refresh = on.refresh;
  if (!refresh) return Promise.resolve(api);
  // Standby acquisition and timer renewals run independently of the drain cycle.
  return Promise.resolve<LeaseApi>({
    async get() {
      await refresh();
      return api.get();
    },
    async create(spec) {
      await refresh();
      return api.create(spec);
    },
    async replace(spec, rv) {
      await refresh();
      return api.replace(spec, rv);
    },
  });
}

export interface LaneCommandDeps {
  /** Builds the worker's dependencies; the production builder reads AWS and the cluster. */
  readonly build?: (config: LoadedConfig, env: NodeJS.ProcessEnv, log: ObsLog) => Promise<LaneWorkerDeps>;
}

/** Intake and confirmation use the same commercial region set, including opt-in regions. */
export function laneScope(accounts: readonly string[], regions: "all" | readonly string[]): LaneScope {
  return {
    accounts: new Set(accounts),
    regions: new Set(regions === "all" ? REGION_LABELS.filter((r) => r !== "global") : regions),
  };
}

/** The accounts the reader accepts events from, and the event context that knows them: one listing makes both. */
export interface LaneEstate {
  readonly accounts: readonly string[];
  readonly scope: LaneScope;
  readonly ectx: EventContext;
}

export function laneEstateOf(
  config: LoadedConfig,
  org: OrgResolution,
  hub: AccountId,
  generation: DeployRoleGeneration | null,
): LaneEstate {
  const set = resolveAccounts(config.config, org, hub).accounts;
  const accounts = set.map((a) => a.id as string);
  return {
    accounts,
    scope: laneScope(accounts, config.config.regions),
    ectx: {
      ...laneEventContext(
        config,
        hub,
        // A single-account install deploys no StackSet (run/collect.ts eventContextFor).
        config.config.org.mode === "none" ? [] : set.filter((a) => a.in_org).map((a) => a.id),
        generation,
        accounts,
      ),
      ...orgEventMembership(org, hub),
    },
  };
}

/** A new member account is watched within this long of joining; a listing that failed is read again sooner. */
export const LANE_ESTATE_REFRESH_MS = 5 * 60_000;
const LANE_ESTATE_RETRY_MS = 60_000;
const LANE_ESTATE_READ_MS = 20_000;

/**
 * Reads the organization again between cycles, so an account that joins needs no restart. Only a whole listing changes
 * the estate: a failed or partial one keeps the last, or a throttled read would stop watching every member.
 */
export function laneEstateRefresher(d: {
  readonly org: OrgResolution;
  readonly read: () => Promise<OrgResolution>;
  readonly estateOf: (org: OrgResolution) => LaneEstate;
  readonly clock: () => number;
  readonly log: Pick<ObsLog, "warn">;
}): { readonly current: () => LaneEstate; readonly refresh: () => Promise<void> } {
  // An account that is in no organization is a whole answer too: it has no members to list.
  const whole = (org: OrgResolution) => org.errors.length === 0 && (org.accounts !== null || org.mode === "none");
  let said = outcomeKey(null);
  let current = d.estateOf(d.org);
  let due = d.clock() + (whole(d.org) ? LANE_ESTATE_REFRESH_MS : 0);
  return {
    current: () => current,
    async refresh() {
      if (d.org.configured === "none" || d.clock() < due) return;
      let org: OrgResolution | null = null;
      let error: unknown = null;
      try {
        org = await d.read();
        const [first] = org.errors;
        if (first !== undefined) error = Object.assign(new Error(first.api), { name: first.code });
      } catch (e) {
        error = e;
      }
      if (org === null || !whole(org)) {
        due = d.clock() + LANE_ESTATE_RETRY_MS;
        // The cycle goes on with the last listing, so a lasting refusal is one line with its code, not one a minute.
        const failure: LaneFailure = { stage: "prepare", error };
        const key = outcomeKey(failure);
        if (key !== said) d.log.warn("lane.cycle.prepare_failed", { ...failureFields(failure, LANE_ESTATE_RETRY_MS) });
        said = key;
        return;
      }
      said = outcomeKey(null);
      current = d.estateOf(org);
      due = d.clock() + LANE_ESTATE_REFRESH_MS;
    },
  };
}

let stopping = false;

async function productionDeps(config: LoadedConfig, env: NodeJS.ProcessEnv, log: ObsLog): Promise<LaneWorkerDeps> {
  const home = resolveHomeRegion(env);
  const clients = new ClientFactory({ runId: ulid(Date.now()), env, requestHandler: createRequestHandler(env), log });
  const broker = new CredentialBroker({
    runId: ulid(Date.now()),
    partition: config.config.partition,
    stsRegion: home,
    spokeRoleName: config.config.spoke_role_name,
    clients,
    log,
    env,
  });
  const hub = await broker.hub();
  const sts = clients.client("sts", { region: home });
  // The cycle and lease timer can overlap. Share only the in-flight provider call.
  let refreshing: Promise<Credentials> | undefined;
  const provider = (): Promise<Credentials> => {
    refreshing ??= sts.config.credentials().finally(() => {
      refreshing = undefined;
    });
    return refreshing;
  };
  let creds: Credentials = await provider();
  const credentials = (): Credentials => creds;

  const [org, deployRoleGeneration] = await Promise.all([
    resolveOrg(clients, hub, config.config.org.mode),
    hubStackIn({ broker, clients, hub_account: hub.account, home_region: home })
      .then(deployGenerationOf)
      .catch(() => null),
  ]);
  const s3 = clients.client("s3", { account: hub.account, region: home });
  const state = new StateStore({ s3, bucket: config.config.state.bucket, instance_id: config.config.instance_id, log });
  const sqs = laneSqsClient({ region: home, credentials });
  const trail = cloudTrailClient({ region: home, credentials });
  const clock = (): number => Date.now();
  const estate = laneEstateRefresher({
    org,
    read: () => resolveOrg(clients, hub, config.config.org.mode, AbortSignal.timeout(LANE_ESTATE_READ_MS)),
    estateOf: (listing) => laneEstateOf(config, listing, hub.account, deployRoleGeneration),
    clock,
    log,
  });
  let ectx: EventContext = estate.current().ectx;
  const ceilingBytes = laneMemoryCeilingBytes(env);
  // the authority ledger the sweep folds, read with the same session before every cycle: the customer event rules and
  // the signed decoys come from it.
  const iam = clients.client("iam", { account: hub.account, region: home });
  const generation = config.config.authority.generation;
  const bucket = authorityBucket(hub.account, config.config.instance_id, generation);
  let principalSnapshot: { run: string; lookup: PrincipalLookup } | undefined;
  let fold: FoldState | null = null;
  let verified = false;
  const readFold = async (): Promise<FoldState> => {
    const f = await readAndFold({
      account: hub.account,
      instance_id: config.config.instance_id,
      generation,
      sources: (signal) => sdkSources(s3, iam, bucket, signal),
    });
    verified = f.state.degraded === null;
    if (verified) return f.state;
    return (await heldLkg(state, f, config.config.instance_id, generation).catch(() => null)) ?? f.state;
  };
  // A rule or full run change invalidates the cache. Keep only the picked hashes between cycles.
  let cached: { version: string; run: string; aliases: Aliases } | undefined;
  const custom = laneCustomRules({
    fold: () => Promise.resolve(fold),
    async references(ids, version) {
      const head = await state.getLedgerHead();
      if (!head) return null;
      if (cached?.run === head.run_id && cached.version === version) return cached;
      const held = await readHeldState(state, head, new Date(), new Set(EVIDENCE_KINDS));
      if (held.status !== "read") return null;
      const aliases = aliasesOf(held.evidence.filter((r) => ids.has(r.resource.stable_id_h)));
      cached = { version, run: head.run_id, aliases };
      return cached;
    },
    aggregates: () => state.getAggregates(),
    async principals() {
      const head = await state.getLedgerHead();
      if (!head) return null;
      if (principalSnapshot?.run === head.run_id) return principalSnapshot.lookup;
      const held = await readHeldState(state, head, new Date(), new Set(["iam.role", "iam.user"]));
      if (held.status !== "read") return null;
      principalSnapshot = { run: head.run_id, lookup: principalLookup(held.evidence) };
      return principalSnapshot.lookup;
    },
    readCalls: () => currentReadCalls(state, config.config, Date.now()),
    log,
  });
  // EKS mounts the registry. ECS lane tasks refresh the scanner's hash-only match projection between cycles.
  const embersDir = resolvePaths({}, env).embersDir;
  const inventory = newestInventory(state);
  let extras: LaneRuleExtras = laneRuleExtrasFor(config, env, null, new Set());
  let rules = laneRuleContext(config, estate.current().accounts, hub, clock, extras, deployRoleGeneration);
  let reported = false;
  let emberScan: EmberScan | null = null;
  const refreshContext = async (): Promise<void> => {
    let embers = extras.embers === null ? null : { ...extras.embers };
    if (embers !== null) delete embers.controls;
    if (fold !== null) {
      const signed = ledgerPolicy(policyView(fold), fold).policy.assets.embers;
      const ecs = env.WARDEN_RUNTIME === "ecs";
      if (ecs && signed !== null) emberScan = (await latestEmberScan(state, generation).catch(() => null)) ?? emberScan;
      else emberScan = null;
      embers = laneEmbersOf(
        signed,
        signed === null || ecs ? null : readEmberSecret(embersDir),
        emberScan,
        verified ? fold.witness_records : undefined,
      );
    }
    const own = await inventory()
      .then((inv) => inventoryArns(inv, config.config.partition))
      .catch(() => extras.ownResourceArns);
    const baseline = await laneBaseline(state).catch(() => null);
    extras = { ...laneRuleExtrasFor(config, env, embers, own.size === 0 ? extras.ownResourceArns : own), baseline };
    const previous = rules.baselineGaps;
    rules = laneRuleContext(config, estate.current().accounts, hub, clock, extras, deployRoleGeneration);
    if (!reported || previous?.join() !== rules.baselineGaps?.join()) {
      reported = true;
      for (const check of rules.baselineGaps ?? []) log.warn("lane.baseline.unreadable", { check });
    }
  };
  // Member accounts' confirmation fetches go through the spoke role the sweep assumes; a member the broker cannot
  // assume stays unreachable, and says so.
  const spokeCreds = new Map<string, Credentials>();
  const trails = new Map<string, ReturnType<typeof cloudTrailClient>>();
  const refreshSpokes = (): Promise<void> =>
    refreshSpokeSessions(
      broker,
      estate.current().accounts.filter((a) => a !== hub.account),
      spokeCreds,
    );
  const trailFor = (account: string, region: string): ReturnType<typeof cloudTrailClient> | null => {
    const { scope } = estate.current();
    if (!scope.accounts.has(account) || !scope.regions.has(region)) return null;
    if (account !== hub.account && !spokeCreds.has(account)) return null;
    const key = `${account}/${region}`;
    let t = trails.get(key);
    if (t === undefined) {
      t =
        account === hub.account
          ? region === home
            ? trail
            : cloudTrailClient({ region, credentials })
          : cloudTrailClient({ region, credentials: () => spokeCreds.get(account) as Credentials });
      trails.set(key, t);
    }
    return t;
  };
  const lease = new LaneLease({
    ...(env.WARDEN_RUNTIME === "ecs" ? {} : { timing: EKS_LANE_TIMING }),
    api: await laneLeaseApi(env, {
      refresh: async () => {
        creds = await provider();
      },
      ecs: () =>
        s3LeaseApi({
          s3: s3Client({ region: home, credentials, expectedBucketOwner: hub.account }),
          bucket: config.config.state.bucket,
          instanceId: config.config.instance_id,
          name: "lane",
        }),
      eks: async () => leaseApi(await inClusterLeaseHttp(env)),
    }),
    identity: holderIdentity(env.HOSTNAME, randomBytes(4).toString("hex")),
    clock,
  });
  return {
    lease,
    embeddedEks: env.WARDEN_RUNTIME !== "ecs",
    store: laneStore(state),
    sqs,
    queues: laneQueues(hub.account, home),
    // Read once per cycle by the worker, after beforeCycle.
    get scope() {
      return estate.current().scope;
    },
    // The hub's trail with the hub session, a member's with the spoke session refreshed before every cycle; an account
    // the lane holds no session for is unreachable (said, never guessed).
    fetch: cloudTrailFetch(trailFor, clock),
    ruleContext: () => rules,
    async readTrail(event) {
      const client = trailFor(event.account, event.region);
      if (!client) return undefined;
      return await readLaneTrail(
        event,
        ectx.keyed,
        async () => {
          const head = await state.getLedgerHead();
          if (!head) return [];
          const prior = await readHeldState(state, head, new Date(clock()), new Set(["cloudtrail.trail"]));
          return prior.status === "read" ? prior.evidence : [];
        },
        client,
        clock,
      );
    },
    ownEndpoint: listedEndpoints(
      state,
      (id) => ectx.keyed(id),
      (head) => readHeldState(state, head, new Date(clock()), new Set(["ec2.vpc_endpoint"])),
    ),
    handOff: {
      events: () => ectx,
      // CloudFormation's sessions of the deploy role and the gate's windows in a cycle's held events (no genesis read).
      deploy:
        deployRoleGeneration === null
          ? null
          : deployIdentityOf({
              hub_account: hub.account,
              self_deploy: keyedDeployRoles(
                { partition: config.config.partition, hub_account: hub.account },
                ectx.keyed,
                roleKey,
                deployRoleGeneration,
              ),
            }),
      writer: state,
      prefix: state.prefix,
      instance_id: config.config.instance_id,
      get protectedArns() {
        return [...rules.ownPrincipalArns];
      },
    },
    clock,
    suffix: () => randomBytes(4).toString("hex"),
    memory: () => process.memoryUsage().rss,
    memoryCeilingBytes: ceilingBytes,
    beforeCycle: async () => {
      // Release per-cycle handle side-table so long-lived workers do not accumulate handles across cycles.
      creds = await provider();
      await estate.refresh();
      ectx = { ...estate.current().ectx, handles: new HandleTable() };
      verified = false;
      fold = await readFold().catch(() => null);
      await custom.refresh();
      await refreshContext();
      await refreshSpokes().catch(() => undefined);
    },
    custom: custom.source,
    timers: {
      every: (ms, f) => {
        const t = setInterval(f, ms);
        return () => clearInterval(t);
      },
      sleep: (ms) =>
        new Promise((r) => {
          setTimeout(r, ms);
        }),
    },
    stopping: () => stopping,
    log,
  };
}

export function makeLaneCommand(deps: LaneCommandDeps = {}): CommandHandler {
  return async (ctx) => {
    const config = ctx.config;
    if (config === undefined) throw new UsageError("live-event reader needs a loaded configuration");
    const env = ctx.env ?? process.env;
    process.once("SIGTERM", () => {
      stopping = true;
    });
    const d = await (deps.build ?? productionDeps)(config, env, ctx.log);
    const out = await runLane(d);
    // A clean stop (SIGTERM) is exit 0; reaching the memory ceiling exits FAILED (non-zero so ECS/K8s and health
    // checks record it as a fault), and a lost lease is PARTIAL so the worker restarts and waits for the lease again.
    const code =
      out.exit === "stopped" ? ExitCode.OK : out.exit === "memory_ceiling" ? ExitCode.FAILED : ExitCode.PARTIAL;
    return { kind: "exit", code };
  };
}

export const laneCommand: CommandHandler = makeLaneCommand();
