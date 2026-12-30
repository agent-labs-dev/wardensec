import { createHash } from "node:crypto";
import type { FoldState } from "../authority/kernel/fold.js";
import { channelFingerprint, genesisChannels, normaliseAddress } from "../authority/kernel/genesis.js";
import { a17ReadbackRecord } from "../authority/kernel/genesiscarry.js";
import { POLICY_DEFAULTS, POLICY_KEY_TABLE } from "../authority/kernel/policykeys.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { inEffectOrder } from "./adoption-order.js";
import type { GateCode, GateStack } from "./api.js";
import type { SignedRouteFold } from "./derived/agent-models.js";
import { type DefendDeploy, type DefendRefusal, defendDeploy } from "./derived/defend.js";
import { defendTargets } from "./derived/defend-targets.js";

// The effective state the bell drives the install to.
//
// For every policy row that `applies: "gate"`: the signed value, or, when no record is in effect, the default of the
// release the gate runs, which counts as signed by that release's newest effective adoption. A quieting that lapsed is
// back at its default here like any other change, so the next reconcile re-applies it. From those values, each derived
// parameter: the derivers are added by to, one per row family, and nobody signs a derived value directly. Every derived
// value names the records it came from, so the journal can say which records it applied.
//
// The gate runs the adopted release's code (moves the gate with each adoption), so the defaults compiled into this
// kernel are the adopted release's. Nothing here reads the network or a clock beyond `now_ms`.

export type { GateStack };

/**
 * Where a derived parameter lands: one of the hub's stacks, or `member`, the member template's stack in one account
 * and Region, named by the parameter's `account` and `region`. The bell drives the hub's stacks only; a member
 * parameter is applied by the member StackSet's driver, and until that lands its rows say GATE_OP_UNAVAILABLE.
 */
export type DerivedStack = GateStack | "member";

/** One gate row's effective value and the record that makes it so. */
export interface EffectiveRow {
  readonly key: string;
  readonly value: Json;
  readonly source: "signed" | "default";
  /** The `policy.change` (or genesis, for a value genesis carried) or, for a default, the adoption; null when none. */
  readonly record_sha256: string | null;
}

/** One stack parameter the gate derives from effective rows. */
export interface EffectiveParam {
  readonly stack: DerivedStack;
  readonly name: string;
  /** For a `member` parameter: the account and Region of the stack instance it belongs to. */
  readonly account?: string;
  readonly region?: string;
  readonly value: string;
  /** The rows it is derived from. */
  readonly rows: readonly string[];
}

/** What the gate read itself for this run, beside the fold. Null where it could not read it. */
export interface GateFacts {
  readonly home_region?: string | null;
  /** Warden's own cluster, from `ownClusterArn`; absent, genesis's hub facts alone. */
  readonly own_cluster_arn?: string | null;
  readonly on_ecs?: boolean;
  /** The account's enabled regions (account:ListRegions), sorted. */
  readonly enabled_regions?: readonly string[] | null;
  /** What opens each e-mail channel: its address and nonce, as stored for the gate; proved against the channel's fp. */
  readonly channel_openings?: ReadonlyMap<string, { readonly address: string; readonly nonce: string }>;
  /** Hosts proved by applied address stages and effective webhook channels. */
  readonly webhook_hosts?: readonly string[] | "unread" | "unproved";
  /** Addresses the hub's topics carry by another parameter (OwnerEmail, NoticeEmail, an e-mail pager), lower-cased. */
  readonly preserve_slots?: boolean;
  readonly fixed_addresses?: { readonly alert: readonly string[]; readonly notice: readonly string[] } | null;
  /**
   * The hub stack's live parameter values (DescribeStacks), as the gate read them this run; null when it could not
   * read them or the hub does not exist. Absent (a caller that drives no hub) reads as a hub with no values.
   */
  readonly hub_live?: Readonly<Record<string, string>> | null;
  /**
   * The EKS clusters the gate read, each with its authentication mode (DescribeCluster
   * `accessConfig.authenticationMode`, null when that read failed); null when the list could not be read.
   */
  readonly clusters?: readonly SeenCluster[] | null;
  /**
   * The member template's live parameter values per stack instance, keyed `<account>/<region>`; null where the gate
   * could not read them. A key that is absent was not read.
   */
  readonly member_live?: ReadonlyMap<string, Readonly<Record<string, string>> | null>;
  /**
   * The hub account's IAM roles and users by unique id (iam:ListRoles / iam:ListUsers: RoleId / UserId → ARN); null or
   * absent when the gate could not read them. Defend's protected identities are resolved through it.
   */
  readonly principal_arns?: ReadonlyMap<string, string> | null;
  /**
   * Whether the wardensec-defend stack exists and is settled (DescribeStacks: created, updated, or an update rolled
   * back), as the gate read it this run; null or absent when unread. The hub's DefendEnabled follows it.
   */
  readonly defend_stack?: boolean | null;
}

/**
 * Warden's own cluster: genesis's signed hub facts when it carries them, else the cluster the gate template names
 * (CLUSTER_ARN, the install's ClusterName in its own account and Region) for older installs.
 */
export function ownClusterArn(state: Pick<FoldState, "genesis">, configured: string | undefined): string | null {
  return state.genesis?.hub?.cluster_arn ?? (configured === undefined || configured === "" ? null : configured);
}

/** One EKS cluster the gate read, by its ARN, with its authentication mode or null when unread. */
export interface SeenCluster {
  readonly arn: string;
  readonly auth_mode: string | null;
}

/** A step AWS forces on a person, reported by a deriver instead of failing the reconcile. */
export interface GuidedStep {
  readonly check: "eks_access_entries";
  /** The cluster's ARN, as a closed-shape identifier the deriver validated. */
  readonly subject: string;
  readonly reason: "mode_config_map" | "cluster_unread";
}

/** What a deriver may read besides the rows: the install's own facts, from the fold and from the gate's reads. */
export interface DeriveContext {
  readonly signed_model_state?: SignedRouteFold;
  readonly hub_account_id: string | null;
  readonly home_region: string | null;
  readonly enabled_regions: readonly string[] | null;
  /** The effective egress hosts (genesis's `egress`, AM1 5), sorted. */
  readonly egress_hosts: readonly string[];
  readonly webhook_hosts?: GateFacts["webhook_hosts"];
  /** The hosts an effective outside model needs (genesis's planner endpoint), sorted. */
  readonly model_hosts: readonly string[];
  /** The effective `witness.channels`: empty before any is sealed. */
  readonly channels: NonNullable<FoldState["witness_records"]["channels"]>;
  /** Each e-mail channel's address, only where it was proved against the channel's fingerprint, by channel id. */
  readonly channel_addresses: ReadonlyMap<string, string>;
  /** E-mail channels whose address could not be proved: a deriver that needs them derives nothing. */
  readonly unproved_channels: readonly { readonly id: string; readonly opened: boolean }[];
  readonly preserve_slots?: boolean;
  readonly fixed_addresses: { readonly alert: readonly string[]; readonly notice: readonly string[] } | null;
  /** The record behind each of these: genesis, which carries them (an egress kind would name its own). */
  readonly genesis_sha256: string | null;
  /**
   * position 0's record hash, as the gate's mode reads it (main.ts `authorityListing`: SHA-256 of the stored bytes);
   * null before genesis. The gate stack's GenesisHash is set to it.
   */
  readonly genesis_hash: string | null;
  /** The hub's live parameter values; null when the gate could not read them this run. */
  readonly hub_live: Readonly<Record<string, string>> | null;
  /** Rows some record ever set (genesis's carry or a policy.change), lapsed or not: a row never signed is still the
   *  release's default and was never anybody's choice. */
  readonly signed_keys: ReadonlySet<string>;
  /**
   * Every value each gate row has had, or may have had, in effect: each applied change's value, lapsed or not, the
   * default wherever it may have stood (no change yet, a first change after genesis, or any change that lapses), and
   * the value now. What a "targets only grow" deriver unions.
   */
  readonly ever: ReadonlyMap<string, readonly Json[]>;
  /** The EKS cluster Warden runs in, from genesis's `install.hub`; null when genesis carries none. */
  readonly own_cluster_arn: string | null;
  readonly on_ecs?: boolean;
  /** The clusters the gate read this run; null when it could not read them. */
  readonly clusters: readonly SeenCluster[] | null;
  /** The member template's live values per `<account>/<region>`; absent or null where unread. */
  readonly member_live: ReadonlyMap<string, Readonly<Record<string, string>> | null>;
  /** Every value a key was ever set to by an applied change (genesis's carry or a policy.change), lapsed or not. */
  readonly history: (key: string) => readonly Json[];
}

/** A deriver that cannot compute its values from what the gate read: the rows' records are refused with this code. */
export interface DeriveRefusal {
  readonly refusal: GateCode;
  readonly detail: string;
}

/** One family of derived parameters, added by to. */
export interface Deriver {
  /** The rows it reads: a record of one of them is applied only when every parameter derived from it is. */
  readonly rows: readonly string[];
  derive(
    rows: ReadonlyMap<string, EffectiveRow>,
    ctx: DeriveContext,
  ): readonly EffectiveParam[] | DeriveRefusal | DeriveResult;
}

/** Parameters together with the guided steps that stand in for the values AWS would refuse. */
export interface DeriveResult {
  readonly params: readonly EffectiveParam[];
  readonly steps: readonly GuidedStep[];
}

export interface EffectiveState {
  readonly rows: readonly EffectiveRow[];
  readonly params: readonly EffectiveParam[];
  /** Rows no deriver in this gate reads: their records cannot be applied by it yet. */
  readonly underived: readonly string[];
  /** Rows whose deriver could not compute its values this run, with its word. */
  readonly refused: readonly { readonly rows: readonly string[]; readonly code: GateCode; readonly detail: string }[];
  /**
   * The accounts `wardensec-member-defend` runs on in: the signed Defend scope within the effective `scope.accounts`,
   * empty while Defend is off; null when Defend has never been on, so there is nothing to drive. Derived from
   * `scope.accounts` and the Defend records; a record of that row is applied only when these are.
   */
  readonly defend_targets: readonly string[] | null;
  /** Guided steps the derivers report this run: a person's step, never a refusal of the record. */
  readonly steps: readonly GuidedStep[];
  /**
   * (-8): the Defend stacks and confirm subscriptions an effective `defend.enable` deploys, or the DefendEnabled "no"
   * an effective `defend.disable` sets (derived/defend.ts); null when no Defend record is in effect (pending,
   * cancelled, never signed, or genesis's own choice, which A17 deploys).
   */
  readonly defend_deploy: DefendDeploy | DefendRefusal | null;
}

/** The policy rows the gate applies, in the kernel's table order. */
export const GATE_ROWS: readonly string[] = Object.freeze(
  Object.values(POLICY_KEY_TABLE)
    .filter((r) => r.applies === "gate")
    .map((r) => r.key),
);

type Fold = Pick<
  FoldState,
  | "policy"
  | "policy_changes"
  | "policy_by"
  | "decisions"
  | "install_records"
  | "install"
  | "genesis"
  | "witness_records"
  | "defend"
  | "roster"
> &
  Partial<Pick<FoldState, "a17_readback" | "status" | "degraded" | "head" | "trust">>;

const sortedSet = (xs: Iterable<string>): string[] => [...new Set(xs)].sort();

/** The newest effective adoption's record: genesis's when it is the one. */
function adoptionRecord(state: Fold): string | null {
  const newest = inEffectOrder(state.install_records.adoptions)
    .filter((a) => !a.below_floor)
    .at(-1);
  if (newest === undefined) return null;
  return newest.body_sha256 ?? genesisRecord(state);
}

function genesisRecord(state: Fold): string | null {
  return state.decisions.find((d) => d.kind === "genesis")?.body_sha256 ?? null;
}

/** The record behind a key's signed value now: the newest change that has not dropped out. */
function signedRecord(state: Fold, key: string, nowMs: number): string | null | undefined {
  const changes = state.policy_changes[key] ?? [];
  const by = state.policy_by[key] ?? [];
  for (let i = changes.length - 1; i >= 0; i -= 1) {
    const c = changes[i];
    if (c === undefined || (c.expires_ms !== undefined && c.expires_ms <= nowMs)) continue;
    // Only a policy change explicitly carried in authenticated genesis can use its record here.
    // Default release values have no such signature and must not be journalled as keeper actions.
    return by[i] ?? genesisRecord(state) ?? state.install?.genesis_body_sha256 ?? null;
  }
  return undefined;
}

/**
 * Every value one row has had, or may have had, in effect. A value row's change sets its value whole, so each applied
 * change's value is one; the default stood before a first change genesis did not carry, and may stand again after any
 * change that lapses. A change the gate cannot read is left out (the kernel admitted every one it applied).
 */
function everValues(state: Fold, key: string, now: Json): Json[] {
  const changes = state.policy_changes[key] ?? [];
  const by = state.policy_by[key] ?? [];
  const out: Json[] = [];
  const lapses = changes.some((c) => c?.expires_ms !== undefined);
  if (changes.length === 0 || by[0] !== null || lapses) out.push(POLICY_DEFAULTS[key] ?? null);
  for (const c of changes) {
    const change = (c as { change?: { op?: unknown; value?: Json } } | undefined)?.change;
    if (change?.op === "set" && change.value !== undefined) out.push(change.value);
  }
  out.push(now);
  return out;
}

/** The record behind a row's signed value at `nowMs`; undefined when no record sets it then (its default stands). */
const signedAt = (state: Fold, key: string, nowMs: number): string | null | undefined =>
  Object.hasOwn(state.policy, key) ? signedRecord(state, key, nowMs) : undefined;

/** everValues for a reader outside a derive. */
export function everInEffect(state: Fold, key: string, nowMs: number): Json[] {
  const now = signedAt(state, key, nowMs) !== undefined ? (state.policy[key] as Json) : (POLICY_DEFAULTS[key] ?? null);
  return everValues(state, key, now);
}

/** The effective state of one fold at `now_ms`. */
export function effectiveState(
  state: Fold,
  nowMs: number,
  facts: GateFacts = {},
  derivers: readonly Deriver[] = [],
): EffectiveState {
  const rowOf = (key: string): EffectiveRow => {
    const record = signedAt(state, key, nowMs);
    return record !== undefined
      ? { key, value: state.policy[key] as Json, source: "signed", record_sha256: record }
      : { key, value: POLICY_DEFAULTS[key] ?? null, source: "default", record_sha256: adoptionRecord(state) };
  };
  const rows: EffectiveRow[] = GATE_ROWS.map(rowOf);
  // A row a deriver reads that is not a gate row (llm.enabled and agents.models, which the agents also read at use) is
  // handed to the deriver either way, and is journalled only when a record set it: its default belongs to the adoption,
  // whose other rows a refusal here must not touch.
  const gate = new Set(GATE_ROWS);
  const extra = [...new Set(derivers.flatMap((d) => d.rows))].filter(
    (k) => !gate.has(k) && POLICY_DEFAULTS[k] !== undefined,
  );
  const byKey = new Map(rows.map((r) => [r.key, r]));
  for (const key of extra) {
    const r = rowOf(key);
    byKey.set(key, r);
    if (r.source === "signed") rows.push(r);
  }
  const endpoint = state.genesis?.model?.planner_endpoint;
  const channels = state.witness_records?.channels ?? [];
  const proved = new Map<string, string>();
  const unproved: { id: string; opened: boolean }[] = [];
  for (const c of channels) {
    if (c.kind !== "email") continue;
    const o = facts.channel_openings?.get(c.channel_id);
    const address = o === undefined ? null : normaliseAddress(o.address);
    if (o !== undefined && address !== null && channelFingerprint(c.channel_id, o.nonce, address) === c.fp) {
      proved.set(c.channel_id, address);
    } else unproved.push({ id: c.channel_id, opened: o !== undefined });
  }
  const onEcs = facts.on_ecs ?? state.genesis?.hub?.cluster_arn === null;
  const ctx: DeriveContext = {
    ...(state.status === undefined ||
    state.degraded === undefined ||
    state.head === undefined ||
    state.trust === undefined
      ? {}
      : {
          signed_model_state: {
            status: state.status,
            degraded: state.degraded,
            head: state.head,
            trust: state.trust,
            install: state.install,
            policy: state.policy,
            policy_changes: state.policy_changes,
          },
        }),
    hub_account_id: state.install?.hub_account_id ?? null,
    home_region: facts.home_region ?? state.genesis?.hub?.home_region ?? null,
    enabled_regions:
      facts.enabled_regions === undefined || facts.enabled_regions === null ? null : sortedSet(facts.enabled_regions),
    egress_hosts: sortedSet(state.genesis?.egress ?? []),
    webhook_hosts: facts.webhook_hosts,
    model_hosts: endpoint?.kind === "host" ? [endpoint.host] : [],
    channels,
    channel_addresses: proved,
    unproved_channels: unproved,
    preserve_slots: facts.preserve_slots === true,
    fixed_addresses:
      facts.fixed_addresses === null
        ? null
        : {
            alert: sortedSet((facts.fixed_addresses?.alert ?? []).map((a) => a.toLowerCase())),
            notice: sortedSet((facts.fixed_addresses?.notice ?? []).map((a) => a.toLowerCase())),
          },
    genesis_sha256: genesisRecord(state),
    genesis_hash: state.install?.genesis_hash ?? null,
    hub_live: facts.hub_live === undefined ? {} : facts.hub_live,
    signed_keys: new Set([...GATE_ROWS, ...extra].filter((k) => (state.policy_changes[k] ?? []).length > 0)),
    ever: new Map(rows.map((r) => [r.key, everValues(state, r.key, r.value)])),
    on_ecs: onEcs,
    own_cluster_arn: onEcs ? null : (state.genesis?.hub?.cluster_arn ?? facts.own_cluster_arn ?? null),
    clusters: facts.clusters === undefined ? null : facts.clusters,
    member_live: facts.member_live ?? new Map(),
    history: (key) =>
      (state.policy_changes[key] ?? []).flatMap((c) =>
        c.change !== undefined && Object.hasOwn(c.change, "value") ? [c.change.value as Json] : [],
      ),
  };
  const params: EffectiveParam[] = [];
  const refused: { rows: readonly string[]; code: GateCode; detail: string }[] = [];
  const steps: GuidedStep[] = [];
  const seen = new Set<string>();
  for (const d of derivers) {
    const out = d.derive(byKey, ctx);
    if (!Array.isArray(out) && "refusal" in out) {
      const r = out as DeriveRefusal;
      refused.push({ rows: d.rows, code: r.refusal, detail: r.detail });
      continue;
    }
    const result: DeriveResult = Array.isArray(out)
      ? { params: out as readonly EffectiveParam[], steps: [] }
      : (out as DeriveResult);
    steps.push(...result.steps);
    for (const p of result.params) {
      const id = p.account === undefined ? `${p.stack}.${p.name}` : `${p.stack}.${p.name}@${p.account}/${p.region}`;
      if (seen.has(id)) throw new Error(`effective: two derivers set ${id}`);
      seen.add(id);
      params.push(p);
    }
  }
  const read = new Set(derivers.flatMap((d) => d.rows));
  // Defend's member targets: the kernel's one Defend reading gives the signed scope; the watch scope is the effective
  // row at this `now`, so a lapsed widening narrows Defend at the next reconcile.
  const defend = state.defend;
  const everOn = defend !== undefined && (defend.on !== null || defend.off_by !== null);
  const defend_targets = everOn
    ? defendTargets(defend.on?.signed_scope.accounts ?? null, byKey.get("scope.accounts")?.value)
    : null;
  // what an effective defend.enable deploys (or a defend.disable turns off), from the same one Defend reading.
  const defend_deploy =
    defend === undefined
      ? null
      : defendDeploy({
          defend,
          hub_account_id: ctx.hub_account_id,
          home_region: ctx.home_region,
          own_cluster_arn: ctx.own_cluster_arn,
          on_ecs: onEcs,
          keepers: state.roster?.keepers ?? [],
          channels,
          channel_addresses: proved,
          principal_arns: facts.principal_arns ?? null,
          genesis_hash: ctx.genesis_hash,
          // the keeper genesis founded: its owner channel names it exactly; else (a genesis without one) the
          // keeper of its first notice channel (genesiscarry.ts readChannels).
          first_keeper:
            state.genesis?.owner_channel?.keeper_id ??
            (state.genesis == null ? null : genesisChannels(state.genesis))?.find((c) => c.role === "notice")
              ?.keeper_id ??
            null,
        });
  // The hub's DefendEnabled renders the state bucket's Defend statements (the verifier's read and write, the console's
  // console/defend/* writes, the write-once denies) and the notifications that wake the verifier. It follows Defend:
  // "yes" once a Defend reading has ever been on (a defend.disable deletes nothing, so the verifier keeps its access to
  // the state it holds) and the wardensec-defend stack exists and is settled (the notifications name its function's
  // live alias, which must exist first: a failed or unfinished create would fail every hub update), and only while the
  // hub's ConsoleEnabled is "true" (the template's DefendNeedsTheConsole rule). Otherwise nothing is derived and the
  // hub keeps the value it has.
  if (everOn && facts.defend_stack === true && ctx.hub_live?.ConsoleEnabled === "true") {
    params.push({ stack: "hub", name: "DefendEnabled", value: "yes", rows: [] });
  }
  // once the fold holds this genesis's A17 readback, the hub keeps it; only the readback op sets it first.
  const readback = state.a17_readback === true ? a17ReadbackRecord(ctx.genesis_hash ?? "") : null;
  if (readback !== null) params.push({ stack: "hub", name: "A17Readback", value: readback, rows: [] });
  return {
    rows,
    params,
    underived: GATE_ROWS.filter((k) => !read.has(k)),
    refused,
    defend_targets,
    steps,
    defend_deploy,
  };
}

/** The value hash a stack parameter is compared by: SHA-256 of its UTF-8 text, lower-case hex (as install.params). */
export function paramSha256(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}
