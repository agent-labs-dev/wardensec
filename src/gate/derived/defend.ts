import { a17ReadbackRecord, type CarriedDefend } from "../../authority/kernel/genesiscarry.js";
import type { Keeper } from "../../authority/kernel/keepers.js";
import {
  type DefendConfig,
  type DefendStatus,
  initialDefendProtected,
  signedDeployAssumers,
} from "../../authority/kernel/kinds/defend.js";
import { type Channel, confirmationAddress } from "../../authority/kernel/kinds/witness-channels.js";
import { clusterScopeRefusal } from "../../defend/cluster-scope.js";
import type { DeriveRefusal } from "../effective.js";
import { fenceWriterEnvironmentIssue, MAX_PROTECTED, protectedWithoutRoom } from "../fence-writer-environment.js";

// Defend after a signed `defend.enable` (-8, 2.4): what the bell deploys once the kernel's one Defend reading says a
// record turned Defend on, and what it turns off when a `defend.disable` takes effect.
//
// On, by a record, or by genesis's choice once the founder's A17 readback made it effective (A17, A17b and A17c
// ring this bell and read back their own stacks; the record behind a genesis choice is the genesis itself, and the id
// the gate's Subscribe carries is the A17 readback record, so ConfirmWatcherRule can tell it from any other Subscribe):
//   - wardensec-defend, the enclave and the verifier, in the hub account and home region;
//   - wardensec-member-defend, the hub account's own Defend hands, in the hub account and home region, with
//     DefendEnabled "yes", BlockSets from `defend.settings.block_sets` and ProtectedPrincipals from the break-glass
//     identities, the signed deploy assumers and the protected identities in effect, each as its exact ARN (member
//     accounts are the StackSet's,: defend-targets.ts). A keeper protects an identity by its unique id; the gate
//     resolves each one through its own IAM read, and refuses (GATE_PARAM_NOT_READ) when one does not resolve, so
//     Defend is never first turned on with a protected identity missing from the fence writer's own refusal. The
//     refusal carries what stands without it, for a Defend that is already on (reconcile.ts);
//   - wardensec-defend-cluster for every cluster in the effective Defend scope that is in the hub account (in its own
//     Region) but is not the resident cluster: the resident cluster's access entry is the cluster
//     stack's own, so a second stack for it would fail on the duplicate access entry;
//   - the cluster stack's DefendEnabled "yes" when the resident cluster is in the effective Defend scope, so a later
//     drive of that stack does not strip Defend's access entry;
//   - each confirmed keeper's confirmation address (the `confirm: true` notice channel, else that keeper's first) as an
//     e-mail subscription of the confirm topic, confirmed with AuthenticateOnUnsubscribe so a mail scanner that follows
//     the unsubscribe link removes nothing. Only an address proved against its channel's fingerprint is used;
//   - the first keeper's address on the pager topic too, while no `alarm` e-mail channel is proved; kept after.
//
// Off, by an applied `defend.disable`: no stack is deleted or created. The member-defend and cluster stacks that exist
// get DefendEnabled "no", which drops the act role but no containment policy; the Defend stack and the subscriptions
// stay.
//
// Pending, cancelled or never signed: nothing. Every value is derived from the fold and the gate's own proofs; the
// estate facts a template also needs (the hub VPC, the enclave's outputs, the signed verifier zip) are in none of
// `params`: every other parameter of the template is the deploy port's to read, never anyone's to type.

export const CONFIRM_TOPIC = "wardensec-defend-confirm";
/** wardensec-hub.yaml PagerTopic. */
export const PAGER_TOPIC = "wardensec-pager";
/**
 * The User-Agent prefix of the gate's Subscribe to the confirm topic, followed by DefendDeploy.applied_id.
 * wardensec-defend.yaml ConfirmWatcherRule pages on any Subscribe not made by the gate's role with this prefix.
 */
export const CONFIRM_SUBSCRIBE_AGENT = "wardensec-gate/defend-apply/";
export const DEFEND_STACK_NAME = "wardensec-defend";
export const MEMBER_DEFEND_STACK_NAME = "wardensec-member-defend";
export const CLUSTER_STACK_NAME = "wardensec-cluster";
export const DEFEND_CLUSTER_PREFIX = "wardensec-defend-cluster-";

export { MAX_PROTECTED };

const IAM_ARN = /^arn:aws(-[a-z]+)*:iam::[0-9]{12}:(role|user)\/[A-Za-z0-9_+=,.@/-]{1,512}$/;
const CLUSTER_ARN =
  /^arn:aws(?:-[a-z]+)*:eks:([a-z]{2}(?:-[a-z]+)+-[0-9]):([0-9]{12}):cluster\/([A-Za-z0-9][A-Za-z0-9_-]{0,99})$/;

export type DefendStackKind = "defend" | "member-defend" | "defend-cluster" | "cluster";

/** One stack the bell drives for Defend. */
export interface DefendStackPlan {
  readonly kind: DefendStackKind;
  readonly stack_name: string;
  readonly file: string;
  readonly account: string;
  readonly region: string;
  /** Whether the bell may create it when absent; otherwise a stack that does not exist is left alone. */
  readonly create: boolean;
  /** The values derived from the effective Defend configuration. */
  readonly params: Readonly<Record<string, string>>;
}

/** One confirmation address to subscribe to the confirm topic (or the pager). */
export interface ConfirmSubscriptionPlan {
  readonly topic: typeof CONFIRM_TOPIC | typeof PAGER_TOPIC;
  readonly protocol: "email";
  /** The proved address, lower-cased. Never journalled or logged. */
  readonly endpoint: string;
  readonly keeper_id: string;
  readonly channel_id: string;
  readonly authenticate_on_unsubscribe: true;
}

export interface DefendDeploy {
  readonly enabled: "yes" | "no";
  /** The `defend.enable` or `defend.disable` this applies; the genesis hash for genesis's choice. */
  readonly record_sha256: string;
  /**
   * The id the gate's Subscribe carries: the applied record's hash, or for genesis's choice the A17 readback record
   * bound to that genesis. wardensec-defend.yaml ConfirmWatcherRule pages on a Subscribe without it.
   */
  readonly applied_id: string;
  readonly stacks: readonly DefendStackPlan[];
  readonly subscriptions: readonly ConfirmSubscriptionPlan[];
  /** Confirmation channels whose address the gate could not prove: their keepers are not subscribed yet. */
  readonly unproved: readonly string[];
  /** The keepers behind `unproved`, and the confirmed keepers with no e-mail confirmation address at all. */
  readonly unproved_keepers?: readonly string[];
  readonly no_address_keepers?: readonly string[];
  /** Clusters in the effective Defend scope outside the hub account: not the gate's to deploy. */
  readonly elsewhere: readonly string[];
  /** the first keeper's address on the pager topic; `subscribe` only while no alarm e-mail channel is proved. */
  readonly pager?: { readonly plan: ConfirmSubscriptionPlan; readonly subscribe: boolean } | null;
}

export interface DefendDeployInput {
  readonly defend: DefendStatus;
  readonly hub_account_id: string | null;
  readonly home_region: string | null;
  readonly own_cluster_arn: string | null;
  readonly on_ecs?: boolean;
  readonly keepers: readonly Pick<Keeper, "keeper_id" | "state">[];
  readonly channels: readonly Channel[];
  /** Each e-mail channel's address, only where it was proved against the channel's fingerprint. */
  readonly channel_addresses: ReadonlyMap<string, string>;
  /**
   * The hub account's IAM roles and users by unique id (RoleId / UserId → ARN), as the gate read them this run; null
   * when the read failed or was not made.
   */
  readonly principal_arns: ReadonlyMap<string, string> | null;
  /** Position 0's record hash (the fold's `install.genesis_hash`); null before genesis or when unread. */
  readonly genesis_hash?: string | null;
  /** The keeper genesis founded; null or absent when unknown. */
  readonly first_keeper?: string | null;
}

/** The member-defend values that keep the signed identities out of the fence writer's reach. */
export interface WriterProtection {
  readonly BlockSets: "yes" | "no";
  readonly ProtectedPrincipals: string;
}

/** Why the fence writer's list was not derived, and what a Defend that is already on may go by. */
export interface ProtectionRefusal extends DeriveRefusal {
  /** The list is longer than the stack holds: a shorter signed list clears it. */
  readonly oversized?: true;
  /** The signed identities a complete IAM read of the hub account does not hold. Absent when the read failed. */
  readonly unresolved?: readonly string[];
  /** The values without them, or null when no protected identity is left to verify. */
  readonly verified?: WriterProtection | null;
}

/** A refusal to derive Defend's deployment; `standing` is the deployment without the `unresolved` identities. */
export interface DefendRefusal extends Omit<ProtectionRefusal, "verified"> {
  readonly standing?: DefendDeploy;
}

const notRead = (detail: string): DeriveRefusal => ({ refusal: "GATE_PARAM_NOT_READ", detail });

/** Keep the signed break-glass identities, deploy assumers and protected identities out of the fence writer's reach. */
export function defendWriterProtection(
  config: Pick<DefendConfig, "breakglass" | "protected" | "settings">,
  principalArns: ReadonlyMap<string, string> | null,
  installerArn: string,
  hasMembers = false,
): WriterProtection | ProtectionRefusal {
  const named = [...config.breakglass, ...(signedDeployAssumers(config) ?? [])];
  const wanted = named.map(({ arn }) => arn);
  const unresolved: string[] = [];
  const unusable: string[] = [];
  for (const id of config.protected) {
    if (IAM_ARN.test(id)) {
      wanted.push(id);
      continue;
    }
    const arn = principalArns?.get(id);
    if (arn === undefined) unresolved.push(id);
    else if (!IAM_ARN.test(arn)) unusable.push(id);
    else wanted.push(arn);
  }
  // The account holds this identity, so leaving it out would expose it: nothing is offered without it.
  if (unusable.length > 0) {
    return notRead(
      `protected identity ${unusable.join(", ")} is in this account, but the session cutoff writer cannot take its ARN, so it cannot be told to spare it`,
    );
  }
  if (unresolved.length > 0) {
    const refusal = notRead(
      `not read: the ARN of protected identity ${unresolved.join(", ")}, so the session cutoff writer cannot be told to spare it`,
    );
    if (principalArns === null) return refusal;
    if (wanted.length === 0) return { ...refusal, unresolved, verified: null };
    const resolved = config.protected.filter((id) => !unresolved.includes(id));
    const rest = defendWriterProtection({ ...config, protected: resolved }, principalArns, installerArn, hasMembers);
    if (!("refusal" in rest)) return { ...refusal, unresolved, verified: rest };
    if (rest.unresolved === undefined) return rest;
    return { ...refusal, unresolved: [...unresolved, ...rest.unresolved], verified: null };
  }
  if (!wanted.every((a) => IAM_ARN.test(a))) {
    return { refusal: "GATE_TEMPLATE_SHAPE", detail: "a protected principal is not a role or user ARN" };
  }
  const liveArns = new Set(principalArns?.values());
  // Watch installs can enable Defend after founding. If no protected identity was signed during setup, the
  // installed administrator entry role supplies the default only when this account's IAM read proves it exists.
  if (wanted.length === 0 && liveArns.has(installerArn)) wanted.push(installerArn);
  const protectedArns = [...new Set(wanted)].sort();
  if (protectedArns.length === 0) {
    return notRead("Defend needs at least one verified protected IAM principal before it can enable session cutoff");
  }
  if (protectedArns.length > MAX_PROTECTED) {
    return {
      refusal: "GATE_TEMPLATE_SHAPE",
      detail: `the member-defend stack has room for ${MAX_PROTECTED} protected principals`,
      oversized: true,
    };
  }
  const protectedPrincipals = protectedArns.join(",");
  const sizeIssue = fenceWriterEnvironmentIssue(protectedPrincipals, hasMembers);
  if (sizeIssue !== null) return { refusal: "GATE_TEMPLATE_SHAPE", detail: sizeIssue, oversized: true };
  // A previously signed ARN may have been removed or reused. At least one protected principal must still resolve
  // from the hub's IAM inventory. Where a signed entry includes a unique ID, an ARN match alone is insufficient.
  const namedArns = new Set(named.map(({ arn }) => arn));
  if (
    !named.some(({ arn, unique_id }) => principalArns?.get(unique_id) === arn) &&
    !protectedArns.some((arn) => !namedArns.has(arn) && liveArns.has(arn))
  ) {
    const unverified = "Defend could not verify a protected IAM principal in this installation";
    return principalArns === null
      ? notRead(`${unverified}: its IAM roles and users could not be read`)
      : { ...notRead(unverified), unresolved: protectedArns, verified: null };
  }
  return {
    BlockSets: config.settings.block_sets === true ? "yes" : "no",
    ProtectedPrincipals: protectedPrincipals,
  };
}

/** The writer's values for a Turn on, and the signed identities they leave out: whoever signs is told each one. */
export interface ReenableProtection {
  readonly values: WriterProtection;
  readonly omitted: readonly string[];
}

/**
 * The writer's values for a Defend that was on before: an identity since deleted, or one in a member account, does not
 * keep it from being turned on again while another protected identity is verified. A first enable refuses instead.
 */
export function protectionForReenable(
  protection: WriterProtection | ProtectionRefusal,
  wasOn: boolean,
): ReenableProtection | ProtectionRefusal {
  if (!("refusal" in protection)) return { values: protection, omitted: [] };
  const { verified, unresolved = [] } = protection;
  return wasOn && verified ? { values: verified, omitted: unresolved } : protection;
}

/** Why a choice's protected list cannot be deployed, naming each identity without room; null when all fit. */
export function protectedListFull(choice: CarriedDefend, hub: string): string | null {
  const { breakglass, other } = choice.settings;
  const over = protectedWithoutRoom(
    {
      named: [...breakglass, ...(signedDeployAssumers({ settings: other }) ?? [])],
      ids: initialDefendProtected(other),
    },
    choice.scope.accounts.some((account) => account !== hub),
  );
  return over.length === 0
    ? null
    : `The protected list signed before Defend was turned off holds more than the stack takes (${MAX_PROTECTED} identities, 4,096 bytes). Turning Defend on would lose: ${over.join(", ")}. Take identities off the list under Settings, Defend, Turn on.`;
}

/** What the bell deploys for Defend in this fold, a refusal when it cannot derive it, or null when nothing. */
export function defendDeploy(i: DefendDeployInput): DefendDeploy | DefendRefusal | null {
  const on = i.defend.on;
  const off = on === null && i.defend.off_by !== null;
  if (on !== null && on.source === "record" && on.by === null) return null;
  if (on === null && !off) return null;
  // Genesis's choice is on only once the A17 readback is recorded (the kernel's one reading); its record is the
  // genesis, and its Subscribe carries the readback record bound to it.
  let by: string;
  let appliedId: string;
  if (on === null) {
    by = i.defend.off_by as string;
    appliedId = by;
  } else if (on.source === "record") {
    by = on.by as string;
    appliedId = by;
  } else {
    const g = i.genesis_hash ?? null;
    const readback = g === null ? null : a17ReadbackRecord(g);
    if (g === null || readback === null)
      return notRead("not read: the first-signature hash the A17 readback is bound to");
    by = g;
    appliedId = readback;
  }
  const hub = i.hub_account_id;
  const region = i.home_region;
  if (hub === null || !/^[0-9]{12}$/.test(hub)) return notRead("not read: the hub account");
  if (region === null) return notRead("not read: the home region");
  const hasCluster = i.on_ecs !== true;
  const incompatible = clusterScopeRefusal(hasCluster, on?.scope.clusters ?? []);
  if (incompatible !== null) return { refusal: "GATE_OP_UNAVAILABLE", detail: incompatible };
  const own = i.own_cluster_arn === null ? null : CLUSTER_ARN.exec(i.own_cluster_arn);

  const member = (enabled: "yes" | "no", params: Record<string, string>, create: boolean): DefendStackPlan => ({
    kind: "member-defend",
    stack_name: MEMBER_DEFEND_STACK_NAME,
    file: "wardensec-member-defend.yaml",
    account: hub,
    region,
    create,
    params: { DefendEnabled: enabled, FencePolicyArn: "", MemberExecutionRoleName: "", ...params },
  });
  const cluster = (enabled: "yes" | "no"): DefendStackPlan => ({
    kind: "cluster",
    stack_name: CLUSTER_STACK_NAME,
    file: "wardensec-cluster.yaml",
    account: hub,
    region,
    create: false,
    params: { DefendEnabled: enabled },
  });

  if (on === null) {
    // defend.disable: deletes nothing, creates nothing, subscribes nobody.
    return {
      enabled: "no",
      record_sha256: by,
      applied_id: appliedId,
      stacks: [member("no", {}, false), ...(hasCluster ? [cluster("no")] : [])],
      subscriptions: [],
      unproved: [],
      elsewhere: [],
    };
  }

  const protection = defendWriterProtection(
    on,
    i.principal_arns,
    `arn:aws:iam::${hub}:role/Wardensec-Installer`,
    on.scope.accounts.some((account) => account !== hub),
  );
  const refused = "refusal" in protection ? protection : null;
  if (refused !== null && refused.unresolved === undefined) return refused;
  // With no protected identity left to verify, the stack keeps the list and block sets it was last given.
  const protectedParams = "refusal" in protection ? (protection.verified ?? {}) : protection;

  const stacks: DefendStackPlan[] = [
    {
      kind: "defend",
      stack_name: DEFEND_STACK_NAME,
      file: "wardensec-defend.yaml",
      account: hub,
      region,
      create: true,
      // Only Defend's writes in the accounts of its effective scope page (the stack's rule on the trail bus).
      params: { DefendAccounts: [...new Set(on.scope.accounts)].sort().join(",") },
    },
    member(
      "yes",
      {
        HubAccountId: hub,
        HubRegion: region,
        ...protectedParams,
      },
      true,
    ),
  ];
  const elsewhere: string[] = [];
  let resident = false;
  for (const arn of [...new Set(on.scope.clusters)].sort()) {
    const m = CLUSTER_ARN.exec(arn);
    if (m === null) continue;
    if (own !== null && arn === own[0]) {
      resident = true;
      continue;
    }
    // a cluster of the hub account in any Region gets its stack there; another account's is not the gate's.
    if (m[2] !== hub) {
      elsewhere.push(arn);
      continue;
    }
    stacks.push({
      kind: "defend-cluster",
      stack_name: `${DEFEND_CLUSTER_PREFIX}${m[3]}`,
      file: "wardensec-defend-cluster.yaml",
      account: hub,
      region: m[1] as string,
      create: true,
      // Not the resident cluster: the verifier reaches it at its public endpoint, so no ingress rule.
      params: { ClusterName: m[3] as string, ClusterSecurityGroupId: "", VerifierSecurityGroupId: "" },
    });
  }
  // The cluster stack's DefendEnabled follows the resident cluster's place in the Defend scope, every run, explicitly.
  if (hasCluster) stacks.push(cluster(resident ? "yes" : "no"));

  const subscriptions: ConfirmSubscriptionPlan[] = [];
  const unproved: string[] = [];
  const unprovedKeepers: string[] = [];
  const noAddress: string[] = [];
  for (const k of [...i.keepers].filter((x) => x.state === "confirmed").sort(byId)) {
    const c = confirmationAddress(i.channels, k.keeper_id);
    if (c === null || c.kind !== "email") {
      noAddress.push(k.keeper_id);
      continue;
    }
    const address = i.channel_addresses.get(c.channel_id);
    if (address === undefined) {
      unproved.push(c.channel_id);
      unprovedKeepers.push(k.keeper_id);
      continue;
    }
    if (subscriptions.some((s) => s.endpoint === address)) continue;
    subscriptions.push({
      topic: CONFIRM_TOPIC,
      protocol: "email",
      endpoint: address,
      keeper_id: k.keeper_id,
      channel_id: c.channel_id,
      authenticate_on_unsubscribe: true,
    });
  }
  const firstChannel =
    i.first_keeper == null || !i.keepers.some((k) => k.keeper_id === i.first_keeper && k.state === "confirmed")
      ? null
      : confirmationAddress(i.channels, i.first_keeper);
  const firstAddress = firstChannel === null ? undefined : i.channel_addresses.get(firstChannel.channel_id);
  const first =
    firstChannel === null || firstAddress === undefined || i.first_keeper == null
      ? undefined
      : ({
          topic: PAGER_TOPIC,
          protocol: "email",
          endpoint: firstAddress,
          keeper_id: i.first_keeper,
          channel_id: firstChannel.channel_id,
          authenticate_on_unsubscribe: true,
        } as const);
  const alarmProved = i.channels.some(
    (c) => c.kind === "email" && c.role === "alarm" && i.channel_addresses.has(c.channel_id),
  );
  const deploy: DefendDeploy = {
    enabled: "yes",
    record_sha256: by,
    applied_id: appliedId,
    stacks,
    subscriptions,
    unproved,
    unproved_keepers: unprovedKeepers,
    no_address_keepers: noAddress,
    elsewhere,
    pager: first === undefined || firstChannel?.kind !== "email" ? null : { plan: first, subscribe: !alarmProved },
  };
  if (refused === null) return deploy;
  const { refusal, detail, unresolved = [] } = refused;
  return { refusal, detail, unresolved, standing: deploy };
}

const byId = (a: { keeper_id: string }, b: { keeper_id: string }) =>
  a.keeper_id < b.keeper_id ? -1 : a.keeper_id > b.keeper_id ? 1 : 0;
