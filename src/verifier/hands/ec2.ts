// The EC2 hands for instance isolation. Auto Scaling standby is asg.ts.
//
// - **Prepare** (`prepare_isolation_group`, once per VPC). The isolation group is found by its request tag
//   `wardensec:isolation=<vpc-id>`, or created with that tag; then its default egress rule is revoked. A sealed group
//   holds exactly zero rules. Any other rule, or a second group with the tag, is `IsolationGroupTampered`, and
//   nothing is changed. The group is never deleted: it is inert, and the step has no inverse.
// - **Tag first** (`tag_instance`). `wardensec:isolated=<act12>` on the instance: from that moment the hold SCP
//   refuses attaching or detaching interfaces, changing attributes or metadata options, and stopping or terminating
//   the instance, to all but the act and deploy roles.
// - **Recorded prior, under the hold.** The prior of `isolate_enis` is read only while the instance carries this act's
//   hold (otherwise the read throws and no intent is written): every attached interface and its groups, and the
//   sealed isolation group's id, as `{ IsolationGroupId, Enis: [{ NetworkInterfaceId, Groups }] }`.
// - **ENI tags, then the group swap** (`isolate_enis`). Interfaces are enumerated at execution. More than `MaxEnis`
//   (16) is `TooManyEnis` before any write, so the item compensates. An interface the prior did not record is
//   `EniNotRecorded`. Per interface, in id order: tag it with the hold, re-read its groups under that tag (a change
//   since the prior was recorded is `PriorChanged`: the inverse would restore a state that does not exist now), then
//   set its groups to the isolation group alone. Only a re-assertion of an isolation the ledger read back as holding
//   moves an interface out of a third group: the recorded prior is still what its undo restores.
// - **Metadata off** (`disable_metadata`, S26). Security groups do not filter the instance metadata service, so the
//   endpoint is turned off. Its prior, `{ HttpEndpoint }`, is read under the hold; `restore_metadata` turns it back on
//   only when it was on before and is still off. Only `HttpEndpoint` is ever set (CloudTrail checks exactly that).
// - **Inverses undo only Warden's own part.** `restore_eni_groups` sets an interface back to its recorded groups
//   only while it holds the isolation group alone, then removes our tag; `untag_instance` removes the hold only while
//   it is this act's. A target that is gone is `already` to an inverse; a recorded group that is gone is not
//   (`restorable`): the groups left are restored, and with none left the answer is `RecordedGroupMissing`.
// - **A host that is gone is not the whole item.** An interface can outlive its instance, still tagged and isolated.
//   Each recorded one is read by its id before the undo is called done; one that is left is `InterfaceRetained`, for
//   a person: the old record of the host is no authority to change an interface that may have a new owner.
// - **Back in service** (`host`). The host leaves standby only while it runs with every restore read back as in place,
//   as last sent. A later change by an operator is never written over, so it keeps the host in standby.
// - Every call observes first: done is `already` and nothing is written. Errors and read-back are common.ts's.
//
// The verifier is layer 0: the EC2 calls the hands make are restated in `Ec2Api`; src/awslite/svc/ec2.ts's Ec2Client
// is assignable to it. The act's `act12` reaches a tag only here, replacing the plan's ACT12_MARK (judge/plan.ts).

import { createHash } from "node:crypto";
import type { Json } from "../../authority/kernel/strictjson.js";
import { ACT12_MARK } from "../judge/plan.js";
import { MAX_DATA_ITEMS } from "../parse.js";
import type { CallAnswer, CallDraft, HostState } from "../reconcile.js";
import { Answer, answerOf, type Clock, type Hand, type Obj, RETAINED, readBackLoop } from "./common.js";

export interface Ec2Tag {
  readonly key: string;
  readonly value: string;
}
interface Page<T> {
  readonly items: readonly T[];
  readonly next: string | null;
}
type FilterName = "vpc-id" | "attachment.instance-id" | `tag:${string}`;
interface Filter {
  readonly name: FilterName;
  readonly values: readonly string[];
}
interface Instance {
  readonly ownerId?: string;
  readonly instanceId: string;
  readonly state?: string;
  readonly vpcId: string | null;
  readonly networkInterfaces: readonly {
    readonly networkInterfaceId: string;
    readonly groups?: readonly { readonly groupId: string }[];
  }[];
  readonly metadataOptions: {
    readonly state: string | null;
    readonly httpEndpoint: "enabled" | "disabled" | null;
  } | null;
  readonly tags: readonly Ec2Tag[];
}
interface Eni {
  readonly requesterManaged?: boolean;
  readonly interfaceType?: string | null;
  readonly ownerId?: string | null;
  readonly attachment?: { readonly instanceId: string | null } | null;
  readonly networkInterfaceId: string;
  readonly vpcId?: string | null;
  readonly groups: readonly { readonly groupId: string }[];
  readonly tags: readonly Ec2Tag[];
}
interface Rule {
  readonly ruleId: string;
  readonly isEgress: boolean;
  readonly ipProtocol: string;
  readonly cidrIpv4: string | null;
  readonly cidrIpv6: string | null;
  readonly prefixListId: string | null;
  readonly referencedGroupId: string | null;
}
type Written = Promise<unknown>;

/** The EC2 calls the hands make, restated from src/awslite/svc/ec2.ts. */
export interface Ec2Api {
  describeInstances(instanceIds: readonly string[], token: string | null): Promise<Page<Instance>>;
  describeNetworkInterfaces(
    q: { readonly ids?: readonly string[]; readonly filters?: readonly Filter[] },
    token: string | null,
  ): Promise<Page<Eni>>;
  describeSecurityGroups(
    q: { readonly ids?: readonly string[]; readonly filters?: readonly Filter[] },
    token: string | null,
  ): Promise<
    Page<{
      readonly ownerId?: string;
      readonly groupId: string;
      readonly vpcId: string | null;
      readonly tags: readonly Ec2Tag[];
    }>
  >;
  describeSecurityGroupRules(groupId: string, token: string | null): Promise<Page<Rule>>;
  createSecurityGroup(g: {
    readonly vpcId: string;
    readonly groupName: string;
    readonly description: string;
    readonly tags: readonly Ec2Tag[];
  }): Promise<{ readonly groupId: string | null }>;
  revokeSecurityGroupEgress(groupId: string, ruleIds: readonly string[]): Written;
  createTags(resourceIds: readonly string[], tags: readonly Ec2Tag[]): Written;
  deleteTags(
    resourceIds: readonly string[],
    tags: readonly { readonly key: string; readonly value?: string }[],
  ): Written;
  modifyNetworkInterfaceGroups(networkInterfaceId: string, groupIds: readonly string[]): Written;
  modifyInstanceMetadataOptions(
    instanceId: string,
    options: { readonly httpEndpoint: "enabled" | "disabled" },
  ): Written;
}

export interface Ec2HandPorts extends Clock {
  /** A client in `observe` mode: priors, live state and read-back. */
  readonly reader: Ec2Api;
  /** The client for one call, signed with the credentials of the session its intent recorded. */
  readonly writer: (call: Obj) => Ec2Api;
  /** The signed target instance id, used when a step's resource ARN names its VPC or one ENI. */
  readonly instanceId?: string;
  /** This install's id, from the verifier's own configuration. */
  readonly install: string;
  readonly nodeGroupHash?: string;
  readonly nodeGroups?: Json;
}

/**
 * Use the same live instance tags for planning and each forward write. Recovery must still be able to undo. Only a tag
 * with this install's exact id makes a host Warden's own: any other value, or the edge marker, could be set by anyone.
 */
export function assertIsolatable(
  tags: readonly Ec2Tag[],
  install: string,
  nodeGroupHash?: string,
  nodeGroups?: Json,
): void {
  for (const { key, value } of tags) {
    if (key === "wardensec:install" && value === install) throw new Answer("ProtectedTarget");
    if (key !== "eks:nodegroup-name" && key !== "wardensec.ai/node-group") continue;
    if (
      /^wardensec/i.test(value) ||
      createHash("sha256").update(value).digest("hex") === nodeGroupHash ||
      (nodeGroups !== undefined && (!Array.isArray(nodeGroups) || nodeGroups.includes(value)))
    )
      throw new Answer("ProtectedTarget");
  }
}

export const EC2_OPS = Object.freeze([
  "prepare_isolation_group",
  "tag_instance",
  "isolate_enis",
  "restore_eni_groups",
  "untag_instance",
  "disable_metadata",
  "restore_metadata",
] as const);
type Ec2Op = (typeof EC2_OPS)[number];

const INVERSE: Readonly<Partial<Record<Ec2Op, Ec2Op | null>>> = Object.freeze({
  prepare_isolation_group: null,
  tag_instance: "untag_instance",
  isolate_enis: "restore_eni_groups",
  disable_metadata: "restore_metadata",
});

/** The hold tag on the instance and on each of its interfaces (the action table's `hold.key`). */
export const ISOLATED_KEY = "wardensec:isolated";
/** The isolation group's tag; its value is the VPC id. */
export const ISOLATION_KEY = "wardensec:isolation";
export const ISOLATION_GROUP_NAME = "wardensec-isolation";
/** The most interfaces one act isolates. */
export const MAX_ENIS = 16;
const MAX_PAGES = 10;
const INSTANCE_ARN = /^arn:aws(?:-[a-z]+)*:ec2:[a-z0-9-]{1,32}:[0-9]{12}:instance\/(i-[0-9a-f]{8,17})$/;
const VPC_ARN = /^arn:aws(?:-[a-z]+)*:ec2:[a-z0-9-]{1,32}:[0-9]{12}:vpc\/(vpc-[0-9a-f]{8,17})$/;
const ENI_ARN = /^arn:aws(?:-[a-z]+)*:ec2:[a-z0-9-]{1,32}:[0-9]{12}:network-interface\/(eni-[0-9a-f]{8,17})$/;
const INSTANCE_ID = /^i-[0-9a-f]{8,17}$/;
const VPC_ID = /^vpc-[0-9a-f]{8,17}$/;
const SG_ID = /^sg-[0-9a-f]{8,17}$/;
const ENI_ID = /^eni-[0-9a-f]{8,17}$/;

function opOf(call: Obj): Ec2Op {
  const op = String(call.op);
  if (!(EC2_OPS as readonly string[]).includes(op)) throw new Answer("NotAnEc2Op");
  return op as Ec2Op;
}

/** The instance a call names: the `i-…` id of its instance ARN. */
export function instanceIdOf(call: Obj): string {
  const m = INSTANCE_ARN.exec(String(call.resource_arn));
  if (m === null) throw new Answer("BadResource");
  return m[1] as string;
}

const eniIdOf = (call: Obj): string | null => ENI_ARN.exec(String(call.resource_arn))?.[1] ?? null;

async function all<T>(fetch: (token: string | null) => Promise<Page<T>>): Promise<T[]> {
  const out: T[] = [];
  let token: string | null = null;
  for (let page = 0; page < MAX_PAGES; page++) {
    const p: Page<T> = await fetch(token);
    out.push(...p.items);
    token = p.next;
    if (token === null) return out;
  }
  throw new Error("too many pages");
}

const tagOf = (tags: readonly Ec2Tag[], key: string): string | null => tags.find((t) => t.key === key)?.value ?? null;
const groupIds = (e: Eni): string[] => e.groups.map((g) => g.groupId);
const same = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === b.length && [...a].sort().every((x, i) => x === [...b].sort()[i]);
/** AWS's errors for an instance or interface that does not exist: the target is gone, so its undo is done. */
const gone = (code: string): boolean => /^Invalid(InstanceID|NetworkInterfaceID)\.NotFound$/.test(code);
const GROUP_GONE = "InvalidGroup.NotFound";
/** The rule AWS gives every new group, the only one Warden revokes: any other means someone changed the group. */
const isDefault = (x: Rule): boolean =>
  x.isEgress &&
  x.ipProtocol === "-1" &&
  (x.cidrIpv4 === "0.0.0.0/0" || x.cidrIpv6 === "::/0") &&
  x.prefixListId === null &&
  x.referencedGroupId === null;
const isGoneError = (e: unknown): boolean => {
  if (e instanceof Answer || e === null || typeof e !== "object") return false;
  const x = e as { kind?: unknown; code?: unknown };
  return typeof x.code === "string" && gone(x.code) && (x.kind === "not_found" || x.kind === "client");
};

/** The recorded prior of `isolate_enis`, checked on the way out of the intent. */
interface EniPrior {
  readonly IsolationGroupId: string;
  readonly Enis: readonly { readonly NetworkInterfaceId: string; readonly Groups: readonly string[] }[];
}

function eniPrior(v: Json | undefined): EniPrior {
  const p = v as { IsolationGroupId?: unknown; Enis?: unknown } | null | undefined;
  if (p === null || typeof p !== "object" || typeof p.IsolationGroupId !== "string" || !Array.isArray(p.Enis))
    throw new Answer("NoRecordedPrior");
  if (!SG_ID.test(p.IsolationGroupId)) throw new Answer("NoRecordedPrior");
  for (const e of p.Enis as { NetworkInterfaceId?: unknown; Groups?: unknown }[]) {
    const ok =
      typeof e?.NetworkInterfaceId === "string" &&
      ENI_ID.test(e.NetworkInterfaceId) &&
      Array.isArray(e.Groups) &&
      e.Groups.length >= 1 &&
      e.Groups.length <= 16 &&
      e.Groups.every((g) => typeof g === "string" && SG_ID.test(g));
    if (!ok) throw new Answer("NoRecordedPrior");
  }
  return p as unknown as EniPrior;
}

/** Whether every named group exists: AWS refuses the whole read when one does not. */
async function groupsExist(api: Ec2Api, ids: readonly string[]): Promise<boolean> {
  try {
    const found = new Set((await all((next) => api.describeSecurityGroups({ ids }, next))).map((g) => g.groupId));
    return ids.every((id) => found.has(id));
  } catch (e) {
    if ((e as { code?: unknown } | null)?.code === GROUP_GONE) return false;
    throw e;
  }
}

/**
 * The prior a restore writes. A recorded group deleted since is left out and named in `MissingGroups`, so the intent,
 * the read-back and CloudTrail's check all hold the call to the same list. An interface with no group left keeps its
 * recorded list and stays isolated: Warden never picks a group for it.
 */
async function restorable(api: Ec2Api, recorded: EniPrior & { readonly Groups?: readonly string[] }): Promise<Json> {
  const ids = [...new Set(recorded.Enis.flatMap((e) => e.Groups))];
  const missing: string[] = [];
  if (!(await groupsExist(api, ids))) for (const id of ids) if (!(await groupsExist(api, [id]))) missing.push(id);
  if (missing.length === 0) return recorded as unknown as Json;
  const left = (groups: readonly string[]): readonly string[] => {
    const kept = groups.filter((g) => !missing.includes(g));
    return kept.length > 0 ? kept : groups;
  };
  return {
    ...recorded,
    ...(recorded.Groups === undefined ? {} : { Groups: left(recorded.Groups) }),
    Enis: recorded.Enis.map((e) => ({ ...e, Groups: left(e.Groups) })),
    // The ledger's lists hold 64; a group left off the list is still refused by AWS.
    MissingGroups: missing.slice(0, MAX_DATA_ITEMS),
  } as unknown as Json;
}

export type Ec2Hand = Hand;

export function ec2Hand(ports: Ec2HandPorts): Ec2Hand {
  function targetId(call: Obj, op: Ec2Op): string {
    const arn = String(call.resource_arn);
    const inst = INSTANCE_ARN.exec(arn)?.[1];
    if (inst !== undefined) {
      if (ports.instanceId !== undefined && ports.instanceId !== inst) throw new Answer("BadResource");
      return inst;
    }
    if (ports.instanceId === undefined || !INSTANCE_ID.test(ports.instanceId)) throw new Answer("BadResource");
    if (op === "prepare_isolation_group") {
      if (VPC_ARN.exec(arn)?.[1] !== vpcOf(call.params as Obj, "VpcId")) throw new Answer("BadResource");
      return ports.instanceId;
    }
    if ((op === "isolate_enis" || op === "restore_eni_groups") && ENI_ARN.test(arn)) return ports.instanceId;
    throw new Answer("BadResource");
  }

  async function instance(api: Ec2Api, id: string): Promise<Instance> {
    const found = (await api.describeInstances([id], null)).items.find((i) => i.instanceId === id);
    if (found === undefined) throw new Answer("InstanceUnread");
    // EC2 still lists a terminated instance for a while: it is gone, as its own answer will soon say.
    if (found.state === "terminated")
      throw Object.assign(new Error("terminated"), { kind: "not_found", code: "InvalidInstanceID.NotFound" });
    return found;
  }

  /** The instance, or null once EC2 says it is gone. */
  const hostOf = (api: Ec2Api, id: string): Promise<Instance | null> =>
    instance(api, id).catch((e) => {
      if (isGoneError(e)) return null;
      throw e;
    });

  async function forwardHost(api: Ec2Api, id: string): Promise<Instance> {
    const host = await instance(api, id);
    assertIsolatable(host.tags, ports.install, ports.nodeGroupHash, ports.nodeGroups);
    return host;
  }

  /** One interface by its id: null once EC2 says it is gone, undefined when the answer leaves it out. */
  async function eniById(api: Ec2Api, id: string): Promise<Eni | null | undefined> {
    try {
      const { items } = await api.describeNetworkInterfaces({ ids: [id] }, null);
      return items.find((e) => e.networkInterfaceId === id);
    } catch (e) {
      if (isGoneError(e)) return null;
      throw e;
    }
  }

  /** Whether none of a gone host's recorded interfaces is still held. An unread one throws; an unlisted one is not. */
  async function released(api: Ec2Api, act12: string, iso: string, recs: EniPrior["Enis"]): Promise<boolean> {
    for (const { NetworkInterfaceId: id } of recs) {
      const e = await eniById(api, id);
      if (e === null) continue;
      const tag = e && tagOf(e.tags, ISOLATED_KEY);
      if (e === undefined || tag === act12 || (tag === null && groupIds(e).includes(iso))) return false;
    }
    return true;
  }

  const enis = (api: Ec2Api, id: string): Promise<Eni[]> =>
    all((t) => api.describeNetworkInterfaces({ filters: [{ name: "attachment.instance-id", values: [id] }] }, t)).then(
      (xs) => xs.sort((a, b) => (a.networkInterfaceId < b.networkInterfaceId ? -1 : 1)),
    );

  function wholeEnis(host: Instance, live: readonly Eni[]): boolean {
    const expected = host.networkInterfaces.map((n) => n.networkInterfaceId).sort();
    return (
      expected.length > 0 &&
      new Set(expected).size === expected.length &&
      same(
        live.map((n) => n.networkInterfaceId),
        expected,
      )
    );
  }

  /** The VPC's isolation group: null when there is none; `IsolationGroupTampered` when there is more than one. */
  async function isolationGroup(api: Ec2Api, vpc: string): Promise<{ id: string; rules: Rule[] } | null> {
    const filters: Filter[] = [
      { name: "vpc-id", values: [vpc] },
      { name: `tag:${ISOLATION_KEY}`, values: [vpc] },
    ];
    const groups = (await all((t) => api.describeSecurityGroups({ filters }, t))).filter(
      (g) => g.vpcId === vpc && tagOf(g.tags, ISOLATION_KEY) === vpc,
    );
    if (groups.length > 1) throw new Answer("IsolationGroupTampered");
    const g = groups[0];
    if (g === undefined) return null;
    return { id: g.groupId, rules: await all((t) => api.describeSecurityGroupRules(g.groupId, t)) };
  }

  /** The sealed isolation group's id: exactly zero rules, or `IsolationGroupTampered`. */
  async function sealed(api: Ec2Api, vpc: string): Promise<string> {
    const g = await isolationGroup(api, vpc);
    if (g === null || g.rules.length > 0) throw new Answer("IsolationGroupTampered");
    return g.id;
  }

  /** The sealed group's id, or null when the group is gone, doubled or holds a rule: lost containment, not a failed read. */
  const intact = (api: Ec2Api, vpc: string): Promise<string | null> =>
    sealed(api, vpc).catch((e) => {
      if (e instanceof Answer) return null;
      throw e;
    });

  function vpcOf(params: Obj, key: "VpcId" | "Isolation"): string {
    const raw = String(params[key]);
    const vpc = key === "VpcId" ? raw : raw.startsWith(`${ISOLATION_KEY}=`) ? raw.slice(ISOLATION_KEY.length + 1) : "";
    if (!VPC_ID.test(vpc)) throw new Answer("BadParams");
    return vpc;
  }

  function maxEnis(params: Obj): number {
    const n = params.MaxEnis;
    if (typeof n !== "number" || !Number.isSafeInteger(n) || n < 1 || n > MAX_ENIS) throw new Answer("BadParams");
    return n;
  }

  /** Whether a forward call's effect is in place, read through `api`. */
  async function effect(api: Ec2Api, act_hash: string, call: Obj): Promise<boolean> {
    const op = opOf(call);
    const id = targetId(call, op);
    const params = call.params as Obj;
    const act12 = act_hash.slice(0, 12);
    switch (op) {
      case "prepare_isolation_group":
        return (await intact(api, vpcOf(params, "VpcId"))) !== null;
      case "tag_instance":
        return tagOf((await instance(api, id)).tags, ISOLATED_KEY) === act12;
      case "isolate_enis": {
        const held = await instance(api, id);
        const vpc = vpcOf(params, "Isolation");
        if (tagOf(held.tags, ISOLATED_KEY) !== act12 || held.vpcId !== vpc) return false;
        const iso = await intact(api, vpc);
        if (iso === null) return false;
        const live = await enis(api, id);
        if (!wholeEnis(held, live) || live.length > maxEnis(params)) return false;
        const eniId = eniIdOf(call);
        const check = eniId === null ? live : live.filter((e) => e.networkInterfaceId === eniId);
        return (
          (eniId === null || check.length === 1) &&
          check.every((e) => tagOf(e.tags, ISOLATED_KEY) === act12 && same(groupIds(e), [iso]))
        );
      }
      case "disable_metadata": {
        const metadata = (await instance(api, id)).metadataOptions;
        return metadata?.state === "applied" && metadata.httpEndpoint === "disabled";
      }
      case "restore_eni_groups": {
        const prior = eniPrior(call.recorded_prior);
        const eniId = eniIdOf(call);
        const recs = eniId === null ? prior.Enis : prior.Enis.filter((e) => e.NetworkInterfaceId === eniId);
        if (eniId !== null && recs.length !== 1) return false;
        const held = await hostOf(api, id);
        if (held === null) return released(api, act12, prior.IsolationGroupId, recs);
        const live = await enis(api, id);
        if (!wholeEnis(held, live)) return false;
        const liveById = new Map(live.map((e) => [e.networkInterfaceId, e]));
        const compensateRefused = (call.params as Obj | undefined)?.CompensateRefused === true;
        for (const rec of recs) {
          const e = liveById.get(rec.NetworkInterfaceId);
          if (e === undefined) {
            if ((await eniById(api, rec.NetworkInterfaceId)) === null) continue;
            return false;
          }
          const groupsOk = compensateRefused
            ? rec.Groups.includes(prior.IsolationGroupId) || !groupIds(e).includes(prior.IsolationGroupId)
            : same(groupIds(e), rec.Groups);
          if (!groupsOk || tagOf(e.tags, ISOLATED_KEY) === act12) return false;
        }
        return true;
      }
      case "restore_metadata": {
        const was = (call.recorded_prior as { HttpEndpoint?: Json } | null | undefined)?.HttpEndpoint;
        if (was !== "enabled" && was !== "disabled") return false;
        const held = await hostOf(api, id);
        if (held === null) return true;
        return held.metadataOptions?.state === "applied" && held.metadataOptions.httpEndpoint === was;
      }
      default:
        throw new Answer("NotAForwardOp");
    }
  }

  async function prepare(r: Ec2Api, w: Ec2Api, id: string, vpc: string): Promise<CallAnswer> {
    if ((await forwardHost(r, id)).vpcId !== vpc) return { outcome: "VpcMismatch" };
    let g = await isolationGroup(r, vpc);
    let created = false;
    if (g === null) {
      const made = await w.createSecurityGroup({
        vpcId: vpc,
        groupName: ISOLATION_GROUP_NAME,
        description: "Warden isolation group: it holds no rules",
        tags: [{ key: ISOLATION_KEY, value: vpc }],
      });
      const gid = made.groupId;
      if (gid === null || !SG_ID.test(gid)) throw new Error("CreateSecurityGroup answered no group id");
      created = true;
      g = { id: gid, rules: await all((t) => r.describeSecurityGroupRules(gid, t)) };
    }
    const defaults = g.rules.filter(isDefault);
    if (defaults.length !== g.rules.length) return { outcome: "IsolationGroupTampered" };
    if (defaults.length > 0) {
      await w.revokeSecurityGroupEgress(
        g.id,
        defaults.map((x) => x.ruleId),
      );
      created = true;
    }
    return { outcome: created ? "ok" : "already" };
  }

  async function isolate(r: Ec2Api, w: Ec2Api, act12: string, id: string, call: Obj): Promise<CallAnswer> {
    const params = call.params as Obj;
    const max = maxEnis(params);
    const heldInstance = await forwardHost(r, id);
    const prior = eniPrior(call.recorded_prior);
    if (tagOf(heldInstance.tags, ISOLATED_KEY) !== act12) return { outcome: "HoldNotInPlace" };
    const vpc = vpcOf(params, "Isolation");
    if (heldInstance.vpcId !== vpc) return { outcome: "VpcMismatch" };
    const iso = await sealed(r, vpc);
    if (iso !== prior.IsolationGroupId) return { outcome: "IsolationGroupTampered" };
    const live = await enis(r, id);
    if (live.length > max) return { outcome: "TooManyEnis" };
    const recorded = new Map(prior.Enis.map((e) => [e.NetworkInterfaceId, e.Groups]));
    const eniId = eniIdOf(call);
    const targets = eniId === null ? live : live.filter((e) => e.networkInterfaceId === eniId);
    if (
      !wholeEnis(heldInstance, live) ||
      (eniId !== null && targets.length !== 1) ||
      targets.some((e) => !recorded.has(e.networkInterfaceId))
    )
      return { outcome: "EniNotRecorded" };
    let wrote = false;
    for (const e of targets) {
      const held = tagOf(e.tags, ISOLATED_KEY);
      if (held !== null && held !== act12) return { outcome: "HoldTagConflict" };
      if (held === null) {
        await w.createTags([e.networkInterfaceId], [{ key: ISOLATED_KEY, value: act12 }]);
        wrote = true;
      }
      // Under the interface's own hold, its groups must still be what the intent recorded (or already ours), unless
      // the isolation was read back before: then whoever moved the interface reconnected a contained host.
      const now = await eniById(r, e.networkInterfaceId);
      if (!now) return { outcome: "EniNotRecorded" };
      if (same(groupIds(now), [iso])) continue;
      if (call.read_back_ok !== true && !same(groupIds(now), recorded.get(e.networkInterfaceId) ?? []))
        return { outcome: "PriorChanged" };
      await w.modifyNetworkInterfaceGroups(e.networkInterfaceId, [iso]);
      wrote = true;
    }
    return { outcome: wrote ? "ok" : "already" };
  }

  async function restoreGroups(r: Ec2Api, w: Ec2Api, act12: string, id: string, call: Obj): Promise<CallAnswer> {
    const prior = eniPrior(call.recorded_prior);
    const eniId = eniIdOf(call);
    const recs = eniId === null ? prior.Enis : prior.Enis.filter((e) => e.NetworkInterfaceId === eniId);
    if (eniId !== null && recs.length !== 1) return { outcome: "NoRecordedPrior" };
    const held = await hostOf(r, id);
    if (held === null)
      return { outcome: (await released(r, act12, prior.IsolationGroupId, recs)) ? "already" : RETAINED };
    const liveList = await enis(r, id);
    if (!wholeEnis(held, liveList)) return { outcome: "IncompleteEniRead" };
    const live = new Map(liveList.map((e) => [e.networkInterfaceId, e]));
    const missing = (call.recorded_prior as { MissingGroups?: readonly Json[] }).MissingGroups ?? [];
    let stranded = false;
    let wrote = false;
    for (const rec of recs) {
      const e = live.get(rec.NetworkInterfaceId);
      if (e === undefined) {
        if ((await eniById(r, rec.NetworkInterfaceId)) === null) continue;
        return { outcome: "IncompleteEniRead" };
      }
      const compensateRefused = (call.params as Obj | undefined)?.CompensateRefused === true;
      const current = groupIds(e);
      if (same(current, [prior.IsolationGroupId])) {
        if (rec.Groups.every((g) => missing.includes(g))) {
          stranded = true;
          continue;
        }
        if (!same(rec.Groups, [prior.IsolationGroupId])) {
          await w.modifyNetworkInterfaceGroups(rec.NetworkInterfaceId, rec.Groups);
          wrote = true;
        }
      } else if (!same(current, rec.Groups) && !compensateRefused) {
        // Current groups match neither the isolation group nor the recorded prior: never drop the hold or claim done.
        return { outcome: "PriorChanged" };
      }
      if (tagOf(e.tags, ISOLATED_KEY) === act12) {
        await w.deleteTags([rec.NetworkInterfaceId], [{ key: ISOLATED_KEY, value: act12 }]);
        wrote = true;
      }
    }
    if (stranded) return { outcome: "RecordedGroupMissing" };
    return { outcome: wrote ? "ok" : "already" };
  }

  async function run(act_hash: string, call: Obj): Promise<CallAnswer> {
    const op = opOf(call);
    const id = targetId(call, op);
    const params = call.params as Obj;
    // Reads go through the observe session; the step session holds only its writes.
    const r = ports.reader;
    const w = ports.writer(call);
    const act12 = act_hash.slice(0, 12);
    const already: CallAnswer = { outcome: "already" };
    switch (op) {
      case "prepare_isolation_group":
        return prepare(r, w, id, vpcOf(params, "VpcId"));
      case "tag_instance": {
        if (params.Key !== ISOLATED_KEY || params.Value !== ACT12_MARK) return { outcome: "BadParams" };
        const held = tagOf((await forwardHost(r, id)).tags, ISOLATED_KEY);
        if (held === act12) return already;
        if (held !== null) return { outcome: "HoldTagConflict" };
        await w.createTags([id], [{ key: ISOLATED_KEY, value: act12 }]);
        return { outcome: "ok" };
      }
      case "untag_instance": {
        if (tagOf((await instance(r, id)).tags, ISOLATED_KEY) !== act12) return already;
        await w.deleteTags([id], [{ key: ISOLATED_KEY, value: act12 }]);
        return { outcome: "ok" };
      }
      case "isolate_enis":
        return isolate(r, w, act12, id, call);
      case "disable_metadata": {
        if (params.HttpEndpoint !== "disabled") return { outcome: "BadParams" };
        const i = await forwardHost(r, id);
        if (tagOf(i.tags, ISOLATED_KEY) !== act12) return { outcome: "HoldNotInPlace" };
        if (i.metadataOptions?.httpEndpoint === "disabled") return already;
        await w.modifyInstanceMetadataOptions(id, { httpEndpoint: "disabled" });
        return { outcome: "ok" };
      }
      case "restore_metadata": {
        const prior = call.recorded_prior as { HttpEndpoint?: Json } | null | undefined;
        const was = prior?.HttpEndpoint;
        if (was !== "enabled" && was !== "disabled") return { outcome: "NoRecordedPrior" };
        const ep = (await instance(r, id)).metadataOptions?.httpEndpoint;
        if (ep !== "enabled" && ep !== "disabled") return { outcome: "MetadataUnread" };
        // Only an endpoint Warden turned off, and only while it is still off.
        if (was === "disabled") return ep === "disabled" ? already : { outcome: "PriorChanged" };
        if (ep !== "disabled") return already;
        await w.modifyInstanceMetadataOptions(id, { httpEndpoint: "enabled" });
        return { outcome: "ok" };
      }
      case "restore_eni_groups":
        return restoreGroups(r, w, act12, id, call);
    }
  }

  const hand: Hand = {
    async prior(act_hash: string, draft: CallDraft): Promise<Json | undefined> {
      const call = draft as unknown as Obj;
      const op = opOf(call);
      if (op === "prepare_isolation_group") {
        const g = await isolationGroup(ports.reader, vpcOf(draft.params, "VpcId"));
        return g === null ? undefined : { IsolationGroupId: g.id };
      }
      if (op === "restore_eni_groups") return restorable(ports.reader, eniPrior(draft.recorded_prior));
      if (op !== "isolate_enis" && op !== "disable_metadata") return undefined;
      const id = targetId(call, op);
      // Tag first: the prior is the state under this act's hold, or it is not recorded at all.
      const held = await instance(ports.reader, id);
      if (tagOf(held.tags, ISOLATED_KEY) !== act_hash.slice(0, 12)) {
        throw new Error("the instance is not under this action's hold");
      }
      if (op === "disable_metadata") {
        const now = held.metadataOptions?.httpEndpoint;
        if (now !== "enabled" && now !== "disabled") throw new Error("the metadata endpoint did not read");
        return { HttpEndpoint: now };
      }
      const vpc = vpcOf(draft.params, "Isolation");
      if (held.vpcId !== vpc) throw new Answer("VpcMismatch");
      const iso = await sealed(ports.reader, vpc);
      const live = await enis(ports.reader, id);
      if (!wholeEnis(held, live)) throw new Answer("EniNotRecorded");
      const eniId = eniIdOf(call);
      if (eniId !== null) {
        const e = live.find((x) => x.networkInterfaceId === eniId);
        if (e === undefined) throw new Answer("EniNotRecorded");
        const groups = groupIds(e);
        return { IsolationGroupId: iso, Groups: groups, Enis: [{ NetworkInterfaceId: eniId, Groups: groups }] };
      }
      return {
        IsolationGroupId: iso,
        Enis: live.map((e) => ({ NetworkInterfaceId: e.networkInterfaceId, Groups: groupIds(e) })),
      };
    },

    async call(act_hash: string, call: Obj): Promise<CallAnswer> {
      const inverse = !Object.hasOwn(INVERSE, String(call.op));
      try {
        return await run(act_hash, call);
      } catch (e) {
        const answer = answerOf(e, inverse, gone);
        return inverse && answer.outcome === GROUP_GONE ? { outcome: "RecordedGroupMissing" } : answer;
      }
    },

    async observe(act_hash: string, call: Obj): Promise<"effect" | "none"> {
      return (await effect(ports.reader, act_hash, call)) ? "effect" : "none";
    },

    async isolation(act_hash: string, call: Obj): Promise<"held" | "added" | "lost"> {
      const vpc = vpcOf(call.params as Obj, "Isolation");
      const iso = eniPrior(call.recorded_prior).IsolationGroupId;
      const group = await isolationGroup(ports.reader, vpc).catch((e) => {
        if (e instanceof Answer) return null;
        throw e;
      });
      // A group replaced, doubled or holding a rule Warden may not revoke cannot isolate the host as signed.
      if (group?.id !== iso || !group.rules.every(isDefault)) return "lost";
      const id = targetId(call, "isolate_enis");
      const attached = (await instance(ports.reader, id)).networkInterfaces.map((n) => n.networkInterfaceId);
      const live = await enis(ports.reader, id);
      const free = live.filter(
        (e) => tagOf(e.tags, ISOLATED_KEY) !== act_hash.slice(0, 12) || !same(groupIds(e), [iso]),
      );
      if (free.some((e) => attached.includes(e.networkInterfaceId))) return "added";
      const listed = live.map((e) => e.networkInterfaceId);
      if (!same(listed, attached)) throw new Error("the interface listings disagree");
      return "held";
    },

    async host(act_hash, item, entries): Promise<HostState | null> {
      const undo = new Map<Json | undefined, Obj>();
      for (const e of entries) {
        const c = e.call as Obj | undefined;
        if (e.act_hash !== act_hash || c?.item !== item) continue;
        if (e.kind === "revert_intent" && undo.has(c.step)) undo.set(c.step, c);
        if (e.kind === "intent" && /^(isolate_enis|disable_metadata)$/.test(String(c.op)) && !undo.has(c.step))
          undo.set(c.step, hand.inverse(act_hash, c) as unknown as Obj);
      }
      const [first] = undo.values();
      if (first === undefined) return null;
      const host = await hostOf(ports.reader, targetId(first, opOf(first)));
      if (host !== null && host.state !== "running") return "HostNotRunning";
      for (const c of undo.values())
        if (!(await effect(ports.reader, act_hash, c))) return host === null ? RETAINED : "RestoreUnverified";
      return host === null ? "TargetIdentityMissing" : "ready";
    },

    inverse(_act_hash: string, forward: Obj): CallDraft | null {
      const fop = String(forward.op);
      if (!Object.hasOwn(INVERSE, fop)) throw new RangeError("not a forward EC2 op");
      const op = INVERSE[fop as Ec2Op];
      if (op === null || op === undefined) return null;
      const prior = forward.recorded_prior;
      return {
        item: forward.item as number,
        step: forward.step as number,
        op,
        account: String(forward.account),
        region: String(forward.region),
        resource_arn: String(forward.resource_arn),
        params: op === "restore_metadata" ? {} : { Key: ISOLATED_KEY },
        ...(prior === undefined ? {} : { recorded_prior: prior }),
      };
    },

    async readBack(act_hash: string, forward: readonly Obj[]): Promise<boolean> {
      if (!(await readBackLoop(ports, forward, (c) => effect(ports.reader, act_hash, c)))) return false;
      const perEni = forward.filter((c) => c.op === "isolate_enis" && eniIdOf(c) !== null);
      if (perEni.length === 0) return true;
      const first = perEni[0] as Obj;
      const held = await instance(ports.reader, targetId(first, "isolate_enis"));
      return same(
        perEni.map((c) => eniIdOf(c) as string),
        held.networkInterfaces.map((n) => n.networkInterfaceId),
      );
    },
  };
  return Object.freeze(hand);
}
