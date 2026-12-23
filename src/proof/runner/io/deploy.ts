import { type ArenaOrder, type ArenaTemplate, arenaTemplate, checkArenaTemplate } from "../../arena.js";
import { placeF1 } from "../../cluster/canary.js";
import { OPERATOR_GROUP, RUN_LABEL } from "../../cluster/names.js";
import type { KubeObject } from "../../cluster/rbac.js";
import { clusterRunObjects } from "../../cluster/stack.js";
import { eventDataStoreName, eventDataStoreRequest } from "../../lake.js";
import { type MemberPlan, memberPack } from "../../member.js";
import { STOP_ROLE } from "../../module/names.js";
import { MODULE_PIECES } from "../../module.js";
import { checkRun, PROOF_PATH } from "../../names.js";
import { arenaStackName, type Launch, type StackParams } from "../../run-plan.js";
import { runSessionRoleArn } from "../session.js";
import type { Observed } from "../tick.js";
import { type ArmOrder, hubOf, windowArmed } from "./arm.js";
import type { ClusterAt, ClusterPort, CreateStackInput, SessionPorts } from "./ports.js";

// The `deploy` actuator and the `stack` observation. Everything is made as the run session (R1b), and only once the
// window's stop is armed. An arena template whose read-back bytes are not the order's sha256 is refused before
// anything is launched, and stacks are created by TemplateURL, never a body. A Lake store has termination protection
// off so teardown deletes it the same day. Proof-Stop gets its cluster access entry before the run's objects are
// applied, so a stop reaches the run's pods and bindings in the cluster.
// An order whose scope names any account but the hub is refused while Proof-Stop has no role in member accounts: a
// run must never plant where the kill switch cannot fence.
// Each step is skipped when what it makes is already there, so `deploy` is re-sent until the stack reads ready.

export class ProofDeployError extends Error {
  override readonly name = "ProofDeployError";
}

/** What the module lets a deploy reach beyond the hub. */
export interface DeployReach {
  /** Proof-Stop's own role is in every member account (module.ts R6-member is rendered). */
  readonly memberStop: boolean;
}

/** The installed module's reach: read from module.ts, never from an order. */
export const MODULE_REACH: DeployReach = Object.freeze({
  memberStop: MODULE_PIECES.some((p) => p.id === "R6-member" && p.rendered),
});

/** Proof-Stop's role in the hub: it gets its own proof-operator access entry on every run cluster. */
export const stopRoleArn = (hub: string): string => `arn:aws:iam::${hub}:role${PROOF_PATH}${STOP_ROLE}`;

export type StackState = NonNullable<Observed["stack"]>;

export interface DeployOrder extends ArmOrder {
  /** launchFor's output: the signed order's fields and the stacks they launch. */
  readonly launch: Launch;
  /** The organisation root and how the hub calls StackSets (member.ts MemberTargets). */
  readonly org: { readonly rootId: string; readonly callAs: "SELF" | "DELEGATED_ADMIN" };
  /** Each cluster's copied RBAC (cluster/rbac.ts copyRbac), by cluster name; applied after the run's own objects. */
  readonly rbac?: Readonly<Record<string, readonly KubeObject[]>>;
}

interface ClusterRun {
  readonly k: number;
  readonly account: string;
  readonly region: string;
  readonly cluster: string;
  readonly fargate: boolean;
  readonly pack: NonNullable<ArenaOrder["clusters"]>[number];
}

/** What the deploy makes, checked against the signed launch before any call. */
export interface DeployPlan {
  readonly run: string;
  readonly hub: string;
  readonly region: string;
  /** The hub's records bucket the template is uploaded to. */
  readonly bucket: string;
  readonly template: ArenaTemplate;
  readonly hubStack: CreateStackInput | null;
  readonly member: MemberPlan;
  readonly lake: { readonly accounts: readonly string[]; readonly regions: readonly string[] } | null;
  readonly clusters: readonly ClusterRun[];
}

const clusterArn = (c: { account: string; region: string; cluster: string }): string =>
  `arn:aws:eks:${c.region}:${c.account}:cluster/${c.cluster}`;

function hubStackInput(s: StackParams, url: string): CreateStackInput {
  if (s.TemplateURL !== url)
    throw new ProofDeployError(`stack ${s.StackName} is not launched from the order's template`);
  return {
    StackName: s.StackName,
    TemplateURL: s.TemplateURL,
    Capabilities: ["CAPABILITY_NAMED_IAM"],
    Tags: s.Tags.map((t) => ({ ...t })),
    ClientRequestToken: s.ClientToken,
    OnFailure: "DO_NOTHING",
  };
}

/**
 * Everything `deploy` would make for this order; throws, naming the first mismatch, when the launch is not the order's,
 * and when its scope reaches an account Proof-Stop cannot (`reach`: the installed module's, unless a test says).
 */
export function deployPlan(d: DeployOrder, reach: DeployReach = MODULE_REACH): DeployPlan {
  const o = d.launch.order;
  const run = checkRun(o.run_id);
  if (d.arena.run !== run) throw new ProofDeployError("the arena is not the signed order's run");
  if (d.arena.window.start !== o.not_before || d.arena.window.end !== o.expires)
    throw new ProofDeployError("the arena's window is not the signed order's");
  const { hub, region } = hubOf(d.arena);
  if (!reach.memberStop) {
    const beyond = o.scope.accounts.filter((a) => a !== hub);
    if (beyond.length > 0)
      throw new ProofDeployError(
        `the order's scope names ${beyond.join(", ")} beside the hub; Proof-Stop has no role there until the module ` +
          "renders its member-account role (R6-member), so nothing is deployed",
      );
  }
  const template = arenaTemplate(d.arena);
  if (!template.key.endsWith(`arena-${template.sha256}.json`) || !template.templateUrl.endsWith(`/${template.key}`))
    throw new ProofDeployError("the arena template's key does not carry its sha256");
  if (d.launch.stacks.length === 0) throw new ProofDeployError("the signed launch names no stack");
  for (const s of d.launch.stacks)
    if (s.TemplateURL !== template.templateUrl)
      throw new ProofDeployError(`stack ${s.StackName} in ${s.account} is not launched from the order's template`);
  const scope = new Set(o.scope.accounts);
  const hubLaunch = d.launch.stacks.find((s) => s.account === hub);
  const member = memberPack(d.arena, { hub, rootId: d.org.rootId, callAs: d.org.callAs });
  if (member.createStackSet.TemplateURL !== template.templateUrl)
    throw new ProofDeployError("the member StackSet is not launched from the order's template");
  if ((member.createStackSet.AutoDeployment as { Enabled?: unknown } | undefined)?.Enabled !== false)
    throw new ProofDeployError("the member StackSet would deploy itself to accounts that join later");
  for (const a of member.members)
    if (!scope.has(a)) throw new ProofDeployError(`member account ${a} is outside the signed order's scope`);
  const clusters = (d.arena.clusters ?? []).map((pack, i): ClusterRun => {
    const c = { k: i + 1, account: pack.account, region: pack.region, cluster: pack.cluster };
    if (!o.scope.clusters.includes(clusterArn(c)))
      throw new ProofDeployError(`cluster ${pack.cluster} is outside the signed order's scope`);
    return { ...c, fargate: placeF1(pack) === "fargate", pack };
  });
  for (const [name, objs] of Object.entries(d.rbac ?? {})) {
    if (!clusters.some((c) => c.cluster === name)) throw new ProofDeployError(`RBAC for ${name}, not a run cluster`);
    for (const x of objs)
      if (x.metadata.labels[RUN_LABEL] !== run)
        throw new ProofDeployError(`${x.kind} ${x.metadata.name} does not carry the run's label`);
  }
  return {
    run,
    hub,
    region,
    bucket: d.arena.bucket,
    template,
    hubStack: hubLaunch === undefined ? null : hubStackInput(hubLaunch, template.templateUrl),
    member,
    lake: o.anchor === "lake" ? { accounts: [...o.scope.accounts].sort(), regions: [...o.scope.regions] } : null,
    clusters,
  };
}

// ---- reading what is there ----

export type Part = "ready" | "pending" | "todo" | "blocked" | "failed";

/** Stack statuses: only a finished create is ready; a create in flight is pending; anything else failed. */
function stackPart(status: string | null): Part {
  if (status === null) return "todo";
  if (status === "CREATE_COMPLETE") return "ready";
  if (status === "CREATE_IN_PROGRESS") return "pending";
  return "failed";
}

function instancesPart(seen: readonly { status: string; detailed: string }[], want: readonly string[]): Part {
  if (seen.some((i) => i.status === "INOPERABLE" || ["FAILED", "CANCELLED", "FAILED_IMPORT"].includes(i.detailed)))
    return "failed";
  if (seen.length === 0) return "todo";
  const done = seen.filter((i) => i.status === "CURRENT" && i.detailed === "SUCCEEDED");
  return done.length >= want.length ? "ready" : "pending";
}

function storePart(s: { status: string; terminationProtection: boolean } | null): Part {
  if (s === null) return "todo";
  if (s.terminationProtection) return "failed";
  if (s.status === "ENABLED") return "ready";
  if (s.status === "CREATED" || s.status === "STARTING_INGESTION") return "pending";
  return "failed";
}

interface Survey {
  readonly parts: Readonly<Record<string, Part>>;
  /** A cluster object the cluster's admission refused on a dry run, or null. */
  readonly refused: string | null;
}

async function templatePart(io: SessionPorts, p: DeployPlan): Promise<Part> {
  const got = await io.objects.get(p.bucket, p.template.key);
  if (got === null) return "todo";
  try {
    checkArenaTemplate(got, p.template.sha256);
  } catch {
    return "failed";
  }
  return "ready";
}

function clusterObjects(p: DeployPlan, c: ClusterRun, sg: string | null, d: DeployOrder): KubeObject[] {
  return [...clusterRunObjects(p.run, c.pack, sg), ...(d.rbac?.[c.cluster] ?? [])];
}

/** The pods' security group the arena made for a Fargate cluster: in the hub's stack, or in its account's instance. */
async function securityGroup(io: SessionPorts, p: DeployPlan, c: ClusterRun): Promise<string | null> {
  if (!c.fargate) return null;
  const stack = c.account === p.hub ? arenaStackName(p.run) : p.member.createStackSet.StackSetName;
  return await io.stacks.physicalId(c.account, stack, `PodSecurityGroup${c.k}`);
}

const at = (c: ClusterRun): ClusterAt => ({ account: c.account, region: c.region, cluster: c.cluster });

async function survey(io: SessionPorts, p: DeployPlan, d: DeployOrder): Promise<Survey> {
  const parts: Record<string, Part> = {};
  parts.template = await templatePart(io, p);
  const launched = parts.template === "ready";
  if (p.hubStack !== null) parts.hub = launched ? stackPart(await io.stacks.status(p.hubStack.StackName)) : "blocked";
  if (p.member.createStackInstances !== null) {
    const name = p.member.createStackSet.StackSetName;
    const set = launched ? await io.stackSets.describe(name, p.member.deleteStackSet.CallAs) : null;
    if (set?.autoDeployment === true) parts.stackset = "failed";
    else if (!launched) parts.stackset = "blocked";
    else if (set === null) parts.stackset = "todo";
    else
      parts.stackset = instancesPart(
        await io.stackSets.instances(name, p.member.deleteStackSet.CallAs),
        p.member.members,
      );
  }
  for (const a of p.lake?.accounts ?? [])
    parts[`lake ${a}`] = storePart(await io.lake.find(a, p.region, eventDataStoreName(p.run)));
  // The cluster objects need the stacks: the foothold role the ServiceAccount names and the pods' security group.
  const stacksUp = Object.entries(parts).every(([k, v]) => k.startsWith("lake ") || v === "ready");
  let refused: string | null = null;
  for (const c of p.clusters) {
    const key = `cluster ${c.cluster}`;
    if (!stacksUp) {
      parts[key] = "blocked";
      continue;
    }
    const sg = await securityGroup(io, p, c);
    if (c.fargate && sg === null) {
      parts[key] = "failed";
      refused = `the arena made no security group for cluster ${c.cluster}`;
      continue;
    }
    const k8s = io.cluster(at(c));
    if (!(await k8s.hasAccessEntry(stopRoleArn(p.hub))) || !(await k8s.hasAccessEntry(runSessionRoleArn(p.hub)))) {
      parts[key] = "todo";
      continue;
    }
    let part: Part = "ready";
    for (const obj of clusterObjects(p, c, sg, d)) {
      if (await k8s.exists(obj)) continue;
      const dry = await k8s.apply(obj, true);
      if (!dry.ok) {
        part = "failed";
        refused = `cluster ${c.cluster} refuses ${obj.kind} ${obj.metadata.name}: ${dry.why}`;
        break;
      }
      part = "todo";
    }
    parts[key] = part;
  }
  return { parts, refused };
}

/** The tick's `stack` observation from one survey. */
export function stackState(parts: Readonly<Record<string, Part>>): StackState {
  const v = Object.values(parts);
  if (v.includes("failed")) return "failed";
  if (v.includes("todo")) return "absent";
  if (v.includes("pending") || v.includes("blocked")) return "pending";
  return "ready";
}

/** Observes `stack` as the run session, with each part's state and, when a cluster refuses, why (for the run log). */
export async function observeDeploy(
  io: SessionPorts,
  d: DeployOrder,
  reach: DeployReach = MODULE_REACH,
): Promise<{ stack: StackState; parts: Readonly<Record<string, Part>>; why: string | null }> {
  const s = await survey(io, deployPlan(d, reach), d);
  return { stack: stackState(s.parts), parts: s.parts, why: s.refused };
}

// ---- making it ----

async function applyCluster(k8s: ClusterPort, p: DeployPlan, objs: readonly KubeObject[], name: string) {
  // Proof-Stop's entry before anything of the run's is in the cluster, so the stop can always reach what follows.
  for (const principal of [stopRoleArn(p.hub), runSessionRoleArn(p.hub)])
    if (!(await k8s.hasAccessEntry(principal))) await k8s.createAccessEntry(principal, [OPERATOR_GROUP]);
  for (const obj of objs) {
    if (await k8s.exists(obj)) continue;
    const a = await k8s.apply(obj, false);
    if (!a.ok) throw new ProofDeployError(`cluster ${name} refused ${obj.kind} ${obj.metadata.name}: ${a.why}`);
  }
}

/**
 * The `deploy` effect, as the run session. Refuses while the window's stop is not armed, and refuses a template whose
 * read-back is not the order's sha256. Returns the parts it started.
 */
export async function deploy(io: SessionPorts, d: DeployOrder, reach: DeployReach = MODULE_REACH): Promise<string[]> {
  const p = deployPlan(d, reach);
  if (!(await windowArmed(io, d))) throw new ProofDeployError("the window's stop is not armed; nothing is made");
  const started: string[] = [];
  const bucket = p.bucket;
  let s = await survey(io, p, d);
  if (s.parts.template === "failed")
    throw new ProofDeployError("the records bucket holds bytes under the template's key that are not its sha256");
  if (s.parts.template === "todo") {
    checkArenaTemplate(p.template.body, p.template.sha256);
    await io.objects.put(bucket, p.template.key, p.template.body);
    const back = await io.objects.get(bucket, p.template.key);
    if (back === null) throw new ProofDeployError("the arena template did not read back");
    checkArenaTemplate(back, p.template.sha256);
    started.push("template");
    s = await survey(io, p, d);
  }
  if (s.parts.hub === "todo" && p.hubStack !== null) {
    await io.stacks.create(p.hubStack);
    started.push("hub");
  }
  if (s.parts.stackset === "todo" && p.member.createStackInstances !== null) {
    const name = p.member.createStackSet.StackSetName;
    if ((await io.stackSets.describe(name, p.member.deleteStackSet.CallAs)) === null)
      await io.stackSets.create(p.member.createStackSet);
    await io.stackSets.createInstances(p.member.createStackInstances);
    started.push("stackset");
  }
  for (const a of p.lake?.accounts ?? []) {
    if (s.parts[`lake ${a}`] !== "todo") continue;
    const req = eventDataStoreRequest({ run: p.run, account: a, regions: p.lake?.regions ?? [] });
    if (req.TerminationProtectionEnabled !== false) throw new ProofDeployError("a run store is never protected");
    await io.lake.create(a, p.region, req);
    started.push(`lake ${a}`);
  }
  for (const c of p.clusters) {
    if (s.parts[`cluster ${c.cluster}`] !== "todo") continue;
    const sg = await securityGroup(io, p, c);
    await applyCluster(io.cluster(at(c)), p, clusterObjects(p, c, sg, d), c.cluster);
    started.push(`cluster ${c.cluster}`);
  }
  return started;
}
