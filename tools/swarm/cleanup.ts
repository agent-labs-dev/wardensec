import { iso, isoS, isRead } from "../../src/proof/drill/records.js";
import type {
  DefendEntry,
  Read,
  SwarmCall,
  SwarmClock,
  SwarmObserverPort,
  SwarmRunRecord,
  SwarmStackPort,
  SwarmTrailEvent,
} from "./ports.js";
import { isSwarmStack, type RenderedSwarm, type SwarmNames, underSwarmRun } from "./render.js";
import { isWardenBoundary, isWardenDenyAll, type SandboxFence, verifySandboxPreflight } from "./run.js";
import { SWARM_SCRIPT, swarmSchedule } from "./script.js";

// Same-day teardown for one sandbox swarm run. Deletions are driven from live IAM listings under the run's path rather
// than a local call log, so an altered log can never delete an unrelated identity. Cleanup refuses to touch any role
// outside the scripted decoy names or any role still carrying Warden's deny policy, waiting until signed undo or box
// expiry clears it. After both stacks reach DELETE_COMPLETE, cleanup requires an empty path listing and matching
// CloudTrail DeleteRole and DeletePolicy records before reporting done.

const STACK_WAIT_S = 900;

export type SwarmWaitReason = "act_in_force" | "refused" | "not_recorded" | "foreign" | "stack";

export interface SwarmWaiting {
  readonly object: string;
  readonly reason: SwarmWaitReason;
  readonly detail: string;
  readonly until: string | null;
}

export interface SwarmCleanupProof {
  readonly verified_at: string;
  readonly listed_under_path: readonly string[];
  readonly stack_status: string | null;
  readonly second_stack_status: string | null;
  readonly second_function_absent: boolean | null;
  readonly deletes_recorded: number;
  readonly stack_objects_deleted: boolean;
}

export interface SwarmCleanupResult {
  readonly run_id: string;
  readonly state: "done" | "waiting";
  readonly made: number;
  readonly removed: number;
  readonly waiting: readonly SwarmWaiting[];
  readonly proof: SwarmCleanupProof | null;
}

export function hasCompleteSwarmCleanupProof(
  cleanup: SwarmCleanupResult,
  lastMoveAt: string,
): cleanup is SwarmCleanupResult & {
  readonly proof: SwarmCleanupProof & { readonly stack_status: "DELETE_COMPLETE" };
} {
  const proof = cleanup.proof;
  return (
    proof !== null &&
    Date.parse(proof.verified_at) >= Date.parse(lastMoveAt) &&
    proof.stack_status === "DELETE_COMPLETE" &&
    (proof.second_stack_status === "DELETE_COMPLETE" || proof.second_stack_status === null) &&
    (proof.second_function_absent === true ||
      (proof.second_stack_status === null && proof.second_function_absent === null)) &&
    proof.listed_under_path.length === 0 &&
    proof.stack_objects_deleted &&
    cleanup.waiting.length === 0 &&
    cleanup.removed >= cleanup.made &&
    cleanup.removed === proof.deletes_recorded
  );
}

export interface SwarmCleanupPorts {
  readonly clock: SwarmClock;
  readonly observer: SwarmObserverPort;
  readonly stack: SwarmStackPort;
  trail(fromMs: number, toMs: number): Promise<Read<SwarmTrailEvent>>;
}

export function scriptDecoyRoles(n: SwarmNames): ReadonlySet<string> {
  const roles = new Set<string>();
  for (const m of swarmSchedule()) {
    if (m.kind === "decoy_role") roles.add(n.decoyRole(m.n));
  }
  return roles;
}

export function swarmBoxEnds(defend: readonly DefendEntry[]): Readonly<Record<string, string>> {
  const out: Record<string, string> = {};
  for (const e of defend) {
    if (e.expires_at === null) continue;
    for (const t of e.targets) {
      if (out[t] === undefined || e.expires_at > (out[t] as string)) out[t] = e.expires_at;
    }
    if (e.call?.resource_arn !== undefined) {
      const a = e.call.resource_arn;
      if (out[a] === undefined || e.expires_at > (out[a] as string)) out[a] = e.expires_at;
    }
  }
  return out;
}

function onlyPrimaryResources(
  n: SwarmNames,
  res: readonly { readonly logical: string; readonly type: string; readonly physical: string | null }[],
): boolean {
  if (res.length > 2) return false;
  const seen = new Set<string>();
  for (const r of res) {
    if (seen.has(r.logical)) return false;
    seen.add(r.logical);
    const ok =
      (r.logical === "SwarmCaller" &&
        r.type === "AWS::IAM::Role" &&
        (r.physical === null || r.physical === n.caller_role)) ||
      (r.logical === "DecoyBoundary" &&
        r.type === "AWS::IAM::ManagedPolicy" &&
        (r.physical === null || r.physical === n.boundary_arn));
    if (!ok) return false;
  }
  return true;
}

function onlySecondResources(
  n: SwarmNames,
  res: readonly { readonly logical: string; readonly type: string; readonly physical: string | null }[],
): boolean {
  if (res.length > 2) return false;
  const seen = new Set<string>();
  for (const r of res) {
    if (seen.has(r.logical)) return false;
    seen.add(r.logical);
    const ok =
      (r.logical === "SwarmSecondPlaceRole" &&
        r.type === "AWS::IAM::Role" &&
        (r.physical === null || r.physical === n.second_role)) ||
      (r.logical === "SwarmSecondPlace" &&
        r.type === "AWS::Lambda::Function" &&
        (r.physical === null || r.physical === n.second_function));
    if (!ok) return false;
  }
  return true;
}

async function deleteCheckedStack(
  ports: SwarmCleanupPorts,
  region: string,
  stackId: string,
  token: string,
  label: string,
  validResources: (
    res: readonly { readonly logical: string; readonly type: string; readonly physical: string | null }[],
  ) => boolean,
  waiting: SwarmWaiting[],
): Promise<{
  readonly status: string | null;
  readonly observedLogical: ReadonlySet<string>;
}> {
  const observedLogical = new Set<string>();
  let st = await ports.stack.status(region, stackId);
  if (st === null || st === "DELETE_COMPLETE") return { status: st, observedLogical };
  const res = await ports.stack.resources(region, stackId);
  if (!validResources(res)) {
    waiting.push({
      object: label,
      reason: "stack",
      detail: "stack holds resources other than the swarm resources: refused",
      until: null,
    });
    return { status: st, observedLogical };
  }
  for (const r of res) {
    if (r.physical !== null && r.physical.length > 0) observedLogical.add(r.logical);
  }
  await ports.stack.deleteStack(region, stackId, token);
  const end = ports.clock.now() + STACK_WAIT_S * 1000;
  for (;;) {
    st = await ports.stack.status(region, stackId);
    if (st === null || st === "DELETE_COMPLETE") return { status: st, observedLogical };
    if (st === "DELETE_FAILED" || ports.clock.now() >= end) {
      waiting.push({ object: label, reason: "stack", detail: st, until: null });
      return { status: st, observedLogical };
    }
    await ports.clock.sleepUntil(ports.clock.now() + 10_000);
  }
}

export function recoverRunFromJournal(
  journalText: string,
  rendered: RenderedSwarm,
  nowMs: number = Date.now(),
): SwarmRunRecord {
  const rows = journalText
    .split("\n")
    .filter((l) => l.trim().length > 0)
    .map((l) => JSON.parse(l) as { started_at?: string; stack?: string; role?: string; at?: string; call?: SwarmCall });
  const primaryRow = rows.find((x) => x.stack !== undefined && x.role === "primary");
  if (primaryRow?.stack === undefined) throw new Error("journal names no primary stack");
  const secondRow = rows.find((x) => x.stack !== undefined && x.role === "second");
  const calls = rows.flatMap((x) => (x.call === undefined ? [] : [x.call]));
  const explicitStart = rows.find((x) => typeof x.started_at === "string")?.started_at;
  const stackTimes = rows
    .filter((x) => x.stack !== undefined && typeof x.at === "string")
    .map((x) => x.at as string)
    .sort();
  const callTimes = calls.map((c) => c.at).sort();
  const startedAt = explicitStart ?? stackTimes[0] ?? callTimes[0] ?? rendered.input.not_before;
  const lastMoveAt = callTimes[callTimes.length - 1] ?? startedAt;
  return {
    run: rendered.names.run,
    script: SWARM_SCRIPT.script,
    script_sha256: rendered.script_sha256,
    mode: "contain",
    account_confirmed: true,
    stack_id: primaryRow.stack,
    second_stack_id: secondRow?.stack ?? null,
    stolen_session_name: rendered.names.session(0),
    stolen_key_hash: "",
    assume_request_id: null,
    calls,
    readbacks: [],
    probes: [],
    started_at: startedAt,
    last_move_at: lastMoveAt,
    stopped_at: isoS(nowMs),
  };
}

export async function cleanupSwarm(
  ports: SwarmCleanupPorts,
  rendered: RenderedSwarm,
  run: SwarmRunRecord,
  fence: SandboxFence,
  untilByObject: Readonly<Record<string, string>> = {},
): Promise<SwarmCleanupResult> {
  const n = rendered.names;
  if (run.run !== n.run) throw new Error("run.json belongs to a different run");
  await verifySandboxPreflight(ports, rendered, fence);

  const waiting: SwarmWaiting[] = [];
  const wait = (object: string, reason: SwarmWaitReason, detail: string): void => {
    waiting.push({ object, reason, detail, until: reason === "act_in_force" ? (untilByObject[object] ?? null) : null });
  };

  const allowedNames = scriptDecoyRoles(n);
  const stackOwnedNames = new Set([n.caller_role, ...(n.second_region !== null ? [n.second_role] : [])]);
  const loggedRoles = run.calls
    .filter((c) => c.kind === "decoy_role" && c.status === "ok" && c.made !== null)
    .map((c) => {
      const arn = c.made as string;
      const name = arn.slice(arn.lastIndexOf("/") + 1);
      return { arn, name };
    });

  for (const r of loggedRoles) {
    if (!allowedNames.has(r.name) || r.arn !== n.roleArn(r.name) || !underSwarmRun(n, r.arn)) {
      wait(r.arn, "foreign", "logged role is outside the swarm run path or name set");
    }
  }

  const [liveRoles, livePolicies] = await Promise.all([
    ports.observer.listRoles(n.path),
    ports.observer.listPolicies(n.path),
  ]);
  const observedLogical = new Set<string>();
  if (liveRoles.some((r) => r.name === n.caller_role)) observedLogical.add("SwarmCaller");
  if (liveRoles.some((r) => r.name === n.second_role)) observedLogical.add("SwarmSecondPlaceRole");
  if (livePolicies.some((p) => p.arn === n.boundary_arn || p.name === n.boundary)) observedLogical.add("DecoyBoundary");

  const deleted = new Map<string, string>();
  for (const role of liveRoles) {
    if (stackOwnedNames.has(role.name)) continue;
    if (!allowedNames.has(role.name) || !underSwarmRun(n, role.arn)) {
      wait(role.arn, "foreign", "object under swarm path is not a scripted decoy role");
      continue;
    }
    const pol = await ports.observer.rolePolicies(role.name);
    if (pol === "gone") continue;
    if (pol.attached.some(isWardenDenyAll) || isWardenBoundary(pol.boundary)) {
      wait(role.arn, "act_in_force", "Warden deny policy is still attached; undo or wait for expiry");
      continue;
    }
    const ans = await ports.observer.deleteRole(role.name);
    if (ans.ok || ans.code === "NoSuchEntity") deleted.set(role.arn, role.name);
    else wait(role.arn, "refused", `${ans.code}: ${ans.message}`);
  }

  const stackOk = isSwarmStack(n.stack_id_prefix, run.stack_id);
  if (!stackOk) wait(run.stack_id, "foreign", "primary stack id does not match this swarm run");

  if (run.second_stack_id !== null) {
    if (
      n.second_region === null ||
      n.second_stack_id_prefix === null ||
      !isSwarmStack(n.second_stack_id_prefix, run.second_stack_id)
    ) {
      wait(run.second_stack_id, "foreign", "second-place stack id does not match this swarm run");
    } else if (waiting.length === 0) {
      if (await ports.observer.functionExists(n.second_region, n.second_function)) {
        observedLogical.add("SwarmSecondPlace");
      }
      const secondDel = await deleteCheckedStack(
        ports,
        n.second_region,
        run.second_stack_id,
        `wd-swarm-${n.run}-p2-del`,
        n.second_stack,
        (res) => onlySecondResources(n, res),
        waiting,
      );
      for (const l of secondDel.observedLogical) observedLogical.add(l);
    }
  }

  if (stackOk && waiting.length === 0) {
    const callerPol = await ports.observer.rolePolicies(n.caller_role);
    if (callerPol !== "gone" && (callerPol.attached.some(isWardenDenyAll) || isWardenBoundary(callerPol.boundary))) {
      wait(n.caller_role_arn, "act_in_force", "Warden deny policy is still attached to caller role");
    } else {
      const primaryDel = await deleteCheckedStack(
        ports,
        n.region,
        run.stack_id,
        `wd-swarm-${n.run}-del`,
        n.stack,
        (res) => onlyPrimaryResources(n, res),
        waiting,
      );
      for (const l of primaryDel.observedLogical) observedLogical.add(l);
    }
  }

  const made = loggedRoles.length;
  if (waiting.length > 0) return { run_id: n.run, state: "waiting", made, removed: 0, waiting, proof: null };

  const verifiedAt = ports.clock.now();
  const leftover = [...(await ports.observer.listRoles(n.path)), ...(await ports.observer.listPolicies(n.path))].map(
    (x) => x.arn,
  );
  const stackStatus = await ports.stack.status(n.region, run.stack_id);
  const secondStatus =
    run.second_stack_id !== null && n.second_region !== null
      ? await ports.stack.status(n.second_region, run.second_stack_id)
      : null;
  const secondFunctionAbsent =
    run.second_stack_id !== null && n.second_region !== null
      ? !(await ports.observer.functionExists(n.second_region, n.second_function))
      : null;

  const trail = await ports.trail(Date.parse(run.started_at), verifiedAt);
  if (!isRead(trail)) {
    return {
      run_id: n.run,
      state: "waiting",
      made,
      removed: 0,
      waiting: [{ object: "CloudTrail", reason: "not_recorded", detail: trail.unread, until: null }],
      proof: null,
    };
  }

  const trailEventMatches = (eventName: string, key: string, values: readonly string[]): boolean =>
    trail.items.some(
      (e) =>
        e.eventName.replace(/\d{8}$/, "") === eventName &&
        e.errorCode === undefined &&
        typeof e.requestParameters?.[key] === "string" &&
        values.includes(e.requestParameters[key] as string),
    );
  const deletedInTrail = (event: string, key: string, value: string): boolean => trailEventMatches(event, key, [value]);

  const toProve = new Map<string, string>();
  for (const r of loggedRoles) toProve.set(r.arn, r.name);
  for (const [arn, name] of deleted) toProve.set(arn, name);

  let recorded = 0;
  for (const [arn, name] of toProve) {
    if (deletedInTrail("DeleteRole", "roleName", name)) recorded += 1;
    else waiting.push({ object: arn, reason: "not_recorded", detail: "DeleteRole not in CloudTrail yet", until: null });
  }

  const usedPrimary = run.calls.length > 0 || run.probes.length > 0;
  const usedSecond =
    run.second_stack_id !== null &&
    (run.calls.some((c) => c.via_second_place) || run.probes.some((p) => p.via_second_place));

  const callerCreated =
    usedPrimary || observedLogical.has("SwarmCaller") || trailEventMatches("CreateRole", "roleName", [n.caller_role]);
  const boundaryCreated =
    usedPrimary ||
    observedLogical.has("DecoyBoundary") ||
    trailEventMatches("CreatePolicy", "policyName", [n.boundary]);
  const secondRoleCreated =
    run.second_stack_id !== null &&
    (usedSecond ||
      observedLogical.has("SwarmSecondPlaceRole") ||
      trailEventMatches("CreateRole", "roleName", [n.second_role]));
  const fnNames = n.second_function_arn === null ? [n.second_function] : [n.second_function, n.second_function_arn];
  const secondFnCreated =
    run.second_stack_id !== null &&
    (usedSecond ||
      observedLogical.has("SwarmSecondPlace") ||
      trailEventMatches("CreateFunction", "functionName", fnNames));

  const missingStackDeletes: string[] = [];
  if (callerCreated && !deletedInTrail("DeleteRole", "roleName", n.caller_role)) {
    missingStackDeletes.push(`DeleteRole(${n.caller_role})`);
  }
  if (boundaryCreated && !deletedInTrail("DeletePolicy", "policyArn", n.boundary_arn)) {
    missingStackDeletes.push(`DeletePolicy(${n.boundary})`);
  }
  if (secondRoleCreated && !deletedInTrail("DeleteRole", "roleName", n.second_role)) {
    missingStackDeletes.push(`DeleteRole(${n.second_role})`);
  }
  if (secondFnCreated && !trailEventMatches("DeleteFunction", "functionName", fnNames)) {
    missingStackDeletes.push(`DeleteFunction(${n.second_function})`);
  }
  const stackObjectsDeleted = missingStackDeletes.length === 0;
  if (!stackObjectsDeleted) {
    waiting.push({
      object: n.stack,
      reason: "not_recorded",
      detail: `stack object deletes not in CloudTrail yet: ${missingStackDeletes.join(", ")}`,
      until: null,
    });
  }
  if (secondFunctionAbsent === false) {
    waiting.push({
      object: n.second_function_arn ?? n.second_function,
      reason: "foreign",
      detail: "second-region Lambda function still exists",
      until: null,
    });
  }
  for (const arn of leftover) {
    waiting.push({ object: arn, reason: "foreign", detail: "still listed under swarm path", until: null });
  }
  if (stackStatus !== "DELETE_COMPLETE" && stackStatus !== null) {
    waiting.push({ object: n.stack, reason: "stack", detail: stackStatus, until: null });
  }
  if (run.second_stack_id !== null && secondStatus !== "DELETE_COMPLETE" && secondStatus !== null) {
    waiting.push({ object: n.second_stack, reason: "stack", detail: secondStatus, until: null });
  }

  const proof: SwarmCleanupProof = {
    verified_at: iso(verifiedAt),
    listed_under_path: leftover,
    stack_status: stackStatus,
    second_stack_status: secondStatus,
    second_function_absent: secondFunctionAbsent,
    deletes_recorded: recorded,
    stack_objects_deleted: stackObjectsDeleted,
  };
  const whole = waiting.length === 0;
  return { run_id: n.run, state: whole ? "done" : "waiting", made, removed: whole ? recorded : 0, waiting, proof };
}
