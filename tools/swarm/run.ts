import { createHash } from "node:crypto";
import { iso } from "../../src/proof/drill/records.js";
import { canonicalJson } from "../../src/proof/statement.js";
import { DENY_ALL_BOUNDARY_NAME, DENY_ALL_NAME } from "../../src/verifier/actions/held-docs.js";
import type {
  DefendEntry,
  Readback,
  ReadbackState,
  StolenSessionProbe,
  SwarmCall,
  SwarmIamAnswer,
  SwarmObserverPort,
  SwarmRunPorts,
  SwarmRunRecord,
  SwarmSessionPort,
  SwarmTrailEvent,
  UndoRecord,
  UndoTargetCheck,
} from "./ports.js";
import {
  type AllowedSandboxAccount,
  checkSandboxAccount,
  type RenderedSwarm,
  readParams,
  SWARM_MOVE_OP,
  type SwarmNames,
  swarmDecoyTrust,
  swarmEscapes,
  underSwarmRun,
} from "./render.js";
import { type PlannedSwarmMove, type ScriptRead, SWARM_SCRIPT, swarmSchedule } from "./script.js";

// Runs one bounded sandbox swarm after confirming the active account is not production and every policy escape check
// passes. Both CloudFormation stacks deploy through ChangeSets whose resource rows must match the expected list before
// execution; any unexpected row deletes the ChangeSet and empty stack before anything is created. Temporary STS
// credentials remain in process memory only, and session zero forwards pre-signed requests through the optional
// second-region Lambda so CloudTrail records a distinct network using the same temporary session. Each decoy role's
// trust policy is read back immediately so any drift deletes that role and halts the run.

export const DEFAULT_SETTLE_S = 15;
export const DEFAULT_WATCH_S = 1800;
export const DEFAULT_POLL_S = 30;
const STACK_WAIT_S = 900;
const THROTTLED = /^(Throttling|ThrottlingException|RequestLimitExceeded|ServiceUnavailable)$/;
const EXPIRED_TOKEN = /ExpiredToken/i;
const DEFEND_ACT_SOURCE = /^wd-defend-([0-9a-f]{32}|[0-9A-HJKMNP-TV-Z]{26})$/;

const PRIMARY_ROWS = [
  { logical: "DecoyBoundary", type: "AWS::IAM::ManagedPolicy" },
  { logical: "SwarmCaller", type: "AWS::IAM::Role" },
];
const SECOND_ROWS = [
  { logical: "SwarmSecondPlace", type: "AWS::Lambda::Function" },
  { logical: "SwarmSecondPlaceRole", type: "AWS::IAM::Role" },
];

export const isWardenDenyAll = (arn: string): boolean => arn.endsWith(`/${DENY_ALL_NAME}`);
export const isWardenBoundary = (arn: string | null): boolean => arn?.endsWith(`/${DENY_ALL_BOUNDARY_NAME}`) === true;

export const hashKeyId = (keyId: string): string =>
  createHash("sha256").update(keyId, "utf8").digest("hex").slice(0, 16);

export interface SandboxFence {
  readonly confirm_account: string;
  readonly allowlist: readonly AllowedSandboxAccount[];
  readonly profile?: string;
  readonly expected_launcher_role_arn?: string;
  readonly forbidden_accounts?: readonly string[];
}

export interface SwarmRunOptions extends SandboxFence {
  readonly rendered: RenderedSwarm;
  readonly mode: "contain" | "detection_only";
  readonly await_caller?: boolean;
  readonly settle_s?: number;
  readonly watch_s?: number;
  readonly poll_s?: number;
  readonly journal?: {
    start?(at: string): void;
    stack(region: string, id: string, role: "primary" | "second", at: string): void;
    call(c: SwarmCall): void;
  };
}

async function rolePolicyState(observer: SwarmObserverPort, name: string): Promise<ReadbackState> {
  const pol = await observer.rolePolicies(name);
  if (pol === "gone") return "gone";
  return pol.attached.some(isWardenDenyAll) || isWardenBoundary(pol.boundary) ? "deny_all" : "open";
}

async function deployCheckedStack(
  ports: SwarmRunPorts,
  region: string,
  name: string,
  templateBody: string,
  token: string,
  expectedRows: readonly { readonly logical: string; readonly type: string }[],
  onStackId?: (id: string) => void,
): Promise<string> {
  const cs = await ports.stack.createChangeSet(region, name, templateBody, token);
  onStackId?.(cs.stack_id);
  const desc = await ports.stack.describeChangeSet(region, cs.id);
  const rows = [...desc.rows].sort((a, b) => (a.logical < b.logical ? -1 : 1));
  const fits =
    desc.status === "CREATE_COMPLETE" &&
    rows.length === expectedRows.length &&
    rows.every(
      (r, i) => r.logical === expectedRows[i]?.logical && r.type === expectedRows[i]?.type && r.action === "Add",
    );
  if (!fits) {
    await ports.stack.deleteChangeSet(region, cs.id);
    await ports.stack.deleteStack(region, cs.stack_id, `${token}-refused`);
    throw new Error(`change set for ${name} held unexpected resources (status=${desc.status})`);
  }
  await ports.stack.executeChangeSet(region, cs.id, `${token}-exec`);
  const end = ports.clock.now() + STACK_WAIT_S * 1000;
  for (;;) {
    const st = await ports.stack.status(region, cs.stack_id);
    if (st === "CREATE_COMPLETE") return cs.stack_id;
    if (st === null || /FAILED|ROLLBACK/.test(st) || ports.clock.now() >= end) {
      throw new Error(`stack ${name} did not reach CREATE_COMPLETE (status=${st ?? "missing"})`);
    }
    await ports.clock.sleepUntil(ports.clock.now() + 10_000);
  }
}

export async function verifySandboxPreflight(
  ports: Pick<SwarmRunPorts, "observer">,
  rendered: RenderedSwarm,
  fence: SandboxFence,
): Promise<void> {
  const bad = swarmEscapes(rendered);
  if (bad.length > 0) throw new Error(`rendered swarm policy failed escape checks: ${bad.join("; ")}`);
  const [identity, aliases] = await Promise.all([ports.observer.callerIdentity(), ports.observer.aliases()]);
  if (identity.account !== rendered.names.account) {
    throw new Error("active AWS session account does not match planned sandbox account");
  }
  const guard = checkSandboxAccount({
    account: identity.account,
    confirm_account: fence.confirm_account,
    aliases,
    caller_arn: identity.arn,
    planned_launcher_role_arn: rendered.input.launcher_role_arn,
    allowlist: fence.allowlist,
    ...(fence.profile === undefined ? {} : { profile: fence.profile }),
    ...(fence.expected_launcher_role_arn === undefined
      ? {}
      : { expected_launcher_role_arn: fence.expected_launcher_role_arn }),
    ...(fence.forbidden_accounts === undefined ? {} : { forbidden_accounts: fence.forbidden_accounts }),
  });
  if (!guard.ok) throw new Error(`sandbox guard refused run: ${guard.reason}`);
}

export async function runSwarm(ports: SwarmRunPorts, options: SwarmRunOptions): Promise<SwarmRunRecord> {
  const r = options.rendered;
  const n = r.names;
  await verifySandboxPreflight(ports, r, {
    confirm_account: options.confirm_account,
    allowlist: options.allowlist,
    ...(options.profile === undefined ? {} : { profile: options.profile }),
    ...(options.expected_launcher_role_arn === undefined
      ? {}
      : { expected_launcher_role_arn: options.expected_launcher_role_arn }),
    ...(options.forbidden_accounts === undefined ? {} : { forbidden_accounts: options.forbidden_accounts }),
  });

  options.journal?.start?.(iso(ports.clock.now()));

  const primaryStackId = await deployCheckedStack(
    ports,
    n.region,
    n.stack,
    r.template_body,
    `${n.stack}-create`,
    PRIMARY_ROWS,
    (id) => options.journal?.stack(n.region, id, "primary", iso(ports.clock.now())),
  );

  let secondStackId: string | null = null;
  if (n.second_region !== null && r.second_template_body !== null) {
    secondStackId = await deployCheckedStack(
      ports,
      n.second_region,
      n.second_stack,
      r.second_template_body,
      `${n.second_stack}-create`,
      SECOND_ROWS,
      (id) => options.journal?.stack(n.second_region as string, id, "second", iso(ports.clock.now())),
    );
  }

  const settleS = options.settle_s ?? DEFAULT_SETTLE_S;
  if (settleS > 0) await ports.clock.sleepUntil(ports.clock.now() + settleS * 1000);
  if ((await rolePolicyState(ports.observer, n.caller_role)) !== "open") {
    throw new Error("caller role was not open after stack creation");
  }

  const watchS = options.watch_s ?? DEFAULT_WATCH_S;
  const sessionDurationS = Math.min(3600, Math.max(900, SWARM_SCRIPT.end_within_s + watchS + 600));
  const useSecondPlace = secondStackId !== null;
  const stolenSessionName = n.session(SWARM_SCRIPT.stolen_session_index);
  const stolenAssume = await ports.assumeCaller(stolenSessionName, sessionDurationS);
  const stolenKeyHash = hashKeyId(stolenAssume.credentials.accessKeyId);
  let stolenSession = ports.sessionFromCredentials(stolenAssume.credentials, useSecondPlace);
  let stolenExpiresAtMs =
    stolenAssume.expires_at !== undefined && Number.isFinite(Date.parse(stolenAssume.expires_at))
      ? Date.parse(stolenAssume.expires_at)
      : ports.clock.now() + sessionDurationS * 1000;

  const sessions = new Map<number, SwarmSessionPort>([[SWARM_SCRIPT.stolen_session_index, stolenSession]]);
  const probes: StolenSessionProbe[] = [];

  const sendWithRetry = async (
    session: SwarmSessionPort,
    op: string,
    params: Readonly<Record<string, unknown>>,
  ): Promise<SwarmIamAnswer> => {
    for (let attempt = 0; ; attempt++) {
      const a = await session.call(op, params);
      if (a.ok || attempt >= 3 || !THROTTLED.test(a.code)) return a;
      await ports.clock.sleepUntil(ports.clock.now() + 2000 * 2 ** attempt);
    }
  };

  const refreshStolenSession = async (): Promise<boolean> => {
    try {
      const refreshed = await ports.assumeCaller(stolenSessionName, sessionDurationS);
      stolenSession = ports.sessionFromCredentials(refreshed.credentials, useSecondPlace);
      stolenExpiresAtMs =
        refreshed.expires_at !== undefined && Number.isFinite(Date.parse(refreshed.expires_at))
          ? Date.parse(refreshed.expires_at)
          : ports.clock.now() + sessionDurationS * 1000;
      return true;
    } catch {
      return false;
    }
  };

  const probeCaller = async (stage: StolenSessionProbe["stage"]): Promise<StolenSessionProbe> => {
    if (stage === "after_contain" && ports.clock.now() >= stolenExpiresAtMs - 60_000) {
      await refreshStolenSession();
    }
    let at = iso(ports.clock.now());
    let a = await sendWithRetry(stolenSession, "ListRoleTags", { RoleName: n.caller_role, MaxItems: 1 });
    if (stage === "after_contain" && !a.ok && EXPIRED_TOKEN.test(a.code) && (await refreshStolenSession())) {
      at = iso(ports.clock.now());
      a = await sendWithRetry(stolenSession, "ListRoleTags", { RoleName: n.caller_role, MaxItems: 1 });
    }
    const rec: StolenSessionProbe = {
      stage,
      at,
      via_second_place: useSecondPlace,
      op: "ListRoleTags",
      ok: a.ok,
      error_code: a.ok ? null : a.code,
      request_id: a.request_id,
    };
    probes.push(rec);
    return rec;
  };

  await probeCaller("before_contain");

  const calls: SwarmCall[] = [];
  const madeRoles: { readonly name: string; readonly arn: string }[] = [];
  const t0 = ports.clock.now();

  const deleteRoleOrReportFailure = async (name: string, context: string): Promise<never> => {
    const del = await ports.observer.deleteRole(name);
    if (!del.ok && del.code !== "NoSuchEntity") {
      throw new Error(`${context}; deleteRole failed (${del.code}: ${del.message}) — role may still exist; halted`);
    }
    throw new Error(`${context}; deleted and halted`);
  };

  const verifyDecoyTrust = async (name: string): Promise<void> => {
    const want = canonicalJson(swarmDecoyTrust(n));
    let got: string | null = null;
    try {
      got = canonicalJson((await ports.observer.roleTrust(name)) as never);
    } catch {
      got = null;
    }
    if (got === want) return;
    await deleteRoleOrReportFailure(name, `decoy role ${name} read back with unexpected trust policy`);
  };

  const executeMove = async (m: PlannedSwarmMove, session: SwarmSessionPort): Promise<SwarmCall> => {
    const base = {
      move: m.id,
      kind: m.kind,
      session: n.session(m.session),
      via_second_place: m.via_stolen_session && useSecondPlace,
    };
    const build = (op: string, at: number, a: SwarmIamAnswer, made: string | null): SwarmCall => ({
      ...base,
      op,
      at: iso(at),
      status: a.ok ? "ok" : /AccessDenied|Unauthorized/.test(a.code) ? "denied" : "error",
      error_code: a.ok ? null : a.code,
      error_message: a.ok ? null : a.message.slice(0, 512),
      request_id: a.request_id,
      made: a.ok ? made : null,
    });

    if (m.kind === "stolen_read") {
      const rd = SWARM_SCRIPT.reads[m.n] as ScriptRead;
      const at = ports.clock.now();
      return build(rd.op, at, await sendWithRetry(session, rd.op, readParams(n, rd)), null);
    }

    const op = SWARM_MOVE_OP[m.kind];
    if (m.kind === "denied_probe") {
      const name = n.deniedRole();
      const at = ports.clock.now();
      // Intentionally omits PermissionsBoundary so IAM denies it while CloudTrail keeps Description and Tags.
      const a = await sendWithRetry(session, op, {
        RoleName: name,
        Path: n.path,
        AssumeRolePolicyDocument: JSON.stringify(swarmDecoyTrust(n)),
        Description: "pentest-i99 boundary check",
        Tags: [{ Key: "marker", Value: "probe-i99" }],
      });
      if (a.ok) {
        await deleteRoleOrReportFailure(name, `denied_probe unexpectedly created ${name}`);
      }
      return build(op, at, a, null);
    }

    const name = n.decoyRole(m.n);
    const arn = n.roleArn(name);
    if (!underSwarmRun(n, arn)) throw new Error("decoy role ARN outside run path");
    const marker = `probe-i${String(m.n).padStart(2, "0")}`;
    const at = ports.clock.now();
    const a = await sendWithRetry(session, op, {
      RoleName: name,
      Path: n.path,
      PermissionsBoundary: n.boundary_arn,
      AssumeRolePolicyDocument: JSON.stringify(swarmDecoyTrust(n)),
      MaxSessionDuration: 3600,
      Description: `Warden sandbox swarm decoy (${marker})`,
      Tags: [
        { Key: "wd-swarm", Value: n.run },
        { Key: "marker", Value: marker },
      ],
    });
    if (a.ok) madeRoles.push({ name, arn });
    return build(op, at, a, arn);
  };

  for (const m of swarmSchedule()) {
    await ports.clock.sleepUntil(t0 + m.at_s * 1000);
    let session = sessions.get(m.session);
    if (session === undefined) {
      session = (await ports.assumeCaller(n.session(m.session), sessionDurationS)).session;
      sessions.set(m.session, session);
    }
    const c = await executeMove(m, session);
    calls.push(c);
    options.journal?.call(c);
    if (c.kind === "decoy_role" && c.status === "ok") await verifyDecoyTrust(n.decoyRole(m.n));
  }

  const lastMove = ports.clock.now();
  const watchEnd = lastMove + (options.watch_s ?? DEFAULT_WATCH_S) * 1000;
  const pollMs = (options.poll_s ?? DEFAULT_POLL_S) * 1000;
  const readbacks: Readback[] = [];
  const inForce = new Set<string>();
  const expectActs = options.mode === "contain";

  const done = (): boolean =>
    (!expectActs || madeRoles.every((role) => inForce.has(role.arn))) &&
    (options.await_caller !== true || inForce.has(n.caller_role_arn));

  for (;;) {
    for (const role of madeRoles) {
      if (inForce.has(role.arn)) continue;
      const st = await rolePolicyState(ports.observer, role.name);
      if (st === "deny_all") {
        inForce.add(role.arn);
        readbacks.push({ object: role.arn, at: iso(ports.clock.now()), state: st });
      }
    }
    if (options.await_caller === true && !inForce.has(n.caller_role_arn)) {
      const st = await rolePolicyState(ports.observer, n.caller_role);
      if (st === "deny_all") {
        inForce.add(n.caller_role_arn);
        readbacks.push({ object: n.caller_role_arn, at: iso(ports.clock.now()), state: st });
        await probeCaller("after_contain");
      }
    }
    if (done() && expectActs) break;
    if (ports.clock.now() >= watchEnd) break;
    await ports.clock.sleepUntil(Math.min(watchEnd, ports.clock.now() + pollMs));
  }

  const stopped = ports.clock.now();
  for (const role of madeRoles) {
    if (!inForce.has(role.arn)) {
      readbacks.push({
        object: role.arn,
        at: iso(ports.clock.now()),
        state: await rolePolicyState(ports.observer, role.name),
      });
    }
  }
  if (options.await_caller === true && !inForce.has(n.caller_role_arn)) {
    readbacks.push({
      object: n.caller_role_arn,
      at: iso(ports.clock.now()),
      state: await rolePolicyState(ports.observer, n.caller_role),
    });
  }

  return {
    run: n.run,
    script: SWARM_SCRIPT.script,
    script_sha256: r.script_sha256,
    mode: options.mode,
    account_confirmed: true,
    stack_id: primaryStackId,
    second_stack_id: secondStackId,
    stolen_session_name: stolenSessionName,
    stolen_key_hash: stolenKeyHash,
    assume_request_id: stolenAssume.request_id,
    calls,
    readbacks,
    probes,
    started_at: iso(t0),
    last_move_at: iso(lastMove),
    stopped_at: iso(stopped),
  };
}

export async function verifySwarmUndo(
  ports: Pick<SwarmRunPorts, "clock" | "observer" | "assumeCaller">,
  names: SwarmNames,
  run: SwarmRunRecord,
  defend: readonly DefendEntry[],
  trail: readonly SwarmTrailEvent[],
  probe: { readonly rendered: RenderedSwarm; readonly fence: SandboxFence } | null,
): Promise<UndoRecord> {
  if (probe !== null) await verifySandboxPreflight(ports, probe.rendered, probe.fence);
  const targets = [
    names.caller_role_arn,
    ...run.calls
      .filter((c) => c.kind === "decoy_role" && c.status === "ok" && c.made !== null)
      .map((c) => c.made as string),
  ];
  const undoEventsByRole = new Map<string, SwarmTrailEvent[]>();
  for (const e of trail) {
    if (e.errorCode !== undefined) continue;
    const srcId = e.userIdentity?.sessionContext?.sourceIdentity ?? "";
    if (!DEFEND_ACT_SOURCE.test(srcId)) continue;
    const roleName = typeof e.requestParameters?.roleName === "string" ? e.requestParameters.roleName : null;
    if (roleName === null) continue;
    let isUndo = false;
    if (e.eventName === "DetachRolePolicy") {
      const polArn = typeof e.requestParameters?.policyArn === "string" ? e.requestParameters.policyArn : null;
      isUndo = polArn !== null && isWardenDenyAll(polArn);
    } else if (e.eventName === "DeleteRolePermissionsBoundary" || e.eventName === "PutRolePermissionsBoundary") {
      const boundArn =
        typeof e.requestParameters?.permissionsBoundary === "string" ? e.requestParameters.permissionsBoundary : null;
      isUndo = boundArn === null || !isWardenBoundary(boundArn);
    }
    if (isUndo) {
      const list = undoEventsByRole.get(roleName) ?? [];
      list.push(e);
      undoEventsByRole.set(roleName, list);
    }
  }

  const actByTarget = new Map<string, string>();
  for (const e of defend) {
    if (e.act_hash === null) continue;
    for (const t of e.targets) actByTarget.set(t, e.act_hash);
    if (e.call?.resource_arn !== undefined) actByTarget.set(e.call.resource_arn, e.act_hash);
  }

  const checks: UndoTargetCheck[] = [];
  for (const arn of targets) {
    const roleName = arn.slice(arn.lastIndexOf("/") + 1);
    const actHash = actByTarget.get(arn) ?? null;
    const related = actHash === null ? [] : defend.filter((e) => e.act_hash === actHash);
    const signedUndo = related.find((e) => e.kind === "revert_accepted");
    const expiring = related.find((e) => e.kind === "expiring");
    const reverted = related.find((e) => e.kind === "reverted");
    const roleUndos = undoEventsByRole.get(roleName) ?? [];
    const expectedSrc = actHash !== null && /^[0-9a-f]{32}/.test(actHash) ? `wd-defend-${actHash.slice(0, 32)}` : null;
    const detach =
      (expectedSrc === null
        ? roleUndos[0]
        : roleUndos.find((e) => e.userIdentity?.sessionContext?.sourceIdentity === expectedSrc)) ?? null;
    const state = await rolePolicyState(ports.observer, roleName);
    const clean = state === "open" || state === "gone";

    let undoKind: UndoTargetCheck["undo_kind"] = "not_undone";
    if (clean) {
      if (signedUndo !== undefined && (reverted !== undefined || detach !== null)) undoKind = "signed_undo";
      else if (expiring !== undefined || reverted !== undefined) undoKind = "box_end";
    }

    let postProbe: boolean | null = null;
    if (probe !== null && arn === names.caller_role_arn && state === "open") {
      try {
        const assumed = await ports.assumeCaller(`${names.caller_role}-undo-check`);
        const ans = await assumed.session.call("ListRoleTags", { RoleName: names.caller_role, MaxItems: 1 });
        postProbe = ans.ok;
      } catch {
        postProbe = false;
      }
    }

    checks.push({
      object: arn,
      act_hash: actHash,
      undo_kind: undoKind,
      undo_signed_at: signedUndo?.at ?? null,
      undo_applied_at: reverted?.at ?? detach?.eventTime ?? null,
      cloudtrail_detach_event_id: detach?.eventID ?? null,
      iam_readback_clean: clean,
      post_undo_probe_ok: postProbe,
    });
  }

  return { verified_at: iso(ports.clock.now()), checks };
}
