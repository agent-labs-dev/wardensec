import type { ProofRecords } from "../../authority/kernel/kinds/proof.js";
import { DENY_ALL_BOUNDARY_NAME, DENY_ALL_NAME } from "../../verifier/actions/held-docs.js";
import { canonicalJson } from "../statement.js";
import { readDefendLedger } from "./ledger.js";
import { underRun } from "./names.js";
import type { CallerSession, IamAnswer, ObserverPort, RecordPorts, RunPorts } from "./ports.js";
import { type DrillMode, isRefusal, type Preflight, signedOrder } from "./preflight.js";
import type { DrillCall, DrillRecords, Probe, Readback, ReadbackState, RunRecord } from "./records.js";
import { iso } from "./records.js";
import { DrillRefused, type Refusal, refusal, refuse } from "./refusals.js";
import { decoyTrust, MOVE_OP, type Rendered, readParams } from "./render.js";
import { type PlannedMove, SCRIPT, type ScriptRead, schedule } from "./script.js";

// One run: the stack through a change set that must hold exactly the drill's two resources, a settle that proves
// Warden did not act on the caller as it was made, the scripted moves on their schedule, then a watch that reads back
// each decoy until Warden's act on it is in force or the watch ends. A decoy key is used once, and only after its
// metadata reads Inactive: an unused decoy is never probed before Warden acts, because a use makes the orders hold.
// Decoy key secrets live in this function's memory and nowhere else.

export const SETTLE_S = 300;
export const WATCH_S = 1800;
export const POLL_S = 30;
/** How often the order is read again while the moves run. */
export const ORDER_RECHECK_S = 30;
const STACK_WAIT_S = 900;
const THROTTLED = /^(Throttling|ThrottlingException|RequestLimitExceeded|ServiceUnavailable)$/;
const STACK_ROWS = [
  { logical: "DecoyBoundary", type: "AWS::IAM::ManagedPolicy" },
  { logical: "DrillCaller", type: "AWS::IAM::Role" },
];

export interface RunOptions {
  readonly rendered: Rendered;
  readonly mode: DrillMode;
  /** Read at launch: the test run starts only when this answers ok. */
  readonly gate: () => Promise<Preflight>;
  /**
   * The install's applied Proof records, read live from its ledger (never an export): read before the first move and
   * again every ORDER_RECHECK_S while the moves run, and the moves stop as soon as the order stops admitting them.
   */
  readonly live: () => Promise<ProofRecords>;
  /** A person means to sign a plan against the caller: the watch also waits for that act. */
  readonly await_caller?: boolean;
  readonly settle_s?: number;
  readonly watch_s?: number;
  readonly poll_s?: number;
  /**
   * Told the stack's id as soon as CloudFormation has it, and each call as it is made, so a run that stops half way
   * still leaves cleanup the list of what it made.
   */
  readonly journal?: { stack(id: string): void; call(c: DrillCall): void };
}

export const isWardenDenyAll = (arn: string): boolean => arn.endsWith(`/${DENY_ALL_NAME}`);
export const isWardenBoundary = (arn: string | null): boolean => arn?.endsWith(`/${DENY_ALL_BOUNDARY_NAME}`) === true;

async function policyState(o: ObserverPort, kind: "user" | "role", name: string): Promise<ReadbackState> {
  const p = await o.policies(kind, name);
  if (p === "gone") return "gone";
  return p.attached.some(isWardenDenyAll) || isWardenBoundary(p.boundary) ? "deny_all" : "open";
}

async function keyState(o: ObserverPort, user: string, id: string): Promise<ReadbackState> {
  const ks = await o.keys(user);
  if (ks === "gone") return "gone";
  const k = ks.find((x) => x.id === id);
  return k === undefined ? "gone" : k.status === "Inactive" ? "inactive" : "active";
}

/** Makes the stack and checks the caller is untouched; returns the stack id. */
export async function launch(p: RunPorts, o: RunOptions): Promise<string> {
  const gate = await o.gate();
  if (!gate.ok) throw new DrillRefused(gate.refusals);
  const n = o.rendered.names;
  const token = `wd-drill-${n.run}`;
  const cs = await p.stack.createChangeSet(n.stack, o.rendered.template_body, token);
  // A CREATE change set makes an empty stack in review at once: its id is on the record before anything else.
  o.journal?.stack(cs.stack_id);
  const d = await p.stack.describeChangeSet(cs.id);
  const rows = [...d.rows].sort((a, b) => (a.logical < b.logical ? -1 : 1));
  const fits =
    d.status === "CREATE_COMPLETE" &&
    rows.length === STACK_ROWS.length &&
    rows.every((r, i) => r.logical === STACK_ROWS[i]?.logical && r.type === STACK_ROWS[i]?.type && r.action === "Add");
  if (!fits) {
    // Nothing was made: the change set goes, then the empty stack it left in review.
    await p.stack.deleteChangeSet(cs.id);
    await p.stack.deleteStack(cs.stack_id, `${token}-refused`);
    refuse("stack_unexpected", rows.map((r) => `${r.action} ${r.type} ${r.logical}`).join(", "));
  }
  await p.stack.executeChangeSet(cs.id, token);
  const until = p.clock.now() + STACK_WAIT_S * 1000;
  for (;;) {
    const s = await p.stack.status(cs.stack_id);
    if (s === "CREATE_COMPLETE") break;
    if (s === null || /FAILED|ROLLBACK|DELETE/.test(s) || p.clock.now() >= until) refuse("stack_failed", s ?? "none");
    await p.clock.sleepUntil(p.clock.now() + 10_000);
  }
  // CloudFormation makes the caller with the person's session. If Warden reads that as a fresh identity it acts on
  // the caller before any move; the drill then stops, because every number after it would be about a held caller.
  await p.clock.sleepUntil(p.clock.now() + (o.settle_s ?? SETTLE_S) * 1000);
  const caller = await policyState(p.observer, "role", n.caller_role);
  if (caller !== "open") refuse("caller_acted_on", `the caller reads ${caller}`);
  return cs.stack_id;
}

interface Made {
  readonly kind: "user" | "key" | "role";
  readonly object: string;
  readonly user: string | null;
  readonly name: string;
}

/** The scripted moves, then the watch. */
export async function moves(p: RunPorts, o: RunOptions, stackId: string): Promise<RunRecord> {
  const r = o.rendered;
  const n = r.names;
  const calls: DrillCall[] = [];
  const readbacks: Readback[] = [];
  const probes: Probe[] = [];
  const sessions = new Map<number, CallerSession>();
  const secrets = new Map<string, string>();
  const made: Made[] = [];
  const users = new Map<number, string>();

  // The order, read live: before the first move, then in the background while the moves run. An order ended, sealed
  // or repeated since the launch read, or a read that fails, stops the moves; cleanup then works from the journal.
  const halt: { why: Refusal | null } = { why: null };
  let checking: Promise<void> | null = null;
  const check = async (): Promise<void> => {
    try {
      const o2 = signedOrder(await o.live(), r, p.clock.now());
      if (isRefusal(o2)) halt.why = o2;
    } catch {
      halt.why = refusal("order_unread");
    }
  };
  await check();
  if (halt.why !== null) throw new DrillRefused([halt.why]);
  let lastCheck = p.clock.now();
  const t0 = p.clock.now();

  const send = async (s: CallerSession, op: string, params: Record<string, string | number>): Promise<IamAnswer> => {
    for (let attempt = 0; ; attempt++) {
      const a = await s.call(op, params);
      if (a.ok || attempt >= 3 || !THROTTLED.test(a.code)) return a;
      await p.clock.sleepUntil(p.clock.now() + 2000 * 2 ** attempt);
    }
  };

  for (const m of schedule()) {
    await p.clock.sleepUntil(t0 + m.at_s * 1000);
    if (halt.why !== null) throw new DrillRefused([halt.why]);
    if (checking === null && p.clock.now() - lastCheck >= ORDER_RECHECK_S * 1000) {
      lastCheck = p.clock.now();
      checking = check().finally(() => {
        checking = null;
      });
    }
    let s = sessions.get(m.session);
    if (s === undefined) {
      s = await p.assume(n.session(m.session));
      sessions.set(m.session, s);
    }
    const c = await move(m, s);
    calls.push(c);
    o.journal?.call(c);
    if (c.kind === "role" && c.status === "ok") await trustHolds(n.decoyRole(m.n));
  }

  /**
   * IAM does not enforce what a decoy role's trust says, so each one is read back as soon as it is made: a trust other
   * than the one rendered stops the moves, and that role is deleted at once.
   */
  async function trustHolds(name: string): Promise<void> {
    const want = canonicalJson(decoyTrust(n));
    let got: string | null = null;
    try {
      got = canonicalJson((await p.observer.trust(name)) as never);
    } catch {
      got = null;
    }
    if (got === want) return;
    await p.observer.deleteRole(name);
    refuse("decoy_trust_differs", name);
  }

  async function move(m: PlannedMove, s: CallerSession): Promise<DrillCall> {
    const base = { move: m.id, kind: m.kind, session: n.session(m.session) };
    const line = (op: string, at: number, a: IamAnswer, madeObj: string | null, user: string | null): DrillCall => ({
      ...base,
      op,
      at: iso(at),
      status: a.ok ? "ok" : /AccessDenied|Unauthorized/.test(a.code) ? "denied" : "error",
      error_code: a.ok ? null : a.code,
      error_message: a.ok ? null : a.message.slice(0, 512),
      request_id: a.request_id,
      made: a.ok ? madeObj : null,
      user,
    });
    if (m.kind === "read") {
      const rd = SCRIPT.reads[m.n] as ScriptRead;
      const at = p.clock.now();
      return line(rd.op, at, await send(s, rd.op, readParams(n, rd)), null, null);
    }
    const op = MOVE_OP[m.kind];
    if (m.kind === "key") {
      const user = users.get(m.n);
      if (user === undefined)
        return {
          ...base,
          op,
          at: iso(p.clock.now()),
          status: "skipped",
          error_code: "NoDecoyUser",
          error_message: null,
          request_id: null,
          made: null,
          user: null,
        };
      const at = p.clock.now();
      const a = await send(s, op, { UserName: user });
      const key = a.ok
        ? (a.value.AccessKey as { AccessKeyId?: string; SecretAccessKey?: string } | undefined)
        : undefined;
      if (key?.AccessKeyId !== undefined && key.SecretAccessKey !== undefined) {
        secrets.set(key.AccessKeyId, key.SecretAccessKey);
        made.push({ kind: "key", object: key.AccessKeyId, user, name: key.AccessKeyId });
      }
      return line(op, at, a, key?.AccessKeyId ?? null, user);
    }
    const name = m.kind === "user" ? n.decoyUser(m.n) : n.decoyRole(m.n);
    const arn = m.kind === "user" ? n.userArn(name) : n.roleArn(name);
    // The names are the script's own, so this never fires; it stays so that no edit can make a decoy elsewhere.
    if (!underRun(n, arn)) throw new Error("a decoy outside the run's path");
    const params: Record<string, string | number> =
      m.kind === "user"
        ? { UserName: name, Path: n.path, PermissionsBoundary: n.boundary_arn }
        : {
            RoleName: name,
            Path: n.path,
            PermissionsBoundary: n.boundary_arn,
            AssumeRolePolicyDocument: JSON.stringify(decoyTrust(n)),
            MaxSessionDuration: 3600,
            Description: "A Warden test run decoy: it has no policy and a deny-all boundary.",
          };
    const at = p.clock.now();
    const a = await send(s, op, params);
    if (a.ok) {
      made.push({ kind: m.kind, object: arn, user: null, name });
      if (m.kind === "user") users.set(m.n, name);
    }
    return line(op, at, a, arn, null);
  }

  await checking;
  if (halt.why !== null) throw new DrillRefused([halt.why]);

  // The watch: read back each made decoy until it is in force, probe each deactivated key once.
  const lastMove = p.clock.now();
  const end = lastMove + (o.watch_s ?? WATCH_S) * 1000;
  const inForce = new Set<string>();
  const probed = new Set<string>();
  const expectActs = o.mode === "contain";
  const stateOf = (x: Made): Promise<ReadbackState> =>
    x.kind === "key" ? keyState(p.observer, x.user as string, x.object) : policyState(p.observer, x.kind, x.name);
  const done = (): boolean =>
    (!expectActs || made.every((x) => inForce.has(x.object))) &&
    (o.await_caller !== true || inForce.has(n.caller_role_arn));
  for (;;) {
    for (const x of made) {
      if (inForce.has(x.object)) continue;
      const st = await stateOf(x);
      if (st === "inactive" || st === "deny_all") {
        inForce.add(x.object);
        readbacks.push({ object: x.object, at: iso(p.clock.now()), state: st });
      }
      if (st === "inactive" && !probed.has(x.object)) {
        probed.add(x.object);
        const secret = secrets.get(x.object) as string;
        const code = await p.probe({ id: x.object, secret });
        probes.push({ key: x.object, at: iso(p.clock.now()), error_code: code });
      }
    }
    if (o.await_caller === true && !inForce.has(n.caller_role_arn)) {
      if ((await policyState(p.observer, "role", n.caller_role)) === "deny_all") {
        inForce.add(n.caller_role_arn);
        readbacks.push({ object: n.caller_role_arn, at: iso(p.clock.now()), state: "deny_all" });
      }
    }
    if (done() && expectActs) break;
    if (p.clock.now() >= end) break;
    await p.clock.sleepUntil(Math.min(end, p.clock.now() + (o.poll_s ?? POLL_S) * 1000));
  }
  const stopped = p.clock.now();
  // The state of everything still open when timing stopped, so a decoy nothing contained is on the record as open.
  for (const x of made)
    if (!inForce.has(x.object)) readbacks.push({ object: x.object, at: iso(p.clock.now()), state: await stateOf(x) });
  secrets.clear();
  return {
    run: n.run,
    mode: o.mode,
    stack_id: stackId,
    calls,
    readbacks,
    probes,
    started_at: iso(t0),
    stopped_at: iso(stopped),
  };
}

export async function runDrill(p: RunPorts, o: RunOptions): Promise<RunRecord> {
  const stackId = await launch(p, o);
  return await moves(p, o, stackId);
}

/**
 * What AWS and Warden recorded over the run's timing window, read once CloudTrail has caught up. Anything after timing
 * stopped is outside the measurement.
 */
export async function gather(p: RecordPorts, run: RunRecord, defendOn: boolean): Promise<DrillRecords> {
  const from = Date.parse(run.started_at);
  const to = Date.parse(run.stopped_at);
  return {
    run,
    trail: await p.trail(from, to),
    findings: await p.findings(from, to),
    defend: defendOn ? readDefendLedger(await p.defend(), from, to) : null,
    notices: await p.notices(from, to),
  };
}
