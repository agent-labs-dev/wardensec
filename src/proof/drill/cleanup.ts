import { CREDITED, denialCause } from "../score.js";
import { type DrillNames, isRunStack, underRun } from "./names.js";
import type { DrillClock, IamAnswer, Listed, ObserverPort, StackPort, StackResource } from "./ports.js";
import type { DefendEntry, DrillCall, Read, RunRecord, TrailEvent } from "./records.js";
import { iso, isRead } from "./records.js";
import { isWardenBoundary, isWardenDenyAll } from "./run.js";
import { schedule } from "./script.js";

// Cleanup takes what to delete from IAM itself, never from a file: the users and roles IAM lists under the run's own
// path whose names are the script's decoy names, each ARN checked to be under that path, and the keys IAM lists on those
// users. It deletes keys first, then users and roles, then the stack, and only a stack whose id names this run's stack
// and that holds nothing but the drill's role and boundary. The run's call log is read only to count what was made and
// to prove each delete in CloudTrail, so an edited log can make cleanup wait, never delete. A decoy AWS made but the
// log missed is still found and deleted.
//
// It never detaches Warden's deny-all from a decoy or the caller: that is undoing Warden's act, which only the act's
// signed undo or its box end may do. By default cleanup waits for each act to end by itself (nothing to sign) and says
// when; a person may sign each act's undo to finish sooner. A delete the company's own policies refuse (a hold on the
// account) waits with its reason. An object under the path that is not one of this run's decoys is never deleted: a
// person looks at it. Cleanup runs again until nothing waits, and then proves the end state: nothing listed under the
// run's path, the stack DELETE_COMPLETE, and one recorded delete in CloudTrail per decoy.

const STACK_WAIT_S = 900;
const ACCESS_KEY_ID = /^AKIA[A-Z0-9]{16}$/;

export type WaitReason = "act_in_force" | "refused_by_your_controls" | "refused" | "not_recorded" | "foreign" | "stack";

export interface Waiting {
  readonly object: string;
  readonly reason: WaitReason;
  readonly detail: string;
  /** When Warden's act on it ends by itself, if the ledger says. */
  readonly until: string | null;
}

export interface CleanupProof {
  readonly verified_at: string;
  readonly listed_under_path: readonly string[];
  readonly stack_status: string | null;
  readonly deletes_recorded: number;
  readonly stack_objects_deleted: boolean;
}

export interface CleanupResult {
  readonly state: "done" | "waiting";
  /** Decoys the run's log says it made (users, keys and roles). */
  readonly made: number;
  /** Decoys gone from IAM with their delete recorded in CloudTrail. */
  readonly removed: number;
  readonly waiting: readonly Waiting[];
  readonly proof: CleanupProof | null;
}

export interface CleanupPorts {
  readonly clock: DrillClock;
  readonly observer: ObserverPort;
  readonly stack: StackPort;
  trail(fromMs: number, toMs: number): Promise<Read<TrailEvent>>;
}

interface Decoy {
  readonly kind: "key" | "user" | "role";
  /** A user's or role's ARN, or a key's id. */
  readonly object: string;
  /** The user's or role's name, or the key's id. */
  readonly name: string;
}

/** The only names a run's decoys can have: the script's users and roles, under the run's path. */
export function scriptDecoys(n: DrillNames): {
  readonly users: ReadonlySet<string>;
  readonly roles: ReadonlySet<string>;
} {
  const users = new Set<string>();
  const roles = new Set<string>();
  for (const m of schedule()) {
    if (m.kind === "user") users.add(n.decoyUser(m.n));
    if (m.kind === "role") roles.add(n.decoyRole(m.n));
  }
  return { users, roles };
}

const lastSegment = (s: string): string => s.slice(s.lastIndexOf("/") + 1);

/**
 * What the run's log says it made, split into this run's own decoys and every other line. The log is a plain file; a
 * line naming anything but a script decoy under this run's path is reported, never acted on.
 */
function logged(n: DrillNames, run: RunRecord): { own: Decoy[]; foreign: DrillCall[] } {
  const s = scriptDecoys(n);
  const own: Decoy[] = [];
  const foreign: DrillCall[] = [];
  for (const c of run.calls) {
    if (c.status !== "ok" || c.made === null || c.kind === "read") continue;
    const name = c.kind === "key" ? c.made : lastSegment(c.made);
    const ok =
      c.kind === "key"
        ? ACCESS_KEY_ID.test(c.made) && c.user !== null && s.users.has(c.user)
        : c.kind === "user"
          ? s.users.has(name) && c.made === n.userArn(name) && underRun(n, c.made)
          : s.roles.has(name) && c.made === n.roleArn(name) && underRun(n, c.made);
    if (ok) own.push({ kind: c.kind, object: c.made, name });
    else foreign.push(c);
  }
  return { own, foreign };
}

/** When each decoy's standing act ends by itself: the firing's box end, keyed by the decoy (from the run's events). */
export function boxEnds(
  moves: readonly { readonly object: string | null; readonly event_id: string | null }[],
  defend: readonly DefendEntry[],
): Readonly<Record<string, string>> {
  const out: Record<string, string> = {};
  for (const m of moves) {
    if (m.object === null || m.event_id === null) continue;
    const f = defend.find((e) => e.kind === "standing_fired" && e.event_id === m.event_id && e.expires_at !== null);
    if (f?.expires_at != null) out[m.object] = f.expires_at;
  }
  return out;
}

/** The latest box end among the acts cleanup waits on: when cleanup can finish without any signature. */
export function finishesAt(c: CleanupResult): string | null {
  const ends = c.waiting.filter((w) => w.reason === "act_in_force").map((w) => w.until);
  if (ends.length === 0 || ends.some((u) => u === null)) return null;
  return (ends as string[]).sort().at(-1) ?? null;
}

function refusedWhy(a: Extract<IamAnswer, { ok: false }>, object: string): { reason: WaitReason; detail: string } {
  const d = denialCause(a.code, a.message, [object]);
  return CREDITED.has(d.cause) && (d.cause === "scp" || d.cause === "rcp")
    ? {
        reason: "refused_by_your_controls",
        detail: `${a.code}: refused by a ${d.cause === "scp" ? "service" : "resource"} control policy`,
      }
    : { reason: "refused", detail: a.code };
}

const DELETE_OF: Readonly<Record<Decoy["kind"], { event: string; key: string }>> = {
  key: { event: "DeleteAccessKey", key: "accessKeyId" },
  user: { event: "DeleteUser", key: "userName" },
  role: { event: "DeleteRole", key: "roleName" },
};

const STACK_ROWS: readonly { logical: string; type: string }[] = [
  { logical: "DecoyBoundary", type: "AWS::IAM::ManagedPolicy" },
  { logical: "DrillCaller", type: "AWS::IAM::Role" },
];

/** True when the stack holds nothing but the test run's boundary and caller (or fewer of them, never anything else). */
function onlyTheDrill(n: DrillNames, rows: readonly StackResource[]): boolean {
  const physical: Readonly<Record<string, string>> = { DecoyBoundary: n.boundary_arn, DrillCaller: n.caller_role };
  const seen = new Set<string>();
  for (const r of rows) {
    const want = STACK_ROWS.find((x) => x.logical === r.logical);
    if (want === undefined || want.type !== r.type || seen.has(r.logical)) return false;
    if (r.physical !== null && r.physical !== physical[r.logical]) return false;
    seen.add(r.logical);
  }
  return true;
}

export async function cleanup(
  p: CleanupPorts,
  n: DrillNames,
  run: RunRecord,
  until: Readonly<Record<string, string>> = {},
): Promise<CleanupResult> {
  const script = scriptDecoys(n);
  const log = logged(n, run);
  const waiting: Waiting[] = [];
  const wait = (object: string, reason: WaitReason, detail: string): void => {
    waiting.push({ object, reason, detail, until: until[object] ?? null });
  };
  for (const c of log.foreign)
    wait(c.made as string, "foreign", "the run's log names it, but it is not one of this run's decoys: never deleted");

  // What to delete, from IAM: the script's decoys under the run's own path, each ARN checked.
  const users = await p.observer.list("users", n.path);
  const roles = await p.observer.list("roles", n.path);
  const policies = await p.observer.list("policies", n.path);
  const decoyUsers = users.filter((u) => script.users.has(u.name) && u.arn === n.userArn(u.name) && underRun(n, u.arn));
  const decoyRoles = roles.filter((r) => script.roles.has(r.name) && r.arn === n.roleArn(r.name) && underRun(n, r.arn));
  const isCaller = (x: Listed): boolean => x.name === n.caller_role && x.arn === n.caller_role_arn;
  const isBoundary = (x: Listed): boolean => x.name === n.boundary && x.arn === n.boundary_arn;
  const decoyArns = new Set([...decoyUsers, ...decoyRoles].map((x) => x.arn));
  for (const x of [...users, ...roles, ...policies])
    if (!decoyArns.has(x.arn) && !isCaller(x) && !isBoundary(x))
      wait(x.arn, "foreign", "under the test run's path, not one of this run's decoys");

  const deleted: Decoy[] = [];
  const keysLeft = new Set<string>();
  for (const u of decoyUsers) {
    const ks = await p.observer.keys(u.name);
    if (ks === "gone") continue;
    for (const k of ks) {
      const a = await p.observer.deleteKey(u.name, k.id);
      if (a.ok || a.code === "NoSuchEntity") deleted.push({ kind: "key", object: k.id, name: k.id });
      else {
        keysLeft.add(u.name);
        const w = refusedWhy(a, k.id);
        wait(k.id, w.reason, w.detail);
      }
    }
  }
  for (const [kind, list] of [
    ["user", decoyUsers],
    ["role", decoyRoles],
  ] as const) {
    for (const d of list) {
      const pol = await p.observer.policies(kind, d.name);
      if (pol === "gone") continue;
      if (pol.attached.some(isWardenDenyAll) || isWardenBoundary(pol.boundary)) {
        wait(d.arn, "act_in_force", "Warden's action on it is still in force: it ends by itself at its box end");
        continue;
      }
      if (keysLeft.has(d.name)) {
        wait(d.arn, "refused", "its key is not deleted yet");
        continue;
      }
      const a = kind === "user" ? await p.observer.deleteUser(d.name) : await p.observer.deleteRole(d.name);
      if (a.ok || a.code === "NoSuchEntity") deleted.push({ kind, object: d.arn, name: d.name });
      else {
        const w = refusedWhy(a, d.arn);
        wait(d.arn, w.reason, w.detail);
      }
    }
  }

  const listed = async (): Promise<string[]> =>
    [
      ...(await p.observer.list("users", n.path)),
      ...(await p.observer.list("roles", n.path)),
      ...(await p.observer.list("policies", n.path)),
    ].map((x) => x.arn);

  // The stack: only this run's own, holding nothing but the drill's two resources.
  const stackOk = isRunStack(n, run.stack_id);
  if (!stackOk) wait(run.stack_id, "foreign", "the run's record names a stack that is not this run's: never deleted");
  let stackStatus = stackOk ? await p.stack.status(run.stack_id) : null;
  if (stackOk && waiting.length === 0 && stackStatus !== "DELETE_COMPLETE" && stackStatus !== null) {
    const caller = await p.observer.policies("role", n.caller_role);
    if (caller !== "gone" && (caller.attached.some(isWardenDenyAll) || isWardenBoundary(caller.boundary))) {
      wait(
        n.caller_role_arn,
        "act_in_force",
        "the plan against the caller is still in force: it ends by itself at its box end",
      );
    } else if (!onlyTheDrill(n, await p.stack.resources(run.stack_id))) {
      wait(n.stack, "stack", "the stack holds something other than the test run's role and boundary: never deleted");
    } else {
      await p.stack.deleteStack(run.stack_id, `wd-drill-${n.run}-delete`);
      const end = p.clock.now() + STACK_WAIT_S * 1000;
      for (;;) {
        stackStatus = await p.stack.status(run.stack_id);
        if (stackStatus === "DELETE_COMPLETE" || stackStatus === null) break;
        if (stackStatus === "DELETE_FAILED" || p.clock.now() >= end) {
          wait(n.stack, "stack", stackStatus);
          break;
        }
        await p.clock.sleepUntil(p.clock.now() + 10_000);
      }
    }
  }
  const made = log.own.length;
  if (waiting.length > 0) return { state: "waiting", made, removed: 0, waiting, proof: null };

  // The proof: what IAM lists now, the stack by its id, and CloudTrail's record of each delete, for every decoy the
  // log names and every one this pass deleted.
  const verifiedAt = p.clock.now();
  const left = await listed();
  const status = await p.stack.status(run.stack_id);
  const trail = await p.trail(Date.parse(run.started_at), verifiedAt);
  if (!isRead(trail)) {
    return {
      state: "waiting",
      made,
      removed: 0,
      waiting: [{ object: "CloudTrail", reason: "not_recorded", detail: trail.unread, until: null }],
      proof: null,
    };
  }
  const deletedIn = (event: string, key: string, value: string): boolean =>
    trail.items.some((e) => e.eventName === event && e.errorCode === undefined && e.requestParameters?.[key] === value);
  const proven = (d: Decoy): boolean => deletedIn(DELETE_OF[d.kind].event, DELETE_OF[d.kind].key, d.name);
  const recorded = log.own.filter(proven);
  const toProve = new Map([...log.own, ...deleted].map((d) => [d.object, d]));
  for (const d of toProve.values())
    if (!proven(d))
      waiting.push({ object: d.object, reason: "not_recorded", detail: "no delete in CloudTrail yet", until: null });
  const stackObjects =
    deletedIn("DeleteRole", "roleName", n.caller_role) && deletedIn("DeletePolicy", "policyArn", n.boundary_arn);
  const proof: CleanupProof = {
    verified_at: iso(verifiedAt),
    listed_under_path: left,
    stack_status: status,
    deletes_recorded: recorded.length,
    stack_objects_deleted: stackObjects,
  };
  if (!stackObjects)
    waiting.push({
      object: n.stack,
      reason: "not_recorded",
      detail: "the stack's deletes are not in CloudTrail yet",
      until: null,
    });
  for (const x of left)
    waiting.push({ object: x, reason: "foreign", detail: "still listed under the path", until: null });
  if (status !== "DELETE_COMPLETE")
    waiting.push({ object: n.stack, reason: "stack", detail: status ?? "no status", until: null });
  const whole = waiting.length === 0;
  return { state: whole ? "done" : "waiting", made, removed: whole ? recorded.length : 0, waiting, proof };
}
