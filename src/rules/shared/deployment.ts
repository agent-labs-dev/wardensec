import { CLOCK_SKEW_SECONDS, LEASE_TTL_SECONDS } from "../../install/deploy-window.js";
import type { EventRecord, IsoDateTime, KeyedHash, Tid } from "../../model/index.js";
import type { RunInfo } from "../types.js";
import { ownRole } from "./own.js";

// The install's own deployment, proven only by records no session of the install can write for itself:
// 1. CloudFormation's attestation: a session of the deploy role that CloudFormation invoked (the normaliser's `wd_own`).
// 2. The deploy window around it: a gate opener role's (by exact ARN) attach or detach of an approved policy, tag
//    or untag, each naming the deploy role. The window must have closed or still hold its lease at the
//    read's end. No session may call directly and CloudFormation must have written during each lease.
// Anything else, the same roles' calls included, is judged like any principal's.

const WINDOW_WRITES: ReadonlySet<string> = new Set(["AttachRolePolicy", "DetachRolePolicy", "TagRole", "UntagRole"]);
// A lease lives one TTL from its last write, plus the clock difference a signed request may carry.
const LEASE_MS = (LEASE_TTL_SECONDS + CLOCK_SKEW_SECONDS) * 1000;
// HANDOFF_MS (90 s) in gate/window-close-authority.ts, plus the journal clock's uncertainty and whole-second rounding.
const HANDOFF_MAX_MS = 90_000 + 30_000;

export interface DeployIdentity {
  readonly hub_account: string;
  // keyed role ARN of the deploy role, and its name keyed as a call naming it carries it (lineage.role_h)
  readonly access_clusters?: RunInfo["self_access_clusters"];
  readonly deploy_h: KeyedHash;
  readonly deploy_name_h: KeyedHash;
  readonly openers_h: ReadonlySet<KeyedHash>;
  readonly installer_h?: KeyedHash;
}

/** The run's deployment proof inputs; null when the run did not key its deploy role. */
export function deployIdentityOf(
  run: Pick<RunInfo, "hub_account" | "self_deploy" | "self_access_clusters">,
): DeployIdentity | null {
  const d = run.self_deploy;
  if (d === undefined) return null;
  return {
    hub_account: run.hub_account,
    access_clusters: run.self_access_clusters,
    deploy_h: d.role_h,
    deploy_name_h: d.name_h,
    openers_h: new Set(d.openers_h),
    ...(d.installer_h === undefined ? {} : { installer_h: d.installer_h }),
  };
}

const at = (e: EventRecord): number => Date.parse(e.time);

const POLICY_CALLS: ReadonlySet<string> = new Set(["AttachRolePolicy", "DetachRolePolicy"]);

// Only the normalizer sees the unredacted policy, tag keys and role passed to a service.
// A handle alone (including on an older record) proves nothing about an approved target.
function windowCall(e: EventRecord, id: DeployIdentity): boolean {
  if (
    e.account !== id.hub_account ||
    e.principal.account !== id.hub_account ||
    e.event_source !== "iam.amazonaws.com" ||
    e.error_code !== undefined ||
    e.principal.type !== "AssumedRole" ||
    e.principal.session_issuer_type !== "Role" ||
    e.principal.session_issuer_h === undefined
  )
    return false;
  if (e.event_name === "PassRole") return e.request["deployWindow.passedRole_h"] === id.deploy_h;
  return (
    WINDOW_WRITES.has(e.event_name) &&
    e.lineage?.role_h === id.deploy_name_h &&
    e.request["deployWindow.approved"] === true &&
    (!POLICY_CALLS.has(e.event_name) || typeof e.request.policyArn_h === "string")
  );
}

interface Window {
  readonly calls: EventRecord[];
  // Match across reads by the keyed policy ARN. A display handle is local to its own read.
  readonly attached: Set<string>;
  readonly tags: Set<string>;
  lastWrite: number;
  firstGrant?: number;
  firstRemoval?: number;
  finalDetach?: EventRecord;
  lease?: { key: string; expires: number };
  // A gate opener handed the running stack to the sweep: the shorter tag, and the deadline it replaced.
  handoff?: { until: number };
  recovery?: { session: KeyedHash; credential: KeyedHash; issuer: KeyedHash };
  recoveredAt?: number;
  unverifiedClose?: true;
}

function tagKeys(e: EventRecord): string[] {
  const count = e.request["deployWindow.keys"];
  if (typeof count !== "number" || !Number.isInteger(count) || count < 1 || count > 50) return [];
  const keys = Array.from({ length: count }, (_, i) => e.request[`deployWindow.key_h.${i}`]);
  return keys.every((k): k is string => typeof k === "string") && new Set(keys).size === count ? keys : [];
}

function removesInventory(w: Window, e: EventRecord): boolean {
  const removed = tagKeys(e);
  return removed.length > 0 && removed.length === w.tags.size && removed.every((key) => w.tags.has(key));
}

function trackTags(w: Window, e: EventRecord) {
  const keys = tagKeys(e);
  const prior = w.lease;
  const held = prior !== undefined && w.tags.has(prior.key) && at(e) < prior.expires;
  if (keys.length === 0) w.unverifiedClose = true;
  for (const key of keys) {
    if (e.event_name === "TagRole") {
      w.tags.add(key);
    } else if (!w.tags.delete(key)) w.unverifiedClose = true;
  }
  const lease = e.request["deployWindow.lease_h"];
  if (typeof lease !== "string") return;
  const expires = e.request["deployWindow.expires"];
  // A journal phase repeats the current deadline even late in the lease. It
  // cannot open, revive or extend one. Only an actual renewal gets a fresh TTL.
  if (held && prior.key === lease && keys.includes(lease) && expires === prior.expires) return;
  if (
    held &&
    e.event_name === "TagRole" &&
    prior.key === lease &&
    keys.length === 1 &&
    keys[0] === lease &&
    typeof expires === "number" &&
    e.request["deployWindow.journalPhase"] !== true &&
    e.request["deployWindow.journalTag"] !== true &&
    w.handoff === undefined &&
    w.firstGrant !== undefined &&
    w.firstRemoval === undefined &&
    expires < prior.expires &&
    expires > at(e) &&
    expires - at(e) <= HANDOFF_MAX_MS
  ) {
    w.handoff = { until: prior.expires };
    w.lease = { key: lease, expires };
    return;
  }
  const ttl = LEASE_TTL_SECONDS * 1000;
  if (
    w.handoff !== undefined ||
    typeof expires !== "number" ||
    !keys.includes(lease) ||
    e.request["deployWindow.journalPhase"] === true ||
    w.firstRemoval !== undefined ||
    Math.abs(expires - at(e) - ttl) > CLOCK_SKEW_SECONDS * 1000 ||
    (prior && prior.key !== lease)
  ) {
    w.unverifiedClose = true;
    return;
  }
  w.lease = { key: lease, expires };
}

// setup recover --window uses the administrator's session. Only its successful removal of
// every outstanding grant followed by the exact expired marker inventory proves closure.
// This proves the opener's work only. None of the administrator's calls enter w.calls.
function recoveryWrite(w: Window, e: EventRecord, id: DeployIdentity, markerOnly = false): boolean {
  const p = e.principal;
  if (
    !w.lease ||
    !w.tags.has(w.lease.key) ||
    at(e) < w.lease.expires ||
    !p.access_key_h ||
    !p.session_issuer_h ||
    p.session_issuer_h === id.installer_h ||
    p.session_issuer_h === id.deploy_h ||
    e.invoked_by !== undefined
  )
    return false;
  if (
    w.recovery &&
    (w.recovery.session !== p.arn_h ||
      w.recovery.credential !== p.access_key_h ||
      w.recovery.issuer !== p.session_issuer_h)
  )
    return false;
  if (e.event_name === "DetachRolePolicy") {
    if (!w.attached.delete(String(e.request.policyArn_h))) return false;
    w.firstRemoval ??= at(e);
    w.recovery ??= { session: p.arn_h, credential: p.access_key_h, issuer: p.session_issuer_h };
    return true;
  }
  if ((!w.recovery && !markerOnly) || w.attached.size || !removesInventory(w, e)) return false;
  w.recoveredAt = at(e);
  return true;
}

function windowsOf(calls: readonly EventRecord[], id: DeployIdentity): Window[] {
  const out: Window[] = [];
  let cur: Window | undefined;
  for (const e of calls) {
    const time = at(e);
    const policy = String(e.request.policyArn_h);
    const opener = id.openers_h.has(e.principal.session_issuer_h as KeyedHash);
    // The last matching detach ends the opener's grant set. Recovery then has no
    // grants to remove, just the expired lease and its exact remaining markers.
    const closed = out.at(-1);
    if (
      !cur &&
      e.event_name === "UntagRole" &&
      closed?.lease &&
      closed.recoveredAt === undefined &&
      closed.finalDetach &&
      time >= closed.lease.expires &&
      closed.tags.has(closed.lease.key)
    ) {
      if (!recoveryWrite(closed, e, id, true)) closed.unverifiedClose = true;
      else if (opener) closed.calls.push(e);
      continue;
    }
    const removal = e.event_name === "DetachRolePolicy" || e.event_name === "UntagRole";
    if (!opener || (removal && cur?.lease && time >= cur.lease.expires)) {
      if (!cur || !removal) continue;
      if (opener) cur.calls.push(e);
      if (!recoveryWrite(cur, e, id)) cur.unverifiedClose = true;
      if (cur.recoveredAt !== undefined) cur = undefined;
      continue;
    }
    // Passing the exact role to CloudFormation can use an open grant, never open or extend one.
    if (e.event_name === "PassRole") {
      if (cur && !cur.recovery && cur.attached.size > 0 && time < (cur.lease?.expires ?? cur.lastWrite + LEASE_MS))
        cur.calls.push(e);
      continue;
    }
    // Setup journals the final detach before it removes the markers. Keep
    // that same opener's confirmation and cleanup with the original window,
    // without allowing either to extend the interval of privileged work.
    if (
      !cur &&
      closed?.finalDetach &&
      closed.recoveredAt === undefined &&
      time - closed.lastWrite <= LEASE_MS &&
      closed.finalDetach.principal.session_issuer_h === e.principal.session_issuer_h
    ) {
      if (
        e.event_name === "TagRole" &&
        e.request["deployWindow.journalPhase"] === true &&
        e.request["deployWindow.keys"] === 1 &&
        closed.lease &&
        closed.tags.has(closed.lease.key)
      ) {
        trackTags(closed, e);
        closed.calls.push(e);
        continue;
      }
      if (e.event_name === "UntagRole" && removesInventory(closed, e)) {
        closed.calls.push(e);
        closed.tags.clear();
        continue;
      }
    }
    if (cur === undefined || time - cur.lastWrite > LEASE_MS) {
      cur = { calls: [], attached: new Set(), tags: new Set(), lastWrite: time };
      out.push(cur);
    }
    if (cur.recovery || (cur.lease && time > cur.lease.expires)) cur.unverifiedClose = true;
    if (removal) cur.firstRemoval ??= time;
    cur.lastWrite = time;
    cur.calls.push(e);
    if (e.event_name === "TagRole" || e.event_name === "UntagRole") trackTags(cur, e);
    if (e.event_name === "AttachRolePolicy" && e.request["deployWindow.retainedFuse"] !== true) {
      cur.firstGrant ??= time;
      cur.attached.add(policy);
    } else if (e.event_name === "DetachRolePolicy") {
      if (!cur.attached.delete(policy)) cur.unverifiedClose = true;
      else if (cur.attached.size === 0) {
        cur.finalDetach = e;
        cur = undefined;
      }
    }
  }
  return out;
}

// For an access entry the release fixes which operation can create the grant.
// A marker in a different Region, on another stack, or written later proves nothing.
function matchesOperation(w: Window, e: EventRecord, id: DeployIdentity): boolean {
  if (e.event_source !== "eks.amazonaws.com" || e.event_name !== "CreateAccessEntry") return true;
  // Case evidence uses this same set. Never mark an unconfigured cluster as
  // deployment work even when the access rule separately grades that call.
  if (
    e.request["accessEntry.exactPair"] !== true ||
    !id.access_clusters?.some((c) => c.region === e.region && c.name_h === e.request["accessEntry.cluster_h"])
  )
    return false;
  return w.calls.some(
    (c) =>
      c.event_name === "TagRole" &&
      at(c) <= at(e) &&
      Object.entries(c.request).some(
        ([key, value]) =>
          key.startsWith("deployWindow.stack_h.") &&
          typeof value === "string" &&
          (value === e.request["accessEntry.stack_h"] || value === e.request["accessEntry.additionalStack_h"]),
      ),
  );
}

// Every lease's life inside [from, to] holds a call CloudFormation made as the deploy role.
function attestedThroughout(from: number, to: number, attested: readonly number[]): boolean {
  let prev = from;
  for (const t of attested) {
    if (t <= from) continue;
    if (t >= to) break;
    if (t - prev > LEASE_MS) return false;
    prev = t;
  }
  return prev > from && to - prev <= LEASE_MS;
}

// A clean, unused lease is evidence of cleanup only. Never use it to attest a deployment.
export function deploymentEvidence(events: readonly EventRecord[], id: DeployIdentity | null, readEnd: IsoDateTime) {
  const proven = new Set<Tid>();
  const unused = new Set<Tid>();
  if (id === null) return { proven, unused };
  const deployRole = new Set([id.deploy_h]);
  const disqualifying: number[] = [];
  const attested: EventRecord[] = [];
  const uses: number[] = [];
  const calls: EventRecord[] = [];
  for (const e of events) {
    if (ownRole(e, deployRole)) uses.push(at(e));
    if (
      e.principal.wd_own === true &&
      e.account === id.hub_account &&
      e.principal.account === id.hub_account &&
      e.principal.type === "AssumedRole" &&
      e.principal.session_issuer_type === "Role" &&
      e.principal.session_issuer_h === id.deploy_h &&
      e.invoked_by === "cloudformation.amazonaws.com"
    ) {
      if (e.error_code === undefined && !e.read_only && e.request.readOnlyUnknown !== true) attested.push(e);
      // A call a service made for a session rests on that session's own call: only the latter is direct use.
    } else if (ownRole(e, deployRole) && e.invoked_by === undefined) disqualifying.push(at(e));
    const approved = windowCall(e, id);
    if (approved) calls.push(e);
    if (
      e.error_code === undefined &&
      (e.request["deployWindow.passedRole_h"] === id.deploy_h ||
        (e.event_source === "cloudformation.amazonaws.com" && e.request.roleARN_h === id.deploy_h)) &&
      !id.openers_h.has(e.principal.session_issuer_h as KeyedHash)
    )
      disqualifying.push(at(e));
    // Never infer a clean inventory from a filtered subset of the role's changes. Unknown
    // grants, removals or markers and outside writers adding grants or tags invalidate it.
    if (
      e.account === id.hub_account &&
      e.event_source === "iam.amazonaws.com" &&
      e.error_code === undefined &&
      e.lineage?.role_h === id.deploy_name_h &&
      (e.event_name === "PutRolePolicy" ||
        e.event_name === "DeleteRolePolicy" ||
        (WINDOW_WRITES.has(e.event_name) && !approved) ||
        ((e.event_name === "AttachRolePolicy" || e.event_name === "TagRole") &&
          !id.openers_h.has(e.principal.session_issuer_h as KeyedHash)))
    )
      disqualifying.push(at(e));
  }
  // CloudTrail timestamps have second precision. The recovery command detaches before it untags.
  calls.sort((a, b) => at(a) - at(b) || Number(a.event_name === "UntagRole") - Number(b.event_name === "UntagRole"));
  const endMs = Date.parse(readEnd);
  attested.sort((a, b) => at(a) - at(b));
  for (const w of windowsOf(calls, id)) {
    const from = at(w.calls[0] as EventRecord);
    const last = w.recoveredAt ?? at(w.calls.at(-1) as EventRecord);
    const opening = w.calls.find(
      (e) => e.event_name === "TagRole" && typeof e.request["deployWindow.lease_h"] === "string",
    );
    if (
      w.unverifiedClose ||
      last > endMs ||
      w.firstGrant === undefined ||
      !opening ||
      at(opening) > w.firstGrant ||
      !w.lease ||
      (w.recovery && w.recoveredAt === undefined)
    )
      continue;
    const closed = w.recoveredAt !== undefined || (w.attached.size === 0 && w.tags.size === 0);
    // A still-open window is provisional only through this read. Check the
    // entire tail after the last IAM write, and never infer an unused window.
    const deadline = w.handoff?.until ?? w.lease.expires;
    if (!closed && (!w.tags.has(w.lease.key) || endMs >= deadline)) continue;
    const to = closed ? last : endMs;
    if (disqualifying.some((t) => t >= from && t <= to)) continue;
    if (
      closed &&
      w.recoveredAt === undefined &&
      last - from < LEASE_TTL_SECONDS * 1000 &&
      last < w.lease.expires &&
      !uses.some((t) => t >= from && t <= last) &&
      !w.calls.some((e) => e.event_name === "PassRole")
    ) {
      for (const e of w.calls) unused.add(e.tid);
      continue;
    }
    // Recovery and cleanup cannot attest earlier work. Exclude both boundary seconds,
    // since CloudTrail cannot order calls with the same timestamp.
    const workEnd = Math.min(deadline, w.firstRemoval ?? to);
    const grant = w.firstGrant;
    const work = attested.filter((e) => at(e) > grant && at(e) < workEnd && matchesOperation(w, e, id));
    if (!attestedThroughout(from, closed ? workEnd : to, work.map(at))) continue;
    for (const e of [...w.calls, ...work]) proven.add(e.tid);
  }
  return { proven, unused };
}

export function deploymentCalls(
  events: readonly EventRecord[],
  id: DeployIdentity | null,
  readEnd: IsoDateTime,
): ReadonlySet<Tid> {
  return deploymentEvidence(events, id, readEnd).proven;
}
