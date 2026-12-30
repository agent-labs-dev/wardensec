import { compositeHash } from "../correlate/lineage.js";
import { type ExactTarget, scanTarget } from "../defend/case-input.js";
import { offersAnyContain } from "../defend/contain.js";
import { hasRoleHistory } from "../diff/role-history.js";
import { type Actor, type ActorId, actorIdOf } from "../intel/actor.js";
import { taskActivities } from "../intel/planreq.js";
import type { EvidenceStore } from "../intel/store.js";
import type { EventRecord } from "../model/event.js";
import type { EvidenceRecord } from "../model/evidence.js";
import type { Finding } from "../model/finding.js";
import type { Eid, KeyedHash } from "../model/primitives.js";
import type { CollectorReceipt } from "../model/receipt.js";
import {
  type ContainGone,
  type ContainTarget,
  FindingContainEntry,
  PRINCIPAL_ARN,
  RUN_CONTAIN_MAX,
  RUN_CONTAIN_MAX_BYTES,
  RunContain,
} from "../model/run-contain.js";
import { ahashFor } from "../normalise/canonical.js";
import { globRegistriesFor } from "../normalise/globs.js";
import type { HandleTable, KeyedHasher } from "../normalise/handles.js";
import { errorInfo } from "../obs/errors.js";
import type { ObsLog } from "../obs/log.js";
import type { RunObjectEntry } from "../state/rc.js";
import type { StateStore } from "../state/s3.js";
import { buildProtectedSet, judgeProtection } from "../verifier/judge/protect.js";
import { type DefendTarget, readTarget } from "../verifier/parse.js";
import { guardDutyInstance } from "../vulns/here.js";
import { type Composition, compositionOf } from "./composition.js";
import type { RunArtifacts, StepContext } from "./lifecycle.js";
import {
  type ChangedEntryRefusal,
  expanded,
  type Pins,
  podTarget,
  ScanTargets,
  workloadTarget,
} from "./scan-targets.js";
import { clusterArn } from "./scope.js";
import { investigationOf } from "./steps/common.js";

// (WIRING-AUDIT-2): the case actors' exact targets, read on the server side.

export type TargetType = "iam.role" | "iam.user";

export interface VerifiedArn {
  readonly arn: string;
  readonly type: TargetType;
  readonly account: string;
  /** The run's collected IAM inventory holds it (an `iam.role`/`iam.user` record), not only an event. */
  readonly inventory: boolean;
  readonly stable_id_h?: KeyedHash;
  /** The side-table handle the text came from: what a surface draws, fenced. */
  readonly handle: string;
}

export interface ArnIndex {
  readonly scan: ScanTargets;
  /** By the keyed hash of the ARN. */
  readonly byHash: ReadonlyMap<string, VerifiedArn>;
  /** By the side-table handle the record or event carries. */
  readonly byHandle: ReadonlyMap<string, VerifiedArn>;
  /** The keyed hashes of principals a deploy path used (event `is_deployer`): a session and its role. */
  readonly deployers: ReadonlySet<string>;
}

export interface IndexInput extends Pins {
  readonly evidence: Iterable<EvidenceRecord>;
  readonly events: Iterable<EventRecord>;
}

const ARN = /^arn:(aws(?:-[a-z]+)*):iam::([0-9]{12}):(role|user)\/([A-Za-z0-9_+=.@/-]{1,192})$/;
const ASSUMED = /^arn:(aws(?:-[a-z]+)*):sts::([0-9]{12}):assumed-role\/([A-Za-z0-9_+=.@-]{1,64})\/[^/]{1,64}$/;

function parsed(text: string): { type: TargetType; account: string } | null {
  if (text.length > 256) return null;
  const m = ARN.exec(text);
  if (m === null) return null;
  return { type: m[3] === "role" ? "iam.role" : "iam.user", account: m[2] as string };
}

/** The verified ARNs of the run: its inventory first, then the principals and resources its events name. */
export function arnIndexOf(input: IndexInput): ArnIndex {
  const byHash = new Map<string, VerifiedArn>();
  const byHandle = new Map<string, VerifiedArn>();
  const deployers = new Set<string>();
  const add = (h: string, handle: string, text: string, inventory: boolean, as?: TargetType, id?: KeyedHash): void => {
    const p = parsed(text);
    if (p === null || (as !== undefined && p.type !== as)) return;
    if (input.keyed(text) !== h) return;
    const prev = byHash.get(h);
    const stable = id ?? prev?.stable_id_h;
    const v: VerifiedArn = {
      arn: text,
      type: p.type,
      account: p.account,
      inventory: inventory || prev?.inventory === true,
      ...(stable === undefined ? {} : { stable_id_h: stable }),
      handle: prev?.handle ?? handle,
    };
    byHash.set(h, v);
    if (!byHandle.has(handle)) byHandle.set(handle, v);
  };
  const records: EvidenceRecord[] = [];
  for (const r of input.evidence) {
    if (
      r.kind === "iam.user" ||
      r.kind === "iam.access_key" ||
      r.kind === "k8s.node" ||
      r.kind === "k8s.workload" ||
      r.kind === "s3.bucket" ||
      r.kind === "eks.access_entry" ||
      r.kind === "ec2.instance" ||
      r.kind === "iam.instance_profile"
    )
      records.push(r);
    if (r.kind !== "iam.role" && r.kind !== "iam.user") continue;
    const h = r.material.Arn_h;
    if (typeof h !== "string") continue;
    const text = expanded(input, r.resource.handle, h);
    if (text !== undefined) add(h, r.resource.handle, text, true, r.kind, r.resource.stable_id_h);
  }
  for (const e of input.events) {
    const p = e.principal;
    if (p.is_deployer) {
      deployers.add(p.arn_h);
      // A session's target is its role, which the index holds by the issuer's hash.
      if (p.session_issuer_h !== undefined) deployers.add(p.session_issuer_h);
    }
    const text = expanded(input, p.handle, p.arn_h, "principal");
    if (text !== undefined && input.keyed(text) === p.arn_h) {
      if (p.type === "IAMUser") add(p.arn_h, p.handle, text, false, "iam.user");
      // An assumed role's session ARN drops the role's path: the derived ARN counts only when it hashes to the issuer.
      const m = ASSUMED.exec(text);
      if (p.type === "AssumedRole" && m !== null && p.session_issuer_h !== undefined) {
        add(p.session_issuer_h, p.handle, `arn:${m[1]}:iam::${m[2]}:role/${m[3]}`, false, "iam.role");
      }
    }
    for (const res of e.resources) {
      const t = expanded(input, res.handle, res.arn_h);
      if (t !== undefined) add(res.arn_h, res.handle, t, false);
    }
  }
  // An inventory record's handle is its own; events may name the same ARN under another handle kind.
  for (const v of byHash.values()) if (!byHandle.has(v.handle)) byHandle.set(v.handle, v);
  return { byHash, byHandle, deployers, scan: new ScanTargets(input, records, byHash) };
}

/** The request-mode target of a verified ARN: its account, `global`, its type and ARN, no pins. */
export function targetOf(v: VerifiedArn): DefendTarget {
  return { cloud: "aws", account: v.account, region: "global", type: v.type, arn: v.arn } as DefendTarget;
}

/** Each actor id the run's events could make, to its exact target, where the index verifies one. */
export function exactTargetsOf(
  events: Iterable<EventRecord>,
  index: ArnIndex,
  roleContext?: { readonly presence: ReadonlyMap<string, boolean>; readonly arns: ReadonlySet<KeyedHash> },
): Record<string, ExactTarget> {
  const out: Record<string, ExactTarget> = {};
  const refused = new Set<string>();
  const created = new Map<string, string>();
  const calls = [...events];
  for (const e of calls) {
    if (e.event_source !== "iam.amazonaws.com" || e.event_name !== "CreateRole" || e.error_code !== undefined) continue;
    const id = e.request["role.roleId_h"];
    const raw = e.request["role.roleId"];
    if (typeof id === "string" && typeof raw === "string") created.set(`${e.account}/${id}`, raw);
  }
  for (const e of calls) {
    const p = e.principal;
    const keyHash = p.access_key_h;
    if (p.type === "IAMUser" && keyHash) {
      const target = index.scan.key(p.account, keyHash);
      if (target && target.arn === index.byHash.get(p.arn_h)?.arn)
        out[actorIdOf("access_key", keyHash)] = { kind: "iam.access_key", target };
    }
    const minted = e.response_ref?.access_key_h;
    if (minted && !e.error_code && e.event_source === "iam.amazonaws.com" && e.event_name === "CreateAccessKey") {
      const target = index.scan.key(e.account, minted);
      if (target) out[actorIdOf("access_key", minted)] = { kind: "iam.access_key", target };
    }
    const pid = actorIdOf("principal", p.arn_h);
    const sid = p.access_key_h === undefined ? undefined : actorIdOf("session", p.access_key_h);
    const own = index.byHash.get(p.arn_h);
    const issuer = p.session_issuer_h === undefined ? undefined : index.byHash.get(p.session_issuer_h);
    const id = e.request["roleUse.issuerId_h"];
    const roleKey = `${p.account}/${id}`;
    const present = roleContext?.presence.get(roleKey);
    const contextualArn = p.session_issuer_h !== undefined && roleContext?.arns.has(p.session_issuer_h) === true;
    if (
      p.type === "AssumedRole" &&
      ((contextualArn && present !== true) ||
        present === false ||
        (present === true && (typeof id !== "string" || issuer?.stable_id_h !== id || issuer.account !== p.account)) ||
        (typeof id === "string" && issuer?.stable_id_h !== undefined && issuer.stable_id_h !== id))
    ) {
      refused.add(pid);
      if (sid !== undefined) refused.add(sid);
      continue;
    }
    if (!Object.hasOwn(out, pid) && p.type === "IAMUser" && own?.type === "iam.user")
      out[pid] = { kind: "iam.user", target: targetOf(own) };
    if (issuer === undefined) continue;
    const pin = present === true ? created.get(roleKey) : undefined;
    const target = pin === undefined ? targetOf(issuer) : ({ ...targetOf(issuer), unique_id: pin } as DefendTarget);
    if (p.type === "AssumedRole" && issuer.type === "iam.role" && (!Object.hasOwn(out, pid) || pin !== undefined))
      out[pid] = { kind: "iam.role", target };
    if (sid !== undefined && (!Object.hasOwn(out, sid) || pin !== undefined))
      out[sid] = { kind: "sts.session", issuer: target };
  }
  for (const id of refused) delete out[id];
  return out;
}

const NOTHING_PROTECTED = buildProtectedSet({
  wardensec: [],
  deploy: [],
  installer: [],
  customer: [],
  breakglass: [],
  deploy_assumers: [],
  instances: [],
  buckets: [],
  k8s_uids: [],
});

/** The ARNs no plan request or preview names: protected by name (protect.ts) or used by a deploy path. */
export function protectedArnsOf(index: ArnIndex): string[] {
  const out = new Set<string>();
  for (const [h, v] of index.byHash) {
    if (index.deployers.has(h) || judgeProtection(targetOf(v), NOTHING_PROTECTED, {}) !== null) out.add(v.arn);
  }
  return [...out].sort();
}

export interface CaseTargets {
  readonly exact: Readonly<Record<string, ExactTarget>>;
  readonly protected_arns: readonly string[];
}

/** The cases step's targets over the run's store, side table and keyed hasher. */
export function caseTargetsOf(input: IndexInput & { readonly events: readonly EventRecord[] }): CaseTargets & {
  readonly index: ArnIndex;
} {
  const index = arnIndexOf(input);
  return { exact: exactTargetsOf(input.events, index), protected_arns: protectedArnsOf(index), index };
}

// ---- the Contain panel's facts ----

export const CONTAIN_TARGETS_MAX = 16;
export const CONTAIN_EVENTS_MAX = 8;

export interface FindingContain {
  readonly finding_id: string;
  readonly targets: readonly DefendTarget[];
  readonly trail_events: readonly { readonly account: string; readonly region: string; readonly event_id: string }[];
  readonly gone?: readonly ContainGone[];
}

/**
 * A finding's targets and trail events from its own records: the resources it names whose ARN the index verifies, and
 * the CloudTrail events it cites (their AWS-written event ids).
 */
export function findingContainOf(
  f: Finding | Pick<Finding, "finding_id" | "resources" | "evidence">,
  index: ArnIndex,
  events: { get(t: string): EventRecord | undefined },
  held: { get(eid: string): EvidenceRecord | undefined } = { get: () => undefined },
  run = index.scan.run,
): FindingContain | null {
  const targets: DefendTarget[] = [];
  const seen = new Set<string>();
  if (run && "rule_id" in f) {
    for (const t of index.scan.forFinding(run, f, events)) {
      const id = String(t.key_ref ?? t.key_id ?? t.uid ?? t.arn);
      if (seen.has(id) || targets.length >= CONTAIN_TARGETS_MAX) continue;
      seen.add(id);
      targets.push(t);
    }
  }
  const take = (v: VerifiedArn | undefined): void => {
    if (v === undefined || seen.has(v.arn) || targets.length >= CONTAIN_TARGETS_MAX) return;
    seen.add(v.arn);
    targets.push(targetOf(v));
  };
  // A held record's handle is another run's: it names its target by keyed ARN hash.
  const foreign = new Set<string>();
  const heldArns: string[] = [];
  for (const c of f.evidence) {
    const r = held.get(c.ref);
    if (r === undefined) continue;
    foreign.add(r.resource.handle);
    const h = r.material.Arn_h;
    if ((r.kind === "iam.role" || r.kind === "iam.user") && typeof h === "string") heldArns.push(h);
  }
  for (const r of f.resources) {
    if (foreign.has(r.handle)) continue;
    const v = index.byHandle.get(r.handle);
    if (
      "rule_id" in f &&
      f.facts.code === "INSTANCE_CREDS_OFF_HOST" &&
      !f.evidence.some(({ ref }) => {
        const p = events.get(ref)?.principal;
        return (
          p &&
          p.handle === r.handle &&
          p.arn_h === f.facts.principal_h &&
          index.byHash.get(p.session_issuer_h ?? "")?.arn === v?.arn
        );
      })
    )
      continue;
    take(v);
  }
  for (const h of heldArns) take(index.byHash.get(h));
  const trail: FindingContain["trail_events"][number][] = [];
  for (const c of f.evidence) {
    if (!c.ref.startsWith("t/")) continue;
    const e = events.get(c.ref);
    if (e === undefined || trail.length >= CONTAIN_EVENTS_MAX) continue;
    trail.push({ account: e.account, region: e.region, event_id: c.ref.slice(2) });
  }
  if (targets.length === 0 && trail.length === 0) return null;
  return { finding_id: f.finding_id, targets: pinned(f, targets, index, events), trail_events: trail };
}

// A role or user the finding's own creation call made is pinned to the id AWS gave it there.
function pinned(
  f: Pick<Finding, "evidence">,
  targets: readonly DefendTarget[],
  index: ArnIndex,
  events: { get(t: string): EventRecord | undefined },
): DefendTarget[] {
  const ids = new Map<string, string>();
  for (const c of f.evidence) {
    const e = events.get(c.ref);
    const id = e?.request["role.roleId"] ?? e?.request["user.userId"];
    if (e === undefined || typeof id !== "string" || e.error_code !== undefined) continue;
    for (const r of e.resources) {
      const v = index.byHandle.get(r.handle);
      if (v !== undefined) ids.set(v.arn, id);
    }
  }
  return targets.map((t) => {
    if (t.type !== "iam.role" && t.type !== "iam.user") return t;
    const id = ids.get(String(t.arn));
    return id === undefined ? t : ({ ...t, unique_id: id } as DefendTarget);
  });
}

/** Whether the run's own IAM read of the account is whole. */
export function iamWholeOf(receipts: readonly Pick<CollectorReceipt, "collector" | "account" | "status">[]) {
  return (account: string): boolean =>
    receipts.some((r) => r.collector === "iam" && r.account === account && r.status === "OK");
}

// ---- the run's reader ----

/** Account-wide, before selecting actors. An incomplete scan never supplies a partial list as a census. */
export function adminCandidates(
  store: EvidenceStore,
  index: ArnIndex | null,
  c: Pick<Composition, "tiers" | "principalIds" | "keyed">,
) {
  const result = new Map<string, DefendTarget[]>();
  if (!index || !c.tiers || !c.principalIds) return result;
  const receipts = store.coverage.receipts.filter((r) => r.collector === "iam");
  for (const r of receipts) if (r.status === "OK" && r.next_token_exhausted) result.set(r.account, []);
  for (const r of receipts) if (r.status !== "OK" || !r.next_token_exhausted) result.delete(r.account);
  for (const r of store.evidence.values()) {
    if (r.kind !== "iam.role" && r.kind !== "iam.user") continue;
    const account = r.source.account;
    const list = result.get(account);
    if (!list) continue;
    const h = String(r.material.Arn_h);
    const tier = c.tiers.get(h);
    if (
      r.collector_run_id !== store.run_id ||
      r.material.IamJoinAmbiguous ||
      !tier ||
      tier === "unresolved" ||
      tier === "unobserved_groups" ||
      ahashFor(r.material, r.fingerprints) !== r.ahash
    ) {
      result.delete(account);
      continue;
    }
    if (tier !== "admin") continue;
    const known = index.byHash.get(h);
    const unique_id = c.principalIds.get(r.resource.stable_id_h);
    if (
      !known?.inventory ||
      known.account !== account ||
      known.type !== r.kind ||
      !unique_id ||
      c.keyed(unique_id) !== r.resource.stable_id_h ||
      list.length >= 40 ||
      list.some((t) => t.arn === known.arn || t.unique_id === unique_id)
    ) {
      result.delete(account);
      continue;
    }
    try {
      list.push(readTarget({ ...targetOf(known), unique_id }));
    } catch {
      result.delete(account);
    }
  }
  return result;
}

/**
 * The V-012 entry joins this run dropped, one line per closed reason with its count: fixed codes and integers
 * only, so a target missing live is diagnosable from the run log without an ARN, hash or name ever riding it.
 */
export function logEntryRefusals(index: ArnIndex, log: Pick<ObsLog, "warn">): void {
  const refusals = index.scan.entryRefusals;
  for (const reason of Object.keys(refusals).sort() as ChangedEntryRefusal[]) {
    const count = refusals[reason] ?? 0;
    if (count > 0) log.warn("cases.entry_refused", { reason, count });
  }
}

const RUN_INDEX = new WeakMap<Composition, ArnIndex>();

/** The run's verified ARNs over its investigation store, built once per run; null before the investigation. */
export function runArnIndex(c: Composition): ArnIndex | null {
  const held = RUN_INDEX.get(c);
  if (held !== undefined) return held;
  const inv = investigationOf(c);
  if (inv === null) return null;
  const index = arnIndexOf({
    entryCalls: c.entryCalls,
    principalIds: c.principalIds,
    residentArn: c.residentArn,
    arnOf: (hash) => globRegistriesFor(c).arns.arnOf(hash),
    evidence: inv.store.evidence.values(),
    events: inv.store.events.values(),
    handles: c.handles,
    keyed: c.keyed,
  });
  RUN_INDEX.set(c, index);
  return index;
}

interface HostResponse {
  readonly actor: Actor;
  readonly task?: KeyedHash;
  readonly host: EvidenceRecord;
  readonly finding: Finding;
}

const OPEN_FINDING = new Set(["NEW", "CHANGED", "REOPENED", "PERSISTING", "OPEN"]);

/** A directly cited pod or a corroborated host of an internet-reachable vulnerability. */
export function hostResponsesOf(findings: Iterable<Finding>, store: EvidenceStore): Map<ActorId, HostResponse> {
  const responses = new Map<ActorId, HostResponse>();
  for (const finding of findings) {
    if (finding.facts.before_install === true || !OPEN_FINDING.has(finding.state)) continue;
    if (finding.cluster)
      for (const cite of finding.evidence) {
        const pod = store.evidence.get(cite.ref as Eid);
        if (
          (pod?.kind === "k8s.pod" ||
            (pod?.kind === "k8s.node" && finding.rule_id === "V-014b" && finding.facts.node_port_path === "direct") ||
            (pod?.kind === "k8s.workload" &&
              pod.material.workload_kind === "CronJob" &&
              finding.rule_id === "V-031")) &&
          pod.collector_run_id === store.run_id &&
          pod.ahash === cite.ahash_at_eval &&
          pod.source.account === finding.account &&
          (finding.region === undefined || pod.source.region === finding.region) &&
          pod.source.cluster === finding.cluster &&
          finding.resources.some((x) => x.handle === pod.resource.handle && x.type === pod.resource.type) &&
          (pod.kind === "k8s.pod"
            ? typeof pod.volatile.pod_identity_h === "string"
            : typeof pod.volatile.uid === "string")
        ) {
          const actor_id = actorIdOf(
            "workload",
            compositeHash(
              pod.source.account,
              pod.source.region,
              pod.kind === "k8s.pod" ? String(pod.volatile.pod_identity_h) : pod.resource.stable_id_h,
            ),
          );
          if (!responses.has(actor_id))
            responses.set(actor_id, {
              actor: {
                actor_id,
                kind: "workload",
                entry: "lineage",
                role_in_case: "member",
                value: pod.resource.handle,
                first_seen: pod.observed_at,
                last_seen: pod.observed_at,
                evidence: [pod.eid],
              },
              host: pod,
              finding,
            });
        }
      }
    if (
      finding.rule_id !== "V-047" ||
      finding.facts.check !== "EXPLOITATION_HERE" ||
      finding.facts.exploited !== "here" ||
      finding.facts.network_vector !== true ||
      !finding.exposure.internet
    )
      continue;
    const records = finding.evidence.flatMap((citation) => {
      const record = store.evidence.get(citation.ref as Eid);
      return record?.ahash === citation.ahash_at_eval &&
        record.collector_run_id === store.run_id &&
        record.source.account === finding.account &&
        record.source.region === finding.region
        ? [record]
        : [];
    });
    const software = records.find((r) => r.eid === finding.evidence[0]?.ref && r.kind === "sw.package");
    if (software) {
      for (const { image, actor_id, activity, record } of taskActivities(records)) {
        if (responses.has(actor_id)) continue;
        responses.set(actor_id, {
          actor: {
            actor_id,
            kind: "workload",
            entry: "lineage",
            role_in_case: "member",
            value: image.resource.handle,
            first_seen: activity.at,
            last_seen: activity.last,
            evidence: [image.eid, record.eid],
          },
          host: image,
          task: activity.id,
          finding,
        });
      }
    }
    const host = records.find(
      (r) => r.kind === "ec2.instance" && r.resource.stable_id_h === software?.material.resource_h,
    );
    if (host === undefined) continue;
    const activity = records
      .flatMap((r) => {
        const details = guardDutyInstance(r);
        return details?.instance === host.resource.stable_id_h ? [{ ref: r.eid, ...details }] : [];
      })
      .sort((a, b) => Date.parse(b.last) - Date.parse(a.last) || a.ref.localeCompare(b.ref))[0];
    if (activity === undefined) continue;
    const identity = compositeHash(host.source.account, host.source.region, host.resource.stable_id_h);
    const actor_id = actorIdOf("workload", identity);
    if (responses.has(actor_id)) continue;
    responses.set(actor_id, {
      actor: {
        actor_id,
        kind: "workload",
        entry: "lineage",
        role_in_case: "member",
        value: host.resource.handle,
        first_seen: activity.at,
        last_seen: activity.last,
        evidence: [host.eid, activity.ref],
      },
      host,
      finding,
    });
  }
  return responses;
}

/** StageDeps.caseTargets in production: the run's own reader. No investigation: no target, nothing protected. */
export function runCaseTargets(ctx: StepContext, a: RunArtifacts): Promise<CaseTargets> {
  const c = compositionOf(a);
  const index = runArnIndex(c);
  const inv = investigationOf(c);
  if (index === null || inv === null) return Promise.resolve({ exact: {}, protected_arns: [] });
  const presence = new Map<string, boolean>();
  const arns = new Set<KeyedHash>();
  for (const f of a.findings) {
    if (!hasRoleHistory(f)) continue;
    const key = `${f.account}/${f.facts.target_h}`;
    presence.set(key, f.facts.role_current === "present" && presence.get(key) !== false);
    const ref = f.evidence[0]?.ref as EventRecord["tid"];
    for (const r of inv.store.events.get(ref)?.resources ?? []) {
      if (r.type === "AWS::IAM::Role") arns.add(r.arn_h);
    }
  }
  const exact = exactTargetsOf(inv.store.events.values(), index, { presence, arns });
  for (const [id, { host, task }] of hostResponsesOf(a.findings, inv.store)) {
    if (host.kind.startsWith("k8s.")) {
      const resident = a.plan?.resident;
      if (
        ctx.run.config.hosting === "ecs" ||
        !resident ||
        resident.account !== host.source.account ||
        resident.region !== host.source.region ||
        resident.name !== host.source.cluster
      )
        continue;
      const arn = clusterArn(ctx.run.config.config.partition, resident);
      if (host.kind !== "k8s.pod") {
        const target = workloadTarget(c, host, arn);
        if (target) exact[id] = { kind: target.kind === "Node" ? "k8s.node" : "k8s.cronjob", target };
        continue;
      }
      const target = podTarget(c, host, arn);
      if (target) exact[id] = { kind: "k8s.pod", target, node: null, role: null };
      continue;
    }
    if (task) {
      const arn = c.taskArns?.get(task);
      if (!arn || c.keyed(arn) !== task || !arn.startsWith("arn:" + ctx.run.config.config.partition + ":ecs:"))
        continue;
      const { account, region } = host.source;
      try {
        const target = readTarget({ cloud: "aws", type: "ecs.task", arn, account, region }, "task", true);
        exact[id] = { kind: "ecs.task", target };
      } catch {
        continue;
      }
      continue;
    }
    const instance = c.handles.expand(host.resource.handle)?.text;
    const { account, region } = host.source;
    const vpc = instance === undefined ? undefined : c.ec2.instance_vpcs?.[`${account}/${region}`]?.[instance];
    if (
      instance === undefined ||
      c.keyed(instance) !== host.resource.stable_id_h ||
      vpc === undefined ||
      !/^vpc-[0-9a-f]{8,17}$/.test(vpc) ||
      c.keyed(vpc) !== host.material.VpcId_h
    )
      continue;
    const partition = ctx.run.config.config.partition;
    try {
      const target = readTarget(
        {
          cloud: "aws",
          account,
          region,
          type: "ec2.instance",
          arn: `arn:${partition}:ec2:${region}:${account}:instance/${instance}`,
          instance_id: instance,
        },
        "instance",
        true,
      );
      exact[id] = { kind: "ec2.instance", target, vpc_id: vpc, role: null };
    } catch {
      // An identifier the verifier cannot parse cannot become a plan target.
    }
  }
  return Promise.resolve({ exact, protected_arns: protectedArnsOf(index) });
}

// ---- the Contain panel's facts, written beside the board ----

export interface CarriedContain {
  readonly made: ReadonlySet<string>;
  readonly contain: ReadonlyMap<string, FindingContainEntry>;
  /** By finding id, the text the baseline's board gave each resource (`shownKey`). */
  readonly names?: ReadonlyMap<string, ReadonlyMap<string, string>>;
}

const NONE: ReadonlyMap<string, string> = new Map();

// The target types that carry a name of their own, so that Warden's can be told by it.
const NAMED_TARGETS: ReadonlySet<string> = new Set([
  "iam.role",
  "iam.user",
  "iam.access_key",
  "eks.access_entry",
  "s3.bucket",
  "ecs.task",
]);

// The Contain panel's own filter: Warden's roles and the deploy path's are never offered. It only decides what is shown.
// The Verifier refuses a protected target by itself, whatever a plan names. The empty principal id says that the
// entry's principal was not resolved here, so the entry is judged by the principal's name.
function offerable(t: DefendTarget | ContainTarget, protectedArns: ReadonlySet<string>): boolean {
  if (t.cloud === "aws") {
    if (protectedArns.has(String("principal_arn" in t ? t.principal_arn : t.arn))) return false;
    if (!NAMED_TARGETS.has(String(t.type))) return true;
  }
  return judgeProtection(t as DefendTarget, NOTHING_PROTECTED, { principal_unique_id: "" }) === null;
}

// Findings about what a call made: the caller is context there when it is the administrator at work.
const madeByCall = (f: Finding): boolean =>
  f.rule_id === "V-003" || (f.rule_id === "V-004" && (f.facts.code === "mint" || f.facts.code === "burst"));

// Whether a finding's resource is the principal that made the call. V-003 gives it a principal type (AssumedRole).
// V-004 gives it a resource type, like the key's owner, but names it by a principal's handle, never a record's.
const namesCaller = (f: Finding, handle: string, type: string): boolean =>
  !type.startsWith("AWS::") || (f.rule_id === "V-004" && handle.startsWith("user-"));

// Whether the caller may own a key the finding is about: a user who minted a key on itself, or one whose owner was not
// read. The rule's own facts say so on every run, where an owner's handle may be another run's.
const mayOwnKey = ({ rule_id, facts }: Finding): boolean =>
  rule_id === "V-004" &&
  facts.principal_type === "IAMUser" &&
  (facts.code === "mint" ? facts.cross_user !== true : Number(facts.cross_user_mints) !== Number(facts.keys_created));

const SESSION_ARN = /^arn:([^:]+):sts::([0-9]{12}):assumed-role\/([^/]+)\//;

// Every cited call is in this run's read and came from the estate's own network. From anywhere else, or unread, the
// caller may be a stolen session, so it stays a target.
function fromOwnNetwork(f: Finding, events: { get(t: string): EventRecord | undefined }): boolean {
  const calls = f.evidence.filter(({ ref }) => ref.startsWith("t/")).map(({ ref }) => events.get(ref));
  return calls.length > 0 && calls.every((e) => e?.src.ip_class === "org_egress");
}

/**
 * Whether a principal is only the finding's caller: the identity that signed a cited call from the estate's own
 * network, and not itself what the call made or changed. A carried row's caller is told by the name its baseline's
 * board gave it.
 */
function callerTest(
  f: Finding,
  index: ArnIndex,
  events: { get(t: string): EventRecord | undefined },
  names: ReadonlyMap<string, string> | undefined,
): (t: DefendTarget | ContainTarget) => boolean {
  if (!madeByCall(f) || mayOwnKey(f) || !fromOwnNetwork(f, events)) return () => false;
  const callers = new Set<string>();
  const subjects = new Set<string>();
  const principals = f.evidence.flatMap(({ ref }) => events.get(ref)?.principal ?? []);
  for (const { handle, type } of f.resources) {
    const own = !namesCaller(f, handle, type);
    const named = names?.get(`${handle}|${type}`);
    if (names !== undefined) {
      if (named !== undefined) (own ? subjects : callers).add(named);
      continue;
    }
    const by = own ? undefined : principals.find((p) => p.handle === handle);
    const arns = [index.byHandle.get(handle)?.arn, index.byHash.get(by?.session_issuer_h ?? "")?.arn];
    for (const arn of arns) if (arn !== undefined) (own ? subjects : callers).add(arn);
  }
  // A session's text carries its role's name without the role's path.
  const sessions = [...callers].flatMap((arn) => {
    const m = SESSION_ARN.exec(arn);
    return m === null ? [] : [{ account: m[2], role: m[3] }];
  });
  return (t) => {
    if (t.cloud !== "aws" || (t.type !== "iam.role" && t.type !== "iam.user")) return false;
    const arn = String(t.arn);
    if (subjects.has(arn)) return false;
    return (
      callers.has(arn) ||
      (t.type === "iam.role" &&
        sessions.some((s) => s.account === t.account && s.role === arn.slice(arn.lastIndexOf("/") + 1)))
    );
  };
}

/** The run's RunContain: every finding the contain table offers rows for and whose records name a target or event. */
export function runContainOf(
  run_id: string,
  report_hash: string,
  findings: readonly Finding[],
  index: ArnIndex,
  events: { get(t: string): EventRecord | undefined },
  held?: { get(eid: string): EvidenceRecord | undefined },
  more: {
    readonly carried?: CarriedContain;
    readonly changes?: TargetChanges;
    readonly fullIamWhole?: (account: string) => boolean;
  } = {},
): RunContain {
  const out: FindingContainEntry[] = [];
  const protectedArns = new Set(protectedArnsOf(index));
  // The file's frame and keys, then each entry and its separator: never more than its readers read.
  let bytes = 256;
  for (const f of findings) {
    if (out.length >= RUN_CONTAIN_MAX) break;
    if (!offersAnyContain(f.rule_id, f.title)) continue;
    if (hasRoleHistory(f) && f.facts.role_current !== "present") continue;
    // An incomplete full IAM read cannot renew an ordinary V-003 creation's offer from a previous board.
    if (
      f.rule_id === "V-003" &&
      f.facts.code === "NEW_ROLE_BY_NON_DEPLOYER" &&
      more.fullIamWhole?.(f.account) === false
    )
      continue;
    // A carried row's handles are its baseline's: it keeps what that run offered, never this run's target by number.
    const current = more.carried === undefined || more.carried.made.has(f.fingerprint);
    let kept = current ? findingContainOf(f, index, events, held, run_id) : more.carried?.contain.get(f.finding_id);
    if (kept === undefined || kept === null) continue;
    const isCaller = callerTest(
      f,
      index,
      events,
      current ? undefined : (more.carried?.names?.get(f.finding_id) ?? NONE),
    );
    const offered = kept.targets.filter((t) => offerable(t, protectedArns) && !isCaller(t));
    if (offered.length < kept.targets.length) {
      if (offered.length === 0 && kept.trail_events.length === 0) continue;
      kept = { ...kept, targets: offered } as typeof kept;
    }
    // An access-entry change can name only the IAM caller. That does not pin the entry to suspend.
    if (f.rule_id === "V-012" && !kept.targets.some((t) => t.type === "eks.access_entry")) continue;
    if ((f.rule_id === "V-015" || f.rule_id === "V-015a") && !kept.targets.some((t) => t.type === "s3.bucket"))
      continue;
    // V-008's one contain row is the bucket block: without a pinned bucket target there is nothing safe to offer.
    if (f.rule_id === "V-008" && !kept.targets.some((t) => t.type === "s3.bucket")) continue;
    // A carried V-008 bucket offer stands only while this run's bucket read still pins it: a fully enabled live
    // block, or a read that cannot confirm the exposure, drops the baseline's bucket target instead of renewing it.
    if (f.rule_id === "V-008" && !current) {
      const now = findingContainOf(f, index, events, held, run_id);
      const confirmed = new Set((now?.targets ?? []).filter((t) => t.type === "s3.bucket").map((t) => String(t.arn)));
      const targets = kept.targets.filter((t) => t.type !== "s3.bucket" || confirmed.has(String(t.arn)));
      if (!targets.some((t) => t.type === "s3.bucket")) continue;
      kept = { ...kept, targets };
    }
    if (hasRoleHistory(f)) {
      const ids = new Set(
        f.resources.flatMap(({ handle }) => {
          const v = index.byHandle.get(handle);
          return v?.type === "iam.role" && v.account === f.account && v.stable_id_h === f.facts.target_h ? [v.arn] : [];
        }),
      );
      const targets = kept.targets.filter((t) => ids.has(String(t.arn)) && "unique_id" in t);
      if (targets.length === 0) continue;
      kept = { ...kept, targets };
    }
    // A row filed again keeps what its baseline found gone.
    const prior = more.carried?.contain.get(f.finding_id)?.gone ?? [];
    const merged = prior.length === 0 ? kept : withPrior(kept, prior);
    const x = more.changes === undefined ? merged : withGone(f, merged, more.changes);
    // Only surviving roles can bring their own entries into a bundle. A carried row keeps its own pins.
    const targets = [...x.targets];
    if (current && (f.rule_id === "V-003" || f.rule_id === "V-017a")) {
      for (const role of x.targets) {
        const { cloud } = role;
        if (cloud !== "aws" || role.type !== "iam.role") continue;
        for (const t of index.scan.forRole(run_id, String(role.arn))) {
          if (targets.length >= CONTAIN_TARGETS_MAX) break;
          if (offerable(t, protectedArns) && !targets.some((x) => x.cloud === "aws" && x.arn === t.arn))
            targets.push(t);
        }
      }
    }
    const entry = FindingContainEntry.safeParse({ ...x, targets: targets.map(scanTarget) });
    if (!entry.success) continue;
    bytes += Buffer.byteLength(JSON.stringify(entry.data)) + 1;
    if (bytes > RUN_CONTAIN_MAX_BYTES) break;
    out.push(entry.data);
  }
  return RunContain.parse({ v: 1, run_id, report_hash, findings: out });
}

interface PrincipalCall {
  readonly made: boolean;
  readonly at: string;
  readonly by: string | undefined;
  readonly tid: string;
}

export interface TargetChanges {
  gone(t: ContainTarget, since: string | undefined, cited: ReadonlySet<string>): ContainGone | null;
}

const CALLS: Readonly<Record<string, { made: boolean; type: TargetType; key: string }>> = {
  CreateRole: { made: true, type: "iam.role", key: "roleName" },
  DeleteRole: { made: false, type: "iam.role", key: "roleName" },
  CreateUser: { made: true, type: "iam.user", key: "userName" },
  DeleteUser: { made: false, type: "iam.user", key: "userName" },
};

// A caller named by an ARN; an AWS service or anything else is left unnamed.
const callerOf = (t: string | undefined): string | undefined =>
  t !== undefined && t.length <= 256 && PRINCIPAL_ARN.test(t) ? t : undefined;

const nameKey = (account: string, type: string, name: string): string => `${account}|${type}|${name}`;

// A role or user deleted or made again after the finding's call, or missing from a whole IAM read taken after it.
export function targetChangesOf(input: {
  readonly events: Iterable<EventRecord>;
  readonly evidence: Iterable<EvidenceRecord>;
  readonly handles: Pick<HandleTable, "expand">;
  readonly index: ArnIndex;
  readonly keyed: KeyedHasher;
  readonly iamWhole: (account: string) => boolean;
}): TargetChanges {
  const calls = new Map<string, PrincipalCall[]>();
  const text = (h: unknown): string | undefined => {
    if (typeof h !== "string") return undefined;
    const t = input.handles.expand(h)?.text;
    return t === undefined ? undefined : String(t);
  };
  for (const e of input.events) {
    const c = CALLS[e.event_name];
    if (c === undefined || e.event_source !== "iam.amazonaws.com" || e.error_code !== undefined) continue;
    const name = text(e.request[c.key]);
    if (name === undefined) continue;
    const k = nameKey(e.account, c.type, name);
    calls.set(k, [
      ...(calls.get(k) ?? []),
      { made: c.made, at: e.time, by: callerOf(text(e.principal.handle)), tid: e.tid },
    ]);
  }
  const readAt = new Map<string, string>();
  for (const r of input.evidence) {
    if (r.kind !== "iam.role" && r.kind !== "iam.user") continue;
    const was = readAt.get(r.source.account);
    if (was === undefined || r.observed_at < was) readAt.set(r.source.account, r.observed_at);
  }
  return {
    gone(t, since, cited) {
      if (t.cloud !== "aws" || (t.type !== "iam.role" && t.type !== "iam.user")) return null;
      const name = t.arn.slice(t.arn.lastIndexOf("/") + 1);
      const after = (at: string) => since === undefined || Date.parse(at) >= Date.parse(since);
      const last = (calls.get(nameKey(t.account, t.type, name)) ?? [])
        .filter((c) => after(c.at) && !cited.has(c.tid))
        .sort((a, b) => Date.parse(a.at) - Date.parse(b.at))
        .at(-1);
      const base = { arn: t.arn, type: t.type };
      if (last !== undefined)
        return {
          ...base,
          why: last.made ? "again" : "deleted",
          at: last.at,
          ...(last.by === undefined ? {} : { by: last.by }),
        };
      const read = readAt.get(t.account);
      const held = input.index.byHash.get(input.keyed(t.arn))?.inventory === true;
      if (since === undefined || read === undefined || held || !input.iamWhole(t.account)) return null;
      return Date.parse(read) > Date.parse(since) ? { ...base, why: "absent" } : null;
    },
  };
}

function withPrior(x: FindingContain | FindingContainEntry, prior: readonly ContainGone[]): FindingContain {
  const was = new Set(prior.map((g) => g.arn));
  const gone = [...prior, ...(("gone" in x ? x.gone : undefined) ?? []).filter((g) => !was.has(g.arn))];
  return { ...x, targets: (x.targets as readonly DefendTarget[]).filter((t) => !was.has(String(t.arn))), gone };
}

function withGone(f: Finding, x: FindingContain | FindingContainEntry, changes: TargetChanges): FindingContain {
  const since = typeof f.facts.last_call_at === "string" ? f.facts.last_call_at : undefined;
  const cited = new Set(f.evidence.map((c) => c.ref));
  const targets: DefendTarget[] = [];
  const gone: ContainGone[] = [...(("gone" in x ? x.gone : undefined) ?? [])];
  for (const t of x.targets as readonly ContainTarget[]) {
    const g = changes.gone(t, since, cited);
    if (g === null) targets.push(t as DefendTarget);
    else if (!gone.some((y) => y.arn === g.arn)) gone.push(g);
  }
  return { ...x, targets, ...(gone.length === 0 ? {} : { gone }) };
}

/** Writes it once; a failed write is logged by its code and the run goes on (the panel then offers nothing). */
export async function writeRunContain(
  state: Pick<StateStore, "putRunContain">,
  log: Pick<ObsLog, "error">,
  contain: RunContain,
): Promise<(RunObjectEntry & { refused: boolean }) | null> {
  let object: (RunObjectEntry & { refused: boolean }) | null = null;
  try {
    await state.putRunContain(contain, (o, outcome) => {
      object = { key: o.key, sha256: o.sha256, bytes: o.bytes, refused: outcome === "refused" };
    });
  } catch (e) {
    log.error("cases.index_failed", { code: "CONTAIN_INDEX_WRITE_FAILED", error: errorInfo(e) });
    return null;
  }
  return object;
}

/** The run's collected inventory records (iam.role / iam.user) whose verified ARN is `arn`: the agents' sweep cache. */
export function inventoryOf(c: Composition): (arn: string) => EvidenceRecord[] {
  const index = runArnIndex(c);
  const inv = investigationOf(c);
  if (index === null || inv === null) return () => [];
  const byArn = new Map<string, EvidenceRecord[]>();
  for (const r of inv.store.evidence.values()) {
    if (r.kind !== "iam.role" && r.kind !== "iam.user") continue;
    const h = r.material.Arn_h;
    const v = typeof h === "string" ? index.byHash.get(h) : undefined;
    if (v === undefined || !v.inventory) continue;
    byArn.set(v.arn, [...(byArn.get(v.arn) ?? []), r]);
  }
  return (arn) => byArn.get(arn) ?? [];
}

// ----: what the agents' follow-up reads resolve against -------------------------------------------------------

/** The account a targeted lookup's subject lives in, from the run's own records; null: the hub decides. */
export function subjectAccountOf(
  c: Composition,
): (attr: { readonly key: "AccessKeyId" | "Username"; readonly value: string }) => string | null {
  const index = runArnIndex(c);
  const inv = investigationOf(c);
  if (index === null || inv === null) return () => null;
  return (attr) => {
    if (attr.key === "AccessKeyId") {
      const h = c.keyed(attr.value);
      let best: EventRecord | null = null;
      for (const e of inv.store.events.values()) {
        if (e.principal.access_key_h !== h) continue;
        if (best === null || Date.parse(e.time) > Date.parse(best.time)) best = e;
      }
      return best?.account ?? null;
    }
    const accounts = [
      ...new Set(
        [...index.byHash.values()]
          .filter((v) => v.type === "iam.user" && v.arn.endsWith(`/${attr.value}`))
          .map((v) => v.account),
      ),
    ].sort();
    return accounts.length === 1 ? (accounts[0] as string) : null;
  };
}

/**
 * The cluster identities the run's collected Kubernetes inventory names (`system:serviceaccount:<ns>:<name>`): a
 * service account record's side-table text, kept only when it hashes back to the record's own identity hash.
 */
export function k8sIdentitiesOf(c: Composition): Set<string> {
  const out = new Set<string>();
  const inv = investigationOf(c);
  if (inv === null) return out;
  for (const r of inv.store.evidence.values()) {
    if (r.kind !== "k8s.serviceaccount" || r.source.cluster === undefined) continue;
    const text = c.handles.expand(r.resource.handle)?.text;
    if (text === undefined || c.keyed(`${r.source.cluster}:${String(text)}`) !== r.resource.stable_id_h) continue;
    const m = /^([a-z0-9][a-z0-9.-]{0,62})\/([a-z0-9][a-z0-9.-]{0,252})$/.exec(String(text));
    if (m !== null) out.add(`system:serviceaccount:${m[1]}:${m[2]}`);
  }
  return out;
}
