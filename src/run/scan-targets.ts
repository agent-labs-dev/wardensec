import { z } from "zod";
import { scanTarget } from "../defend/case-input.js";
import type { EventRecord } from "../model/event.js";
import { type EvidenceRecord, eidFor } from "../model/evidence.js";
import type { Finding } from "../model/finding.js";
import { type KeyedHash, Region } from "../model/primitives.js";
import { ContainTarget } from "../model/run-contain.js";
import { ahashFor, vhashFor } from "../normalise/canonical.js";
import type { HandleTable, KeyedHasher } from "../normalise/handles.js";
import { UNTRUSTED_MAX_CHARS } from "../normalise/untrusted.js";
import { eventAhash } from "../rules/build.js";
import { type DefendTarget, readTarget } from "../verifier/parse.js";
import type { EntryCall } from "./composition.js";
import { bucketArn } from "./pages/s3.js";

export interface Pins {
  readonly principalIds?: ReadonlyMap<string, string> | undefined;
  readonly residentArn?: string | undefined;
  readonly entryCalls?: ReadonlyMap<string, EntryCall | null> | undefined;
  readonly handles: Pick<HandleTable, "expand">;
  readonly keyed: KeyedHasher;
  readonly arnOf?: (hash: KeyedHash) => string | undefined;
  /** Why a V-012 entry join refused, by closed code only: no ARN, name, hash or account ever rides it. */
  readonly entryRefusal?: ((reason: ChangedEntryRefusal) => void) | undefined;
}

/** The closed reasons `changedEntry` drops a V-012 target: which check refused, never what it refused on. */
export type ChangedEntryRefusal =
  | "event_failed"
  | "not_eks_event"
  | "region_mismatch"
  | "principal_mismatch"
  | "event_name_mismatch"
  | "unsupported_event"
  | "cluster_unread"
  | "grantee_unread"
  | "entry_ambiguous"
  | "entry_other_run"
  | "multiple_entry_resources"
  | "entry_call_refused"
  | "call_pair_mismatch"
  | "resource_handle_mismatch"
  | "entry_arn_mismatch"
  | "resource_arn_unverified"
  | "lineage_unverified"
  | "arn_unobserved"
  | "target_refused";

function text(p: Pins, handle: unknown, kind: "resource" | "string" | "principal" = "resource") {
  const entry = typeof handle === "string" ? p.handles.expand(handle) : undefined;
  return entry?.kind === kind ? String(entry.text) : undefined;
}

// A long ARN can outgrow its display handle. Only the run's registry can supply the missing suffix.
export function expanded(
  p: Pins,
  handle: unknown,
  hash: KeyedHash,
  kind: "resource" | "principal" = "resource",
  full?: string,
): string | undefined {
  const shown = text(p, handle, kind);
  if (!shown) return;
  const value = full ?? p.arnOf?.(hash) ?? shown;
  if (shown !== value.slice(0, UNTRUSTED_MAX_CHARS)) return;
  return value;
}

function grantee(p: Pins, e: EventRecord): string | undefined {
  const hash = e.lineage?.workload === "access_entry" ? e.lineage.passed_h : undefined;
  if (!hash) return text(p, e.request.principalArn);
  const arn = expanded(p, e.request.principalArn, hash);
  return arn && p.keyed(arn) === hash ? arn : undefined;
}

function identity(p: Pins, r: EvidenceRecord): string | undefined {
  const value = expanded(p, r.resource.handle, r.resource.stable_id_h);
  if (!value) return;
  const id = r.source.cluster === undefined ? value : `${r.source.cluster}:${value}`;
  if (p.keyed(id) !== r.resource.stable_id_h || eidFor(r.kind, r.source.account, r.source.region, id) !== r.eid) return;
  return value;
}

function valid(r: EvidenceRecord): boolean {
  return ahashFor(r.material, r.fingerprints) === r.ahash;
}

function checked(raw: unknown): DefendTarget | undefined {
  const parsed = ContainTarget.safeParse(raw);
  if (!parsed.success) return;
  try {
    return readTarget(parsed.data, "target", true);
  } catch {
    return;
  }
}

const Profile = z.looseObject({
  Arn_h: z.string(),
  Roles: z.array(z.looseObject({ Arn_h: z.string(), RoleId_h: z.string() })).length(1),
});
const Instance = z.looseObject({ IamInstanceProfile: z.looseObject({ Arn_h: z.string() }) });
type Entry = { record: EvidenceRecord; target: DefendTarget };
const entryKey = (account: string, region: string, cluster: string, principal: string) =>
  `${account}/${region}/${cluster}/${principal}`;

function accessEntry(p: Pins, r: EvidenceRecord, principals: ReadonlyMap<string, { arn: string }>) {
  const { account, region } = r.source;
  const arn = identity(p, r);
  const cluster = r.cluster_attribution?.cluster;
  const h = r.material.principalArn_h;
  if (
    !arn ||
    !cluster ||
    r.cluster_attribution?.basis !== "eks_api" ||
    typeof h !== "string" ||
    r.material.type !== "STANDARD" ||
    !valid(r)
  )
    return;
  const parts = arn.split("/");
  const principal =
    principals.get(h)?.arn ?? `arn:${arn.split(":")[1]}:iam::${parts[3]}:${parts[2]}/${parts.slice(4, -1).join("/")}`;
  if (p.keyed(principal) !== h) return;
  return checked({ cloud: "aws", account, region, type: r.kind, arn, cluster, principal_arn: principal });
}

function names(f: Finding, r: EvidenceRecord) {
  return f.resources.some((x) => x.handle === r.resource.handle && x.type === r.resource.type);
}

export const V008_EXPOSED_TITLE = "Exposure setting written then reverted on one resource within 24 hours";

const PAB_FLAGS = ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"] as const;

/**
 * The bucket record's live public access block: true only when the read answered and every flag is on, false only
 * on an explicit object with all four flags read and one off. A missing config is unread, never exposed: the
 * collector writes confirmed absence as four explicit false flags (run/pages/s3.ts), so absence is not a pin.
 */
function pabFullyEnabled(r: EvidenceRecord): boolean | null {
  const reads = r.material.Reads as { public_access_block?: unknown } | undefined;
  if (reads?.public_access_block !== true) return null;
  const cfg = r.material.PublicAccessBlockConfiguration as Record<string, unknown> | null | undefined;
  if (cfg === null || cfg === undefined) return null;
  if (typeof cfg !== "object" || Array.isArray(cfg)) return null;
  if (!PAB_FLAGS.every((f) => typeof cfg[f] === "boolean")) return null;
  return PAB_FLAGS.every((f) => cfg[f] === true);
}

function bucketPin(p: Pins, f: Finding, r: EvidenceRecord, mode: "ref" | "exposed") {
  const bucket = identity(p, r);
  if (
    !bucket ||
    (mode === "ref" && (f.facts.bucket_ref !== r.eid || f.facts.observed !== true || !names(f, r))) ||
    (mode === "exposed" && pabFullyEnabled(r) !== false) ||
    r.material.Location !== f.region ||
    !Region.safeParse(f.region).success ||
    (r.source.region !== "global" && r.source.region !== f.region) ||
    text(p, r.untrusted["material.Name"], "string") !== bucket ||
    !valid(r)
  )
    return;
  const arn = bucketArn(bucket);
  if (p.keyed(arn) !== r.material.Arn_h) return;
  return checked({ cloud: "aws", account: r.source.account, region: "global", type: r.kind, arn, bucket });
}

function bucket(p: Pins, f: Finding, r: EvidenceRecord) {
  return bucketPin(p, f, r, "ref");
}

export class ScanTargets {
  readonly run: string | undefined;
  /** V-012 entry joins this run dropped, by closed reason: counts only, so a dropped target is diagnosable live. */
  readonly entryRefusals: Partial<Record<ChangedEntryRefusal, number>> = {};
  private readonly keys = new Map<string, DefendTarget | null>();
  private readonly records = new Map<string, EvidenceRecord>();
  private readonly byRecord = new Map<string, DefendTarget>();
  private readonly entries = new Map<string, Entry | null>();
  private readonly roles = new Map<string, Entry[]>();
  private readonly profiles = new Map<string, EvidenceRecord | null>();
  private readonly instances = new Map<string, EvidenceRecord | null>();
  private readonly buckets = new Map<string, EvidenceRecord | null>();

  constructor(
    private readonly pins: Pins,
    records: EvidenceRecord[],
    principals: ReadonlyMap<string, { arn: string }>,
  ) {
    const run = records[0]?.collector_run_id;
    this.run = records.every((r) => r.collector_run_id === run) ? run : undefined;
    const owners = new Map<string, EvidenceRecord | null>();
    for (const r of records) {
      if (r.kind !== "iam.user") continue;
      const h = r.resource.stable_id_h;
      owners.set(h, owners.has(h) ? null : r);
    }
    for (const r of records) {
      if (r.kind === "iam.access_key") {
        const h = r.resource.stable_id_h;
        const owner = owners.get(String(r.material.UserId_h));
        const t = owner && this.accessKey(r, owner);
        this.keys.set(h, this.keys.has(h) ? null : (t ?? null));
      }
      if (r.kind === "iam.instance_profile") {
        const hash = r.material.Arn_h;
        if (typeof hash === "string") this.profiles.set(hash, this.profiles.has(hash) ? null : r);
        continue;
      }
      if (r.kind === "ec2.instance") {
        const key = `${r.source.account}/${r.resource.stable_id_h}`;
        this.instances.set(key, this.instances.has(key) ? null : r);
        continue;
      }
      this.records.set(r.eid, r);
      if (r.kind === "s3.bucket") {
        const key = `${r.source.account}/${r.resource.stable_id_h}`;
        this.buckets.set(key, this.buckets.has(key) ? null : r);
      }
      if (r.kind !== "eks.access_entry") continue;
      const target = accessEntry(pins, r, principals);
      if (!target) continue;
      const key = entryKey(r.source.account, r.source.region, String(target.cluster), String(target.principal_arn));
      this.entries.set(key, this.entries.has(key) ? null : { record: r, target });
    }
    for (const entry of this.entries.values()) {
      if (!entry) continue;
      this.byRecord.set(entry.record.eid, entry.target);
      const role = String(entry.target.principal_arn);
      const list = this.roles.get(role) ?? [];
      list.push(entry);
      this.roles.set(role, list);
    }
  }

  private accessKey(r: EvidenceRecord, owner: EvidenceRecord) {
    const h = owner.resource.stable_id_h;
    const unique_id = this.pins.principalIds?.get(h);
    const key_id = identity(this.pins, r);
    const arnHash = owner.material.Arn_h;
    if (typeof arnHash !== "string") return;
    const arn = expanded(this.pins, owner.resource.handle, arnHash);
    const account = owner.source.account;
    if (
      !key_id ||
      !unique_id ||
      !arn ||
      this.pins.keyed(unique_id) !== h ||
      this.pins.keyed(arn) !== arnHash ||
      r.material.AccessKeyId_h !== r.resource.stable_id_h ||
      owner.collector_run_id !== r.collector_run_id ||
      r.source.account !== account ||
      r.material.IamJoinAmbiguous ||
      owner.material.IamJoinAmbiguous ||
      !valid(r) ||
      !valid(owner)
    )
      return;
    const target = checked({ cloud: "aws", type: "iam.access_key", region: "global", account, arn, unique_id, key_id });
    return target && scanTarget(target);
  }

  key(account: string, hash: string) {
    const key = this.keys.get(hash);
    return this.run && key?.account === account ? key : undefined;
  }

  entryForCall(e: EventRecord) {
    if (
      e.event_source !== "eks.amazonaws.com" ||
      e.error_code ||
      !["CreateAccessEntry", "UpdateAccessEntry", "AssociateAccessPolicy"].includes(e.event_name)
    )
      return;
    const cluster = text(this.pins, e.request.clusterName);
    const principal = grantee(this.pins, e);
    if (!cluster || !principal) return;
    const entry = this.entries.get(entryKey(e.account, e.region, cluster, principal));
    return entry?.record.collector_run_id === this.run ? entry?.target : undefined;
  }

  forRole(run: string, arn: string): DefendTarget[] {
    return (this.roles.get(arn) ?? []).filter((e) => e.record.collector_run_id === run).map((e) => e.target);
  }

  forFinding(run: string, f: Finding, events: { get(t: string): EventRecord | undefined }): DefendTarget[] {
    const out: DefendTarget[] = [];
    // A rotation finding cites both keys. Only the older credential used after the mint is suspect.
    const latest =
      f.facts.phase === "used"
        ? Math.max(
            ...f.evidence.flatMap((cite) => {
              const r = this.records.get(cite.ref);
              if (
                r?.kind !== "iam.access_key" ||
                r.collector_run_id !== run ||
                r.source.account !== f.account ||
                r.material.UserId_h !== f.facts.user_h ||
                !valid(r) ||
                r.ahash !== cite.ahash_at_eval
              )
                return [];
              return [Date.parse(String(r.material.CreateDate))];
            }),
          )
        : Number.NaN;
    for (const cite of f.evidence) {
      const r = this.records.get(cite.ref);
      if (r && r.collector_run_id === run && r.source.account === f.account && r.ahash === cite.ahash_at_eval) {
        if (r.kind === "iam.access_key" && f.rule_id === "V-004" && names(f, r)) {
          const t = this.key(f.account, r.resource.stable_id_h);
          const used = r.volatile.AccessKeyLastUsed as { LastUsedDate?: string } | undefined;
          const reused =
            r.material.UserId_h === f.facts.user_h &&
            Date.parse(String(r.material.CreateDate)) < latest &&
            Date.parse(used?.LastUsedDate ?? "") > latest &&
            vhashFor(r.volatile) === r.vhash;
          if (t && (f.facts.key_h === r.resource.stable_id_h || reused)) out.push(t);
        }
        if (this.pins.residentArn && r.source.cluster === f.cluster && r.source.region === f.region && names(f, r)) {
          const t = workloadTarget(this.pins, r, this.pins.residentArn);
          if (t) out.push(t);
        }
        if (r.kind === "s3.bucket" && (f.rule_id === "V-015" || f.rule_id === "V-015a")) {
          const t = bucket(this.pins, f, r);
          if (t) out.push(t);
        }
        if (r.kind === "s3.bucket" && f.rule_id === "V-008" && f.title === V008_EXPOSED_TITLE && names(f, r)) {
          const t = bucketPin(this.pins, f, r, "exposed");
          if (t) out.push(t);
        }
        if (
          r.kind === "eks.access_entry" &&
          f.rule_id === "V-012" &&
          r.source.region === f.region &&
          names(f, r) &&
          f.facts.principal_h === r.material.principalArn_h
        ) {
          const t = this.byRecord.get(r.eid);
          if (t) out.push(t);
        }
      }
      if (!cite.ref.startsWith("t/")) continue;
      const e = events.get(cite.ref);
      if (!e || e.tid !== cite.ref || e.account !== f.account || eventAhash(e) !== cite.ahash_at_eval) continue;
      if (run === this.run && (f.rule_id === "V-003" || f.rule_id === "V-004")) {
        const hash =
          e.event_name === "CreateAccessKey" && e.event_source === "iam.amazonaws.com" && !e.error_code
            ? e.response_ref?.access_key_h
            : e.principal.access_key_h;
        if (hash && (hash === f.facts.key_h || (f.rule_id === "V-003" && hash === e.response_ref?.access_key_h))) {
          const t = this.key(f.account, hash);
          if (t) out.push(t);
        }
      }
      if (f.rule_id === "V-008" && f.title === V008_EXPOSED_TITLE) {
        const t = this.bucketForEvent(run, f, e);
        if (t) out.push(t);
        continue;
      }
      if (f.rule_id !== "V-012" && f.facts.code !== "INSTANCE_CREDS_OFF_HOST") continue;
      const target = f.rule_id === "V-012" ? this.changedEntry(run, f, e) : this.instance(run, f, e);
      if (target) out.push(target);
    }
    return out;
  }

  // The bucket an exposure write named, joined by the request's keyed bucket name to this run's bucket record:
  // pinned only while that record's live public access block is read and not fully enabled.
  private bucketForEvent(run: string, f: Finding, e: EventRecord) {
    if (
      e.error_code !== undefined ||
      e.event_source !== "s3.amazonaws.com" ||
      !["DeleteBucketPublicAccessBlock", "PutBucketPublicAccessBlock"].includes(e.event_name)
    )
      return;
    const p = this.pins;
    const name = text(p, e.request.bucketName);
    const hash = e.request.bucketName_h;
    if (!name || typeof hash !== "string" || p.keyed(name) !== hash) return;
    const r = this.buckets.get(`${e.account}/${hash}`);
    if (!r || r.collector_run_id !== run || r.source.account !== f.account) return;
    const resources = e.resources.filter((x) => x.type === "AWS::S3::Bucket");
    if (resources.length > 1) return;
    const resource = resources[0];
    if (resource) {
      const arn = expanded(p, resource.handle, resource.arn_h);
      if (!arn || p.keyed(arn) !== resource.arn_h || arn !== bucketArn(name)) return;
    }
    return bucketPin(p, f, r, "exposed");
  }

  private refuseEntry(reason: ChangedEntryRefusal): undefined {
    this.entryRefusals[reason] = (this.entryRefusals[reason] ?? 0) + 1;
    this.pins.entryRefusal?.(reason);
    return undefined;
  }

  // Only the request names the grantee. The event principal identifies the caller.
  private changedEntry(run: string, f: Finding, e: EventRecord) {
    if (e.error_code !== undefined) return this.refuseEntry("event_failed");
    if (e.event_source !== "eks.amazonaws.com") return this.refuseEntry("not_eks_event");
    if (e.region !== f.region) return this.refuseEntry("region_mismatch");
    if (f.facts.principal_h !== e.principal.arn_h) return this.refuseEntry("principal_mismatch");
    if (f.facts.event_name !== e.event_name) return this.refuseEntry("event_name_mismatch");
    if (!["CreateAccessEntry", "AssociateAccessPolicy", "UpdateAccessEntry"].includes(e.event_name))
      return this.refuseEntry("unsupported_event");
    const p = this.pins;
    const cluster = text(p, e.request.clusterName);
    if (!cluster) return this.refuseEntry("cluster_unread");
    const principal = grantee(p, e);
    if (!principal) return this.refuseEntry("grantee_unread");
    const { account, region } = e;
    const pin = this.entries.get(entryKey(account, region, cluster, principal));
    if (pin === null) return this.refuseEntry("entry_ambiguous");
    if (pin && pin.record.collector_run_id !== run) return this.refuseEntry("entry_other_run");
    const resources = e.resources.filter((r) => r.type === "AWS::EKS::AccessEntry");
    if (resources.length > 1) return this.refuseEntry("multiple_entry_resources");
    const resource = resources[0];
    const observed = p.entryCalls?.get(e.tid);
    const binding = p.keyed(`eks-access:${cluster}:${principal}`);
    if (observed === null) return this.refuseEntry("entry_call_refused");
    if (observed && observed.pair !== binding) return this.refuseEntry("call_pair_mismatch");
    const arn = resource ? expanded(p, resource.handle, resource.arn_h, "resource", observed?.arn) : observed?.arn;
    if (resource && pin && resource.handle !== pin.record.resource.handle)
      return this.refuseEntry("resource_handle_mismatch");
    if (pin && arn && pin.target.arn !== arn) return this.refuseEntry("entry_arn_mismatch");
    if (resource && (!arn || p.keyed(arn) !== resource.arn_h)) return this.refuseEntry("resource_arn_unverified");
    if (e.lineage?.workload === "access_entry") {
      if (e.lineage.passed_h !== p.keyed(principal) || !e.lineage.workloads_h?.includes(binding))
        return this.refuseEntry("lineage_unverified");
    } else if (!arn && !observed) return this.refuseEntry("arn_unobserved");
    const target =
      pin?.target ??
      checked({ cloud: "aws", account, region, type: "eks.access_entry", arn, cluster, principal_arn: principal });
    return target ?? this.refuseEntry("target_refused");
  }

  private instance(run: string, f: Finding, e: EventRecord) {
    const p = e.principal;
    const session = expanded(this.pins, p.handle, p.arn_h, "principal");
    if (
      !session ||
      !f.resources.some((r) => r.handle === p.handle) ||
      !p.ec2_role_delivery ||
      p.type !== "AssumedRole" ||
      p.account !== e.account ||
      p.arn_h !== f.facts.principal_h ||
      this.pins.keyed(session) !== p.arn_h
    )
      return;
    const record = this.instances.get(`${p.account}/${p.session_name_h}`);
    if (!record || record.collector_run_id !== run || !valid(record)) return;
    const hash = Instance.safeParse(record.material).data?.IamInstanceProfile.Arn_h;
    const profile = hash && this.profiles.get(hash);
    if (!profile || profile.collector_run_id !== run || profile.source.account !== p.account || !valid(profile)) return;
    const profileArn = expanded(this.pins, profile.resource.handle, hash);
    if (!profileArn || this.pins.keyed(profileArn) !== hash) return;
    const role = Profile.safeParse(profile.material).data?.Roles[0];
    if (!role || role.Arn_h !== p.session_issuer_h || role.RoleId_h !== e.request["roleUse.issuerId_h"]) return;
    const instance = identity(this.pins, record);
    if (!instance || !session.endsWith(`/${instance}`)) return;
    const { account, region } = record.source;
    return checked({
      cloud: "aws",
      account,
      region,
      type: "ec2.instance",
      arn: `arn:${session.split(":")[1]}:ec2:${region}:${account}:instance/${instance}`,
      instance_id: instance,
    });
  }
}

export function workloadTarget(p: Pins, r: EvidenceRecord, cluster_arn: string) {
  const { account, region, cluster } = r.source;
  const kind =
    r.kind === "k8s.node"
      ? "Node"
      : r.kind === "k8s.workload" && r.material.workload_kind === "CronJob"
        ? "CronJob"
        : null;
  if (
    !kind ||
    !cluster ||
    !cluster_arn.endsWith(`:eks:${region}:${account}:cluster/${cluster}`) ||
    r.material.dedicated_wardensec ||
    r.material.system_namespace ||
    r.volatile.is_self ||
    !valid(r) ||
    vhashFor(r.volatile) !== r.vhash
  )
    return;
  const id = identity(p, r);
  const name = text(p, r.untrusted["material.name"], "string");
  const namespace = text(p, r.untrusted["material.namespace"], "string");
  if (
    !name ||
    (kind === "CronJob") !== !!namespace ||
    id !== [cluster, kind, namespace, name].filter(Boolean).join("/")
  )
    return;
  return checked({ cloud: "k8s", cluster_arn, kind, name, uid: r.volatile.uid, ...(namespace ? { namespace } : {}) });
}

export function podTarget(p: Pins, r: EvidenceRecord, clusterArn: string): DefendTarget | undefined {
  const { account, region, cluster } = r.source;
  const namespace = text(p, r.untrusted["material.namespace"], "string");
  const name = text(p, r.untrusted["volatile.pod_name"], "string");
  const controller = text(p, r.untrusted["material.controller_name"], "string");
  const uid = r.volatile.uid;
  const id = identity(p, r);
  if (
    !cluster ||
    !namespace ||
    !name ||
    !controller ||
    typeof uid !== "string" ||
    !clusterArn.endsWith(`:eks:${region}:${account}:cluster/${cluster}`) ||
    r.volatile.pod_count !== 1 ||
    r.volatile.is_self === true ||
    r.material.system_namespace === true ||
    id !== `${cluster}/Pod:${r.material.controller_kind}/${namespace}/${controller}` ||
    p.keyed(`${account}/${region}/${id}/${name}/${uid}`) !== r.volatile.pod_identity_h ||
    vhashFor(r.volatile) !== r.vhash ||
    !valid(r)
  )
    return;
  try {
    return readTarget({ cloud: "k8s", cluster_arn: clusterArn, kind: "Pod", namespace, name, uid }, "pod", true);
  } catch {
    return;
  }
}
