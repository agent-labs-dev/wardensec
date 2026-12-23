// Use facts: active IAM access keys, KMS key usage by RDS databases or EBS volumes, recent KMS
// signing activity from daily aggregates, security-group users across EC2 instances and RDS
// databases, EBS volume attachment, EC2 running state, behavioral baseline depth, event outcome,
// resource age in days, and vulnerability running/exploitation state.
// Negative use claims (unused storage keys, unattached groups, or keys not recently signed) require
// complete backing receipts or a full 7-day drained aggregate baseline; otherwise the fact returns
// `unknown` so incomplete observation is never confused with non-use.
import { z } from "zod";
import type {
  AccountId,
  EventFamily,
  EventRecord,
  EvidenceRecord,
  IsoDateTime,
  KeyedHash,
  RegionOrGlobal,
} from "../../model/index.js";
import { KeyedHash as KeyedHashSchema } from "../../model/index.js";
import type { VulnItem } from "../../vulns/view.js";
import { type RuleCtx, stateCoverage, stateSnapshot } from "../types.js";
import { factKey, historyKey } from "./scope.js";
import { type FactRecorder, unknown, type VerifiedFact, verified } from "./types.js";

export function eventSucceeded(e: EventRecord): boolean {
  return (
    e.error_code === undefined &&
    (e.event_name !== "ConsoleLogin" || (e.request.ConsoleLogin === "Success" && e.request.LoginFailure === undefined))
  );
}

export function completedWrite(e: EventRecord): boolean {
  return (
    !e.read_only &&
    e.request.readOnlyUnknown !== true &&
    e.event_name !== "ConsoleLogin" &&
    e.event_name !== "GetSessionToken" &&
    eventSucceeded(e)
  );
}

const DAY_MS = 24 * 3600 * 1000;
const SIGN_USE_DAYS = 7;
const GONE_INSTANCE: ReadonlySet<string> = new Set(["terminated", "shutting-down"]);

const AccessKeyMaterial = z.looseObject({
  Status: z.enum(["Active", "Inactive"]),
  AccessKeyId_h: KeyedHashSchema,
});
const InstanceSgMaterial = z.looseObject({
  PublicIpAddress_h: KeyedHashSchema.optional(),
  has_public_ipv6: z.boolean().optional(),
  State: z.looseObject({ Name: z.string().optional() }).optional(),
  SecurityGroups: z.array(z.looseObject({ GroupId_h: KeyedHashSchema })).optional(),
});
const DbSgMaterial = z.looseObject({
  DBInstanceStatus: z.string().optional(),
  PubliclyAccessible: z.boolean().optional(),
  VpcSecurityGroups: z.array(z.looseObject({ VpcSecurityGroupId_h: KeyedHashSchema })).optional(),
});
const VolumeUseMaterial = z.looseObject({
  Attachments: z.array(z.looseObject({ InstanceId_h: KeyedHashSchema.optional() })).optional(),
});

export interface SecurityGroupUsers {
  readonly instances: EvidenceRecord[];
  readonly publicUsers: EvidenceRecord[];
  readonly databases: number;
}

export interface UseFacts {
  activeAccessKey(keyH: KeyedHash, account: AccountId): VerifiedFact<boolean>;
  kmsKeyInUseByStorage(
    arnH: KeyedHash | undefined,
    account: AccountId,
    region: RegionOrGlobal,
  ): VerifiedFact<boolean> & {
    readonly noRegionalReferences?: VerifiedFact<boolean>;
  };
  kmsKeySignedRecently(
    keyH: KeyedHash | undefined,
    account: AccountId,
    region: RegionOrGlobal,
  ): VerifiedFact<boolean> & { baselineDays: number };
  securityGroupUsers(
    account: AccountId,
    region: RegionOrGlobal,
    groupH: KeyedHash | undefined,
  ): VerifiedFact<SecurityGroupUsers> & { partial?: SecurityGroupUsers; unread?: string[] };
  volumeAttached(record: EvidenceRecord): VerifiedFact<boolean>;
  behavioralBaselineDays(account: AccountId, region: RegionOrGlobal, family: EventFamily): VerifiedFact<number>;
  eventSucceeded(e: EventRecord): VerifiedFact<boolean>;
  ageDays(since: IsoDateTime | undefined): VerifiedFact<number>;
  vulnRunning(item: Pick<VulnItem, "facts" | "eid">): VerifiedFact<"running" | "stopped" | "registry_only">;
  vulnExploited(item: Pick<VulnItem, "facts" | "eid">): VerifiedFact<"here" | "wild" | "public" | "none">;
}

type CtxData = Omit<RuleCtx, "facts">;

const byEid = (a: EvidenceRecord, b: EvidenceRecord): number => (a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0);

export function buildUseFacts(ctx: CtxData, recorder: FactRecorder): UseFacts {
  const readEnd = ctx.run.read_end ?? null;
  let activeKeys: Map<string, { observed_at: IsoDateTime; eid: string }> | undefined;
  let storageKeys: Map<string, { source: string; observed_at: IsoDateTime; eid: string }> | undefined;
  let signUseByScope:
    | Map<string, { days: number; used: Set<string>; ambiguous: Set<string>; latestDay: string | null }>
    | undefined;
  const incompleteGroupLinks = new Set<string>();
  let sgUsersCache:
    | Map<
        string,
        {
          instances: EvidenceRecord[];
          publicUsers: EvidenceRecord[];
          databases: number;
          observed_at: IsoDateTime;
          refs: string[];
        }
      >
    | undefined;

  const track = <T>(f: VerifiedFact<T>): VerifiedFact<T> => {
    recorder.record(f);
    return f;
  };

  const ensureActiveKeys = (): Map<string, { observed_at: IsoDateTime; eid: string }> => {
    if (activeKeys !== undefined) return activeKeys;
    activeKeys = new Map();
    for (const r of stateSnapshot(ctx).byKind("iam.access_key")) {
      const m = AccessKeyMaterial.safeParse(r.material);
      if (m.success && m.data.Status === "Active") {
        activeKeys.set(factKey("iam.access_key", r.source.account, r.source.region, m.data.AccessKeyId_h), {
          observed_at: r.observed_at,
          eid: r.eid,
        });
      }
    }
    return activeKeys;
  };

  const ensureStorageKeys = (): Map<string, { source: string; observed_at: IsoDateTime; eid: string }> => {
    if (storageKeys !== undefined) return storageKeys;
    storageKeys = new Map();
    const snap = stateSnapshot(ctx);
    for (const kind of ["rds.instance", "ec2.volume"] as const) {
      for (const r of snap.byKind(kind)) {
        const reference = KeyedHashSchema.safeParse(r.material.KmsKeyId_h);
        if (!reference.success) continue;
        const key = factKey("kms.key", r.source.account, r.source.region, reference.data);
        if (!storageKeys.has(key)) storageKeys.set(key, { source: kind, observed_at: r.observed_at, eid: r.eid });
      }
    }
    return storageKeys;
  };

  const ensureSgUsers = (): NonNullable<typeof sgUsersCache> => {
    if (sgUsersCache !== undefined) return sgUsersCache;
    sgUsersCache = new Map();
    const touch = (r: EvidenceRecord, h: KeyedHash | undefined) => {
      if (h === undefined) return undefined;
      const key = factKey("ec2.security_group", r.source.account, r.source.region, h);
      let cur = sgUsersCache?.get(key);
      if (cur === undefined) {
        cur = { instances: [], publicUsers: [], databases: 0, observed_at: r.observed_at, refs: [r.eid] };
        sgUsersCache?.set(key, cur);
      } else {
        if (r.observed_at > cur.observed_at) {
          cur.observed_at = r.observed_at;
          cur.refs = [r.eid, ...cur.refs.filter((eid) => eid !== r.eid)].slice(0, 5);
        } else if (cur.refs.length < 5 && !cur.refs.includes(r.eid)) cur.refs.push(r.eid);
      }
      return cur;
    };
    const snap = stateSnapshot(ctx);
    for (const r of [...snap.byKind("ec2.instance")].sort(byEid)) {
      const m = InstanceSgMaterial.safeParse(r.material);
      if (m.success && GONE_INSTANCE.has(m.data.State?.Name ?? "")) continue;
      if (!m.success || m.data.SecurityGroups === undefined) {
        incompleteGroupLinks.add(factKey(r.kind, r.source.account, r.source.region, ""));
        continue;
      }
      for (const g of m.data.SecurityGroups) {
        const u = touch(r, g.GroupId_h);
        if (u === undefined) continue;
        u.instances.push(r);
        if (m.data.PublicIpAddress_h !== undefined || m.data.has_public_ipv6) u.publicUsers.push(r);
      }
    }
    for (const r of [...snap.byKind("rds.instance")].sort(byEid)) {
      const m = DbSgMaterial.safeParse(r.material);
      if (m.success && m.data.DBInstanceStatus === "deleting") continue;
      if (!m.success || m.data.VpcSecurityGroups === undefined || m.data.PubliclyAccessible === undefined) {
        incompleteGroupLinks.add(factKey(r.kind, r.source.account, r.source.region, ""));
      }
      if (!m.success || m.data.VpcSecurityGroups === undefined) continue;
      for (const g of m.data.VpcSecurityGroups) {
        const u = touch(r, g.VpcSecurityGroupId_h);
        if (u === undefined) continue;
        u.databases += 1;
        if (m.data.PubliclyAccessible === true) u.publicUsers.push(r);
      }
    }
    return sgUsersCache;
  };

  const signUse = (account: AccountId, region: RegionOrGlobal) => {
    const scope = `${historyKey("V-006", account, region, "maturity")}|sign`;
    if (signUseByScope === undefined) signUseByScope = new Map();
    const cached = signUseByScope.get(scope);
    if (cached !== undefined) return cached;
    const today = ctx.clock.now.slice(0, 10);
    const used = new Set<string>();
    const ambiguous = new Set<string>();
    let days = 0;
    let latestDay: string | null = null;
    for (const [day, agg] of Object.entries(ctx.aggregates?.daily ?? {})) {
      if (day >= today) continue;
      const drained = agg.drained[scope] === 1;
      if (drained) {
        days += 1;
        if (latestDay === null || day > latestDay) latestDay = day;
      }
      for (const [entry, count] of Object.entries(agg.key_signer)) {
        if (count <= 0) continue;
        const [key, signer] = entry.split("|");
        if (!key || !signer) continue;
        const [, sourceAccount, sourceRegion] = signer.split(":");
        if (sourceAccount === undefined || sourceRegion === undefined) ambiguous.add(key);
        else if (drained && sourceAccount === account && sourceRegion === region) used.add(key);
      }
    }
    const entry = { days, used, ambiguous, latestDay };
    signUseByScope.set(scope, entry);
    return entry;
  };

  return {
    activeAccessKey(keyH, account) {
      const found = ensureActiveKeys().get(factKey("iam.access_key", account, "global", keyH));
      if (found !== undefined) {
        return track(
          verified("use", "active_access_key", true, {
            source: "iam.access_key",
            kind: "evidence",
            observed_at: found.observed_at,
            refs: [found.eid],
          }),
        );
      }
      const cov = stateCoverage(ctx);
      const scope = { account, region: "global" as const };
      const iamOk = cov.needStatus("iam.access_key", scope) === "OK" && !cov.declaredUnread("iam.access_key", scope);
      if (iamOk) {
        return track(
          verified("use", "active_access_key", false, {
            source: "receipt:iam.access_key",
            kind: "receipt",
            observed_at: readEnd,
          }),
        );
      }
      return track(
        unknown("use", "active_access_key", "iam_keys_unobserved", {
          source: "receipt:iam.access_key",
          kind: "receipt",
          observed_at: readEnd,
        }),
      );
    },
    kmsKeyInUseByStorage(arnH, account, region) {
      if (arnH === undefined) {
        return track(
          unknown("use", "kms_key_in_use_by_storage", "kms_arn_absent", {
            source: "kms.key",
            kind: "none",
            observed_at: null,
          }),
        );
      }
      const hit = ensureStorageKeys().get(factKey("kms.key", account, region, arnH));
      if (hit !== undefined) {
        return track(
          verified("use", "kms_key_in_use_by_storage", true, {
            source: hit.source,
            kind: "evidence",
            observed_at: hit.observed_at,
            refs: [hit.eid],
          }),
        );
      }
      const cov = stateCoverage(ctx);
      const scope = { account, region };
      const complete = (["rds.instance", "ec2.volume"] as const).every(
        (kind) => cov.needStatus(kind, scope) === "OK" && !cov.declaredUnread(kind, scope),
      );
      // Even a complete volume and RDS read cannot prove the key has no other storage users.
      const provenance = { source: "receipt:rds.instance+ec2.volume", kind: "receipt" as const, observed_at: readEnd };
      const usage = track<boolean>(
        unknown(
          "use",
          "kms_key_in_use_by_storage",
          complete ? "storage_reference_unproven" : "storage_inventory_incomplete",
          provenance,
        ),
      );
      return complete
        ? { ...usage, noRegionalReferences: track(verified("use", "no_regional_storage_references", true, provenance)) }
        : usage;
    },
    kmsKeySignedRecently(keyH, account, region) {
      const info = signUse(account, region);
      const result = (fact: VerifiedFact<boolean>) => ({ ...track(fact), baselineDays: info.days });
      const at = info.latestDay === null ? null : `${info.latestDay}T00:00:00Z`;
      if (keyH !== undefined && info.used.has(keyH)) {
        return result(
          verified("use", "kms_key_signed_recently", true, {
            source: "aggregates.sign",
            kind: "aggregates",
            observed_at: at,
          }),
        );
      }
      if (keyH !== undefined && info.days >= SIGN_USE_DAYS && !info.ambiguous.has(keyH)) {
        return result(
          verified("use", "kms_key_signed_recently", false, {
            source: "aggregates.sign",
            kind: "aggregates",
            observed_at: at,
          }),
        );
      }
      return result(
        unknown(
          "use",
          "kms_key_signed_recently",
          keyH === undefined
            ? "kms_key_absent"
            : info.ambiguous.has(keyH)
              ? "sign_scope_unrecorded"
              : "sign_baseline_short",
          {
            source: "aggregates.sign",
            kind: "aggregates",
            observed_at: at,
          },
        ),
      );
    },
    securityGroupUsers(account, region, groupH) {
      if (groupH === undefined) {
        return track(
          unknown("use", "security_group_users", "group_id_absent", {
            source: "ec2.security_group",
            kind: "none",
            observed_at: null,
          }),
        );
      }
      const cov = stateCoverage(ctx);
      const scope = { account, region };
      const hit = ensureSgUsers().get(factKey("ec2.security_group", account, region, groupH));
      const missing = (["ec2.security_group", "ec2.instance", "rds.instance"] as const).filter(
        (kind) =>
          cov.needStatus(kind, scope) !== "OK" ||
          cov.declaredUnread(kind, scope) ||
          incompleteGroupLinks.has(factKey(kind, account, region, "")),
      );
      if (missing.length > 0) {
        const labels = { "ec2.security_group": "security groups", "ec2.instance": "EC2", "rds.instance": "RDS" };
        const unread = missing.map((kind) => labels[kind]);
        const fact = unknown("use", "security_group_users", "inventory_incomplete", {
          source: `receipt:${missing.join("+")}`,
          kind: "receipt",
          observed_at: readEnd,
        });
        return {
          ...track<SecurityGroupUsers>(fact),
          unread,
          partial: hit ?? { instances: [], databases: 0, publicUsers: [] },
        };
      }
      if (hit !== undefined) {
        const src =
          hit.instances.length > 0 && hit.databases > 0
            ? "ec2.instance+rds.instance"
            : hit.databases > 0
              ? "rds.instance"
              : "ec2.instance";
        return track(
          verified(
            "use",
            "security_group_users",
            { instances: hit.instances, publicUsers: hit.publicUsers, databases: hit.databases },
            {
              source: src,
              kind: "evidence",
              observed_at: hit.observed_at,
              refs: hit.refs,
            },
          ),
        );
      }
      return track(
        verified(
          "use",
          "security_group_users",
          { instances: [], publicUsers: [], databases: 0 },
          {
            source: "receipt:ec2.instance+rds.instance",
            kind: "receipt",
            observed_at: readEnd,
          },
        ),
      );
    },
    volumeAttached(record) {
      const m = VolumeUseMaterial.safeParse(record.material);
      const provenance = {
        source: record.kind,
        kind: "evidence" as const,
        observed_at: record.observed_at,
        refs: [record.eid],
      };
      const attachments = m.success ? m.data.Attachments : undefined;
      if (attachments?.some((a) => a.InstanceId_h !== undefined)) {
        return track(verified("use", "volume_attached", true, provenance));
      }
      if (attachments === undefined || attachments.length > 0) {
        return track(unknown("use", "volume_attached", "volume_attachments_incomplete", provenance));
      }
      const coverage = stateCoverage(ctx);
      const { account, region } = record.source;
      const scope = { account, region };
      if (coverage.needStatus("ec2.volume", scope) !== "OK" || coverage.declaredUnread("ec2.volume", scope)) {
        return track(
          unknown("use", "volume_attached", "volume_inventory_incomplete", {
            source: "receipt:ec2.volume",
            kind: "receipt",
            observed_at: record.observed_at,
          }),
        );
      }
      return track(verified("use", "volume_attached", false, provenance));
    },
    behavioralBaselineDays(account, region, family) {
      const daily =
        family === "compute"
          ? ctx.scoped_history?.[historyKey("V-026", account, region, "maturity")]?.daily
          : ctx.aggregates?.daily;
      if (daily === undefined) {
        return track(
          unknown("use", `baseline_days:${family}`, "aggregates_absent", {
            source: "aggregates",
            kind: "aggregates",
            observed_at: null,
          }),
        );
      }
      const today = ctx.clock.now.slice(0, 10);
      let days = 0;
      let latestDay: string | null = null;
      for (const [day, agg] of Object.entries(daily)) {
        if (day >= today) continue;
        if (agg.drained[`${account}|${region}|${family}`] === 1) {
          days += 1;
          if (latestDay === null || day > latestDay) latestDay = day;
        }
      }
      return track(
        verified("use", `baseline_days:${family}`, days, {
          source: `aggregates.${family}`,
          kind: "aggregates",
          observed_at: latestDay === null ? null : `${latestDay}T00:00:00Z`,
        }),
      );
    },
    eventSucceeded(e) {
      return track(
        verified("use", "event_succeeded", eventSucceeded(e), {
          source: "cloudtrail.event",
          kind: "event",
          observed_at: e.time,
          refs: [e.tid],
        }),
      );
    },
    ageDays(since) {
      if (since === undefined) {
        return track(
          unknown("use", "age_days", "timestamp_absent", {
            source: "clock",
            kind: "none",
            observed_at: null,
          }),
        );
      }
      const ms = Date.parse(since);
      if (Number.isNaN(ms)) {
        return track(
          unknown("use", "age_days", "timestamp_invalid", {
            source: "clock",
            kind: "none",
            observed_at: null,
          }),
        );
      }
      return track(
        verified("use", "age_days", Math.max(0, Math.floor((Date.parse(ctx.clock.now) - ms) / DAY_MS)), {
          source: "clock",
          kind: "derived",
          observed_at: ctx.clock.now,
        }),
      );
    },
    vulnRunning(item) {
      const at = stateSnapshot(ctx).byEid(item.eid)?.observed_at ?? readEnd;
      return track(
        verified("use", "vuln_running", item.facts.running, {
          source: "vulns.item",
          kind: "vulns",
          observed_at: at,
          refs: [item.eid],
        }),
      );
    },
    vulnExploited(item) {
      const at = stateSnapshot(ctx).byEid(item.eid)?.observed_at ?? readEnd;
      return track(
        verified("use", "vuln_exploited", item.facts.exploited, {
          source: "vulns.item",
          kind: "vulns",
          observed_at: at,
          refs: [item.eid],
        }),
      );
    },
  };
}
