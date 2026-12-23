// Environment facts: regional resource presence, live/running instance counts, GuardDuty optional
// workload coverage, S3 data-event stream visibility, CloudTrail source, bootstrap/watch timing,
// enabled rule packs, declared CDN presence, and per-scope collector receipt usability.
// Absence claims (such as zero instances or no regional workloads) are emitted as `verified(false)`
// or `verified(0)` only when the backing collector receipt is `OK` and has no declared unread gap;
// failed, skipped, absent, or incomplete receipts return `unknown` with the receipt status so
// unobserved scopes never look empty or clean.
import { z } from "zod";
import type {
  AccountId,
  CloudTrailSource,
  EvidenceKind,
  EvidenceRecord,
  Facts,
  IsoDateTime,
  RegionOrGlobal,
} from "../../model/index.js";
import { eventNeedVouched } from "../../model/index.js";
import { type NeedStatus, type RuleCtx, type RuleNeed, type ScopeRef, stateCoverage, stateSnapshot } from "../types.js";
import { factKey } from "./scope.js";
import { type FactRecorder, unknown, type VerifiedFact, verified } from "./types.js";

const GONE_INSTANCE: ReadonlySet<string> = new Set(["terminated", "shutting-down"]);

const InstanceStateMaterial = z.looseObject({
  State: z.looseObject({ Name: z.string().optional() }).optional(),
});

export interface PresenceOpts {
  readonly runningOnly?: boolean;
  readonly liveOnly?: boolean;
  readonly locationFromMaterial?: boolean;
}

type InstanceCount = VerifiedFact<number> & { atLeast: number; complete: boolean };

export interface EnvironmentFacts {
  regionalPresence(
    kind: EvidenceKind,
    account: AccountId,
    region: RegionOrGlobal,
    opts?: PresenceOpts,
  ): VerifiedFact<boolean>;
  runningInstanceCount(account: AccountId, region: RegionOrGlobal): InstanceCount;
  liveInstanceCount(account: AccountId, region: RegionOrGlobal): InstanceCount;
  guardDutyOptionalWorkloads(detector: EvidenceRecord, optional: Facts): VerifiedFact<"present" | "none">;
  s3DataEventsRead(
    account: AccountId,
    region?: RegionOrGlobal,
  ): VerifiedFact<boolean> & { unreadRegions: readonly string[] };
  cloudtrailSource(account?: AccountId): VerifiedFact<CloudTrailSource>;
  isBootstrap(): VerifiedFact<boolean>;
  beforeWatch(at: IsoDateTime | undefined): VerifiedFact<boolean>;
  cdnDeclared(): VerifiedFact<boolean>;
  scopeNeedStatus(need: RuleNeed, scope: ScopeRef): VerifiedFact<NeedStatus>;
  evidenceUsable(record: EvidenceRecord): VerifiedFact<boolean>;
}

type CtxData = Omit<RuleCtx, "facts">;

function instanceStateOf(record: EvidenceRecord): string | undefined {
  const parsed = InstanceStateMaterial.safeParse(record.material);
  return parsed.success ? parsed.data.State?.Name : undefined;
}

export function buildEnvironmentFacts(ctx: CtxData, recorder: FactRecorder): EnvironmentFacts {
  const readEnd = ctx.run.read_end ?? null;
  let runningCache: Map<string, { count: number; observed_at: IsoDateTime; refs: string[] }> | undefined;
  let liveCache: Map<string, { count: number; observed_at: IsoDateTime; refs: string[] }> | undefined;
  const s3DataByScope = new Map<string, boolean>();

  const track = <T>(f: VerifiedFact<T>): VerifiedFact<T> => {
    recorder.record(f);
    return f;
  };

  const objectEventsRead = (account: AccountId, region: RegionOrGlobal): boolean => {
    const key = `${account}|${region}`;
    const cached = s3DataByScope.get(key);
    if (cached !== undefined) return cached;
    const coverage = ctx.coverage;
    const scope = { account, region };
    // A shared stream is receipted in the log group's Region. Only a scope actually
    // attributed to that stream can use it across Regions. Older reads stay regional.
    const source = ctx.run.event_windows?.find((w) => w.account === account && w.region === region)?.source;
    const local = coverage.receiptsFor("trail-stream", account).filter((r) => r.region === region);
    const hub = coverage.receiptsFor("trail-stream", ctx.run.hub_account);
    const stream = local.length
      ? local
      : source === "cwlogs" || source === "mixed"
        ? hub
        : hub.filter((r) => r.region === region);
    const events = coverage.receiptsFor("cloudtrail-events", account).filter((r) => r.region === region);
    const read =
      source !== "lookup" &&
      source !== "lane" &&
      stream.length > 0 &&
      stream.every(
        (r) => (r.status === "OK" || (source === "mixed" && r.status === "PARTIAL")) && !r.declared?.length,
      ) &&
      events.length > 0 &&
      events.every((r) => r.status === "OK" && !r.declared?.length) &&
      !coverage.declaredUnread("ev:object_data", scope) &&
      eventNeedVouched("ev:object_data", coverage.eventFamilies?.(scope) ?? []);
    s3DataByScope.set(key, read);
    return read;
  };

  const ensureInstanceCaches = (): void => {
    if (runningCache !== undefined && liveCache !== undefined) return;
    runningCache = new Map();
    liveCache = new Map();
    const add = (cache: NonNullable<typeof runningCache>, key: string, record: EvidenceRecord): void => {
      const cur = cache.get(key);
      if (cur === undefined) {
        cache.set(key, { count: 1, observed_at: record.observed_at, refs: [record.eid] });
      } else {
        cur.count += 1;
        if (record.observed_at > cur.observed_at) {
          cur.observed_at = record.observed_at;
          cur.refs.unshift(record.eid);
          if (cur.refs.length > 5) cur.refs.pop();
        } else if (cur.refs.length < 5) cur.refs.push(record.eid);
      }
    };
    for (const r of stateSnapshot(ctx).byKind("ec2.instance")) {
      const state = instanceStateOf(r);
      const key = factKey("ec2.instance", r.source.account, r.source.region, "");
      if (!GONE_INSTANCE.has(state ?? "")) add(liveCache, key, r);
      if (state === "running") add(runningCache, key, r);
    }
  };

  const regionalPresence = (
    kind: EvidenceKind,
    account: AccountId,
    region: RegionOrGlobal,
    opts: PresenceOpts = {},
  ): VerifiedFact<boolean> => {
    const cov = stateCoverage(ctx);
    const scope = { account, region };
    const status = cov.needStatus(kind, scope);
    if (status !== "OK" && status !== "PARTIAL") {
      return track(
        unknown("environment", `regional_presence:${kind}`, `receipt_${status.toLowerCase()}`, {
          source: `receipt:${kind}`,
          kind: "receipt",
          observed_at: readEnd,
        }),
      );
    }
    let unknownPlacement = false;
    for (const r of stateSnapshot(ctx).byKind(kind)) {
      if (r.source.account !== account) continue;
      if (opts.runningOnly === true && instanceStateOf(r) !== "running") continue;
      if (opts.liveOnly === true && GONE_INSTANCE.has(instanceStateOf(r) ?? "")) continue;
      const place =
        opts.locationFromMaterial === true || kind === "s3.bucket"
          ? typeof r.material.Location === "string"
            ? r.material.Location
            : undefined
          : r.source.region;
      if (place === undefined) {
        unknownPlacement = true;
        continue;
      }
      const placementKind = kind === "s3.bucket" ? "s3.bucket_location" : kind;
      if (
        factKey(placementKind, r.source.account, place, "", r.source.cluster) ===
        factKey(placementKind, account, region, "", r.source.cluster)
      ) {
        return track(
          verified("environment", `regional_presence:${kind}`, true, {
            source: kind,
            kind: "evidence",
            observed_at: r.observed_at,
            refs: [r.eid],
          }),
        );
      }
    }
    if (status === "OK" && !cov.declaredUnread(kind, scope) && !unknownPlacement) {
      return track(
        verified("environment", `regional_presence:${kind}`, false, {
          source: `receipt:${kind}`,
          kind: "receipt",
          observed_at: readEnd,
        }),
      );
    }
    return track(
      unknown(
        "environment",
        `regional_presence:${kind}`,
        unknownPlacement ? "placement_unknown" : "receipt_incomplete",
        {
          source: `receipt:${kind}`,
          kind: "receipt",
          observed_at: readEnd,
        },
      ),
    );
  };

  const instanceCountFact = (fact: string, account: AccountId, region: RegionOrGlobal, runningOnly: boolean) => {
    ensureInstanceCaches();
    const cov = stateCoverage(ctx);
    const scope = { account, region };
    const status = cov.needStatus("ec2.instance", scope);
    const cache = runningOnly ? runningCache : liveCache;
    const hit = cache?.get(factKey("ec2.instance", account, region, ""));
    const complete = status === "OK" && !cov.declaredUnread("ec2.instance", scope);
    const atLeast = hit?.count ?? 0;
    const provenance = hit
      ? { source: "ec2.instance", kind: "evidence" as const, observed_at: hit.observed_at, refs: hit.refs }
      : { source: "receipt:ec2.instance", kind: "receipt" as const, observed_at: readEnd };
    const observed = complete
      ? verified("environment", fact, atLeast, provenance)
      : unknown("environment", fact, "receipt_incomplete", provenance);
    return { ...track(observed), atLeast, complete };
  };

  return {
    regionalPresence,
    runningInstanceCount(account, region) {
      return instanceCountFact("running_instance_count", account, region, true);
    },
    liveInstanceCount(account, region) {
      return instanceCountFact("live_instance_count", account, region, false);
    },
    guardDutyOptionalWorkloads(detector, optional) {
      const { account, region } = detector.source;
      const checks: VerifiedFact<boolean>[] = [];
      if (optional.ebs_malware_protection === false) {
        checks.push(regionalPresence("ec2.volume", account, region));
      }
      if (optional.s3_data_events === false) {
        checks.push(regionalPresence("s3.bucket", account, region, { locationFromMaterial: true }));
      }
      if (optional.runtime_monitoring === false) {
        checks.push(regionalPresence("ec2.instance", account, region));
        checks.push(regionalPresence("eks.cluster", account, region));
        const ecs = ctx.vulns?.cells.find(
          (c) => c.cell === "vuln.images" && c.account === account && c.region === region,
        );
        const tasks = ecs?.resources_seen;
        if (tasks === undefined) {
          checks.push(
            track(
              unknown("environment", "regional_presence:vuln.images", "ecs_tasks_unread", {
                source: "vulns.cells",
                kind: "vulns",
                observed_at: readEnd,
              }),
            ),
          );
        } else if (tasks > 0) {
          checks.push(
            track(
              verified("environment", "regional_presence:vuln.images", true, {
                source: "vulns.cells",
                kind: "vulns",
                observed_at: readEnd,
              }),
            ),
          );
        } else if (ecs?.status === "OK") {
          checks.push(
            track(
              verified("environment", "regional_presence:vuln.images", false, {
                source: "vulns.cells",
                kind: "vulns",
                observed_at: readEnd,
              }),
            ),
          );
        } else {
          checks.push(
            track(
              unknown("environment", "regional_presence:vuln.images", "ecs_tasks_incomplete", {
                source: "vulns.cells",
                kind: "vulns",
                observed_at: readEnd,
              }),
            ),
          );
        }
      }
      const present = checks.find((c) => c.status === "verified" && c.value === true);
      if (present !== undefined) {
        return track(verified("environment", "guardduty_optional_workloads", "present", present.provenance));
      }
      const gap = checks.find((c) => c.status === "unknown");
      if (gap !== undefined) {
        return track(unknown("environment", "guardduty_optional_workloads", gap.reason, gap.provenance));
      }
      return track(
        verified("environment", "guardduty_optional_workloads", "none", {
          source: "receipt:guardduty_workloads",
          kind: "receipt",
          observed_at: readEnd,
          refs: [detector.eid],
        }),
      );
    },
    s3DataEventsRead(account, requestedRegion) {
      const coverage = ctx.coverage;
      const prov = { source: "receipt:trail-stream+ev:object_data", kind: "receipt" as const, observed_at: readEnd };
      const regions = new Set(requestedRegion === undefined ? coverage.regions_by_account[account] : [requestedRegion]);
      if (regions.size === 0) {
        for (const r of coverage.receipts) {
          if (
            r.account === account &&
            (r.collector === "trail-stream" || r.collector === "cloudtrail-events") &&
            r.region !== undefined &&
            r.region !== "global"
          ) {
            regions.add(r.region);
          }
        }
      }
      const unreadRegions = [...regions].filter((region) => !objectEventsRead(account, region)).sort();
      const fact =
        regions.size > 0 && unreadRegions.length === 0
          ? verified("environment", "s3_data_events_read", true, prov)
          : unknown("environment", "s3_data_events_read", "trail_stream_unobserved", prov);
      return { ...track(fact), unreadRegions };
    },
    cloudtrailSource(account) {
      const configured = ctx.run.cloudtrail_source;
      const windows =
        configured === "auto" && account !== undefined
          ? (ctx.run.event_windows?.filter((w) => w.account === account) ?? [])
          : [];
      const src =
        windows.length === 0
          ? configured
          : windows.every((w) => w.source === "cwlogs")
            ? "cwlogs"
            : windows.every((w) => w.source === "lookup")
              ? "lookup"
              : configured;
      if (src === undefined) {
        return track(
          unknown("environment", "cloudtrail_source", "cloudtrail_source_unset", {
            source: "run.cloudtrail_source",
            kind: "run",
            observed_at: readEnd,
          }),
        );
      }
      return track(
        verified("environment", "cloudtrail_source", src, {
          source: src === configured ? "run.cloudtrail_source" : "run.event_windows",
          kind: "run",
          observed_at: readEnd,
        }),
      );
    },
    isBootstrap() {
      return track(
        verified("environment", "is_bootstrap", ctx.run.bootstrap, {
          source: "run.bootstrap",
          kind: "run",
          observed_at: readEnd,
        }),
      );
    },
    beforeWatch(at) {
      const watching = ctx.run.watching_since;
      if (at === undefined || watching === undefined) {
        return track(
          unknown("environment", "before_watch", at === undefined ? "event_time_absent" : "watch_start_absent", {
            source: "run.watching_since",
            kind: "run",
            observed_at: watching ?? null,
          }),
        );
      }
      return track(
        verified("environment", "before_watch", Date.parse(at) < Date.parse(watching), {
          source: "run.watching_since",
          kind: "run",
          observed_at: watching,
        }),
      );
    },
    cdnDeclared() {
      return track(
        verified("environment", "cdn_declared", ctx.policy.allowlists.cdn_provider !== "none", {
          source: "allowlists.cdn_provider",
          kind: "allowlist",
          observed_at: null,
        }),
      );
    },
    scopeNeedStatus(need, scope) {
      const cov = need.startsWith("ev:") ? ctx.coverage : stateCoverage(ctx);
      const status = cov.needStatus(need, scope);
      return track(
        verified("environment", `need_status:${need}`, status, {
          source: `receipt:${need}`,
          kind: "receipt",
          observed_at: readEnd,
        }),
      );
    },
    evidenceUsable(record) {
      const scope: ScopeRef =
        record.source.cluster !== undefined
          ? { account: record.source.account, cluster: record.source.cluster }
          : { account: record.source.account, region: record.source.region };
      const status = stateCoverage(ctx).needStatus(record.kind, scope);
      return track(
        verified("environment", `evidence_usable:${record.kind}`, status === "OK" || status === "PARTIAL", {
          source: `receipt:${record.kind}`,
          kind: "receipt",
          observed_at: record.observed_at,
          refs: [record.eid],
        }),
      );
    },
  };
}
