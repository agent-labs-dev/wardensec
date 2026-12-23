import { EVENT_WINDOW_HOURS } from "../collectors/aws/cloudtrail-events.js";
import type { TrailSummary } from "../collectors/aws/cloudtrail-posture.js";
import { collectTrailStream, type TrailStreamResult } from "../collectors/aws/trail-stream.js";
import type { CollectorDeps, ScopeContext } from "../collectors/aws/types.js";
import type { WardenConfig } from "../model/config.js";
import {
  EVENT_FAMILY_KEYS,
  type EventFamily,
  type EventFamilyCoverage,
  eventKey,
  STREAM_ONLY_FAMILIES,
} from "../model/event.js";
import type { EventRead, EventSourceKind } from "../model/manifest.js";
import { AccountId, Region, sha256Hex } from "../model/primitives.js";
import { type ReadKind, verifiedReadCalls } from "../model/read-calls.js";
import { managementRoute, managementSigned } from "../model/read-management.js";
import type { CollectorReceipt } from "../model/receipt.js";
import { currentReadCalls } from "../state/read-calls.js";
import type { StateStore } from "../state/s3.js";
import type { AuthorityRun } from "./authority.js";
import type { Composition, EventScope } from "./composition.js";
import { eventsOf } from "./pages.js";

type TrailConfig = WardenConfig["cloudtrail"];
type Routes = ReadonlyMap<string, readonly TrailSummary[]>;
type Raw = ReturnType<typeof eventsOf>[number];
export interface RunStream {
  result: TrailStreamResult;
  records: Map<string, Raw[]>;
  trails: Map<string, TrailSummary>;
  rejected: boolean;
}

export function selectStream(config: TrailConfig, hub: string, routes: Routes, signedGroup?: string | null) {
  if (config.source === "lookup" || signedGroup === null) return null;
  const explicit = config.log_group_arn.replace(/:\*$/, "");
  const candidates = new Map<string, Map<string, TrailSummary>>();
  for (const [scope, trails] of routes) {
    const [account, region] = scope.split("/");
    for (const trail of trails) {
      const arn = trail.log_group_arn?.replace(/:\*$/, "");
      if (
        !arn ||
        (explicit !== "auto" && explicit !== arn) ||
        !trail.is_logging ||
        trail.delivery_fault !== false ||
        trail.cwlogs_error ||
        (!trail.is_multi_region && trail.home_region !== region) ||
        (!trail.is_organization_trail && trail.trail_arn.split(":")[4] !== account)
      )
        continue;
      const byScope = candidates.get(arn) ?? new Map<string, TrailSummary>();
      const score = (t: TrailSummary) =>
        Number(!!t.read_management) * 4 + Number(!!t.write_management) * 2 + Number(!!t.object_data);
      const prior = byScope.get(scope);
      if (!prior || score(trail) > score(prior)) byScope.set(scope, trail);
      candidates.set(arn, byScope);
    }
  }
  if (explicit !== "auto" && config.source === "cwlogs" && !candidates.has(explicit))
    candidates.set(explicit, new Map());
  for (const [arn, trails] of [...candidates].sort(([a, x], [b, y]) => y.size - x.size || a.localeCompare(b))) {
    const match = /^arn:aws:logs:([a-z0-9-]+):(\d{12}):log-group:([A-Za-z0-9_./#-]+)$/.exec(arn);
    const region = Region.safeParse(match?.[1]).data;
    const group = match?.[3];
    if (
      !group ||
      !region ||
      (match?.[2] !== hub && explicit !== arn) ||
      (signedGroup !== undefined && sha256Hex(group) !== signedGroup)
    )
      continue;
    return { group: match?.[2] === hub ? group : arn, region, trails };
  }
  return null;
}

export async function readRunStream(
  ctx: ScopeContext,
  deps: CollectorDeps,
  selected: NonNullable<ReturnType<typeof selectStream>>,
  config: TrailConfig,
  families: readonly EventFamily[],
): Promise<RunStream> {
  const records = new Map<string, Raw[]>();
  let rejected = false;
  // Request the delivery margin too. Only the settled portion of the window is vouched for.
  const hours = EVENT_WINDOW_HOURS + 1;
  const now = new Date(ctx.clock.now()).toISOString();
  const result = await collectTrailStream(
    ctx,
    deps,
    (page) => {
      const rows = eventsOf(page);
      if (rows.length !== page.items) rejected = true;
      for (const raw of rows) {
        const account = AccountId.safeParse(raw.recipientAccountId).data;
        const region = Region.safeParse(raw.awsRegion).data;
        const at = typeof raw.eventTime === "string" ? Date.parse(raw.eventTime) : NaN;
        if (!account || !region || !Number.isFinite(at)) {
          rejected = true;
          continue;
        }
        const scope = `${account}/${region}`;
        if (!selected.trails.has(scope)) continue;
        const list = records.get(scope) ?? [];
        list.push(raw);
        records.set(scope, list);
      }
    },
    {
      log_group: selected.group,
      now,
      window_hours: hours,
      families,
      scan_budget_bytes: Math.floor(config.trail_stream.max_gb_scanned_per_hour * hours * 2 ** 30),
    },
  );
  return { result, records, trails: selected.trails, rejected };
}

export function streamCell(stream: RunStream, account: string, region: string) {
  const key = `${account}/${region}`;
  const trail = stream.trails.get(key);
  if (!trail) return null;
  const { result } = stream;
  const { from } = result.window;
  const to = result.horizon;
  const delivered = trail.latest_cwlogs_delivery_time;
  const ready =
    result.lag.measured &&
    !result.lag.lagging &&
    !stream.rejected &&
    result.receipt.status !== "FAILED" &&
    (!trail.logging_since || Date.parse(trail.logging_since) <= Date.parse(from)) &&
    (trail.home_region !== region ||
      (delivered !== null &&
        Date.parse(delivered) >= Date.parse(to) &&
        Date.parse(delivered) <= Date.parse(result.window.to)));
  const management =
    trail.read_management === true &&
    trail.write_management === true &&
    (region !== "us-east-1" || trail.includes_global_service_events === true);
  const records = (stream.records.get(key) ?? []).filter((r) => {
    const at = Date.parse(String(r.eventTime));
    return at >= Date.parse(from) && at <= Date.parse(to);
  });
  const counts = new Map<string, number>();
  for (const r of records) {
    const k = eventKey(String(r.eventSource), String(r.eventName));
    counts.set(k, (counts.get(k) ?? 0) + 1);
  }
  const families = result.families.map(({ coverage }): EventFamilyCoverage => {
    const family = coverage.family;
    const capable =
      family === "object_data"
        ? trail.object_data === true
        : family === "sign"
          ? trail.read_management === true
          : management;
    const names = coverage.names.map((n) => {
      const rows = EVENT_FAMILY_KEYS[family]
        .filter((k) => k.endsWith(`|${n.name}`))
        .reduce((sum, k) => sum + (counts.get(k) ?? 0), 0);
      return ready && capable
        ? { ...n, rows }
        : {
            name: n.name,
            rows,
            pages: n.pages,
            exhausted: false,
            stop: capable ? ("Error" as const) : ("NotForwarded" as const),
          };
    });
    if (!capable || !ready)
      return {
        family,
        status: "PARTIAL",
        reason: !capable
          ? "NotForwarded"
          : stream.rejected
            ? "SchemaRejected"
            : (result.receipt.reason ?? "DeliveryLag"),
        names,
      };
    return { ...coverage, names };
  });
  return { from, to, records, families, ready, management };
}

type ReadContext = Pick<Composition, "eventScopes" | "laneChecks"> & {
  authority: Pick<AuthorityRun, "state" | "watch"> | null;
};

export function readsOf(c: ReadContext): EventRead[] {
  const management =
    !c.authority?.watch && managementSigned(c.authority?.state) ? (c.laneChecks?.readManagement ?? []) : [];
  const selected = new Set(management.filter(managementRoute).map((r) => `${r.account}/${r.region}`));
  return c.eventScopes.map((s) => ({
    account: s.account,
    region: s.region,
    source: s.source ?? "lookup",
    from: s.reached_from ?? s.from,
    to: s.to,
    verified: [
      ...(s.source === "cwlogs" || s.source === "mixed"
        ? STREAM_ONLY_FAMILIES.filter((f) => s.families?.some((row) => row.family === f && row.status === "OK"))
        : []),
      ...(selected.has(`${s.account}/${s.region}`) ? ["management" as const] : []),
    ],
  }));
}

// Hourly scans do not recheck the forwarders. Reuse only the accepted management
// route, never the previous scan's stream reads or its event window.
export async function ruleReadCalls(
  c: ReadContext,
  input: {
    config: WardenConfig;
    full: Pick<StateStore, "getLedgerHead" | "getManifest"> | null;
    receipts: readonly CollectorReceipt[];
    regions: Readonly<Record<string, readonly string[]>>;
    now: number;
    signal?: AbortSignal;
  },
): Promise<ReadKind[]> {
  const live = verifiedReadCalls(readsOf(c), input.receipts, input.regions);
  if (
    input.config.scan.profile === "log" &&
    c.laneChecks === null &&
    input.full !== null &&
    !c.authority?.watch &&
    managementSigned(c.authority?.state)
  ) {
    const accepted = await currentReadCalls(input.full, input.config, input.now, input.signal);
    if (accepted.includes("management")) live.push("management");
  }
  return live;
}

export function eventSourceOf(scopes: readonly EventScope[]): EventSourceKind {
  if (scopes.some((s) => s.source === "lane")) return "lane";
  if (scopes.some((s) => s.source === "mixed")) return "mixed";
  if (!scopes.some((s) => s.source === "cwlogs")) return "lookup";
  return scopes.every((s) => s.source === "cwlogs") ? "stream" : "mixed";
}
