import type { Clock } from "../aws/ratelimit.js";
import { AwsError } from "../awslite/http.js";
import { collectPages } from "../awslite/protocol.js";
import type { Credentials } from "../awslite/sigv4.js";
import { cloudFormationClient, readStackResource } from "../awslite/svc/cloudformation.js";
import { type CloudTrailClient, cloudTrailClient } from "../awslite/svc/cloudtrail.js";
import { cloudWatchClient } from "../awslite/svc/cloudwatch.js";
import { type EventsClient, eventsClient } from "../awslite/svc/events.js";
import type { ServiceOptions } from "../awslite/svc/service.js";
import type { TrailSummary } from "../collectors/aws/cloudtrail-posture.js";
import { DEFAULT_RETRY, RateLimiters } from "../collectors/aws/ratelimit.js";
import {
  collectLaneObjects,
  LANE_DELIVERY_BOUND_MINUTES,
  type LaneObjectReader,
} from "../collectors/aws/trail-stream.js";
import { ApiCallBudget, type ScopeContext } from "../collectors/aws/types.js";
import { templateOfStack } from "../footprint/expected.js";
import { INTEGRITY_NAMES } from "../lane/noise.js";
import type { AccountId, EventRecord, Region, RunId } from "../model/index.js";
import { EVENT_FAMILIES, GLOBAL_REGION } from "../model/index.js";
import { laneCarries, laneCarriesType } from "../model/lane-forward.js";
import type { ReadManagementScope } from "../model/read-management.js";
import { errorInfo } from "../obs/errors.js";
import type { ObsLog } from "../obs/log.js";
import type { SelfSignal } from "../rules/types.js";
import {
  driftOf,
  expectedForwarders,
  expectedHubGlobalRecon,
  expectedReconDestination,
  type ForwarderRead,
  forwarderTampered,
  type GapScope,
  HUB_RECON_FORWARD_RULE,
  type LiveRule,
  type LookedUpRef,
  laneGaps,
  laneStalled,
  RECON_FORWARD_RULE,
  TRAIL_BUS,
} from "../selfcheck/lane.js";
import type { SelfCheckReceipt } from "../selfcheck/receipt.js";
import { awsliteCredentialsFor } from "./awslite-creds.js";
import { assertCollecting, compositionOf, type EventScope } from "./composition.js";
import { type LaneHealth, readLaneHealth } from "./lane-health.js";
import { laneReader } from "./lane-store.js";
import type { Stage, StepContext } from "./lifecycle.js";
import { scanReadPass } from "./scan-read.js";
import { runStateStore } from "./state-store.js";
import type { StageDeps } from "./steps/common.js";

// The hourly sweep's half of the lane's silence checks: LANE_GAP over what the sweep's own event read saw and the
// lane's objects hold, and FORWARDER_TAMPERED over each forwarder rule as the member account reports it.

/** A window longer than this is not compared: the lane's objects are read for the hours the sweep's read covers. */
export const LANE_CHECK_MAX_HOURS = 6;
/** The sample per account-region: the smallest event ids (CloudTrail assigns them, nobody chooses them). */
export const LANE_SAMPLE_PER_SCOPE = 500;
const HOUR_MS = 3_600_000;
const CONCURRENCY = 4;
const RULE_PREFIX = "wardensec-trail";
/** The integrity verbs no event family reads by name: looked up whole, once per account-region. */
export const INTEGRITY_LOOKUP_NAMES: readonly string[] = INTEGRITY_NAMES.filter(
  (n) => !Object.values(EVENT_FAMILIES).some((names) => (names as readonly string[]).includes(n)),
);

export interface LaneCheckPorts {
  /** The lane's objects under the install's state prefix. */
  lane: LaneObjectReader;
  /** The account-region's EventBridge client, with that account's own session; null when it has none. */
  events(account: AccountId, region: Region): Promise<EventsClient | null>;
  /** The account-region's CloudTrail client, likewise. */
  trail(account: AccountId, region: Region): Promise<CloudTrailClient | null>;
  /**
   * Whether the account-region's hub or member stack asks for the recon rule (its `ReconEnabled` parameter, read as the recon
   * rule's resource in the stack: awsliteRecon): true yes, false no or no member stack there, null when it could not be
   * read.
   */
  recon?(account: AccountId, region: Region): Promise<boolean | null>;
  /**
   * Whether the member account's stack in this region makes the forwarder (awsliteForwarderStack): true yes, false no or
   * no member stack there, null when it could not be read. Asked only where every forwarder rule is missing.
   */
  forwarderStack?(account: AccountId, region: Region): Promise<boolean | null>;
}

/** What the sweep reads to make the lane checks: the ports, and the lane's queue ages and last receipt. */
export interface LaneCheckSources {
  ports: LaneCheckPorts;
  /** The feed for LANE_STALLED (run/lane-health.ts); absent, the sweep leaves the stall to the tick. */
  health?: (firstCycle: number | null) => Promise<LaneHealth>;
}

export interface LaneCheckInput {
  clock: Clock;
  log: ObsLog;
  run_id: RunId;
  signal: AbortSignal;
  hub: { account: AccountId; region: Region };
  partition: string;
  scopes: readonly { account: AccountId; region: Region }[];
  events: readonly EventRecord[];
  eventScopes: readonly EventScope[];
  trails?: Readonly<Record<string, Readonly<Record<string, TrailSummary>>>>;
  ports: LaneCheckPorts;
  health?: LaneCheckSources["health"];
  firstScanStarted?: number;
}

export interface LaneCheckResult {
  signals: SelfSignal[];
  receipts: SelfCheckReceipt[];
  readManagement?: readonly ReadManagementScope[];
}

const key = (account: string, region: string): string => `${account}|${region}`;

async function pool<T>(items: readonly T[], work: (item: T) => Promise<void>, signal: AbortSignal): Promise<void> {
  let next = 0;
  const run = async (): Promise<void> => {
    while (next < items.length && !signal.aborted) {
      const item = items[next++] as T;
      await work(item);
    }
  };
  await Promise.all(Array.from({ length: Math.min(CONCURRENCY, items.length) }, run));
}

function laneContext(i: LaneCheckInput, deadline_ms: number): ScopeContext {
  return {
    run_id: i.run_id,
    account: i.hub.account,
    region: i.hub.region,
    clock: i.clock,
    limiters: new RateLimiters(i.clock),
    retry: DEFAULT_RETRY,
    budget: { api_calls: new ApiCallBudget(100_000), bytes_per_collector: 512 * 1024 * 1024, deadline_ms },
    log: i.log,
  };
}

/** One forwarder rule as the account reports it; null when the rule does not exist, an error when it was not read. */
export async function readLiveRule(client: EventsClient, name: string, bus?: string): Promise<LiveRule | null> {
  let rule: Awaited<ReturnType<EventsClient["describeRule"]>>;
  try {
    rule = await scanReadPass("lane_checks", () => client.describeRule(name, bus));
  } catch (e) {
    if (e instanceof AwsError && e.code === "ResourceNotFoundException") return null;
    throw e;
  }
  const targets: LiveRule["targets"][number][] = [];
  let token: string | null = null;
  do {
    const page: Awaited<ReturnType<EventsClient["listTargetsByRule"]>> = await scanReadPass("lane_checks", () =>
      client.listTargetsByRule(name, bus ?? null, token),
    );
    for (const t of page.items) {
      const transformed = t.input !== null || t.inputPath !== null || t.inputTransformer !== null;
      targets.push({ id: t.id, arn: t.arn, roleArn: t.roleArn, ...(transformed ? { transformsInput: true } : {}) });
    }
    token = page.next;
  } while (token !== null);
  return { eventPattern: rule.eventPattern, state: rule.state, targets };
}

async function listedRules(client: EventsClient): Promise<string[]> {
  const out: string[] = [];
  let token: string | null = null;
  do {
    const page: Awaited<ReturnType<EventsClient["listRules"]>> = await scanReadPass("lane_checks", () =>
      client.listRules(RULE_PREFIX, null, token),
    );
    for (const r of page.items) out.push(r.name);
    token = page.next;
  } while (token !== null);
  return out;
}

/** The integrity verbs the family reads did not drain at a scope, by name. */
function undrainedIntegrity(scope: EventScope | undefined): string[] {
  const covered = new Set<string>();
  for (const f of scope?.families ?? []) {
    for (const n of f.names) if (n.exhausted) covered.add(n.name);
  }
  return INTEGRITY_NAMES.filter((n) => !covered.has(n));
}

interface ForwarderReads {
  readonly reads: ForwarderRead[];
  /** Account-regions whose rules were read but whose ReconEnabled was not: the recon rule's absence proves nothing there. */
  readonly reconUnread: number;
  readonly selected: ReadonlyMap<string, boolean | null>;
  /** Member account-regions the organization's stack does not reach: no forwarder rule and no stack that makes one. */
  readonly undeployed: readonly { account: AccountId; region: Region }[];
  /** Member account-regions with no forwarder rule whose stack could not be read: neither missing nor undeployed. */
  readonly stackUnread: number;
}

/**
 * The account-regions owed a forwarder: every region of a member account, and the hub account's own region only, where
 * the hub stack makes its forwarder. The install deploys none in the hub account's other regions, so none is
 * missing there; LANE_GAP's receipt names them as not watched live.
 */
export function forwarderScopes(
  scopes: readonly { account: AccountId; region: Region }[],
  hub: { account: AccountId; region: Region },
): { account: AccountId; region: Region }[] {
  return scopes.filter((s) => s.account !== hub.account || s.region === hub.region);
}

/**
 * A member region besides the global and hub regions, which the organization's stack always reaches, holds a forwarder
 * only where the administrator named it. With no trail rule left there, the member stack says which: a stack that
 * makes the forwarder means its rules were removed, and no such stack means none was deployed.
 */
async function missingForwarder(i: LaneCheckInput, read: ForwarderRead): Promise<"undeployed" | "unread" | "owed"> {
  if (
    i.ports.forwarderStack === undefined ||
    read.account === i.hub.account ||
    read.region === i.hub.region ||
    read.region === GLOBAL_REGION ||
    read.listed === null ||
    read.listed.length > 0 ||
    [...read.rules.values()].some((rule) => rule !== null)
  )
    return "owed";
  const stack = await i.ports.forwarderStack(read.account as AccountId, read.region as Region).catch(() => null);
  return stack === null ? "unread" : stack ? "owed" : "undeployed";
}

/** The receipt's words for member regions with no deployed forwarder. */
export function undeployedSentence(scopes: readonly { readonly account: string; readonly region: string }[]): string {
  const regions = [...new Set(scopes.map((s) => s.region))].sort();
  const accounts = new Set(scopes.map((s) => s.account)).size;
  return `No live forwarder is deployed in ${accounts} member account${accounts === 1 ? "" : "s"} in ${regions.join(", ")}, so writes there are not watched live. The hourly sweep reads Event history there. To watch them live, have your organization's administrator check that MemberRegions on the wardensec-org stack lists ${regions.length === 1 ? "the region" : "these regions"}, and that its FailedMemberStacks command lists no failure there.`;
}

async function forwarderReads(
  i: LaneCheckInput,
  scopes: readonly { account: AccountId; region: Region }[],
): Promise<ForwarderReads> {
  const reads: ForwarderRead[] = [];
  const undeployed: { account: AccountId; region: Region }[] = [];
  let reconUnread = 0;
  let stackUnread = 0;
  const selected = new Map<string, boolean | null>();
  await pool(
    scopes,
    async (s) => {
      const rules = new Map<string, LiveRule | null>();
      const owed = await i.ports.recon?.(s.account, s.region).catch(() => null);
      if (owed !== undefined) selected.set(key(s.account, s.region), owed);
      if (owed === null) reconUnread += 1;
      let listed: string[] | null = null;
      try {
        const client = await i.ports.events(s.account, s.region);
        if (client === null) return;
        const names = expectedForwarders({
          partition: i.partition,
          account: s.account,
          region: s.region,
          hubRegion: i.hub.region,
          hubAccount: i.hub.account,
          recon: true,
          hubRecon: s.account === i.hub.account && s.region === i.hub.region,
        }).map((r) => r.name);
        for (const name of names) {
          const rule = await readLiveRule(client, name).catch(() => undefined);
          const reconRule = name === RECON_FORWARD_RULE || name === HUB_RECON_FORWARD_RULE;
          if (rule !== undefined && (!reconRule || rule !== null)) rules.set(name, rule);
        }
        listed = await listedRules(client);
      } catch {
        // A rule that could not be read is absent from the map: unread, and the receipt says so.
      }
      if (
        owed === true &&
        !rules.has(RECON_FORWARD_RULE) &&
        !rules.has(HUB_RECON_FORWARD_RULE) &&
        listed !== null &&
        !listed.includes(RECON_FORWARD_RULE) &&
        !listed.includes(HUB_RECON_FORWARD_RULE)
      ) {
        rules.set(RECON_FORWARD_RULE, null);
      }
      const read: ForwarderRead = { account: s.account, region: s.region, rules, listed };
      const missing = await missingForwarder(i, read);
      if (missing === "undeployed") undeployed.push({ account: s.account, region: s.region });
      else if (missing === "unread") stackUnread += 1;
      else reads.push(read);
    },
    i.signal,
  );
  return {
    reads: reads.sort((a, b) => (key(a.account, a.region) < key(b.account, b.region) ? -1 : 1)),
    reconUnread,
    selected,
    undeployed: undeployed.sort((a, b) => (key(a.account, a.region) < key(b.account, b.region) ? -1 : 1)),
    stackUnread,
  };
}

type TrailReadback = ReadManagementScope["trail"];

function isDenied(error: unknown): boolean {
  return error instanceof AwsError && (error.kind === "denied" || /^AccessDenied/.test(error.code));
}

/** Follow the ARN of a shadow trail through its home endpoint using the same enrolled account's credentials. */
export async function readManagementTrail(
  ports: Pick<LaneCheckPorts, "trail">,
  scope: { account: AccountId; region: Region },
  enrolled: ReadonlySet<string>,
  cache: Map<string, Promise<TrailReadback>>,
): Promise<TrailReadback> {
  try {
    const regional = await ports.trail(scope.account, scope.region);
    if (regional === null) return "unknown";
    const trails = await scanReadPass("lane_checks", () => regional.describeTrails(null, true));
    const applicable = trails.filter(
      (t) =>
        (t.isMultiRegionTrail === true || t.homeRegion === scope.region) &&
        (scope.region !== GLOBAL_REGION || t.includeGlobalServiceEvents === true),
    );
    let result: TrailReadback = applicable.length > 8 ? "unknown" : "absent";
    for (const trail of applicable.slice(0, 8)) {
      const home = trail.homeRegion as Region;
      const cacheKey = `${scope.account}|${trail.trailArn}`;
      if (!enrolled.has(key(scope.account, home))) {
        if (result !== "denied") result = "unknown";
        continue;
      }
      let read = cache.get(cacheKey);
      if (read === undefined) {
        read = (async (): Promise<TrailReadback> => {
          try {
            const client = home === scope.region ? regional : await ports.trail(scope.account, home);
            if (client === null) return "unknown";
            const status = await scanReadPass("lane_checks", () => client.getTrailStatus(trail.trailArn));
            if (status.isLogging !== true) return status.isLogging === false ? "absent" : "unknown";
            const selectors = await scanReadPass("lane_checks", () => client.getEventSelectors(trail.trailArn));
            const basic = selectors.eventSelectors.some(
              (s) =>
                s.includeManagementEvents === true &&
                (s.readWriteType === "All" || s.readWriteType === "ReadOnly") &&
                s.excludeManagementEventSources.length === 0,
            );
            const advanced = selectors.advancedEventSelectors.some(
              ({ fieldSelectors: fields }) =>
                fields.filter((f) => f.field === "eventCategory").length === 1 &&
                fields.some((f) => f.field === "eventCategory" && f.equals.includes("Management")) &&
                fields.every(
                  (f) =>
                    (f.field === "eventCategory" || (f.field === "readOnly" && f.equals.includes("true"))) &&
                    f.startsWith.length +
                      f.endsWith.length +
                      f.notEquals.length +
                      f.notStartsWith.length +
                      f.notEndsWith.length ===
                      0,
                ),
            );
            return basic || advanced
              ? "configured"
              : selectors.eventSelectors.length === 0 || selectors.advancedEventSelectors.length > 0
                ? "unknown"
                : "absent";
          } catch (e) {
            return isDenied(e) ? "denied" : "unknown";
          }
        })();
        cache.set(cacheKey, read);
      }
      const outcome = await read;
      if (outcome === "configured") return outcome;
      if (outcome === "denied" || (outcome === "unknown" && result === "absent")) result = outcome;
    }
    return result;
  } catch (e) {
    return isDenied(e) ? "denied" : "unknown";
  }
}

function ruleReadback(
  want: ReturnType<typeof expectedReconDestination>,
  read: LiveRule | null | undefined,
): ReadManagementScope["source"] {
  if (read === undefined) return "unknown";
  if (read === null) return "missing";
  return driftOf(want, read).length === 0 ? "configured" : "different";
}

async function readManagementCoverage(
  i: LaneCheckInput,
  sources: ForwarderReads,
  notLive: ReadonlySet<string>,
  observed: ReadonlyMap<string, ReadonlyMap<string, number>>,
  laneComplete: boolean,
): Promise<ReadManagementScope[]> {
  const params = { partition: i.partition, hubAccount: i.hub.account, hubRegion: i.hub.region };
  const homeKey = key(i.hub.account, i.hub.region);
  const hubSelected = sources.selected.has(homeKey)
    ? sources.selected.get(homeKey)
    : await i.ports.recon?.(i.hub.account, i.hub.region).catch(() => null);
  const want = expectedReconDestination(params, hubSelected === true);
  const destination =
    hubSelected == null
      ? "unknown"
      : ruleReadback(
          want,
          await i.ports
            .events(i.hub.account, i.hub.region)
            .then((client) => (client === null ? undefined : readLiveRule(client, want.name, TRAIL_BUS)))
            .catch(() => undefined),
        );
  const rules = new Map(sources.reads.map((r) => [key(r.account, r.region), r]));
  const enrolled = new Set(i.scopes.map((s) => key(s.account, s.region)));
  const trailCache = new Map<string, Promise<TrailReadback>>();
  const rows: ReadManagementScope[] = [];
  await pool(
    i.scopes,
    async (s) => {
      const scope = key(s.account, s.region);
      const elsewhere = notLive.has(scope);
      const selected = elsewhere
        ? await i.ports.recon?.(s.account, s.region).catch(() => null)
        : sources.selected.get(scope);
      const read = rules.get(scope);
      const live = new Map(read?.rules);
      const globalHub = elsewhere && s.region === GLOBAL_REGION;
      const globalSource = globalHub ? expectedHubGlobalRecon(params, s.region) : null;
      if (globalSource !== null && (selected === true || hubSelected === true)) {
        const rule = await i.ports
          .events(s.account, s.region)
          .then((client) => (client === null ? undefined : readLiveRule(client, globalSource.name)))
          .catch(() => undefined);
        if (rule !== undefined) live.set(globalSource.name, rule);
      }
      const expected =
        globalSource !== null
          ? [globalSource]
          : expectedForwarders({
              ...params,
              account: s.account,
              recon: s.account !== i.hub.account,
              hubRecon: s.account === i.hub.account && s.region === i.hub.region,
            }).filter((rule) => rule.name === RECON_FORWARD_RULE || rule.name === HUB_RECON_FORWARD_RULE);
      const states = expected.map((rule) =>
        ruleReadback(
          rule,
          live.has(rule.name)
            ? live.get(rule.name)
            : read?.listed != null && !read.listed.includes(rule.name)
              ? null
              : undefined,
        ),
      );
      const source = states.includes("configured")
        ? "configured"
        : states.includes("different")
          ? "different"
          : states.includes("unknown")
            ? "unknown"
            : "missing";
      const local = Object.values(i.trails?.[s.account] ?? {}).some(
        (t) =>
          t.is_logging === true &&
          t.read_management === true &&
          (t.is_multi_region || t.home_region === s.region) &&
          (s.region !== GLOBAL_REGION || t.includes_global_service_events === true),
      );
      const trail = local
        ? "configured"
        : selected === true
          ? await readManagementTrail(i.ports, s, enrolled, trailCache)
          : "unknown";
      rows.push({
        ...s,
        selection:
          selected === true
            ? elsewhere && hubSelected !== true
              ? "held"
              : "selected"
            : selected === false
              ? elsewhere
                ? "unenrolled"
                : "off"
              : "unknown",
        trail,
        source,
        destination,
        lane_complete: laneComplete,
        observed: [...(observed.get(scope) ?? [])]
          .sort(([a], [b]) => a.localeCompare(b))
          .map(([action, count]) => ({ action, count })),
      });
    },
    i.signal,
  );
  return rows.sort((a, b) => key(a.account, a.region).localeCompare(key(b.account, b.region)));
}

const places = (n: number): string => `${n} account-region${n === 1 ? "" : "s"}`;

/** Health's line for an unread forwarder check: which read failed, EventBridge's rules or the member stack's recon setting. */
export function forwarderUnreadSentence(rulesUnread: number, reconUnread: number, stackUnread = 0): string {
  const parts: string[] = [];
  if (rulesUnread > 0) parts.push(`the forwarder rules of ${places(rulesUnread)} (EventBridge)`);
  if (reconUnread > 0)
    parts.push(`the recon setting of ${places(reconUnread)} (hub or member stack, through CloudFormation)`);
  if (stackUnread > 0) parts.push(`the member stack of ${places(stackUnread)} with no forwarder rule (CloudFormation)`);
  if (parts.length === 0) return "A forwarder rule could not be compared whole this run, so it is not vouched for.";
  return `Warden could not read ${parts.join(" or ")} this run, so those rules are not vouched for.`;
}

const RECEIPT_KEY =
  /^lane\/receipts\/(\d{4})\/(\d{2})\/(\d{2})\/(\d{2})\/(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z-[0-9a-f]{8}\.json$/;

/** The reader's first cycle start: the oldest receipt key in the hub's locked bucket; null owes the whole window. */
export async function firstCycleAt(lane: LaneCheckPorts["lane"]): Promise<number | null> {
  if (lane.oldest === undefined) return null;
  let keys: readonly string[];
  try {
    keys = await lane.oldest("lane/receipts/");
  } catch {
    return null;
  }
  let first: number | null = null;
  for (const key of keys) {
    const m = RECEIPT_KEY.exec(key);
    if (m === null || `${m[1]}${m[2]}${m[3]}${m[4]}` !== `${m[5]}${m[6]}${m[7]}${m[8]}`) continue;
    const at = Date.parse(`${m[5]}-${m[6]}-${m[7]}T${m[8]}:${m[9]}:${m[10]}Z`);
    if (Number.isFinite(at) && (first === null || at < first)) first = at;
  }
  return first;
}

/**
 * The sweep's lane checks. Never throws: a feed that could not be read is a partial receipt, and an absence is claimed
 * only over what was read whole.
 */
export async function runLaneChecks(i: LaneCheckInput): Promise<LaneCheckResult> {
  const now = i.clock.now();
  const horizon = now - LANE_DELIVERY_BOUND_MINUTES * 60_000;
  const since = i.eventScopes.reduce((m, s) => Math.min(m, Date.parse(s.from)), now);
  const hours = Math.min(LANE_CHECK_MAX_HOURS, Math.max(1, Math.ceil((now - since) / HOUR_MS)));
  const owedFrom = now - hours * HOUR_MS;
  const first = await firstCycleAt(i.ports.lane);
  // A first receipt dated after the check is no start: the reader's clock or the key is wrong, and all is owed.
  const watchedFrom = first !== null && first > owedFrom && first <= now ? first : undefined;

  // The lane's objects over the window: the ids the lane persisted.
  let laneIds: ReadonlySet<string> = new Set();
  let laneComplete = false;
  let selectedReads: ReadonlyMap<string, ReadonlyMap<string, number>> = new Map();
  let readEvidenceComplete = false;
  try {
    const lane = await collectLaneObjects(laneContext(i, now + 10 * 60_000), { lane: i.ports.lane }, () => undefined, {
      now: new Date(now).toISOString(),
      window_hours: hours,
      families: [],
      routeEvidence: true,
      readManagementEvidence: i.trails !== undefined && i.ports.recon !== undefined,
    });
    laneIds = lane.route_ids ?? new Set();
    laneComplete = lane.complete && lane.receipt.status === "OK" && lane.receipt.errors.length === 0;
    if (lane.selected_reads !== undefined) {
      selectedReads = lane.selected_reads;
      readEvidenceComplete = laneComplete;
    }
  } catch {
    laneComplete = false;
  }

  // The sample and the integrity verbs, from the event read the sweep already made.
  const byScope = new Map<string, EventScope>(i.eventScopes.map((s) => [key(s.account, s.region), s]));
  const sample: LookedUpRef[] = [];
  const integrity: LookedUpRef[] = [];
  const ref = (e: EventRecord): LookedUpRef => ({
    account: e.account,
    region: e.region,
    eventId: e.tid.slice(2),
    at: Date.parse(e.time),
  });
  const writes = new Map<string, EventRecord[]>();
  for (const e of i.events) {
    if (Date.parse(e.time) < owedFrom) continue;
    if ((INTEGRITY_NAMES as readonly string[]).includes(e.event_name)) integrity.push(ref(e));
    if (e.read_only || !laneCarries(e.event_name, false) || !laneCarriesType(e.event_type)) continue;
    const k = key(e.account, e.region);
    const list = writes.get(k);
    if (list === undefined) writes.set(k, [e]);
    else list.push(e);
  }
  for (const list of writes.values()) {
    list.sort((a, b) => (a.tid < b.tid ? -1 : a.tid > b.tid ? 1 : 0));
    sample.push(...list.slice(0, LANE_SAMPLE_PER_SCOPE).map(ref));
  }

  // The integrity verbs no family reads, looked up whole where the account-region's read was made.
  const lookedUp = new Map<string, boolean>();
  await pool(
    i.scopes,
    async (s) => {
      const scope = byScope.get(key(s.account, s.region));
      if (scope === undefined) return;
      const missing = undrainedIntegrity(scope).filter((n) => INTEGRITY_LOOKUP_NAMES.includes(n));
      const client = missing.length === 0 ? null : await i.ports.trail(s.account, s.region).catch(() => null);
      let whole = missing.length === 0;
      if (client !== null) {
        whole = true;
        for (const name of missing) {
          const read = await client
            .lookupAll(
              { attribute: { key: "EventName", value: name }, startTime: new Date(owedFrom), endTime: new Date(now) },
              { maxPages: 20 } as never,
            )
            .catch(() => null);
          if (read === null || read.outcome !== "read") {
            whole = false;
            break;
          }
          for (const e of read.events) {
            integrity.push({
              account: s.account,
              region: s.region,
              eventId: e.eventId.toLowerCase(),
              at: e.eventTime.getTime(),
            });
          }
        }
      }
      lookedUp.set(key(s.account, s.region), whole);
    },
    i.signal,
  );

  const gapScopes: GapScope[] = i.scopes.map((s) => {
    const scope = byScope.get(key(s.account, s.region));
    const sampleRead = scope?.families?.some((f) => f.family === "write_sample" && f.status === "OK") === true;
    const covered = scope !== undefined && undrainedIntegrity(scope).every((n) => INTEGRITY_LOOKUP_NAMES.includes(n));
    return {
      account: s.account,
      region: s.region,
      sampleRead,
      integrityComplete: covered && lookedUp.get(key(s.account, s.region)) === true,
    };
  });
  // The hub account's regions but its own hold no forwarder: nothing there is owed to the lane, and the receipt
  // says they are not watched live.
  const owed = forwarderScopes(i.scopes, i.hub);
  const notLive = i.scopes.filter((s) => !owed.includes(s));
  const sources = await forwarderReads(i, owed);
  const { reads, reconUnread, undeployed, stackUnread } = sources;
  // Nor is anything owed where the organization's stack put no forwarder in a member account.
  const noForwarder = new Set(undeployed.map((s) => key(s.account, s.region)));
  const isOwed = (s: { account: string; region: string }) => !noForwarder.has(key(s.account, s.region));
  const gaps = laneGaps({
    horizon,
    scopes: gapScopes.filter(isOwed),
    sample: sample.filter(isOwed),
    integrity: integrity.filter(isOwed),
    laneIds,
    laneComplete,
    notLive,
    ...(watchedFrom === undefined ? {} : { watchedFrom }),
  });

  const gapReceipts =
    undeployed.length === 0
      ? gaps.receipts
      : gaps.receipts.map((r) => ({
          ...r,
          status: "partial" as const,
          sentence: [r.sentence, undeployedSentence(undeployed)].filter(Boolean).join(" "),
        }));
  const readManagement =
    i.trails === undefined || i.ports.recon === undefined
      ? undefined
      : await readManagementCoverage(
          i,
          sources,
          new Set(notLive.map((s) => key(s.account, s.region))),
          selectedReads,
          readEvidenceComplete,
        );
  const unreadScopes = owed.filter(
    (s) => isOwed(s) && !reads.some((r) => r.account === s.account && r.region === s.region),
  );
  const tamper = reads.map((r) =>
    forwarderTampered({
      partition: i.partition,
      hubRegion: i.hub.region,
      hubAccount: i.hub.account,
      recon: r.rules.has(RECON_FORWARD_RULE),
      hubRecon: r.rules.has(HUB_RECON_FORWARD_RULE),
      reads: [r],
    }),
  );
  // An account-region whose rules were read but whose ReconEnabled was not is as unread as one whose rules were not.
  const unread = unreadScopes.length + reconUnread;
  const incomplete = unread > 0 || tamper.some((t) => t.receipts.some((r) => r.status !== "complete"));
  const tamperReceipt: SelfCheckReceipt = {
    code: "FORWARDER_TAMPERED",
    status: incomplete ? "partial" : "complete",
    sentence: incomplete ? forwarderUnreadSentence(unreadScopes.length - stackUnread, reconUnread, stackUnread) : null,
  };
  // The stall, read again where the sweep has the hub's session: the tick checks it every quarter hour, this keeps the
  // hourly record whole when a tick ran while the sweep was.
  const stall: LaneCheckResult = { signals: [], receipts: [] };
  if (i.health !== undefined) {
    const health = await i.health(first).catch(() => null);
    const checkedAt = i.clock.now();
    const s = laneStalled({
      hub_account: i.hub.account,
      home_region: i.hub.region,
      now: checkedAt,
      oldestAgeS: health?.oldestAgeS ?? { lane: null, priority: null },
      lastReceiptEnded: health?.receiptsRead === true ? health.lastReceiptEnded : checkedAt,
      firstCheckStarted: first === null ? i.firstScanStarted : undefined,
      starting: health?.starting,
    });
    stall.signals.push(...(health === null ? [] : s.signals));
    if (health?.receiptsRead === true) stall.receipts.push(...s.receipts);
    else
      stall.receipts.push({
        code: "LANE_STALLED",
        status: "partial",
        sentence:
          "The age of the oldest message on a live-event queue, or the live-event reader's last receipt, could not be read this run.",
      });
  }
  return {
    signals: [...gaps.signals, ...tamper.flatMap((t) => t.signals), ...stall.signals],
    receipts: [...gapReceipts, tamperReceipt, ...stall.receipts],
    ...(readManagement === undefined ? {} : { readManagement }),
  };
}

const UNOBSERVED_SENTENCE =
  "The live-event reader's checks did not finish this run, so whether events are missing from the live-event reader, a forwarder was changed or the drain stopped is not known.";

/** The lane's three codes held unobserved: a sweep that made no proof resolves none of yesterday's. */
export function laneUnobserved(): SelfCheckReceipt[] {
  return (["LANE_GAP", "LANE_STALLED", "FORWARDER_TAMPERED"] as const).map((code) => ({
    code,
    status: "unobserved",
    sentence: UNOBSERVED_SENTENCE,
  }));
}

/** What the checks leave for the step's own end: the wall remaining minus this, so the result lands before the step's. */
export const LANE_CHECK_MARGIN_MS = 5_000;

/**
 * The lane checks inside the collection step's wall, after every collector: the sweep's events and event reads are in
 * hand, and the broker holds every member's session.
 */
export function laneChecksAfter(inner: Stage, deps: StageDeps): Stage {
  return async (ctx, a) => {
    const outcome = await inner(ctx, a);
    const plan = a.plan;
    const config = ctx.run.config.config;
    if (deps.laneChecks === undefined || plan === undefined || !config.aws.enabled || config.scan.profile !== "full") {
      return outcome;
    }
    const c = compositionOf(a);
    assertCollecting(c);
    const hub = { account: plan.hub_account, region: plan.home_region };
    const budget = ctx.deadline.remaining() - LANE_CHECK_MARGIN_MS;
    const held = { signals: [], receipts: laneUnobserved() };
    if (budget <= 0) {
      ctx.log.warn("selfcheck.lane.unread", { reason: "no_time" });
      c.laneChecks = held;
      return outcome;
    }
    const stop = new AbortController();
    const timer = setTimeout(() => stop.abort(), budget);
    timer.unref?.();
    const onRun = () => stop.abort();
    if (ctx.signal.aborted) stop.abort();
    else ctx.signal.addEventListener("abort", onRun, { once: true });
    try {
      const sources = await deps.laneChecks(ctx, hub);
      if (sources === null) return outcome;
      const result = await runLaneChecks({
        clock: ctx.run.clock,
        log: ctx.log,
        run_id: ctx.run.run_id,
        signal: stop.signal,
        hub,
        partition: config.partition,
        scopes: plan.accounts
          .filter((p) => p.status === "OK")
          .flatMap((p) =>
            (plan.regions_by_account[p.account] ?? p.regions).map((region) => ({ account: p.account, region })),
          ),
        events: c.events,
        eventScopes: c.eventScopes,
        trails: c.trails,
        ports: sources.ports,
        health: sources.health,
        ...(c.heads?.status === "BOOTSTRAP" && c.chainRecords.length === 0
          ? { firstScanStarted: Date.parse(ctx.run.started) }
          : {}),
      });
      assertCollecting(c);
      // An aborted run read part of what it was asked: nothing it says is a proof.
      c.laneChecks = stop.signal.aborted ? held : result;
      if (!stop.signal.aborted) c.signals.push(...result.signals);
      ctx.log.info("selfcheck.lane", {
        signals: stop.signal.aborted ? 0 : result.signals.length,
        incomplete: c.laneChecks.receipts.filter((r) => r.status !== "complete").length,
      });
    } catch (e) {
      assertCollecting(c);
      ctx.log.warn("selfcheck.lane.failed", { error: errorInfo(e) });
      c.laneChecks = held;
    } finally {
      clearTimeout(timer);
      ctx.signal.removeEventListener("abort", onRun);
    }
    return outcome;
  };
}

/** The standalone stack name and the StackSet name (src/setup/stackset.ts MEMBER_STACK). */
export const MEMBER_STACK_NAME = "wardensec-member";
/** The recon rule's logical id in wardensec-member.yaml, made only where ReconEnabled is yes (Condition ReconOn). */
export const RECON_RESOURCE = "TrailRecon";
const HUB_RECON_RESOURCE = "HubTrailRecon";
/** The forwarder's first rule in wardensec-member.yaml, made wherever that stack is deployed. */
export const FORWARDER_RESOURCE = "TrailForwarder";

/** Whether a stack holds a live resource; undefined when there is no such stack. */
async function stackHolds(
  client: ReturnType<typeof cloudFormationClient>,
  stack: string,
  resource: string,
): Promise<boolean | undefined> {
  const read = await readStackResource(client, stack, resource);
  if (read.stack === "absent") return undefined;
  return read.resource !== null && !read.resource.resourceStatus.startsWith("DELETE");
}

/** The member stack's resource in the client's account and region; StackSets give it a generated name. */
async function memberStackHolds(
  client: ReturnType<typeof cloudFormationClient>,
  resource: string,
  stackSets: boolean,
): Promise<boolean | null> {
  const plain = await stackHolds(client, MEMBER_STACK_NAME, resource);
  if (plain !== undefined) return plain;
  if (!stackSets) return false;
  // Use the footprint reader's exact member-name mapping.
  const stacks = await collectPages((token) => scanReadPass("lane_checks", () => client.listStacks(token)), {
    maxPages: 10,
    maxItems: 1000,
  });
  const instances = stacks.filter(
    (stack) => templateOfStack(stack.stackName) === "member" && !stack.stackStatus.startsWith("DELETE"),
  );
  if (instances.length > 1) return null;
  const instance = instances[0];
  return instance === undefined ? false : ((await stackHolds(client, instance.stackId, resource)) ?? null);
}

/** Whether a member account's own stack makes the forwarder in a region; null when that could not be read. */
export function awsliteForwarderStack(
  credentials: (account: string) => Promise<Credentials | null>,
  options?: Pick<ServiceOptions, "transport" | "now">,
): (account: AccountId, region: Region) => Promise<boolean | null> {
  return async (account, region) => {
    try {
      const c = await credentials(account);
      if (c === null) return null;
      const client = cloudFormationClient({ region, credentials: () => c, ...options });
      return await memberStackHolds(client, FORWARDER_RESOURCE, true);
    } catch {
      return null;
    }
  };
}

/**
 * CloudFormation readback of the selected rule. The two hub stacks own same-account routes. Member stacks belong to
 * other accounts. A missing stack or conditional resource provides no evidence of selection.
 */
export function awsliteRecon(
  credentials: (account: string) => Promise<Credentials | null>,
  options?: Pick<ServiceOptions, "transport" | "now">,
  hub?: { account: string; region: string },
): (account: AccountId, region: Region) => Promise<boolean | null> {
  return async (account, region) => {
    if (hub?.account === account && region !== hub.region && region !== GLOBAL_REGION) return false;
    const c = await credentials(account);
    if (c === null) return null;
    try {
      const client = cloudFormationClient({ region, credentials: () => c, ...options });
      if (hub?.account === account) {
        return region === hub.region
          ? ((await stackHolds(client, "wardensec-hub", HUB_RECON_RESOURCE)) ?? null)
          : ((await stackHolds(client, "wardensec-hub-global", "HubTrailGlobalRecon")) ?? false);
      }
      return await memberStackHolds(client, RECON_RESOURCE, hub !== undefined);
    } catch {
      return null;
    }
  };
}

/**
 * The deployed sources: the hub's state bucket for the lane's objects, the hub's CloudWatch for the queue ages, and
 * each member's own session for its forwarders and its trail.
 */
export function awsliteLaneChecks(
  ctx: StepContext,
  hub: { account: AccountId; region: Region },
): LaneCheckSources | null {
  const hubScope = ctx.broker.scope(hub.account, hub.region);
  if (hubScope === null) return null;
  const state = runStateStore(ctx, ctx.clients.client("s3", hubScope));
  const lane = laneReader(state);
  const credentials = awsliteCredentialsFor({
    broker: ctx.broker,
    clients: ctx.clients,
    hub_account: hub.account,
    home_region: hub.region,
  });
  return {
    ports: {
      lane,
      events: async (account, region) => {
        const c = await credentials(account);
        return c === null ? null : eventsClient({ region, credentials: () => c });
      },
      trail: async (account, region) => {
        const c = await credentials(account);
        return c === null ? null : cloudTrailClient({ region, credentials: () => c });
      },
      recon: awsliteRecon(credentials, undefined, hub),
      forwarderStack: awsliteForwarderStack(credentials),
    },
    health: async (firstCycle) => {
      const c = await credentials(hub.account);
      if (c === null) throw new Error("no hub credentials");
      return await readLaneHealth(
        { cloudwatch: cloudWatchClient({ region: hub.region, credentials: () => c }), lane },
        ctx.run.clock.now(),
        firstCycle,
      );
    },
  };
}
