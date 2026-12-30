// The lane cannot be silenced quietly (principle 6).

import { type Json, parseStrict } from "../authority/kernel/strictjson.js";
import { INTEGRITY_RULE_NAMES, INTEGRITY_TRAIL_NAMES, NOISE_NAMES } from "../lane/noise.js";
import type { LaneReceipt } from "../lane/receipt.js";
import type { AccountId, RegionOrGlobal } from "../model/index.js";
import { LANE_TRAIL_TYPES, laneRouteId, MANAGEMENT_ONLY, RECON_PATTERN } from "../model/lane-forward.js";
import type { SelfSignal } from "../rules/types.js";
import type { SelfCheckReceipt } from "./receipt.js";

export const LANE_STALL_S = 15 * 60;
export const LANE_FLOOD_EVENTS = 20_000;

const ACCOUNT = /^\d{12}$/;
const REGION = /^[a-z]{2}(-[a-z]+)+-\d{1,2}$/;

function receipt(
  code: SelfCheckReceipt["code"],
  status: SelfCheckReceipt["status"],
  sentence: string | null,
): SelfCheckReceipt {
  return { code, status, sentence: status === "complete" ? null : sentence };
}

// ---- LANE_GAP ----

export interface LookedUpRef {
  readonly account: string;
  readonly region: string;
  readonly eventId: string;
  /** Epoch ms of the event's own time. */
  readonly at: number;
}

export interface GapScope {
  readonly account: string;
  readonly region: string;
  /** The write sample was read for this account and region. */
  readonly sampleRead: boolean;
  /** The integrity verbs were read whole (every page) for this account and region. */
  readonly integrityComplete: boolean;
}

export interface GapInput {
  /** Events newer than this (epoch ms) are not yet owed to the lane: the window end minus the delivery bound. */
  readonly horizon: number;
  readonly scopes: readonly GapScope[];
  readonly sample: readonly LookedUpRef[];
  readonly integrity: readonly LookedUpRef[];
  /** `<account>:<source region>:<eventId>` of every event the lane persisted over the window (the trail-stream lane read). */
  readonly laneIds: ReadonlySet<string>;
  /** The lane objects were read whole over the window. */
  readonly laneComplete: boolean;
  /**
   * Account-regions that hold no forwarder by design, so nothing there is owed to the lane: the hub account's regions
   * other than its own. The receipt names them as not watched live instead.
   */
  readonly notLive?: readonly { readonly account: string; readonly region: string }[];
  /** The reader's first cycle (epoch ms), when inside the window: nothing before it is owed, and the receipt says so. */
  readonly watchedFrom?: number;
}

export interface GapResult {
  readonly signals: SelfSignal[];
  readonly receipts: SelfCheckReceipt[];
}

export function laneGaps(i: GapInput): GapResult {
  const notLive = new Set((i.notLive ?? []).map((s) => `${s.account}|${s.region}`));
  const missing = new Map<string, { sample: number; integrity: number }>();
  const before = new Set<string>();
  const owed = (refs: readonly LookedUpRef[], kind: "sample" | "integrity") => {
    for (const r of refs) {
      if (!ACCOUNT.test(r.account) || !REGION.test(r.region) || !(r.at <= i.horizon)) continue;
      if (notLive.has(`${r.account}|${r.region}`)) continue;
      const route = laneRouteId(r.account, r.region, r.eventId);
      if (i.watchedFrom !== undefined && !(r.at >= i.watchedFrom)) {
        before.add(route);
        continue;
      }
      if (i.laneIds.has(route)) continue;
      const k = `${r.account}|${r.region}`;
      const m = missing.get(k) ?? { sample: 0, integrity: 0 };
      m[kind] += 1;
      missing.set(k, m);
    }
  };
  // A lane read that was not whole cannot say an event is absent from it: no gap is claimed on it.
  if (i.laneComplete) {
    owed(i.sample, "sample");
    owed(i.integrity, "integrity");
  }
  const signals: SelfSignal[] = [];
  for (const [k, m] of [...missing].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
    const [account, region] = k.split("|") as [string, string];
    signals.push({
      code: "LANE_GAP",
      account: account as AccountId,
      region: region as RegionOrGlobal,
      subject: m.integrity > 0 ? "integrity_events_missing" : "write_events_missing",
      facts: { sample_missing: m.sample, integrity_missing: m.integrity },
    });
  }
  const unread = i.scopes.filter(
    (s) => !notLive.has(`${s.account}|${s.region}`) && (!s.sampleRead || !s.integrityComplete),
  ).length;
  const status =
    !i.laneComplete || unread > 0 || notLive.size > 0 || i.watchedFrom !== undefined ? "partial" : "complete";
  const sentences = [
    i.watchedFrom === undefined ? null : beforeWatchSentence(i.watchedFrom, before.size),
    !i.laneComplete
      ? "The live-event reader's event objects for the hour could not all be read, so no event is claimed missing from them."
      : unread > 0
        ? `${unread} account-region${unread === 1 ? "" : "s"} could not be sampled from Event history whole this hour.`
        : null,
    notLiveSentence(i.notLive ?? []),
  ].filter((x): x is string => x !== null);
  return { signals, receipts: [receipt("LANE_GAP", status, sentences.join(" "))] };
}

/** The receipt's words for the span before live watching began, which the reader is not owed. */
export function beforeWatchSentence(watchedFrom: number, events: number): string {
  const at = new Date(watchedFrom).toISOString();
  const what =
    events === 0
      ? "anything recorded in Event history before then is"
      : `of the events Warden checked in Event history, the ${events} from before then ${events === 1 ? "is" : "are"}`;
  return `Live watching began at ${at.slice(11, 16)} UTC on ${at.slice(0, 10)}: ${what} not counted as missing, because the live-event reader was not yet running.`;
}

/** Health's words for the regions with no forwarder: not watched live, read only by the hourly sweep. */
export function notLiveSentence(scopes: readonly { readonly region: string }[]): string | null {
  if (scopes.length === 0) return null;
  const regions = [...new Set(scopes.map((s) => s.region))].sort();
  const many = regions.length !== 1;
  return `Live write delivery is unproven in the hub account’s ${many ? `${regions.length} other regions` : "other region"} (${regions.join(", ")}). The hourly sweep reads Event history there.`;
}

// ---- LANE_STALLED ----

export interface StallInput {
  readonly hub_account: AccountId;
  readonly home_region: RegionOrGlobal;
  readonly now: number;
  /** ApproximateAgeOfOldestMessage per lane queue, seconds; null when the metric was not read. */
  readonly oldestAgeS: { readonly lane: number | null; readonly priority: number | null };
  /** When the newest lane receipt's cycle ended (epoch ms); null when there is none. */
  readonly lastReceiptEnded: number | null;
  /** The first scan or cadence mark, only when there is no prior run. */
  readonly firstCheckStarted?: number | undefined;
  readonly starting?: boolean | undefined;
}

export function laneStalled(i: StallInput): GapResult {
  const where = { account: i.hub_account, region: i.home_region };
  const old = (s: number | null) => s !== null && Number.isFinite(s) && s > LANE_STALL_S;
  const signals: SelfSignal[] = [];
  const receiptAge = i.lastReceiptEnded === null ? null : Math.floor((i.now - i.lastReceiptEnded) / 1000);
  const quiet = receiptAge === null || receiptAge > LANE_STALL_S;
  const awaitingFirst =
    receiptAge === null &&
    i.firstCheckStarted !== undefined &&
    i.firstCheckStarted <= i.now &&
    i.now - i.firstCheckStarted < LANE_STALL_S * 1000;
  if (awaitingFirst || (!quiet && i.starting)) {
    return {
      signals,
      receipts: [
        receipt("LANE_STALLED", "partial", "The live-event reader is starting. Waiting for its first settled cycle."),
      ],
    };
  }
  if (old(i.oldestAgeS.lane) || old(i.oldestAgeS.priority) || quiet) {
    signals.push({
      code: "LANE_STALLED",
      ...where,
      subject: quiet ? "no_recent_receipt" : "queue_backlog",
      facts: {
        lane_oldest_age_s: i.oldestAgeS.lane ?? -1,
        priority_oldest_age_s: i.oldestAgeS.priority ?? -1,
        receipt_age_s: receiptAge ?? -1,
        stall_after_s: LANE_STALL_S,
      },
    });
  }
  const unread = i.oldestAgeS.lane === null || i.oldestAgeS.priority === null;
  return {
    signals,
    receipts: [
      receipt(
        "LANE_STALLED",
        unread ? "partial" : "complete",
        "The age of the oldest message on a live-event queue could not be read this run.",
      ),
    ],
  };
}

// ---- LANE_FLOODED ----

export interface FloodInput {
  readonly hub_account: AccountId;
  readonly home_region: RegionOrGlobal;
  readonly receipts: readonly LaneReceipt[];
}

export function laneFlooded(i: FloodInput): GapResult {
  const signals: SelfSignal[] = [];
  for (const r of i.receipts) {
    if (!(r.received > LANE_FLOOD_EVENTS)) continue;
    const tamper = (r.hits_by_rule["LR-01"] ?? 0) + (r.hits_by_rule["LR-02"] ?? 0);
    signals.push({
      code: "LANE_FLOODED",
      account: i.hub_account,
      region: i.home_region,
      subject: tamper > 0 ? "flood_with_tamper" : "flood",
      facts: { received: r.received, tamper_hits: tamper, flood_after: LANE_FLOOD_EVENTS },
    });
  }
  return { signals, receipts: [receipt("LANE_FLOODED", "complete", null)] };
}

// ---- FORWARDER_TAMPERED ----

export interface ForwarderParams {
  readonly partition: string;
  readonly account: string;
  readonly region?: string;
  readonly hubRegion: string;
  readonly hubAccount: string;
  readonly recon: boolean;
  readonly hubRecon?: boolean;
}

export interface RuleTarget {
  readonly id: string;
  readonly arn: string;
  readonly roleArn: string | null;
  readonly transformsInput?: boolean;
}

export interface ForwarderRule {
  readonly name: string;
  /** Canonical JSON (keys sorted, no whitespace). */
  readonly eventPattern: string;
  readonly state: string;
  readonly targets: readonly RuleTarget[];
}

const DETAIL_TYPES = Object.values(LANE_TRAIL_TYPES);

export const TRAIL_BUS = "wardensec-trail";
export const RECON_FORWARD_RULE = "wardensec-trail-recon";
export const HUB_RECON_FORWARD_RULE = "wardensec-trail-hub-recon";
export const HUB_GLOBAL_RECON_FORWARD_RULE = "wardensec-trail-hub-global-recon";

export function expectedHubGlobalRecon(
  p: Omit<ForwarderParams, "account" | "recon">,
  sourceRegion: string,
): ForwarderRule {
  return {
    name: HUB_GLOBAL_RECON_FORWARD_RULE,
    eventPattern: canonical({ ...RECON_PATTERN, account: [p.hubAccount], region: [sourceRegion] }),
    state: READ_MANAGEMENT_STATE,
    targets: [
      {
        id: "hub",
        arn: `arn:${p.partition}:events:${p.hubRegion}:${p.hubAccount}:event-bus/wardensec-trail`,
        roleArn: `arn:${p.partition}:iam::${p.hubAccount}:role/Wardensec-Trail-Forward`,
      },
    ],
  };
}
const READ_MANAGEMENT_STATE = "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS";
const RECON_RULE_PATTERN = canonical(RECON_PATTERN);

export function expectedReconDestination(
  p: Pick<ForwarderParams, "partition" | "hubAccount" | "hubRegion">,
  hubSelected = true,
): ForwarderRule {
  return {
    name: "wardensec-lane-recon-in",
    eventPattern: hubSelected
      ? RECON_RULE_PATTERN
      : canonical({
          ...RECON_PATTERN,
          account: [{ "anything-but": p.hubAccount }],
        }),
    state: READ_MANAGEMENT_STATE,
    targets: [
      { id: "lane", arn: `arn:${p.partition}:sqs:${p.hubRegion}:${p.hubAccount}:wardensec-lane`, roleArn: null },
    ],
  };
}

/** The rules wardensec-member.yaml renders in one account and region (src/lane/noise.test.ts ties the two). */
export function expectedForwarders(p: ForwarderParams): ForwarderRule[] {
  const target: RuleTarget = {
    id: "hub",
    arn: `arn:${p.partition}:events:${p.hubRegion}:${p.hubAccount}:event-bus/wardensec-trail`,
    roleArn: `arn:${p.partition}:iam::${p.account}:role/Wardensec-Trail-Forward`,
  };
  const rules: ForwarderRule[] = [
    {
      name: "wardensec-trail",
      eventPattern: canonical({
        source: [{ prefix: "aws." }],
        "detail-type": DETAIL_TYPES,
        detail: { readOnly: [false, { exists: false }], eventName: [{ "anything-but": [...NOISE_NAMES] }] },
      }),
      state: "ENABLED",
      targets: [target],
    },
    // image pushes and deletes, which the scanner's ECR inventory and rescan decisions read.
    {
      name: "wardensec-trail-ecr",
      eventPattern: canonical({
        source: ["aws.ecr"],
        "detail-type": ["ECR Image Action"],
        detail: { "action-type": ["PUSH", "DELETE"], result: ["SUCCESS"] },
      }),
      state: "ENABLED",
      targets: [target],
    },
    {
      name: "wardensec-trail-integrity",
      eventPattern: canonical({
        source: [{ prefix: "aws." }],
        "detail-type": ["AWS API Call via CloudTrail"],
        $or: [
          {
            detail: {
              eventSource: ["events.amazonaws.com"],
              eventName: INTEGRITY_RULE_NAMES.filter((n) => !/Targets$/.test(n)),
              requestParameters: { name: [{ prefix: "wardensec-" }] },
            },
          },
          {
            detail: {
              eventSource: ["events.amazonaws.com"],
              eventName: INTEGRITY_RULE_NAMES.filter((n) => /Targets$/.test(n)),
              requestParameters: { rule: [{ prefix: "wardensec-" }] },
            },
          },
          { detail: { eventSource: ["cloudtrail.amazonaws.com"], eventName: [...INTEGRITY_TRAIL_NAMES] } },
        ],
      }),
      state: "ENABLED",
      targets: [target],
    },
  ];
  for (const name of [p.recon ? RECON_FORWARD_RULE : null, p.hubRecon ? HUB_RECON_FORWARD_RULE : null]) {
    if (name === null) continue;
    rules.push({
      name,
      eventPattern: RECON_RULE_PATTERN,
      state: READ_MANAGEMENT_STATE,
      targets: [target],
    });
  }
  // The hub account only: every assumption of its StackSets administration role, a read-only event.
  if (p.account === p.hubAccount) {
    rules.push({
      name: "wardensec-trail-stackset-admin",
      eventPattern: canonical({
        source: ["aws.sts"],
        "detail-type": ["AWS API Call via CloudTrail"],
        detail: {
          eventSource: ["sts.amazonaws.com"],
          eventName: ["AssumeRole"],
          requestParameters: { roleArn: [{ suffix: "role/AWSCloudFormationStackSetAdministrationRole" }] },
        },
      }),
      state: "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS",
      targets: [target],
    });
  }
  // The hub's default bus sends decoy reads straight to the lane queue, without a forwarding role.
  if (p.account === p.hubAccount && p.region === p.hubRegion) {
    rules.push({
      name: "wardensec-trail-decoys-in",
      eventPattern: canonical({
        account: [p.hubAccount],
        "detail-type": ["AWS API Call via CloudTrail"],
        detail: { eventCategory: ["Management"] },
        $or: [
          {
            source: ["aws.secretsmanager"],
            detail: {
              eventSource: ["secretsmanager.amazonaws.com"],
              eventName: ["GetSecretValue", "BatchGetSecretValue"],
            },
          },
          {
            source: ["aws.ssm"],
            detail: {
              eventSource: ["ssm.amazonaws.com"],
              eventName: ["GetParameter", "GetParameters", "GetParametersByPath"],
            },
          },
          { source: ["aws.sts"], detail: { eventSource: ["sts.amazonaws.com"], eventName: ["AssumeRole"] } },
          {
            source: ["aws.sts"],
            detail: {
              eventSource: ["sts.amazonaws.com"],
              eventName: ["GetCallerIdentity"],
              userIdentity: { type: ["IAMUser"] },
            },
          },
        ],
      }),
      state: READ_MANAGEMENT_STATE,
      targets: [
        { id: "lane", arn: `arn:${p.partition}:sqs:${p.hubRegion}:${p.hubAccount}:wardensec-lane`, roleArn: null },
      ],
    });
  }
  return rules;
}

/** Canonical JSON: object keys sorted, arrays in order, no whitespace. */
export function canonical(v: unknown): string {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  const o = v as Record<string, unknown>;
  return `{${Object.keys(o)
    .sort()
    .map((k) => `${JSON.stringify(k)}:${canonical(o[k])}`)
    .join(",")}}`;
}

/** A rule as DescribeRule and ListTargetsByRule answered; the pattern exactly as AWS returned it. */
export interface LiveRule {
  readonly eventPattern: string | null;
  readonly state: string | null;
  readonly targets: readonly RuleTarget[];
}

export interface ForwarderRead {
  readonly account: string;
  readonly region: string;
  /** Each rule name read; null when it does not exist. Absent from the map: not read. */
  readonly rules: ReadonlyMap<string, LiveRule | null>;
  /** Warden's rules the read listed (names beginning `wardensec-trail`), to find one that should not be there. */
  readonly listed: readonly string[] | null;
}

export const DRIFT_KINDS = Object.freeze(["missing", "pattern", "state", "target", "role", "unexpected"] as const);
export type DriftKind = (typeof DRIFT_KINDS)[number];

function livePattern(raw: string | null): string | null {
  if (raw === null || raw.length > 65_536) return null;
  const r = parseStrict(raw);
  return r.ok ? canonical(r.value as Json) : null;
}

/**
 * The write forwarder as a later release renders it, with data events left out at the source. Accounts update one by
 * one and an update can be rolled back, so both forms are Warden's own; the hub bus drops the same events either way.
 */
function withoutDataEvents(want: ForwarderRule): string | null {
  if (want.name !== TRAIL_BUS) return null;
  const pattern = JSON.parse(want.eventPattern) as { readonly detail: object };
  return canonical({ ...pattern, detail: { ...pattern.detail, eventCategory: MANAGEMENT_ONLY } });
}

/** The whole rule compared: a difference in pattern, state, target or role is tampering, whatever it changed. */
export function driftOf(want: ForwarderRule, live: LiveRule | null): DriftKind[] {
  if (live === null) return ["missing"];
  const out: DriftKind[] = [];
  const pattern = livePattern(live.eventPattern);
  if (pattern !== want.eventPattern && (pattern === null || pattern !== withoutDataEvents(want))) out.push("pattern");
  if (live.state !== want.state) out.push("state");
  const t = live.targets;
  if (
    t.length !== want.targets.length ||
    t.some((x, n) => x.transformsInput === true || x.id !== want.targets[n]?.id || x.arn !== want.targets[n]?.arn)
  ) {
    out.push("target");
  }
  if (t.length === want.targets.length && t.some((x, n) => x.roleArn !== want.targets[n]?.roleArn)) out.push("role");
  return out;
}

export interface ForwarderInput {
  readonly partition: string;
  readonly hubRegion: string;
  readonly hubAccount: string;
  readonly recon: boolean;
  readonly hubRecon?: boolean;
  readonly reads: readonly ForwarderRead[];
}

export function forwarderTampered(i: ForwarderInput): GapResult {
  const signals: SelfSignal[] = [];
  let unread = 0;
  for (const r of i.reads) {
    if (!ACCOUNT.test(r.account) || !REGION.test(r.region)) continue;
    const want = expectedForwarders({
      partition: i.partition,
      account: r.account,
      region: r.region,
      hubRegion: i.hubRegion,
      hubAccount: i.hubAccount,
      recon: i.recon,
      hubRecon: i.hubRecon === true,
    });
    const kinds = new Set<DriftKind>();
    const rules: string[] = [];
    for (const w of want) {
      if (!r.rules.has(w.name)) {
        unread += 1;
        continue;
      }
      const d = driftOf(w, r.rules.get(w.name) ?? null);
      if (d.length > 0) rules.push(w.name);
      for (const k of d) kinds.add(k);
    }
    const expected = new Set(want.map((w) => w.name));
    if (r.listed === null) unread += 1;
    else if (r.listed.some((n) => /^wardensec-trail/.test(n) && !expected.has(n))) kinds.add("unexpected");
    if (kinds.size === 0) continue;
    const ordered = DRIFT_KINDS.filter((k) => kinds.has(k));
    signals.push({
      code: "FORWARDER_TAMPERED",
      account: r.account as AccountId,
      region: r.region as RegionOrGlobal,
      subject: ordered[0] as DriftKind,
      facts: Object.fromEntries([
        ...DRIFT_KINDS.map((k) => [`drift_${k}`, kinds.has(k)] as const),
        ["rules_drifted", rules.length] as const,
      ]),
    });
  }
  return {
    signals,
    receipts: [
      receipt(
        "FORWARDER_TAMPERED",
        unread > 0 ? "partial" : "complete",
        `${unread} forwarder read${unread === 1 ? "" : "s"} could not be made this run, so those rules are not vouched for.`,
      ),
    ],
  };
}
