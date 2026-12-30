import { setTimeout as delay } from "node:timers/promises";
import {
  type CloudWatchClient,
  DescribeAlarmHistoryCommand,
  DescribeAlarmsCommand,
  GetMetricDataCommand,
} from "@aws-sdk/client-cloudwatch";
import { ListSubscriptionsByTopicCommand, type SNSClient } from "@aws-sdk/client-sns";
import { z } from "zod";
import { parseUnknown } from "../json/parse.js";
import { sha256Hex } from "../model/primitives.js";
import {
  type AlarmReading,
  type AlertPublish,
  alertWindow,
  MAX_ALERT_ROWS,
  noticeAlarms,
  sampleAlerts,
} from "../notify/alert-publishes.js";
import { gateMail } from "../notify/deliver.js";
import { ALARM_SUMMARY_MAIL } from "../notify/words.js";
import { pagerPublishCommand } from "./pager-publish.js";
import { scanReadPass } from "./scan-read.js";
import { installAlarmPath } from "./self.js";

const globalRules = new Set(
  [
    "iam-roles",
    "iam-service-roles",
    "deploy-attachments",
    "forwarders",
    "iam-policies",
    "iam-boundaries",
    "deploy-fuse",
    "installer-notice-global",
    "edge-zones",
    "edge-domains",
  ].map((s) => `wardensec-watch-${s}`),
);
const trailRules = new Set([
  "wardensec-watch-stacksets",
  "wardensec-watch-stackset-admin-role",
  "wardensec-watch-stack-calls",
]);

export function pagerWatchers(bucket: string, home: string) {
  return installAlarmPath({ state_bucket: bucket })
    .rules.filter((name) => /^(wardensec-watch-|wardensec-edge-w\d)/.test(name) && name !== "wardensec-watch-defend")
    .map((name) => ({ name, region: globalRules.has(name) ? "us-east-1" : home, trail: trailRules.has(name) }));
}

type Cloud = Pick<CloudWatchClient, "send">;
type Input = Pick<Parameters<typeof sampleAlerts>[0], "store" | "gate" | "now"> & {
  bucket: string;
  hosting?: "eks" | "ecs" | undefined;
  region: string;
  egressRegions?: readonly string[] | undefined;
  pause?: (signal: AbortSignal) => Promise<void>;
  topic: string;
  signal: AbortSignal;
  cloud: (region: string) => Cloud;
  sns: () => Pick<SNSClient, "send">;
};

function nextToken(seen: Set<string>, token?: string) {
  if (token === undefined) return undefined;
  if (!token || seen.has(token) || seen.size >= 19) throw new Error("ALERT_PAGES_INCOMPLETE");
  seen.add(token);
  return token;
}

async function subscriptions(d: Input) {
  const seen = new Set<string>();
  let token: string | undefined;
  let pending = 0;
  let confirmed = 0;
  do {
    const page = await scanReadPass("tick_runtime", () =>
      d.sns().send(
        new ListSubscriptionsByTopicCommand({
          TopicArn: d.topic,
          NextToken: token,
        }),
        { abortSignal: d.signal },
      ),
    );
    if (!page.Subscriptions) throw new Error("NOTICE_SUBSCRIPTIONS_UNREAD");
    for (const s of page.Subscriptions) {
      if (s.TopicArn !== d.topic || !s.Protocol) throw new Error("NOTICE_SUBSCRIPTION_UNREAD");
      if (s.Protocol !== "email" && s.Protocol !== "email-json") continue;
      if (s.SubscriptionArn === "Deleted") continue;
      if (s.SubscriptionArn === "PendingConfirmation") pending++;
      else if (
        s.SubscriptionArn?.startsWith(`${d.topic}:`) &&
        /^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(s.SubscriptionArn.slice(d.topic.length + 1))
      )
        confirmed++;
      else throw new Error("NOTICE_SUBSCRIPTION_UNREAD");
    }
    token = nextToken(seen, page.NextToken);
  } while (token);
  return { pending, confirmed };
}

async function current(d: Input): Promise<AlarmReading[]> {
  const alarms: AlarmReading[] = [];
  const seen = new Set<string>();
  let token: string | undefined;
  do {
    const page = await scanReadPass("tick_runtime", () =>
      d
        .cloud(d.region)
        .send(new DescribeAlarmsCommand({ AlarmNames: noticeAlarms, NextToken: token }), { abortSignal: d.signal }),
    );
    if (!page.MetricAlarms) throw new Error("NOTICE_ALARMS_UNREAD");
    for (const a of page.MetricAlarms) {
      if (
        !a.AlarmName ||
        !a.StateValue ||
        !a.ActionsEnabled ||
        !a.AlarmActions?.includes(d.topic) ||
        !a.OKActions?.includes(d.topic)
      )
        throw new Error("NOTICE_ALARM_ROUTE_UNREAD");
      alarms.push({ name: a.AlarmName, state: a.StateValue });
    }
    token = nextToken(seen, page.NextToken);
  } while (token);
  return alarms;
}

const Action = z.object({
  actionState: z.string(),
  notificationResource: z.string(),
  publishedMessage: z.string().optional(),
});
const Message = z.object({ AlarmName: z.string(), NewStateValue: z.enum(["ALARM", "OK", "INSUFFICIENT_DATA"]) });

// An action is recorded moments after the state change that caused it.
const ACTION_LAG_MS = 5 * 60_000;

// The alarms whose history can hold an action since `start`. An alarm is left out only when CloudWatch returns it as OK
// with its last state update before the window. A failed answer, one that does not name every alarm, or one that gives
// an alarm two states shows nothing to be quiet, so every history is read.
async function alarmsToRead(d: Input, start: Date): Promise<readonly string[]> {
  // The hub creates cluster audit alarms only on EKS and resolver alarms only on ECS.
  // Without a proven hosting, keep the full set and fall back on any missing answer.
  const names = installAlarmPath({ state_bucket: d.bucket }).alarms.filter((name) => {
    if (d.hosting === "eks") return name !== "wardensec-dns-nxdomain" && name !== "wardensec-dns-long-qname";
    if (d.hosting === "ecs")
      return ![
        "wardensec-admission-changed",
        "wardensec-namespace-deleted",
        "wardensec-namespace-entered",
        "wardensec-audit-silent",
      ].includes(name);
    return true;
  });
  const states = new Map<string, { quiet: boolean; reading: string }>();
  const seen = new Set<string>();
  // A slow answer must leave time to read every alarm.
  const signal = AbortSignal.any([d.signal, AbortSignal.timeout(1500)]);
  let token: string | undefined;
  try {
    do {
      const page = await scanReadPass("tick_runtime", () =>
        d
          .cloud(d.region)
          .send(new DescribeAlarmsCommand({ AlarmNames: [...names], MaxRecords: 100, NextToken: token }), {
            abortSignal: signal,
          }),
      );
      if (!page.MetricAlarms) return names;
      for (const a of page.MetricAlarms) {
        if (!a.AlarmName) return names;
        const updated = a.StateUpdatedTimestamp?.getTime();
        const moved = a.StateTransitionedTimestamp?.getTime();
        const reading = JSON.stringify([a.StateValue, updated, moved]);
        if ((states.get(a.AlarmName)?.reading ?? reading) !== reading) return names;
        const quiet =
          a.StateValue === "OK" &&
          updated !== undefined &&
          Math.max(updated, moved ?? 0) < start.getTime() - ACTION_LAG_MS;
        states.set(a.AlarmName, { quiet, reading });
      }
      token = nextToken(seen, page.NextToken);
    } while (token);
  } catch {
    return names;
  }
  if (!names.every((name) => states.has(name))) return names;
  return names.filter((name) => !states.get(name)?.quiet);
}

// CloudWatch records a separate action for each target. A state change is not an acknowledgement.
async function alarmActions(d: Input, start: Date, alarms: readonly string[]) {
  // Pace starts across workers and continuation pages. Never page through unrelated account activity.
  let slot = Promise.resolve();
  const pace = () => {
    const turn = slot;
    slot = turn
      .then(() => (d.pause ? d.pause(d.signal) : delay(60, undefined, { signal: d.signal })))
      .catch(() => undefined);
    return turn;
  };
  const next = alarms.values();
  let failed = false;
  const work = async () => {
    const rows: AlertPublish[] = [];
    for (const name of next) {
      if (failed) break;
      try {
        rows.push(...(await alarmPages(d, start, name, pace)));
      } catch {
        failed = true;
      }
    }
    return rows;
  };
  const batches = await Promise.all(Array.from({ length: 4 }, work));
  if (failed) throw new Error("ALARM_HISTORY_UNREAD");
  return batches.flat();
}

async function alarmPages(d: Input, start: Date, alarmName: string, pace: () => Promise<void>) {
  const pager = d.topic.replace(/-notice$/, "-pager");
  const rows: AlertPublish[] = [];
  const seen = new Set<string>();
  let token: string | undefined;
  do {
    await pace();
    d.signal.throwIfAborted();
    const page = await scanReadPass("tick_runtime", () =>
      d.cloud(d.region).send(
        new DescribeAlarmHistoryCommand({
          AlarmName: alarmName,
          HistoryItemType: "Action",
          StartDate: start,
          EndDate: new Date(d.now),
          MaxRecords: 100,
          NextToken: token,
        }),
        { abortSignal: d.signal },
      ),
    );
    if (!page.AlarmHistoryItems) throw new Error("ALARM_HISTORY_UNREAD");
    for (const item of page.AlarmHistoryItems) {
      const name = item.AlarmName;
      if (!name) throw new Error("ALARM_NAME_UNREAD");
      if (name !== alarmName) throw new Error("ALARM_NAME_MISMATCH");
      const action = Action.parse(parseUnknown(item.HistoryData ?? ""));
      if (![d.topic, pager].includes(action.notificationResource) || action.actionState === "Failed") continue;
      if (action.actionState !== "Succeeded") throw new Error("ALARM_ACTION_UNREAD");
      const envelope = parseUnknown(action.publishedMessage ?? "");
      const wrapped = z.object({ default: z.string() }).safeParse(envelope);
      const message = Message.parse(wrapped.success ? parseUnknown(wrapped.data.default) : envelope);
      if (message.AlarmName !== name || !item.Timestamp || item.Timestamp.getTime() > d.now)
        throw new Error("ALARM_RECEIPT_INVALID");
      const at = item.Timestamp.toISOString();
      const route = action.notificationResource === pager ? "pager" : "notice";
      rows.push({
        id: sha256Hex([route, name, at, message.NewStateValue].join("/")),
        at,
        route,
        watcher: name,
        alarmState: message.NewStateValue,
      });
    }
    token = nextToken(seen, page.NextToken);
  } while (token);
  return rows;
}

// Each watcher has one SNS target. The success metric supplies a count per minute, not SNS ids or inbox receipts.
// Give each success a stable ordinal within that minute so overlapping reads never add the same count twice.
async function watcherActions(d: Input, region: string, start: Date) {
  const rules = pagerWatchers(d.bucket, d.region).filter((r) => r.region === region);
  const queries = rules.map(({ name, trail }, i) => ({
    Id: `w${i}`,
    MetricStat: {
      Metric: {
        Namespace: "AWS/Events",
        MetricName: "SuccessfulInvocationAttempts",
        Dimensions: [
          { Name: "RuleName", Value: name },
          ...(trail ? [{ Name: "EventBusName", Value: "wardensec-trail" }] : []),
        ],
      },
      Stat: "Sum",
      Period: 60,
    },
  }));
  const seen = new Set<string>();
  const complete = new Set<string>();
  const minutes = new Map<string, { name: string; at: string; count: number }>();
  let token: string | undefined;
  do {
    const page = await scanReadPass("tick_runtime", () =>
      d.cloud(region).send(
        new GetMetricDataCommand({
          MetricDataQueries: queries,
          StartTime: start,
          EndTime: new Date(d.now),
          NextToken: token,
        }),
        { abortSignal: d.signal },
      ),
    );
    for (const series of page.MetricDataResults ?? []) {
      const index = Number(series.Id?.slice(1));
      const rule = rules[index];
      if (
        !rule ||
        series.Id !== `w${index}` ||
        (series.StatusCode !== "Complete" && series.StatusCode !== "PartialData") ||
        !series.Values ||
        !series.Timestamps ||
        series.Values.length !== series.Timestamps.length
      )
        throw new Error("WATCHER_SERIES_INCOMPLETE");
      if (series.StatusCode === "Complete") complete.add(series.Id);
      else complete.delete(series.Id);
      for (const [i, count] of series.Values.entries()) {
        const at = series.Timestamps[i]?.toISOString();
        if (!at || !Number.isSafeInteger(count) || count < 0) throw new Error("WATCHER_COUNT_INVALID");
        const key = rule.name + at;
        if (count > (minutes.get(key)?.count ?? 0)) minutes.set(key, { name: rule.name, at, count });
      }
    }
    token = nextToken(seen, page.NextToken);
  } while (token);
  if (complete.size !== queries.length) throw new Error("WATCHERS_INCOMPLETE");
  // Expand at most the retention limit and one overflow witness, even for a very large sum.
  const rows: AlertPublish[] = [];
  for (const { name, at, count } of [...minutes.values()].sort(
    (a, b) => b.at.localeCompare(a.at) || a.name.localeCompare(b.name),
  )) {
    for (let n = 0; n < count; n++) {
      rows.push({ id: sha256Hex([region, name, at, n].join("/")), watcher: name, route: "pager", at });
      if (rows.length > MAX_ALERT_ROWS) return rows;
    }
  }
  return rows;
}

const alarmAction: Readonly<Record<string, string>> = {
  "wardensec-obs-block-missing": "check missing run metrics",
  "wardensec-runs-incomplete": "review incomplete scans",
  "wardensec-coverage-low": "check scan coverage",
  "wardensec-notice-new": "review new notices",
};

// A subscription confirmation is the first opportunity to send these states. Only the four fixed
// Notice alarms can contribute a line. History describes publishes, never delivery or the caller.
function confirmationDigest(d: Input, alarms: AlarmReading[], history: readonly AlertPublish[] | undefined) {
  const states = new Map(alarms.map(({ name, state }) => [name, state]));
  if (alarms.length !== noticeAlarms.length || !noticeAlarms.every((name) => states.has(name)))
    throw new Error("NOTICE_ALARMS_UNREAD");
  const active = alarms.filter((a) => a.state === "ALARM");
  const first = active[0];
  const action = first
    ? active.length === 1
      ? (alarmAction[first.name] ?? "review the alarm")
      : `review ${active.length} alarms`
    : alarms.some((a) => a.state !== "OK")
      ? "check unavailable data"
      : "all states OK";
  const latest = new Map<string, AlertPublish>();
  for (const row of history ?? []) {
    if (row.route !== "notice" || !row.alarmState || !noticeAlarms.includes(row.watcher)) continue;
    if (row.at > (latest.get(row.watcher)?.at ?? "")) latest.set(row.watcher, row);
  }
  const recent = noticeAlarms.flatMap((name) => {
    const row = latest.get(name);
    return row ? [`${name} ${row.alarmState} at ${row.at}`] : [];
  });
  const draft = gateMail(
    {
      subject: `Warden: current alarms - ${action}`,
      lines: [
        ALARM_SUMMARY_MAIL.before,
        `Notice check at ${new Date(d.now).toISOString()}`,
        ...noticeAlarms.map((name) => `${name}: ${states.get(name)}`),
        ...(history === undefined
          ? ["Recent alarm history was unavailable."]
          : recent.length
            ? ["Latest observed Notice publishes in this check", ...recent]
            : []),
        ALARM_SUMMARY_MAIL.after,
      ],
    },
    "notice",
    d.gate,
  );
  if (!draft.ok) throw new Error("NOTICE_SUMMARY_REFUSED");
  return draft.mail;
}

export async function collectAlerts(d: Input) {
  const counts = await subscriptions(d);
  const global = d.region !== "us-east-1" && (d.egressRegions === undefined || d.egressRegions.includes("us-east-1"));
  const { start, idle } = await alertWindow(
    d.store,
    d.now,
    counts,
    d.region === "us-east-1" || global ? null : "us-east-1",
  );
  // Slow metrics must not consume the confirmation send's entire deadline.
  const bounded = () => ({ ...d, signal: AbortSignal.any([d.signal, AbortSignal.timeout(6500)]) });
  const paged = bounded();
  const alarms = alarmsToRead(paged, start);
  // GetMetricData is billed per metric. An idle tick with every alarm shown quiet leaves it, and the checkpoint, to the
  // next tick, whose window covers this one. An active alarm is never quiet, whether or not it has an action to show.
  // Paging does not pass through here.
  if (idle && (await alarms).length === 0) return;
  const reads = bounded();
  const results = await Promise.allSettled([
    alarms.then((names) => alarmActions(paged, start, names)),
    watcherActions(reads, d.region, start),
    ...(global ? [watcherActions(reads, "us-east-1", start)] : []),
  ]);
  const failed = results.slice(0, 2).some((r) => r.status === "rejected");
  const globalGap = d.region !== "us-east-1" && results[2]?.status !== "fulfilled";
  const history = results[0];
  let digest: ReturnType<typeof confirmationDigest> | undefined;
  await sampleAlerts({
    ...d,
    counts,
    actions: results.flatMap((r) => (r.status === "fulfilled" ? r.value : [])),
    incomplete: failed,
    globalGap: globalGap ? "us-east-1" : null,
    current: async () => {
      const alarms = await current(d);
      // Gate the final bytes before sampleAlerts claims the one send. It also checks the full
      // alarm set and every state before the claim, even when history is unavailable.
      digest = confirmationDigest(d, alarms, history?.status === "fulfilled" ? history.value : undefined);
      return alarms;
    },
    publish: async () => {
      if (!digest) throw new Error("NOTICE_SUMMARY_UNREAD");
      const ack = await d
        .sns()
        .send(pagerPublishCommand({ TopicArn: d.topic, Subject: digest.subject, Message: digest.lines.join("\n") }), {
          abortSignal: d.signal,
        });
      if (!ack.MessageId) throw new Error("NOTICE_SUMMARY_UNVERIFIED");
      return ack.MessageId;
    },
  });
  if (failed) throw new Error("NATIVE_RECEIPTS_INCOMPLETE");
}
