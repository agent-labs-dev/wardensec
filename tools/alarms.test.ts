import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { ALARM_MAIL_PARAMS } from "../src/authority/kernel/genesis.js";
import { POLICY_KEY_TABLE } from "../src/authority/kernel/policykeys.js";
import { HUB_PARAMETERS_ADDED } from "../src/install/contract.js";
import { R6 } from "../src/install/copy.js";
import { EVENT_PATTERN_MAX_CHARS, watcherPatternChars, watcherZonesFit } from "../src/install/parameter-changes.js";
import { ledgerRecord } from "../src/model/__fixtures__/samples.js";
import { scheduleIntervalSeconds } from "../src/model/cron.js";
import { SCAN_TICK_PERIOD_MS } from "../src/model/grid.js";
import { ledgerStreamName, NOT_PUSHED, RunLedgerRecord } from "../src/model/ledger.js";
import { RunState, stateKeys } from "../src/model/manifest.js";
import { InstanceId, RunId } from "../src/model/primitives.js";
import { firstFullScanDeadline, RUN_ACTIVE_DEADLINE_MS, SCAN_START_DEADLINE_MS } from "../src/model/scan-deadline.js";
import { pageTextProblems } from "../src/obs/alert-budget.js";
import { emfLine } from "../src/obs/emf.js";
import { LOG_EVENTS } from "../src/obs/events.js";
import { ALARM_TOKENS } from "../src/obs/labels.js";
import { LINE_COMPONENTS, obsLine } from "../src/obs/line.js";
import { EMF_NAMESPACE } from "../src/obs/names.js";
import {
  asPct,
  COVERAGE_ALARM_MAX_PERIODS,
  COVERAGE_ALARM_PERIOD_S,
  coverageEvaluationPeriods,
  thresholdValue,
} from "../src/obs/thresholds.js";
import { RUN_LATE_GRACE_S } from "../src/plane/constants.js";
import { intervalCeilingSeconds } from "../src/run/schedule.js";
import { VERDICT_READ_METRIC } from "../src/run/verdict-probe.js";
import {
  DEADMAN,
  deadmanAlarmName,
  deadmanFilterPattern,
  deadmanMetricName,
  deadmanTreatMissingData,
  requiredEvaluationPeriods,
} from "../src/selfcheck/deadman.js";
import { OBSERVE_APIS } from "../src/selfcheck/observe.js";
import { canonicalJson } from "../src/state/chain.js";
import { fill, matchesLine, parseFilterPattern, publish, sumOf } from "../src/testing/cwfilter.js";
import { HUB_PARAMETERS } from "./acts/hub.js";
import { alarmTable, OBS_ALARMS, OBS_FILTERS, SAVED_QUERIES } from "./alarms.js";
import { type CfnObject, type CfnValue, extractPolicyDocuments, normalise, parseTemplate } from "./cfn.js";
import { matchesEvent } from "./event-match.js";
import { AWS_MANAGED_POLICIES } from "./lambda-grants.js";
import { classify } from "./param-class.js";
import {
  CAPS,
  INSTALL_VALUES,
  loadOrgJson,
  loadTemplate,
  ROOT,
  sizedTemplateDocs,
  TEMPLATES,
  type Template,
} from "./policy-docs.js";

// The alarm plane, across every template that declares one. Three things are asserted here and nowhere else: an alarm
// exists for each way the front door can fail silently; a page is actionable without reading a design document; and the
// org guard covers the alarm, the pager and the watchers, so the thing that would tell you cannot be switched off by an
// account admin. The dead-man's filter carries no instance dimension, which is why the install documents state one
// instance per account (/ L2).

type Obj = { [k: string]: CfnValue };

const template = (name: string): CfnObject => loadTemplate(TEMPLATES.find((t) => t.name === name) as Template);
const hub = template("hub");
const HUB_PAGER = { "Fn::Sub": "arn:${AWS::Partition}:sns:${AWS::Region}:${AWS::AccountId}:wardensec-pager" };
const edge = template("edge");
const doc = (path: string): string => readFileSync(join(ROOT, path), "utf8");

const resources = (t: CfnObject): Record<string, Obj> => t.Resources as Record<string, Obj>;
it("gives every SNS topic a Warden display name", () => {
  const topics = TEMPLATES.flatMap((t) =>
    Object.values(resources(loadTemplate(t))).filter((r) => r.Type === "AWS::SNS::Topic"),
  );
  expect(topics.length).toBeGreaterThan(0);
  for (const topic of topics) {
    expect((topic.Properties as Obj).DisplayName).toMatch(/^Warden/);
  }
});

// A name as one install renders it. There is one install per estate, so a name is a fixed string, or - for the
// survivors - a Sub over the install's id, with "abcdefgh" standing in for it.
const INSTALL_ID = "abcdefgh";
const named = (value: CfnValue | undefined): string => {
  const raw = typeof value === "string" ? value : String((value as Obj | undefined)?.["Fn::Sub"] ?? "");
  return raw.replace(/\$\{InstallId\}/g, INSTALL_ID);
};
const props = (t: CfnObject, id: string): Obj => (resources(t)[id] as Obj).Properties as Obj;
const alarmsOf = (t: CfnObject): [string, Obj][] =>
  Object.entries(resources(t)).filter(([, r]) => r.Type === "AWS::CloudWatch::Alarm");
const ALARMS: [string, string, Obj][] = [
  ...alarmsOf(hub).map(([id, r]) => ["hub", id, r.Properties as Obj] as [string, string, Obj]),
  ...alarmsOf(edge).map(([id, r]) => ["edge", id, r.Properties as Obj] as [string, string, Obj]),
];

// Render the description on the hosting the operator reads.
function description(p: Obj, hosting: "ecs" | "eks" = "eks"): string {
  const value = p.AlarmDescription;
  if (value === undefined) return "";
  const text = normalise(value, {
    refs: { ConsoleHostname: "console.example.test", SigningHostname: "sign.example.test", ClusterName: "workloads" },
    getAtts: {},
    conditions: { IsEcs: hosting === "ecs" },
  });
  if (typeof text !== "string") throw new Error("AlarmDescription did not resolve to a string");
  return text;
}

// The two Route 53 rate alarms watch query traffic, not a Warden state. Their actions sit behind DnsAlarmsPage, the
// all-clear with the page (every paging alarm says when it is over).
const RATE_ALARMS = new Set(["DnsNxdomainAlarm", "DnsLongQnameAlarm"]);
// The pager when DnsAlarmsPage is "true", and no action at all when it is "false".
const DNS_ALARM_ACTIONS = {
  "Fn::If": ["DnsAlarmsReachPager", [HUB_PAGER], { Ref: "AWS::NoValue" }],
};

// read from every alarm of every template by the one alarm table: an alarm that pages sends its
// all-clear to the same place, and its words carry a plain cause, one next act (a warden command or a full https
// address), no runbook path without its host and none of Warden's internal words.
describe("every paging alarm of every template", () => {
  const rows = alarmTable();
  const paging = rows.filter((r) => r.properties.AlarmActions !== undefined);
  const allParameters = [
    ...new Set(["hub", "edge", "gate", "defend"].flatMap((t) => Object.keys((template(t).Parameters ?? {}) as Obj))),
  ];

  it("finds the alarms in every template that has any", () => {
    expect(new Set(paging.map((r) => r.template))).toEqual(new Set(["hub", "edge", "gate", "defend"]));
    expect(paging.length).toBe(rows.length);
    expect(paging.length).toBeGreaterThanOrEqual(50);
  });

  it.each(paging.map((r) => [`${r.template}/${r.id}`, r] as const))(
    "%s sends its all-clear where it pages",
    (_at, r) => {
      expect(r.properties.OKActions).toBeDefined();
      expect(r.properties.OKActions).toEqual(r.properties.AlarmActions);
    },
  );

  it.each(paging.map((r) => [`${r.template}/${r.id}`, r] as const))(
    "%s says what happened and one next act",
    (_at, r) => {
      for (const hosting of ["eks", "ecs"] as const) {
        const text = description(r.properties as Obj, hosting);
        expect(text.length, hosting).toBeGreaterThan(80);
        expect(text.length, hosting).toBeLessThanOrEqual(1024);
        expect(pageTextProblems(text), hosting).toEqual([]);
        // An alarm must not prescribe a parameter assignment without a tested command and console form.
        expect(
          allParameters.filter((name) => new RegExp(`(?:\\b${name}\\s*=|\\bset\\s+${name}\\b)`, "i").test(text)),
          hosting,
        ).toEqual([]);
      }
    },
  );
});

// The global DNS watcher embeds every watched zone id. Setup admits a list by its rendered size
// (watcherPatternChars): that count equals the template's own rendering at the longest values for any list, so every
// admitted list fits EventBridge's limit and every list that fits is admitted.
it("counts the global DNS watcher's pattern exactly as the template renders it", () => {
  const ids = (n: number, len: number) => Array.from({ length: n }, (_, i) => `Z${String(i).padStart(len - 1, "0")}`);
  const size = (list: string[]) =>
    sizedTemplateDocs({ ...INSTALL_VALUES, EDGE_ZONE_IDS: list }).find(
      (d) => d.template === "hub-global" && d.logicalId === "EdgeZoneWatcherRule",
    )?.size;
  for (const list of [ids(1, 21), ids(41, 21), ids(40, 33), ids(43, 33), ids(44, 33), [...ids(20, 33), ...ids(20, 14)]])
    expect(size(list), `${list.length} ids`).toBe(watcherPatternChars(list));
  expect(EVENT_PATTERN_MAX_CHARS).toBe(CAPS.eventPattern);
  expect(watcherZonesFit(ids(43, 33).join(","))).toBe(true);
  expect(size(ids(43, 33))).toBeLessThanOrEqual(CAPS.eventPattern);
  expect(watcherZonesFit(ids(44, 33).join(","))).toBe(false);
  expect(size(ids(44, 33))).toBeGreaterThan(CAPS.eventPattern);
});

describe("every alarm this product creates can be acted on (K8)", () => {
  it("declares at least the hub's six and the edge's five", () => {
    expect(alarmsOf(hub).length).toBeGreaterThanOrEqual(6);
    expect(alarmsOf(edge).length).toBeGreaterThanOrEqual(5);
  });

  it("says what happened, names the first read, and points into the console", () => {
    for (const [where, id, p] of ALARMS) {
      const text = description(p);
      const at = `${where}/${id}`;
      expect(text.length, at).toBeGreaterThan(80);
      expect(text, at).not.toMatch(/DESIGN\.md/);
      expect(text, at).toContain("First read:");
      expect(text, at).not.toMatch(/runbooks\/[\w.-]+\.md/);
      // A runbook is named by its id ("Runbook: R-14", "runbook SELF-revoke") or by its full console address.
      const runbooks = [...text.matchAll(/(?:\/runbooks\/|\b[Rr]unbook:? (?!https:))([A-Za-z0-9-]+)/g)];
      expect(runbooks.length, `${at} names a runbook`).toBeGreaterThan(0);
      for (const [, id] of runbooks) {
        expect(existsSync(join(ROOT, "runbooks", id === "index" ? "README.md" : `${id}.md`)), at).toBe(true);
      }
    }
  });

  // the two DNS rate alarms send their all-clear too, to the same place they page (none when they do not).
  it("pages somewhere, and sends the all-clear to the same place", () => {
    for (const [where, id, p] of ALARMS) {
      const at = `${where}/${id}`;
      expect(p.AlarmActions, at).toBeDefined();
      if (RATE_ALARMS.has(id)) {
        // These two page only where the install said their source prefix can tell Warden from the cluster; the
        // The DNS alarm block below holds the shape.
        expect(p.AlarmActions, at).toEqual(DNS_ALARM_ACTIONS);
        expect(p.OKActions, at).toEqual(DNS_ALARM_ACTIONS);
        continue;
      }
      expect((p.AlarmActions as CfnValue[]).length, at).toBeGreaterThan(0);
      expect(p.OKActions, `${at} sends the all-clear`).toEqual(p.AlarmActions);
    }
  });

  // This test's subject changed: wardensec-post-failed is retired, so the runbook names the dead-man and sends a
  // channel that received nothing to the push step's own code.
  it("has a runbook for the run that did not happen, naming the alarm, the undelivered code and the first command", () => {
    const path = "runbooks/R-missed-run.md";
    expect(existsSync(join(ROOT, path))).toBe(true);
    const text = doc(path);
    expect(text).toContain("wardensec-deadman");
    expect(text).not.toContain("wardensec-post-failed");
    expect(text).toContain("REPORT_UNDELIVERED");
    expect(text).toContain("get cronjob wardensec");
    // A missed run is not an estate finding: the runbook must say so before it says anything else.
    expect(text).toMatch(/read-only/i);
  });
});

describe("the front door is watched (K2, K7)", () => {
  const alarm = (id: string): Obj => props(edge, id);

  it("alarms on no healthy host and on any unhealthy host, for both target groups", () => {
    const cases: [string, string, string][] = [
      ["ConsoleNoHealthyTargetsAlarm", "HealthyHostCount", "ConsoleTargetGroup"],
      ["ConsoleUnhealthyTargetsAlarm", "UnHealthyHostCount", "ConsoleTargetGroup"],
      ["SignerNoHealthyTargetsAlarm", "HealthyHostCount", "SignerTargetGroup"],
      ["SignerUnhealthyTargetsAlarm", "UnHealthyHostCount", "SignerTargetGroup"],
    ];
    for (const [id, metric, group] of cases) {
      const p = alarm(id);
      expect(p.Namespace, id).toBe("AWS/ApplicationELB");
      expect(p.MetricName, id).toBe(metric);
      const dimensions = (p.Dimensions as Obj[]).map((d) => [String(d.Name), d.Value] as const);
      expect(dimensions.map(([n]) => n).sort(), id).toEqual(["LoadBalancer", "TargetGroup"]);
      expect(dimensions.find(([n]) => n === "TargetGroup")?.[1], id).toEqual({
        "Fn::GetAtt": [group, "TargetGroupFullName"],
      });
      if (metric === "UnHealthyHostCount") {
        expect(p.ComparisonOperator, id).toBe("GreaterThanOrEqualToThreshold");
        expect(p.Threshold, id).toBe(1);
        expect(p.TreatMissingData, id).toBe("notBreaching");
      } else {
        expect(p.ComparisonOperator, id).toBe("LessThanThreshold");
        expect(p.Threshold, id).toBe(1);
        // A target group that stopped reporting is a target group with nothing in it.
        expect(p.TreatMissingData, id).toBe("breaching");
      }
    }
  });

  it("alarms three weeks before the one certificate both host names depend on expires", () => {
    const p = alarm("CertificateExpiryAlarm");
    expect(p.Namespace).toBe("AWS/CertificateManager");
    expect(p.MetricName).toBe("DaysToExpiry");
    expect(p.Dimensions).toEqual([{ Name: "CertificateArn", Value: { Ref: "Certificate" } }]);
    expect(p.ComparisonOperator).toBe("LessThanThreshold");
    expect(p.Threshold).toBe(21);
    expect(p.Period).toBe(86400);
    // A certificate issued with the install has no datapoint for up to a day: a gap is not an expiry.
    expect(p.TreatMissingData).toBe("missing");
  });

  it("sends every edge alarm where the change watchers already go", () => {
    const target = [{ "Fn::If": ["HasPagerTopic", { Ref: "PagerTopicArn" }, { Ref: "EdgeTopic" }] }];
    expect(alarmsOf(edge).length).toBeGreaterThanOrEqual(5);
    for (const [id] of alarmsOf(edge)) {
      expect(props(edge, id).AlarmActions, id).toEqual(target);
      expect(props(edge, id).OKActions, id).toEqual(target);
    }
  });

  it("lets CloudWatch publish to the stack's own topic, or the alarms page nobody", () => {
    const statements = ((props(edge, "EdgeTopicPolicy").PolicyDocument as Obj).Statement as Obj[]).flatMap((s) => {
      const service = ((s.Principal as Obj | undefined)?.Service ?? []) as CfnValue;
      return Array.isArray(service) ? service.map(String) : [String(service)];
    });
    expect(statements).toContain("cloudwatch.amazonaws.com");
    expect(statements).toContain("events.amazonaws.com");
  });
});

describe("the org guard covers the alarm, the pager and the watchers (K6)", () => {
  const scp = loadOrgJson("scp") as {
    Statement: { Sid?: string; Effect: string; Action: string[]; Resource: string[]; Condition?: Obj }[];
  };
  // The self-managed AWSCloudFormationStackSetExecutionRole is not exempt.
  const CARVE_OUT = ["arn:<P>:iam::*:role/<IAC_DEPLOY_ROLE>", "arn:<P>:iam::*:role/stacksets-exec-*"];

  const denies = (action: string, resource: string): boolean =>
    scp.Statement.some(
      (s) =>
        s.Effect === "Deny" &&
        Array.isArray(s.Action) &&
        s.Action.includes(action) &&
        Array.isArray(s.Resource) &&
        s.Resource.includes(resource) &&
        JSON.stringify((s.Condition as Obj | undefined)?.ArnNotLike ?? {}).includes("<IAC_DEPLOY_ROLE>"),
    );

  it("denies deleting or disabling a wardensec alarm, unsubscribing the pager and disabling a watcher rule", () => {
    for (const a of ["cloudwatch:DeleteAlarms", "cloudwatch:DisableAlarmActions", "cloudwatch:PutMetricAlarm"])
      expect(denies(a, "arn:<P>:cloudwatch:*:*:alarm:wardensec-*"), a).toBe(true);
    for (const a of ["events:DeleteRule", "events:DisableRule", "events:RemoveTargets"])
      expect(denies(a, "arn:<P>:events:*:*:rule/wardensec-watch-*"), a).toBe(true);
    for (const a of ["sns:DeleteTopic", "sns:Unsubscribe", "sns:SetTopicAttributes"])
      expect(denies(a, "arn:<P>:sns:*:*:wardensec-pager*"), a).toBe(true);
  });

  // Deleting and disabling are not the only ways to silence a watcher, and the two that are left write in place:
  // PutRule replaces a rule's event pattern under the same name — or sets State: DISABLED without ever calling
  // DisableRule — and PutTargets overwrites the target under a target id the rule already carries, so RemoveTargets is
  // never called either. A guard that denied three of the five would page nobody for the two that matter.
  it("also denies rewriting a watcher rule in place or repointing its targets", () => {
    for (const a of ["events:PutRule", "events:PutTargets"])
      expect(denies(a, "arn:<P>:events:*:*:rule/wardensec-watch-*"), a).toBe(true);
  });

  it("keeps the deploy and StackSet roles able to apply the templates that create them", () => {
    const guard = scp.Statement.find((s) => s.Action.includes("cloudwatch:DeleteAlarms"));
    expect(guard).toBeDefined();
    expect(((guard as { Condition: Obj }).Condition.ArnNotLike as Obj)["aws:PrincipalArn"]).toEqual(CARVE_OUT);
  });

  // What this guard must NOT catch. The edge stack is updated by the human who launched it — there is no stack RoleARN
  // (src/install/urls.ts updateStackUrl builds a bare console link) — and two of its updates are steps the product
  // walks an operator through. A resource pattern that also matched the edge stack's own rules and topic would turn
  // R14 Finish into a rollback reading "explicit deny in a service control policy", on an install whose hub is a
  // member account (the SCP is inert only in the management account).
  const guard = scp.Statement.find((s) => s.Sid === "ProtectStateLedgerAndAlarms") as { Resource: string[] };

  // An IAM resource glob, as IAM matches it: '*' any run of characters, '?' exactly one.
  const matches = (pattern: string, arn: string): boolean => {
    const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, "\\$&");
    return new RegExp(`^${escaped.replace(/\*/g, ".*").replace(/\?/g, ".")}$`).test(arn);
  };
  const caught = (arn: string): boolean => guard.Resource.some((r) => matches(r.replace("<P>", "aws"), arn));

  // A template Name/AlarmName as the install renders it.
  const rendered = named;

  const edgeRule = (suffix: string) => `arn:aws:events:us-west-2:111122223333:rule/wardensec-${suffix}`;

  it("leaves the edge stack's own watcher rules and alert topic updatable by the operator who launched them", () => {
    for (const suffix of [
      "w1-load-balancer",
      "w2-registrations",
      "w2-registrations-no-session",
      "w3-user-pool",
      "w4-one-time-code",
      "w5-firewall",
    ]) {
      expect(caught(edgeRule(suffix)), suffix).toBe(false);
    }
    expect(caught("arn:aws:sns:us-west-2:111122223333:wardensec-alerts")).toBe(false);
  });

  // A rule with a schedule is not a watcher: the notary's drain is the one the hub has, and it is held below. Every
  // rule that matches events is a watcher, and the guard must catch each.
  it("still catches the hub's watcher rules and both pager topics", () => {
    const all = [...Object.entries(resources(hub)), ...Object.entries(resources(template("hub-global")))].filter(
      ([, r]) => r.Type === "AWS::Events::Rule",
    );
    const scheduled = all.filter(([, r]) => (r.Properties as Obj).ScheduleExpression !== undefined);
    // and the advisory fetch schedule, a schedule like the drain. and the optional SBOM export's daily start.
    expect(scheduled.map(([id]) => id).sort()).toEqual([
      "AdvisoriesScheduleRule",
      "NotaryDrainRule",
      "SbomScheduleRule",
    ]);
    // the lane rules sit on the trail bus and fill the lane queues, and the StackSet, administration-role and stack-call
    // watchers read the same bus; the guard catches all of them under the trail bus's own rule prefix.
    const onBus = all.filter(([, r]) => (r.Properties as Obj).EventBusName !== undefined);
    expect(onBus.map(([id]) => id).sort()).toEqual([
      "LaneEcrInRule",
      "LaneInRule",
      "LanePriorityInRule",
      "LaneReconInRule",
      "StackCallWatcherRule",
      "StackSetAdminRoleWatcherRule",
      "StackSetWatcherRule",
    ]);
    for (const [id, r] of onBus) {
      const name = rendered((r.Properties as Obj).Name);
      expect(caught(`arn:aws:events:us-east-1:111122223333:rule/wardensec-trail/${name}`), id).toBe(true);
    }
    const rules = all.filter(
      ([, r]) => (r.Properties as Obj).EventPattern !== undefined && (r.Properties as Obj).EventBusName === undefined,
    );
    expect(rules.length + scheduled.length + onBus.length).toBe(all.length);
    expect(rules.length).toBeGreaterThanOrEqual(7);
    for (const [id, r] of rules) {
      const name = rendered((r.Properties as Obj).Name);
      // the watchers, and the hub account's own forwarder, whose names the guard's trail prefix holds.
      expect(name, id).toMatch(id.startsWith("HubTrail") ? /^wardensec-trail(-[a-z-]+)?$/ : /^wardensec-watch-/);
      expect(caught(`arn:aws:events:us-east-1:111122223333:rule/${name}`), id).toBe(true);
    }
    for (const topic of ["wardensec-pager", "wardensec-pager-global"])
      expect(caught(`arn:aws:sns:us-east-1:111122223333:${topic}`), topic).toBe(true);
  });

  // R6's PagerTopicArn moves the five edge alarms onto the hub topic, which the alarm pattern does deny, so its link
  // switches role. (R14 Finish and its admin-user sentence are retired with the setup plane,.)
  it("matches what the setup page tells the operator to sign in as", () => {
    expect(
      R6.edgeAlertsFix("wardensec-iac-deploy", "wardensec-edge-prod", "arn:aws:sns:us-west-2:1:wardensec-pager"),
    ).toContain("Switch role to wardensec-iac-deploy");
    // The alarm pattern is not narrowed, which is why R6's link switches role: every edge alarm is inside it.
    for (const [id] of alarmsOf(edge)) {
      const name = rendered(props(edge, id).AlarmName);
      expect(caught(`arn:aws:cloudwatch:us-west-2:111122223333:alarm:${name}`), `${id} (${name})`).toBe(true);
    }
  });
});

function sourceMetric(alarm: Obj): Obj {
  return ((alarm.Metrics as Obj[])[0] as Obj).MetricStat as Obj;
}

it("pages on unread verdicts and on a silent verdict publisher after the first scan deadline", () => {
  const alarm = props(hub, "VerdictReadFailedAlarm");
  const period = SCAN_TICK_PERIOD_MS / 1000;
  const grace = firstFullScanDeadline(0) / 1000 - period;
  expect(alarm).toMatchObject({
    AlarmName: "wardensec-verdict-read-failed",
    Metrics: [
      {
        Id: "m",
        ReturnData: false,
        MetricStat: {
          Metric: { Namespace: EMF_NAMESPACE, MetricName: { "Fn::Sub": `${VERDICT_READ_METRIC}\${InstallId}` } },
          Stat: "Minimum",
          Period: period,
        },
      },
      {
        Id: "verdict",
        ReturnData: true,
        Expression: {
          "Fn::Sub": `IF((EPOCH(FILL(m,0)) > \${SilenceCountsFrom} + ${grace}) OR (FILL(m,-1) >= 0), FILL(m,0))`,
        },
      },
    ],
    EvaluationPeriods: 3,
    DatapointsToAlarm: 2,
    Threshold: 1,
    ComparisonOperator: "LessThanThreshold",
    TreatMissingData: "missing",
    AlarmActions: [HUB_PAGER],
    OKActions: [HUB_PAGER],
    InsufficientDataActions: [HUB_PAGER],
  });
  const created = Date.parse("2026-11-20T12:03:41Z") / 1000;
  const due = firstFullScanDeadline(created * 1000) / 1000;
  const evaluate = (start: number, last: number, samples: readonly (number | undefined)[]) => {
    const points = samples.map((sample, i) => {
      const at = last - (Number(alarm.EvaluationPeriods) - 1 - i) * period;
      return at > start + grace || sample !== undefined ? (sample ?? 0) : undefined;
    });
    const required = Number(alarm.DatapointsToAlarm);
    const threshold = Number(alarm.Threshold);
    if (points.filter((p) => p !== undefined && p < threshold).length >= required) return "ALARM";
    if (points.filter((p) => p !== undefined && p >= threshold).length > points.length - required) return "OK";
    return "INSUFFICIENT_DATA";
  };
  const none = [undefined, undefined, undefined];
  expect(evaluate(created, due - period, none)).toBe("INSUFFICIENT_DATA");
  expect(evaluate(created, due - period, [1, 0, 0])).toBe("ALARM");
  expect(evaluate(created, due + period, none)).toBe("ALARM");
  expect(evaluate(0, due, none)).toBe("ALARM");
  const active = due + 4 * period;
  expect(evaluate(created, active, [1, undefined, 1])).toBe("OK");
  expect(evaluate(created, active, [1, undefined, undefined])).toBe("ALARM");
  expect(evaluate(created, active, [0, 1, 1])).toBe("OK");
  expect((sourceMetric(props(hub, "DeadmanAlarm")).Metric as Obj).MetricName).toBe("WardensecRan");
});

describe("the heartbeat counts runs, not notifications", () => {
  // Slack and e-mail are optional — the console is the default reader — so a dead-man that counted successful Slack
  // posts fired for ever on a console-only install, and an alarm that always fires is an alarm nobody reads. The
  // heartbeat has to be the one signal that works whatever the deploy method and whatever the destinations.
  const ran = props(hub, "RanFilter");
  const alarm = props(hub, "DeadmanAlarm");

  it("alarms on a metric fed by a filter that says nothing about Slack", () => {
    expect(named(ran.FilterName)).toBe("wardensec-ran");
    expect(ran.LogGroupName).toEqual({ Ref: "LedgerLogGroup" });
    expect(String(ran.FilterPattern)).not.toMatch(/slack_status|push_status/);
    expect(named(((ran.MetricTransformations as Obj[])[0] as Obj).MetricName)).toBe("WardensecRan");
    expect(named((sourceMetric(alarm).Metric as Obj).MetricName)).toBe("WardensecRan");
    expect((sourceMetric(alarm).Metric as Obj).Namespace).toBe("Wardensec");
    // The run's own check reads the estate against these constants; both sides move together or neither does.
    expect(DEADMAN.metric_name).toBe("WardensecRan");
    expect(DEADMAN.filter_pattern).toBe(ran.FilterPattern);
    expect(DEADMAN.filter_pattern).not.toMatch(/slack_status|push_status/);
  });

  it("pages on no metric that a notification destination feeds", () => {
    for (const [where, id, p] of ALARMS) expect(p.MetricName, `${where}/${id}`).not.toBe("WardensecPosted");
    expect(String(description(alarm))).not.toMatch(/posted to Slack/);
    expect(String(description(alarm))).toMatch(/counts runs, not notifications/);
  });

  // This test's subject changed: WardensecPosted and wardensec-post-failed counted the sink's answer, and the sink
  // answers every digest NOT_PUSHED. "The run worked and nobody was told" is the push step's REPORT_UNDELIVERED, raised
  // per target from the delivery book, so the hub keeps neither metric nor the alarm.
  it("keeps no metric or alarm on the sink's post answer", () => {
    for (const id of ["DeadmanPostedFilter", "PostFailedFilter", "PostFailedAlarm"])
      expect(resources(hub)[id], id).toBeUndefined();
    expect(JSON.stringify(resources(hub))).not.toMatch(/WardensecPosted|WardensecPostFailed|slack_status|push_status/);
  });
});

// under one install per estate. The ledger group outlives an uninstall, so it carries the install's id;
// the filter, the metric and the alarm do not, so their names are fixed. Two installs never share an account, so a
// fixed metric is one install's heartbeat - and a reinstall's alarm reads the reinstall's group.
describe("the dead-man is one install's own (K10)", () => {
  const ran = props(hub, "RanFilter");
  const transform = (ran.MetricTransformations as Obj[])[0] as Obj;

  it("reads this install's ledger group, under fixed filter, metric and alarm names", () => {
    expect(named(props(hub, "LedgerLogGroup").LogGroupName)).toBe(`/wardensec/ledger/${INSTALL_ID}`);
    expect(ran.LogGroupName).toEqual({ Ref: "LedgerLogGroup" });
    expect(named(ran.FilterName)).toBe("wardensec-ran");
    expect(named(transform.MetricName)).toBe("WardensecRan");
    expect(named(props(hub, "DeadmanAlarm").AlarmName)).toBe("wardensec-deadman");
    // The alarm watches the metric its own filter writes.
    expect(named((sourceMetric(props(hub, "DeadmanAlarm")).Metric as Obj).MetricName)).toBe(
      named(transform.MetricName),
    );
  });

  // The filter pattern says nothing about the instance, and does not need to: the group it reads is this install's own.
  it("keeps the discriminator in the names, not in the ledger records", () => {
    for (const id of ["RanFilter"]) {
      expect(String(props(hub, id).FilterPattern), id).not.toContain("instance_id");
    }
  });

  // The run is configured with the ledger group; the alarm and the metric it checks are the hub's fixed names.
  it("is the same pair of names the run checks, whatever its ledger group", () => {
    const group = named(props(hub, "LedgerLogGroup").LogGroupName);
    expect(deadmanAlarmName(group)).toBe(named(props(hub, "DeadmanAlarm").AlarmName));
    expect(deadmanMetricName(group)).toBe(named(transform.MetricName));
    expect(deadmanAlarmName("/wardensec/ledger/stuvwxyz")).toBe("wardensec-deadman");
  });
});

// The heartbeat is the one alert that defaults on, and the only one that fires when the product itself is what broke.
// It may therefore depend on nothing an operator can switch off. Notifications are optional — console-only is
// supported — so the heartbeat counts RUNS, not POSTS: a run that lands in nobody's inbox is still a run and still
// writes its ledger record, and only a run that never happened is the incident. Everything here is the difference
// between those two sentences, held to the template so it cannot drift back.
describe("the heartbeat counts runs, not notifications (U14)", () => {
  const resource = (id: string): Obj => resources(hub)[id] as Obj;
  const transformOf = (id: string): Obj => (props(hub, id).MetricTransformations as Obj[])[0] as Obj;

  it("counts every run that finished, whatever it did or did not post", () => {
    const filter = props(hub, "RanFilter");
    expect(filter.LogGroupName).toEqual({ Ref: "LedgerLogGroup" });
    expect(named(filter.FilterName)).toBe("wardensec-ran");
    // Not push_status: FAILED_POST is a run that happened. Only a FAILED run is not one. Keyed on the record's profile
    // so the hourly log run's records (same group) cannot stand in for the daily run's.
    expect(filter.FilterPattern).toBe('{ $.state != "FAILED" && $.profile = "full" }');
    expect(String(filter.FilterPattern)).not.toMatch(/slack_status|push_status/);
    expect(transformOf("RanFilter").MetricNamespace).toBe("Wardensec");
    expect(named(transformOf("RanFilter").MetricName)).toBe("WardensecRan");
  });

  it("points wardensec-deadman at that metric and at no transport", () => {
    const alarm = props(hub, "DeadmanAlarm");
    expect((sourceMetric(alarm).Metric as Obj).Namespace).toBe("Wardensec");
    expect(named((sourceMetric(alarm).Metric as Obj).MetricName)).toBe("WardensecRan");
    const text = description(alarm);
    expect(text).not.toMatch(/slack/i);
    expect(text).not.toMatch(/\bposted\b/i);
    expect(text).toMatch(/cannot turn off/i);
  });

  // The load-bearing assertion of this unit: an operator who configures no push destination still has a heartbeat.
  // A Condition on either of these would be the switch that turns the product's own alarm off.
  // This test's subject changed: the PushEnabled switch governed only the retired post alarm, so it went with it.
  it("makes the heartbeat unconditional, with no push switch left to condition anything on", () => {
    for (const id of ["RanFilter", "DeadmanAlarm"]) expect(resource(id).Condition, id).toBeUndefined();
    expect(Object.keys(hub.Conditions as Obj)).not.toContain("PushConfigured");
    expect(Object.keys(hub.Parameters as Obj)).not.toContain("PushEnabled");
    expect(HUB_PARAMETERS_ADDED.map((p) => p.name)).not.toContain("PushEnabled");
  });

  // NOT_PUSHED (204, model/ledger.ts) is a run with nowhere to post: the sink's only answer now. Nothing the hub counts
  // or pages on reads it.
  it("counts no run by its post status", () => {
    const ledger = Object.entries(resources(hub)).filter(
      ([, r]) =>
        JSON.stringify(((r as Obj).Properties as Obj | undefined)?.LogGroupName) === '{"Ref":"LedgerLogGroup"}',
    );
    expect(ledger.length).toBeGreaterThan(3);
    for (const [id, r] of ledger) {
      const pattern = String(((r as Obj).Properties as Obj | undefined)?.FilterPattern ?? "");
      expect(pattern, id).not.toMatch(/slack_status|push_status/);
      expect(pattern, id).not.toContain(String(NOT_PUSHED));
    }
  });
});

// The two DNS rate alarms assume WardensecSourceAddressPrefix matches Warden's lookups and nothing else. On a shared
// cluster it often cannot: pod addresses come from the whole node subnet, and pods resolve through CoreDNS, so the
// Resolver logs CoreDNS's address. The first install with a confirmed pager had one alarm in ALARM for good and the
// other mailing every few minutes. The switch takes them off the pager and leaves everything else as it was.
describe("the DNS rate alarms page only where they can tell Warden from the cluster", () => {
  const resource = (id: string): Obj => resources(hub)[id] as Obj;

  it("declares DnsAlarmsPage with a default an update may leave unnamed, and one condition over it", () => {
    const parameter = (hub.Parameters as Record<string, Obj>).DnsAlarmsPage as Obj;
    expect(parameter.Type).toBe("String");
    expect(parameter.Default).toBe("true");
    expect(parameter.AllowedValues).toEqual(["true", "false"]);
    expect((hub.Conditions as Obj).DnsAlarmsReachPager).toEqual({ "Fn::Equals": [{ Ref: "DnsAlarmsPage" }, "true"] });
    expect(HUB_PARAMETERS_ADDED.map((p) => p.name)).toContain("DnsAlarmsPage");
  });

  it("scopes query logging and its alarms to the dedicated network", () => {
    const foundation = template("boundaries");
    for (const id of ["DnsQueryLogGroup", "DnsQueryLoggingConfig", "DnsQueryLoggingAssociation"])
      expect((resources(foundation)[id] as Obj).Condition, id).toBe("IsEcs");
    expect(props(foundation, "DnsQueryLoggingAssociation").ResourceId).toEqual({ Ref: "OwnVpcId" });
    for (const id of ["DnsNxdomainFilter", "DnsNxdomainAlarm", "DnsLongQnameFilter", "DnsLongQnameAlarm"])
      expect(resource(id).Condition, id).toBe("IsEcs");
    expect((hub.Conditions as Obj).IsEcs).toEqual({ "Fn::Equals": [{ Ref: "Hosting" }, "ecs"] });
    for (const id of RATE_ALARMS) {
      const p = props(hub, id);
      expect(p.AlarmActions, id).toEqual(DNS_ALARM_ACTIONS);
      expect(p.OKActions, id).toEqual(DNS_ALARM_ACTIONS);
      expect(p.InsufficientDataActions, id).toBeUndefined();
    }
  });

  it("retains dedicated network DNS logs for one day", () => {
    expect(props(template("boundaries"), "DnsQueryLogGroup").RetentionInDays).toBe(1);
  });

  it("leaves the thresholds, periods and patterns as they were", () => {
    expect(props(hub, "DnsNxdomainAlarm")).toMatchObject({
      Threshold: 20,
      Period: 60,
      EvaluationPeriods: 1,
      ComparisonOperator: "GreaterThanThreshold",
      TreatMissingData: "notBreaching",
    });
    expect(props(hub, "DnsLongQnameAlarm")).toMatchObject({
      Threshold: 1,
      Period: 60,
      EvaluationPeriods: 1,
      ComparisonOperator: "GreaterThanOrEqualToThreshold",
      TreatMissingData: "notBreaching",
    });
    for (const id of ["DnsNxdomainFilter", "DnsLongQnameFilter"]) {
      const pattern = String((props(hub, id).FilterPattern as Obj)["Fn::Sub"]);
      expect(pattern, id).toMatch(/^\{ \(\$\.srcaddr = "\$\{WardensecSourceAddressPrefix\}\*"\) && /);
      expect(pattern, id).toContain('($.query_name != "*.compute.internal.")');
      // The VPC's own zone in us-east-1, which only the VPC's resolver answers.
      expect(pattern, id).toContain('($.query_name != "*.ec2.internal.")');
      // AWS's own domain stays counted: a resolver rule can forward it outside AWS (Warden names its buckets by path).
      expect(pattern, id).not.toContain("amazonaws.com");
    }
  });

  it("says in both descriptions what the premise is and what to set when it does not hold", () => {
    for (const id of RATE_ALARMS) {
      const text = description(props(hub, id));
      expect(text, id).toContain("WardensecSourceAddressPrefix");
      expect(text, id).toContain("nothing else");
      expect(text, id).toContain("Install > Parameters");
      expect(text, id).not.toContain("DnsAlarmsPage=false");
      // CloudWatch refuses an AlarmDescription over 1024 characters, and the stack rolls back on it.
      expect(text.length, id).toBeLessThanOrEqual(1024);
    }
  });

  it("gives the operator the parameter in the upkeep runbook", () => {
    expect(doc("runbooks/R-upkeep.md")).toContain("Install > Parameters");
    expect(doc("runbooks/R-upkeep.md")).not.toContain("Update the hub stack with `DnsAlarmsPage=false`");
  });
});

describe("the run checks the dead-man against the shape this template creates (K4)", () => {
  const filter = props(hub, "RanFilter");
  const alarm = props(hub, "DeadmanAlarm");
  const transform = (filter.MetricTransformations as Obj[])[0] as Obj;

  // src/selfcheck/deadman.ts compares a live estate against these constants every run. If the template moves and the
  // constants do not, the check would report drift on a correctly installed estate — the one failure a self-check may
  // never have, because it teaches the operator to ignore it.
  it("holds DEADMAN in src/selfcheck to the template's filter, metric and alarm", () => {
    expect(DEADMAN.filter_pattern).toBe(filter.FilterPattern);
    expect(DEADMAN.metric_namespace).toBe(transform.MetricNamespace);
    expect(DEADMAN.metric_name).toBe(named(transform.MetricName));
    expect(DEADMAN.alarm_name).toBe(named(alarm.AlarmName));
    // The ledger group carries the install's id; the alarm the check reads does not.
    expect(deadmanAlarmName(`/wardensec/ledger/${INSTALL_ID}`)).toBe("wardensec-deadman");
    const stat = sourceMetric(alarm);
    expect(DEADMAN.metric_namespace).toBe((stat.Metric as Obj).Namespace);
    expect(DEADMAN.metric_name).toBe(named((stat.Metric as Obj).MetricName));
    expect(DEADMAN.statistic).toBe(stat.Stat);
    expect(DEADMAN.period_seconds).toBe(stat.Period);
    expect(DEADMAN.threshold).toBe(alarm.Threshold);
    expect(DEADMAN.comparison).toBe(alarm.ComparisonOperator);
    expect(DEADMAN.treat_missing_data).toBe(alarm.TreatMissingData);
    expect(deadmanTreatMissingData("full")).toBe(alarm.TreatMissingData);
    // An unavailable expression uses the same route as silence.
    expect(alarm.InsufficientDataActions).toEqual(alarm.AlarmActions);
  });

  // The template's default is the number the check computes for the shipped ceiling, so a fresh install with neither
  // value touched is quiet. The number is read from the ConfigMap, not from the CronJob's schedule: the schedule is a
  // tick and the pod decides whether a run is due, so the schedule says nothing about how long the install may
  // legitimately stay silent (selfcheck/deadman.ts DeadmanInputs). The ceiling is the scan.interval_seconds row's upper
  // bound (run/schedule.ts); the wiring-only config.yaml carries no interval.
  it("sizes DeadmanEvaluationPeriods exactly as the check would for the shipped scan ceiling", () => {
    const ceiling = intervalCeilingSeconds("full");
    expect(POLICY_KEY_TABLE["scan.interval_seconds"]?.check(ceiling)).toBe(true);
    expect(POLICY_KEY_TABLE["scan.interval_seconds"]?.check(ceiling + 1)).toBe(false);
    const parameter = ((hub.Parameters as Record<string, Obj>).DeadmanEvaluationPeriods as Obj).Default;
    expect(requiredEvaluationPeriods(ceiling, DEADMAN.period_seconds)).toBe(parameter);
    // And the CronJob's own schedule is a tick (5 minutes since the lane-fast change check), which would ask for one
    // evaluation period: reading the cadence off it is exactly the mistake this check must never make. The chart's
    // values carry the tick.
    const values = readFileSync(join(ROOT, "charts/wardensec/values.yaml"), "utf8");
    const tick = /^ {2}schedule:\s*"([^"]+)"/m.exec(values)?.[1] ?? "";
    expect(scheduleIntervalSeconds(tick, new Date(0))).toBe(300);
    expect(requiredEvaluationPeriods(300, DEADMAN.period_seconds)).toBe(1);
  });

  // The three reads the check makes, each granted before it was written: no new IAM statement went with this unit.
  it("grants the three reads on the hub role, and the ledger group the filter read needs", () => {
    const statements = ((props(hub, "ReadExtras").PolicyDocument as Obj).Statement as Obj[]).flatMap((s) =>
      ((s.Action as string[]) ?? []).map(String),
    );
    for (const action of ["cloudwatch:DescribeAlarms", "sns:ListSubscriptionsByTopic", "logs:DescribeMetricFilters"])
      expect(statements, action).toContain(action);
  });
});

describe.each(["DeadmanAlarm", "LogDeadmanAlarm"])("the %s silence alarm", (id) => {
  const alarm = props(hub, id);
  const log = id === "LogDeadmanAlarm";
  const parameters = hub.Parameters as Record<string, Obj>;
  const periods = log ? Number(alarm.EvaluationPeriods) : Number(parameters.DeadmanEvaluationPeriods?.Default);
  const hour = Number(sourceMetric(alarm).Period);
  const created = Date.parse("2026-11-19T12:00:00Z") / 1000;
  const queries = alarm.Metrics as Obj[];
  const expression = String((queries[1]?.Expression as Obj | undefined)?.["Fn::Sub"]);
  type State = "OK" | "ALARM";

  function run(points: ReadonlyMap<number, number>, from: number, to: number, silenceCountsFrom: number) {
    const expanded = expression.replace(`\${${"SilenceCountsFrom"}}`, String(silenceCountsFrom));
    // Evaluate the supported metric math: IF over the point's EPOCH, with FILL supplying missing points.
    const parsed = /^IF\(EPOCH\(FILL\((\w+),(-?\d+)\)\) < (\d+), (-?\d+), FILL\(\1,(-?\d+)\)\)$/.exec(expanded);
    if (parsed === null || parsed[1] !== queries[0]?.Id) throw new Error(`Unsupported metric math: ${expanded}`);
    const [, , , epoch, before, fill] = parsed;
    let state: State | undefined;
    const pages: number[] = [];
    for (let h = from; h <= to; h += 1) {
      const last = Array.from({ length: periods }, (_, i) => h - periods + i);
      const breach = last.every((i) => {
        const value = created + i * hour < Number(epoch) ? Number(before) : (points.get(i) ?? Number(fill));
        return value < Number(alarm.Threshold);
      });
      const next: State = breach ? "ALARM" : "OK";
      if (next === "ALARM" && next !== state && (alarm.AlarmActions as Obj[]).length > 0) pages.push(h);
      state = next;
    }
    return { pages, state };
  }

  it("evaluates hourly points from its run filter and keeps the pager actions", () => {
    expect(periods).toBe(log ? 2 : 25);
    expect(hour).toBe(3600);
    expect(alarm.EvaluationPeriods).toEqual(log ? 2 : { Ref: "DeadmanEvaluationPeriods" });
    expect(alarm.ComparisonOperator).toBe("LessThanThreshold");
    expect(alarm.Threshold).toBe(1);
    expect(alarm.TreatMissingData).toBe("breaching");
    expect(alarm.AlarmActions).toEqual([HUB_PAGER]);
    expect(queries.map((q) => q.ReturnData)).toEqual([false, true]);
    expect(parameters.SilenceCountsFrom).toMatchObject({ Type: "Number", Default: 0 });
  });

  it("holds the first full scan deadline to the chart's Job deadlines", () => {
    const chart = doc("charts/wardensec/templates/cronjobs.yaml");
    expect(chart).toContain(`startingDeadlineSeconds: ${SCAN_START_DEADLINE_MS / 1000}\n`);
    expect(chart).toContain(`activeDeadlineSeconds: ${RUN_ACTIVE_DEADLINE_MS / 1000}\n`);
  });

  it("silent from creation: OK until the evaluation window has elapsed, then pages", () => {
    const silent = new Map<number, number>();
    expect(run(silent, 0, periods - 1, created)).toEqual({ pages: [], state: "OK" });
    expect(run(silent, 0, periods, created)).toEqual({ pages: [periods], state: "ALARM" });
    // A creation within an hour keeps that partial hour out of the count.
    const insideHour = created + 49 * 60;
    expect(run(silent, 0, periods, insideHour)).toEqual({ pages: [], state: "OK" });
    expect(run(silent, 0, periods + 1, insideHour)).toEqual({ pages: [periods + 1], state: "ALARM" });
  });

  it("first scan on time: no page", () => {
    const cadence = log ? 1 : 24;
    const points = new Map(Array.from({ length: 144 / cadence }, (_, i) => [1 + cadence * i, 1]));
    expect(run(points, 0, 144, created + 49 * 60)).toEqual({ pages: [], state: "OK" });
  });

  it("later silence pages as before", () => {
    for (const changesStillRun of [false, true]) {
      const daily = new Map(Array.from({ length: log ? 25 : 2 }, (_, i) => [1 + i * (log ? 1 : 24), 1]));
      if (changesStillRun) for (let i = 26; i <= 90; i += 1) daily.set(i, 0);
      expect(run(daily, 0, 90, created)).toEqual({ pages: [25 + periods + 1], state: "ALARM" });
    }
  });

  it("default 0 behaves as a plain dead-man", () => {
    const start = Number(parameters.SilenceCountsFrom?.Default);
    expect(run(new Map(), 0, 0, start)).toEqual({ pages: [0], state: "ALARM" });
    const recent = new Map([[-1, 1]]);
    expect(run(recent, 0, periods - 1, start)).toEqual({ pages: [], state: "OK" });
    expect(run(recent, 0, periods, start)).toEqual({ pages: [periods], state: "ALARM" });
  });
});

// The log profile's heartbeat: its own filter, metric and alarm on the same group, keyed on the record's profile,
// taking the install suffix after the `-log` discriminator, with the hourly window.
describe("the log profile's dead-man is its own", () => {
  const filter = props(hub, "LogRanFilter");
  const alarm = props(hub, "LogDeadmanAlarm");
  const transform = (filter.MetricTransformations as Obj[])[0] as Obj;

  it("counts only log-profile records and alarms on the hourly window", () => {
    expect(filter.LogGroupName).toEqual({ Ref: "LedgerLogGroup" });
    expect(filter.FilterPattern).toBe(deadmanFilterPattern("log"));
    expect(named(filter.FilterName)).toBe("wardensec-ran-log");
    expect(named(transform.MetricName)).toBe("WardensecRan-log");
    expect(named(alarm.AlarmName)).toBe(deadmanAlarmName("/wardensec/ledger", "log"));
    expect(named(alarm.AlarmName)).toBe(deadmanAlarmName("/wardensec/ledger-acme-prod", "log"));
    expect(named((sourceMetric(alarm).Metric as Obj).MetricName)).toBe(
      deadmanMetricName("/wardensec/ledger-acme-prod", "log"),
    );
    expect(sourceMetric(alarm).Period).toBe(DEADMAN.period_seconds);
    expect(alarm.EvaluationPeriods).toBe(requiredEvaluationPeriods(3600, DEADMAN.period_seconds));
    expect(alarm.TreatMissingData).toBe("breaching");
    expect(alarm.AlarmActions).toEqual([HUB_PAGER]);
    expect((resources(hub).LogRanFilter as Obj).Condition).toBe("HasLogProfile");
    expect((resources(hub).LogDeadmanAlarm as Obj).Condition).toBe("HasLogProfile");
  });

  // The log profile has no CronJob of its own: it runs in the scan CronJob's due list, so the first read names that.
  it("sends the on-call to the scan CronJob, the only one that runs the log profile", () => {
    const text = description(alarm);
    expect(text).toContain("get cronjob wardensec -o wide");
    expect(text).not.toContain("cronjob wardensec-log");
    expect(description(alarm, "ecs")).toContain("CloudWatch Logs /wardensec/ecs/scanner");
  });
});

// ---- the watchers on the authority (authority-and-license.md 3.4 "Watchers", NON-GOALS) --------------
//
// Three changes, each a page through the pager the rest of the plane uses. The role watcher learns UntagRole (TagRole
// alone let a commitment tag be removed in silence) and the two role names the authority adds. The hub stack watches
// every reconfiguration of the authority bucket that its policy reserves to the deploy role, and every change to the
// notary function's code, configuration, permissions, concurrency, versions and alias.
//
// The patterns are judged by matching sample CloudTrail events against them, with a matcher that knows exactly the
// pattern forms the templates use and throws on any other.
describe("the watchers on the authority bucket, the notary and the authority's roles", () => {
  type Pattern = { [k: string]: unknown };
  type Event = { [k: string]: unknown };

  function matchesValue(want: unknown, have: unknown): boolean {
    if (typeof have !== "string") return false;
    if (typeof want === "string") return want === have;
    const m = want as Record<string, string>;
    const [kind] = Object.keys(m);
    const arg = m[kind as string] as string;
    switch (kind) {
      case "prefix":
        return have.startsWith(arg);
      case "suffix":
        return have.endsWith(arg);
      case "wildcard": {
        const body = arg
          .split("*")
          .map((part) => part.replace(/[.+?^${}()|[\]\\]/g, "\\$&"))
          .join(".*");
        return new RegExp(`^${body}$`).test(have);
      }
      default:
        throw new Error(`the matcher does not model ${JSON.stringify(want)}`);
    }
  }

  function matches(pattern: Pattern, event: Event): boolean {
    return Object.entries(pattern).every(([key, want]) => {
      const have = event[key];
      if (Array.isArray(want)) return want.some((w) => matchesValue(w, have));
      if (want !== null && typeof want === "object") {
        return have !== null && typeof have === "object" && matches(want as Pattern, have as Event);
      }
      throw new Error(`a pattern leaf must be a list: ${key}`);
    });
  }

  const docs = sizedTemplateDocs();
  const patternOf = (template: string, logicalId: string): Pattern =>
    docs.find((d) => d.template === template && d.logicalId === logicalId && d.path === "EventPattern")?.doc as Pattern;
  const call = (source: string, eventName: string, requestParameters: Event): Event => ({
    source,
    "detail-type": "AWS API Call via CloudTrail",
    detail: { eventName, requestParameters },
  });
  const ruleProps = (t: CfnObject, id: string): Obj => props(t, id);
  const BUCKET = INSTALL_VALUES.AUTHORITY_BUCKET as string;
  const ACCOUNT = INSTALL_VALUES.HUB_ACCT as string;

  it("models only the matchers it knows", () => {
    expect(() => matches({ a: [{ "anything-but": "x" }] }, { a: "y" })).toThrow(/does not model/);
    expect(matches({ a: [{ wildcard: "*:function:x*" }] }, { a: "arn:aws:lambda:r:1:function:x:live" })).toBe(true);
    expect(matches({ a: [{ wildcard: "*:function:x*" }] }, { a: "arn:aws:lambda:r:1:function:y" })).toBe(false);
  });

  describe("the IAM role watcher (global)", () => {
    // The rule is one $or (the deploy role's window calls by the gate and retire are its only silence), read with the
    // EventBridge evaluator that models $or and anything-but (tools/event-match.ts); tools/iam-watchers.test.ts holds
    // the window's exclusion itself.
    const global = template("hub-global");
    const pattern = patternOf("hub-global", "IamRoleWatcherRule");
    const branches = (pattern.detail as { $or: { eventName: string[]; requestParameters: { roleName: string[] } }[] })
      .$or;
    const roles = [
      "Wardensec-Hub-ReadOnly",
      "Wardensec-Spoke-ReadOnly",
      "Wardensec-Authority-Notary",
      "Wardensec-Console",
      // the base stack's two roles.
      "Wardensec-Deploy",
      "Wardensec-Installer",
      // the hub's StackSets administration role, trusted like Wardensec-Deploy.
      "AWSCloudFormationStackSetAdministrationRole",
      // the administrator's two embedded EKS pod roles.
      "wardensec-pod-scanner",
      "wardensec-pod-console",
    ];
    const VERBS = [
      "AttachRolePolicy",
      "DetachRolePolicy",
      "PutRolePolicy",
      "DeleteRolePolicy",
      "UpdateAssumeRolePolicy",
      "PutRolePermissionsBoundary",
      "DeleteRolePermissionsBoundary",
      "UpdateRole",
      "DeleteRole",
      "TagRole",
      "UntagRole",
    ];
    const admin = {
      type: "AssumedRole",
      sessionContext: { sessionIssuer: { arn: `arn:aws:iam::${ACCOUNT}:role/Admin` } },
    };
    const by = (event: Event, userIdentity: Event): Event => ({
      ...event,
      detail: { ...(event.detail as Event), userIdentity },
    });

    it("pages on UntagRole as well as TagRole, so a commitment tag cannot be removed in silence", () => {
      // every role list is watched for all eleven verbs: the listed roles in one branch, the deploy role across its own.
      expect(branches[0]?.eventName).toEqual(VERBS);
      const deployVerbs = new Set(
        branches.filter((b) => b.requestParameters.roleName.includes("Wardensec-Deploy")).flatMap((b) => b.eventName),
      );
      expect([...deployVerbs].sort()).toEqual([...VERBS].sort());
      for (const role of roles) {
        for (const event of ["TagRole", "UntagRole", "UpdateAssumeRolePolicy"]) {
          const e = by(call("aws.iam", event, { roleName: role }), admin);
          expect(matchesEvent(pattern, e), `${event} ${role}`).toBe(true);
        }
      }
    });

    it("watches the notary and console roles by the fixed names the authority gives them", () => {
      // one list of roles every change to pages; the deploy role is named only in its own branches.
      expect(branches[0]?.requestParameters.roleName).toEqual(roles.filter((r) => r !== "Wardensec-Deploy"));
      for (const b of branches.slice(1)) expect(b.requestParameters.roleName).toEqual(["Wardensec-Deploy"]);
      for (const other of ["wardensec-console", "Wardensec-Authority-Notary-x", "SomeoneElse"]) {
        const e = by(call("aws.iam", "UntagRole", { roleName: other }), admin);
        expect(matchesEvent(pattern, e), other).toBe(false);
      }
      expect(ruleProps(global, "IamRoleWatcherRule").Targets).toMatchObject([
        { Arn: { Ref: "GlobalPagerTopic" }, Id: "pager" },
      ]);
    });
  });

  describe("the authority bucket watcher (hub)", () => {
    const rule = ruleProps(hub, "AuthorityBucketWatcherRule");
    const pattern = patternOf("hub", "AuthorityBucketWatcherRule");
    // Every action the bucket policy reserves to the deploy role, and the CloudTrail event name or names each is
    // recorded under. Where AWS has spelled one call two ways, both are watched: a name that never occurs costs
    // nothing, and one that is missed is a reconfiguration nobody hears about.
    const EVENTS: Readonly<Record<string, readonly string[]>> = {
      "s3:PutBucketPolicy": ["PutBucketPolicy"],
      "s3:DeleteBucketPolicy": ["DeleteBucketPolicy"],
      "s3:PutBucketObjectLockConfiguration": ["PutObjectLockConfiguration", "PutBucketObjectLockConfiguration"],
      "s3:PutLifecycleConfiguration": [
        "PutBucketLifecycle",
        "PutBucketLifecycleConfiguration",
        "DeleteBucketLifecycle",
      ],
      "s3:PutBucketVersioning": ["PutBucketVersioning"],
      "s3:PutEncryptionConfiguration": ["PutBucketEncryption", "DeleteBucketEncryption"],
      "s3:PutReplicationConfiguration": ["PutBucketReplication", "DeleteBucketReplication"],
      "s3:PutBucketNotification": ["PutBucketNotification", "PutBucketNotificationConfiguration"],
      "s3:PutBucketOwnershipControls": ["PutBucketOwnershipControls", "DeleteBucketOwnershipControls"],
      "s3:DeleteBucket": ["DeleteBucket"],
    };

    it("is named for the guard and pages through the hub pager", () => {
      expect(named(rule.Name)).toBe("wardensec-watch-authority-bucket");
      expect(rule.State).toBe("ENABLED");
      expect(rule.Targets).toMatchObject([{ Arn: HUB_PAGER, Id: "pager" }]);
    });

    it("covers every action NoBucketReconfigure reserves, by every event name AWS records it under", () => {
      const policy = docs.find((d) => d.logicalId === "AuthorityBucketPolicy")?.doc as {
        Statement: { Sid: string; Action: string[] }[];
      };
      const reserved = policy.Statement.find((s) => s.Sid === "NoBucketReconfigure")?.Action ?? [];
      expect([...reserved].sort()).toEqual(Object.keys(EVENTS).sort());
      const watched = (pattern.detail as { eventName: string[] }).eventName;
      expect([...watched].sort()).toEqual([...new Set(Object.values(EVENTS).flat())].sort());
      for (const [action, events] of Object.entries(EVENTS)) {
        for (const event of events) {
          expect(matchesEvent(pattern, call("aws.s3", event, { bucketName: BUCKET })), `${action} as ${event}`).toBe(
            true,
          );
        }
      }
    });

    it("watches this generation's bucket and no other", () => {
      expect(matchesEvent(pattern, call("aws.s3", "PutBucketPolicy", { bucketName: BUCKET }))).toBe(true);
      for (const other of [BUCKET.replace(/-g01$/, "-g02"), INSTALL_VALUES.STATE_BUCKET as string, "somebody-else"]) {
        expect(matchesEvent(pattern, call("aws.s3", "PutBucketPolicy", { bucketName: other })), other).toBe(false);
      }
      // A read is not a reconfiguration.
      expect(matchesEvent(pattern, call("aws.s3", "GetBucketPolicy", { bucketName: BUCKET }))).toBe(false);
    });
  });

  describe("the notary watcher (hub)", () => {
    const rule = ruleProps(hub, "NotaryWatcherRule");
    const pattern = patternOf("hub", "NotaryWatcherRule");
    const FUNCTION = "wardensec-authority-notary";
    const arn = `arn:aws:lambda:${INSTALL_VALUES.REGION as string}:${ACCOUNT}:function:${FUNCTION}`;
    // CloudTrail records Lambda's management calls with the API version in the name, which is why the design writes
    // most of them with a star; PutFunctionConcurrency carries one too.
    const CHANGES = [
      "UpdateFunctionCode20150331v2",
      "UpdateFunctionConfiguration20150331v2",
      "AddPermission20150331v2",
      "RemovePermission20150331v2",
      "PutFunctionConcurrency20171031",
      "DeleteFunction20150331",
      "DeleteFunctionConcurrency20171031",
      "UpdateAlias20150331",
      "PublishVersion20150331",
    ];

    it("is named for the guard and pages through the hub pager", () => {
      expect(named(rule.Name)).toBe("wardensec-watch-notary");
      expect(rule.State).toBe("ENABLED");
      expect(rule.Targets).toMatchObject([{ Arn: HUB_PAGER, Id: "pager" }]);
      expect((pattern.detail as { eventName: unknown }).eventName).toEqual([
        { prefix: "UpdateFunctionCode" },
        { prefix: "UpdateFunctionConfiguration" },
        { prefix: "AddPermission" },
        { prefix: "RemovePermission" },
        { prefix: "PutFunctionConcurrency" },
        { prefix: "DeleteFunction" },
        { prefix: "UpdateAlias" },
        { prefix: "PublishVersion" },
      ]);
    });

    it("pages on each change to the notary, however the call names the function", () => {
      for (const event of CHANGES) {
        for (const name of [FUNCTION, arn, `${arn}:live`, `${ACCOUNT}:function:${FUNCTION}`]) {
          expect(matchesEvent(pattern, call("aws.lambda", event, { functionName: name })), `${event} ${name}`).toBe(
            true,
          );
        }
      }
    });

    it("stays quiet for other functions and for calls that change nothing", () => {
      for (const name of ["wardensec-gate", `arn:aws:lambda:us-east-1:${ACCOUNT}:function:wardensec-gate`]) {
        expect(
          matchesEvent(pattern, call("aws.lambda", "UpdateFunctionCode20150331v2", { functionName: name })),
          name,
        ).toBe(false);
      }
      for (const event of ["Invoke", "GetFunction20150331v2", "ListVersionsByFunction20150331"]) {
        expect(matchesEvent(pattern, call("aws.lambda", event, { functionName: FUNCTION })), event).toBe(false);
      }
    });
  });

  // CloudFormation's own work as the deploy role is a Warden stack operation, paged by its stack call when
  // somebody other than the gate or the approved setup started it; the watcher stays silent for it and pages anyone else.
  it.each([
    ["AuthorityBucketWatcherRule", call("aws.s3", "PutBucketPolicy", { bucketName: BUCKET })],
    [
      "NotaryWatcherRule",
      call("aws.lambda", "UpdateFunctionCode20150331v2", { functionName: "wardensec-authority-notary" }),
    ],
  ])("%s is silent for Warden's own stack operation and pages anyone else", (id, event) => {
    const pattern = patternOf("hub", id);
    const as = (issuer: string, invokedBy?: string): Event => ({
      ...event,
      detail: {
        ...(event.detail as Event),
        userIdentity: {
          type: "AssumedRole",
          sessionContext: { sessionIssuer: { arn: `arn:aws:iam::${ACCOUNT}:role/${issuer}` } },
          ...(invokedBy === undefined ? {} : { invokedBy }),
        },
      },
    });
    expect(matchesEvent(pattern, as("Wardensec-Deploy", "cloudformation.amazonaws.com"))).toBe(false);
    // The deploy role's session used by anything but CloudFormation is not a stack operation.
    expect(matchesEvent(pattern, as("Wardensec-Deploy"))).toBe(true);
    expect(matchesEvent(pattern, as("Wardensec-Deploy", "lambda.amazonaws.com"))).toBe(true);
    for (const issuer of ["Admin", "Wardensec-Installer", "Wardensec-Gate"])
      expect(matchesEvent(pattern, as(issuer, "cloudformation.amazonaws.com")), issuer).toBe(true);
    expect(
      matchesEvent(pattern, { ...event, detail: { ...(event.detail as Event), userIdentity: { type: "IAMUser" } } }),
    ).toBe(true);
  });
});

// ---- the dead-man stays the scanner's (authority-and-license.md 3.4, SC-) -------------------------------------
//
// The run filter counts any JSON line in the ledger group whose state is not FAILED, and a metric filter cannot select a
// log stream (authority section 7, item 14). So any principal that can put a line in the group can hold the dead-man
// green while the scanner is dead. The only correct fix is that nobody but the hub role can write there.
//
// This reads every template under infra/cloudformation and every principal any of them creates: a role's or a user's
// inline policies, the managed policies it attaches (the template's own, and the AWS-published ones it names), and any
// policy attached to it by its own resource. A permissions boundary grants nothing, so it is not read. The reading is
// conservative: every value CloudFormation fills in (a Ref, a GetAtt, a ${Variable}) is taken to be "anything", both
// branches of every condition count, and an Allow counts whatever its condition says. Only a Deny with no condition
// takes a grant back.
describe("only the hub role writes the ledger group (authority 3.4)", () => {
  type Stmt = {
    Effect?: CfnValue;
    Action?: CfnValue;
    NotAction?: CfnValue;
    Resource?: CfnValue;
    NotResource?: CfnValue;
    Condition?: CfnValue;
  };
  const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
  const LOG_WRITES = ["logs:CreateLogStream", "logs:PutLogEvents"];
  const GROUP = "arn:aws:logs:eu-west-1:111111111111:log-group:/wardensec/ledger/abcdefgh";
  // The run streams, a decisions stream the console must not write, and one nobody names.
  const LEDGER = ["wardensec/2026-10-05T06:00:00Z", "decisions/wardensec", "anything"].map(
    (s) => `${GROUP}:log-stream:${s}`,
  );

  // AWS-published policies a template attaches. Those that write logs are read from the table the Lambda grant check
  // keeps; these five are read-only or node policies with no CloudWatch Logs write. A name in neither list stops the
  // test: a new attachment has to be read before it can pass.
  const NO_LOG_WRITES = new Set([
    "SecurityAudit",
    "ViewOnlyAccess",
    "AmazonEKSWorkerNodePolicy",
    "AmazonEKS_CNI_Policy",
    "AmazonEC2ContainerRegistryPullOnly",
  ]);
  const awsManaged = (name: string): Stmt[] => {
    if (NO_LOG_WRITES.has(name)) return [];
    const known = AWS_MANAGED_POLICIES[name];
    if (known === undefined) throw new Error(`${name}: an AWS-published policy this test has not read`);
    return known as Stmt[];
  };

  // Every string a value can take, with what CloudFormation fills in read as a wildcard.
  function patterns(v: CfnValue | undefined): string[] {
    if (v === undefined || v === null) return [];
    // A placeholder in a published document (<P>, the partition) is a value too.
    if (typeof v === "string") return [v.replace(/<[^>]+>/g, "*")];
    if (Array.isArray(v)) return v.flatMap((x) => patterns(x));
    if (isObj(v)) {
      const [k] = Object.keys(v);
      const a = v[k as string] as CfnValue;
      if (k === "Fn::If" && Array.isArray(a)) return [...patterns(a[1]), ...patterns(a[2])];
      if (k === "Ref" && a === "AWS::NoValue") return [];
      if (k === "Fn::Sub") return [String(Array.isArray(a) ? a[0] : a).replace(/\$\{!?[^}]+\}/g, "*")];
      return ["*"];
    }
    return [String(v)];
  }
  // A list that may hold a conditional element: both branches count, and AWS::NoValue is nothing.
  function branches(v: CfnValue | undefined): CfnValue[] {
    const list = Array.isArray(v) ? v : v === undefined ? [] : [v];
    return list.flatMap((x) => {
      if (isObj(x) && "Fn::If" in x) return branches(((x["Fn::If"] as CfnValue[]).slice(1) as CfnValue[]).flat());
      if (isObj(x) && x.Ref === "AWS::NoValue") return [];
      return [x];
    });
  }
  const statementsOf = (document: CfnValue | undefined): Stmt[] =>
    isObj(document) ? (branches(document.Statement).filter(isObj) as Stmt[]) : [];

  const glob = (pattern: string, value: string, fold: boolean): boolean => {
    const p = fold ? pattern.toLowerCase() : pattern;
    const re = p
      .replace(/[.+^${}()|[\]\\]/g, "\\$&")
      .replace(/\*/g, ".*")
      .replace(/\?/g, ".");
    return new RegExp(`^${re}$`).test(fold ? value.toLowerCase() : value);
  };
  const covers = (s: Stmt, action: string, resource: string): boolean => {
    const action_ =
      s.NotAction !== undefined
        ? !patterns(s.NotAction).some((p) => glob(p, action, true))
        : patterns(s.Action).some((p) => glob(p, action, true));
    const resource_ =
      s.NotResource !== undefined
        ? !patterns(s.NotResource).some((p) => glob(p, resource, false))
        : patterns(s.Resource).some((p) => glob(p, resource, false));
    return action_ && resource_;
  };
  // True when the statements let a principal write a line into the ledger group.
  const writesLedger = (statements: readonly Stmt[]): boolean =>
    LOG_WRITES.some((action) =>
      LEDGER.some(
        (arn) =>
          statements.some((s) => s.Effect === "Allow" && covers(s, action, arn)) &&
          !statements.some((s) => s.Effect === "Deny" && s.Condition === undefined && covers(s, action, arn)),
      ),
    );

  // Every principal a template creates, with every identity statement that reaches it. `named` holds every managed
  // policy any template creates, by name: a role can attach one by its constructed ARN (the spoke role in the hub
  // account attaches the hub's own), and each same-named document counts.
  function principalsOf(t: CfnObject, named: ReadonlyMap<string, Stmt[]> = new Map()): Map<string, Stmt[]> {
    const all = t.Resources as Record<string, Obj>;
    const out = new Map<string, Stmt[]>();
    const add = (id: string, statements: Stmt[]): void => {
      out.set(id, [...(out.get(id) ?? []), ...statements]);
    };
    const managed = (arn: CfnValue): Stmt[] => {
      if (isObj(arn) && typeof arn.Ref === "string") {
        const own = all[arn.Ref];
        if (own?.Type !== "AWS::IAM::ManagedPolicy") throw new Error(`ManagedPolicyArns Ref ${arn.Ref} is not read`);
        return statementsOf((own.Properties as Obj).PolicyDocument);
      }
      const [text] = patterns(arn);
      const published = /:iam::aws:policy\/(?:[A-Za-z0-9_-]+\/)*([A-Za-z0-9_-]+)$/.exec(text ?? "");
      if (published !== null) return awsManaged(published[1] as string);
      const own = /:iam::[^:]*:policy\/([A-Za-z0-9_-]+)$/.exec(text ?? "");
      const statements = own === null ? undefined : named.get(own[1] as string);
      if (statements === undefined) throw new Error(`ManagedPolicyArns ${JSON.stringify(arn)} is not read`);
      return statements;
    };
    for (const [id, r] of Object.entries(all)) {
      const p = (r.Properties ?? {}) as Obj;
      if (["AWS::IAM::Role", "AWS::IAM::User", "AWS::IAM::Group"].includes(String(r.Type))) {
        for (const policy of branches(p.Policies)) add(id, statementsOf((policy as Obj).PolicyDocument));
        for (const arn of branches(p.ManagedPolicyArns)) add(id, managed(arn));
      }
    }
    for (const r of Object.values(all)) {
      const p = (r.Properties ?? {}) as Obj;
      if (!["AWS::IAM::ManagedPolicy", "AWS::IAM::Policy", "AWS::IAM::RolePolicy"].includes(String(r.Type))) continue;
      const targets = [...branches(p.Roles), ...branches(p.Users), ...branches(p.Groups), ...branches(p.RoleName)];
      for (const target of targets) {
        if (!isObj(target) || typeof target.Ref !== "string")
          throw new Error(`a policy attached to ${JSON.stringify(target)} is not read`);
        add(target.Ref, statementsOf(p.PolicyDocument));
      }
    }
    // A resource policy on a log group is a grant too; none exists today, and one that grants the group counts.
    for (const [id, r] of Object.entries(all)) {
      if (r.Type === "AWS::Logs::ResourcePolicy") add(id, statementsOf((r.Properties as Obj).PolicyDocument));
    }
    return out;
  }

  const FILES = readdirSync(join(ROOT, "infra", "cloudformation"))
    .filter((f) => f.endsWith(".yaml"))
    .sort();
  const PARSED = FILES.map(
    (file) => [file, parseTemplate(readFileSync(join(ROOT, "infra", "cloudformation", file), "utf8"))] as const,
  );
  const NAMED = new Map<string, Stmt[]>();
  for (const [, t] of PARSED)
    for (const r of Object.values(t.Resources as Record<string, Obj>)) {
      const p = (r.Properties ?? {}) as Obj;
      if (r.Type !== "AWS::IAM::ManagedPolicy" || typeof p.ManagedPolicyName !== "string") continue;
      NAMED.set(p.ManagedPolicyName, [...(NAMED.get(p.ManagedPolicyName) ?? []), ...statementsOf(p.PolicyDocument)]);
    }
  const writers = (): string[] => {
    const out: string[] = [];
    for (const [file, t] of PARSED)
      for (const [id, statements] of principalsOf(t, NAMED)) if (writesLedger(statements)) out.push(`${file} ${id}`);
    return out;
  };

  // The spoke role, where it is created in the hub account, attaches the hub's own managed policies by ARN, so it holds
  // the hub role's grant. It is the scanner under its spoke name: its trust admits the hub role and nothing else, and
  // only from the scanner's own ServiceAccount, so no other identity can reach the write through it.
  it("reads every template, and finds the hub role and nobody else", () => {
    expect(FILES).toEqual(
      expect.arrayContaining(["wardensec-hub.yaml", "wardensec-edge.yaml", "wardensec-spoke.yaml"]),
    );
    expect(FILES.length).toBeGreaterThanOrEqual(8);
    // the hub stack makes the hub account's spoke role itself (HubSpoke), with the same trust and the same attached
    // policies as the spoke template's role there.
    expect(writers()).toEqual([
      "wardensec-hub.yaml HubRole",
      "wardensec-hub.yaml HubSpoke",
      "wardensec-member.yaml SpokeRole",
      "wardensec-spoke.yaml SpokeRole",
    ]);
    expect(props(hub, "HubRole").RoleName).toBe("Wardensec-Hub-ReadOnly");
    const spoke = template("member");
    const trusts: [Obj, string][] = [
      // biome-ignore lint/suspicious/noTemplateCurlyInString: a CloudFormation Sub, not JavaScript
      [props(spoke, "SpokeRole"), "arn:${AWS::Partition}:iam::${HubAccountId}:role/Wardensec-Hub-ReadOnly"],
      // biome-ignore lint/suspicious/noTemplateCurlyInString: a CloudFormation Sub, not JavaScript
      [props(hub, "HubSpoke"), "arn:${AWS::Partition}:iam::${AWS::AccountId}:role/Wardensec-Hub-ReadOnly"],
    ];
    for (const [role, principal] of trusts) {
      const trust = statementsOf(role.AssumeRolePolicyDocument as CfnValue) as Obj[];
      for (const s of trust.filter((x) => x.Effect === "Allow" && x.Sid !== "ChecksAssume")) {
        expect(s.Principal).toEqual({ AWS: { "Fn::Sub": principal } });
        const tags = (s.Condition as Obj).StringEquals as Obj | undefined;
        // The ECS branch: an ECS task's session carries no Pod Identity tags, and the hub role's
        // session name or source identity binds the statement instead (tools/hosting-trust.test.ts).
        if (tags === undefined) expect(Object.keys((s.Condition as Obj).StringLike as Obj)).toHaveLength(1);
        else expect(tags["aws:PrincipalTag/kubernetes-service-account"]).toBe("wardensec");
      }
    }
    // This test's subject changed: the member read role also trusts the hub's checks function, to describe a cluster
    // for a Check button, and only in the branch where it is not in the hub account. That is the branch in which it
    // attaches its own read policies rather than the hub's, so the ledger write stays out of its reach. The hub's own
    // spoke role trusts the scanner alone.
    const raw = ((props(spoke, "SpokeRole").AssumeRolePolicyDocument as Obj).Statement as Obj[]).filter(
      (x) => ((x["Fn::If"] as CfnValue[] | undefined) ?? [])[0] === "InHubAccount",
    );
    expect(raw).toHaveLength(1);
    const [cond, whenHub, otherwise] = (raw[0] as Obj)["Fn::If"] as [string, Obj, Obj];
    expect([cond, whenHub]).toEqual(["InHubAccount", { Ref: "AWS::NoValue" }]);
    expect(otherwise).toMatchObject({ Sid: "ChecksAssume", Effect: "Allow", Action: "sts:AssumeRole" });
    expect(
      (statementsOf(props(hub, "HubSpoke").AssumeRolePolicyDocument as CfnValue) as Obj[]).map((x) => x.Sid),
    ).not.toContain("ChecksAssume");
  });

  it("finds the hub role through the managed policy that grants it, so the result above is not an empty walk", () => {
    const extras = statementsOf(props(hub, "ReadExtras").PolicyDocument as CfnValue);
    expect(writesLedger(extras)).toBe(true);
    expect(
      (props(hub, "HubRole").ManagedPolicyArns as CfnValue[]).some((a) => isObj(a) && a.Ref === "ReadExtras"),
    ).toBe(true);
  });

  it("counts a grant from an attached AWS policy, a conditional branch or a wildcard, and only an unconditional Deny takes it back", () => {
    const role = (extra: Obj): CfnObject => ({
      Resources: { R: { Type: "AWS::IAM::Role", Properties: { RoleName: "x", ...extra } } },
    });
    const has = (t: CfnObject): boolean => writesLedger(principalsOf(t).get("R") ?? []);
    const basic = {
      ManagedPolicyArns: [
        // biome-ignore lint/suspicious/noTemplateCurlyInString: a CloudFormation Sub, not JavaScript
        { "Fn::Sub": "arn:${AWS::Partition}:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole" },
      ],
    };
    expect(has(role(basic))).toBe(true);
    const inline = (statements: CfnValue[]): Obj => ({
      Policies: [{ PolicyName: "p", PolicyDocument: { Version: "2012-10-17", Statement: statements } }],
    });
    expect(
      has(
        role(
          inline([{ "Fn::If": ["C", { Effect: "Allow", Action: "logs:*", Resource: "*" }, { Ref: "AWS::NoValue" }] }]),
        ),
      ),
    ).toBe(true);
    expect(
      has(
        role(
          inline([
            {
              Effect: "Allow",
              Action: "logs:PutLogEvents",
              // biome-ignore lint/suspicious/noTemplateCurlyInString: a CloudFormation Sub, not JavaScript
              Resource: { "Fn::Sub": "arn:${AWS::Partition}:logs:*:*:log-group:${Group}:*" },
            },
          ]),
        ),
      ),
    ).toBe(true);
    expect(
      has(
        role(
          inline([
            { Effect: "Allow", Action: "logs:PutLogEvents", Resource: "arn:aws:logs:*:*:log-group:/aws/lambda/x:*" },
          ]),
        ),
      ),
    ).toBe(false);
    const deny = {
      Effect: "Deny",
      Action: ["logs:CreateLogStream", "logs:PutLogEvents"],
      Resource: "arn:aws:logs:*:*:log-group:/wardensec/ledger*",
    };
    expect(has(role({ ...basic, ...inline([deny]) }))).toBe(false);
    expect(
      has(role({ ...basic, ...inline([{ ...deny, Condition: { Bool: { "aws:ViaAWSService": "false" } } }]) })),
    ).toBe(true);
    expect(() => principalsOf(role({ ManagedPolicyArns: ["arn:aws:iam::aws:policy/AdministratorAccess"] }))).toThrow(
      /AdministratorAccess: an AWS-published policy this test has not read/,
    );
  });

  // The console in particular holds no stream in the ledger group. Its only log actions are two reads of the run ledger (the run facts), on the ledger group alone.
  it("gives the console role no log write anywhere, and no edge role one in the ledger group", () => {
    const consoleRole = resources(hub).ConsoleRole as Obj;
    expect((consoleRole.Properties as Obj).RoleName).toBe("Wardensec-Console");
    const statements = branches((consoleRole.Properties as Obj).Policies).flatMap((p) =>
      statementsOf((p as Obj).PolicyDocument),
    );
    const READS = ["logs:DescribeLogStreams", "logs:GetLogEvents"];
    for (const s of statements.filter((x) => x.Effect === "Allow")) {
      for (const action of patterns(s.Action)) {
        if (!/^logs:/.test(action)) continue;
        expect(READS, JSON.stringify(s)).toContain(action);
        expect(JSON.stringify(s.Resource), JSON.stringify(s)).toMatch(
          /^\{"Fn::Sub":"arn:\$\{AWS::Partition\}:logs:\$\{AWS::Region\}:\$\{AWS::AccountId\}:log-group:\$\{LedgerLogGroup\}:\*"\}$/,
        );
      }
    }
    // The setup page's role, which carried the AWS-published VPC execution policy, went with. Every role the edge still
    // creates writes nowhere near the ledger group.
    expect(principalsOf(edge).has("InstallRole")).toBe(false);
    for (const [id, statements] of principalsOf(edge)) expect(writesLedger(statements), id).toBe(false);
  });
});

// The authority alarm and the dead-man's one writer. `authority.alarm` in a run record is true when any critical
// authority code is present; this filter turns it into a page. It is a convenience path: the Witness's own alarms and
// the watchers are the independent ones.
describe("the authority alarm", () => {
  const filter = props(hub, "AuthorityAlarmFilter");
  const alarm = props(hub, "AuthorityAlarm");
  const transform = (filter.MetricTransformations as Obj[])[0] as Obj;

  it("counts records whose authority block says alarm, on this install's ledger group", () => {
    expect(filter.LogGroupName).toEqual({ Ref: "LedgerLogGroup" });
    expect(named(filter.FilterName)).toBe("wardensec-authority-alarm");
    expect(filter.FilterPattern).toBe("{ $.authority.alarm IS TRUE }");
    expect(transform).toMatchObject({ MetricNamespace: "Wardensec", MetricValue: "1", DefaultValue: 0 });
  });

  it("pages on one such record in an hour, and missing data is not a breach", () => {
    expect(named(alarm.AlarmName)).toBe("wardensec-authority-alarm");
    expect(alarm.MetricName).toEqual(transform.MetricName);
    expect(alarm).toMatchObject({
      Namespace: "Wardensec",
      Statistic: "Sum",
      Period: 3600,
      EvaluationPeriods: 1,
      Threshold: 1,
      ComparisonOperator: "GreaterThanOrEqualToThreshold",
      TreatMissingData: "notBreaching",
    });
    expect(alarm.AlarmActions).toEqual([HUB_PAGER]);
  });
});

describe("only the hub role writes the ledger group (authority design 3.4)", () => {
  // A stream of this install's ledger group, in any region and account the rendering chose.
  const LEDGER_STREAM = `arn:aws:logs:R:A:log-group:/wardensec/ledger/${INSTALL_ID}:log-stream:${INSTALL_ID}/x`;
  const list = (v: unknown): string[] => (Array.isArray(v) ? v.map(String) : v === undefined ? [] : [String(v)]);
  const glob = (pattern: string, value: string): boolean =>
    new RegExp(`^${pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*")}$`, "i").test(value);
  const regionless = (arn: string): string =>
    arn.replace(/^arn:aws:logs:[^:]*:[^:]*:/, "arn:aws:logs:R:A:").replace(/\$\{[^}]+\}/g, "*");
  // Ceilings, not grants: a permissions boundary and a VPC endpoint policy allow nothing by themselves.
  const boundaries = new Set<string>();
  const ceilings = new Map(
    Object.entries(resources(template("boundaries"))).flatMap(([id, resource]) => {
      const name = (resource.Properties as Obj | undefined)?.ManagedPolicyName;
      return resource.Type === "AWS::IAM::ManagedPolicy" && typeof name === "string" ? [[name, id] as const] : [];
    }),
  );
  for (const t of TEMPLATES) {
    for (const r of Object.values(resources(loadTemplate(t)))) {
      const b = JSON.stringify((r.Properties as Obj | undefined)?.PermissionsBoundary ?? null);
      for (const m of b.matchAll(/"Ref":"(\w+)"/g)) boundaries.add(`${t.name}/${m[1]}`);
      for (const match of b.matchAll(/:policy\/(Wardensec-Boundary[\w-]*)"/g)) {
        const id = ceilings.get(match[1] ?? "");
        if (id !== undefined) boundaries.add(`boundaries/${id}`);
      }
    }
  }

  it("grants logs:PutLogEvents on the ledger group to the hub role's own policy and to nothing else", () => {
    const holders: string[] = [];
    for (const d of sizedTemplateDocs()) {
      if (d.type === "AWS::EC2::VPCEndpoint" || boundaries.has(`${d.template}/${d.logicalId}`)) continue;
      const doc = d.doc as { Statement?: unknown };
      for (const s of ([] as Obj[]).concat((doc.Statement ?? []) as Obj[])) {
        if (s === undefined || s.Effect !== "Allow") continue;
        if (!list(s.Action).some((a) => glob(a, "logs:PutLogEvents"))) continue;
        if (!list(s.Resource).some((r) => glob(regionless(r), LEDGER_STREAM))) continue;
        holders.push(`${d.template}/${d.logicalId}/${String(s.Sid ?? "")}`);
      }
    }
    expect(holders).toEqual(["hub/ReadExtras/Ledger"]);
    // ReadExtras is the hub role's, and that role's alone.
    const attached = Object.entries(resources(hub)).filter(([, r]) =>
      JSON.stringify((r.Properties as Obj | undefined)?.ManagedPolicyArns ?? []).includes('"Ref":"ReadExtras"'),
    );
    expect(attached.map(([id]) => id)).toEqual(["HubRole"]);
  });

  // the grant names the stream and the state prefix by the install id, which is the instance id the scanner
  // writes under, so every run's ledger stream and state key of both profiles falls inside it.
  it("admits the ledger stream and the state keys of a full and a log run", () => {
    const v = INSTALL_VALUES as Record<string, string>;
    const id = InstanceId.parse(v.INSTALL_ID);
    const d = sizedTemplateDocs().find((x) => x.template === "hub" && x.logicalId === "ReadExtras");
    const stmts = ((d?.doc as { Statement?: Obj[] } | undefined)?.Statement ?? []) as Obj[];
    const grant = (sid: string): string[] => list(stmts.find((s) => s.Sid === sid)?.Resource);
    const run = RunId.parse("01M6Q0RP0SG7CEHAXVHJ6RMFRN");
    const group = `arn:aws:logs:${v.REGION}:${v.HUB_ACCT}:log-group:/wardensec/ledger/${id}`;
    for (const profile of ["full", "log"] as const) {
      const stream = `${group}:log-stream:${ledgerStreamName(id, run, profile)}`;
      expect(
        grant("Ledger").some((r) => glob(r, stream)),
        stream,
      ).toBe(true);
      const key = `arn:aws:s3:::${v.STATE_BUCKET}/${stateKeys.manifest({ instance_id: id, profile }, run)}`;
      expect(
        grant("State").some((r) => glob(r, key)),
        key,
      ).toBe(true);
    }
    // Another install's stream and prefix stay outside it.
    expect(grant("Ledger").some((r) => glob(r, `${group}:log-stream:zzzzzzzz/${run}`))).toBe(false);
    expect(grant("State").some((r) => glob(r, `arn:aws:s3:::${v.STATE_BUCKET}/wardensec/zzzzzzzz/x`))).toBe(false);
  });
});

// the notary's refusal alarm. Its metric is an embedded count in the notary's own log group, which more
// than one principal can write, so it may back a presence alarm and nothing else: added points can page, and no added
// point can silence it.
describe("the notary refusals alarm is a presence alarm on the notary's own count", () => {
  const r = resources(hub).NotaryRefusalsAlarm as Obj;
  const p = r.Properties as Obj;

  it("is wardensec-authority-notary-refusals, created with the notary", () => {
    expect(p.AlarmName).toBe("wardensec-authority-notary-refusals");
    expect(r.Condition).toBe("HasNotary");
  });

  it("pages on more than 50 refusals in 15 minutes, read from Wardensec/Notary NotaryRefused with no dimension", () => {
    expect(p).toMatchObject({
      Namespace: "Wardensec/Notary",
      MetricName: "NotaryRefused",
      Statistic: "Sum",
      Period: 900,
      EvaluationPeriods: 1,
      Threshold: 50,
      ComparisonOperator: "GreaterThanThreshold",
      TreatMissingData: "notBreaching",
    });
    expect(p.Dimensions).toBeUndefined();
    expect(p.AlarmActions).toEqual([HUB_PAGER]);
  });

  // the alarm says it in plain words; the runbook keeps the trust-class term.
  it("declares trust class presence, and its card says added points can page but never silence it", () => {
    expect(((r.Metadata as Obj).Wardensec as Obj).TrustClass).toBe("presence");
    expect(description(p)).toContain("added points can page but never silence it");
    expect(doc("runbooks/R-01.md")).toContain("wardensec-authority-notary-refusals");
    expect(doc("runbooks/R-01.md")).toMatch(/forged points can page but never silence/);
  });

  it("is the alarm the authority contract says the notary's refusal count feeds", async () => {
    const { CONTRACT } = await import("../src/authority/obs.contract.js");
    const refused = CONTRACT.metrics.find((m) => m.otel === "wardensec.notary.refused");
    expect(refused?.readers).toContain("alarm_presence");
    expect(refused?.source).toMatchObject({ kind: "emf", namespace: p.Namespace, metric_name: p.MetricName });
    expect((refused as { source: { group: string } }).source.group).toBe(
      ((resources(hub).NotaryLogGroup as Obj).Properties as Obj).LogGroupName,
    );
  });
});

// ---- the ledger `obs` block's five metric filters (.2) --------------------------------------
//
// Each pattern is the design's, plus one term every filter here carries: `$.msg NOT EXISTS`. The log encoder's fence
// admits any snake_case key, so a log line can carry `profile`, `state` or an `obs` object; it always carries `msg`, and
// a run record never does. With it, a line that is not a run record cannot move one of these metrics, wherever it is
// written. Proven with the one filter evaluator (src/testing/cwfilter.ts).
describe("the ledger obs block's six metric filters", () => {
  const RECORD_ONLY = "$.msg NOT EXISTS";
  const FILTERS = [
    {
      id: "ObservedFilter",
      name: "wardensec-observed",
      metric: "WardensecObserved",
      pattern: `{ $.profile = "full" && $.state != "FAILED" && $.obs.v = 1 && ${RECORD_ONLY} }`,
      value: "1",
      defaultValue: 0,
      unit: "Count",
    },
    {
      id: "RunIncompleteFilter",
      name: "wardensec-run-incomplete",
      metric: "WardensecRunIncomplete",
      pattern: `{ $.profile = "full" && $.state != "COMPLETE" && ${RECORD_ONLY} }`,
      value: "1",
      unit: "Count",
    },
    {
      id: "CoveragePctFilter",
      name: "wardensec-coverage-pct",
      metric: "WardensecCoveragePct",
      pattern: `{ $.profile = "full" && $.obs.coverage_pct >= 0 && ${RECORD_ONLY} }`,
      value: "$.obs.coverage_pct",
      unit: "Percent",
    },
    {
      id: "SelfCriticalNewFilter",
      name: "wardensec-self-critical-new",
      metric: "WardensecSelfCriticalNew",
      pattern: `{ $.obs.self_critical_new > 0 && ${RECORD_ONLY} }`,
      value: "$.obs.self_critical_new",
      unit: "Count",
    },
    {
      id: "NoticeNewFilter",
      name: "wardensec-notice-new",
      metric: "WardensecNoticeNew",
      pattern: `{ ($.obs.notice_new > 0 || $.obs.log_override IS TRUE) && ${RECORD_ONLY} }`,
      value: "1",
      unit: "Count",
    },
    {
      id: "UndeliveredNewFilter",
      name: "wardensec-undelivered-new",
      metric: "WardensecUndeliveredNew",
      pattern: `{ $.obs.undelivered_new > 0 && ${RECORD_ONLY} }`,
      value: "$.obs.undelivered_new",
      unit: "Count",
    },
  ] as const;
  const transformOf = (id: string): Obj => (props(hub, id).MetricTransformations as Obj[])[0] as Obj;
  const spec = (id: string) => {
    const f = props(hub, id);
    const t = transformOf(id);
    return {
      pattern: String(f.FilterPattern),
      value: String(t.MetricValue),
      ...(t.DefaultValue === undefined ? {} : { defaultValue: Number(t.DefaultValue) }),
    };
  };
  const OBS = {
    v: 1,
    health_integrity: "healthy",
    coverage_pct: 96,
    receipts_ok: 48,
    receipts_wanted: 50,
    died_runs: 0,
    self_critical_new: 0,
    notice_new: 0,
    undelivered_new: 0,
    log_override: false,
    gap: false,
    prev_after_sha256: null,
  };
  // A run record as the ledger writes it: canonical JSON of the parsed record.
  const record = (over: Record<string, unknown> = {}, obs: Record<string, unknown> | null = {}): string =>
    canonicalJson(
      RunLedgerRecord.parse({ ...ledgerRecord(), ...over, ...(obs === null ? {} : { obs: { ...OBS, ...obs } }) }),
    );
  const STATES = RunState.options;
  const PROFILES = ["full", "log"] as const;

  it("are the design's five and the delivery count, on this install's ledger group, unconditional, in the Warden namespace", () => {
    for (const f of FILTERS) {
      const r = resources(hub)[f.id] as Obj;
      expect(r.Type, f.id).toBe("AWS::Logs::MetricFilter");
      expect(r.Condition, f.id).toBeUndefined();
      const p = props(hub, f.id);
      expect(p.LogGroupName, f.id).toEqual({ Ref: "LedgerLogGroup" });
      expect(named(p.FilterName), f.id).toBe(f.name);
      expect(p.FilterPattern, f.id).toBe(f.pattern);
      expect((p.MetricTransformations as Obj[]).length, f.id).toBe(1);
      expect(transformOf(f.id), f.id).toEqual({
        MetricNamespace: "Wardensec",
        MetricName: f.metric,
        MetricValue: f.value,
        ...("defaultValue" in f ? { DefaultValue: f.defaultValue } : {}),
        Unit: f.unit,
      });
      // Every pattern parses under the evaluator, so every claim below is about the template's own text.
      expect(() => parseFilterPattern(f.pattern), f.id).not.toThrow();
    }
  });

  it("WardensecObserved has the state term of RanFilter: it counts exactly the runs RanFilter counts that carry the block", () => {
    const ran = spec("RanFilter");
    const observed = spec("ObservedFilter");
    for (const state of STATES)
      for (const profile of PROFILES) {
        const withBlock = record({ state, profile });
        expect(matchesLine(observed.pattern, withBlock), `${state} ${profile}`).toBe(
          matchesLine(ran.pattern, withBlock),
        );
        // Without the block the run is counted by RanFilter and not here: the difference obs-block-missing reads.
        expect(matchesLine(observed.pattern, record({ state, profile }, null)), `${state} ${profile} no obs`).toBe(
          false,
        );
      }
    // DefaultValue 0, so every record without the block still publishes a point: the series is never missing while
    // the scanner writes (closes CT T8).
    expect(observed.defaultValue).toBe(0);
    expect(publish(observed, [record({}, null)])).toEqual([0]);
  });

  it("WardensecRunIncomplete counts every full run that did not complete, and no log run", () => {
    const f = spec("RunIncompleteFilter");
    for (const state of STATES) {
      expect(matchesLine(f.pattern, record({ state })), state).toBe(state !== "COMPLETE");
      expect(matchesLine(f.pattern, record({ state, profile: "log" })), `${state} log`).toBe(false);
    }
  });

  it("WardensecCoveragePct carries the full run's percent, and skips an unknown one", () => {
    const f = spec("CoveragePctFilter");
    expect(publish(f, [record({}, { coverage_pct: 96 })])).toEqual([96]);
    expect(publish(f, [record({}, { coverage_pct: 0, receipts_ok: 0 })])).toEqual([0]);
    expect(publish(f, [record({}, { coverage_pct: -1, receipts_ok: -1, receipts_wanted: -1 })])).toEqual([]);
    expect(publish(f, [record({ profile: "log" }, { coverage_pct: 96 })])).toEqual([]);
    expect(publish(f, [record({}, null)])).toEqual([]);
  });

  it("WardensecSelfCriticalNew carries the count of new critical self codes, and nothing for none", () => {
    const f = spec("SelfCriticalNewFilter");
    expect(publish(f, [record({}, { self_critical_new: 2 })])).toEqual([2]);
    expect(publish(f, [record({ profile: "log" }, { self_critical_new: 1 })])).toEqual([1]);
    expect(publish(f, [record({}, { self_critical_new: 0 }), record({}, { self_critical_new: -1 })])).toEqual([]);
  });

  it("WardensecNoticeNew counts a run with a new notice code or the break-glass log level", () => {
    const f = spec("NoticeNewFilter");
    expect(publish(f, [record({}, { notice_new: 3 })])).toEqual([1]);
    expect(publish(f, [record({}, { log_override: true })])).toEqual([1]);
    expect(publish(f, [record({}, { notice_new: 0 }), record({}, { notice_new: -1 })])).toEqual([]);
  });

  it("WardensecUndeliveredNew carries the count of new delivery codes, from either profile, and nothing for none", () => {
    const f = spec("UndeliveredNewFilter");
    expect(publish(f, [record({}, { undelivered_new: 2 })])).toEqual([2]);
    expect(publish(f, [record({ profile: "log" }, { undelivered_new: 1 })])).toEqual([1]);
    expect(publish(f, [record({}, { undelivered_new: 0 }), record({}, { undelivered_new: -1 })])).toEqual([]);
  });

  it("reject every line the log and metric encoders can produce, whatever fields a caller passes", () => {
    const lines: string[] = [];
    const write = (l: string) => lines.push(l.trimEnd());
    // The worst a caller can pass: every key these filters read, with values that would match. The type fence refuses
    // these open strings, so only a cast gets them this far; the runtime fence admits them, which is the case proven.
    const forged = [
      {
        profile: "full",
        state: "DEGRADED",
        obs: { ...OBS, self_critical_new: 2, notice_new: 1, undelivered_new: 1, log_override: true },
      },
      { profile: "full", state: "COMPLETE", obs: { v: 1, coverage_pct: 50 } },
      { profile: "full", state: "FAILED" },
      { obs: { self_critical_new: 9, notice_new: 9, undelivered_new: 9, log_override: true } },
    ];
    for (const component of LINE_COMPONENTS) {
      const log = obsLine({ component, level: "debug", write, now: () => 0 });
      for (const event of LOG_EVENTS)
        for (const fields of forged)
          for (const level of ["debug", "info", "warn", "error"] as const) log[level](event, fields as never);
    }
    for (const f of FILTERS) emfLine({ namespace: "Wardensec/Telemetry", write, now: () => 0 })(f.metric, 1);
    expect(lines.length).toBeGreaterThan(LOG_EVENTS.length * forged.length);
    // The corpus does carry the fields: without the record-only term, a forged line would match.
    expect(matchesLine('{ $.profile = "full" && $.state != "COMPLETE" }', lines[0] as string)).toBe(true);
    for (const f of FILTERS) {
      const hit = lines.find((l) => matchesLine(f.pattern, l));
      expect(hit, `${f.id} matched ${hit}`).toBeUndefined();
    }
  });

  // The FILL case (closes CT T8): `wardensec-obs-block-missing` is FILL(ran, 0) - FILL(observed, 0), Sum >= 1 over a
  // day. A day of records without the block breaches; a day with it does not; a day with no record at all is the
  // dead-man's, not this alarm's.
  it("give the obs-block-missing difference a breach for a day of records without the block, and only then", () => {
    const ran = spec("RanFilter");
    const observed = spec("ObservedFilter");
    const day = (records: string[]) =>
      fill(sumOf(publish(ran, records)), 0) - fill(sumOf(publish(observed, records)), 0);
    const without = Array.from({ length: 4 }, () => record({}, null));
    const withBlock = Array.from({ length: 4 }, () => record());
    expect(day(without)).toBeGreaterThanOrEqual(1);
    expect(day(withBlock)).toBe(0);
    expect(day([...withBlock.slice(0, 3), record({}, null)])).toBe(1);
    expect(day([])).toBe(0);
    // A failed run is in neither series, and a log run's records are in neither.
    expect(day([record({ state: "FAILED" }, null), record({ profile: "log" }, null)])).toBe(0);
    // Without DefaultValue the observed series would be missing on such a day, and the difference would be no data.
    expect(sumOf(publish({ pattern: observed.pattern, value: "1" }, without))).toBeNull();
  });
});

// ---- every alarm's trust class ---------------------------------------------------------------------
//
// A Wardensec* metric can be fed by anyone who can write a log group (embedded metrics), so what an alarm proves
// depends on its shape. `aws`: an AWS/* metric. `presence`: fires on added points (a Sum at or over a line, or a
// Minimum under a floor, missing data not breaching), so forged points can page and never silence it. `convenience`:
// fires on absence or a difference of Wardensec* metrics, so forged points can silence it; its floor is the Witness
// and the AWS/Events anchor. `lock`: inside the Witness lock, declared only by a Witness template.
describe("every alarm declares the trust class its shape gives it", () => {
  const CLASSES = ["aws", "lock", "presence", "convenience"] as const;
  const shapeClass = (p: Obj): (typeof CLASSES)[number] | "unclassified" => {
    // metric math. A difference of Warden metrics fires on what is absent from one of them.
    if (Array.isArray(p.Metrics)) {
      const stats = (p.Metrics as Obj[]).filter((m) => m.MetricStat !== undefined);
      const namespaces = stats.map((m) => String(((m.MetricStat as Obj).Metric as Obj).Namespace));
      const raw = (p.Metrics as Obj[]).map((m) => m.Expression).find((e) => e !== undefined);
      const expr = raw !== null && typeof raw === "object" && !Array.isArray(raw) ? raw["Fn::Sub"] : raw;
      if (namespaces.every((n) => n.startsWith("AWS/"))) return "aws";
      const firesOnSilence = p.ComparisonOperator === "LessThanThreshold" && /\bFILL\(/.test(String(expr));
      return namespaces.every((n) => n.startsWith("Wardensec")) && (firesOnSilence || / - /.test(String(expr)))
        ? "convenience"
        : "unclassified";
    }
    const ns = String(p.Namespace ?? "");
    if (ns.startsWith("AWS/")) return "aws";
    if (!ns.startsWith("Wardensec")) return "unclassified";
    const op = String(p.ComparisonOperator);
    const above = op === "GreaterThanOrEqualToThreshold" || op === "GreaterThanThreshold";
    const below = op === "LessThanThreshold" || op === "LessThanOrEqualToThreshold";
    if (p.TreatMissingData === "breaching") return "convenience";
    if (above && p.Statistic === "Sum") return "presence";
    if (below && p.Statistic === "Minimum") return "presence";
    if (below && p.Statistic === "Sum") return "convenience";
    return "unclassified";
  };

  it("declares one of the four classes on every alarm of every template", () => {
    const seen: string[] = [];
    for (const t of TEMPLATES) {
      for (const [id, r] of alarmsOf(loadTemplate(t))) {
        const declared = ((r.Metadata as Obj | undefined)?.Wardensec as Obj | undefined)?.TrustClass;
        expect(CLASSES as readonly unknown[], `${t.name} ${id}`).toContain(declared);
        seen.push(`${t.name} ${id}`);
      }
    }
    expect(seen.length).toBeGreaterThanOrEqual(14);
  });

  it("declares the class the alarm's shape gives, never a stronger one", () => {
    for (const [template, id, p] of ALARMS) {
      const r = resources(template === "hub" ? hub : edge)[id] as Obj;
      const declared = ((r.Metadata as Obj).Wardensec as Obj).TrustClass;
      expect(declared, `${template} ${id}`).toBe(shapeClass(p));
    }
  });

  it("names the dead-man alarms convenience: their floor is the Witness and the AWS/Events anchor", () => {
    for (const id of ["DeadmanAlarm", "LogDeadmanAlarm"])
      expect((((resources(hub)[id] as Obj).Metadata as Obj).Wardensec as Obj).TrustClass, id).toBe("convenience");
  });
});

// ---- the five observability alarms, the notice topic and the saved queries (.2) -----------
//
// Missing data is never breaching for these five: silence belongs to the dead-man and the Witness, so one stopped
// scanner raises one page. Each threshold is the threshold table's row (src/obs/thresholds.ts), so the alarm and the
// Health check cannot disagree on where the line is.
describe("the five observability alarms", () => {
  const p = (id: string): Obj => props(hub, id);
  const alarm = (token: string) => OBS_ALARMS.find((a) => a.token === token) as (typeof OBS_ALARMS)[number];

  it("are the design's five, each named for the guard's alarm pattern and unconditional", () => {
    expect(OBS_ALARMS.map((a) => [a.token, a.name, a.topic, a.trust])).toEqual([
      ["self_critical_new", "wardensec-self-critical-new", "pager", "presence"],
      ["obs_block_missing", "wardensec-obs-block-missing", "notice", "convenience"],
      ["runs_incomplete", "wardensec-runs-incomplete", "notice", "presence"],
      ["coverage_low", "wardensec-coverage-low", "notice", "presence"],
      ["notice_new", "wardensec-notice-new", "notice", "presence"],
      ["undelivered_new", "wardensec-undelivered-new", "pager", "presence"],
    ]);
    for (const a of OBS_ALARMS) {
      const r = resources(hub)[a.id] as Obj;
      expect(r.Type, a.id).toBe("AWS::CloudWatch::Alarm");
      expect(r.Condition, a.id).toBeUndefined();
      expect(named(p(a.id).AlarmName), a.id).toBe(a.name);
      expect(((r.Metadata as Obj).Wardensec as Obj).TrustClass, a.id).toBe(a.trust);
      expect((ALARM_TOKENS as readonly string[]).includes(a.token), a.token).toBe(true);
      const topic = a.topic === "pager" ? HUB_PAGER : { Ref: "NoticeTopic" };
      expect(p(a.id).AlarmActions, a.id).toEqual([topic]);
      expect(p(a.id).OKActions, a.id).toEqual([topic]);
      expect(p(a.id).TreatMissingData, a.id).toBe("notBreaching");
    }
  });

  // Principle 6 for the delivery channels: when every channel is silenced or failing, REPORT_UNDELIVERED and
  // REPORT_WITHHELD ride the page channel, which is one of those channels. This alarm is their path that needs none of
  // them: the run record's count, the ledger filter, the pager topic.
  it("pages on a new delivery failure in an hour, through the pager topic rather than any delivery channel", () => {
    expect(p(alarm("undelivered_new").id)).toMatchObject({
      Namespace: "Wardensec",
      MetricName: "WardensecUndeliveredNew",
      Statistic: "Sum",
      Period: 3600,
      EvaluationPeriods: 1,
      Threshold: thresholdValue("alarm.undelivered_new"),
      ComparisonOperator: "GreaterThanOrEqualToThreshold",
      AlarmActions: [HUB_PAGER],
    });
    expect(String(p(alarm("undelivered_new").id).AlarmDescription)).toMatch(/R-obs-notify/);
  });

  it("pages on a new critical self code in an hour, so a standing one never swallows the next", () => {
    expect(p(alarm("self_critical_new").id)).toMatchObject({
      Namespace: "Wardensec",
      MetricName: "WardensecSelfCriticalNew",
      Statistic: "Sum",
      Period: 3600,
      EvaluationPeriods: 1,
      Threshold: thresholdValue("alarm.self_critical_new"),
      ComparisonOperator: "GreaterThanOrEqualToThreshold",
    });
  });

  it("notices a day of records without the block as FILL(ran, 0) - FILL(observed, 0)", () => {
    const a = p(alarm("obs_block_missing").id);
    expect(a.Namespace).toBeUndefined();
    expect(a.Metrics).toEqual([
      {
        Id: "ran",
        MetricStat: { Metric: { Namespace: "Wardensec", MetricName: "WardensecRan" }, Period: 86400, Stat: "Sum" },
        ReturnData: false,
      },
      {
        Id: "observed",
        MetricStat: {
          Metric: { Namespace: "Wardensec", MetricName: "WardensecObserved" },
          Period: 86400,
          Stat: "Sum",
        },
        ReturnData: false,
      },
      {
        Id: "missing",
        Expression: "FILL(ran, 0) - FILL(observed, 0)",
        Label: "runs without the obs block",
        ReturnData: true,
      },
    ]);
    expect(a).toMatchObject({
      EvaluationPeriods: 1,
      Threshold: thresholdValue("alarm.obs_block_missing"),
      ComparisonOperator: "GreaterThanOrEqualToThreshold",
    });
    // The two metrics are the dead-man's own and the observed filter's, as the template names them.
    const metricOf = (id: string) => ((props(hub, id).MetricTransformations as Obj[])[0] as Obj).MetricName as string;
    expect([metricOf("RanFilter"), metricOf("ObservedFilter")]).toEqual(["WardensecRan", "WardensecObserved"]);
  });

  it("notices two incomplete full runs in a day", () => {
    expect(p(alarm("runs_incomplete").id)).toMatchObject({
      Namespace: "Wardensec",
      MetricName: "WardensecRunIncomplete",
      Statistic: "Sum",
      Period: 86400,
      EvaluationPeriods: 1,
      Threshold: thresholdValue("alarm.runs_incomplete"),
      ComparisonOperator: "GreaterThanOrEqualToThreshold",
    });
  });

  it("notices coverage under the fail line in any hour of the interval plus the late grace", () => {
    expect(p(alarm("coverage_low").id)).toMatchObject({
      Namespace: "Wardensec",
      MetricName: "WardensecCoveragePct",
      Statistic: "Minimum",
      Period: COVERAGE_ALARM_PERIOD_S,
      EvaluationPeriods: { Ref: "CoverageEvaluationPeriods" },
      DatapointsToAlarm: 1,
      Threshold: asPct("coverage.reads.fail"),
      ComparisonOperator: "LessThanThreshold",
    });
    const parameter = (hub.Parameters as Record<string, Obj>).CoverageEvaluationPeriods as Obj;
    expect(parameter).toMatchObject({ Type: "Number", MinValue: 1, MaxValue: COVERAGE_ALARM_MAX_PERIODS });
    // The default is the shipped daily schedule's: ceil((86,400 + 2,700) / 3,600) = 25.
    expect(parameter.Default).toBe(
      coverageEvaluationPeriods(scheduleIntervalSeconds("0 6 * * *", new Date("2026-10-09T00:00:00Z")) ?? 0),
    );
    expect(coverageEvaluationPeriods(86_400)).toBe(Math.ceil((86_400 + RUN_LATE_GRACE_S) / 3600));
    expect(coverageEvaluationPeriods(3600)).toBe(2);
    // CloudWatch evaluates at most seven days: a longer interval is capped, never refused.
    expect(coverageEvaluationPeriods(30 * 86_400)).toBe(168);
    expect(COVERAGE_ALARM_PERIOD_S * COVERAGE_ALARM_MAX_PERIODS).toBe(7 * 86_400);
  });

  it("notices any new notice code or the break-glass log level in an hour", () => {
    expect(p(alarm("notice_new").id)).toMatchObject({
      Namespace: "Wardensec",
      MetricName: "WardensecNoticeNew",
      Statistic: "Sum",
      Period: 3600,
      EvaluationPeriods: 1,
      Threshold: thresholdValue("alarm.notice_new"),
      ComparisonOperator: "GreaterThanOrEqualToThreshold",
    });
  });

  it("feeds each alarm from the filter tools/alarms.ts names, and the constants equal the template", () => {
    for (const f of OBS_FILTERS) {
      const t = ((p(f.id).MetricTransformations as Obj[])[0] as Obj) ?? {};
      expect(
        [
          named(p(f.id).FilterName),
          p(f.id).FilterPattern,
          t.MetricNamespace,
          t.MetricName,
          t.MetricValue,
          t.DefaultValue,
          t.Unit,
        ],
        f.id,
      ).toEqual([f.name, f.pattern, "Wardensec", f.metric, f.value, f.defaultValue, f.unit]);
    }
    const metrics = new Set<string>(OBS_FILTERS.map((f) => f.metric));
    for (const a of OBS_ALARMS) {
      if (a.token === "obs_block_missing") continue;
      expect(metrics.has(String(p(a.id).MetricName)), a.id).toBe(true);
    }
  });
});

describe("the notice topic and its address", () => {
  // Subject changed: the topic policy still admits CloudWatch alone; the hub role publishes product mail by its own
  // identity grant, held exactly by the next test.
  it("is wardensec-notice, its policy admitting CloudWatch alone, in this account", () => {
    expect(named(props(hub, "NoticeTopic").TopicName)).toBe("wardensec-notice");
    const policy = props(hub, "NoticeTopicPolicy");
    expect(policy.Topics).toEqual([{ Ref: "NoticeTopic" }]);
    expect(policy.PolicyDocument).toEqual({
      Version: "2012-10-17",
      Statement: [
        {
          Sid: "Alarms",
          Effect: "Allow",
          Principal: { Service: "cloudwatch.amazonaws.com" },
          Action: "sns:Publish",
          Resource: { Ref: "NoticeTopic" },
          Condition: { StringEquals: { "aws:SourceAccount": { Ref: "AWS::AccountId" } } },
        },
      ],
    });
  });

  it("is the one topic the hub role may publish to: one grant, one resource, and the boundary names only it", () => {
    const publishes = (doc: unknown): Obj[] =>
      ((doc as Obj).Statement as Obj[]).filter((st) =>
        [st.Action].flat().some((a) => typeof a === "string" && (a === "sns:Publish" || a === "sns:*" || a === "*")),
      );
    const extras = publishes(props(hub, "ReadExtras").PolicyDocument);
    expect(extras).toEqual([
      { Sid: "NoticePublish", Effect: "Allow", Action: ["sns:Publish"], Resource: { Ref: "NoticeTopic" } },
    ]);
    // The boundary groups scoped grants by ARN. Only the SNS resource can match a publish request.
    const boundary = publishes(props(template("boundaries"), "Boundary").PolicyDocument);
    expect(boundary.map((st) => st.Effect)).toEqual(["Allow"]);
    expect([boundary[0]?.Action].flat().filter((a) => typeof a === "string" && a.startsWith("sns:"))).toEqual([
      "sns:Publish",
    ]);
    const snsResources = ([boundary[0]?.Resource].flat() as unknown[]).filter((r) =>
      JSON.stringify(r).includes(":sns:"),
    );
    expect(snsResources).toHaveLength(1);
    expect(JSON.stringify(snsResources[0])).toContain(":wardensec-notice");
    // The pager stays CloudWatch's and EventBridge's alone: no identity grant names it.
    expect(JSON.stringify(props(hub, "ReadExtras").PolicyDocument)).not.toContain("PagerTopic");
  });

  it("subscribes NoticeEmail by mail when it is set, a keeper parameter beside the pager's address", () => {
    const parameter = (hub.Parameters as Record<string, Obj>).NoticeEmail as Obj;
    expect(parameter).toMatchObject({
      Type: "String",
      Default: "",
      AllowedPattern: '^(|[^@\\s"]{1,64}@[a-z0-9.-]{1,253})$',
    });
    expect((hub.Conditions as Obj).CreateNoticeSubscription).toEqual({
      "Fn::Not": [{ "Fn::Equals": [{ Ref: "NoticeEmail" }, ""] }],
    });
    const sub = resources(hub).NoticeSubscription as Obj;
    expect(sub.Condition).toBe("CreateNoticeSubscription");
    expect(sub.Properties).toEqual({
      TopicArn: { Ref: "NoticeTopic" },
      Protocol: "email",
      Endpoint: { Ref: "NoticeEmail" },
      // the owner-only readback (audience=owner) is filtered out of every slot but the owner's.
      FilterPolicyScope: "MessageAttributes",
      FilterPolicy: { audience: [{ exists: false }] },
    });
    // Signed at genesis beside AlertEmail, in the fixed widening list.
    expect(ALARM_MAIL_PARAMS.map((x) => x.name)).toContain("NoticeEmail");
    expect(classify("NoticeEmail")).toMatchObject({ class: "keeper", effect: "widens" });
    expect(classify("NoticeEmail")?.ahead).toBeUndefined();
  });

  it("is sourced by the hub act from the setup answer, the pager's address when none was given", () => {
    expect(HUB_PARAMETERS.find((x) => x.name === "NoticeEmail")).toEqual({ name: "NoticeEmail", from: "noticeEmail" });
  });

  it("publishes the topic's ARN for the self-check that reads its subscription", () => {
    expect((hub.Outputs as Record<string, Obj>).NoticeTopicArn).toEqual({ Value: { Ref: "NoticeTopic" } });
  });
});

describe("the saved queries over the ledger group (observability 3.7.2)", () => {
  const owner = template("boundaries");
  it("are the four fixed texts, on this install's ledger group and nothing else", () => {
    expect(Object.values(resources(hub)).some((r) => r.Type === "AWS::Logs::QueryDefinition")).toBe(false);
    const defined = Object.entries(resources(owner)).filter(([, r]) => r.Type === "AWS::Logs::QueryDefinition");
    expect(defined.map(([id]) => id).sort()).toEqual(SAVED_QUERIES.map((q) => q.id).sort());
    for (const q of SAVED_QUERIES) {
      expect(props(owner, q.id), q.id).toEqual({
        Name: q.name,
        LogGroupNames: [{ Ref: "LedgerLogGroup" }],
        QueryString: q.text,
      });
    }
    expect(SAVED_QUERIES.map((q) => q.name)).toEqual([
      "wardensec/runs-by-state-30d",
      "wardensec/coverage-by-run",
      "wardensec/self-critical-new",
      "wardensec/notices",
    ]);
    // Fixed text: every query reads run records only, and names no input.
    for (const q of SAVED_QUERIES) {
      expect(q.text, q.name).toContain("not ispresent(msg)");
      expect(q.text, q.name).not.toMatch(/\$\{|\{\{/);
    }
  });
});

// The self-check compares what AWS returns with src/obs/plane.ts; these hold that file equal to the template, so a
// template edit that forgets the constants fails here, not as OBSERVE_ALARM_DRIFT on every estate.
describe("the plane constants the self-check compares with the estate", () => {
  const p = (id: string): Obj => props(hub, id);

  it("hold every alarm's rule equal to the template", () => {
    for (const a of OBS_ALARMS) {
      const t = p(a.id);
      const s = a.shape;
      if (s.metric !== undefined) {
        expect([t.Namespace, t.MetricName, t.Statistic, t.Period, t.Metrics, t.Dimensions, t.Unit], a.id).toEqual([
          s.metric.namespace,
          s.metric.name,
          s.metric.statistic,
          s.metric.period,
          undefined,
          undefined,
          undefined,
        ]);
      } else {
        const queries = (s.queries ?? []).map((q) => ({
          Id: q.id,
          ...(q.metric === undefined
            ? {}
            : {
                MetricStat: {
                  Metric: { Namespace: q.metric.namespace, MetricName: q.metric.name },
                  Period: q.metric.period,
                  Stat: q.metric.stat,
                },
              }),
          ...(q.expression === undefined ? {} : { Expression: q.expression }),
          ...(q.label === undefined ? {} : { Label: q.label }),
          ReturnData: q.returnData,
        }));
        expect(t.Metrics, a.id).toEqual(queries);
      }
      expect(t.EvaluationPeriods, a.id).toEqual(
        s.evaluationPeriods === null ? { Ref: "CoverageEvaluationPeriods" } : s.evaluationPeriods,
      );
      expect([t.DatapointsToAlarm, t.Threshold, t.ComparisonOperator, t.TreatMissingData], a.id).toEqual([
        s.datapointsToAlarm,
        s.threshold,
        s.comparison,
        s.treatMissingData,
      ]);
      // The template never disables actions; the self-check requires ActionsEnabled true.
      expect(t.ActionsEnabled, a.id).toBeUndefined();
    }
  });

  it("grant the hub role every read the self-check makes, inside the boundary's ceiling", () => {
    const actions = (doc: CfnValue): string[] =>
      ((doc as Obj).Statement as Obj[]).flatMap((st) =>
        st.Effect === "Allow" ? ((st.Action as string[] | string | undefined) ?? []) : [],
      ) as string[];
    const extras = actions(p("ReadExtras").PolicyDocument as CfnValue).map(String);
    const ceiling = (((props(template("boundaries"), "Boundary").PolicyDocument as Obj).Statement as Obj[]).find(
      (st) => st.Sid === "Ceiling",
    )?.Action ?? []) as string[];
    const admits = (a: string) =>
      ceiling.some((c) => new RegExp(`^${c.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*")}$`).test(a));
    for (const action of Object.values(OBSERVE_APIS)) {
      expect(extras, action).toContain(action);
      expect(admits(action), action).toBe(true);
    }
  });
});

// ---- Defend -----------------------------------------------------------------------------
//
// The verifier's own dead-man reads a filter on the group only it can write; AWS writes the second one. The eight counts
// on the same group are dashboard-only: forged points could move them, so no alarm reads them.
describe("Defend's dead-man, invocation alarm and dashboard counts (DF-S32)", () => {
  const defend = template("defend");
  const res = resources(defend);
  const p = (id: string): Obj => props(defend, id);
  const COUNTS = [
    "Applied",
    "Reverted",
    "Refused",
    "RevertFailed",
    "Deviation",
    "SweepMs",
    "ConfirmFailed",
    "ConfirmLatencyMs",
    "HoldsPending",
  ].map((n) => `WardensecDefend${n}`);
  const transform = (id: string): Obj => (p(id).MetricTransformations as Obj[])[0] as Obj;

  it("counts only healthy ticks, on the verifier's own ledger group", () => {
    expect(p("TickFilter").LogGroupName).toEqual({ Ref: "LedgerDefendLogGroup" });
    expect(p("LedgerDefendLogGroup").LogGroupName).toBe("/wardensec/ledger-defend");
    const spec = { pattern: String(p("TickFilter").FilterPattern), value: String(transform("TickFilter").MetricValue) };
    const lines = [
      '{"kind":"tick","healthy":true,"ms":812}',
      '{"kind":"tick","healthy":false,"failed":["head"],"ms":90}',
      '{"kind":"tick","healthy":"true"}',
      '{"kind":"applied","healthy":true}',
      "tick healthy true",
    ];
    expect(publish(spec, lines)).toEqual([1]);
    expect(transform("TickFilter")).toMatchObject({
      MetricNamespace: "Wardensec/Defend",
      MetricName: "WardensecDefendTick",
    });
  });

  it("pages after five minutes without one, missing data breaching, as a convenience alarm naming its trusted paths", () => {
    const r = res.DeadmanAlarm as Obj;
    const a = r.Properties as Obj;
    expect(a.AlarmName).toBe("wardensec-defend-deadman");
    expect([a.Namespace, a.MetricName, a.Statistic, a.Period, a.EvaluationPeriods, a.Threshold]).toEqual([
      "Wardensec/Defend",
      "WardensecDefendTick",
      "Sum",
      60,
      5,
      1,
    ]);
    expect([a.ComparisonOperator, a.TreatMissingData]).toEqual(["LessThanThreshold", "breaching"]);
    const meta = (r.Metadata as Obj).Wardensec as Obj;
    expect(meta.TrustClass).toBe("convenience");
    expect(meta.TrustedPaths).toEqual(["wardensec-defend-invocations", "C11"]);
    // The trusted path it names is an alarm of this template.
    expect(alarmsOf(defend).map(([, x]) => (x.Properties as Obj).AlarmName)).toContain("wardensec-defend-invocations");
  });

  it("pages when AWS counts fewer invocations of the live alias than the sweep rule alone makes", () => {
    const r = res.InvocationsAlarm as Obj;
    const a = r.Properties as Obj;
    expect(((r.Metadata as Obj).Wardensec as Obj).TrustClass).toBe("aws");
    expect([a.Namespace, a.MetricName, a.Statistic, a.ComparisonOperator, a.TreatMissingData]).toEqual([
      "AWS/Lambda",
      "Invocations",
      "Sum",
      "LessThanThreshold",
      "breaching",
    ]);
    expect(a.Dimensions).toEqual([
      { Name: "FunctionName", Value: "wardensec-defend" },
      { Name: "Resource", Value: "wardensec-defend:live" },
    ]);
    // rate(1 minute) gives Period / 60 invocations a period; the threshold sits below that with room for one late tick.
    expect(p("SweepRule").ScheduleExpression).toBe("rate(1 minute)");
    expect(Number(a.Threshold)).toBeLessThan(Number(a.Period) / 60);
    expect(((res.ErrorsAlarm as Obj).Metadata as Obj).Wardensec).toEqual({ TrustClass: "aws" });
  });

  it("draws nine counts no alarm in any template reads", () => {
    const filters = Object.entries(res).filter(([, r]) => r.Type === "AWS::Logs::MetricFilter");
    const names = filters.map(([id]) => String(transform(id).MetricName));
    expect(names.filter((n) => n !== "WardensecDefendTick").sort()).toEqual([...COUNTS].sort());
    for (const t of TEMPLATES)
      for (const [, r] of alarmsOf(loadTemplate(t))) {
        const text = JSON.stringify(r.Properties);
        for (const c of COUNTS) expect(text.includes(`"${c}"`), `${t.name} alarms on ${c}`).toBe(false);
      }
  });

  it("collides with no other template's log group, filter or metric", () => {
    const groups = new Map<string, string>();
    const metrics = new Map<string, string>();
    for (const t of TEMPLATES) {
      for (const [id, r] of Object.entries(resources(loadTemplate(t)))) {
        const q = (r.Properties ?? {}) as Obj;
        if (r.Type === "AWS::Logs::LogGroup") {
          const name = named(q.LogGroupName);
          expect(groups.get(name), `${t.name} ${id} ${name}`).toBeUndefined();
          groups.set(name, t.name);
        }
        if (r.Type === "AWS::Logs::MetricFilter")
          for (const m of q.MetricTransformations as Obj[]) {
            const key = `${String(m.MetricNamespace)}/${String(m.MetricName)}`;
            const owner = metrics.get(key);
            expect(owner === undefined || owner === t.name, `${key} in ${t.name} and ${owner}`).toBe(true);
            metrics.set(key, t.name);
          }
      }
    }
    expect(groups.get("/wardensec/ledger-defend")).toBe("defend");
    expect(groups.get(`/wardensec/ledger/${INSTALL_ID}`)).toBe("hub");
    // Every Defend filter reads the Defend group, and every Wardensec/Defend metric is this template's.
    for (const [id, r] of Object.entries(res))
      if (r.Type === "AWS::Logs::MetricFilter") expect(p(id).LogGroupName, id).toEqual({ Ref: "LedgerDefendLogGroup" });
    for (const [key, owner] of metrics) if (key.startsWith("Wardensec/Defend/")) expect(owner, key).toBe("defend");
  });
});

// ---- the lane cannot be silenced quietly (5.) ------------------------------------------
describe("the lane's alarms and watchers", () => {
  const global = template("hub-global");
  const meta = (t: CfnObject, id: string): string | undefined =>
    (((resources(t)[id] as Obj).Metadata as Obj | undefined)?.Wardensec as Obj | undefined)?.TrustClass as
      | string
      | undefined;

  it("pages on a lane queue whose oldest message is past 15 minutes, on AWS's own metric", () => {
    for (const [id, queue] of [
      ["LaneStalledAlarm", "wardensec-lane"],
      ["LanePriorityStalledAlarm", "wardensec-lane-priority"],
    ] as const) {
      const p = props(hub, id);
      expect(meta(hub, id), id).toBe("aws");
      expect(p).toMatchObject({
        Metrics: [
          {
            Id: "m1",
            ReturnData: false,
            MetricStat: {
              Metric: {
                Namespace: "AWS/SQS",
                MetricName: "ApproximateAgeOfOldestMessage",
                Dimensions: [{ Name: "QueueName", Value: queue }],
              },
              Stat: "Maximum",
              Period: 300,
            },
          },
          {
            Id: "age",
            ReturnData: true,
            Expression: { "Fn::Sub": `IF(EPOCH(m1) < \${SilenceCountsFrom} + 3600, 0, m1)` },
          },
        ],
        TreatMissingData: "notBreaching",
        Threshold: 900,
        ComparisonOperator: "GreaterThanThreshold",
        AlarmActions: [HUB_PAGER],
        OKActions: [HUB_PAGER],
      });
      expect(resources(hub)[id]?.Condition, id).toBeUndefined();
    }
  });

  it("pages when the bus rule matched more than the lane queue was sent, for fifteen minutes", () => {
    const p = props(hub, "LaneUndeliveredAlarm");
    expect(meta(hub, "LaneUndeliveredAlarm")).toBe("aws");
    const metrics = p.Metrics as Obj[];
    const stat = (id: string) => ((metrics.find((m) => m.Id === id) as Obj).MetricStat as Obj).Metric as Obj;
    expect(stat("matched")).toEqual({
      Namespace: "AWS/Events",
      MetricName: "MatchedEvents",
      Dimensions: [
        { Name: "EventBusName", Value: "wardensec-trail" },
        { Name: "RuleName", Value: "wardensec-lane-in" },
      ],
    });
    expect(stat("sent")).toEqual({
      Namespace: "AWS/SQS",
      MetricName: "NumberOfMessagesSent",
      Dimensions: [{ Name: "QueueName", Value: "wardensec-lane" }],
    });
    expect(metrics.filter((m) => m.ReturnData === true).map((m) => m.Expression)).toEqual([
      "FILL(matched, 0) + FILL(ecr_matched, 0) + FILL(recon_matched, 0) - FILL(sent, 0)",
    ]);
    expect(p).toMatchObject({ EvaluationPeriods: 3, DatapointsToAlarm: 3, Threshold: 0 });
  });

  it("watches every edit of the forwarders, the trail bus and the lane queues", () => {
    const fwd = props(global, "ForwarderWatcherRule");
    expect(resources(global).ForwarderWatcherRule?.Condition).toBe("InGlobalRegion");
    expect(fwd.Name).toBe("wardensec-watch-forwarders");
    expect(JSON.stringify(fwd.EventPattern)).toContain('{"prefix":"wardensec-trail"}');
    for (const verb of ["PutRule", "DeleteRule", "DisableRule", "PutTargets", "RemoveTargets"]) {
      expect(JSON.stringify(fwd.EventPattern), verb).toContain(`"${verb}"`);
    }
    const lane = JSON.stringify(props(hub, "LaneWatcherRule").EventPattern);
    for (const s of [
      '"eventBusName":["wardensec-trail"]',
      '"/wardensec-lane"',
      '"/wardensec-lane-priority"',
      '"SetQueueAttributes"',
    ]) {
      expect(lane, s).toContain(s);
    }
    expect(props(hub, "LaneWatcherRule").Targets).toMatchObject([{ Arn: HUB_PAGER, Id: "pager" }]);
  });
});

// The install gate's embedded counts live in /wardensec/gate, which more than one principal can write. The only alarm
// that reads Wardensec/Gate is the drift alarm, a presence alarm (forged points can page, never silence it); the
// sweep-silent alarm reads the scheduler's own AWS/Scheduler count instead of the gate's SweepCompleted, so nothing a
// function writes can hold it quiet. No health check reads the namespace.
describe("the install gate's alarms read Wardensec/Gate only for presence", () => {
  it("keeps the bootstrap marker out of the templates' policy conditions", () => {
    const markerRead = /(?:aws|iam):(?:Principal|Resource|Request)Tag\/wardensec:gate-bootstrap/i;
    const readers = TEMPLATES.flatMap((entry) =>
      extractPolicyDocuments(loadTemplate(entry))
        .filter((policy) => markerRead.test(JSON.stringify(policy.doc)))
        .map(({ logicalId, path }) => `${entry.name}/${logicalId}.${path}`),
    );
    expect(readers).toEqual([]);
  });

  it("backs the existing bootstrap alarm with failed closure and declares no unused gate conditions", () => {
    const gate = template("gate");
    const alarm = props(gate, "GateBootstrapNarrowedAlarm");
    expect(alarm.MetricName).toBe("BootstrapCloseFailed");
    expect(alarm.AlarmDescription).toContain(
      "could not close the expired first-install window after the first signature",
    );
    const body = JSON.stringify(gate);
    const unused = Object.keys(gate.Conditions as Obj).filter((condition) => {
      const name = JSON.stringify(condition);
      return ![`"Condition":${name}`, `"Fn::Condition":${name}`, `"Fn::If":[${name},`].some((reference) =>
        body.includes(reference),
      );
    });
    expect(unused).toEqual([]);
  });

  it("lets only wardensec-gate-drift read Wardensec/Gate, as a presence alarm", () => {
    const readers: string[] = [];
    for (const t of TEMPLATES) {
      for (const [id, r] of alarmsOf(loadTemplate(t))) {
        const p = r.Properties as Obj;
        const namespaces = Array.isArray(p.Metrics)
          ? (p.Metrics as Obj[]).map((m) =>
              String(((m.MetricStat as Obj | undefined)?.Metric as Obj | undefined)?.Namespace),
            )
          : [String(p.Namespace)];
        if (!namespaces.includes("Wardensec/Gate")) continue;
        readers.push(`${t.name} ${id}`);
        if (
          [
            "GateSweepRefused",
            "ReconcileDrift",
            "GateBellRefused",
            "BootstrapCloseFailed",
            "BaseAdminActPending",
          ].includes(String(p.MetricName))
        ) {
          expect(p.Dimensions, id).toEqual([{ Name: "InstallId", Value: { Ref: "InstallId" } }]);
        }
        expect(p.Statistic, id).toBe("Sum");
        expect(p.ComparisonOperator, id).toBe("GreaterThanOrEqualToThreshold");
        expect(p.TreatMissingData, id).toBe("notBreaching");
        expect(((r.Metadata as Obj).Wardensec as Obj).TrustClass, id).toBe("presence");
      }
    }
    // The reconcile's drift count is the second reader, a presence alarm like the first. (B13): a bell and a sweep that
    // keep refusing are the third and fourth, presence alarms too. The failure to close an expired marker after genesis
    // is the fifth. A signed base value a day unapplied is the sixth. A refused cluster record, the seventh.
    // A deploy window left attached with no live lease past an hour, the eighth. A function's catch-all, the ninth.
    expect(readers.sort()).toEqual([
      "gate GateBaseAdminPendingAlarm",
      "gate GateBellRefusingAlarm",
      "gate GateBootstrapNarrowedAlarm",
      "gate GateClusterRecordRefusedAlarm",
      "gate GateDeployWindowStaleAlarm",
      "gate GateDriftAlarm",
      "gate GateFoldFailedAlarm",
      "gate GateReconcileDriftAlarm",
      "gate GateSweepRefusingAlarm",
    ]);
  });

  it("watches the bell through AWS's own counts: its schedule's attempts and errors, and its rule's failures", () => {
    // The bell's schedule is in its own group, so the sweep keeps the head-uninvoked alarm quiet; a disabled bell
    // schedule must page on its own.
    const gate = loadTemplate(TEMPLATES.find((t) => t.name === "gate") as Template);
    const by = new Map(alarmsOf(gate));
    const want: [string, string, string, string, string, Obj[]][] = [
      [
        "GateBellSilentAlarm",
        "AWS/Scheduler",
        "InvocationAttemptCount",
        "LessThanThreshold",
        "breaching",
        [{ Name: "ScheduleGroup", Value: "wardensec-gate-bell" }],
      ],
      [
        "GateBellTargetErrorsAlarm",
        "AWS/Scheduler",
        "TargetErrorCount",
        "GreaterThanOrEqualToThreshold",
        "notBreaching",
        [{ Name: "ScheduleGroup", Value: "wardensec-gate-bell" }],
      ],
      [
        "GateBellRuleFailedAlarm",
        "AWS/Events",
        "FailedInvocations",
        "GreaterThanOrEqualToThreshold",
        "notBreaching",
        [{ Name: "RuleName", Value: "wardensec-gate-bell" }],
      ],
    ];
    for (const [id, ns, metric, op, missing, dims] of want) {
      const a = by.get(id) as Obj | undefined;
      expect(a, id).toBeDefined();
      const p = (a as Obj).Properties as Obj;
      expect([p.Namespace, p.MetricName, p.ComparisonOperator, p.TreatMissingData, p.Dimensions], id).toEqual([
        ns,
        metric,
        op,
        missing,
        dims,
      ]);
      expect((((a as Obj).Metadata as Obj).Wardensec as Obj).TrustClass, id).toBe("aws");
    }
    // The names the alarms watch are the bell's own: its schedule group and its rule.
    const props = (id: string) => (gate.Resources as Record<string, Obj>)[id]?.Properties as Obj;
    expect(props("BellScheduleGroup").Name).toBe("wardensec-gate-bell");
    expect(props("BellOnRecord").Name).toBe("wardensec-gate-bell");
    // Every drifted parameter is counted under ReconcileDrift, the metric the head writes (src/gate/handler.ts).
    expect(((by.get("GateReconcileDriftAlarm") as Obj).Properties as Obj).MetricName).toBe("ReconcileDrift");
  });

  it("watches the sweep through AWS's own scheduler count, breaching when it is missing", () => {
    const gate = loadTemplate(TEMPLATES.find((t) => t.name === "gate") as Template);
    const silent = alarmsOf(gate).find(([id]) => id === "GateSweepSilentAlarm")?.[1] as Obj;
    expect((silent.Properties as Obj).Namespace).toBe("AWS/Scheduler");
    expect((silent.Properties as Obj).TreatMissingData).toBe("breaching");
    expect(((silent.Metadata as Obj).Wardensec as Obj).TrustClass).toBe("aws");
  });

  it("pages when the sweep's invocation fails, the head errors, or nothing invokes the head (D-G9 fix)", () => {
    // An attempt count alone stays green with the permission removed or the target moved: these read the landing.
    const gate = loadTemplate(TEMPLATES.find((t) => t.name === "gate") as Template);
    const by = new Map(alarmsOf(gate));
    const want: [string, string, string, string, string][] = [
      [
        "GateSweepTargetErrorsAlarm",
        "AWS/Scheduler",
        "TargetErrorCount",
        "GreaterThanOrEqualToThreshold",
        "notBreaching",
      ],
      ["GateHeadErrorsAlarm", "AWS/Lambda", "Errors", "GreaterThanOrEqualToThreshold", "notBreaching"],
      ["GateHeadUninvokedAlarm", "AWS/Lambda", "Invocations", "LessThanThreshold", "breaching"],
    ];
    for (const [id, ns, metric, op, missing] of want) {
      const a = by.get(id) as Obj | undefined;
      expect(a, id).toBeDefined();
      const p = (a as Obj).Properties as Obj;
      expect([p.Namespace, p.MetricName, p.ComparisonOperator, p.TreatMissingData], id).toEqual([
        ns,
        metric,
        op,
        missing,
      ]);
      expect((((a as Obj).Metadata as Obj).Wardensec as Obj).TrustClass, id).toBe("aws");
    }
    for (const id of ["GateHeadErrorsAlarm", "GateHeadUninvokedAlarm"]) {
      expect(((by.get(id) as Obj).Properties as Obj).Dimensions, id).toEqual([
        { Name: "FunctionName", Value: "wardensec-gate" },
        { Name: "Resource", Value: "wardensec-gate:live" },
      ]);
    }
  });

  // Silencing raises an alarm: a signed wardensec-base value waiting on the administrator pages after a bounded day, not
  // only as a Needs you row. The head counts it each reconcile; resolving writes no count, so the alarm clears.
  it("pages on a signed base value still unapplied in every hour of a day, and clears when no count is written", () => {
    const gate = loadTemplate(TEMPLATES.find((t) => t.name === "gate") as Template);
    const p = (new Map(alarmsOf(gate)).get("GateBaseAdminPendingAlarm") as Obj).Properties as Obj;
    expect(p).toMatchObject({
      AlarmName: "wardensec-gate-base-admin-pending",
      Namespace: "Wardensec/Gate",
      MetricName: "BaseAdminActPending",
      Statistic: "Sum",
      Period: 3600,
      EvaluationPeriods: 24,
      DatapointsToAlarm: 24,
      Threshold: 1,
      ComparisonOperator: "GreaterThanOrEqualToThreshold",
      TreatMissingData: "notBreaching",
    });
    expect(Number(p.Period) * Number(p.EvaluationPeriods)).toBe(86_400);
  });

  // A deploy window attached with no live lease for more than an hour is an operation still running past an hour, or a
  // detach that keeps failing; either way role/Wardensec-Deploy holds its grant. The head counts it on every bell and
  // sweep ring while it lasts, so one count pages and an hour without one clears.
  it("pages on a deploy window left attached past an hour, its words naming where the stacks are said", async () => {
    // The metric is the one the distribution contract declares for the head's stale count.
    const { CONTRACT } = await import("../src/release/obs.contract.js");
    const declared = CONTRACT.metrics.find((m) => m.otel === "wardensec.gate.deploy_window_stale")?.source;
    const DEPLOY_WINDOW_STALE = declared !== undefined && "metric_name" in declared ? declared.metric_name : null;
    expect(DEPLOY_WINDOW_STALE).toBe("DeployWindowStale");
    const { IDLE_STALE_SECONDS } = await import("../src/install/deploy-window.js");
    const gate = loadTemplate(TEMPLATES.find((t) => t.name === "gate") as Template);
    const r = new Map(alarmsOf(gate)).get("GateDeployWindowStaleAlarm") as Obj;
    expect(r, "GateDeployWindowStaleAlarm").toBeDefined();
    expect(((r.Metadata as Obj).Wardensec as Obj).TrustClass).toBe("presence");
    const p = r.Properties as Obj;
    expect(p).toMatchObject({
      AlarmName: "wardensec-gate-deploy-window-stale",
      Namespace: "Wardensec/Gate",
      MetricName: DEPLOY_WINDOW_STALE,
      Statistic: "Sum",
      Period: 900,
      EvaluationPeriods: 1,
      Threshold: 1,
      ComparisonOperator: "GreaterThanOrEqualToThreshold",
      TreatMissingData: "notBreaching",
    });
    // the alarm reads this install's points, which the head emits with its InstallId.
    expect(p.Dimensions).toEqual([{ Name: "InstallId", Value: { Ref: "InstallId" } }]);
    expect(p.DatapointsToAlarm).toBeUndefined();
    // The same pager every other gate alarm pages through.
    expect(p.AlarmActions).toEqual(
      ((new Map(alarmsOf(gate)).get("GateBaseAdminPendingAlarm") as Obj).Properties as Obj).AlarmActions,
    );
    expect(p.AlarmActions).toEqual([{ Ref: "PagerTopic" }]);
    expect(Number(p.Period) * Number(p.EvaluationPeriods)).toBeLessThanOrEqual(900);
    expect(IDLE_STALE_SECONDS).toBe(3600);
    const words = description(p);
    expect(words.length).toBeLessThanOrEqual(1024);
    for (const w of [
      "Wardensec-Deploy",
      "more than an hour",
      "install_gate.deploy_window_stale",
      "/wardensec/gate",
      "each stack still in progress or not read, with its Region",
      "says none is and the detach is failing",
      "Runbook: R-01",
      // the first read is a command, and the all-clear is promised.
      "warden setup window-status",
      "warden setup recover --clear-stale-window",
      "warden setup recover --window",
      "An all-clear follows",
    ])
      expect(words, w).toContain(w);
    // Pages and clears through the same pager. Its actions stay on through the first install: the install's close
    // may change the gate role and nothing else (src/gate/mode.ts narrowingChanges, tools/gate-hosting.test.ts).
    expect(p.OKActions).toEqual([{ Ref: "PagerTopic" }]);
    expect(p.ActionsEnabled).toBeUndefined();
    expect(doc("runbooks/R-01.md")).toContain("wardensec-gate-deploy-window-stale");
    expect(doc("runbooks/R-01.md")).toContain("install_gate.deploy_window_stale");
  });

  it("declares the gate's counts dashboard-only, from the gate's unguarded group", async () => {
    // The reconcile's drift count also feeds its presence alarm, and nothing more.
    const { CONTRACT } = await import("../src/release/obs.contract.js");
    const gate = CONTRACT.metrics.filter((m) => m.source.kind === "emf" && m.source.namespace === "Wardensec/Gate");
    // (B13): the refused bell and sweep counts feed their own presence alarms, and nothing more.
    const presence = [
      "wardensec.gate.reconcile_drift",
      "wardensec.gate.bell_refused",
      "wardensec.gate.sweep_refused",
      "wardensec.gate.bootstrap_close_failed",
      "wardensec.gate.base_admin_pending",
      "wardensec.gate.cluster_record_refused",
      "wardensec.gate.deploy_window_stale",
      "wardensec.gate.fold_failed",
    ];
    expect(gate.map((m) => m.otel).sort()).toEqual([
      "wardensec.gate.answered",
      "wardensec.gate.base_admin_pending",
      "wardensec.gate.bell_refused",
      "wardensec.gate.bootstrap_close_failed",
      "wardensec.gate.cluster_record_refused",
      "wardensec.gate.deploy_window_stale",
      "wardensec.gate.fold_failed",
      "wardensec.gate.reconcile_drift",
      "wardensec.gate.refused",
      "wardensec.gate.sweep_refused",
    ]);
    for (const m of gate) {
      expect(m.readers).toEqual(presence.includes(m.otel) ? ["dashboard", "alarm_presence"] : ["dashboard"]);
      expect(m.source).toMatchObject({ group: "/wardensec/gate", guarded: false });
    }
  });
});

describe("first-install paging", () => {
  it("orders all gate alarms after the Pager topic policy", () => {
    const gate = template("gate");
    expect(props(gate, "PagerTopic").TopicName).toBe("wardensec-pager");
    expect(props(gate, "PagerTopicPolicy").Topics).toEqual([{ Ref: "PagerTopic" }]);
    expect(props(gate, "PagerSubscription")).toEqual({
      TopicArn: { Ref: "PagerTopic" },
      Protocol: "email",
      Endpoint: { Ref: "PagerEmail" },
    });
    for (const [id, alarm] of alarmsOf(gate)) {
      expect(alarm.DependsOn, id).toBe("PagerTopicPolicy");
      expect((alarm.Properties as Obj).AlarmActions, id).toEqual([{ Ref: "PagerTopic" }]);
    }
  });

  it("limits Pager payloads to fixed text and the specified event fields", () => {
    const pagerTargets = (t: CfnObject, arn: CfnValue) =>
      Object.entries(resources(t)).flatMap(([id, resource]) =>
        (((resource.Properties as Obj)?.Targets ?? []) as Obj[])
          .filter((target) => JSON.stringify(target.Arn) === JSON.stringify(arn))
          .map((target) => [id, target] as const),
      );
    const targets = [
      ...pagerTargets(hub, HUB_PAGER),
      ...pagerTargets(template("hub-global"), { Ref: "GlobalPagerTopic" }),
      ...pagerTargets(template("defend"), HUB_PAGER),
      ...pagerTargets(edge, { "Fn::If": ["HasPagerTopic", { Ref: "PagerTopicArn" }, { Ref: "EdgeTopic" }] }),
    ];
    expect(targets.length).toBeGreaterThan(10);
    for (const [id, target] of targets) {
      expect(Object.keys(target).sort(), id).toEqual(["Arn", "Id", "InputTransformer"]);
      const transformer = target.InputTransformer as Obj;
      const message = JSON.parse(String(transformer.InputTemplate)) as string;
      const fields =
        id === "LaneWatcherRule"
          ? ["resource", "bus", "rule", "queue"]
          : id === "SbomWatcherRule"
            ? ["resource", "role"]
            : [];
      if (!fields.length) {
        expect(Object.keys(transformer), id).toEqual(["InputTemplate"]);
        expect(message, id).not.toMatch(/arn:|\$\.|<[^>]*>|\b\d{12}\b|@/);
        continue;
      }
      expect(Object.keys(transformer).sort(), id).toEqual(["InputPathsMap", "InputTemplate"]);
      const keys = ["account", "region", "eventName", "time", "actor", "principal", "service", ...fields].sort();
      expect(Object.keys(transformer.InputPathsMap as Obj).sort(), id).toEqual(keys);
      expect([...message.matchAll(/<([^>]+)>/g)].map((m) => m[1]).sort(), id).toEqual(keys);
      expect(message, id).not.toMatch(/arn:|\$\.|\b\d{12}\b|@/);
    }
  });
});
