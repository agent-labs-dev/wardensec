import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { CATALOG } from "../src/obs/catalog.js";
import { asPct } from "../src/obs/thresholds.js";
import { alarmTable } from "./alarms.js";
import type { CfnValue } from "./cfn.js";
import { ROOT } from "./policy-docs.js";

// The `wardensec-health` dashboard (.2), generated from the alarm table (tools/alarms.ts) and the metric catalogue
// (src/obs/catalog.ts) and held equal to the hub template by tools/dashboard.test.ts.

export const DASHBOARD_NAME = "wardensec-health";
const HUB_FILE = "infra/cloudformation/wardensec-hub.yaml";
// The DashboardBody property, from its key to the blank line that ends the resource.
const BODY_BLOCK = /^ {6}DashboardBody: !Sub[^\n]*\n[\s\S]*?(?=\n\n)/m;
// The Fn::Sub variable that holds the ARNs of the hub alarms behind one template condition.
export const CONDITIONAL_VAR_PREFIX = "AlarmsIf";

// The signer's health is AWS/Lambda and the edge target groups; it has no listener of its own.
export const SIGNER_FUNCTION = "wardensec-signer";
export const EDGE_TARGET_GROUPS = ["wardensec-edge-con", "wardensec-edge-sgn"] as const;

// The AWS metrics the dashboard may plot. Each says only whether a Warden component answers, never what it found.
export const AWS_DASHBOARD_METRICS = Object.freeze([
  { namespace: "AWS/Lambda", metric: "Invocations" },
  { namespace: "AWS/Lambda", metric: "Errors" },
  { namespace: "AWS/Lambda", metric: "Duration" },
  { namespace: "AWS/Lambda", metric: "Throttles" },
  { namespace: "AWS/ApplicationELB", metric: "HealthyHostCount" },
]);

// biome-ignore lint/suspicious/noTemplateCurlyInString: a CloudFormation Sub, not JavaScript
const REGION = "${AWS::Region}";
// biome-ignore lint/suspicious/noTemplateCurlyInString: a CloudFormation Sub, not JavaScript
const ARN_PREFIX = "arn:${AWS::Partition}:cloudwatch:${AWS::Region}:${AWS::AccountId}:alarm:";

type Widget = Record<string, unknown>;

function metricWidget(
  x: number,
  y: number,
  title: string,
  metrics: unknown[],
  stat: string,
  period: number,
  extra: Record<string, unknown> = {},
): Widget {
  return {
    type: "metric",
    x,
    y,
    width: 12,
    height: 6,
    properties: { title, region: REGION, view: "timeSeries", stat, period, metrics, ...extra },
  };
}

function healthySearch(group: string): string {
  return `SEARCH('{AWS/ApplicationELB,LoadBalancer,TargetGroup} MetricName="HealthyHostCount" ${group}', 'Minimum', 300)`;
}

// Every wardensec-* alarm of the install templates (.2): the edge stack's and the hub's that always exist, and, by
// condition, the hub's that exist only behind one.
export function dashboardAlarms(): { always: string[]; byCondition: Map<string, string[]> } {
  const always: string[] = [];
  const byCondition = new Map<string, string[]>();
  for (const a of alarmTable()) {
    if (!a.name.startsWith("wardensec-")) continue;
    if (a.condition === undefined) always.push(a.name);
    else if (a.template === "hub" || a.template === "defend") {
      // The hub receives the signed Defend setting after the verifier and its dependent stacks are ready.
      const condition = a.template === "defend" && a.condition === "DefendActive" ? "DefendOn" : a.condition;
      byCondition.set(condition, [...(byCondition.get(condition) ?? []), a.name]);
    } else throw new Error(`a conditional ${a.template} alarm the dashboard cannot reference: ${a.name}`);
  }
  return { always, byCondition };
}

export function dashboard(): { widgets: Widget[] } {
  const { always } = dashboardAlarms();
  // Catalogue members proven oracle-safe, by the embedded namespace they are published under. None is yet.
  const safe = CATALOG.filter((m) => m.oracleSafe);
  const widgets: Widget[] = [
    metricWidget(
      0,
      0,
      "Runs per hour, by profile",
      [
        ["Wardensec", "WardensecRan", { label: "full" }],
        ["Wardensec", "WardensecRan-log", { label: "log" }],
      ],
      "Sum",
      3600,
    ),
    metricWidget(
      12,
      0,
      "Coverage of wanted reads, percent",
      [["Wardensec", "WardensecCoveragePct", { label: "full run" }]],
      "Minimum",
      3600,
      {
        yAxis: { left: { min: 0, max: 100 } },
        annotations: { horizontal: [{ label: "fail line", value: asPct("coverage.reads.fail") }] },
      },
    ),
    metricWidget(
      0,
      6,
      "Runs a day: with the obs block, and incomplete",
      [
        ["Wardensec", "WardensecObserved", { label: "with the block" }],
        ["Wardensec", "WardensecRunIncomplete", { label: "incomplete" }],
      ],
      "Sum",
      86400,
    ),
    metricWidget(
      12,
      6,
      "Console and signer healthy hosts",
      EDGE_TARGET_GROUPS.map((g, i) => [{ expression: healthySearch(g), id: `hosts${i}`, label: g }]),
      "Minimum",
      300,
    ),
    metricWidget(
      0,
      12,
      "Signer function",
      [
        ["AWS/Lambda", "Invocations", "FunctionName", SIGNER_FUNCTION, { stat: "Sum" }],
        ["AWS/Lambda", "Errors", "FunctionName", SIGNER_FUNCTION, { stat: "Sum" }],
        ["AWS/Lambda", "Throttles", "FunctionName", SIGNER_FUNCTION, { stat: "Sum" }],
        ["AWS/Lambda", "Duration", "FunctionName", SIGNER_FUNCTION, { stat: "Maximum" }],
      ],
      "Sum",
      300,
    ),
    ...safe.map((m, i) =>
      metricWidget(
        12 * (i % 2),
        18 + 6 * Math.floor(i / 2),
        m.otel,
        [["Wardensec/Telemetry", m.otel]],
        "Maximum",
        3600,
      ),
    ),
    {
      type: "alarm",
      x: 12,
      y: 12,
      width: 12,
      height: 6,
      properties: { title: "Warden alarms", alarms: always.map((name) => `${ARN_PREFIX}${name}`) },
    },
  ];
  return { widgets };
}

// The body as the template holds it: one line of JSON for Fn::Sub, which fills in the three pseudo parameters and, at
// the end of the alarm-status list, one variable per condition (dashboardVars).
export function dashboardBody(): string {
  const body = JSON.stringify(dashboard());
  const { always, byCondition } = dashboardAlarms();
  const list = JSON.stringify(always.map((name) => `${ARN_PREFIX}${name}`));
  const holes = [...byCondition.keys()].map((c) => `\${${CONDITIONAL_VAR_PREFIX}${c}}`).join("");
  const at = body.indexOf(`"alarms":${list}`);
  if (at < 0 || body.indexOf(`"alarms":${list}`, at + 1) >= 0 || always.length === 0)
    throw new Error("the alarm-status list is not where the generator expects it");
  return body.replace(`"alarms":${list}`, () => `"alarms":${list.slice(0, -1)}${holes}]`);
}

// The Fn::Sub variables: for each condition, its alarms' ARNs (each led by a comma) when it holds, else nothing.
export function dashboardVars(): Record<string, CfnValue> {
  const out: Record<string, CfnValue> = {};
  for (const [cond, names] of dashboardAlarms().byCondition) {
    const arns = names.map((name) => `,"${ARN_PREFIX}${name}"`).join("");
    out[`${CONDITIONAL_VAR_PREFIX}${cond}`] = { "Fn::If": [cond, { "Fn::Sub": arns }, ""] };
  }
  return out;
}

// The DashboardBody property as the hub template spells it.
export function dashboardYaml(): string {
  const lines = ["      DashboardBody: !Sub", "        - |-", `          ${dashboardBody()}`];
  const vars = Object.entries(dashboardVars());
  if (vars.length === 0) lines.push("        - {}");
  vars.forEach(([name, v], i) => {
    const [cond, sub] = (v as { "Fn::If": [string, { "Fn::Sub": string }, string] })["Fn::If"];
    lines.push(
      `${i === 0 ? "        - " : "          "}${name}: !If [${cond}, !Sub ${JSON.stringify(sub["Fn::Sub"])}, ""]`,
    );
  });
  return lines.join("\n");
}

export interface PlottedMetric {
  namespace: string;
  metric: string;
  dimensions: Record<string, string>;
}

// Every metric a body's widgets plot: each metric row, and each SEARCH expression's namespace and metric name.
export function plottedMetrics(body: { widgets: Record<string, unknown>[] }): PlottedMetric[] {
  const out: PlottedMetric[] = [];
  for (const w of body.widgets) {
    if (w.type !== "metric") continue;
    const rows = ((w.properties as Record<string, unknown>).metrics ?? []) as unknown[][];
    for (const row of rows) {
      const head = row[0];
      if (typeof head === "object" && head !== null) {
        const expr = String((head as Record<string, unknown>).expression ?? "");
        const m = /^SEARCH\('\{([^,}]+)[^}]*\} MetricName="([^"]+)"/.exec(expr);
        if (m === null) throw new Error(`an expression the dashboard does not model: ${expr}`);
        out.push({ namespace: m[1] as string, metric: m[2] as string, dimensions: {} });
        continue;
      }
      const parts = row.filter((p) => typeof p === "string") as string[];
      const [namespace, metric, ...dims] = parts;
      const dimensions: Record<string, string> = {};
      for (let i = 0; i + 1 < dims.length; i += 2) dimensions[dims[i] as string] = dims[i + 1] as string;
      out.push({ namespace: namespace as string, metric: metric as string, dimensions });
    }
  }
  return out;
}

export function main(argv: readonly string[], root = ROOT): number {
  const path = join(root, HUB_FILE);
  const text = readFileSync(path, "utf8");
  const found = BODY_BLOCK.exec(text);
  if (found === null) {
    process.stderr.write(`gen-dashboard: no dashboard body in ${HUB_FILE}\n`);
    return 1;
  }
  const want = dashboardYaml();
  if (argv.includes("--write")) {
    if (found[0] !== want)
      writeFileSync(
        path,
        text.replace(BODY_BLOCK, () => want),
      );
    return 0;
  }
  if (found[0] !== want) {
    process.stderr.write("gen-dashboard: the hub template's dashboard differs; run with --write\n");
    return 1;
  }
  return 0;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) process.exitCode = main(process.argv.slice(2));
