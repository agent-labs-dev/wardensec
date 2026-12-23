// Wire names, derived from the catalogue (.1). Every input is a catalogue entry, never estate text.

import type { MetricDef, Unit } from "./catalog.js";
import type { LabelKey } from "./labels.js";

const OTEL = /^wardensec(\.[a-z0-9]+(_[a-z0-9]+)*)+$/;
const PREFIX = "wardensec.";

// The Prometheus suffix of each unit. A unit in braces names what is counted and adds nothing.
const UNIT_SUFFIX: Readonly<Record<Unit, string>> = {
  s: "_seconds",
  By: "_bytes",
  "1": "_ratio",
  USD: "_usd",
  "{run}": "",
  "{cell}": "",
  "{call}": "",
  "{token}": "",
  "{finding}": "",
  "{act}": "",
  "{series}": "",
  "{event}": "",
};

// A gauge that holds a point in time, in seconds since the epoch. Its source name ends in `timestamp` or `start_time`.
const EPOCH = /(^|[._])(timestamp|start_time)$/;

export function isEpochGauge(def: Pick<MetricDef, "otel" | "kind" | "unit">): boolean {
  return def.kind === "gauge" && def.unit === "s" && EPOCH.test(def.otel);
}

// The fixed reason a source name is refused. Never the name: names come from the catalogue, but a refusal message is a
// constant all the same.
function check(def: Pick<MetricDef, "otel" | "kind" | "unit">): void {
  if (!OTEL.test(def.otel)) throw new Error("metric source name outside ^wardensec(\\.[a-z0-9_]+)+$");
  if (def.otel.startsWith(`${PREFIX}wardensec`)) throw new Error("metric source name repeats wardensec");
  if (EPOCH.test(def.otel) && !isEpochGauge(def)) throw new Error("an epoch name is a gauge in seconds");
  if (/[._]total$/.test(def.otel)) throw new Error("a source name never ends in total; counters derive it");
  if (!Object.hasOwn(UNIT_SUFFIX, def.unit)) throw new Error("metric unit outside the closed list");
}

// Prometheus: dots become underscores, then the unit suffix (unless the name already ends with it), then `_total` for a
// counter.
export function promName(def: Pick<MetricDef, "otel" | "kind" | "unit">): string {
  check(def);
  let name = def.otel.replaceAll(".", "_");
  const suffix = UNIT_SUFFIX[def.unit];
  if (suffix !== "" && !name.endsWith(suffix)) name += suffix;
  if (def.kind === "counter") name += "_total";
  return name;
}

// Every series name an exposition writes for the metric.
export function promSeriesNames(def: Pick<MetricDef, "otel" | "kind" | "unit">): string[] {
  const name = promName(def);
  return def.kind === "histogram" ? [`${name}_bucket`, `${name}_sum`, `${name}_count`] : [name];
}

// A Prometheus label name is the key itself.
export function promLabelName(key: LabelKey): string {
  return key;
}

// Embedded metrics live in their own namespace, so a filter metric and an embedded series never share a name.
export const EMF_NAMESPACE = "Wardensec/Telemetry";

const camel = (snake: string): string =>
  snake
    .split(/[._]/)
    .filter((p) => p !== "")
    .map((p) => p.charAt(0).toUpperCase() + p.slice(1))
    .join("");

// The embedded-metric name: the source name without `wardensec.`, in CamelCase.
export function emfName(def: Pick<MetricDef, "otel" | "kind" | "unit">): string {
  check(def);
  return camel(def.otel.slice(PREFIX.length));
}

// Dimension names whose CamelCase alone would be ambiguous. Embedded lines say `RunState`, never `state`.
export const EMF_DIMENSION_OVERRIDES: Readonly<Partial<Record<LabelKey, string>>> = Object.freeze({
  state: "RunState",
});

// The embedded-metric dimension name of a label key: CamelCase, so never `state` or `profile`.
export function emfDimension(key: LabelKey): string {
  return EMF_DIMENSION_OVERRIDES[key] ?? camel(key);
}

// OTLP carries the source name and its unit unchanged.
export function otlpName(def: Pick<MetricDef, "otel" | "kind" | "unit">): string {
  check(def);
  return def.otel;
}

export interface MetricNames {
  otel: string;
  prom: string;
  emf: string;
}

export function metricNames(def: Pick<MetricDef, "otel" | "kind" | "unit">): MetricNames {
  return { otel: otlpName(def), prom: promName(def), emf: emfName(def) };
}
