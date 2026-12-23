import { type ChartFiles, chartValues, readChart, renderChart } from "../../chart/render.js";
import type { Named } from "./detection.js";

// The chart's reference render: the chart rendered with its own values.yaml.

/** Every rendered manifest of the chart's reference render, by name, in file order. */
export function referenceManifests(chart: ChartFiles): Named<Buffer>[] {
  const rendered = renderChart(chart, chartValues(chart));
  return [...rendered.files.entries()].map(([file, text]) => ({
    name: `templates/${file}`,
    bytes: Buffer.from(text, "utf8"),
  }));
}

/** The reference render of the chart directory at `dir` (the vendor build). */
export function chartManifests(dir: string): Named<Buffer>[] {
  return referenceManifests(readChart(dir));
}
