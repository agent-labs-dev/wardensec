import { writeFileSync } from "node:fs";
import { chartValues, readChart, renderChart } from "../src/chart/render.js";

const chart = readChart(new URL("../charts/wardensec", import.meta.url).pathname);
const gateRole = renderChart(chart, chartValues(chart)).objects.find(
  (o) => o.kind === "ClusterRole" && (o.metadata as { name: string }).name === "wardensec-gate",
);
if (gateRole === undefined || !Array.isArray(gateRole.rules)) throw new Error("The chart did not render the gate role");
writeFileSync(
  new URL("../src/collectors/k8s/gate-role.json", import.meta.url),
  `${JSON.stringify({ name: (gateRole.metadata as { name: string }).name, rules: gateRole.rules }, null, 2)}\n`,
);
