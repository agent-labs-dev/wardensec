import { expect, it } from "vitest";
import { emfLine } from "./emf.js";

it("emits the metric in the alarm's install dimension", () => {
  const lines: string[] = [];
  emfLine({ namespace: "Wardensec/Gate", installId: "abcd2345", write: (line) => lines.push(line) })("KubeDrift", 1);
  expect(JSON.parse(lines[0] ?? "")).toMatchObject({
    InstallId: "abcd2345",
    KubeDrift: 1,
    _aws: { CloudWatchMetrics: [{ Namespace: "Wardensec/Gate", Dimensions: [[], ["InstallId"]] }] },
  });
});
