import { fileURLToPath } from "node:url";
import { expect, it } from "vitest";
import { parseAllDocuments } from "yaml";
import { eksAccessManifest } from "../src/setup/eks-access.js";
import { policyVariableIssues } from "./admission-policy-variables.js";
import { packChart } from "./release/chart-pack.js";

it("keeps the administrator's install and upgrade policies free of variable declarations", () => {
  const chart = fileURLToPath(new URL("../charts/wardensec", import.meta.url));
  const { tgz, tgzSha256 } = packChart(chart, 1);
  const image = (digit: string) => `registry.invalid/wardensec@sha256:${digit.repeat(64)}`;
  const outgoing = { sha256: "a".repeat(64), image: image("1") };
  for (const previous of [undefined, outgoing]) {
    const manifest = eksAccessManifest(tgz, tgzSha256, "abcdefgh", "1.32", image("2"), "b".repeat(64), previous);
    const objects = parseAllDocuments(manifest).map((doc) => doc.toJS());
    expect(objects.some((o) => o.kind === "ValidatingAdmissionPolicy")).toBe(true);
    expect(policyVariableIssues(objects)).toEqual([]);
  }
});
