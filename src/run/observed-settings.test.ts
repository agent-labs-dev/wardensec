import { expect, it } from "vitest";
import { ReadonlyMapView } from "../intel/store.js";
import { evidence } from "../model/__fixtures__/samples.js";
import type { EvidenceKind, EvidenceRecord } from "../model/evidence.js";
import type { Eid } from "../model/primitives.js";
import { observedSettings } from "./observed-settings.js";

const base = evidence();

it("reports dated audit settings by cluster", () => {
  const org = {
    ...base,
    kind: "cloudtrail.trail",
    material: { IsOrganizationTrail: true, IsMultiRegionTrail: true, Status: { IsLogging: true } },
  } satisfies EvidenceRecord;
  const cluster = (name: string, enabled: boolean, eid: Eid, collector_run_id = base.collector_run_id) =>
    ({
      ...base,
      eid,
      collector_run_id,
      kind: "eks.cluster",
      source: { ...base.source, api: "eks:DescribeCluster", region: "us-west-2", cluster: name },
      material: { logging: { clusterLogging: [{ enabled, types: ["audit"] }] } },
    }) satisfies EvidenceRecord;
  const on = cluster("reader", true, "e/111111111111");
  const off = cluster("archive", false, "e/222222222222");
  const old = cluster("old", false, "e/333333333333", "01J9Q3ZK2M7HX8ABCDEFGHJKMP");
  const features = observedSettings({
    run_id: base.collector_run_id,
    profile: "full",
    evidence: new ReadonlyMapView([org, on, off, old].map((row) => [row.eid, row])),
    byKind: new ReadonlyMapView<EvidenceKind, readonly Eid[]>([
      ["cloudtrail.trail", [org.eid]],
      ["eks.cluster", [on.eid, off.eid, old.eid]],
    ]),
  });
  expect(features.map((row) => [row.title, row.state])).toEqual([
    ["Multi-Region organization trail", "on"],
    ["EKS audit logging: ‹reader›", "on"],
    ["EKS audit logging: ‹archive›", "off"],
  ]);
  expect(features.filter((row) => row.how !== "").map((row) => row.title)).toEqual(["EKS audit logging: ‹archive›"]);
});
