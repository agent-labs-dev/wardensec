// The vulnerability step of the full-pipeline harness.

import type { Advisory } from "../advisories/format.js";
import type { EvidenceRecord, IsoDateTime, JsonValue } from "../model/index.js";
import { type NormaliseContext, normaliseEvidence } from "../normalise/evidence.js";
import type { FactInput } from "../vulns/facts.js";
import type { HereEvidence } from "../vulns/here.js";
import {
  contentHash,
  type ImageRow,
  imageRaw,
  type PackageRow,
  type PlatformRow,
  packageRaw,
  platformRaw,
} from "../vulns/inventory.js";
import { type FeedRecord, indexFeed, matchAll, type PackageComponent } from "../vulns/match/index.js";
import { purlIdentity } from "../vulns/purl.js";
import { RECEIPT_SOURCES } from "../vulns/receipts.js";
import type { VulnBlindRow, VulnItem, VulnLifeFact, VulnUpdate, VulnView } from "../vulns/view.js";
import { buildItem, type RefEvidence } from "../vulns/view-build.js";

export interface FullPipeVulnResource {
  row: PackageRow;
  /** The component's artefact hash and install path, as an SBOM export gives them. */
  hash?: string;
  path?: string;
  running?: FactInput["running"];
  graph?: FactInput["graph"];
  power?: FactInput["power"];
  /** GuardDuty evidence on the resource, by the finding's id as the estate's GuardDuty pages carry it. */
  evidence?: readonly (HereEvidence & { finding_id: string })[];
  first_seen_running?: string;
  held?: boolean;
  corroborated?: boolean;
}

/**
 * The record a lifecycle fact or an update stands on: one the day's pages produced (by its raw stable id: a cluster's
 * ARN, an image id, a function's ARN), or an inventory row of this day by its place in the lists below.
 */
export type VulnRef =
  | { kind: "eks.cluster" | "ec2.image" | "lambda.function"; id: string }
  | { platform: number }
  | { image: number }
  | { package: number };

type DistributiveOmit<T, K extends keyof T> = T extends unknown ? Omit<T, K> : never;

export interface FullPipeVulns {
  /** The advisories the day's feed holds, each under the feed identity the store would index it by. */
  feed: readonly { identity: string; advisory: Advisory }[];
  resources: readonly FullPipeVulnResource[];
  /** Platform and image rows (an engine, an operating system, a running image) the lifecycle facts stand on. */
  platforms?: readonly PlatformRow[];
  images?: readonly ImageRow[];
  /** V-048: lifecycle facts, with the dates already merged (src/vulns/lifecycle.ts). */
  lifecycle?: readonly { at: VulnRef; fact: Omit<VulnLifeFact, "eid"> }[];
  /** V-049: pending AWS updates and missing patches. */
  updates?: readonly { at: VulnRef; update: DistributiveOmit<VulnUpdate, "eid"> }[];
  /** V-050: resources the scanner cannot see into. */
  blind?: readonly { at: VulnRef; row: DistributiveOmit<VulnBlindRow, "eid"> }[];
}

export interface VulnStageInput {
  vulns: FullPipeVulns;
  ctx: Omit<NormaliseContext, "region" | "source">;
  account: string;
  regions: readonly string[];
  /** Evidence the other steps produced: where a GuardDuty finding's record is found. */
  evidence: readonly EvidenceRecord[];
  keyed: (v: string) => string;
}

const QUIET_POWER = { admin_paths: 0, jewels: 0, data_stores: 0, privileged_workload: false } as const;

export function vulnStage(i: VulnStageInput): { records: EvidenceRecord[]; view: VulnView } {
  const region = i.regions[0] ?? "global";
  const feed: FeedRecord[] = i.vulns.feed.map((f, n) => ({
    identity: f.identity,
    advisory: f.advisory,
    cite: { file_sha256: "f".repeat(64), index: n },
  }));
  const records: EvidenceRecord[] = [];
  const inventories = [];
  const spec = new Map<string, { r: FullPipeVulnResource; record: EvidenceRecord }>();
  for (const r of i.vulns.resources) {
    const raw = packageRaw(r.row);
    const p = purlIdentity(r.row);
    if (raw === null || p === null) continue;
    const n = normaliseEvidence("sw.package", raw as unknown as Record<string, JsonValue>, {
      ...i.ctx,
      region,
      source: { api: "ssm:GetInventory", page: 1, response_sha256: "a".repeat(64) },
    });
    if (!n.ok) continue;
    records.push(n.record);
    const component: PackageComponent = {
      kind: "package",
      purl: p,
      ...(r.path === undefined ? {} : { path: r.path }),
      ...(r.hash === undefined ? {} : { hash: r.hash }),
      source: r.row.source,
      reported_by: r.row.reported_by,
    };
    inventories.push({
      resource: r.row.resource,
      receipt: contentHash([r.row]),
      packages: [component],
      platforms: [],
    });
    spec.set(r.row.resource, { r, record: n.record });
  }
  const platformRecords = (i.vulns.platforms ?? []).map((row) => {
    const raw = platformRaw(row);
    const n =
      raw === null
        ? null
        : normaliseEvidence("sw.platform", raw as unknown as Record<string, JsonValue>, {
            ...i.ctx,
            region,
            source: { api: "eks:DescribeClusterVersions", page: 1, response_sha256: "b".repeat(64) },
          });
    return n?.ok === true ? n.record : undefined;
  });
  const imageRecords = (i.vulns.images ?? []).map((row) => {
    const raw = imageRaw(row);
    const n =
      raw === null
        ? null
        : normaliseEvidence("sw.image", raw as unknown as Record<string, JsonValue>, {
            ...i.ctx,
            region,
            source: { api: "ecr:DescribeImages", page: 1, response_sha256: "d".repeat(64) },
          });
    return n?.ok === true ? n.record : undefined;
  });
  for (const r of [...platformRecords, ...imageRecords]) if (r !== undefined) records.push(r);
  const resolve = (ref: VulnRef): EvidenceRecord | undefined => {
    if ("platform" in ref) return platformRecords[ref.platform];
    if ("image" in ref) return imageRecords[ref.image];
    if ("package" in ref) return spec.get(i.vulns.resources[ref.package]?.row.resource ?? "")?.record;
    return i.evidence.find((x) => x.kind === ref.kind && x.resource.stable_id_h === i.keyed(ref.id));
  };
  const lifecycle: VulnLifeFact[] = [];
  for (const l of i.vulns.lifecycle ?? []) {
    const rec = resolve(l.at);
    if (rec !== undefined) lifecycle.push({ ...l.fact, eid: rec.eid });
  }
  const updates: VulnUpdate[] = [];
  for (const u of i.vulns.updates ?? []) {
    const rec = resolve(u.at);
    if (rec !== undefined) updates.push({ ...u.update, eid: rec.eid } as VulnUpdate);
  }
  const blind: VulnBlindRow[] = [];
  for (const b of i.vulns.blind ?? []) {
    const rec = resolve(b.at);
    if (rec !== undefined) blind.push({ ...b.row, eid: rec.eid } as VulnBlindRow);
  }
  const items: VulnItem[] = [];
  for (const m of matchAll(inventories, indexFeed(feed))) {
    const s = spec.get(m.resource);
    const adv = i.vulns.feed.find((f) => f.advisory.id === m.advisory)?.advisory;
    if (s === undefined || adv === undefined) continue;
    const evidence: RefEvidence[] = [];
    for (const e of s.r.evidence ?? []) {
      const rec = i.evidence.find(
        (x) => x.kind === "guardduty.finding" && x.resource.stable_id_h === i.keyed(e.finding_id),
      );
      if (rec === undefined) continue;
      const { finding_id: _id, ...ev } = e;
      evidence.push({ ...ev, ref: rec.eid });
    }
    items.push(
      buildItem(m, {
        advisory: adv,
        running: s.r.running ?? "running",
        evidence,
        graph: s.r.graph ?? { complete: true, internet: [] },
        power: s.r.power ?? QUIET_POWER,
        ...(s.r.first_seen_running === undefined ? {} : { first_seen_running: s.r.first_seen_running }),
        eid: s.record.eid,
        path: [],
        held: s.r.held ?? false,
        corroborated: s.r.corroborated ?? false,
      }),
    );
  }
  const cells = i.regions.flatMap((reg) =>
    RECEIPT_SOURCES.map((s) => ({
      cell: `vuln.${s}`,
      account: i.account,
      region: reg,
      status: "OK" as const,
    })),
  );
  return {
    records,
    view: {
      items,
      code: [],
      cells,
      ...(lifecycle.length === 0 ? {} : { lifecycle }),
      ...(updates.length === 0 ? {} : { updates }),
      ...(blind.length === 0 ? {} : { blind }),
    },
  };
}

export type { IsoDateTime };
