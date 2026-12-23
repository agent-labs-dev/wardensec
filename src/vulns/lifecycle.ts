// Lifecycle dates, merged (7).

import type { Eid, IsoDate } from "../model/index.js";
import type { VulnLifeFact } from "./view.js";

export interface AwsDates {
  support_ends?: IsoDate | undefined;
  extended_ends?: IsoDate | undefined;
}

/** A lifecycle advisory's dates for one target (format.ts `Affect.lifecycle`). */
export interface FeedDates {
  eol: IsoDate;
  extended?: IsoDate | undefined;
}

export interface Merged {
  support_ends?: IsoDate;
  extended_ends?: IsoDate;
  /** `aws` when AWS gave the end of standard support (the date that decides most checks), else `feed`. */
  source: "aws" | "feed";
}

/** The merged dates, or undefined when neither side gave one. */
export function mergeLifecycle(aws: AwsDates | undefined, feed: FeedDates | undefined): Merged | undefined {
  const support = aws?.support_ends ?? feed?.eol;
  const extended = aws?.extended_ends ?? feed?.extended;
  if (support === undefined && extended === undefined) return undefined;
  return {
    ...(support === undefined ? {} : { support_ends: support }),
    ...(extended === undefined ? {} : { extended_ends: extended }),
    source:
      aws?.support_ends !== undefined || (aws?.extended_ends !== undefined && support === undefined) ? "aws" : "feed",
  };
}

// ---- the run's producers ----
//
// What the platform collectors read about support becomes one VulnLifeFact per resource, on the evidence record of the
// resource's platform row.

type Exposure = VulnLifeFact["exposure"];

// The UTC day of an AWS timestamp ("2026-07-29T00:00:00.000Z"), checked character by character: YYYY-MM-DD.
function dayOf(iso: string | null | undefined): IsoDate | undefined {
  if (typeof iso !== "string" || iso.length < 10) return undefined;
  for (let i = 0; i < 10; i++) {
    const c = iso.charCodeAt(i);
    const ok = i === 4 || i === 7 ? c === 0x2d : c >= 0x30 && c <= 0x39;
    if (!ok) return undefined;
  }
  return iso.slice(0, 10) as IsoDate;
}

function datesOf(
  standard: string | null,
  extended: string | null,
): Partial<Pick<VulnLifeFact, "support_ends" | "extended_ends" | "source">> {
  const m = mergeLifecycle({ support_ends: dayOf(standard), extended_ends: dayOf(extended) }, undefined);
  if (m === undefined) return {};
  return {
    source: m.source,
    ...(m.support_ends === undefined ? {} : { support_ends: m.support_ends }),
    ...(m.extended_ends === undefined ? {} : { extended_ends: m.extended_ends }),
  };
}

/** An EKS cluster's support, as the eks collector joins DescribeClusterVersions to the cluster (eks-versions.ts). */
export interface EksLifeInput {
  eid: Eid;
  status: "STANDARD_SUPPORT" | "EXTENDED_SUPPORT" | "UNSUPPORTED" | null;
  end_of_standard_support: string | null;
  end_of_extended_support: string | null;
  /** Upgrade-readiness insights that read ERROR. */
  insight_errors: number;
  /** The cluster's read finished (eks.ts summary `complete`): its support and insights were read. */
  complete: boolean;
  exposure: Exposure;
}

/** EKS_SUPPORT for every cluster whose support AWS reported; EKS_UPGRADE_BLOCKED for one with a readiness error. */
export function eksLifeFacts(i: EksLifeInput): VulnLifeFact[] {
  if (!i.complete) return [];
  const out: VulnLifeFact[] = [];
  if (i.status !== null) {
    out.push({
      eid: i.eid,
      check: "EKS_SUPPORT",
      product: "eks",
      source: "aws",
      ...datesOf(i.end_of_standard_support, i.end_of_extended_support),
      in_extended: i.status === "EXTENDED_SUPPORT",
      exposure: i.exposure,
    });
  }
  if (i.insight_errors > 0) {
    out.push({ eid: i.eid, check: "EKS_UPGRADE_BLOCKED", product: "eks", source: "aws", exposure: i.exposure });
  }
  return out;
}

/** An RDS, Aurora, DocumentDB or Neptune engine as the rds collector reports it (rds-versions.ts RdsEngineFact). */
export interface RdsLifeInput {
  eid: Eid;
  /** "rds/postgres", "rds/aurora-mysql", "docdb/docdb", "neptune/neptune". */
  name: string;
  status: "available" | "deprecated" | "preview" | null;
  support_phase: "standard" | "extended" | "ended" | null;
  standard_support_end: string | null;
  extended_support_end: string | null;
  exposure: Exposure;
}

function rdsProduct(name: string): VulnLifeFact["product"] {
  if (name.startsWith("docdb/")) return "docdb";
  if (name.startsWith("neptune/")) return "neptune";
  return name.startsWith("rds/aurora") ? "aurora" : "rds";
}

/** ENGINE_SUPPORT for an engine whose version status or major-version lifecycle AWS reported; null when it gave neither. */
export function rdsLifeFact(i: RdsLifeInput): VulnLifeFact | null {
  if (i.status === null && i.support_phase === null && i.standard_support_end === null) return null;
  return {
    eid: i.eid,
    check: "ENGINE_SUPPORT",
    product: rdsProduct(i.name),
    source: "aws",
    ...datesOf(i.standard_support_end, i.extended_support_end),
    ...(i.support_phase === null ? {} : { in_extended: i.support_phase === "extended" }),
    ...(i.status === null ? {} : { deprecated: i.status === "deprecated" }),
    exposure: i.exposure,
  };
}

/** A managed data service engine (dataservices.ts DataEngineFact): AWS's own lifecycle word, where an API gives one. */
export interface DataLifeInput {
  eid: Eid;
  service: "elasticache" | "memorydb" | "opensearch" | "msk" | "mq";
  lifecycle: "active" | "deprecated" | "unsupported" | null;
  exposure: Exposure;
}

/** ENGINE_SUPPORT from AWS's lifecycle word; null where AWS gives none (ElastiCache, MemoryDB and OpenSearch today). */
export function dataLifeFact(i: DataLifeInput): VulnLifeFact | null {
  if (i.lifecycle === null) return null;
  return {
    eid: i.eid,
    check: "ENGINE_SUPPORT",
    product: i.service,
    source: "aws",
    deprecated: i.lifecycle !== "active",
    exposure: i.exposure,
  };
}
