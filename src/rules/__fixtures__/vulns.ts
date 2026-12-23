import type { EvidenceKind, EvidenceRecord, IsoDateTime } from "../../model/index.js";
import { sha256Hex } from "../../model/index.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { type NormaliseContext, normaliseEvidence } from "../../normalise/evidence.js";
import { HandleTable } from "../../normalise/handles.js";
import {
  type ImageRow,
  imageRaw,
  type PackageRow,
  type PlatformRow,
  packageRaw,
  platformRaw,
} from "../../vulns/inventory.js";
import type { VulnMatch } from "../../vulns/match/index.js";
import type { ReceiptSource } from "../../vulns/receipts.js";
import type {
  VulnBlindRow,
  VulnCodeItem,
  VulnFacts,
  VulnItem,
  VulnLifeFact,
  VulnUpdate,
  VulnView,
} from "../../vulns/view.js";
import type { RuleCtxInput } from "../ctx.js";
import { ACCOUNT, baseInput, healthyReceipts, NOW, REGION, RUN_ID, receipt } from "./estate.js";

// Scenario builders shared by the vulnerability rules' fixtures and tests (V-046 to V-050). Inventory records are made
// by the real normaliser from the real raw builders, so their eids, hashes and enums are the ones a run holds;
// everything the matcher and the facts add is the closed `VulnItem` shape.

export const keyed = keyedHasher();

export function normaliseCtx(over: Partial<NormaliseContext> = {}): NormaliseContext {
  return {
    run_id: RUN_ID,
    account: ACCOUNT,
    region: REGION,
    observed_at: NOW,
    source: { api: "ssm:GetInventory", page: 1, response_sha256: sha256Hex("page") },
    keyed,
    handles: new HandleTable({ rng: seededRng(5) }),
    ...over,
  };
}

function record(kind: EvidenceKind, raw: unknown, over: Partial<NormaliseContext> = {}): EvidenceRecord {
  const n = normaliseEvidence(kind, raw, normaliseCtx(over));
  if (!n.ok) throw new Error(`${n.reason}: ${n.detail}`);
  return n.record;
}

export const PACKAGE_ROW: PackageRow = {
  resource: "i-0aaa1111bbbb2222c",
  ecosystem: "deb",
  distro: "ubuntu-24.04",
  name: "openssl",
  version: "3.0.13-0ubuntu3.4",
  source: "ssm",
  captured_at: NOW as IsoDateTime,
  reported_by: "instance",
};

export function packageRecord(over: Partial<PackageRow> = {}, ctx: Partial<NormaliseContext> = {}): EvidenceRecord {
  const raw = packageRaw({ ...PACKAGE_ROW, ...over });
  if (raw === null) throw new Error("package row refused");
  return record("sw.package", raw, ctx);
}

export const PLATFORM_ROW: PlatformRow = {
  resource: "arn:aws:eks:us-east-1:123456789012:cluster/reference",
  identity_class: "k8s",
  name: "kubernetes",
  version: "1.29.3",
  reported_by: "aws",
};

export function platformRecord(over: Partial<PlatformRow> = {}, ctx: Partial<NormaliseContext> = {}): EvidenceRecord {
  const raw = platformRaw({ ...PLATFORM_ROW, ...over });
  if (raw === null) throw new Error("platform row refused");
  return record("sw.platform", raw, ctx);
}

export const IMAGE_DIGEST = `sha256:${"ab".repeat(32)}`;
export const IMAGE_ROW: ImageRow = {
  digest: IMAGE_DIGEST,
  ref: "docker.io/library/php:8.1.2",
  registry_class: "public_other",
  pushed_at: "2026-01-02T00:00:00Z",
  running_in: ["deploy/web"],
};

export function imageRecord(over: Partial<ImageRow> = {}, ctx: Partial<NormaliseContext> = {}): EvidenceRecord {
  const raw = imageRaw({ ...IMAGE_ROW, ...over });
  if (raw === null) throw new Error("image row refused");
  return record("sw.image", raw, ctx);
}

export function inspectorFindingRecord(
  over: Record<string, unknown> = {},
  ctx: Partial<NormaliseContext> = {},
): EvidenceRecord {
  return record(
    "insp.finding",
    {
      key: "arn:aws:inspector2:us-east-1:123456789012:finding/1",
      account: ACCOUNT,
      type: "CODE_VULNERABILITY",
      status: "ACTIVE",
      severity: "HIGH",
      resource: "arn:aws:lambda:us-east-1:123456789012:function:api",
      resource_type: "AWS_LAMBDA_FUNCTION",
      exploit_available: "NO",
      fix_available: "YES",
      network_reachable: false,
      detector: "python/sql-injection@v1.0",
      code_impact: "takeover",
      package_keys: [],
      ...over,
    },
    ctx,
  );
}

export function guardDutyRecord(
  over: Record<string, unknown> = {},
  ctx: Partial<NormaliseContext> = {},
): EvidenceRecord {
  return record(
    "guardduty.finding",
    {
      Id: "a1b2c3d4e5f60718293a4b5c6d7e8f90",
      Arn: `arn:aws:guardduty:${REGION}:${ACCOUNT}:detector/d1/finding/a1b2c3d4e5f60718293a4b5c6d7e8f90`,
      Type: "Backdoor:EC2/C&CActivity.B",
      Severity: 8,
      Region: REGION,
      AccountId: ACCOUNT,
      CreatedAt: NOW,
      UpdatedAt: NOW,
      ...over,
    },
    ctx,
  );
}

export function instanceRecord(
  id = "i-0aaa1111bbbb2222c",
  over: Record<string, unknown> = {},
  ctx: Partial<NormaliseContext> = {},
): EvidenceRecord {
  return record("ec2.instance", { InstanceId: id, State: { Name: "running" }, ...over }, ctx);
}

type BlindOf<R extends VulnBlindRow["row"]> = Omit<Extract<VulnBlindRow, { row: R }>, "row" | "eid">;

export function noneRow(
  rec: EvidenceRecord,
  o: Pick<BlindOf<"none">, "reason"> & Partial<BlindOf<"none">>,
): VulnBlindRow {
  return { row: "none", eid: rec.eid, resource: "instance", reach: false, ...o };
}

export function lostRow(rec: EvidenceRecord, o: Partial<BlindOf<"lost">> = {}): VulnBlindRow {
  return { row: "lost", eid: rec.eid, lost: "not_seen", fix_now: false, reach: false, ...o };
}

export function suppressedRow(rec: EvidenceRecord, o: Partial<BlindOf<"suppressed">> = {}): VulnBlindRow {
  return { row: "suppressed", eid: rec.eid, reach: false, ...o };
}

export function inspectorStatusRecord(
  states: { state: string; ec2: string; ecr: string; lambda: string; lambda_code: string },
  ctx: Partial<NormaliseContext> = {},
): EvidenceRecord {
  return record("insp.status", { key: `${ACCOUNT}|${REGION}`, account: ACCOUNT, ...states }, ctx);
}

export const EKS_ARN = `arn:aws:eks:${REGION}:${ACCOUNT}:cluster/reference`;

export function eksClusterRecord(
  over: Record<string, unknown> = {},
  ctx: Partial<NormaliseContext> = {},
): EvidenceRecord {
  return record(
    "eks.cluster",
    {
      arn: EKS_ARN,
      name: "reference",
      version: "1.29",
      status: "ACTIVE",
      upgradePolicy: { supportType: "STANDARD" },
      ...over,
    },
    ctx,
  );
}

export function lambdaRecord(over: Record<string, unknown> = {}, ctx: Partial<NormaliseContext> = {}): EvidenceRecord {
  return record(
    "lambda.function",
    {
      Arn: `arn:aws:lambda:${REGION}:${ACCOUNT}:function:api`,
      FunctionName: "api",
      Runtime: "python3.8",
      PackageType: "Zip",
      ...over,
    },
    ctx,
  );
}

export function ec2ImageRecord(
  over: Record<string, unknown> = {},
  ctx: Partial<NormaliseContext> = {},
): EvidenceRecord {
  return record(
    "ec2.image",
    {
      ImageId: "ami-0123456789abcdef0",
      OwnerId: ACCOUNT,
      State: "available",
      Public: false,
      CreationDate: "2025-01-02T00:00:00Z",
      ...over,
    },
    ctx,
  );
}

export function lifeOf(
  rec: EvidenceRecord,
  over: Partial<Omit<VulnLifeFact, "eid">> & Pick<VulnLifeFact, "check" | "product">,
): VulnLifeFact {
  return { eid: rec.eid, source: "aws", exposure: "inside", ...over };
}

type DistributiveOmit<T, K extends keyof T> = T extends unknown ? Omit<T, K> : never;

export function updateOf(rec: EvidenceRecord, u: DistributiveOmit<VulnUpdate, "eid">): VulnUpdate {
  return { eid: rec.eid, ...u } as VulnUpdate;
}

export const FEED_SHA = "c".repeat(64);

export function facts(over: Partial<VulnFacts> = {}): VulnFacts {
  return {
    exploited: "none",
    strength: "none",
    exposure: "inside",
    power: "little",
    impact: "partial",
    running: "running",
    network_vector: true,
    epss: 0,
    malicious: null,
    here: [],
    path: [],
    ...over,
  };
}

export function matchOf(over: Partial<VulnMatch> = {}): VulnMatch {
  return {
    kind: "vuln.match",
    resource: PACKAGE_ROW.resource,
    advisory: "CVE-2026-1001",
    identity: "purl:pkg:deb/ubuntu/openssl?distro=ubuntu-24.04",
    target: "package",
    status: "affected",
    confidence: "confirmed",
    basis: "distro_advisory",
    reported_by: "instance",
    source: "ssm",
    installed: "3.0.13-0ubuntu3.4",
    fixed: "3.0.13-0ubuntu3.5",
    citations: [{ file_sha256: FEED_SHA, index: 7 }],
    receipt: sha256Hex("package-list"),
    ...over,
  };
}

export function itemOf(
  rec: EvidenceRecord,
  over: Partial<Omit<VulnItem, "match" | "facts">> & { match?: Partial<VulnMatch>; facts?: Partial<VulnFacts> } = {},
): VulnItem {
  const { match, facts: f, ...rest } = over;
  return {
    match: matchOf(match),
    eid: rec.eid,
    facts: facts(f),
    group: "CVE-2026-1001",
    first_in_feed: "2026-08-01T00:00:00Z",
    held: false,
    corroborated: false,
    fix_available: true,
    ...rest,
  };
}

export function codeItemOf(rec: EvidenceRecord, f: Partial<VulnFacts> = {}): VulnCodeItem {
  return { eid: rec.eid, facts: facts({ impact: "takeover", ...f }), fix_available: true };
}

const SOURCES: readonly ReceiptSource[] = [
  "inspector",
  "ecr",
  "images",
  "ssm",
  "lambda",
  "eks",
  "data",
  "cache",
  "search",
  "ami",
  "beanstalk",
  "sbom",
  "self",
];

/** Every source read in full at the one account and region the scenarios live in. */
export function okCells(except: readonly ReceiptSource[] = []): VulnView["cells"] {
  return SOURCES.filter((s) => !except.includes(s)).map((s) => ({
    cell: `vuln.${s}`,
    account: ACCOUNT,
    region: REGION,
    status: "OK" as const,
  }));
}

export function cellsWith(
  status: VulnView["cells"][number]["status"],
  sources: readonly ReceiptSource[],
): VulnView["cells"] {
  return [
    ...okCells(sources),
    ...sources.map((s) => ({ cell: `vuln.${s}`, account: ACCOUNT, region: REGION, status })),
  ];
}

export function vulnInput(
  evidence: readonly EvidenceRecord[],
  view: Partial<VulnView> = {},
  over: Partial<RuleCtxInput> = {},
): RuleCtxInput {
  return baseInput({
    // The Lambda collector's receipt: a runtime fact cites a function record, which only a read scope can vouch for.
    receipts: [...healthyReceipts(), receipt("lambda")],
    evidence: [...evidence],
    vulns: { items: [], code: [], cells: okCells(), ...view },
    ...over,
  });
}

// ---- the real chain: raw rows -> matcher -> facts -> the item a rule reads ----

import type { Advisory } from "../../advisories/format.js";
import { advisory, affect, deb, rec as feedRec, lang, res } from "../../vulns/match/__fixtures__/feed.js";
import { indexFeed, matchAll } from "../../vulns/match/index.js";
import { buildItem, type ItemInput } from "../../vulns/view-build.js";

export { advisory, affect, buildItem, deb, feedRec, indexFeed, lang, matchAll, res };

export type ChainInput = Omit<ItemInput, "advisory" | "eid"> & { eid?: ItemInput["eid"] };

export const NO_POWER = { admin_paths: 0, jewels: 0, data_stores: 0, privileged_workload: false } as const;
export const QUIET: Omit<ChainInput, "held" | "corroborated"> = {
  running: "running",
  evidence: [],
  path: [],
  graph: { complete: true, internet: [] },
  power: NO_POWER,
};

/** One advisory, one feed identity, one component: the item the whole chain gives for it, or undefined. */
export function chainItem(o: {
  record: EvidenceRecord;
  resource: string;
  component: ReturnType<typeof deb>;
  identity: string;
  advisory: Advisory;
  input?: Partial<ChainInput>;
}): VulnItem | undefined {
  const matches = matchAll(
    [res(o.resource, { packages: [o.component] })],
    indexFeed([feedRec(o.identity, o.advisory, undefined, 0)]),
  );
  const m = matches[0];
  if (m === undefined) return undefined;
  return buildItem(m, {
    ...QUIET,
    held: false,
    corroborated: false,
    ...o.input,
    advisory: o.advisory,
    eid: o.input?.eid ?? o.record.eid,
  });
}
