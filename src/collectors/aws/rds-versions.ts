import { z } from "zod";
import { isoOf } from "../../vulns/aws-updates.js";
import { isStrictAwsVersion } from "../../vulns/inventory.js";

// RDS, Aurora, DocumentDB and Neptune engine versions and lifecycle.

// The known RDS engines that accept DescribeDBMajorEngineVersions.
export const MAJOR_VERSION_ENGINES: ReadonlySet<string> = new Set([
  "postgres",
  "mysql",
  "mariadb",
  "oracle-ee",
  "oracle-ee-cdb",
  "oracle-se2",
  "oracle-se2-cdb",
  "sqlserver-ee",
  "sqlserver-se",
  "sqlserver-ex",
  "sqlserver-web",
  "db2-se",
  "db2-ae",
  "aurora-mysql",
  "aurora-postgresql",
]);

// Engines that belong in inventory and exact version reads, and whose major versions are not asked about: the legacy ones,
// and those CreateDBInstance names beside the list above.
const RDS_ENGINES = new Set([
  ...MAJOR_VERSION_ENGINES,
  "oracle-se1",
  "oracle-se",
  "aurora",
  "db2-ce",
  "sqlserver-dev-ee",
  "custom-oracle-ee",
  "custom-oracle-ee-cdb",
  "custom-oracle-se2",
  "custom-oracle-se2-cdb",
  "custom-sqlserver-ee",
  "custom-sqlserver-se",
  "custom-sqlserver-web",
  "custom-sqlserver-dev",
]);

// The declared gap for a database whose engine this release does not know, or whose version its owner named (RDS Custom)
// in a form the version grammar does not take: the database is read, and no version of it is judged.
export const ENGINE_NOT_JUDGED = "DatabaseEngineNotJudged";
const ENGINE_WORD = /^[a-z][a-z0-9-]{0,63}$/;
const CUSTOM_VERSION = /^[0-9][A-Za-z0-9._-]{0,63}$/;

// Whether an engine or version that cannot be judged is still one RDS could have answered; anything else is malformed.
export function engineNotJudged(engine: string, version: string | undefined): boolean {
  if (!ENGINE_WORD.test(engine)) return false;
  if (engineName(engine) === null) return true;
  return engine.startsWith("custom-") && version !== undefined && CUSTOM_VERSION.test(version);
}

// "rds/postgres", "docdb/docdb", "neptune/neptune": the AWS-engine identity name, or null for an unknown engine.
export function engineName(engine: unknown): string | null {
  if (typeof engine !== "string") return null;
  if (engine === "docdb") return "docdb/docdb";
  if (engine === "neptune") return "neptune/neptune";
  return RDS_ENGINES.has(engine) ? `rds/${engine}` : null;
}

export const LIFECYCLE_SUPPORT_NAMES = [
  "open-source-rds-standard-support",
  "open-source-rds-extended-support",
] as const;
export const ENGINE_VERSION_STATUSES = ["available", "deprecated", "preview"] as const;
export const SUPPORT_PHASES = ["standard", "extended", "ended"] as const;
export type SupportPhase = (typeof SUPPORT_PHASES)[number];

function closed<T extends string>(list: readonly T[], v: unknown): T | null {
  return typeof v === "string" && (list as readonly string[]).includes(v) ? (v as T) : null;
}

export function versionOrNull(v: unknown): string | null {
  return isStrictAwsVersion(v) ? v : null;
}

export const EngineVersionsPage = z.looseObject({
  DBEngineVersions: z
    .array(
      z.looseObject({
        Engine: z.string().optional(),
        EngineVersion: z.string().optional(),
        MajorEngineVersion: z.string().optional(),
        Status: z.string().optional(),
        ValidUpgradeTarget: z
          .array(z.looseObject({ EngineVersion: z.string().optional(), IsMajorVersionUpgrade: z.boolean().optional() }))
          .optional(),
      }),
    )
    .optional(),
  Marker: z.string().optional(),
});
export type EngineVersionsPage = z.infer<typeof EngineVersionsPage>;

export interface EngineVersionFacts {
  engine: string;
  version: string;
  major_version: string | null;
  status: (typeof ENGINE_VERSION_STATUSES)[number] | null;
  // A newer minor version is a valid upgrade target for this version.
  minor_upgrade_available: boolean;
  upgrade_targets: number;
}

// The entry for exactly the (engine, version) asked about; AWS may list neighbours.
export function engineVersionFacts(
  page: EngineVersionsPage,
  engine: string,
  version: string,
): EngineVersionFacts | null {
  const e = (page.DBEngineVersions ?? []).find((v) => v.Engine === engine && v.EngineVersion === version);
  if (e === undefined) return null;
  const targets = e.ValidUpgradeTarget ?? [];
  return {
    engine,
    version,
    major_version: versionOrNull(e.MajorEngineVersion),
    status: closed(ENGINE_VERSION_STATUSES, e.Status),
    minor_upgrade_available: targets.some((t) => t.IsMajorVersionUpgrade === false),
    upgrade_targets: targets.length,
  };
}

export const MajorVersionsPage = z.looseObject({
  DBMajorEngineVersions: z
    .array(
      z.looseObject({
        Engine: z.string().optional(),
        MajorEngineVersion: z.string().optional(),
        SupportedEngineLifecycles: z
          .array(
            z.looseObject({
              LifecycleSupportName: z.string().optional(),
              LifecycleSupportStartDate: z.unknown().optional(),
              LifecycleSupportEndDate: z.unknown().optional(),
            }),
          )
          .optional(),
      }),
    )
    .optional(),
  Marker: z.string().optional(),
});
export type MajorVersionsPage = z.infer<typeof MajorVersionsPage>;

export interface MajorLifecycle {
  engine: string;
  major_version: string;
  standard_support_end: string | null;
  extended_support_start: string | null;
  extended_support_end: string | null;
}

export function majorLifecyclesOf(page: MajorVersionsPage): MajorLifecycle[] {
  return (page.DBMajorEngineVersions ?? []).flatMap((m) => {
    const major = versionOrNull(m.MajorEngineVersion);
    if (m.Engine === undefined || major === null) return [];
    const by = (name: string) => (m.SupportedEngineLifecycles ?? []).find((l) => l.LifecycleSupportName === name);
    const std = by("open-source-rds-standard-support");
    const ext = by("open-source-rds-extended-support");
    return [
      {
        engine: m.Engine,
        major_version: major,
        standard_support_end: isoOf(std?.LifecycleSupportEndDate),
        extended_support_start: isoOf(ext?.LifecycleSupportStartDate),
        extended_support_end: isoOf(ext?.LifecycleSupportEndDate),
      },
    ];
  });
}

// standard until its end date; extended until the extended end date; ended after.
export function phaseOf(l: MajorLifecycle | undefined, nowMs: number): SupportPhase | null {
  if (l === undefined || l.standard_support_end === null) return null;
  if (nowMs < Date.parse(l.standard_support_end)) return "standard";
  // MariaDB has only standard support. A missing extended date on an eligible engine is still unknown.
  if (l.extended_support_end === null) return l.engine === "mariadb" ? "ended" : null;
  return nowMs < Date.parse(l.extended_support_end) ? "extended" : "ended";
}

export interface RdsEngineFact {
  resource: string;
  kind: "instance" | "cluster";
  engine: string;
  // "rds/postgres", "docdb/docdb": the AWS-engine identity name.
  name: string;
  version: string;
  major_version: string | null;
  status: EngineVersionFacts["status"];
  minor_upgrade_available: boolean | null;
  support_phase: SupportPhase | null;
  standard_support_end: string | null;
  extended_support_end: string | null;
  // The engine is past its standard support and the resource is enrolled in (and so billed for) extended support. null
  // when the lifecycle or the enrolment was not read.
  extended_support_billing: boolean | null;
}

export const EXTENDED_ENROLLED = "open-source-rds-extended-support";
export const EXTENDED_DISABLED = "open-source-rds-extended-support-disabled";
