import type { EvidenceRecord, JsonValue, KeyedHash } from "../../model/index.js";
import { eidFor, sha256Hex } from "../../model/index.js";
import type { RuleCtxInput } from "../ctx.js";
import { TITLES } from "../posture/V-014.js";
import { ACCOUNT, ahashOf, baseInput, healthyReceipts, NOW, nextHandle, REGION, RUN_ID, receipt } from "./estate.js";
import {
  type FixtureFile,
  ingressRecord,
  instanceRecord,
  type RuleOpts,
  securityGroupRecord,
  serviceRecord,
} from "./V-014b.js";

// V-014 scenario builders and the fixtures/rules/V-014/* files they generate (tools/gen-rule-fixtures.ts). Security
// groups, instances, Services and Ingresses are V-014b's builders (the same normalised shapes); a database is shaped
// as normalise/kinds.ts keeps a DescribeDBInstances item: ids keyed to `<field>_h`, the port and flags literal.
export const RULE_ID = "V-014";
const keyed = (v: string): KeyedHash => sha256Hex(v).slice(0, 32);

export interface DbOpts {
  publiclyAccessible?: boolean;
  groups?: readonly string[];
  // undefined = a database still creating, before RDS names its endpoint.
  port?: number | null;
  status?: string;
  region?: string;
}

export function dbInstanceRecord(name: string, opts: DbOpts = {}): EvidenceRecord {
  const id = `db|${name}`;
  const region = opts.region ?? REGION;
  const material: Record<string, JsonValue> = {
    DBInstanceArn_h: keyed(`arn|${name}`),
    Engine: "postgres",
    EngineVersion: "16.3",
    DBInstanceClass: "db.t4g.medium",
    DBInstanceStatus: opts.status ?? "available",
    PubliclyAccessible: opts.publiclyAccessible ?? true,
    StorageEncrypted: true,
    MultiAZ: false,
    DeletionProtection: true,
    IAMDatabaseAuthenticationEnabled: false,
    BackupRetentionPeriod: 7,
    VpcSecurityGroups: (opts.groups ?? []).map((g) => ({ VpcSecurityGroupId_h: keyed(`sg|${g}`) })),
    DBSubnetGroup: { VpcId_h: keyed("vpc|main") },
    InstanceCreateTime: "2026-08-01T00:00:00.000Z",
  };
  const port = opts.port === undefined ? 5432 : opts.port;
  if (port !== null) material.Endpoint = { Address_h: keyed(`endpoint|${name}`), Port: port };
  return {
    eid: eidFor("rds.instance", ACCOUNT, region, id),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${id}`),
    kind: "rds.instance",
    source: {
      api: "rds:DescribeDBInstances",
      account: ACCOUNT,
      region,
      page: 1,
      response_sha256: sha256Hex(`page|${id}`),
      request: {},
    },
    resource: { type: "AWS::RDS::DBInstance", stable_id_h: keyed(id), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: {},
    untrusted: { "material.DBInstanceIdentifier": "STR#0501" },
    fingerprints: {},
    asset_class: "none",
    collector_run_id: RUN_ID,
  };
}

// An Ingress with the source-range annotation the k8s collector lifts (`source_ranges`); absent = no annotation.
export function rangedIngressRecord(
  name: string,
  ranges: readonly string[] | undefined,
  scheme: "internet-facing" | "internal" = "internet-facing",
): EvidenceRecord {
  const base = ingressRecord(name, scheme, true);
  const material = { ...base.material, ...(ranges === undefined ? {} : { source_ranges: [...ranges].sort() }) };
  return { ...base, material, ahash: ahashOf(material, {}) };
}

export function selfService(name: string): EvidenceRecord {
  const base = serviceRecord(name, { ports: [443] });
  const material = { ...base.material, is_self: true };
  return { ...base, material, ahash: ahashOf(material, {}) };
}

const DB_OPEN: RuleOpts = { from: 5432, v4: true };

export function v014PublicDatabase(): Pick<RuleCtxInput, "evidence"> {
  return {
    evidence: [
      // Public, and its group admits the world on the listener's own port: CRITICAL.
      dbInstanceRecord("orders", { groups: ["db-open", "db-office"] }),
      securityGroupRecord("db-open", [DB_OPEN]),
      securityGroupRecord("db-office", [{ from: 5432, office: true }]),
      // Public, but the world-open rule is on another port than the one it listens on: nothing reaches it.
      dbInstanceRecord("reports", { groups: ["db-wrong-port"], port: 3306 }),
      securityGroupRecord("db-wrong-port", [{ from: 5432, v4: true }]),
      // Public with every protocol open over IPv6 only.
      dbInstanceRecord("analytics", { groups: ["all-v6"] }),
      securityGroupRecord("all-v6", [{ protocol: "-1", v6: true }]),
      // Open to the world, but RDS gave it no public address: V-008's and the network's business, not reachable.
      dbInstanceRecord("internal", { groups: ["db-open"], publiclyAccessible: false }),
    ],
  };
}

export function v014GroupsUnobserved(): Pick<RuleCtxInput, "evidence"> {
  return {
    evidence: [
      // One group read and closed, one never carried: undecided, never a pass.
      dbInstanceRecord("billing", { groups: ["db-office", "elsewhere"] }),
      securityGroupRecord("db-office", [{ from: 5432, office: true }]),
      // Every group read and closed: decided, silent.
      dbInstanceRecord("ledger", { groups: ["db-office"] }),
    ],
  };
}

export function v014CdnEstate(): Pick<RuleCtxInput, "evidence"> {
  return {
    evidence: [
      // A public origin whose group admits the world on 443.
      instanceRecord("origin", { groups: ["web-open"] }),
      securityGroupRecord("web-open", [{ from: 443, v4: true, v6: true }]),
      // A public host pinned to the CDN's ranges (hashed ranges, never the world): no bypass.
      instanceRecord("pinned", { groups: ["web-pinned"] }),
      securityGroupRecord("web-pinned", [{ from: 443, office: true }]),
      // A private host behind a world-open group has no address to bypass the edge with.
      instanceRecord("private", { groups: ["web-open"], publicAddress: false }),
      // A world-open load balancer Service on 443, one pinned to ranges, and Warden's own.
      serviceRecord("storefront", { ports: [443, 80] }),
      serviceRecord("pinned-lb", { ports: [443], ranges: ["203.0.113.0/24"] }),
      selfService("console"),
      // An internet-facing Ingress with no source range, one pinned, one internal.
      rangedIngressRecord("public-web", undefined),
      rangedIngressRecord("pinned-web", ["198.51.100.0/24"]),
      rangedIngressRecord("internal-web", undefined, "internal"),
    ],
  };
}

const CDN = { allowlists: { cdn_provider: "cloudfront" } } as RuleCtxInput["policy"];

export function v014Fixtures(): FixtureFile[] {
  return [
    {
      path: "fixtures/rules/V-014/pos/public-database-open-on-its-port.json",
      fixture: {
        name: "a publicly accessible database whose group admits the world on its own port is CRITICAL",
        rule_id: RULE_ID,
        kind: "positive",
        input: baseInput(v014PublicDatabase()),
        expect: {
          findings: 2,
          severities: { "*": "critical" },
          titles: [TITLES.db_world_open, TITLES.db_world_open],
          facts: [
            {
              check: "db_world_open",
              endpoint_port: 5432,
              groups: 1,
              groups_open: 1,
              world_ipv6: true,
              all_ports: true,
            },
            { check: "db_world_open", endpoint_port: 5432, groups: 2, groups_open: 1, world_ipv4: true },
          ],
        },
      },
    },
    {
      path: "fixtures/rules/V-014/pos/database-groups-unobserved.json",
      fixture: {
        name: "a public database naming a group the read never carried is UNOBSERVED, never clean",
        rule_id: RULE_ID,
        kind: "positive",
        input: baseInput(v014GroupsUnobserved()),
        expect: {
          findings: 1,
          unobserved: true,
          titles: [TITLES.db_groups_unobserved],
          facts: [{ check: "db_groups_unobserved", decidable: false, groups: 2, groups_missing: 1 }],
        },
      },
    },
    {
      path: "fixtures/rules/V-014/pos/origins-past-the-cdn.json",
      fixture: {
        name: "with a CDN declared, a world-open web origin, load balancer and Ingress are each HIGH",
        rule_id: RULE_ID,
        kind: "positive",
        input: baseInput({ ...v014CdnEstate(), policy: CDN }),
        expect: {
          findings: 3,
          severities: { "*": "high" },
          titles: [TITLES.cdn_bypass_instance, TITLES.cdn_bypass_service, TITLES.cdn_bypass_ingress],
          facts: [
            { check: "cdn_bypass_instance", cdn_provider: "cloudfront", web_ports: 1, world_ipv6: true },
            { check: "cdn_bypass_service", cdn_provider: "cloudfront", web_ports: 2, source_ranges: 0 },
            { check: "cdn_bypass_ingress", cdn_provider: "cloudfront", source_ranges: 0 },
          ],
        },
      },
    },
    {
      path: "fixtures/rules/V-014/neg/private-databases-and-no-cdn.json",
      fixture: {
        name: "private or closed databases and world-open web origins with no CDN declared are silent",
        rule_id: RULE_ID,
        kind: "negative",
        input: baseInput({
          evidence: [
            dbInstanceRecord("internal", { groups: ["db-open"], publiclyAccessible: false }),
            dbInstanceRecord("ledger", { groups: ["db-office"] }),
            securityGroupRecord("db-open", [DB_OPEN]),
            securityGroupRecord("db-office", [{ from: 5432, office: true }]),
            ...(v014CdnEstate().evidence ?? []),
          ],
        }),
        expect: { findings: 0 },
      },
    },
    {
      path: "fixtures/rules/V-014/empty/rds-receipt-failed.json",
      fixture: {
        name: "rds, ec2 and k8s reads FAILED: the rule is UNOBSERVED, never clean",
        rule_id: RULE_ID,
        kind: "empty",
        input: baseInput({
          ...v014PublicDatabase(),
          policy: CDN,
          receipts: [
            ...healthyReceipts().filter((r) => !["rds", "ec2", "k8s"].includes(r.collector)),
            receipt("rds", { status: "FAILED", reason: "AccessDenied" }),
            receipt("ec2", { status: "FAILED", reason: "AccessDenied" }),
          ],
        }),
        expect: { findings: 0, unobserved: true },
      },
    },
  ];
}
