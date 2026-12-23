// V-038 scenarios for src/rules/crypto-signing/V-038.test.ts and the generated fixtures/rules/V-038/* files. Events are
// shaped as normalise/events.ts emits them (cluster, backup and HSM as display handles, the service's own capitals in
// the request keys); every id is a keyed hash derived from a label. Nothing here names a real estate.
import type { z } from "zod";
import type { EventRecord, EvidenceRecord, JsonValue, KeyedHash } from "../../model/index.js";
import { eidFor, sha256Hex } from "../../model/index.js";
import type { RuleFixture } from "../fixtures.js";
import {
  ACCOUNT,
  ahashOf,
  baseInput,
  type EventOpts,
  event,
  healthyReceipts,
  NOW,
  nextHandle,
  REGION,
  RUN_ID,
  receipt,
} from "./estate.js";

export function h(label: string): KeyedHash {
  return sha256Hex(label).slice(0, 32);
}
export const OPERATOR_H = h("arn:operator");
export const OUTSIDER_H = h("arn:outsider");
export const DEPLOYER_H = h("arn:deployer");

const NOW_MS = Date.parse(NOW);
export const minutesAgo = (m: number): string => new Date(NOW_MS - m * 60_000).toISOString();

const SOURCE = "cloudhsm.amazonaws.com";

export function hsmCall(name: string, at: string, opts: EventOpts = {}): EventRecord {
  return event({
    time: at,
    source: SOURCE,
    name,
    principal_h: OPERATOR_H,
    type: "AssumedRole",
    mfa: true,
    request: { ClusterId: "res-41" },
    ...opts,
  });
}

export const deleteCluster = (at: string, opts: EventOpts = {}): EventRecord => hsmCall("DeleteCluster", at, opts);
export const deleteHsm = (at: string, opts: EventOpts = {}): EventRecord =>
  hsmCall("DeleteHsm", at, { request: { ClusterId: "res-41", HsmId: "res-42" }, ...opts });
export const deleteBackup = (at: string, opts: EventOpts = {}): EventRecord =>
  hsmCall("DeleteBackup", at, { request: { BackupId: "res-43" }, ...opts });
export const modifyCluster = (at: string, opts: EventOpts = {}): EventRecord => hsmCall("ModifyCluster", at, opts);
export const copyBackup = (at: string, opts: EventOpts = {}): EventRecord =>
  hsmCall("CopyBackupToRegion", at, { request: { BackupId: "res-43", DestinationRegion: "eu-west-1" }, ...opts });
export const putPolicy = (at: string, opts: EventOpts = {}): EventRecord =>
  hsmCall("PutResourcePolicy", at, { request: {}, ...opts });
export const createFromBackup = (at: string, opts: EventOpts = {}): EventRecord =>
  hsmCall("CreateCluster", at, { request: { SourceBackupId: "res-43" }, ...opts });
export const createHsm = (at: string, opts: EventOpts = {}): EventRecord => hsmCall("CreateHsm", at, opts);

export function destroyAndThinOut(): EventRecord[] {
  return [
    deleteBackup(minutesAgo(120)),
    deleteBackup(minutesAgo(110)),
    modifyCluster(minutesAgo(100)),
    deleteHsm(minutesAgo(90)),
    deleteCluster(minutesAgo(80)),
  ];
}

export function copiesOfTheKeyMaterial(): EventRecord[] {
  return [
    copyBackup(minutesAgo(70)),
    putPolicy(minutesAgo(60), { principal_h: OUTSIDER_H, in_org: false, principal_account: "999988887777" }),
    createFromBackup(minutesAgo(50)),
    hsmCall("RestoreBackup", minutesAgo(45), { request: { BackupId: "res-43" } }),
    createHsm(minutesAgo(40)),
  ];
}

export function quietDay(): EventRecord[] {
  return [
    // The deployer identity makes and tears down its own clusters.
    deleteCluster(minutesAgo(100), { principal_h: DEPLOYER_H, is_deployer: true }),
    // An AWS service acting for itself.
    deleteBackup(minutesAgo(90), { type: "AWSService", principal_h: h("cloudhsm.amazonaws.com") }),
    // A refused call changed nothing.
    deleteHsm(minutesAgo(80), { error_code: "AccessDenied" }),
    // A new, empty cluster holds no key material.
    hsmCall("CreateCluster", minutesAgo(70), { request: {} }),
    // Another service's call of the same name.
    hsmCall("PutResourcePolicy", minutesAgo(60), { source: "secretsmanager.amazonaws.com" }),
  ];
}

export interface ClusterOpts {
  hsmCount?: number;
  hsmActive?: number;
  region?: string;
}

// A cloudhsm.cluster record as the normaliser leaves it (collectors/aws/cloudhsm.ts through normalise/kinds.ts).
export function clusterRecord(id: string, o: ClusterOpts = {}): EvidenceRecord {
  const region = o.region ?? REGION;
  const arn = `arn:aws:cloudhsm:${region}:${ACCOUNT}:cluster/${id}`;
  const material: Record<string, JsonValue> = {
    Arn_h: h(arn),
    state: "ACTIVE",
    hsmType: "hsm2m.medium",
    mode: "FIPS",
    networkType: "IPV4",
    hsmCount: o.hsmCount ?? 2,
    hsmActive: o.hsmActive ?? 2,
    backupRetentionDays: 90,
    fromBackup: false,
  };
  return {
    eid: eidFor("cloudhsm.cluster", ACCOUNT, region, arn),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${arn}`),
    kind: "cloudhsm.cluster",
    source: {
      api: "cloudhsm:DescribeClusters",
      account: ACCOUNT,
      region,
      page: 1,
      response_sha256: sha256Hex(`page|${arn}`),
      request: {},
    },
    resource: { type: "AWS::CloudHSM::Cluster", stable_id_h: h(arn), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: {},
    untrusted: { "material.clusterId": "STR#4001" },
    fingerprints: {},
    asset_class: "none",
    collector_run_id: RUN_ID,
  };
}

export interface NamedFixture {
  path: string;
  fixture: z.input<typeof RuleFixture>;
}

export const V038_FIXTURES: readonly NamedFixture[] = [
  {
    path: "fixtures/rules/V-038/pos/destroy-and-thin-out.json",
    fixture: {
      name: "an operator deletes two backups, changes retention, removes an HSM and deletes the cluster",
      rule_id: "V-038",
      kind: "positive",
      input: baseInput({
        events: destroyAndThinOut(),
        evidence: [clusterRecord("cluster-a")],
        receipts: [...healthyReceipts(), receipt("cloudhsm")],
      }),
      expect: {
        findings: 4,
        codes: ["BACKUP_DELETED", "BACKUP_RETENTION_CHANGED", "HSM_DELETED", "CLUSTER_DELETED"],
        severities: {
          BACKUP_DELETED: "high",
          BACKUP_RETENTION_CHANGED: "high",
          HSM_DELETED: "critical",
          CLUSTER_DELETED: "critical",
        },
        facts: [{ code: "BACKUP_DELETED", calls: 2, clusters: 1, hsms_active: 2 }],
        unobserved: false,
      },
    },
  },
  {
    path: "fixtures/rules/V-038/pos/copies-of-the-key-material.json",
    fixture: {
      name: "a backup copied out, its policy changed by an outside principal, a cluster built from it and an HSM added",
      rule_id: "V-038",
      kind: "positive",
      input: baseInput({ events: copiesOfTheKeyMaterial() }),
      expect: {
        findings: 4,
        codes: ["BACKUP_COPIED_OUT", "BACKUP_SHARE_CHANGED", "CLUSTER_FROM_BACKUP", "HSM_ADDED"],
        severities: { BACKUP_COPIED_OUT: "critical", BACKUP_SHARE_CHANGED: "critical", HSM_ADDED: "high" },
        facts: [{ code: "CLUSTER_FROM_BACKUP", calls: 2, clusters: 0 }],
        unobserved: false,
      },
    },
  },
  {
    path: "fixtures/rules/V-038/neg/deployer-service-denied-and-new-cluster.json",
    fixture: {
      name: "the deployer's delete, an AWS service's call, a refused call, an empty new cluster and another service's policy",
      rule_id: "V-038",
      kind: "negative",
      input: baseInput({ events: quietDay() }),
      expect: { findings: 0, unobserved: false },
    },
  },
  {
    path: "fixtures/rules/V-038/empty/events-receipt-failed.json",
    fixture: {
      name: "the cloudtrail-events receipt failed",
      rule_id: "V-038",
      kind: "empty",
      input: baseInput({
        events: destroyAndThinOut(),
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "cloudtrail-events"),
          receipt("cloudtrail-events", { status: "FAILED", reason: "AccessDenied" }),
        ],
      }),
      expect: { findings: 0, unobserved: true },
    },
  },
];
