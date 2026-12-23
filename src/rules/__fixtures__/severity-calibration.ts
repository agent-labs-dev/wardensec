import type { CollectorId, EvidenceRecord, RuleId } from "../../model/index.js";
import type { RuleCtxInput } from "../ctx.js";
import type { RuleNeed } from "../types.js";
import { ACCOUNT, healthyReceipts, REGION, REGION2, receipt } from "./estate.js";
import { cmkUseEvent, detectorRecord, healthyEvidence, twoRegionInput } from "./V-002.js";
import { v011aHardened, v011aManagementHosts, v011aOrgsFailed, v011aPerimeterGaps } from "./V-011a.js";
import { NODEGROUP, templateInstance } from "./V-013.js";
import { imdsDefaultsRecord, LT_H, instanceRecord as metadata, nodegroupRecord } from "./V-013a.js";
import { dbInstanceRecord } from "./V-014.js";
import { eksClusterRecord } from "./V-014a.js";
import { ingressRecord, instanceRecord, securityGroupRecord } from "./V-014b.js";
import {
  detailBucket,
  PUBLIC_READ,
  REFERER_READ,
  SITE_BUCKET,
  SITE_BUCKET_H,
  VPCE_READ,
  v015Blocked,
  v015DetailUnread,
} from "./V-015.js";
import {
  accountPabRecord,
  PAB_NONE,
  v015aAccountPabPartial,
  v015aHealthy,
  v015aTrailBucketWeak,
  v015aUnrouted,
} from "./V-015a.js";
import { credentialReportRecord, ROOT_ARN_H } from "./V-022.js";
import { accessKey, kmsKey, OLD, volume } from "./V-051.js";

type Target = { check?: string | readonly string[]; need?: RuleNeed; region?: string };
type Situation = readonly [id: string, input: Partial<RuleCtxInput>, target?: Target];
type RuleCases = readonly [rule: RuleId, cases: readonly Situation[]];

const rows = (...evidence: EvidenceRecord[]) => ({ evidence });
const denied = (collector: CollectorId) => ({
  receipts: [...healthyReceipts().filter((r) => r.collector !== collector), receipt(collector, { status: "FAILED" })],
});
const root = (mfa: boolean, key = false) =>
  rows(
    credentialReportRecord(`arn:aws:iam::${ACCOUNT}:root`, ROOT_ARN_H, {
      is_root: true,
      mfa_active: mfa,
      password_enabled: true,
      key_1_active: key,
    }),
  );
const host = (port: number, publicAddress = true) =>
  rows(
    instanceRecord("host", { groups: ["sg"], publicAddress }),
    securityGroupRecord("sg", [{ from: port, v4: true }]),
  );
const db = (port?: number) =>
  rows(
    dbInstanceRecord("data", { groups: ["sg"] }),
    ...(port === undefined ? [] : [securityGroupRecord("sg", [{ from: port, v4: true }])]),
  );
const bucket = (policy: Record<string, unknown>, publicStatus: boolean) =>
  rows(
    accountPabRecord(PAB_NONE),
    detailBucket(
      SITE_BUCKET,
      SITE_BUCKET_H,
      {
        pab: PAB_NONE,
        statements: [policy],
        status: publicStatus,
        acl_public: false,
        ownership: "BucketOwnerEnforced",
      },
      { handle: "res-2", str: "STR#1" },
    ),
  );
const detector = (east: "absent" | "enabled" | "disabled", west: "absent" | "enabled" | "unread" = "absent") => {
  const input = twoRegionInput({
    evidence: [
      ...healthyEvidence().filter((r) => r.kind !== "guardduty.detector"),
      ...(east === "absent" ? [] : [detectorRecord({ status: east === "enabled" ? "ENABLED" : "DISABLED" })]),
      ...(west === "enabled" ? [detectorRecord({ region: REGION2 })] : []),
    ],
    events: [cmkUseEvent()],
    run: { ...twoRegionInput().run, cloudtrail_source: "lookup" },
  });
  return west !== "unread"
    ? input
    : {
        ...input,
        receipts: (input.receipts ?? []).map((r) =>
          r.collector === "guardduty" && r.region === REGION2
            ? receipt("guardduty", { region: REGION2, status: "PARTIAL" })
            : r,
        ),
      };
};

const gd = (region: string) =>
  ({
    region,
    check: ["gd_detector_absent", "gd_detector_unobserved", "gd_disabled"],
    need: "guardduty.detector",
  }) as const;
const mfa = { check: "ROOT_MFA_OFF", need: "iam.credential_report" } as const;

export const SCENARIOS: readonly RuleCases[] = [
  [
    "V-002",
    [
      ["gd-absent-east", detector("absent", "enabled"), gd(REGION)],
      ["gd-both-absent-west", detector("absent"), gd(REGION2)],
      ["gd-absent-west", detector("enabled"), gd(REGION2)],
      ["gd-disabled", detector("disabled"), gd(REGION)],
      ["gd-enabled", detector("enabled"), gd(REGION)],
      ["gd-list-partial", detector("absent", "unread"), gd(REGION2)],
    ],
  ],
  [
    "V-011a",
    [
      ["rcp-below-root", v011aPerimeterGaps(), { check: "rcp_root_org_pin" }],
      ["scp-tamper-gap", v011aPerimeterGaps(), { check: "scp_tamper_deny" }],
      ["management-workloads", v011aManagementHosts(), { check: "management_workloads" }],
      ["root-perimeter", v011aHardened()],
      ["orgs-denied", v011aOrgsFailed(), { need: "orgs.policy" }],
    ],
  ],
  [
    "V-013",
    [
      ["template-token-optional", rows(templateInstance("worker", LT_H, { http_tokens: "optional" }))],
      [
        "template-hop-two",
        rows(
          templateInstance("worker", LT_H, { hop_limit: 2 }),
          nodegroupRecord(NODEGROUP, { launch_template_h: LT_H }),
        ),
      ],
      ["template-token-required", rows(templateInstance("worker", LT_H))],
      ["template-instances-denied", denied("ec2")],
    ],
  ],
  [
    "V-013a",
    [
      ["instance-token-optional", rows(metadata("worker", { http_tokens: "optional" })), { check: "instance" }],
      ["default-token-optional", rows(imdsDefaultsRecord({ http_tokens: "optional" }))],
      ["instance-metadata-disabled", rows(metadata("worker", { endpoint: "disabled", http_tokens: "optional" }))],
      ["instance-token-field-missing", rows(metadata("worker", { http_tokens: "absent" }))],
    ],
  ],
  [
    "V-014",
    [
      ["database-listener-world", db(5432)],
      ["database-other-port", db(443)],
      ["database-group-missing", db()],
    ],
  ],
  [
    "V-014a",
    [
      ["cluster-world-v4", rows(eksClusterRecord("cluster"))],
      ["cluster-world-v6", rows(eksClusterRecord("cluster", { anyCidrs: ["::/0"] }))],
      ["cluster-office-range", rows(eksClusterRecord("cluster", { anyCidrs: [], restrictedCidrs: 1 }))],
      ["cluster-cidrs-missing", rows(eksClusterRecord("cluster", { anyCidrs: [] }))],
    ],
  ],
  [
    "V-014b",
    [
      ["host-admin-world", host(22)],
      ["host-database-world", host(5432)],
      ["host-admin-private", host(22, false)],
      ["host-groups-missing", rows(instanceRecord("host", { groups: ["missing"] }))],
      ["public-ingress-no-tls", rows(ingressRecord("web", "internet-facing", false))],
    ],
  ],
  [
    "V-015",
    [
      ["bucket-public-read", bucket(PUBLIC_READ, true), { check: "public_read" }],
      ["bucket-referer-read", bucket(REFERER_READ, true), { check: "referer_only" }],
      ["bucket-vpce-read", bucket(VPCE_READ, false), { check: "public_read" }],
      ["bucket-account-block", v015Blocked()],
      ["bucket-details-denied", { evidence: v015DetailUnread().evidence.slice(0, 2) }],
    ],
  ],
  [
    "V-015a",
    [
      ["account-block-incomplete", v015aAccountPabPartial(), { check: "account_pab" }],
      ["trail-bucket-block-incomplete", v015aTrailBucketWeak(), { check: "trail_bucket_pab" }],
      ["trail-bucket-acls-active", v015aTrailBucketWeak(), { check: "trail_bucket_ownership" }],
      ["trail-bucket-protected", v015aHealthy()],
      ["account-block-unrouted", v015aUnrouted(), { check: "account_pab" }],
    ],
  ],
  [
    "V-022",
    [
      ["root-mfa-off", root(false), mfa],
      ["root-key-active", root(true, true), { check: "ROOT_ACCESS_KEY" }],
      ["root-mfa-on", root(true), mfa],
      ["root-report-denied", denied("iam"), mfa],
    ],
  ],
  [
    "V-051",
    [
      ["old-active-key", rows(accessKey("key", OLD)), { check: "key_unrotated" }],
      ["kms-delete-unlinked", rows(kmsKey("key", { state: "PendingDeletion" })), { check: "kms_pending_deletion" }],
      [
        "kms-delete-linked",
        rows(kmsKey("key", { state: "PendingDeletion" }), volume("disk", { key: "key" })),
        { check: "kms_pending_deletion" },
      ],
      [
        "kms-delete-unread",
        { ...rows(kmsKey("key", { state: "PendingDeletion" })), ...denied("rds") },
        { check: "kms_pending_deletion" },
      ],
      [
        "volume-attached-unencrypted",
        rows(volume("disk", { attachedTo: "host", encrypted: false })),
        { check: "ebs_volume_unencrypted" },
      ],
      ["volume-attached-encrypted", rows(volume("disk", { attachedTo: "host" })), { check: "ebs_volume_unencrypted" }],
      ["volumes-denied", denied("ec2"), { check: "ebs_volume_unencrypted", need: "ec2.volume" }],
    ],
  ],
];
