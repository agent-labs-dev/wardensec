import { normaliseEvidence } from "../../normalise/evidence.js";
import type { RuleCtxInput } from "../ctx.js";
import { baseInput, healthyReceipts, OTHER_ACCOUNT, REGION, receipt } from "./estate.js";
import {
  absenceControls,
  BUCKET_H,
  cmkUseEvent,
  detectorRecord,
  eksClusterRecord,
  healthyEvidence,
  OTHER_KEY_ARN_H,
  referenceEvidence,
  SENSITIVE_BUCKET,
  tamperEvent,
  trailBucketRecord,
  trailRecord,
} from "./V-002.js";
import { normaliseCtx } from "./vulns.js";

const trail = (options: Parameters<typeof trailRecord>[1]) => trailRecord("org-trail", options);
const bucket = trailBucketRecord({
  pab: false,
  public: true,
  policy: "unconditioned",
  logging: false,
  lifecycle: "expire_short",
});
const gaps = (collector: Parameters<typeof receipt>[0]) => [
  ...healthyReceipts().filter((r) => r.collector !== collector),
  receipt(collector, { status: "PARTIAL", reason: "Throttled", region: REGION }),
];
function configOff() {
  const ctx = normaliseCtx({ region: REGION });
  const host = normaliseEvidence(
    "ec2.instance",
    { InstanceId: "i-0123456789abcdef0", State: { Name: "running" } },
    ctx,
  );
  const recorder = normaliseEvidence("config.region", { recording_state: "absent", recorders: 0 }, ctx);
  if (!host.ok || !recorder.ok) throw new Error("invalid recorder fixture");
  return { evidence: [host.record, recorder.record], receipts: [...healthyReceipts(), receipt("config")] };
}
const audit = {
  unknownLogSource: { evidence: referenceEvidence(), run: baseInput().run },
  regionalTrail: {
    evidence: [trail({ multi_region: false, organization: false }), trailBucketRecord(), ...healthyEvidence().slice(3)],
    controls: absenceControls(),
  },
  unreadTrail: { evidence: [trail({ status_read: false })], receipts: gaps("cloudtrail-posture") },
  orgUnread: {
    evidence: [trail({ organization: false }), ...healthyEvidence().slice(1)],
    receipts: [
      ...healthyReceipts().filter((r) => r.collector !== "orgs"),
      receipt("orgs", { status: "FAILED", reason: "AccessDenied" }),
    ],
  },
  trailSettings: { evidence: [trail({ validation: false, selectors: "read_only", delivered_minutes_ago: 120 })] },
  selectorsMissing: { evidence: [trail({ selectors: "absent" })] },
  shadow: { evidence: [trail({ home_region: "eu-west-2", delivered_minutes_ago: null })] },
  logsMissing: {
    evidence: [trail({ log_group: true, cwlogs_delivered_minutes_ago: 180 })],
    run: { ...baseInput().run, cloudtrail_source: "cwlogs" },
  },
  sensitive: { evidence: [trail({})], policy: { policy: { assets: { sensitive_buckets: [SENSITIVE_BUCKET] } } } },
  sensitiveUnread: {
    evidence: [trail({ data_events: { basic_hashed: true } })],
    policy: { policy: { assets: { sensitive_buckets: [SENSITIVE_BUCKET] } } },
  },
  trailOnly: { evidence: [trail({})] },
  bucket: { evidence: [trail({}), bucket] },
  clusterLogs: { evidence: [eksClusterRecord("cluster", { logging_absent: true })] },
  configOff: configOff(),
  detectorOff: { evidence: [detectorRecord({ status: "DISABLED" })] },
  relationship: {
    evidence: [
      ...healthyEvidence().filter((r) => r.kind !== "guardduty.detector"),
      detectorRecord({ administrator: { account: OTHER_ACCOUNT, status: "Removed" } }),
    ],
  },
  member: {
    evidence: [
      ...healthyEvidence().filter((r) => r.kind !== "guardduty.detector"),
      detectorRecord({ administrator: null }),
      detectorRecord({ account: OTHER_ACCOUNT, id: "22abc34d567e8fa901bc2d34e56789f0" }),
    ],
    receipts: [...healthyReceipts(), receipt("guardduty", { account: OTHER_ACCOUNT })],
  },
  membershipUnread: { evidence: healthyEvidence().filter((r) => !r.kind.startsWith("orgs.")) },
  destination: {
    evidence: [detectorRecord({ destinations: [{ status: "UNABLE_TO_PUBLISH_FIX_DESTINATION_PROPERTY" }] })],
  },
  eventOwnerUnread: {
    evidence: [],
    events: [
      tamperEvent("DisableKey", { resource: { type: "AWS::KMS::Key", arn_h: OTHER_KEY_ARN_H } }),
      tamperEvent("PutBucketLifecycleConfiguration", { resource: { type: "AWS::S3::Bucket", arn_h: BUCKET_H } }),
    ],
    receipts: [
      ...gaps("cloudtrail-posture").filter((r) => r.collector !== "s3"),
      receipt("s3", { status: "PARTIAL", reason: "Throttled" }),
    ],
  },
} satisfies Record<string, Partial<RuleCtxInput>>;

export const auditObservations = Object.fromEntries(
  Object.entries(audit).map(([name, input]) => [
    name,
    baseInput({ run: { ...baseInput().run, cloudtrail_source: "lookup" }, events: [cmkUseEvent()], ...input }),
  ]),
);
