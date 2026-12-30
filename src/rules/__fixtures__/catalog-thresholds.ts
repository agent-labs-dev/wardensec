import { BURST_KEYS, BURST_WINDOW_S } from "../core/V-004.js";
import type { RuleCtxInput } from "../ctx.js";
import { baseInput, event, KEY_H, KEY_H2, NOW } from "./estate.js";
import { flowEgressRecord } from "./flow.js";
import { trailBucketRecord, trailRecord, twoRegionInput } from "./V-002.js";
import { daysAgo, keyRecord, mintEvent, runner, secondsAgo, userRecord } from "./V-004.js";
import {
  dataTrail,
  deleteObjects,
  getObjects,
  objectDataRead,
  SENSITIVE_H,
  sseCWrite,
  streamReceipts,
} from "./V-027.js";
import { ADMIN_POLICY, permissionSet, v028Input } from "./V-028.js";

function burst(keys: number, span: number, users: number): RuleCtxInput {
  const owners = Array.from({ length: users }, (_, i) => `user${i}`);
  const key = (i: number) => `minted-${i}`;
  const user = (i: number) => owners[i % users] as string;
  return baseInput({
    evidence: [
      ...owners.map((u) => userRecord(u)),
      ...Array.from({ length: keys }, (_, i) => keyRecord(key(i), { user: user(i), created: NOW })),
    ],
    events: Array.from({ length: keys }, (_, i) =>
      mintEvent({ ...runner(secondsAgo(span - Math.floor((i * span) / (keys - 1)))), key: key(i) }),
    ),
  });
}
function mint(age: number, idle: number) {
  return baseInput({
    evidence: [
      userRecord("erin"),
      keyRecord("old", { user: "erin", created: daysAgo(age), last_used: daysAgo(idle) }),
      keyRecord("new", { user: "erin", created: NOW }),
    ],
    events: [mintEvent({ by: "erin", time: NOW, key: "new" })],
  });
}
function cognito(name: string, n: number) {
  return baseInput({
    events: Array.from({ length: n }, (_, i) =>
      event({
        name,
        source: "cognito-idp.amazonaws.com",
        net_h: KEY_H,
        ip_class: name === "ListUsers" ? "org_egress" : "aws_cloud",
        request: { userPoolId: name === "ListUsers" && i % 2 ? KEY_H2 : KEY_H },
      }),
    ),
  });
}
const objects = (events: RuleCtxInput["events"]) =>
  baseInput({
    events,
    receipts: streamReceipts(),
    event_families: objectDataRead(),
    evidence: [dataTrail()],
    policy: { sensitive_buckets_h: [SENSITIVE_H] },
  });
const egress = (bytes: number) =>
  baseInput({ evidence: [flowEgressRecord("batch", "unknown", { bytes })], receipts: streamReceipts() });
type Example = readonly [unit: string, code: string, grade: string, input: (value: number) => RuleCtxInput];
export const thresholdExamples: Record<string, Example> = {
  "V-002.thresholds.delivery_minutes@jPdFv85kHN2aE-p3": [
    "minutes",
    "trail_delivery",
    "critical",
    (n) => twoRegionInput({ evidence: [trailRecord("home", { delivered_minutes_ago: n })] }),
  ],
  "V-002.thresholds.minimum_trail_retention_days@cL5TcSQZw-TjSywe": [
    "days",
    "bucket_lifecycle",
    "critical",
    (n) => {
      const bucket = trailBucketRecord();
      return twoRegionInput({
        evidence: [
          trailRecord("home"),
          {
            ...bucket,
            material: {
              ...bucket.material,
              Lifecycle: { Rules: [{ Status: "Enabled", Expiration: { Days: n - 1 } }] },
            },
          },
        ],
      });
    },
  ],
  "V-004.thresholds.burst_keys@P_WUnDoLGouDFZ_J": ["keys", "burst", "critical", (n) => burst(n, BURST_WINDOW_S, n)],
  "V-004.thresholds.burst_window_seconds@nNNPmH-qqjJl8NhI": [
    "seconds",
    "burst",
    "critical",
    (n) => burst(BURST_KEYS, n, BURST_KEYS),
  ],
  "V-004.thresholds.burst_users@ExFuQhV42tBb946J": [
    "users",
    "burst",
    "critical",
    (n) => burst(BURST_KEYS, BURST_WINDOW_S, n),
  ],
  "V-004.thresholds.aged_days@kebDCpDNI4JE8dIp": ["days", "mint", "critical", (n) => mint(n, 1)],
  "V-004.thresholds.idle_days@NjB46m8d3rCaFGGv": ["days", "mint", "critical", (n) => mint(n, n)],
  "V-004.thresholds.grace_days@k0kJlgLUPrTuypd3": [
    "days",
    "multi_active",
    "critical",
    (n) =>
      baseInput({
        evidence: [
          userRecord("erin"),
          keyRecord("old", { user: "erin", created: daysAgo(n * 3) }),
          keyRecord("new", { user: "erin", created: daysAgo(n + 1) }),
        ],
        events: [mintEvent({ by: "erin", time: daysAgo(n + 1), key: "new" })],
      }),
  ],
  "V-020a.thresholds.list_min@WBtzVks4uDrtdxzJ": ["calls", "POOL_LISTED", "medium", (n) => cognito("ListUsers", n)],
  "V-020a.thresholds.list_high@0FHZVR7frzSzH6Dt": ["calls", "POOL_LISTED", "high", (n) => cognito("ListUsers", n)],
  "V-020a.thresholds.signup_min@v9TWD4C5J-Yw-ubc": ["count", "SIGNUP_BURST", "low", (n) => cognito("SignUp", n)],
  "V-020a.thresholds.signup_medium@tkaPs12RzQKLkBmz": ["count", "SIGNUP_BURST", "medium", (n) => cognito("SignUp", n)],
  "V-020a.thresholds.admin_high_users@jKVFSvlMLo8a9qPL": [
    "users",
    "ADMIN_CREATED",
    "high",
    (n) => cognito("AdminCreateUser", n),
  ],
  "V-027.thresholds.delete_burst@n_t0WZpBalGRf1Fv": [
    "objects",
    "DELETE_BURST",
    "high",
    (n) => objects([deleteObjects(NOW, n)]),
  ],
  "V-027.thresholds.delete_burst_sensitive@xBw3MgSjr6xKn6i0": [
    "objects",
    "DELETE_BURST",
    "high",
    (n) => objects([deleteObjects(NOW, n, SENSITIVE_H)]),
  ],
  "V-027.thresholds.read_burst@kA1bKYunExKnAFnI": ["objects", "READ_BURST", "high", (n) => objects(getObjects(180, n))],
  "V-027.thresholds.read_burst_critical@W8QsISVV-BOQyiCW": [
    "objects",
    "READ_BURST",
    "critical",
    (n) => objects(getObjects(180, n)),
  ],
  "V-027.thresholds.sse_c_objects_critical@DMk991YbtlzxLri8": [
    "objects",
    "SSE_C_WRITE",
    "critical",
    (n) => objects(Array.from({ length: n }, () => sseCWrite(NOW))),
  ],
  "V-027.thresholds.egress_bytes@NBXQ4t-KRGEV3vdL": ["bytes", "EGRESS_VOLUME", "high", egress],
  "V-027.thresholds.egress_bytes_critical@s8UBxev2DtMNeFFi": ["bytes", "EGRESS_VOLUME", "critical", egress],
  "V-028.thresholds.long_session_seconds@K5h4nD75XOFdDjGI": [
    "seconds",
    "long_admin_session",
    "medium",
    (n) => v028Input(permissionSet("admin", { managed: [ADMIN_POLICY], seconds: n + 1 })),
  ],
};
