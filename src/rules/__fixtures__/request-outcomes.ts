import { type EventRecord, sha256Hex } from "../../model/index.js";
import { normaliseCloudTrailRecord } from "../../normalise/events.js";
import { HandleTable } from "../../normalise/handles.js";
import { IpClassifier } from "../../normalise/ipclass.js";
import { copyFor } from "../../render/templates.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { loadRuleFixture } from "../fixtures.js";
import type { Rule } from "../types.js";
import { ACCOUNT, baseInput, REGION, REGION2, receipt, regionalInput } from "./estate.js";
import { FUNDS_KEY_H, kms, SIGNER_H } from "./V-005.js";
import { call, warmStores } from "./V-018.js";
import { emberEvent, KMS_EMBER } from "./V-045.js";

export const requestOutcomes = ["success", "refused", "mixed"] as const;
type Outcome = (typeof requestOutcomes)[number];

const fixture = (id: string, file: string) => loadRuleFixture(`fixtures/rules/${id}/pos/${file}.json`).input;
export const outcomeExamples = [
  ["V-002", "ev_trail_stop", "tamper-events", ["StopLogging", "DeleteTrail"]],
  ["V-002", "ev_trail_selectors", "tamper-events", ["PutEventSelectors"]],
  ["V-002", "ev_trail_insights", "tamper-events", ["PutInsightSelectors"]],
  ["V-002", "ev_trail_update", "tamper-events", ["UpdateTrail"]],
  ["V-002", "ev_cmk_unresolved", "tamper-events", ["DisableKey", "ScheduleKeyDeletion"]],
  ["V-002", "ev_cmk", "tamper-events", ["DisableKey", "ScheduleKeyDeletion"]],
  ["V-002", "ev_bucket", "tamper-events", ["DeleteBucketPolicy", "PutBucketLifecycleConfiguration"]],
  ["V-002", "ev_bucket_unresolved", "tamper-events", ["DeleteBucketPolicy", "PutBucketLifecycleConfiguration"]],
  ["V-002", "ev_detector", "tamper-events", ["UpdateDetector"]],
  ["V-002", "ev_filter", "tamper-events", ["CreateFilter", "UpdateFilter"]],
  ["V-002", "ev_ipset", "tamper-events", ["CreateIPSet", "UpdateIPSet"]],
  ["V-002", "ev_threatintel", "tamper-events", ["DeleteThreatIntelSet"]],
  ["V-002", "ev_destination", "tamper-events", ["DeletePublishingDestination"]],
  ["V-002", "ev_disassociate", "tamper-events", ["DisassociateFromAdministratorAccount"]],
  ["V-002", "ev_archive", "tamper-events", ["ArchiveFindings"]],
  ["V-002", "ev_eks_logging", "tamper-events", ["UpdateClusterConfig"]],
  ["V-005", "KEY_ENUMERATION", "refusals-and-key-enumeration", ["GetPublicKey"]],
  ["V-005", "SIGN_VOLUME_SPIKE", "new-signer-split-and-spike", ["Sign"]],
  ["V-018", "SECRET_READS_REFUSED", "refused-reads-and-secret-sweep", ["GetSecretValue"]],
  ["V-018", "SECRET_SWEEP_NEW", "day-zero-secret-burst", ["GetSecretValue"]],
  ["V-018", "SECRET_BURST", "day-zero-secret-burst", ["GetSecretValue"]],
  ["V-018", "STORE_LISTING_NEW", "listing-path-and-harvest", ["ListSecrets"]],
  ["V-018", "PARAMETER_PATH_DECRYPT", "path-decrypt-learning", ["GetParametersByPath"]],
  ["V-018", "KMS_DECRYPT_SPIKE", "generated", ["Decrypt"]],
  ["V-018", "INSTANCE_SECRET_HARVEST", "listing-path-and-harvest", ["GetPasswordData"]],
  ["V-020a", "ADMIN_CREATED", "accounts-minted-by-hand", ["AdminCreateUser"]],
  ["V-020a", "POOL_LISTED", "pool-walked-and-signup-burst", ["ListUsers"]],
  ["V-020a", "POOL_CONFIG_CHANGED", "pool-configuration-changed", []],
  ["V-020a", "SIGNUP_BURST", "pool-walked-and-signup-burst", ["SignUp"]],
  ["V-022", "IAM_USER_CONSOLE_LOGIN", "trusted-saml-provider-login", ["ConsoleLogin"]],
  ["V-022", "CONSOLE_LOGIN_NO_MFA", "root-activity-and-console-events", ["ConsoleLogin"]],
  ["V-026", "GPU_LAUNCH_NEW", "gpu-and-fleet-from-a-new-principal", ["RunInstances"]],
  ["V-026", "FLEET_REQUEST_NEW", "gpu-and-fleet-from-a-new-principal", ["RequestSpotFleet"]],
  ["V-026", "ML_COMPUTE_NEW", "model-access-and-logging-cut", ["CreateNotebookInstance", "CreateTrainingJob"]],
  [
    "V-026",
    "MODEL_ACCESS_NEW",
    "model-access-and-logging-cut",
    ["CreateFoundationModelAgreement", "PutUseCaseForModelAccess"],
  ],
  ["V-026", "AI_CONTROLS_REMOVED", "model-access-and-logging-cut", ["DeleteModelInvocationLoggingConfiguration"]],
  [
    "V-026",
    "MAIL_SENDING_NEW",
    "mail-sending-learning",
    ["PutAccountDetails", "UpdateAccountSendingEnabled", "VerifyDomainIdentity"],
  ],
  ["V-043", "ENUMERATION_BURST", "iam-enumeration-burst", []],
  ["V-045", "EMBER_KEY_USED", "ember-used", ["ListBuckets", "GetCallerIdentity"]],
  ["V-045", "EMBER_ROLE_ASSUMED", "ember-used", ["AssumeRole"]],
  ["V-045", "EMBER_PARAMETER_READ", "ember-used", ["GetParametersByPath"]],
  ["V-045", "EMBER_SECRET_READ", "ember-used", ["GetSecretValue"]],
  ["V-045", "EMBER_KMS_USED", "generated", ["Decrypt"]],
  ["V-045", "EMBER_ALTERED", "ember-altered-and-inspected", ["DeleteAccessKey"]],
  ["V-045", "EMBER_INSPECTED", "ember-altered-and-inspected", ["GetRole", "DescribeSecret"]],
] as const;

const optional = ["present", "absent", "null"] as const;
type Presence = (typeof optional)[number];
type SignInShape = Readonly<Record<"errorCode" | "errorMessage" | "responseElements" | "ConsoleLogin", Presence>>;
const documented: SignInShape = {
  errorCode: "present",
  errorMessage: "present",
  responseElements: "present",
  ConsoleLogin: "present",
};
const optionalField = <T>(field: string, presence: Presence, value: T) =>
  presence === "absent" ? {} : { [field]: presence === "null" ? null : value };

const applyOutcomeShape = (e: EventRecord, refused: boolean, shape: SignInShape): EventRecord => {
  const isSignIn = e.event_name === "ConsoleLogin";
  const raw = {
    eventID: e.tid.slice(2),
    eventSource: e.event_source,
    eventName: e.event_name,
    eventTime: e.time,
    awsRegion: e.region,
    recipientAccountId: e.account,
    userIdentity: { type: "IAMUser", accountId: e.account, principalId: "AIDAEXAMPLE" },
    additionalEventData: { MFAUsed: e.principal.mfa ? "Yes" : "No" },
    ...optionalField("errorCode", shape.errorCode, refused ? "AccessDenied" : undefined),
    ...optionalField("errorMessage", shape.errorMessage, refused && isSignIn ? "Failed authentication" : undefined),
    ...optionalField(
      "responseElements",
      shape.responseElements,
      optionalField("ConsoleLogin", shape.ConsoleLogin, refused ? "Failure" : "Success"),
    ),
  };
  const result = normaliseCloudTrailRecord(raw, {
    keyed: (v) => sha256Hex(v).slice(0, 32),
    handles: new HandleTable(),
    ipClass: new IpClassifier([]),
    orgAccounts: new Set([e.account]),
  });
  if (!result.ok) throw Error(`Invalid sign-in fixture: ${result.detail}`);
  const { error_code: _, ...call } = e;
  const { request, error_code } = result.record;
  return { ...call, ...(isSignIn ? { request } : {}), ...(error_code === undefined ? {} : { error_code }) };
};

export const signInShapes: SignInShape[] = optional.flatMap((errorCode) =>
  optional.flatMap((errorMessage) =>
    optional.flatMap((responseElements) =>
      optional.map((ConsoleLogin) => ({ errorCode, errorMessage, responseElements, ConsoleLogin })),
    ),
  ),
);

export const apiOutcomeShapes = optional.map((errorCode) => ({ ...documented, errorCode }));

export function observeOutcome(
  rule: Rule,
  example: (typeof outcomeExamples)[number],
  outcome: Outcome,
  shape = documented,
) {
  const [id, code, file, names] = example;
  const input =
    code === "KMS_DECRYPT_SPIKE"
      ? regionalInput({
          aggregates: warmStores(10),
          events: Array.from({ length: 200 }, () => call("kms", "Decrypt", { type: "Root" })),
        })
      : code === "EMBER_KMS_USED"
        ? {
            ...fixture(id, "ember-used"),
            events: [
              emberEvent({ name: "Decrypt", source: "kms.amazonaws.com" }, [
                { kind: "kms_key", h: KMS_EMBER, field: "kms_key_id", via: "target" },
              ]),
            ],
          }
        : fixture(id, file);
  const originals = (input.events ?? [])
    .filter(
      (e) =>
        (!names.length || (names as readonly string[]).includes(e.event_name)) &&
        (code !== "SIGN_VOLUME_SPIKE" || e.principal.arn_h === SIGNER_H) &&
        (id !== "V-022" || (e.principal.type === "IAMUser" && e.request.ConsoleLogin !== "Failure")),
    )
    .map((e, i) => {
      const { error_code: _, ...call } = e;
      return id === "V-045" && code !== "EMBER_INSPECTED"
        ? { ...call, principal: { ...call.principal, is_deployer: true } }
        : id === "V-005" && code === "KEY_ENUMERATION" && i === 0
          ? { ...call, resources: kms("GetPublicKey", FUNDS_KEY_H).resources }
          : call;
    });
  const repeated =
    code === "EMBER_INSPECTED"
      ? originals.flatMap((e, i) => [e, { ...e, tid: `t/e0000000-0000-4000-8000-${String(i).padStart(12, "0")}` }])
      : originals;
  const calls = id === "V-022" ? repeated.map((e) => applyOutcomeShape(e, false, shape ?? documented)) : repeated;
  const refusals = repeated
    .map((e, i) => ({
      ...e,
      tid: `t/f0000000-0000-4000-8000-${String(i).padStart(12, "0")}`,
      error_code: "AccessDenied",
      ...(id === "V-026" ? { region: REGION2 } : {}),
    }))
    .map((e) => (id === "V-022" || shape ? applyOutcomeShape(e, true, shape ?? documented) : e));
  const events: EventRecord[] =
    outcome === "success" ? calls : outcome === "refused" ? refusals : [...calls, ...refusals];
  const unread = code === "ev_cmk_unresolved" ? "cloudtrail-posture" : code === "ev_bucket_unresolved" ? "s3" : null;
  const estate = unread
    ? { ...input, evidence: [], receipts: input.receipts?.filter((r) => r.collector !== unread) }
    : id !== "V-026"
      ? input
      : {
          ...input,
          regions_by_account: { [ACCOUNT]: [REGION, REGION2] },
          receipts: [
            ...(input.receipts ?? baseInput().receipts ?? []),
            receipt("cloudtrail-events", { region: REGION2 }),
          ],
        };
  const out = runEngine([rule], buildRuleCtx(RuleCtxInput.parse({ ...estate, events })), "detect");
  if (out.errors.length || out.rejected.length) throw Error(`Invalid ${code} ${outcome} run`);
  const byRef = new Map(events.map((e) => [e.tid, e]));
  const rows = out.findings
    .filter((f) => (f.facts.code ?? f.facts.check) === code)
    .map((f) => {
      const copy = copyFor(f);
      const cited = f.evidence.flatMap((c) => {
        const e = byRef.get(c.ref);
        return e
          ? [
              `${
                e.error_code || e.request.ConsoleLogin === "Failure" || e.request.LoginFailure
                  ? "refused"
                  : e.event_name === "ConsoleLogin" && e.request.ConsoleLogin !== "Success"
                    ? "unknown"
                    : "success"
              }${c.fields.includes("error_code") ? " with response" : ""}`,
            ]
          : [];
      });
      return {
        title: f.title,
        ...(copy.what === undefined ? {} : { summary: copy.what }),
        ...(f.coverage_note === undefined ? {} : { note: f.coverage_note }),
        cited: [...new Set(cited)].sort().join(", "),
        ...(code === "EMBER_INSPECTED" ? { events: f.facts.events } : {}),
      };
    });
  return [...new Map(rows.map((row) => [JSON.stringify(row), row])).values()].sort((a, b) =>
    JSON.stringify(a).localeCompare(JSON.stringify(b)),
  );
}
