import { normaliseEvidence } from "../../normalise/evidence.js";
import { SIGNUP_MIN } from "../cognito/V-020a.js";
import { DECRYPT_SPIKE_FLOOR, WARM_DAYS } from "../core/V-018.js";
import { READ_BURST } from "../core/V-027.js";
import type { RuleCtxInput } from "../ctx.js";
import { STALE_DAYS as SCAN_AGE } from "../vulns/V-050.js";
import { ACCOUNT, baseInput, event, healthyReceipts, KEY_H, REGION, receipt } from "./estate.js";
import * as iam from "./V-003.js";
import { daysAgo } from "./V-004.js";
import * as trust from "./V-009.js";
import { resource, statement, v011Input } from "./V-011.js";
import { ADMIN_ROLE_H, awsAuthRecord } from "./V-012.js";
import { call, warmStores } from "./V-018.js";
import { lbRecord, NAT_IP, natRecord } from "./V-021.js";
import { ADMIN_ARN_H, ALICE_ARN_H, consoleLogin, credentialReportRecord, ROOT_ARN_H, targetedEvent } from "./V-022.js";
import { dataTrail, getObjects, objectDataRead, SENSITIVE_H, streamReceipts } from "./V-027.js";
import { bucketRecord, cdnStatement, SOURCE_ARN, v037Input } from "./V-037.js";
import { emberEvent, KMS_EMBER, selfRun } from "./V-045.js";
import * as v from "./vulns.js";

const roles = iam.v003RoleAndPolicyEstate();
const ownRun = { ...baseInput().run, self_principals_h: [iam.roleArnH("AROAEXAMPLE0000000041")] };
const role = roles.evidence.find((r) => r.kind === "iam.role");
if (!role) throw new Error("missing role");
const chain = iam.v003ChainEstate();
const binding = trust.podIdentityRecord("self", { roleH: ADMIN_ROLE_H, namespace: "warden" });
const unread = trust.roleRecord("unread", []);
const reserved = awsAuthRecord({ roles: [{ arn_h: ADMIN_ROLE_H, groups: [] }] });
const image = v.imageRecord(),
  code = v.inspectorFindingRecord(),
  host = v.instanceRecord(),
  cluster = v.eksClusterRecord(),
  pkg = v.packageRecord();
const analyzer = normaliseEvidence(
  "accessanalyzer.inventory",
  { page: 1, active_external: 0, complete: true, classified: true },
  v.normaliseCtx({ region: REGION }),
);
if (!analyzer.ok) throw new Error("invalid analyzer record");

export const claimInputs: Record<string, RuleCtxInput> = {
  CognitoSmallSignupBurst: baseInput({
    events: Array.from({ length: SIGNUP_MIN }, () =>
      event({ name: "SignUp", source: "cognito-idp.amazonaws.com", ip_class: "aws_cloud", net_h: KEY_H }),
    ),
  }),
  DeclaredEgress: baseInput({
    evidence: [natRecord([NAT_IP]), lbRecord("declared", [`${NAT_IP}/32`])],
    policy: { policy: { network: { org_egress_cidrs: [`${NAT_IP}/32`] } } },
  }),
  createdUser: baseInput({
    ...chain,
    events: chain.events
      .filter((e) => e.event_name === "CreateUser")
      .map((e) => ({ ...e, principal: { ...e.principal, is_deployer: false } })),
  }),
  // The install's roles are a stack's: CloudFormation makes the call.
  installRole: baseInput({
    ...roles,
    events: (roles.events ?? []).map((e) =>
      e.event_name === "CreateRole" ? { ...e, invoked_by: "cloudformation.amazonaws.com" } : e,
    ),
    run: ownRun,
  }),
  unwitnessedInstall: baseInput({
    ...roles,
    events: [],
    changes: iam.newChange([role]),
    receipts: iam.receiptsWithControls(),
    run: ownRun,
  }),
  serviceRole: baseInput({
    ...roles,
    evidence: [
      {
        ...role,
        material: {
          ...role.material,
          RoleClass: "service_linked",
          AssumeRolePolicyDocument: { Statement: [{ Effect: "Allow", Principal: { Service: ["ec2.amazonaws.com"] } }] },
        },
      },
    ],
  }),
  unknownProvider: baseInput({
    evidence: [
      ...trust.orgRecords(),
      trust.roleRecord("unknown", [
        {
          action: trust.WEB_IDENTITY_ACTIONS,
          federated: [trust.oidcFederatedHostless()],
          condition: [trust.exactSub(), trust.audCondition()],
        },
      ]),
    ],
  }),
  installBinding: baseInput({
    evidence: [binding],
    changes: [trust.changeOf(binding, "NEW")],
    run: { ...baseInput().run, self_principals_h: [ADMIN_ROLE_H], self_namespace_h: trust.h32("warden") },
  }),
  unreadTrust: baseInput({ evidence: [{ ...unread, material: {} }] }),
  serviceTopic: v011Input([
    resource("sns", "events", [
      { ...statement({ actions: ["sns:Publish"] }), Principal: { Service: ["events.amazonaws.com"] } },
    ]),
  ]),
  publicTopic: v011Input([resource("sns", "topic", [statement({ actions: ["sns:Publish"] })])]),
  reservedIdentity: baseInput({
    evidence: [{ ...reserved, volatile: { reserved: { map_roles: [0], map_users: [] } } }],
  }),
  unreadMapping: baseInput({ evidence: [awsAuthRecord({ parse_ok: false })] }),
  decrypts: baseInput({
    aggregates: warmStores(WARM_DAYS),
    events: Array.from({ length: DECRYPT_SPIKE_FLOOR }, () => call("kms", "Decrypt")),
  }),
  reads: baseInput({
    policy: { sensitive_buckets_h: [SENSITIVE_H] },
    evidence: [dataTrail()],
    receipts: streamReceipts(),
    event_families: objectDataRead(),
    events: getObjects(180, READ_BURST),
  }),
  unreadData: baseInput({ policy: { sensitive_buckets_h: [SENSITIVE_H] }, evidence: [dataTrail()] }),
  unreadOrigin: v037Input([bucketRecord("site-good", { statements: [cdnStatement([SOURCE_ARN])] })], {
    receipts: healthyReceipts(),
    event_families: undefined,
  }),
  decoyKey: baseInput({
    run: selfRun(),
    embers: { key_coverage: [], state: [] },
    events: [
      emberEvent({ name: "Decrypt", source: "kms.amazonaws.com" }, [
        { kind: "kms_key", h: KMS_EMBER, field: "kms_key_id", via: "target" },
      ]),
    ],
  }),
  imageTag: v.vulnInput([image], {
    items: [
      v.itemOf(image, {
        match: {
          target: "image",
          basis: "declared_image",
          confidence: "likely",
          reported_by: "tag",
          source: "declared",
        },
        facts: { exploited: "public", strength: "public", impact: "takeover", exposure: "internet" },
      }),
    ],
  }),
  weakness: v.vulnInput([code], { code: [v.codeItemOf(code, { exposure: "internet" })] }),
  publicTakeover: v.vulnInput([pkg], {
    items: [
      v.itemOf(pkg, {
        facts: {
          exploited: "public",
          strength: "public",
          impact: "takeover",
          exposure: "internet",
          power: "admin_or_jewel",
        },
      }),
    ],
  }),
  upgradeBlocked: v.vulnInput([cluster], {
    lifecycle: [v.lifeOf(cluster, { check: "EKS_UPGRADE_BLOCKED", product: "eks" })],
  }),
  inspectorStale: v.vulnInput([host], {
    blind: [v.noneRow(host, { reason: "inspector_not_scanning", scan_status: "STALE_INVENTORY" })],
  }),
  oldScan: v.vulnInput([pkg], {
    blind: [],
    cells: v.okCells().map((c) => (c.cell === "vuln.ssm" ? { ...c, oldest_scan: daysAgo(SCAN_AGE + 1) } : c)),
  }),
  rootMfaUnknown: baseInput({
    evidence: [
      {
        ...credentialReportRecord(`arn:aws:iam::${ACCOUNT}:root`, ROOT_ARN_H, { is_root: true }),
        material: { is_root: true },
      },
    ],
  }),
  refusedSignInNoMfa: baseInput({
    events: [consoleLogin({ principal_h: ALICE_ARN_H, mfa: false, result: "Failure" })],
  }),
  virtualMfaDeletedAlone: baseInput({
    events: [targetedEvent({ name: "DeleteVirtualMFADevice", actor_h: ADMIN_ARN_H })],
  }),
  missingAnalyzer: baseInput({
    evidence: [analyzer.record],
    receipts: [receipt("accessanalyzer", { region: REGION })],
  }),
};
