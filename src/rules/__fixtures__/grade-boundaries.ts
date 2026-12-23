import { normaliseEvidence } from "../../normalise/evidence.js";
import { V025 } from "../core/V-025.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { at, deployInput, direct, stackBuild, roleRecord as youngRole } from "./deployment.js";
import { ACCOUNT, baseInput, configmapRecord, control, event, KEY_H, NOW, OTHER_ACCOUNT, receipt } from "./estate.js";
import { flowSourceRecord } from "./flow.js";
import { signingKeyRecord } from "./privilege.js";
import { cmkUseEvent, detectorRecord, healthyEvidence, tamperEvent, trailRecord } from "./V-002.js";
import { v003DiffEstate, v003RoleAndPolicyEstate } from "./V-003.js";
import { daysAgo as keyDays, keyRecord, userRecord as keyUser } from "./V-004.js";
import { orgRecords } from "./V-009.js";
import {
  ADMIN_ARN,
  accessKeyRecordFor,
  userRecord as adminUser,
  doc,
  groupRecord,
  HUMAN_TRUST,
  roleRecord as iamRole,
  RECENT_USED,
  statement,
} from "./V-010.js";
import {
  ADMIN_ROLE_H,
  bindingRecord,
  eksEvent,
  roleRecord,
  SECRETS_READ,
  sa,
  v012EksEstate,
  v012RbacEstate,
} from "./V-012.js";
import { instanceRecord } from "./V-013a.js";
import { STATE_BUCKET_H, v015PabWeak } from "./V-015.js";
import { burstEstate } from "./V-018.js";
import { call as alertCall, deleteConfigRuleBySlr, minutesAgo, selfInput, stopRecorder } from "./V-024.js";
import * as object from "./V-027.js";
import { auditReceipts, h, hourlyEstate, MANAGER_H, request, runWithManagers } from "./V-029.js";
import {
  BUCKET_READ,
  daysAgo,
  nodegroup,
  oidc,
  reportRow,
  role,
  root,
  samlLeftoversEstate,
  trust,
  user,
  v041Input,
} from "./V-041.js";
import { burstEvents, dayZeroEstate, historyAggregates, routineEstate, ALICE_H as routinePrincipal } from "./V-043.js";
import { pending } from "./V-049.js";
import { ebsDefaults, kmsKey, v051Receipts, volume } from "./V-051.js";
import { eksClusterRecord, itemOf, lifeOf, normaliseCtx, packageRecord, platformRecord, vulnInput } from "./vulns.js";

export const boundaryRows: { id: string; name: string; input: () => RuleCtxInput }[] = [
  {
    id: "V-002",
    name: "a multi-Region trail has unread logging status",
    input: () =>
      baseInput({
        evidence: [trailRecord("org-trail", { status_read: false }), ...healthyEvidence().slice(1)],
        receipts: (baseInput().receipts ?? []).map((r) =>
          r.collector === "cloudtrail-posture"
            ? receipt("cloudtrail-posture", { region: "us-east-1", status: "PARTIAL", reason: "AccessDenied" })
            : r,
        ),
      }),
  },
  {
    id: "V-043",
    name: "two departures by a principal with local admin history",
    input: () => {
      const history = historyAggregates();
      for (const d of Object.values(history.daily)) d.principal_tier_use[`${routinePrincipal}|admin`] = 1;
      const input = routineEstate(),
        first = input.events?.[0];
      if (!first) throw Error("missing routine call");
      return {
        ...input,
        scoped_history: { [`${ACCOUNT}|us-east-1`]: history },
        events: [
          { ...first, event_name: "DescribeInstances", event_source: "ec2.amazonaws.com", ua_class: "python_requests" },
        ],
      };
    },
  },

  {
    id: "V-003",
    name: "the install creates its own role",
    input: () => {
      const estate = v003RoleAndPolicyEstate();
      const rec = estate.evidence.find((r) => r.kind === "iam.role");
      if (!rec) throw Error("missing role");
      return baseInput({
        ...estate,
        events: estate.events.map((e) =>
          e.event_name === "CreateRole" ? { ...e, invoked_by: "cloudformation.amazonaws.com" } : e,
        ),
        run: { ...baseInput().run, self_principals_h: [String(rec.material.Arn_h)] },
      });
    },
  },
  {
    id: "V-003",
    name: "a newly created service role has no identity policies or use",
    input: () => {
      const estate = v003RoleAndPolicyEstate();
      const rec = estate.evidence.find((r) => r.kind === "iam.role"),
        created = estate.events.find((e) => e.event_name === "CreateRole");
      if (!rec || !created) throw Error("missing role creation");
      return baseInput({
        ...estate,
        receipts: v003DiffEstate().receipts,
        run: { ...baseInput().run, event_window: { from: "2026-09-07T23:00:00Z", to: NOW } },
        evidence: [
          {
            ...rec,
            material: { ...rec.material, RolePolicyList: [], AttachedManagedPolicies: [] },
            volatile: { ...rec.volatile, RoleIdentityPoliciesEmpty: true, RoleLastUseEmpty: true },
          },
        ],
        events: [
          {
            ...created,
            lineage: { ...created.lineage, role_h: KEY_H },
            request: {
              ...created.request,
              "role.roleId_h": rec.resource.stable_id_h,
              "role.serviceOnlyAtCreation": true,
            },
          },
        ],
      });
    },
  },
  {
    id: "V-041",
    name: "an idle service-linked role is classified in its own account",
    input: () =>
      v041Input({
        evidence: [
          ...orgRecords(),
          role("service", {
            roleClass: "service_linked",
            trust: trust({ service: ["ec2.amazonaws.com"] }),
            attached: [ADMIN_ARN],
            lastUsed: daysAgo(200),
          }),
        ],
      }),
  },
  {
    id: "V-043",
    name: "the setup identity enumerates IAM",
    input: () => {
      const events = burstEvents();
      const first = events[0];
      if (!first) throw Error("missing listing");
      const input = dayZeroEstate(events);
      return { ...input, run: { ...input.run, self_setup_h: [first.principal.arn_h] } };
    },
  },

  ...[true, false].map((delivered) => ({
    id: "V-002",
    name: delivered ? "a trail without streaming delivers to S3" : "a trail without either delivery",
    input: () =>
      baseInput({
        run: { ...baseInput().run, cloudtrail_source: "cwlogs" },
        evidence: [trailRecord("trail", { log_group: false, delivered_minutes_ago: delivered ? 1 : null })],
      }),
  })),
  {
    id: "V-002",
    name: "management event recording is disabled while log validation is switched off",
    input: () =>
      baseInput({
        events: [
          tamperEvent("PutEventSelectors", { request: { "eventSelectors.includeManagementEvents": false } }),
          tamperEvent("UpdateTrail", { request: { enableLogFileValidation: false } }),
        ],
      }),
  },
  {
    id: "V-002",
    name: "successful and refused changes with no resolved trail",
    input: () =>
      baseInput({
        events: [
          tamperEvent("StopLogging", { resource: null }),
          tamperEvent("UpdateTrail", { resource: null, error_code: "AccessDenied" }),
        ],
      }),
  },
  {
    id: "V-002",
    name: "a trail is stopped before the install began watching",
    input: () =>
      baseInput({
        run: { ...baseInput().run, watching_since: NOW },
        events: [tamperEvent("StopLogging", { time: minutesAgo(30) })],
      }),
  },
  ...[true, false].map((overdue) => ({
    id: "V-004",
    name: overdue
      ? "an old unused key remains active beyond its grace period"
      : "an older key is used after a recent rotation",
    input: () =>
      baseInput({
        evidence: [
          keyUser("rotate"),
          keyRecord("left", { user: "rotate", created: keyDays(90), last_used: keyDays(overdue ? 50 : 0) }),
          keyRecord("right", { user: "rotate", created: keyDays(overdue ? 20 : 2) }),
        ],
      }),
  })),
  ...[true, false].flatMap((deployer) =>
    ["masters", "admin policy", "neither"].map((grant) => ({
      id: "V-012",
      name: `${deployer ? "deployment" : "operator"} access entry with ${grant}`,
      input: () =>
        baseInput({
          events: [
            eksEvent({
              is_deployer: deployer,
              request:
                grant === "masters"
                  ? { "kubernetesGroups.systemMasters": true }
                  : grant === "admin policy"
                    ? { policyArn: "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy" }
                    : {},
            }),
          ],
        }),
    })),
  ),
  {
    id: "V-015",
    name: "an intentionally public bucket also has weak block settings",
    input: () => {
      const input = v015PabWeak();
      return baseInput({
        ...input,
        policy: { ...input.policy, intentionally_public_buckets_h: [{ h: STATE_BUCKET_H }] },
      });
    },
  },
  {
    id: "V-018",
    name: "a root caller reads a burst of secrets",
    input: () => {
      const input = burstEstate();
      return baseInput({
        ...input,
        events: input.events?.slice(0, 12).map((e) => ({ ...e, principal: { ...e.principal, type: "Root" } })),
      });
    },
  },
  {
    id: "V-025",
    name: "one recent overrun and an informational advisory status",
    input: () =>
      baseInput({
        self: {
          signals: [
            { code: "SWEEP_OVERRUN", account: ACCOUNT, subject: "streak_1", facts: { streak: 1 } },
            { code: "ADVISORIES_STALE", account: ACCOUNT, subject: "advisories", facts: { level: "info" } },
          ],
        },
      }),
  },
  {
    id: "V-027",
    name: "a root caller suspends versioning and a sensitive bucket sees a smaller delete",
    input: () =>
      baseInput({
        evidence: [object.dataTrail()],
        receipts: object.streamReceipts(),
        event_families: object.objectDataRead(),
        policy: { sensitive_buckets_h: [object.SENSITIVE_H] },
        events: [
          object.suspendVersioning(minutesAgo(5), object.DATA_H, { type: "Root" }),
          object.deleteObjects(minutesAgo(5), 100, object.SENSITIVE_H),
        ],
      }),
  },
  {
    id: "V-029",
    name: "a person opens a shell in the install namespace",
    input: () =>
      baseInput({
        evidence: [
          request("eksaudit.sensitive_verb", {
            user: h("operator"),
            identity: "iam_mapped",
            verb: "create",
            resource: "pods",
            subresource: "exec",
            namespace: "wardensec",
          }),
        ],
        run: runWithManagers(),
        receipts: auditReceipts(),
      }),
  },
  {
    id: "V-035",
    name: "an older active key belongs to an administrator through its group",
    input: () =>
      baseInput({
        evidence: [
          adminUser("console-admin", { console: true, groups: ["admins"], passwordLastUsed: RECENT_USED }),
          groupRecord("admins", { attached: [ADMIN_ARN] }),
          accessKeyRecordFor("active-test-key", "console-admin", "Active", RECENT_USED),
        ],
      }),
  },
  {
    id: "V-041",
    name: "member-trusted roles with a confirmed consumer and privileged access",
    input: () =>
      v041Input({
        evidence: [
          ...orgRecords(),
          role("attached", {
            trust: trust({ aws: [root(OTHER_ACCOUNT)], service: ["ec2.amazonaws.com"] }),
            inline: [BUCKET_READ],
            lastUsed: daysAgo(200),
          }),
          nodegroup("workers", "attached"),
          role("admin-peer", {
            trust: trust({ aws: [root(OTHER_ACCOUNT)] }),
            attached: [ADMIN_ARN],
            lastUsed: daysAgo(200),
          }),
        ],
      }),
  },
  {
    id: "V-043",
    name: "a young role first uses a funds key",
    input: () => {
      const sign = event({ name: "Sign", source: "kms.amazonaws.com", access_key_h: KEY_H });
      return baseInput({ events: [sign], evidence: [youngRole(sign.principal.arn_h, 1)] });
    },
  },
  ...[true, false].map((past) => ({
    id: "V-048",
    name: past ? "expired support inside the network" : "internet exposure before support ends",
    input: () => {
      const n = platformRecord({ identity_class: "aws_engine", name: "rds/postgres", version: "12.19" });
      return vulnInput([n], {
        lifecycle: [
          lifeOf(n, {
            check: "ENGINE_SUPPORT",
            product: "rds",
            support_ends: past ? "2025-01-01" : "2026-09-15",
            exposure: past ? "inside" : "internet",
            deprecated: past,
          }),
        ],
      });
    },
  })),
  {
    id: "V-051",
    name: "the Region has an unread instance inventory and unencrypted defaults",
    input: () =>
      baseInput({
        evidence: [ebsDefaults(false)],
        receipts: [
          ...v051Receipts().filter((r) => r.collector !== "ec2"),
          receipt("ec2", { status: "PARTIAL", reason: "ResourcePolicy" }),
        ],
      }),
  },

  {
    id: "V-002",
    name: "a running instance in a Region without a config recorder",
    input: () => {
      const ctx = normaliseCtx({ region: "us-east-1" });
      const host = normaliseEvidence(
        "ec2.instance",
        { InstanceId: "i-0123456789abcdef0", State: { Name: "running" } },
        ctx,
      );
      const config = normaliseEvidence("config.region", { recording_state: "absent", recorders: 0 }, ctx);
      if (!host.ok || !config.ok) throw Error("unread fixture record");
      return baseInput({
        evidence: [host.record, config.record],
        receipts: [...(baseInput().receipts ?? []), receipt("config")],
      });
    },
  },
  {
    id: "V-024",
    name: "a control is enabled",
    input: () =>
      selfInput([
        alertCall("securityhub.amazonaws.com", "UpdateStandardsControl", minutesAgo(5), {
          request: { controlStatus: "ENABLED" },
        }),
      ]),
  },
  {
    id: "V-029",
    name: "an anonymous secret read and a manager update to aws-auth",
    input: () =>
      baseInput({
        run: runWithManagers(),
        receipts: auditReceipts(),
        evidence: [
          request("eksaudit.anonymous", {
            user: h("system:anonymous"),
            identity: "anonymous",
            verb: "get",
            resource: "secrets",
          }),
          request("eksaudit.awsauth_write", {
            user: MANAGER_H,
            identity: "service_account",
            verb: "patch",
            resource: "configmaps",
            namespace: "kube-system",
          }),
        ],
      }),
  },
  {
    id: "V-041",
    name: "an old role trusts a missing EKS issuer",
    input: () =>
      v041Input({
        evidence: [
          ...orgRecords(),
          role("gone", {
            trust: trust({ federated: [oidc("oidc.eks.us-east-1.amazonaws.com/id/GONE", "eks")] }),
            inline: [BUCKET_READ],
            lastUsed: null,
            created: daysAgo(300),
          }),
        ],
      }),
  },

  {
    id: "V-002",
    name: "a detector is switched on at the fastest publishing interval",
    input: () =>
      baseInput({
        evidence: healthyEvidence(),
        events: [
          tamperEvent("UpdateDetector", {
            resource: null,
            request: { dir_fields: true, enable: true, findingPublishingFrequency: "FIFTEEN_MINUTES" },
          }),
        ],
      }),
  },
  {
    id: "V-003",
    name: "a service-linked role is created",
    input: () => {
      const estate = v003RoleAndPolicyEstate();
      const evidence = estate.evidence.map((r) =>
        r.kind !== "iam.role"
          ? r
          : {
              ...r,
              material: {
                ...r.material,
                RoleClass: "service_linked",
                AssumeRolePolicyDocument: {
                  Statement: [
                    { Effect: "Allow", Action: ["sts:AssumeRole"], Principal: { Service: ["ec2.amazonaws.com"] } },
                  ],
                },
              },
            },
      );
      return baseInput({ ...estate, evidence });
    },
  },
  {
    id: "V-018",
    name: "a burst of reads predates monitoring",
    input: () => {
      const estate = burstEstate();
      return baseInput({ ...estate, run: { ...baseInput().run, ...estate.run, watching_since: NOW } });
    },
  },
  {
    id: "V-025",
    name: "the model outage continues for a third run",
    input: () => {
      const input = baseInput({ self: { signals: [{ code: "LLM_UNAVAILABLE", account: ACCOUNT, subject: "model" }] } });
      const first = runEngine([V025], buildRuleCtx(RuleCtxInput.parse(input)), "meta").findings.find(
        (f) => f.facts.code === "LLM_UNAVAILABLE",
      );
      if (!first) throw Error("missing prior outage");
      return { ...input, history: { baseline: [{ ...first, facts: { ...first.facts, streak: 2 } }] } };
    },
  },
  {
    id: "V-041",
    name: "idle member-trusted role, missing providers and an unused signer",
    input: () => {
      const signer = user("left-c", {
        account: OTHER_ACCOUNT,
        inline: [doc(statement(["kms:Sign"]))],
        created: daysAgo(200),
      });
      return v041Input({
        evidence: [
          ...orgRecords(),
          role("peer", { trust: trust({ aws: [root(OTHER_ACCOUNT)] }), inline: [BUCKET_READ], lastUsed: daysAgo(200) }),
          ...(samlLeftoversEstate().evidence ?? []),
          signer,
          reportRow("left-c", { account: OTHER_ACCOUNT, created: daysAgo(200) }),
          signingKeyRecord("0f0e0d0c-0b0a-4908-8706-0504030277aa", { account: OTHER_ACCOUNT }),
        ],
      });
    },
  },
  {
    id: "V-043",
    name: "a young principal uses admin privileges",
    input: () => deployInput(stackBuild(-100, direct), { watching: at(-240) }),
  },
  {
    id: "V-043",
    name: "a privileged call predates monitoring",
    input: () => deployInput(stackBuild(-100, direct), { watching: at(-30) }),
  },
  {
    id: "V-043",
    name: "an enumeration burst predates monitoring",
    input: () => {
      const input = dayZeroEstate(burstEvents());
      return { ...input, run: { ...input.run, watching_since: NOW } };
    },
  },
  {
    id: "V-046",
    name: "a new advisory has matches in two priority bands",
    input: () => {
      const a = packageRecord({ resource: "i-aaa" }),
        b = packageRecord({ resource: "i-bbb" });
      const fresh = "2026-09-08T01:00:00Z";
      return vulnInput([a, b], {
        items: [
          itemOf(a, { first_in_feed: fresh, facts: { exploited: "wild", strength: "kev", exposure: "internet" } }),
          itemOf(b, { first_in_feed: fresh }),
        ],
      });
    },
  },
  {
    id: "V-048",
    name: "support has expired for a cluster and an internet-facing operating system",
    input: () => {
      const c = eksClusterRecord({ version: "1.24" }),
        n = platformRecord({ identity_class: "os", name: "ubuntu", version: "18.04", reported_by: "instance" });
      return vulnInput([c, n], {
        lifecycle: [
          lifeOf(c, {
            check: "EKS_SUPPORT",
            product: "eks",
            support_ends: "2025-01-31",
            extended_ends: "2026-01-31",
            in_extended: false,
            source: "feed",
          }),
          lifeOf(n, {
            check: "OS_END_OF_LIFE",
            product: "os",
            source: "feed",
            support_ends: "2023-05-31",
            exposure: "internet",
          }),
        ],
      });
    },
  },

  {
    id: "V-001",
    name: "a high-entropy value in application configuration",
    input: () => baseInput({ evidence: [configmapRecord("cm/app", [{ detector: "high_entropy", hmac: KEY_H }])] }),
  },
  {
    id: "V-002",
    name: "an optional EBS plan in an empty Region",
    input: () =>
      baseInput({
        evidence: healthyEvidence().map((r) =>
          r.kind === "guardduty.detector" ? detectorRecord({ features: { malware: false } }) : r,
        ),
        events: [cmkUseEvent()],
      }),
  },
  {
    id: "V-002",
    name: "an unresolved trail stop is refused",
    input: () => baseInput({ events: [tamperEvent("StopLogging", { error_code: "AccessDenied" })] }),
  },
  {
    id: "V-010",
    name: "an administrator role trusts its own account root",
    input: () =>
      baseInput({
        evidence: [iamRole("bootstrap", { trust: HUMAN_TRUST, attached: [ADMIN_ARN], lastUsed: RECENT_USED })],
      }),
  },
  {
    id: "V-012",
    name: "reviewed operators and cluster administrators",
    input: () =>
      baseInput({
        evidence: [
          ...v012EksEstate(),
          ...v012RbacEstate(),
          bindingRecord("external-secrets", {
            role: "external-secrets",
            subjects: [sa()],
            operator: "external_secrets",
          }),
          roleRecord("external-secrets", { rules: [SECRETS_READ] }),
          bindingRecord("argo-admin", { clusterAdmin: true, subjects: [sa()], operator: "argocd" }),
        ],
        policy: { cluster_admins_h: [{ h: ADMIN_ROLE_H, reviewed: "2026-09-01", expires: "2026-11-30" }] },
      }),
  },
  {
    id: "V-013a",
    name: "an enclave host uses a higher hop limit",
    input: () => baseInput({ evidence: [instanceRecord("i-0000000000000001b", { hop_limit: 2, enclave: true })] }),
  },
  {
    id: "V-017a",
    name: "a hostile port scan below the second volume threshold",
    input: () =>
      baseInput({
        evidence: [
          flowSourceRecord("public", "scanner", {
            ports: 1200,
            refused_ports: 1200,
            flows: 1500,
            rejected: 1200,
            src_class: "tor_exit",
          }),
        ],
        receipts: [...(baseInput().receipts ?? []), receipt("flowlogs")],
      }),
  },
  {
    id: "V-024",
    name: "a recorder stopped before monitoring began",
    input: () =>
      selfInput([stopRecorder(minutesAgo(50))], { run: { ...baseInput().run, watching_since: minutesAgo(10) } }),
  },
  {
    id: "V-024",
    name: "a service-linked role removes a configuration rule",
    input: () => selfInput([deleteConfigRuleBySlr(minutesAgo(50))]),
  },
  {
    id: "V-025",
    name: "a capped read and a quiet write stream",
    input: () =>
      baseInput({
        receipts: [
          receipt("kms", { status: "PARTIAL", reason: "ResourcePolicy" }),
          receipt("cloudtrail-events", {
            status: "PARTIAL",
            reason: "WriteStreamQuiet",
            controls: [control("C1b", "FAIL")],
          }),
        ],
      }),
  },
  {
    id: "V-025",
    name: "tamper, overruns, stale advisories and unread boards",
    input: () =>
      baseInput({
        self: {
          signals: [
            { code: "EVENT_READ_FLOODED", account: ACCOUNT, subject: "tamper" },
            { code: "LANE_FLOODED", account: ACCOUNT, subject: "flood_with_tamper" },
            { code: "SWEEP_OVERRUN", account: ACCOUNT, subject: "streak_3", facts: { streak: 3 } },
            { code: "ADVISORIES_STALE", account: ACCOUNT, subject: "advisories", facts: { level: "high" } },
            { code: "COVERAGE_GAP", account: ACCOUNT, subject: "log_boards", facts: { unread: 1, truncated: false } },
          ],
        },
      }),
  },
  {
    id: "V-027",
    name: "writes, expiry and large reads from a sensitive bucket",
    input: () =>
      baseInput({
        evidence: [object.dataTrail()],
        receipts: object.streamReceipts(),
        event_families: object.objectDataRead(),
        policy: { sensitive_buckets_h: [object.SENSITIVE_H] },
        events: [
          object.expireObjects(minutesAgo(5), object.SENSITIVE_H),
          object.sseCWrite(minutesAgo(5), object.SENSITIVE_H),
          object.deleteObjects(minutesAgo(5), 1000, object.SENSITIVE_H),
          ...object.getObjects(30, 1000, object.SENSITIVE_H, { in_org: false }),
        ],
      }),
  },
  {
    id: "V-029",
    name: "hourly audit events with the install's managers identified",
    input: () => baseInput({ evidence: hourlyEstate(), run: runWithManagers(), receipts: auditReceipts() }),
  },
  {
    id: "V-049",
    name: "important cache update, overdue database maintenance and scheduled search update",
    input: () => {
      const input = pending();
      for (const u of input.vulns?.updates ?? []) {
        if (u.check === "CACHE_SECURITY_UPDATE") u.severity = "important";
        if (u.check === "DB_MAINTENANCE_PENDING") u.forced_apply_date = "2026-09-01T00:00:00Z";
        if (u.check === "SEARCH_SOFTWARE_UPDATE") u.automated_update_date = NOW;
      }
      return input;
    },
  },
  {
    id: "V-051",
    name: "a volume uses a pending key beside an idle key with rotation off",
    input: () =>
      baseInput({
        receipts: v051Receipts(),
        evidence: [
          kmsKey("used", { state: "PendingDeletion" }),
          kmsKey("idle", { rotation: false }),
          volume("v", { key: "used", encrypted: false, attachedTo: "h" }),
          ebsDefaults(false),
        ],
      }),
  },
];
