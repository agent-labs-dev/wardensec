import { describe, expect, it } from "vitest";
import { STATE_BUCKET_PATTERN } from "../src/model/config.js";
import { deadmanAlarmName, deadmanMetricName } from "../src/selfcheck/deadman.js";
import type { CfnObject } from "./cfn.js";
import {
  DEFAULT_STACK_ID,
  ESTATE_TEMPLATES,
  type EstateIdentity,
  type EstateName,
  estateNames,
  INSTALL_ID_LENGTH,
  INSTALL_ID_PATTERN,
  MIGRATION_SOURCE_TEMPLATES,
  maxPatternLength,
  NAMED_TYPES,
  parameterPattern,
  survivesDeletion,
  templateNames,
} from "./estate-names.js";
import { loadTemplate } from "./policy-docs.js";

// The line this holds: there is one Warden per estate, so every name the templates give AWS is fixed - except the
// names of surviving resources, the replaceable installation load balancer and the Cognito domain.
// It is read out of the templates through tools/estate-names.ts rather than listed here, so a resource added next
// month is covered the day it lands: a survivor with a fixed name fails, and so does a passing resource that drags the
// install's id into a name it does not need.
//
// Why survivors need the id: the state bucket carries S3 Object Lock in COMPLIANCE mode, so nothing - not the deploy
// role, not root, not AWS Support - can remove it before its retention runs out. A reinstall that wanted the same name
// would be locked out of the account for that long. A secret's name is held for its recovery window the same way.

const ACCOUNT = "000000000000";
const REGION = "eu-central-1";
// The longest region names AWS has published are fourteen characters. A name that carries the region (the flow-log
// sensor's results bucket) has to fit there, not only in the region the other cases use.
const LONGEST_REGION = "ap-southeast-2";
const FIRST = "abcdefgh";
const SECOND = "stuvwxyz";

const identity = (over: Partial<EstateIdentity> = {}): EstateIdentity => ({
  installId: FIRST,
  account: ACCOUNT,
  region: REGION,
  stackId: DEFAULT_STACK_ID,
  ...over,
});

const key = (n: EstateName): string => `${n.template}.${n.logicalId}`;
const byKey = (names: readonly EstateName[]): Map<string, string> => new Map(names.map((n) => [key(n), n.name]));

// A name the operator supplies outright (the spoke role) is the operator's to keep apart; it is not a fixed string.
function isBareParameterRef(template: CfnObject, logicalId: string, property: string): boolean {
  const resources = template.Resources as Record<string, CfnObject>;
  const value = (resources[logicalId]?.Properties as CfnObject | undefined)?.[property];
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const keys = Object.keys(value);
  if (keys.length !== 1 || keys[0] !== "Ref") return false;
  const parameters = template.Parameters as Record<string, unknown> | undefined;
  return parameters !== undefined && String((value as CfnObject).Ref) in parameters;
}

describe("a name carries InstallId if and only if it survives", () => {
  const first = estateNames(identity());
  const second = estateNames(identity({ installId: SECOND }));
  const templates = new Map(ESTATE_TEMPLATES.map((t) => [t.name, loadTemplate(t)]));

  it("covers every template and every resource that has a name of its own", () => {
    expect(first.length).toBeGreaterThan(90);
    // the address stack names nothing of its own any more: its one resource is the zone, whose name is the operator's
    // answer. Every other template names something but Defend's per-cluster stack: an access entry and a security group
    // rule, neither with a name of its own.
    expect(new Set(first.map((n) => n.template))).toEqual(
      new Set(ESTATE_TEMPLATES.map((t) => t.name).filter((name) => name !== "address" && name !== "defend-cluster")),
    );
    // The table is the rule: a type with a name AWS keeps unique has to be in it, or nothing checks its name.
    for (const t of ESTATE_TEMPLATES) {
      const template = templates.get(t.name) as CfnObject;
      for (const [logicalId, raw] of Object.entries(template.Resources as Record<string, CfnObject>)) {
        const type = String(raw.Type);
        if (!type.startsWith("AWS::")) continue;
        // An inline role policy's RoleName names the role it attaches to, not itself.
        if (type === "AWS::IAM::RolePolicy") continue;
        const properties = (raw.Properties ?? {}) as CfnObject;
        for (const property of ["BucketName", "RoleName", "ManagedPolicyName", "UserName", "AliasName", "TopicName"]) {
          if (properties[property] === undefined) continue;
          expect(
            NAMED_TYPES[type]?.property,
            `${t.name}.${logicalId} sets ${property} but ${type} is not in the table`,
          ).toBe(property);
        }
      }
    }
  });

  it("gives every survivor this install's id, and a reinstall a different name", () => {
    const other = byKey(second);
    const wrong: string[] = [];
    for (const n of first.filter((x) => x.survives)) {
      if (!n.name.includes(FIRST)) wrong.push(`${key(n)} survives but ${n.name} does not carry InstallId`);
      if (other.get(key(n)) === n.name) wrong.push(`${key(n)} survives but is ${n.name} for every install`);
    }
    expect(wrong).toEqual([]);
  });

  it("keeps every other name fixed: the same for every install, and free of the id", () => {
    const other = byKey(second);
    const wrong: string[] = [];
    for (const n of first.filter((x) => !x.survives)) {
      if (key(n) === "edge.Alb" || key(n) === "base.UserPoolDomain") {
        const pattern = (id: string) =>
          key(n) === "edge.Alb"
            ? new RegExp(`^wardensec-${id}-e[1-9][0-9]{0,11}$`)
            : new RegExp(`^wardensec-edge-${id}$`);
        expect(n.name).toMatch(pattern(FIRST));
        expect(other.get(key(n))).toMatch(pattern(SECOND));
        continue;
      }
      if (n.name.includes(FIRST)) wrong.push(`${key(n)} does not survive but ${n.name} carries InstallId`);
      if (other.get(key(n)) !== n.name) wrong.push(`${key(n)} does not survive but moves with the install`);
    }
    expect(wrong).toEqual([]);
  });

  it("holds the rule on the templates' own source, not only on the rendered names", () => {
    // A survivor's name is built from InstallId in the template itself, and nothing else in any template mentions it
    // except the references to those names (policies, outputs, links) and the parameter that carries it.
    for (const n of first) {
      const template = templates.get(n.template) as CfnObject;
      const resource = (template.Resources as Record<string, CfnObject>)[n.logicalId] as CfnObject;
      const source = JSON.stringify((resource.Properties as CfnObject)[n.property]);
      if (n.template === "edge" && n.logicalId === "ConsoleTargetGroup") {
        expect((resource.Properties as CfnObject)[n.property]).toEqual({
          "Fn::If": ["ScopedConsoleTarget", { "Fn::Sub": "wardensec-edge-con-${InstallId}" }, "wardensec-edge-con"],
        });
      } else if (key(n) === "edge.Alb" || key(n) === "base.UserPoolDomain") {
        expect((resource.Properties as CfnObject)[n.property]).toEqual({
          "Fn::Sub":
            key(n) === "edge.Alb" ? "wardensec-${InstallId}-e${EdgeGeneration}" : "wardensec-edge-${InstallId}",
        });
      } else expect(source.includes("InstallId"), `${key(n)} ${source}`).toBe(n.survives);
    }
  });

  it("is the survivors' list the uninstall report reads", () => {
    expect(
      first
        .filter((n) => n.survives)
        .map((n) => `${n.template} ${n.logicalId} ${n.name}`)
        .sort(),
    ).toEqual(
      [
        `applier ApplierJournal wardensec-apply-${ACCOUNT}-${REGION}-${FIRST}`,
        `applier DeploymentArtifacts wardensec-templates-${ACCOUNT}-${REGION}-${FIRST}`,
        `base FenceDenyPolicy Wardensec-Defend-Fence-${FIRST}`,
        `member-fence-admin FenceDenyPolicy Wardensec-Defend-Fence-${FIRST}`,
        `hub StateBucket wardensec-state-${ACCOUNT}-${FIRST}`,
        // The authority bucket of the first generation (authority-and-license.md 3.4).
        `hub AuthorityBucket wardensec-authority-${ACCOUNT}-${FIRST}-g01`,
        // The spool bucket: retained, and S3 keeps a bucket that holds anything.
        `hub SpoolBucket wardensec-spool-${ACCOUNT}-${FIRST}`,
        `hub FirstNoticeBucket wardensec-advisories-${ACCOUNT}-${FIRST}-n`,
        // the signed-code bucket, retained like the spool: a function's signed zip outlives the stack.
        `hub SignedCodeBucket wardensec-signed-${ACCOUNT}-${FIRST}`,
        // the advisories bucket, retained like the spool.
        `hub AdvisoriesBucket wardensec-advisories-${ACCOUNT}-${FIRST}`,
        `base LedgerKeyAlias alias/wardensec-ledger-${FIRST}`,
        `hub LedgerLogGroup /wardensec/ledger/${FIRST}`,
        `base SecretsKeyAlias alias/wardensec-secrets-${FIRST}`,
        `hub ScannerSecret wardensec/${FIRST}/scanner`,
        `hub PeopleKeySecret wardensec/${FIRST}/people-key`,
        `hub EmbersSecret wardensec/${FIRST}/embers`,
        // the push step's staged values, written by the gate, mounted by the scanner.
        `hub PushStagedSecret wardensec/${FIRST}/push-staged`,
        `edge EdgeLogBucket wardensec-edge-logs-${ACCOUNT}-${FIRST}`,
        // the user pool: retained so a create that rolls back finishes, and removed by the recovery or the uninstall.
        `base UserPool wardensec-edge-${FIRST}`,
        `flowlogs ResultsBucket wardensec-athena-${ACCOUNT}-${REGION}-${FIRST}`,
        // The release store: deleted with its own stack only once retire empties it.
        `release ReleaseBucket wardensec-release-${ACCOUNT}-${FIRST}`,
        `release-foundation ReleaseBucket wardensec-release-${ACCOUNT}-${FIRST}`,
        `release ImageRepository wardensec/${FIRST}/wardensec`,
        `release ChartRepository wardensec/${FIRST}/charts/wardensec`,
      ].sort(),
    );
  });

  it("decides survival from the template: a retained resource, or a type AWS keeps the name of", () => {
    expect(survivesDeletion("AWS::SecretsManager::Secret", {})).toBe(true);
    expect(survivesDeletion("AWS::S3::Bucket", {})).toBe(false);
    expect(survivesDeletion("AWS::S3::Bucket", { DeletionPolicy: "Retain" })).toBe(true);
    expect(survivesDeletion("AWS::S3::Bucket", { DeletionPolicy: "RetainExceptOnCreate" })).toBe(true);
    expect(survivesDeletion("AWS::KMS::Alias", { UpdateReplacePolicy: "Retain" })).toBe(true);
    // A container the template explicitly deletes but never empties outlives the stack while it holds anything.
    expect(survivesDeletion("AWS::S3::Bucket", { DeletionPolicy: "Delete" })).toBe(true);
    expect(survivesDeletion("AWS::ECR::Repository", { DeletionPolicy: "Delete" })).toBe(true);
    expect(
      survivesDeletion("AWS::ECR::Repository", { DeletionPolicy: "Delete", Properties: { EmptyOnDelete: false } }),
    ).toBe(true);
    expect(
      survivesDeletion("AWS::ECR::Repository", { DeletionPolicy: "Delete", Properties: { EmptyOnDelete: true } }),
    ).toBe(false);
    expect(survivesDeletion("AWS::IAM::Role", { DeletionPolicy: "Delete" })).toBe(false);
    expect(survivesDeletion("AWS::KMS::Alias", { DeletionPolicy: "Delete" })).toBe(false);
  });
});

describe("no two resources in one estate share a name", () => {
  // The hub account is where every template can land at once. The spoke there attaches the hub's four policies rather
  // than creating its own (condition NotInHubAccount), which is the one place two templates name the same thing.
  // the hub stack holds the hub account's own forwarder rules in the hub's region; a member stack there makes them
  // only in the hub's other regions (condition ForwarderHere), so the two never collide.
  it.each(["", "V2"])(
    "is true in every scope AWS keeps a name unique in for deploy generation %j",
    (DeployRoleSuffix) => {
      const estate = ESTATE_TEMPLATES.filter(
        (template) => DeployRoleSuffix === "V2" || template.name !== "release-foundation",
      );
      const names = estateNames(
        identity({
          parameters: { HubAccountId: ACCOUNT, HubRegion: REGION, DeployRoleSuffix },
        }),
        estate,
      ).filter((name) => name.enabled);
      expect(
        names
          .filter((name) => name.type === "AWS::S3::Bucket" && name.name === `wardensec-release-${ACCOUNT}-${FIRST}`)
          .map((name) => name.template),
      ).toEqual([DeployRoleSuffix === "V2" ? "release-foundation" : "release"]);
      const seen = new Map<string, string>();
      const clashes: string[] = [];
      // Each template is parsed once: parsing one per name took this test past vitest's five seconds under load.
      const parsed = new Map<string, ReturnType<typeof loadTemplate>>();
      for (const n of names) {
        // An operator-supplied name is the operator's.
        let template = parsed.get(n.template);
        if (template === undefined) {
          template = loadTemplate(ESTATE_TEMPLATES.find((t) => t.name === n.template) as never);
          parsed.set(n.template, template);
        }
        if (isBareParameterRef(template, n.logicalId, n.property)) continue;
        const slot = `${n.scope} ${n.type} ${n.name}`;
        const before = seen.get(slot);
        if (before !== undefined) clashes.push(`${key(n)} and ${before} are both ${n.name}`);
        seen.set(slot, key(n));
      }
      expect(clashes).toEqual([]);
    },
  );
});

describe("every name fits AWS's length at the widest value the templates admit", () => {
  it("measures InstallId off each template's own pattern", () => {
    for (const t of ESTATE_TEMPLATES) {
      const pattern = parameterPattern(loadTemplate(t), "InstallId");
      if (pattern === undefined) continue;
      expect(pattern, t.name).toBe(INSTALL_ID_PATTERN.source);
      expect(maxPatternLength(pattern), t.name).toBe(INSTALL_ID_LENGTH);
    }
  });

  it("holds in the longest region", () => {
    expect(LONGEST_REGION.length).toBe(14);
    const over: string[] = [];
    for (const t of ESTATE_TEMPLATES) {
      for (const region of [REGION, LONGEST_REGION]) {
        for (const n of templateNames(t, identity({ region, installId: "z".repeat(INSTALL_ID_LENGTH) }))) {
          if (n.name.length > n.limit) over.push(`${key(n)}: ${n.name.length} > ${n.limit} in ${region}`);
        }
      }
    }
    expect(over).toEqual([]);
  });
});

describe("the hub's names, as an operator will read them", () => {
  const hub = estateNames(
    identity(),
    ESTATE_TEMPLATES.filter((t) => ["hub", "hub-global"].includes(t.name)),
  );

  it("are the fixed base names and the survivors with this install's id", () => {
    expect(hub.map((n) => `${n.template} ${n.logicalId} ${n.name}`)).toEqual([
      "hub ReadExtras Wardensec-ReadExtras",
      "hub ReadFlowLogs Wardensec-ReadExtras-FlowLogs",
      "hub ReadLedger Wardensec-ReadExtras-Ledger",
      "hub DenySecrets Wardensec-Deny-Secrets",
      "hub DenyDataPlane Wardensec-Deny-DataPlane",
      "hub EcsBootRead Wardensec-ReadExtras-EcsBoot",
      "hub HubRole Wardensec-Hub-ReadOnly",
      "hub ValidateRole Wardensec-Validate",
      "hub HubSpoke Wardensec-Spoke-ReadOnly",
      "hub AgentInvokeRole Wardensec-Agent-Invoke",
      `hub ModelLaneLeadInvoke Wardensec-Model-lead-${"a".repeat(39)}`,
      `hub ModelLaneTriageInvoke Wardensec-Model-triage-${"a".repeat(39)}`,
      `hub ModelLaneHuntInvoke Wardensec-Model-hunt-${"a".repeat(39)}`,
      `hub ModelLaneRefuterInvoke Wardensec-Model-refuter-${"a".repeat(39)}`,
      // the hub account's forward role and the event lane.
      "hub HubTrailForwarder wardensec-trail",
      "hub HubTrailForwarderEcr wardensec-trail-ecr",
      "hub HubTrailIntegrity wardensec-trail-integrity",
      "hub HubTrailRecon wardensec-trail-hub-recon",
      "hub HubTrailStackSetAdmin wardensec-trail-stackset-admin",
      "hub LaneQueue wardensec-lane",
      "hub LanePriorityQueue wardensec-lane-priority",
      "hub LaneInRule wardensec-lane-in",
      "hub HubTrailDecoys wardensec-trail-decoys-in",
      "hub LaneReconInRule wardensec-lane-recon-in",
      // the members' ECR pushes, onto the lane queue.
      "hub LaneEcrInRule wardensec-lane-ecr-in",
      "hub LanePriorityInRule wardensec-lane-priority-in",
      // the lane's stall and delivery alarms and its watcher.
      "hub LaneStalledAlarm wardensec-lane-stalled",
      "hub LanePriorityStalledAlarm wardensec-lane-priority-stalled",
      "hub LaneUndeliveredAlarm wardensec-lane-undelivered",
      "hub LaneWatcherRule wardensec-watch-lane",
      `hub StateBucket wardensec-state-${ACCOUNT}-${FIRST}`,
      `hub AuthorityBucket wardensec-authority-${ACCOUNT}-${FIRST}-g01`,
      `hub SpoolBucket wardensec-spool-${ACCOUNT}-${FIRST}`,
      `hub FirstNoticeBucket wardensec-advisories-${ACCOUNT}-${FIRST}-n`,
      `hub LedgerLogGroup /wardensec/ledger/${FIRST}`,
      "hub RanFilter wardensec-ran",
      "hub DeadmanAlarm wardensec-deadman",
      "hub VerdictReadFailedAlarm wardensec-verdict-read-failed",
      "hub LogRanFilter wardensec-ran-log",
      "hub LogDeadmanAlarm wardensec-deadman-log",
      "hub AuthorityAlarmFilter wardensec-authority-alarm",
      "hub AuthorityAlarm wardensec-authority-alarm",
      "hub ObservedFilter wardensec-observed",
      "hub RunIncompleteFilter wardensec-run-incomplete",
      "hub CoveragePctFilter wardensec-coverage-pct",
      "hub SelfCriticalNewFilter wardensec-self-critical-new",
      "hub NoticeNewFilter wardensec-notice-new",
      "hub UndeliveredNewFilter wardensec-undelivered-new",
      "hub SelfCriticalNewAlarm wardensec-self-critical-new",
      "hub ObsBlockMissingAlarm wardensec-obs-block-missing",
      "hub RunsIncompleteAlarm wardensec-runs-incomplete",
      "hub CoverageLowAlarm wardensec-coverage-low",
      "hub NoticeNewAlarm wardensec-notice-new",
      "hub UndeliveredNewAlarm wardensec-undelivered-new",
      "hub HealthDashboard wardensec-health",
      "hub TrailUnexpectedWriteFilter wardensec-unexpected-write",
      "hub TrailUnexpectedWriteAlarm wardensec-unexpected-write",
      "hub TrailErrorBurstFilter wardensec-error-burst",
      "hub TrailErrorBurstAlarm wardensec-error-burst",
      "hub UnusedAccessAnalyzer wardensec-unused-access",
      "hub NoticeTopic wardensec-notice",
      `hub ScannerSecret wardensec/${FIRST}/scanner`,
      `hub PeopleKeySecret wardensec/${FIRST}/people-key`,
      `hub EmbersSecret wardensec/${FIRST}/embers`,
      `hub PushStagedSecret wardensec/${FIRST}/push-staged`,
      "hub SecretsReaderRole wardensec-secrets-reader",
      "hub ConsoleRole Wardensec-Console",
      "hub NotaryRole Wardensec-Authority-Notary",
      "hub NotaryLogGroup /aws/lambda/wardensec-authority-notary",
      "hub NotaryFunction wardensec-authority-notary",
      "hub NotaryDrainRule wardensec-notary-drain",
      "hub NotaryRefusalsAlarm wardensec-authority-notary-refusals",
      // the checks function, its role, ceiling, network group and log.
      "hub ChecksRole Wardensec-Checks",
      "hub ChecksSecurityGroup wardensec-checks",
      "hub ChecksLogGroup /aws/lambda/wardensec-checks",
      "hub ChecksFunction wardensec-checks",
      // the advisory fetch function, its bucket and its schedule.
      `hub AdvisoriesBucket wardensec-advisories-${ACCOUNT}-${FIRST}`,
      "hub AdvisoriesRole Wardensec-Advisories-Fetch",
      "hub AdvisoriesLogGroup /aws/lambda/wardensec-advisories",
      "hub AdvisoriesFunction wardensec-advisories",
      "hub AdvisoriesScheduleRule wardensec-advisories-fetch",
      // the optional SBOM export.
      "hub SbomRole Wardensec-Sbom-Export",
      "hub SbomLogGroup /aws/lambda/wardensec-sbom",
      "hub SbomFunction wardensec-sbom",
      "hub SbomScheduleRule wardensec-sbom-export",
      "hub SbomWatcherRule wardensec-watch-sbom",
      // code signing for the verifier.
      `hub SignedCodeBucket wardensec-signed-${ACCOUNT}-${FIRST}`,
      "hub CodeSigningWatcherRule wardensec-watch-code-signing",
      "hub EndpointSecurityGroup wardensec-endpoints",
      "hub PodIdentityWatcherRule wardensec-watch-pod-identity",
      "hub EcsChangeWatcherRule wardensec-watch-ecs",
      "hub EcsRoleUseWatcherRule wardensec-watch-ecs-roles",
      "hub EcsScheduleWatcherRule wardensec-watch-ecs-schedule",
      "hub EcsOverrideWatcherRule wardensec-watch-ecs-overrides",
      "hub SecretPolicyWatcherRule wardensec-watch-secret-policies",
      "hub EndpointWatcherRule wardensec-watch-vpc-endpoints",
      "hub EndpointDeletionWatcherRule wardensec-watch-vpc-endpoint-deletions",
      "hub ReusedS3EndpointNoticeRule wardensec-watch-reused-s3-endpoint",
      "hub AuthorityBucketWatcherRule wardensec-watch-authority-bucket",
      "hub NotaryWatcherRule wardensec-watch-notary",
      // the cluster's audit detectors and the install's watchers.
      "hub AdmissionChangedFilter wardensec-audit-admission-changed",
      "hub NamespaceDeletedFilter wardensec-audit-namespace-deleted",
      "hub NamespaceEnteredFilter wardensec-audit-namespace-entered",
      "hub AuditHeartbeatFilter wardensec-audit-heartbeat",
      "hub AdmissionChangedAlarm wardensec-admission-changed",
      "hub NamespaceDeletedAlarm wardensec-namespace-deleted",
      "hub NamespaceEnteredAlarm wardensec-namespace-entered",
      "hub AuditSilentAlarm wardensec-audit-silent",
      "hub StackWatcherRule wardensec-watch-stacks",
      "hub ReleaseWatcherRule wardensec-watch-release",
      "hub InstallWatcherRule wardensec-watch-install",
      "hub LedgerProtectionRule wardensec-watch-ledger",
      "hub InstallerNoticeRule wardensec-watch-installer-notice",
      // the hub administrator's StackSet, administration-role and stack calls, on the trail bus.
      "hub StackSetWatcherRule wardensec-watch-stacksets",
      "hub StackSetAdminRoleWatcherRule wardensec-watch-stackset-admin-role",
      "hub StackCallWatcherRule wardensec-watch-stack-calls",
      "hub DnsNxdomainFilter wardensec-dns-nxdomain",
      "hub DnsNxdomainAlarm wardensec-dns-nxdomain",
      "hub DnsLongQnameFilter wardensec-dns-long-qname",
      "hub DnsLongQnameAlarm wardensec-dns-long-qname",
      "hub-global HubTrailGlobalAudit wardensec-trail-hub-global-audit",
      "hub-global HubTrailGlobalRecon wardensec-trail-hub-global-recon",
      "hub-global GlobalPagerTopic wardensec-pager-global",
      "hub-global IamRoleWatcherRule wardensec-watch-iam-roles",
      "hub-global IamServiceRoleWatcherRule wardensec-watch-iam-service-roles",
      "hub-global DeployAttachmentsWatcherRule wardensec-watch-deploy-attachments",
      "hub-global ForwarderWatcherRule wardensec-watch-forwarders",
      "hub-global IamPolicyWatcherRule wardensec-watch-iam-policies",
      "hub-global IamBoundaryWatcherRule wardensec-watch-iam-boundaries",
      "hub-global DeployFuseWatcherRule wardensec-watch-deploy-fuse",
      "hub-global GlobalInstallerNoticeRule wardensec-watch-installer-notice-global",
      "hub-global EdgeZoneWatcherRule wardensec-watch-edge-zones",
      "hub-global EdgeDomainWatcherRule wardensec-watch-edge-domains",
    ]);
  });
});

describe("what the rest of the product reads off those names", () => {
  const named = estateNames(identity());
  const nameOf = (k: string): string => byKey(named).get(k) as string;

  it("the scanner's state.bucket schema accepts the bucket the hub creates, and reads the account off it", () => {
    expect(STATE_BUCKET_PATTERN.test(nameOf("hub.StateBucket"))).toBe(true);
    expect(STATE_BUCKET_PATTERN.exec(nameOf("hub.StateBucket"))?.[1]).toBe(ACCOUNT);
    expect(STATE_BUCKET_PATTERN.exec(nameOf("hub.StateBucket"))?.[2]).toBe(FIRST);
    // The shape with an instance and an environment is gone, and so is the bare account form: one install per estate
    // and the hub names no state bucket without its InstallId.
    expect(STATE_BUCKET_PATTERN.test(`wardensec-state-${ACCOUNT}-wardensec-prod`)).toBe(false);
    expect(STATE_BUCKET_PATTERN.test(`wardensec-state-${ACCOUNT}`)).toBe(false);
    expect(STATE_BUCKET_PATTERN.test(`wardensec-state-${ACCOUNT}-ABCDEFGH`)).toBe(false);
  });

  it("the dead-man check finds the alarm and metric the hub creates, whatever the ledger group's id", () => {
    expect(deadmanAlarmName(nameOf("hub.LedgerLogGroup"))).toBe(nameOf("hub.DeadmanAlarm"));
    expect(deadmanAlarmName(nameOf("hub.LedgerLogGroup"), "log")).toBe(nameOf("hub.LogDeadmanAlarm"));
    expect(deadmanMetricName(nameOf("hub.LedgerLogGroup"))).toBe("WardensecRan");
  });
});

describe("the longest string an AllowedPattern admits", () => {
  it("measures the shapes the templates use", () => {
    expect(maxPatternLength("^[a-z0-9-]{1,16}$")).toBe(16);
    expect(maxPatternLength("^[a-z][a-z0-9-]{0,13}$")).toBe(14);
    expect(maxPatternLength("^$|^[a-z][a-z0-9-]{0,13}$")).toBe(14);
    expect(maxPatternLength("^[a-z2-7]{8}$")).toBe(8);
  });

  it("refuses a pattern it cannot measure rather than guessing one", () => {
    expect(() => maxPatternLength("^[a-z]+$")).toThrow(/unbounded/);
  });
});

// Defend's stacks exist only while Defend is on, so nothing of theirs survives and no name carries the install's id;
// and every name is one the Defend SCPs and the Witness already watch by pattern, so a renamed resource could never sit
// outside them.
describe("the Defend stacks' names", () => {
  const defend = estateNames(identity()).filter((n) => n.template === "defend" || n.template === "member-defend");

  it("are fixed, survive nothing and carry no install id", () => {
    expect(defend.length).toBeGreaterThan(20);
    for (const n of defend) {
      expect(n.survives, key(n)).toBe(false);
      expect(n.name.includes(FIRST), key(n)).toBe(false);
    }
  });

  it("fall under the patterns the Defend SCPs protect", () => {
    const pattern: Record<string, RegExp> = {
      "AWS::IAM::Role": /^Wardensec-Defend-[A-Za-z0-9]+$/,
      // the Defend roles' boundaries are Wardensec-Boundary-Defend-*, which ProtectDefendRoles' policy pattern
      // (*Wardensec-*Defend-*) and the organisation guard's ProtectRoles (Wardensec-Boundary*) both hold.
      "AWS::IAM::ManagedPolicy": /^Wardensec-(Boundary-)?Defend-[A-Za-z0-9-]+$/,
      "AWS::Events::Rule": /^wardensec-(defend-|watch-defend$)/,
      // the member stack's fence writer and its log carry the name the design gives them. No Defend SCP names
      // them (the Hold SCP is at its size cap): the version runs only the release's code
      // hash, and the act role may only invoke its alias.
      // the verifier's intake falls under the hub SCP's wardensec-defend* function pattern too, and so does
      //  verifier-plan, and the standing orders' function.
      "AWS::Lambda::Function": /^wardensec-(defend|defend-intake|defend-plan|defend-orders|fence-writer)$/,
      "AWS::Logs::LogGroup":
        /^(\/wardensec\/ledger-defend|\/aws\/lambda\/wardensec-(defend|defend-intake|defend-plan|defend-orders|fence-writer))$/,
      "AWS::Logs::MetricFilter": /^wardensec-defend-/,
      "AWS::CloudWatch::Alarm": /^wardensec-defend-/,
      // the verifier's intake queue joins its trail queue;: and its two order queues.
      "AWS::SQS::Queue": /^wardensec-defend-(trail|intake|orders|orders-wide)$/,
      // the CONFIRM topic is held by name in the hub SCP; the confirm key and its alias by the key's own policy.
      "AWS::SNS::Topic": /^wardensec-defend-confirm$/,
      "AWS::KMS::Alias": /^alias\/wardensec-defend-confirm$/,
      // Security groups are held by the enclave tag (ProtectDefendNetwork), and named for it.
      "AWS::EC2::SecurityGroup": /^wardensec-defend-/,
    };
    for (const n of defend) {
      const want = pattern[n.type];
      expect(want, `${key(n)} ${n.type} has no pattern here`).toBeDefined();
      expect(n.name, key(n)).toMatch(want as RegExp);
    }
    // The managed policies the spoke makes are all under /wardensec/, which the hold SCP and the act guard protect;
    // This line's subject changed: the roles' boundaries are at path /, where the organisation guard's RequireBoundary
    // admits them, and the hold SCP's ProtectDefendRoles names them by pattern.
    const spoke = loadTemplate(ESTATE_TEMPLATES.find((t) => t.name === "member-defend") as never);
    for (const [id, r] of Object.entries(spoke.Resources as Record<string, CfnObject>)) {
      if (r.Type !== "AWS::IAM::ManagedPolicy") continue;
      const name = String((r.Properties as CfnObject).ManagedPolicyName);
      expect((r.Properties as CfnObject).Path, id).toBe(name.startsWith("Wardensec-Boundary-") ? "/" : "/wardensec/");
    }
  });
});

describe("a migration's source template", () => {
  it.each(MIGRATION_SOURCE_TEMPLATES)(
    "$name hands each resource to $becomes under the same name, and retains nothing as released",
    (t) => {
      const source = loadTemplate(t).Resources as Record<string, CfnObject>;
      const target = loadTemplate(ESTATE_TEMPLATES.find((x) => x.name === t.becomes) as never).Resources as Record<
        string,
        CfnObject
      >;
      expect(Object.keys(source).length).toBeGreaterThan(0);
      for (const [id, r] of Object.entries(source)) {
        // Retain is applied only by the migration's retain-old step (src/setup/migrate-member.ts withRetain), so an
        // uninstall that deletes the released stacks removes what they made.
        expect([r.DeletionPolicy, r.UpdateReplacePolicy], id).toEqual([undefined, undefined]);
        const into = target[id] as CfnObject;
        expect(into?.Type, id).toBe(r.Type);
        const property = NAMED_TYPES[String(r.Type)]?.property as string;
        expect((into.Properties as CfnObject)[property], id).toEqual((r.Properties as CfnObject)[property]);
        // The member stack does not retain it: once imported, its own lifecycle is the member stack's.
        expect(into.DeletionPolicy, id).not.toBe("Retain");
      }
    },
  );
});
