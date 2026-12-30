import type { RuleId } from "../model/index.js";
import { ABSENT_REGION_FACT } from "./finding-checks.js";
import { EXTRA_FACT_LEGEND } from "./legend-extra.js";
import { observedLegend } from "./legend-observed.js";

export interface FactMeaning {
  means: string;
  derived: boolean;
}

export type RuleLegend = Readonly<Record<string, FactMeaning>>;

const d = (means: string): FactMeaning => ({ means, derived: true });
const r = (means: string): FactMeaning => ({ means, derived: false });

// Time of grouped activity and its relation to the start of observation.
const CALL_TIME: RuleLegend = {
  last_call_at: d("When the latest call, audit row or GuardDuty activity it groups was made, over all of them"),
  before_install: d(
    "True when every call it groups was made before the install's watch start: shown at INFO, never judged",
  ),
};

// What the engine marks on a finding of a check its rule declares an act or a condition (rules/engine.ts actedOf).
const ACTED: RuleLegend = {
  acted: d("True when the finding says something was used or switched off: it seeds a case as a call does"),
};
const CONDITION: RuleLegend = {
  condition: d("True when the finding is a condition even read as a change: it seeds no case"),
};

const BASE_FACT_LEGEND: Readonly<Partial<Record<RuleId, RuleLegend>>> = {
  "V-009": {
    ...CALL_TIME,
    aud_condition: d(
      "True when each web-identity principal has an aud or app_id condition, or its provider registers one client id",
    ),
    live_statements: d("Allow statements of the same trust document that admit a principal which still exists"),
    mixed_statements: d("Of those, the statements that also list a bare id: remove the id there, never the statement"),
    bare_ids: d("Count of trusted AWS principals that are bare principal ids, the residue of a deleted principal"),
    change: d(
      "NEW when the association first appears in this run, CHANGED when a field differs from the prior snapshot",
    ),
    changed_paths: d("Number of fields that differ from the prior snapshot of this association"),
    check: d("Which clause of the rule produced this finding, such as principal_any or web_identity_unbound"),
    client_ids: d("Number of client ids registered on this OIDC provider record"),
    clusters_observed: d("Number of EKS cluster records this run read, across every account and region it covered"),
    collector: d("Collector whose unread data blocks the decision: iam, orgs or eks"),
    conditioned: d("True when every Allow statement trusting any principal carries at least one condition entry"),
    decidable: d(
      "True when the evidence settles the clause; false marks the finding UNOBSERVED and names the collector",
    ),
    default_service_account: d("True when the association service account field reads default"),
    eks_clusters_observed: d("True when every planned account and region reported its clusters read cleanly"),
    event: r("CloudTrail event name, such as UpdateAssumeRolePolicy or CreatePodIdentityAssociation"),
    events: d("Number of successful events of this name by this caller on this resource in the window"),
    external_id_condition: d(
      "True when every Allow statement trusting this outside account carries a restricting sts ExternalId condition",
    ),
    floor_without_allowlist: d(
      "Severity floor this finding would carry if no live allowlist entry named the outside account",
    ),
    host_matched: d("True when every federated principal has at least one condition keyed on that providers own host"),
    in_org: d("True when the calling principal belongs to the organization"),
    install_binding: d("True when the association binds the Warden installs own role in its own namespace"),
    ip_class: r("Source ip class of the event: org_egress, aws_service, tor_exit, known_bad, aws_cloud or unknown"),
    is_deployer: d("True when every grouped event was made by a deployment identity"),
    known_external: d("True when a live allowlist entry declares this outside account a known external party"),
    known_external_expired: d("True when the allowlist entry naming this outside account has lapsed"),
    known_external_expires: d("Date on which the allowlist entry naming this outside account lapses"),
    live_issuers: d("Number of observed cluster issuers matching this providers url, always zero on this finding"),
    mfa: r("True when the events caller session was authenticated with MFA"),
    name_form: d(
      "The form of the trusted role name as the normalizer classed it, such as reserved_lookalike; set when not plain",
    ),
    name_form_raised: d("True when that form imitates a reserved or existing name, which raises the floor one step"),
    namespace: d("Kubernetes namespace of the association, kept in clear only when it is a reserved name"),
    namespace_reserved: d(
      "True when the association namespace is a reserved name the normalizer keeps in clear rather than hashing",
    ),
    org_membership_observed: d(
      "True when organization membership was readable, or there is none and the runs accounts stand as it",
    ),
    principal_any: d("True when a cited trust event request flagged the new document as trusting any principal"),
    principal_kind: d("Kind of the trusted AWS principal: root, role, user, assumed_role, account, id or other"),
    principal_type: r(
      "Caller type on the event: IAMUser, AssumedRole, Root, AWSService, FederatedUser, WebIdentityUser or Unknown",
    ),
    providers: d("Number of web-identity federated principals checked across the roles Allow statements"),
    source_condition: d(
      "True when every Pod Identity statement carries a restricting aws SourceAccount or aws SourceArn condition",
    ),
    statements: d("Number of Allow statements in the trust document that this check matched"),
    sub_condition: d(
      "True when each OIDC principal has a positive sub condition; a fixed web-identity host counts as pinned",
    ),
    sub_wildcard: d("True when a positive subject condition on a web-identity principal carries a wildcard value"),
    tag_condition: d(
      "True when every Pod Identity statement carries a restricting request tag or principal tag condition",
    ),
    unconditioned_statements: d("Count of Pod Identity statements carrying neither a tag nor a source condition"),
    web_identity_providers: d("Number of fixed-host web-identity principals, as against OIDC ones, in the roles trust"),
  },
  "V-010": {
    active_keys: d("Count of access key records joined to this user whose Status is Active"),
    add_user_to_group: d(
      "True when a cited grant allows iam:AddUserToGroup, as far as grant_reach says, with no restricting condition",
    ),
    admin_by_arn: d(
      "True when admin equivalence came from the attached policy ARN alone, its document absent from the snapshot",
    ),
    attach_user_policy: d(
      "True when a cited grant allows iam:AttachUserPolicy, as far as grant_reach says, with no restricting condition",
    ),
    aws_managed_grants: d("Count of the cited granting documents for this clause that are AWS-managed policies"),
    blast_radius: d(
      "Reach score the rule computes for ordering only, summing grant families, shape and credential facts",
    ),
    boundary: d("True when the principal record carries a permissions boundary attachment, resolved or not"),
    boundary_unresolved: d(
      "True when a boundary is attached but its policy document is not in the snapshot, so no cap applied",
    ),
    cited_users: d("Count of users actually cited by this marker, capped at 25 of the users in an unread group"),
    code: d(
      "Clause fired: wildcard admin, NotAction admin, admin managed, privesc, kms star, workload read, group marker",
    ),
    collector: d("Collector whose read left a group record out, always iam, set on the group marker only"),
    combo_actions: d("Count of the IAM escalation combo actions this principal is granted, as far as grant_reach says"),
    conditioned_privesc: d(
      "True when the escalation grant holds only under a restricting condition, reported one band lower",
    ),
    conditioned_statements: d(
      "Count of Allow statements on Resource * in the principals documents that carry a restricting condition",
    ),
    console: d("True when the user record has a login profile or its credential report row says password_enabled"),
    create_access_key: d(
      "True when a cited grant allows iam:CreateAccessKey, as far as grant_reach says, with no restricting condition",
    ),
    create_policy_version: d(
      "True when a cited grant allows iam:CreatePolicyVersion, as far as grant_reach says, with no restricting condition",
    ),
    customer_grants: d("Count of the cited granting documents for this clause that are customer-managed policies"),
    eks_observed: d(
      "True when every EKS collection receipt for this account succeeded, so role-to-cluster joins are complete",
    ),
    external_trust: d("True when the roles trust policy admits any principal or an AWS principal from another account"),
    granting_documents: d("Count of distinct policy documents cited as granting this clause"),
    guard_removal: d("True when a broad IAM grant still permits removing a limiting boundary or policy"),
    grant_reach: d(
      "What is left of the widest cited grant that is not on every resource: kind is every one of a kind, self the principal",
    ),
    group_grants: d(
      "Count of the cited granting documents the user holds through a group, each also counted by origin",
    ),
    groups: d(
      "Count of group memberships listed on the user record; a group read this run adds its grants to the users",
    ),
    groups_unobserved: d(
      "Memberships with no iam.group record read this run; a read group that adds no cited grant is simply not cited",
    ),
    iam_all: d("True when a hand-written grant allows all of iam on Resource * without a restricting condition"),
    inline_grants: d(
      "Count of the cited granting documents for this clause that are inline policies, on the principal or a group",
    ),
    instance_profile: d("True when the role record lists at least one instance profile, so an instance can assume it"),
    last_use: d(
      "Last-use class: recent, stale (90 or more days), never (no use, created over 90 days ago), new, unknown",
    ),
    last_used_days: d("Days since the most recent recorded use across role, password and access key last-used dates"),
    mfa: d("True when the user record lists at least one MFA device"),
    nodegroup_role: d("True when an EKS nodegroup record names this role as its node role"),
    pass_role: d(
      "True when a cited grant allows iam:PassRole, as far as grant_reach says, with no restricting condition",
    ),
    pass_role_create_function: d(
      "True when the principal holds both PassRole and an unrestricted lambda:CreateFunction",
    ),
    pass_role_run_instances: d("True when the principal holds both PassRole and an unrestricted ec2:RunInstances"),
    pod_identity: d("True when an EKS pod identity association record names this role"),
    principal: d("Kind of the principal record this finding is about: user or role"),
    attach_group_policy: d(
      "True when a cited grant allows iam:AttachGroupPolicy, as far as grant_reach says, with no restricting condition",
    ),
    update_login_profile: d(
      "True when a cited grant allows iam:UpdateLoginProfile, as far as grant_reach says, with no restricting condition",
    ),
    attach_role_policy: d(
      "True when a cited grant allows iam:AttachRolePolicy, as far as grant_reach says, with no restricting condition",
    ),
    create_login_profile: d(
      "True when a cited grant allows iam:CreateLoginProfile, as far as grant_reach says, with no restricting condition",
    ),
    create_role: d(
      "True when a cited grant allows iam:CreateRole, as far as grant_reach says, with no restricting condition",
    ),
    put_group_policy: d(
      "True when a cited grant allows iam:PutGroupPolicy, as far as grant_reach says, with no restricting condition",
    ),
    put_role_policy: d(
      "True when a cited grant allows iam:PutRolePolicy, as far as grant_reach says, with no restricting condition",
    ),
    put_user_policy: d(
      "True when a cited grant allows iam:PutUserPolicy, as far as grant_reach says, with no restricting condition",
    ),
    s3_get_object: d("True when a cited grant allows s3:GetObject on Resource * with no restricting condition"),
    secret_read: d(
      "True when a cited grant allows a Secrets Manager get-secret-value action, as far as grant_reach says",
    ),
    set_default_policy_version: d(
      "True when a cited grant allows iam:SetDefaultPolicyVersion, as far as grant_reach says, with no restricting condition",
    ),
    shape: d("service for workload trust or a user with neither console password nor MFA device; human; else unknown"),
    sts_assume_role: d(
      "True when a cited grant allows sts:AssumeRole, as far as grant_reach says, with no restricting condition",
    ),
    trust_oidc: d("True when the roles trust policy allows an OIDC federated principal"),
    trust_service: d("True when the roles trust policy allows an AWS service principal"),
    unresolved_attachments: d(
      "Count of managed policies attached to the principal whose document is not in the snapshot",
    ),
    update_assume_role_policy: d(
      "True when a cited grant allows iam:UpdateAssumeRolePolicy, as far as grant_reach says, with no restricting condition",
    ),
    users_in_groups: d(
      "Count of users in this account in at least one group whose record was not read this run, cited or not",
    ),
    vacuous_conditions: d(
      "Count of condition entries on Allow statements on Resource * that restrict nothing, such as IfExists",
    ),
  },
  "V-011": {
    org_id_unread_statements: d(
      "Statements held to an organization id this run could not compare with your own, and left as scoped",
    ),
  },
  "V-011a": {
    clause: d("Which check fired: rcp_root_org_pin, scp_tamper_deny, management_workloads or management_scanner."),
    ec2_instances: d(
      "EC2 instances not terminated found in the management account across every region scanned this run.",
    ),
    eks_clusters: d("EKS clusters found in the management account across every region scanned this run."),
    org_role: d("The account role reported by AWS Organizations"),
    hub_in_management: d(
      "True when the run hub account is the organization management account named on the org record.",
    ),
    management_account_observed: d(
      "True when a session read something in the management account this run, per the run receipts.",
    ),
    rcp_count: d(
      "Resource control policies the management session listed for this organization, root-attached or not.",
    ),
    rcp_org_pinned_below_root: d(
      "True when an RCP attached below the root pins this organization id, so the pin misses the root.",
    ),
    rcp_pins_other_org: d(
      "True when a root RCP names the org id condition key but pins another id, a wildcard or a positive match.",
    ),
    rcp_root_count: d("Resource control policies among those listed that are attached to the organization root."),
    rcp_type_enabled: d("True when the org record lists RESOURCE_CONTROL_POLICY as an enabled policy type."),
    rds_clusters: d("RDS clusters found in the management account across every region scanned this run."),
    rds_instances: d("RDS instances found in the management account across every region scanned this run."),
    regions: d("Distinct regions the cited management-account workload records come from."),
    scp_below_root_only: d(
      "How many guarded actions are denied only by an SCP that is not attached to the organization root.",
    ),
    scp_conditional_only: d(
      "How many guarded actions the root SCPs deny only under a condition or on an exact resource.",
    ),
    scp_count: d("Service control policies the management session listed for this organization, root-attached or not."),
    scp_denies_cloudtrail_stop_logging: d(
      "True when a root SCP denies cloudtrail:StopLogging everywhere, bar named-principal exemptions.",
    ),
    scp_denies_ec2_modify_instance_metadata_options: d(
      "True when a root SCP denies ec2:ModifyInstanceMetadataOptions everywhere, bar named-principal exemptions.",
    ),
    scp_denies_kms_disable_key: d(
      "True when a root SCP denies kms:DisableKey everywhere, bar named-principal exemptions.",
    ),
    scp_denies_kms_put_key_policy: d(
      "True when a root SCP denies kms:PutKeyPolicy everywhere, bar named-principal exemptions.",
    ),
    scp_denies_organizations_leave_organization: d(
      "True when a root SCP denies organizations:LeaveOrganization everywhere, bar named-principal exemptions.",
    ),
    scp_denies_cloudtrail_delete_event_data_store: d(
      "True when a root SCP denies cloudtrail:DeleteEventDataStore everywhere, bar named-principal exemptions.",
    ),
    scp_denies_cloudtrail_delete_trail: d(
      "True when a root SCP denies cloudtrail:DeleteTrail everywhere, bar named-principal exemptions.",
    ),
    scp_denies_cloudtrail_put_event_selectors: d(
      "True when a root SCP denies cloudtrail:PutEventSelectors everywhere, bar named-principal exemptions.",
    ),
    scp_denies_cloudtrail_update_trail: d(
      "True when a root SCP denies cloudtrail:UpdateTrail everywhere, bar named-principal exemptions.",
    ),
    scp_denies_config_stop_configuration_recorder: d(
      "True when a root SCP denies config:StopConfigurationRecorder everywhere, bar named-principal exemptions.",
    ),
    scp_denies_guardduty_delete_detector: d(
      "True when a root SCP denies guardduty:DeleteDetector everywhere, bar named-principal exemptions.",
    ),
    scp_denies_iam_create_access_key: d(
      "True when a root SCP denies iam:CreateAccessKey everywhere, bar named-principal exemptions.",
    ),
    scp_denies_iam_update_assume_role_policy: d(
      "True when a root SCP denies iam:UpdateAssumeRolePolicy everywhere, bar named-principal exemptions.",
    ),
    scp_missing_actions: d(
      "How many of the thirteen guarded tamper actions no root SCP denies outright, out of thirteen.",
    ),
    scp_root_count: d("Service control policies among those listed that are attached to the organization root."),
    scp_type_enabled: d("True when the org record lists SERVICE_CONTROL_POLICY as an enabled policy type."),
    spoke_in_management: d(
      "True when the hub is elsewhere but a watched account session read the management account this run.",
    ),
    workloads: d("Total EC2, EKS and RDS records found in the management account, the sum of the per-kind counts."),
  },
  "V-020a": {
    ...CALL_TIME,
    by_deployer: d("Read from the cited events: every listing call came from the deploy pipeline identity"),
    calls: d("How many listing calls the principal made against the pool over the window"),
    changes: d("How many configuration calls the principal made against the pool or its app clients"),
    code: d("Which V-020a check fired, such as ADMIN_CREATED or POOL_LISTED; the rule's own label"),
    event_names: d("How many distinct configuration calls the changes covered"),
    events: d("Total events the finding groups over the window; only the first twenty-five are cited"),
    events_cited: d("How many of those grouped events are cited on this finding, capped at twenty-five"),
    failed: d("Of the sign-ups from this network, how many the pool refused"),
    groups_added: d("Group memberships the same principal granted in the window beside the accounts it created"),
    ip_class: d(
      "Source class of the first cited call: tor_exit, known_bad, unknown, aws_cloud or the environment's own",
    ),
    net_h: d("Read from the cited events: keyed hash of the network the sign-ups came from"),
    passwords_set: d("Permanent passwords the same principal set in the window beside the accounts it created"),
    pool_deleted: d("True when one of the cited calls deleted a user pool"),
    pools: d("How many distinct user pools the cited events name; zero when the calls name only an app client"),
    principal_h: r("Read from the cited events: keyed hash of the principal that made the calls"),
    principal_type: r("Read from the cited events: the principal type, such as an IAM user or an assumed role"),
    signups: d("How many sign-up calls came from this network over the window, refused ones included"),
    users: d("How many accounts the principal created by hand in the pool over the window"),
  },
  "V-019a": {
    ...CALL_TIME,
    backlog: d("Native findings whose last activity predates this sensor read, counted apart from matches and misses"),
    activity_unknown: d(
      "Native findings with no usable activity time: record update time cannot establish sensor overlap",
    ),
    code: d("Which V-019a row this is: PARITY_MISS for one finding, PARITY_SUMMARY for the account's counts"),
    counterpart: d("The Warden rule and check that reads the sensor covering this family"),
    declared_gap: d("GuardDuty findings of families Warden cannot cover by decision: no DNS logs, no runtime agent"),
    family: d("The family the GuardDuty finding type falls in, as the parity table names it"),
    findings_cited: d("How many of the account's GuardDuty findings are cited on the summary, capped at twenty-five"),
    gd_severity: d("Read from the cited GuardDuty finding: the severity GuardDuty assigned it"),
    guardduty_findings: d(
      "GuardDuty findings the collector read for this account in the window, severe and probe passes",
    ),
    matched: d("Of those, how many Warden's own sensor observed the same subject for in this run"),
    partial: d("Kubernetes-family findings: the audit log was read, the finding is not judged one by one"),
    sensor: d("The Warden sensor that covers this family: the flow logs, the trail, or a posture read"),
    sensor_off: d("Probe-family findings counted while the flow-log sensor is not installed"),
    subject_gone: d(
      "Probe-family findings about an instance the run no longer holds: terminated, neither miss nor match",
    ),
    subject: d("What the sensor would have observed: the instance the finding names, or the account"),
    undecidable: d("Probe-family findings that name no instance: nothing to look for, counted, never a miss"),
    unobserved: d("Probe-family findings whose instance read was incomplete or unparsable: no claim either way"),
    unmapped: d("GuardDuty findings of a family the parity table does not name"),
    unmatched: d("Of those, how many the covering sensor did not observe: each is a PARITY_MISS row"),
  },
  "V-017": {
    ...CALL_TIME,
    bytes_bucket: d(
      "Power of two of the bytes the interface sent to peers of this class over the window, such as 26 for 64 MiB",
    ),
    code: d("Which V-017 check fired: EGRESS_LISTED_PEER or REGION_SWEEP; the rule's own label"),
    events: d("Total events in the widest minute of the sweep; only the first twenty-five are cited"),
    events_cited: d("How many of those events are cited on this finding, capped at twenty-five"),
    flows: d("Connections the interface opened to peers of this class over the window, as flow-log records"),
    interface_h: d("Keyed hash of the network interface that opened the connections"),
    ip_class: d("The worst network class the sweep came from: known_bad, tor_exit, unknown or aws_cloud"),
    net_h: d("Keyed hash of the network the sweep came from, set when it came from exactly one"),
    networks: d("How many distinct networks the sweep's calls came from"),
    peer_class: d("The threat-feed class of the peers: tor_exit or known_bad"),
    peers: d("How many distinct peers of this class the interface reached, among its busiest twenty"),
    peers_total: d("How many distinct outside peers the interface opened connections to over the window, in all"),
    principal_h: d("Keyed hash of the principal that made the calls"),
    regions: d("Distinct regions the principal called into inside its widest one-minute window"),
    regions_written: d("Of those regions, how many received a write from the principal in that minute"),
    window_seconds: d("Length of the sliding window the regions were counted in, in seconds"),
  },
  "V-017a": {
    ...CALL_TIME,
    attempts: d("Failed console sign-ins from this address at this account over the window; cited events are a sample"),
    calls: d("Calls the account answered from the listed address by this principal over the window"),
    sign_ins: d("Of those calls, how many were console sign-ins"),
    bad_credentials: d(
      "Of those attempts, how many named a user the account holds and failed on the password or factor",
    ),
    baseline_days: d("Retained days of history before today the network baseline was built from"),
    code: d("Which V-017a check fired, such as LOGIN_PROBE or PRINCIPAL_NEW_NETWORK; the rule's own label"),
    denied: d("Calls this out-of-organization principal made that were refused, over the window"),
    event_names: d("How many distinct API actions the refused calls covered; breadth reads as enumeration"),
    events: d("Total events the finding groups over the window; only the first twenty-five are cited"),
    events_cited: d("How many of those grouped events are cited on this finding, capped at twenty-five"),
    evenness: d("Smallest principal share of calls as a percentage of the largest; a work queue reads near 100"),
    floor_without_allowlist: d(
      "Severity floor this finding would carry if no live allowlist entry named the outside account",
    ),
    accepted: d("Flows the network accepted from this source on the port over the flow-log window"),
    flows: d("Flows the flow logs counted from the source or network over the window, accepted and refused"),
    identity_writes: d("Writes to IAM, STS, Organizations or Identity Center among the events from the new network"),
    interfaces: d("How many of the environment's interfaces the source or network reached"),
    port: d("The admin or database port the source hammered, from the flow logs"),
    ports: d("Most distinct ports one source of the network touched on one interface"),
    refused_ports: d("Most distinct ports one source of the network was refused on, on one interface"),
    rejected: d("Flows the network refused from the source or network over the window"),
    sources: d("How many distinct source addresses of the network the flow logs saw scanning"),
    in_org: d("Read from the cited event: whether the calling principal belongs to an account of the organization"),
    ip_class: d("Source class of the cited event: tor_exit or known_bad from the threat feeds, aws_cloud or unknown"),
    known_external: d("True when a live allowlist entry declares this outside account a known external party"),
    known_external_expired: d("True when the allowlist entry naming this outside account has lapsed"),
    known_external_expires: d("Date on which the allowlist entry naming this outside account lapses"),
    later_success: d("True when a console sign-in from the same address succeeded after the failures in the window"),
    learning: d(
      "True when the baseline has fewer retained days than the rule needs; the finding is stated, not posted",
    ),
    max_per_principal: d("Most calls any one principal of the fleet made from the network in the window"),
    mfa: d("True when every event from the new network carried a second factor"),
    min_per_principal: d("Fewest calls any counted principal of the fleet made from the network in the window"),
    net_shared_by: d(
      "How many other principals the baseline saw on this same network; two or more reads as a shared place",
    ),
    networks: d("Distinct networks the instance-role session was used from, away from the environment's own"),
    networks_known: d("How many networks the baseline had already seen this principal on before this new one"),
    no_such_user: d("Of the attempts, how many named a user the account does not hold"),
    principal_type: r("Read from the cited event: the principal's type, such as IAMUser, Root or AssumedRole"),
    principals: d("Distinct principals named across the attempts; a hidden username counts as one"),
    regions: d("Distinct regions the grouped events reached"),
    span_minutes: d("Minutes between the first and the last refused call of the burst, rounded up"),
    ua_classes: d("Distinct client classes across the fleet events; one reads as one tool driving every identity"),
    writes: d("Events in the group that changed something, as opposed to reads"),
  },
  "V-022": {
    ...CALL_TIME,
    by_root: d("True when at least one event in this group was made by the root principal, not an IAM user."),
    code: d("Which V-022 clause fired, such as ROOT_ACCESS_KEY or CONSOLE_LOGIN_NO_MFA; the rule's own label."),
    console_logins: d("Successful console sign-ins confirmed among this root principal's events in the window."),
    console_users: d("Non-root rows in the account credential report that have a console password enabled."),
    created: d("CreateLoginProfile events in this actor and target group over the window; cited events are a sample."),
    deactivated: d(
      "DeactivateMFADevice events in this actor and target group over the window; cited events are a sample.",
    ),
    deleted: d(
      "DeleteVirtualMFADevice events in this actor and target group over the window; cited events are a sample.",
    ),
    denied: d("Root events that returned an error code or recorded a refused console sign-in."),
    events: d("Total events the finding groups over the window; only the first twenty-five of them are cited."),
    events_cited: d("How many of those grouped events are cited on this finding, capped at twenty-five."),
    federation_baseline: d(
      "True when the account signs in through a SAML provider some role trusts, or has no console password at all.",
    ),
    in_snapshot: d(
      "True when the targeted user was also seen as an IAM user record in this run's snapshot of the account.",
    ),
    key_1_active: d("Read from the cited root credential report row: true when the first access key is active."),
    key_2_active: d("Read from the cited root credential report row: true when the second access key is active."),
    keys_active: d("How many of the two access keys on the cited credential report row are active, zero to two."),
    root_access_keys_present: d("Whether the account summary reports root access keys."),
    logins: d("Console sign-ins by this IAM user in the window; for the no-MFA clause only the ones without MFA."),
    logins_without_mfa: d("Events that explicitly report no MFA. For root, only successful sign-ins count."),
    mfa_active: d("Read from the cited credential report row: true when that user or root has an MFA device active."),
    password_enabled: d(
      "Read from the cited credential report row: true when the user has console password sign-in enabled.",
    ),
    regions: d("How many distinct AWS regions this root principal's events in the window span."),
    saml_providers: d(
      "SAML identity providers in this account's snapshot, from the IAM inventory rather than the cited events.",
    ),
    saml_providers_trusted: d(
      "Of those SAML providers, how many some role in the account names in an Allow trust; absent if roles unread.",
    ),
    self: d("True when the cited event's actor and the targeted user are the same identity."),
    target_known: d(
      "True when the cited events name the IAM user acted on; false when the record carries no such resource.",
    ),
    updated: d("UpdateLoginProfile events in this actor and target group over the window; cited events are a sample."),
    writes: d("Events in this root group that are not read-only, counted over the window, not just the cited ones."),
  },
  "V-001": {
    clusters: d("Number of distinct source clusters across the records cited on this finding"),
    configmap_places: d("Number of cited places that are ConfigMap entries, out of all places this finding groups"),
    detector: d(
      "Detector that matched this value, such as aws_access_key_id or high_entropy, or none for a name-only finding",
    ),
    env_places: d("Number of cited places that are container env entries, out of all places this finding groups"),
    fleet_key: d("Says fleets are counted by container image hash, and always carries the constant image"),
    fleet_size: d("Number of distinct container image hashes across the cited places, skipping places with no image"),
    iam_keys_observed: d(
      "True when at least one IAM collection receipt in this run reported status OK, so key joins are possible",
    ),
    matches_active_iam_key: d(
      "True when the detector is an AWS access key id and an IAM access key record with that id hash is Active",
    ),
    name_shaped: d("True when at least one cited place has an env variable name the collector shaped as credential"),
    places: d("Number of cited places this finding groups, one per container env entry or ConfigMap entry"),
    secret_material: d(
      "True when the matching detector names live secret material rather than a key id or an entropy hit alone",
    ),
    suppressed_cluster_ca: d(
      "Number of ConfigMap entries left unreported this run because the value is the clusters own mounted CA",
    ),
    suppressed_public_keys: d(
      "Number of ConfigMap entries left unreported this run because the value is certificates or public keys only",
    ),
    suppressed_own_digests: d(
      "Number of entries in Warden ConfigMaps left unreported because they matched only the digest or entropy measure",
    ),
  },
  "V-002": {
    ...CONDITION,
    ...CALL_TIME,
    absence_based: d(
      "True when the rule may claim a real absence: every needed read was OK at this scope and no control failed",
    ),
    absent_region_1: d("Region where GuardDuty returned no detector"),
    absence_of: d("Which record kind the absence claim is about: cloudtrail.trail or guardduty.detector"),
    acl_check_unconditioned: d(
      "Count of CloudTrail read only acl check grants in the bucket policy that carry no restricting source condition",
    ),
    action: d("Action named in the cited GuardDuty event request, such as ARCHIVE on an archive findings call"),
    activate: d("Read from the cited event request: true when the created or changed GuardDuty set was activated"),
    admin_in_org: d(
      "False here: the GuardDuty administrator account named on the detector is not in the organization list",
    ),
    admin_in_scope_accounts: d(
      "True when the administrator account named on the detector is one of the accounts this run covered",
    ),
    administrators_named: d("How many distinct administrator accounts the detector records of this run name"),
    api: d("True when the cited cluster record enables the API control-plane log type"),
    audit: d("True when the cited cluster record enables the audit control-plane log type"),
    authenticator: d("True when the cited cluster record enables the authenticator control plane log type"),
    before_install: d(
      "True when every call the finding groups was made before the install's first run watched; shown, never paged",
    ),
    bucket_digest: d("Short digest naming which sensitive bucket from policy this finding is about"),
    by_deployer: d("True when every event in this group was made by a deployment identity"),
    check: d("Which clause of the rule produced this finding, such as trail_logging or bucket_lifecycle"),
    cloudtrail_grants: d("Count of Allow statements in the bucket policy whose principal is the CloudTrail service"),
    code: d("Fixed label for the CloudWatch Logs clause of the rule, always the absent code"),
    cwlogs_lag_minutes: d(
      "Minutes since the trail last delivered to CloudWatch Logs, or minus one when no time was read",
    ),
    data_events: d("False here: no logging trail records S3 data events for this sensitive bucket"),
    delivered: d("True when the trail record carried a readable latest delivery time"),
    delivery_lag_minutes: d(
      "Minutes between the run clock and the trail latest delivery time, or minus one when none was read",
    ),
    destination_status: d("Status of the first failing publishing destination on the cited detector, such as STOPPED"),
    destinations: d("How many publishing destinations the cited detector record lists"),
    detectors: d("GuardDuty detectors found in this account and region, always zero on this finding"),
    direction: d(
      "Which way the cited call went, read from its request: cut, not_cut (only switched on or widened) or unresolved",
    ),
    detectors_in_account: d("GuardDuty detectors found anywhere in this account this run, across every region read"),
    ebs_malware_protection: d("True when the cited detector lists the EBS malware protection feature as enabled"),
    eks_audit_logs: d("True when the cited detector lists the EKS audit log feature as enabled"),
    enable: d("Read from the cited event request: false means the update turned the GuardDuty detector off"),
    enabled: d("Read from the cited KMS key record: true when the key carries the enabled flag"),
    event: r("CloudTrail event name of the grouped events, such as StopLogging, DisableKey or ArchiveFindings"),
    events: d("How many events of this name by this caller on this target the window holds, all of them cited"),
    expiration_days: d(
      "Expiration in days: lowest enabled lifecycle rule on the trail bucket, or the days set by a lifecycle event",
    ),
    failing: d("How many of those listed destinations are not in the publishing status"),
    finding_ids: d("Read from the cited event request: how many GuardDuty finding ids the archive call named"),
    in_org: r("Read from the first cited event: true when the caller belongs to the organization"),
    ip_class: r("Source ip class of the event: org_egress, aws_service, tor_exit, known_bad, aws_cloud or unknown"),
    is_logging: d("Read from the trail record: false means the trail is not logging"),
    key_state: d(
      "KMS key state on the cited key record, such as Disabled or PendingDeletion, or unknown if unreadable",
    ),
    keyed_by: d("How this finding is keyed: record, scope, bucket or event"),
    kms_receipts_ok: d("True when every enabled region of the trail account had its kms read succeed this run"),
    lifecycle_observed: d("True when the cited bucket record carries a lifecycle rules list at all"),
    lifecycle_rules: d("Read from the cited event request: how many rules the lifecycle call put on the bucket"),
    log_group: d("True when the trail record names a CloudWatch Logs log group"),
    logging: d("False here: the trail bucket record says server access logging is not enabled"),
    logging_entries: d("Read from the cited event request: how many logging entries the cluster config update carried"),
    logging_observed: d("True when the cited bucket record carries an access logging enabled flag at all"),
    management_events: d(
      "Selector coverage of management events, partial here: no selector records all management writes",
    ),
    management_events_off: d(
      "Read from the cited event request: true when the put selectors call excluded management events",
    ),
    mfa: r("True when the events caller session was authenticated with MFA"),
    multi_region: d("Read from the trail record: true when it is a multi region trail"),
    multi_region_off: d("Read from the cited event request: true when the update set the trail to single region"),
    multi_region_org_trails: d("Organization trails that are also multi region, always zero on this finding"),
    multi_region_trails: d("Trails covering this account that are multi region, always zero on this finding"),
    optional_protections: d(
      "Policy setting for the three priced GuardDuty add ons: report to grade them, ignore to leave them",
    ),
    optional_workloads: d(
      "Whether this scan's inventories showed resources the disabled plans cover in this region: present, none or unread",
    ),
    org_trails: d("How many organization trails the run read, across every account and region it covered"),
    organization_trail: d("Read from the trail record: true when it is an organization trail"),
    own_trails: d("How many trails this account holds of its own, whatever their region setting"),
    pab_all: d("False here: not all four public access block settings on the bucket record are on"),
    pab_present: d("True when the bucket record carries a public access block configuration at all"),
    pending_days: r("Read from the cited KMS key record: days left in its pending deletion window"),
    pending_window_days: d(
      "Read from the cited event request: the pending window in days the key deletion call asked for",
    ),
    policy_present: d("True when the bucket record carries a policy with a statement list"),
    principal_type: r(
      "Caller type on the event: IAMUser, AssumedRole, Root, AWSService, FederatedUser, WebIdentityUser or Unknown",
    ),
    public: d("True here: the bucket is public by its policy status flag or an Allow to any principal"),
    read_made: d("False here: the s3 detail read behind this check was not answered for the bucket"),
    read_write_narrowed: d("True when the put selectors request named a read write type other than All"),
    read_write_type: d("Read write type in the cited event request: ReadOnly, WriteOnly or All"),
    relationship: d("Administrator relationship status on the cited detector record, or unknown when it is absent"),
    retention_min_days: d("The retention floor in days the rule holds trail bucket audit logs to"),
    runtime_monitoring: d("True when the cited detector lists runtime monitoring or EKS runtime monitoring as enabled"),
    s3_data_events: d("True when the cited detector lists the S3 data events feature as enabled"),
    sensitive_bucket_index: d("Position of this bucket in the sensitive bucket list the policy declares"),
    source: d("Run setting saying where CloudTrail data is read from, here auto or cwlogs, which expect log delivery"),
    status: d("Status on the cited detector record, DISABLED here"),
    succeeded: d("True when at least one event in this group returned no error code"),
    target: d("What the events were matched to: trail, trail_cmk, trail_bucket, eks_cluster, detector or unresolved"),
    target_key: d(
      "Identity the events are grouped by: the matched record id, else the hash of the first event resource",
    ),
    trails: d("How many trails this finding covers: those sharing the bucket or key, or the logging trails checked"),
    unconditioned_grants: d(
      "Count of CloudTrail write grants in the bucket policy carrying no restricting source condition",
    ),
    unobserved_collector: d(
      "Which collector, or the run context, left this clause undecided so the finding is unobserved",
    ),
    use_events: d("Successful KMS use events seen on this trail key in the window, always zero on this finding"),
    vacuous_source_conditions: d(
      "Count of source condition entries on CloudTrail grants that restrict nothing, such as IfExists forms",
    ),
    validation: d("False here: the trail record says log file validation is not enabled"),
    validation_off: d("Read from the cited event request: true when the update turned log file validation off"),
    versioning: d(
      "Versioning status on the cited bucket record: Enabled, Suspended, or none when it carries no status",
    ),
    write_grants: d("Count of CloudTrail grants in the bucket policy that allow putting objects into it"),
  },
  "V-003": {
    ...CALL_TIME,
    ...CONDITION,
    absence_based: d(
      "True when the claim is that no creation event was witnessed for this principal new since baseline",
    ),
    access_key: d(
      "True when a successful CreateAccessKey on this user landed within 15 minutes after its creation event",
    ),
    attach_admin: d(
      "True when a policy attached within 15 minutes of user creation grants administrator or escalation access",
    ),
    attach_unobserved: d(
      "True when a policy attached in that window is absent from the snapshot, so its privilege stays undecided",
    ),
    attachment_count: d("AttachmentCount read from the cited policy record: identities this policy is attached to"),
    boundary_usage_count: d(
      "PermissionsBoundaryUsageCount read from the cited policy record: uses of it as a permissions boundary",
    ),
    by_deployer: d(
      "True when the cited creation or stack event flags its caller a deployment identity; policy clauses emit it false",
    ),
    caller_deployer_via: d(
      "How the caller used a deploy role: direct, iac_tainted, or none when the caller is not a deploy role session",
    ),
    chain_seconds: d("Seconds from the creation event to the latest cited follow-up step on that user, at most 900"),
    name_form: d(
      "The form of the created name as the normalizer classed it, such as reserved_lookalike; set only when not plain",
    ),
    name_form_raised: d("True when that form imitates a reserved or existing name, which raises the floor one step"),
    chain_steps: d(
      "Count of follow-up steps within 15 minutes the rule decided as privileging or credentialing this user",
    ),
    code: d("Which clause fired, such as USER_CHAIN or PRINCIPAL_UNWITNESSED; the rules own label for the finding"),
    count: d("Number of principals of this kind new since baseline in this account; the cited records are a sample"),
    default_grants_all: d("True when the default policy version grants unrestricted IAM access across resources"),
    deployer_privileged: d(
      "True when a deployer-created role was handed administrator or escalation privilege, surfaced at high",
    ),
    event_name: r(
      "Event name of the cited event: a policy version change, or the CloudFormation stack call that passed a role",
    ),
    group_add: d("True when this user was added to a group within 15 minutes of creation"),
    group_admin: d("True when the added group gives the user administrator access, otherwise unobserved"),
    inline_star: d(
      "True when the joined user record grants administrator or escalation access through inline policies",
    ),
    inline_unobserved: d(
      "True when a PutUserPolicy landed but no user record joined, so the inline policy stays undecided",
    ),
    install_principal: d(
      "True when this role is the Warden installs own role, matched by ARN hash and permissions boundary",
    ),
    login_profile: d("True when a CreateLoginProfile gave this user a console password within 15 minutes of creation"),
    lookup_not_ok: d(
      "Count of these new principals created inside the lookup window whose event or snapshot coverage was not OK",
    ),
    outside_window: d(
      "Count of these new principals whose CreateDate falls outside the 25 hour lookup window or is missing",
    ),
    policy_joined: d(
      "True when the policy named in the request matched exactly one policy record in this runs snapshot",
    ),
    principal_type: d(
      "Caller type on the cited event: IAMUser, AssumedRole, Root, AWSService, FederatedUser or Unknown",
    ),
    record_joined: d(
      "True when a record matched the creation's immutable role ID, or the legacy CreateDate join for older events",
    ),
    role_service_trust_at_creation: d("The creation event's trust policy named AWS services only"),
    role_initial_identity_policy: d(
      "CreateRole does not attach identity policies. Later grants are distinct observations.",
    ),
    role_current: d(
      "Present or absent in a whole IAM read, deletion observed without current confirmation, or unknown",
    ),
    role_added_to_instance_profile: d("A successful instance profile assignment was joined to this role generation"),
    role_iam_change_history: d("Whether the IAM change reads cover the window from creation"),
    role_prior_iam_trust_other: d("An earlier IAM read showed trust other than service-only trust"),
    role_current_trust: d("Whether current, exact IAM inventory shows service-only trust"),
    role_current_grant: d("The grant tier in current, exact IAM inventory"),
    role_prior_iam_grant: d("The high-privilege grant tier observed in an earlier exact IAM read"),
    role_trust_change_observed: d("A successful trust update bound to the original role generation"),
    role_related_trust_change_unverified: d("A trust update named the role but could not be bound to its generation"),
    role_use: d("Role ID use observed, IAM returned an empty last-use record, or use unobserved"),
    role_grant: d("An observed AdministratorAccess attachment, the current IAM grant tier, or unobserved"),
    role_use_after_admin_attach: d(
      "A successful call by this exact role ID followed the observed administrator attachment",
    ),
    role_policy_changes_observed: d("A change to role policies, trust or boundary was observed in this generation"),
    role_current_identity_policies_empty: d("Current IAM explicitly returned empty attached and inline policy lists"),
    role_delete_at: d("Time of the successful DeleteRole in the matched creation generation"),
    role_deleted_by_creator_credential: d(
      "Creation and deletion used the same independently matched operator credential",
    ),
    role_related_delete_unverified: d(
      "A deletion named the role but incomplete history could not establish its generation",
    ),
    trust_services_only: d(
      "True when every Allow statement of the cited role trust names AWS services and nothing else, no account or federation",
    ),
    service_linked: d(
      "True when the cited role record places the created role under the AWS service-linked path, assumable by its service only",
    ),
    self_boundary_matched: d(
      "True when the roles permissions boundary is the one the Warden install carries on its own role",
    ),
    target_kind: d("Kind of principal this finding is about: user or role"),
    undecided_steps: d(
      "Count of follow-up steps within 15 minutes whose privilege effect the evidence could not decide",
    ),
  },
  "V-004": {
    ...CALL_TIME,
    ...CONDITION,
    admin_direct: d("True when this user has admin from its own attached managed or inline policies"),
    admin_via_group: d("Always unobserved: this rule reads the users own documents only; V-010 weighs group grants"),
    code: d(
      "Which clause raised this: burst, mint, post_revocation, post_revocation_unobserved, multi_active or quarantined",
    ),
    cross_user: d("True when the caller that minted the key is not the user the key belongs to"),
    cross_user_mints: d(
      "Count of mints in this burst whose key went to a user other than the caller, deployer sessions included",
    ),
    denied: d("Count of post-revocation calls by this caller that returned an error; only the first 25 uses are cited"),
    deployer: d("True when every mint event in this burst came from a deployment shaped session"),
    dormant_target: d("True when the key owner already holds another key that is aged 180 days or idle 30 days"),
    dormant_targets: d("Count of mints in this burst whose target user already holds an aged or idle other key"),
    first_use_after_seconds: d(
      "Seconds from the first revocation of this key to the first later use of it by this caller",
    ),
    freshness_sensitive: d("Always true: the claim rests on window events and can change as newer data arrives"),
    grace_days_left: d(
      "Days left of the 7 day window to deactivate the old key, taken from the newest key age, 0 when past",
    ),
    key_status: d("Status of the key record now: Active, Inactive, or gone when the key is no longer listed"),
    keys_active: d("Count of keys with Status Active listed for this user"),
    keys_created: d("Count of successful key creation events in this burst chain by one caller"),
    keys_unresolved: d(
      "Count of mints in this burst whose new key is not listed, so its owner user could not be resolved",
    ),
    minted_by: d(
      "Who made the key: self is the owner, deployer an IaC session, other another caller, unknown unresolved",
    ),
    new_key_in_diff: d("True when the newest Active key record is new since the prior snapshot of this run"),
    newest_key_age_days: d(
      "Days since the newest Active key on this user was created, or -1 when it carries no create date",
    ),
    old_key_max_age_days: d(
      "Largest age in days among the older Active keys of this user, 0 when none carries a create date",
    ),
    old_key_min_idle_days: d(
      "Smallest idle days among the older Active keys, counted from last use or from creation if never used",
    ),
    old_keys: d("Count of Active keys on this user other than the newest one"),
    old_keys_idle_over_45d: d(
      "Count of the older Active keys idle 45 days or more, counting from creation when never used",
    ),
    old_keys_over_90d: d("Count of the older Active keys created 90 days or more ago"),
    old_keys_used_after_new: d("Count of the older Active keys whose last use falls after the newest key was created"),
    other_key_max_age_days: d(
      "Largest age in days among the other keys of the owner, any status, 0 when none has a create date",
    ),
    other_key_max_idle_days: d(
      "Largest idle days among the other keys of the owner, counted from last use or from creation",
    ),
    other_keys: d("Count of other access keys of any status listed for the owner of this new key"),
    overdue: d("True when the newest Active key is more than 7 days old and an older key is still Active"),
    phase: d("Rotation stage: used, overdue past the 7 day grace, rotation for a self or deployer mint, else standing"),
    principal_type: d("Identity type of the calling principal on the event, such as IAMUser, AssumedRole or Root"),
    revocation: d(
      "Kind of the first revocation event for this key: delete for a deletion, inactive for a deactivation",
    ),
    revocations: d(
      "Count of revocation events in the window for this key, or for the whole account on the coverage marker",
    ),
    revoked_keys_listed: d("Count of the keys revoked in the window that are still listed as key records this run"),
    rotation_shaped: d(
      "True when a non-admin owner or its deployer minted the key beside an existing Active key, else false",
    ),
    source: d(
      "CloudTrail source this run read, lookup or unknown, which returns only named families and a write sample",
    ),
    successes: d(
      "Count of post-revocation calls by this caller that returned no error; only the first 25 uses are cited",
    ),
    target_admin_direct: d(
      "True when the owner of the new key has admin from its own attached managed or inline policies",
    ),
    target_aged: d("True when the owner holds another key created 180 days or more ago"),
    target_idle: d(
      "True when the owner holds another key unused 30 days or more, counting from creation if never used",
    ),
    target_keys_active: d(
      "Count of keys with Status Active listed for the owner of this new key, the new key included",
    ),
    users: d("Count of distinct target users resolved across the mints of this burst chain"),
    uses: d("Count of calls by this caller with the key after its revocation; only the first 25 are cited"),
    via: d("How the new key was found: event for a mint in the window, diff for a key new since the prior snapshot"),
    window_seconds: d("Seconds between the first and last mint event in this burst chain"),
  },
  "V-008": {
    ...CALL_TIME,
    account_level: d(
      "True when the reverted write is the account public access block, so the account is the resource paired on",
    ),
    anchor_tid: r("Trail id of the cited event, used as the subject when that event names no resource to key on"),
    api: d("The AWS API call that would settle this clause but left no state in any region of this account"),
    block_public_access: d(
      "Snapshot block public access state read for the region of this public snapshot, or unobserved when unread",
    ),
    check: d("Which clause of the rule produced this finding, such as ebs_snapshot_shared or create_key_chain"),
    check_source: d(
      "Catalog control the clause realises: DT-04 for sharing or exposure, DT-05 for copy or export, NW-02 for public access",
    ),
    collector: d("Collector whose unread data blocks the decision, always ec2 on this finding"),
    cross_account_principal: d(
      "True when the caller account differs from the event account or the caller is not in the organization",
    ),
    deployer: d("True when the first grouped event was made by a principal flagged as a deployment identity"),
    destination_region_differs: d(
      "True when a copy request names a destination region other than the region the event was made in",
    ),
    encrypted: d("True when the cited snapshot record or copy request says the snapshot is encrypted"),
    evidence_joined: d("How many weak region records the finding rests on, when the citation list had to be cut"),
    evidence_truncated: d("True when the citation list was cut at its cap of 25 region records, so it is a sample"),
    event: r("CloudTrail event name of the first grouped event, such as ModifySnapshotAttribute or CreateKey"),
    events: d("Number of events in this group; for the key chain it counts the CreateKey plus its follow ups"),
    external_accounts: d(
      "Count of target accounts judged outside the organization, over the shares or add requests cited here",
    ),
    follow_ups: d("Number of later snapshot copy or export events by the same principal that used the created key"),
    in_org_principal: r("True when the cited event records the caller as belonging to the organization"),
    key_manager: d("Who manages the cited key record: CUSTOMER for a customer managed key, AWS for an AWS managed one"),
    key_record_observed: d("True when a key record matching the created key was read and is cited beside the events"),
    key_resolved: d("True when the CreateKey event named a key resource, so the key could be joined to later uses"),
    key_uses: d("Number of snapshot or export task records read in this run that are encrypted under that key"),
    known_external_accounts: d(
      "Count of target accounts matched by a live allowlist entry naming them a known external party",
    ),
    minutes_to_revert: d(
      "Whole minutes, rounded, between the first exposure write cited here and the write reverting it",
    ),
    minutes_to_first_use: d(
      "Whole minutes, rounded, between the CreateKey event and the first follow up by the same principal",
    ),
    observed: d("Always false: no region of this account left a block public access state, so the clause is undecided"),
    org_accounts: d("Count of target accounts judged inside the organization, over the permission list cited here"),
    pair: d(
      "How the pair reverts: toggle for a block deleted then put back, rewrite for one setting written twice, content unread",
    ),
    pairs: d("Count of exposure writes on this resource reverted within 24 hours, each opened by this principal"),
    org_set: d(
      "Where the org account set came from: orgs read, scope accounts only, or unobserved when the read failed",
    ),
    principal_type: r("Principal type recorded on the cited event, such as an assumed role, a user or an AWS service"),
    revert_event: d("CloudTrail event name of the write that reverted the first exposure write cited here"),
    same_principal: d("True when the write that reverted the exposure was made by the principal that made it"),
    public: d("True when a cited permission or add request shares the snapshot or image with all accounts"),
    public_by_design: d(
      "True when the database matches an entry of the policy public by design list; it still stands as a finding",
    ),
    public_by_design_decided: d(
      "Emitted only as false: the record carries no ARN hash, so public by design membership is undecided",
    ),
    public_by_design_entries: d(
      "Number of entries in the policy public by design list, which is configuration and not part of the records",
    ),
    publicly_accessible: d(
      "True when the cited database record or request says the instance is reachable from the internet",
    ),
    regions: d("Number of regions of this account holding snapshots; one snapshot per region is cited as an anchor"),
    regions_block_new_only: d(
      "Count of regions read whose state is block-new-sharing: new public shares stopped, existing ones left public",
    ),
    regions_read: d("Count of regions in this account whose snapshot block public access state this run read"),
    regions_unblocked: d("Count of regions read whose state is unblocked, so nothing stops a snapshot going public"),
    regions_unblocked_with_snapshots: d(
      "Count of those unblocked regions holding a snapshot this account owns, which is what makes the floor medium",
    ),
    resource_kind: r("Evidence kind of the cited record, either an RDS instance or an RDS cluster"),
    snapshots: d(
      "Count of snapshot records read in this account across all regions; the cited records are only anchors",
    ),
    target_org: d(
      "Membership of the first named target: org, known_external, external, unknown, or unspecified if none named",
    ),
    targets: d(
      "Number of accounts the share names: permission list entries, or the summed add list counts in requests",
    ),
    targets_classified: d(
      "Number of named target accounts the rule could classify; requests keep only the first id per event",
    ),
    unknown_accounts: d(
      "Count of targets whose membership stayed undecided because the organization read did not complete",
    ),
  },
  "V-013a": {
    ...CONDITION,
    allowlist_decidable: d(
      "True when the weak-IMDS allowlist is empty or some instance carries the policy boundary tag mark",
    ),
    allowlist_entries: d(
      "Number of weak-IMDS allowlist entries in the policy for this run, not a field of any cited record",
    ),
    allowlisted_instances: d(
      "Count of weak instances in this account and region covered by an allowlist allowance, so not cited here",
    ),
    baseline_weak_instances: d(
      "Weak instance count recorded for this scope on the baseline board from the previous run, zero if absent",
    ),
    eks_node: d("True when this instance shares a launch template hash with an EKS nodegroup record, so it is a node"),
    eks_nodes: d("Count of the weak instances in this scope that join an EKS nodegroup by launch template hash"),
    endpoint_disabled_instances: d(
      "Count of live instances in this scope whose metadata endpoint is disabled, so they are not weak",
    ),
    grew: d("True when the weak instance count for this scope is above the count on the prior baseline board"),
    grown: d("Count of weak instances that grew the set and are cited here, zero when the diff names none of them"),
    growth: d("How many more weak instances this scope has now than the prior baseline board recorded"),
    hop_limit: r("Metadata put response hop limit read from this instance record"),
    hop_limit_gt_1: d("True when this instance allows a metadata response hop limit above one"),
    hop_limit_gt_1_instances: d("Count of the weak instances in this scope whose hop limit is above one"),
    http_tokens: r(
      "Token setting read from this instance record: optional means IMDSv1 is accepted, required means IMDSv2",
    ),
    imdsv1: d("True when this instance accepts IMDSv1 because its metadata token setting is optional"),
    imdsv1_instances: d("Count of the weak instances in this scope that accept IMDSv1"),
    instances: d(
      "Count of instance records in this account and region that are not terminated; only weak ones are cited",
    ),
    launch_templates: d("Count of distinct launch templates among the weak instances of this scope"),
    new_weak_instances: d("Count of the weak instances in this scope that first appear in this run"),
    over_allowance_instances: d(
      "Count of weak instances that carry an allowlist tag mark but sit past the allowance of that entry",
    ),
    posture: d(
      "Posture of this instance: weak for IMDSv1 or a hop above one, unobserved when no token setting is read",
    ),
    regions_hop_limit_not_one: d(
      "Count of the cited account level IMDS defaults records whose hop limit is not exactly one",
    ),
    regions_read: d("Count of regions in this account whose account level IMDS defaults record this run read"),
    regions_tokens_not_required: d(
      "Count of the cited account level IMDS defaults records that do not require session tokens, that is IMDSv2",
    ),
    regions_weak: d("Count of regions in this account whose IMDS defaults miss required tokens or a hop limit of one"),
    regions_weak_with_instances: d(
      "Count of those weak regions that hold at least one EC2 instance record, which is what makes the floor high",
    ),
    enclave_host: d("True when the cited instance record carries the AWS enclave option enabled, a Nitro Enclave host"),
    enclave_hosts: d("Count of the weak instances in this scope whose record carries the AWS enclave option enabled"),
    floor_without_enclave: d("Severity floor this finding would carry if the instance were not a Nitro Enclave host"),
    subject: d("Which finding shape this is: instance, defaults, set, or growth"),
    undecided_instances: d(
      "Count of live instances in this scope with no metadata token setting observed, so posture is unknown",
    ),
    weak_instances: d("Count of instances in this scope that are weak and outside any allowlist allowance"),
    weakened_instances: d(
      "Count of the weak instances in this scope whose cited IMDS fields changed since the prior snapshot",
    ),
  },
  "V-014": {
    all_ports: d("True when an opening rule admits every protocol, so every port of the database is open"),
    cdn_provider: d("The CDN the operator declares in front of the environment, from allowlists cdn_provider"),
    check: d(
      "Which check fired: db_world_open, db_groups_unobserved, cdn_bypass_instance, cdn_bypass_service or cdn_bypass_ingress",
    ),
    collector: d("Collector whose unread data blocks the decision, always ec2 for this rule"),
    db_status: r("The DBInstanceStatus of the cited database record"),
    decidable: d("False when a security group the database names was not read, so reachability is undecided"),
    endpoint_port: r("The port of the cited database record's endpoint, the one its listener answers on"),
    engine: r("The database engine of the cited database record"),
    groups: d("How many distinct security groups the cited database names"),
    groups_missing: d("How many of those groups the security group read did not carry"),
    groups_open: d("How many cited security groups admit any address on the port that decides the check"),
    internet_facing: d("True when the cited load balancer or Ingress scheme is internet-facing"),
    public_address: d("True when the cited instance carries a public address"),
    public_by_design: d("True when the resource is on the assets public_by_design list, which lowers it a step"),
    publicly_accessible: r("The PubliclyAccessible flag of the cited database record"),
    source_ranges: d("How many source ranges the cited Service or Ingress lists; none means every address"),
    web_ports: d("How many of the web ports 80 and 443 the cited record admits from any address"),
    world_ipv4: d("True when an opening rule admits every IPv4 address (the any-address range)"),
    world_ipv6: d("True when an opening rule admits every IPv6 address (the any-address range)"),
  },
  "V-014a": {
    any_ipv4: d("True when the allowed public access CIDR list holds the any-address IPv4 entry literally"),
    any_ipv6: d("True when the allowed public access CIDR list holds the any-address IPv6 entry literally"),
    collector: d("Collector whose unread data blocks the decision, always eks for this rule"),
    decidable: d(
      "True when the evidence settles the clause; false marks the finding UNOBSERVED and names the collector",
    ),
    endpoint_private_access: r(
      "True when the cluster record reports private endpoint access on; emitted only when that field is present",
    ),
    endpoint_public_access: r(
      "True when the cluster record says its API endpoint is publicly reachable; always true on an open finding",
    ),
    ipv4_share: d(
      "Share of the IPv4 address space covered by the listed prefix lengths, capped at one, rounded to thousandths",
    ),
    min_v4_prefix: d(
      "Smallest IPv4 prefix length among the listed CIDR entries, minus one when no IPv4 entry is listed",
    ),
    min_v6_prefix: d(
      "Smallest IPv6 prefix length among the listed CIDR entries, minus one when no IPv6 entry is listed",
    ),
    public_access_cidrs: d(
      "Count of entries in the allowed public access CIDR list, hashed entries plus any-address entries",
    ),
    public_access_cidrs_any: d(
      "True when the allowed public access CIDR list holds an any-address entry for IPv4 or IPv6",
    ),
    public_access_cidrs_wide: d(
      "True when no any-address entry is listed but the prefixes span half of IPv4 or a prefix of 8 or shorter",
    ),
    restricted_cidrs: d("Count of listed CIDR entries that are not an any-address entry, hashed entries included"),
    source_api: d("AWS API call whose page the decision needed, always eks:DescribeCluster for this rule"),
    undecided_check: d("Which clause the evidence could not settle: endpoint_public_access or public_access_cidrs_any"),
  },
  "V-014b": {
    all_protocols: d("True when a world-open rule in this class admits every protocol"),
    collector: d("Collector whose unread data blocks the decision, always ec2 for this rule"),
    decidable: d(
      "True when the evidence settles the clause; false marks the finding UNOBSERVED and names the collector",
    ),
    first_port: d("Lowest port of the class the world-open rules reach on this host"),
    groups: d("How many security groups the instance carries"),
    groups_missing: d("How many of the instance's groups the group read did not carry"),
    internet_facing: d("Read from the cited Ingress: its scheme annotation is internet-facing"),
    last_port: d("Highest port of the class the world-open rules reach on this host"),
    load_balancer_service: d("Whether the Kubernetes Service requests a load balancer"),
    matching_public_nodes: d(
      "Public cluster nodes with a matching IPv4 security group rule. The citations show one example.",
    ),
    node_port: d("The Service's configured node port"),
    node_port_protocol: d("The Service's transport protocol matched to the cited rule"),
    node_port_path: d(
      "Configured direct, blocked, configured load balancer target with a scoped direct block, or unknown",
    ),
    node_port_reason: d("The first cited interface's decisive control or missing evidence"),
    node_port_direct_interfaces: d("Matching interfaces with the supported direct IPv4 network path"),
    node_port_unknown_interfaces: d("Matching interfaces whose direct IPv4 path could not be decided"),
    node_port_other_unknown_reason: d(
      "Missing or ambiguous evidence for the first unknown interface beside a direct path",
    ),
    node_port_lb_read: d("Whether the exact load balancer target group and client IP attribute were read"),
    node_port_preserves_client_ip: d("The observed client IP preservation setting on the matching target group"),
    port_class: d(
      "Class of port open to the world: all, database, admin, control_plane or other; on a load balancer, sensitive or other",
    ),
    probe_findings: d("GuardDuty probe or brute force findings naming this host with activity overlapping this read"),
    probe_backlog: d(
      "Native probe records outside this read or without known activity time; excluded from current probe counts",
    ),
    probed_days: d("Days since GuardDuty first saw this host probed, from the earliest cited finding"),
    probed_in_class: d("True when a probed port falls inside a world-open rule of this class on this host"),
    probes: d("How many probe or brute force attempts GuardDuty counted against this host across the cited findings"),
    source_ranges: d("Read from the cited Service: how many source ranges it lists; none means everyone"),
    ports: d("How many distinct ports of the class the world-open rules reach on this host"),
    public_address: d("Read from the cited instance: it holds a public address"),
    public_by_design: d(
      "True when the host or Service matches an entry of the policy public by design list; it still stands as a finding",
    ),
    refused_flows: d("Flows the network refused on the class ports over the flow-log window"),
    rules: d("How many world-open rules across the instance's groups fall in this class"),
    used: d("True when the flow logs saw a connection from outside private space accepted on a port of this class"),
    used_flows: d("Accepted flows from outside private space on the class ports over the flow-log window"),
    used_ports: d("How many ports of this class the flow logs saw accept a connection from outside"),
    used_sources: d("Most distinct outside sources the flow logs saw accepted on one port of this class"),
    tls: d("Read from the cited Ingress: whether it carries a TLS block"),
    world_ipv4: d("True when a rule in this class admits every IPv4 address (the any-address range)"),
    world_open: d("True when the Service lists no source range or one that admits the world"),
    world_ipv6: d("True when a rule in this class admits every IPv6 address (the any-address range)"),
  },
  "V-015": {
    account_block_unread: d("True when the account public access block was not read, so no bucket below it is decided"),
    acl_grants: d("How many grant entries the cited bucket ACL record carries, counted by the rule"),
    acl_public: d(
      "True when an ACL grant to the AllUsers or AuthenticatedUsers group reaches callers, no block or disabled ACL stopping it",
    ),
    api: d("AWS API of the read that did not answer, such as s3 GetBucketPolicy or GetPublicAccessBlock"),
    block_public_acls: r("True when BlockPublicAcls is set on the cited bucket record's own public access block"),
    block_public_policy: r("True when BlockPublicPolicy is set on the cited bucket record's own public access block"),
    bucket_ref: r("Evidence id of the cited bucket record, the key that groups this finding"),
    buckets: d("How many bucket records in this account the run could not decide, cited here up to a cap"),
    buckets_cited: d("How many of those bucket records this finding cites"),
    check: d("Which check fired: bucket_pab, public_read, referer_only or bucket_detail_unread"),
    collector: d("Collector whose unread data blocks the decision, always s3 for this rule"),
    flags_not_in_force: d("Count of public access block flags in force on neither the bucket nor the account block"),
    floor_without_allowlist: d(
      "Severity floor this finding would carry if the bucket were not on the intentionally public bucket list",
    ),
    ignore_public_acls: r("True when IgnorePublicAcls is set on the cited bucket record's own public access block"),
    intentionally_public: d("True when the bucket is on the intentionally public bucket list, which lowered the floor"),
    observed: d("False when a read did not answer, marking the finding unobserved rather than judged"),
    policy_basis: d(
      "statements when a policy statement proves it, status when only the bucket's own policy status says public",
    ),
    policy_public: d(
      "True when the bucket policy opens the bucket to anyone and RestrictPublicBuckets is not in force",
    ),
    policy_status_public: r("The IsPublic value of the policy status on the cited bucket record"),
    public_statements: d("How many Allow statements grant any principal a read under no restricting condition"),
    reason: d(
      "Why the read did not answer: a collector receipt error code, or DetailNotRead, FieldAbsent or MaterialInvalid",
    ),
    referer_statements: d("How many Allow statements grant any principal a read gated only on the Referer header"),
    restrict_public_buckets: r(
      "True when RestrictPublicBuckets is set on the cited bucket record's own public access block",
    ),
    sensitive: d(
      "True when the operator lists the bucket in assets sensitive_buckets, where an IaC state bucket belongs",
    ),
    trails: d("How many trails deliver to this bucket, joined by bucket name hash and all cited here"),
  },
  "V-015a": {
    acl_grants: d("How many grant entries the cited bucket ACL record carries, counted by the rule"),
    acl_public: d("True when a grant in the cited bucket ACL names the AllUsers or AuthenticatedUsers group"),
    api: d("AWS API of the read that did not answer, such as s3 GetPublicAccessBlock or GetBucketOwnershipControls"),
    block_public_acls: r(
      "True when BlockPublicAcls is set on the public access block of the cited account or bucket record",
    ),
    block_public_policy: r(
      "True when BlockPublicPolicy is set on the public access block of the cited account or bucket record",
    ),
    bucket_ref: r("Evidence id of the cited trail delivery bucket record, the key that groups this finding"),
    buckets: d("How many bucket records this account listed, all cited here as what the unread account block governs"),
    check: d("Which check fired: account_pab, trail_bucket_pab or trail_bucket_ownership"),
    collector: d("Collector whose unread data blocks the decision, always s3 for this rule"),
    flags_false: d("How many of the four public access block flags are false on the cited record, one to four"),
    ignore_public_acls: r(
      "True when IgnorePublicAcls is set on the public access block of the cited account or bucket record",
    ),
    observed: d("False when the read did not answer, marking the finding unobserved rather than judged"),
    ownership: d("Object ownership read from the cited bucket record, here BucketOwnerPreferred or ObjectWriter"),
    policy_public: d("True when the cited bucket record reports a bucket policy that makes the bucket public"),
    reason: d(
      "Why the read did not answer: a collector receipt error code, or RecordAbsent, FieldAbsent or MaterialInvalid",
    ),
    restrict_public_buckets: r(
      "True when RestrictPublicBuckets is set on the public access block of the cited account or bucket record",
    ),
    trails: d("How many trails deliver to this bucket, joined by bucket name hash and all cited here"),
  },
  "V-012": {
    ...CALL_TIME,
    install_own: d(
      "True on Warden's own gate role in the chart's shape: Warden's property, shown at INFO on its own page",
    ),
    admin_equivalent: d(
      "True when the bound role is cluster-admin or grants every verb on every resource of the core group",
    ),
    admin_policy: d("True when an EKS admin managed access policy is on the entry, or was granted by a grouped event"),
    admin_policy_cluster_scope: d(
      "True when an AmazonEKSAdminPolicy on this entry is scoped to the cluster, not a namespace",
    ),
    all_serviceaccounts: d(
      "True when a subject is the system:serviceaccounts group, every ServiceAccount in the cluster",
    ),
    anonymous: d("True when a subject of this binding is the anonymous user or the unauthenticated group"),
    authenticated: d("True when a subject of this binding is the group of every authenticated principal"),
    authentication_mode: d(
      "Cluster access authentication mode on the record: API, API_AND_CONFIG_MAP, CONFIG_MAP or unknown",
    ),
    bind: d("True when the role grants the bind verb on roles or clusterroles, so it can hand out any role"),
    binding_scope: r("Scope of the binding record: Cluster for a ClusterRoleBinding, Namespace for a RoleBinding"),
    bindings: d("Number of bindings in the snapshot naming this role; at most twenty-five of them are cited"),
    binds_self: d("True when a subject is the ServiceAccount of the scanner itself, or a group that contains it"),
    bootstrap_admin: d(
      "True when the cluster still carries bootstrapClusterCreatorAdminPermissions, so its creator keeps admin",
    ),
    bound_everyone: d(
      "True when some binding naming this role has an anonymous, unauthenticated or authenticated subject",
    ),
    changed_paths: d("Number of aws-auth principal-set fields that differ from the prior snapshot of this ConfigMap"),
    cluster_admin: d("True when a live reviewed allowlist entry names this principal as a standing cluster admin"),
    cluster_admin_expired: d(
      "True when every allowlist entry naming this principal as a standing cluster admin has lapsed",
    ),
    cluster_admin_expires: d(
      "Date on which the allowlist entry naming this principal as a standing cluster admin lapses",
    ),
    cluster_admin_misdated: d(
      "True when the only unlapsed allowlist entry for this principal is reviewed on a future date",
    ),
    cluster_admin_policy: d("True when an access policy attached to this entry is AmazonEKSClusterAdminPolicy"),
    cluster_scope: d("True when a grouped event granted a cluster-admin policy or set the access scope to the cluster"),
    counter_moved: d("True when the legacy token counter path moved since the prior snapshot, per the run diff"),
    creator_entry_visible: d(
      "True when the authentication mode is not CONFIG_MAP, so the creator admin also shows as an access entry",
    ),
    delta: d("Rise in the legacy token counter since the copy of this finding on the baseline board"),
    delta_known: d("True when the baseline board carried a prior legacy token total, so the rise could be computed"),
    deployer: r("True when the cited events were made by a deployment identity, per the principal field cited on them"),
    eks_named: d("True when the role name starts with eks:, a label that by itself exempts nothing"),
    entries: d("Number of entries in this aws-auth map carrying the same principal hash with the masters flag"),
    entry_kind: d("Which aws-auth map the entry sits in: role for mapRoles, user for mapUsers"),
    entry_type: d("Type field of the EKS access entry, such as STANDARD or an EC2 node type"),
    escalate: d("True when the role grants escalate on roles or clusterroles, so it can widen its own grants"),
    event_name: r("CloudTrail event name grouped here: CreateAccessEntry, AssociateAccessPolicy or UpdateAccessEntry"),
    events: d("Number of successful access entry writes grouped here by account, region, principal and event name"),
    everyone: d(
      "True when a subject is anonymous, unauthenticated, every authenticated principal or every ServiceAccount",
    ),
    everyone_admin: d(
      "True when this binding hands a cluster-admin or wildcard-equivalent role to one of those groups",
    ),
    everyone_capability: d(
      "True when such a group is bound to a role that is wildcard, reads secrets, execs pods or escalates",
    ),
    facet: d("Which clause of the rule produced this finding, such as binding, role, aws_auth, access_entry or event"),
    first_bucket: d("Date and hour of the earliest grouped event, the timestamp cut to its hour"),
    first_seen: d("True when this is a bootstrap run or the metrics record is new, so the counter is reported once"),
    floor_without_allowlist: d(
      "Severity floor this finding would carry if no live allowlist entry named this cluster admin",
    ),
    floor_without_operator: d(
      "Severity floor this finding would carry if no well-known operator owned every subject of the grant",
    ),
    foreign_subjects: d(
      "Number of subjects on the scanner binding that are not the ServiceAccount of the scanner itself",
    ),
    group_subjects: d("Number of subjects of this binding whose kind is Group"),
    groups: d(
      "Number of Kubernetes groups on the access entry, counting both the ones kept in clear and the hashed ones",
    ),
    impersonate: d("True when the role grants impersonate on users, groups, serviceaccounts or uids"),
    in_org: d("True when the event principal belongs to the organization, which the cited event fields do not show"),
    last_bucket: d("Date and hour of the latest grouped event, the timestamp cut to its hour"),
    legacy_tokens_total: d(
      "Cumulative legacy ServiceAccount token authentications read from the cited apiserver metric",
    ),
    map_accounts: d("Number of account entries in the aws-auth mapAccounts list, whether or not any of them is cited"),
    map_roles: d("Number of entries in the aws-auth mapRoles list, of which only the matching ones are cited"),
    map_users: d("Number of entries in the aws-auth mapUsers list, of which only the matching ones are cited"),
    masters: d("Always true here: the cited aws-auth entry carries the flag mapping it to system:masters"),
    masters_changed: d("True when one of the changed aws-auth paths is an entry masters flag or the masters count"),
    masters_count: d("Number of aws-auth mapRoles and mapUsers entries carrying the system:masters flag"),
    namespace_serviceaccounts: d("True when a subject is the group of every ServiceAccount in one namespace"),
    parse_ok: d("Parse flag on the aws-auth record: false when the ConfigMap could not be parsed"),
    platform_default: d("True when the role is one of the exact Kubernetes or EKS default ClusterRoles by name"),
    pods_exec: d("True when the role grants create on pods/exec, attach or port-forward, so it can run code in a pod"),
    policies: d("Number of access policies attached to this EKS access entry"),
    principal_type: r(
      "Caller type on the event: IAMUser, AssumedRole, Root, AWSService, FederatedUser, WebIdentityUser or Unknown",
    ),
    read_only: d("True when every verb in every rule of this role is get, list or watch"),
    role_cluster_admin: d("True when the binding names the ClusterRole called cluster-admin, per its role reference"),
    role_escalation: d("True when the joined role grants escalate, bind or impersonate"),
    role_joined: d("True when the role this binding names was found in the snapshot, so its rules could be read"),
    role_known: d(
      "True when the bound role is cluster-admin or was found in the snapshot; false means its rules are unread",
    ),
    role_pods_exec: d("True when the joined role grants create on pods/exec, attach or port-forward"),
    role_secrets_read: d(
      "True when the joined role grants cluster-wide read of secrets with no resource names narrowing it",
    ),
    role_self_reader: d("True when the binding names the reader ClusterRole of the scanner, per its role reference"),
    role_wildcard: d("True when the joined role grants every verb on every resource of the core group"),
    rules: d("Number of policy rules on this ClusterRole"),
    sa_identity_tracked: d("True when every ServiceAccount subject has both namespace and name join keys"),
    secrets_read: d("True when the role grants cluster-wide read of secrets with no resource names narrowing it"),
    self_binding: d("True when this record is the ClusterRoleBinding the scanner install creates for itself"),
    self_reader: d("True when this record is the read-only reader ClusterRole of the scanner install itself"),
    serviceaccount_subjects: d("Number of subjects of this binding whose kind is ServiceAccount"),
    stale_tokens_total: d(
      "Stale ServiceAccount token count read from the cited apiserver metric, or zero when it is absent",
    ),
    subject_count: d("Number of subjects listed on this binding record"),
    subjects_known: d("Always true: the bindings naming this role were read, so who holds it is decided"),
    system_masters: d("True when the entry lists the system:masters group, or a grouped event requested that group"),
    system_named: d("True when the object name starts with system:, a label that by itself exempts nothing"),
    user_subjects: d("Number of subjects of this binding whose kind is User"),
    well_known_operator: d(
      "Table id of the well-known operator whose own ServiceAccounts hold this grant, which lowered the floor",
    ),
    wildcard: d("True when the role grants every verb on every resource of the core group, cluster-admin by any name"),
  },
  "V-019": {
    ...CALL_TIME,
    before_install: d(
      "True when activity predates watching: no fresh case or attack signal; open findings keep native priority",
    ),
    native_provider: d("The cited native provider: guardduty; its assertion is not Warden confirmation"),
    native_activity_unknown: d(
      "True when native activity time is unknown: keeps provider priority without a fresh case or attack signal",
    ),
    native_open: d("True only when the cited native finding explicitly says it is not archived"),
    native_priority: d("GuardDuty priority by severity: high from 7, critical from 9, regardless of activity age"),
    native_id: d("GuardDuty's own ID for the cited finding, as GuardDuty gave it"),
    native_type: d("GuardDuty's finding type for the cited finding, as GuardDuty gave it"),
    native_account: d("The account GuardDuty names for the cited finding"),
    native_region: d("The Region GuardDuty names for the cited finding"),
    native_created_at: d("When GuardDuty created the cited finding"),
    native_updated_at: d("When GuardDuty last updated the cited finding"),
    native_first_activity: d("When GuardDuty first saw the activity the cited finding groups"),
    native_last_activity: d("When GuardDuty last saw the activity the cited finding groups"),
    native_backlog: d("True when the activity the finding groups ended a day or more ago, before the read window"),
    action_type: d("The kind of activity GuardDuty saw, such as an API call or a network connection"),
    archive_calls: d("How many successful ArchiveFindings calls named this detector and finding"),
    archive_filter: d("Whether the matching detector currently holds a filter that archives findings"),
    check: d("Which V-019 check fired: GD_SEVERE or GD_ARCHIVED; the rule's own label"),
    gd_count: d("How many times GuardDuty saw the activity the finding groups"),
    gd_family: d("The threat family at the head of GuardDuty's finding type"),
    gd_severity: d("GuardDuty's own severity for the finding, from 1 to 10"),
    gd_type: d("GuardDuty's finding type"),
    principal_h: d("Keyed hash of the one principal whose archive calls the finding cites"),
    resource_type: d("The kind of resource GuardDuty says the finding is about"),
  },
  "V-024": {
    ...CALL_TIME,
    ...ACTED,
    alarms: d("How many of the cited calls' targets were Warden's own alarms"),
    attributed: d("How many cited calls were a service acting for this principal's own earlier call"),
    before_install: d(
      "True when every call the finding groups was made before the install's first run watched; shown, never paged",
    ),
    by_deployer: d("How many cited suppressors the pipeline wrote through CloudFormation"),
    by_root: d("True when the principal is the account's root user"),
    calls: d("How many successful calls the finding groups; only the first twenty-five are cited"),
    calls_read: d("How many calls of the flooded family the flooding principal made in the rows that were read"),
    check: d("Which V-024 check fired, such as ALERT_CUT_EVENT or SELF_ALARM_PATH_CUT; the rule's own label"),
    direction: d(
      "Which way the grouped calls went, read from each request: cut, not_cut (only switched on or widened) or unresolved",
    ),
    failed: d("How many of the direct deployer session's cited calls were refused"),
    family: d("The event family whose read was flooded: tamper or alert_cut"),
    log_groups: d("How many of the cited calls' targets were Warden's own log groups"),
    off_account: d("True when Inspector as a whole went from enabled to off in this region since the last run"),
    off_ec2: d("True when Inspector scanning of EC2 instances went from enabled to off since the last run"),
    off_ecr: d("True when Inspector scanning of container images went from enabled to off since the last run"),
    off_lambda: d("True when Inspector scanning of Lambda functions went from enabled to off since the last run"),
    off_lambda_code: d(
      "True when Inspector code scanning of Lambda functions went from enabled to off since the last run",
    ),
    names_flooded: d("How many event names of the family stopped at their page cap"),
    outside_org: d("True when the principal belongs to an account outside the organization"),
    per_call: d(
      "True when this finding is one call by a principal that is not a deployment identity; a later call is a new finding",
    ),
    per_call_more: d(
      "True when this finding gathers one principal's calls past the first ten in the window, each of which had its own",
    ),
    principal_h: d("Keyed hash of the principal the finding is about"),
    principal_type: d("The identity type of the principal, such as an IAM user or an assumed role"),
    reason: d("Why the Config recorder is off: stopped, or failing while its status says it records"),
    recorder_h: d("Keyed hash of the Config recorder the finding is about"),
    rules: d("How many of the cited calls' targets were Warden's own EventBridge rules"),
    services: d("How many distinct services the cited calls reached"),
    tainted: d("How many cited calls came from a pipeline session within an hour of a deployer role being passed"),
    targets: d("How many of the cited calls' targets were Warden's own alarm-path resources"),
    top_name: d("The event name with the most rows in the flooded read"),
    top_name_rows: d("How many rows the most frequent event name returned before the cap"),
    top_principal_rows: d("How many of the read rows the flooding principal made"),
    topics: d("How many of the cited calls' targets were Warden's own notification topics"),
    with_mfa: d("True when every cited call's session was signed in with a second factor"),
  },
  "V-005": {
    ...CALL_TIME,
    region_1: d("One of the Regions where the caller made the requests in this burst"),
    baseline_days: d("Retained days before today on which signing calls were read in this account"),
    busiest: d("The most calls any one principal made with the key in the busiest hour"),
    by_root: d("True when a cited call was made by the root user"),
    calls: d("How many cited calls the finding rests on"),
    code: d("Which of the five checks fired, such as SIGN_PAIR_NEW, SIGN_SPLIT or KEY_ENUMERATION"),
    daily_mean: d("The principal's average signing calls a day over its baseline days"),
    denied: d("How many of those calls AWS refused or answered as not found"),
    funds_key: d("True when a cited call used a secp256k1 signing key, the kind that moves value"),
    key_h: d("Keyed hash of the key the finding is about, the key that groups a split finding"),
    keys: d("How many different keys the cited calls named"),
    learning: d("True when fewer than seven days of baseline exist, so the finding only shows the rule's shape"),
    new_principals: d("How many of the signing principals had not signed with the key in the baseline"),
    outside_org: d("True when a cited call was made by a principal outside the organization"),
    principal_h: d("Keyed hash of the principal that made the cited calls, the key that groups this finding"),
    principal_type: d("The identity type of the principal that made the first cited call"),
    principals: d("How many principals each signed enough in the hour to count in the split"),
  },
  "V-006": {
    ...CALL_TIME,
    baseline_days: d("Retained days before today on which key use was read in this account"),
    by_root: d("True when a cited call was made by the root user"),
    calls: d("How many cited calls of this kind the principal made"),
    changed_paths: d("How many of the key's settings differ from the previous run"),
    check: d("Which of the eight checks fired, such as KEY_DISABLED_IN_USE, KEY_POLICY_REPLACED or SIGNING_KEY_ADDED"),
    direct_deployer: d("True when a cited call came from a deployer role used directly or after a tainted deployment"),
    funds_key: d("True when the key is a secp256k1 signing key, the kind that moves value"),
    keys_in_use: d("How many of the keys the calls named were used in the last thirty days"),
    keys_use_unknown: d("How many of the keys the calls named have no known use because too little history exists"),
    outside_org: d("True when a cited call was made by a principal outside the organization"),
    per_call: d(
      "True when this finding is one call by a principal that is not a deployment identity; a later call is a new finding",
    ),
    per_call_more: d(
      "True when this finding gathers one principal's calls past the first ten in the window, each of which had its own",
    ),
    policy_changed: d("True when the key's policy is among the settings that changed"),
    principal_h: d("Keyed hash of the principal that made the cited calls, the key that groups this finding"),
    principal_type: d("The identity type of the principal that made the first cited call"),
    use_known: d("True when every key the calls named had a known use in the baseline"),
  },
  "V-007": {
    check: d("Which of the four checks fired, such as SIGN_ANY_KEY, KEY_POLICY_ANYONE or SIGN_GRANT_UNEXPECTED"),
    funds_key: d("True when the key, or a key the identity reaches, is a secp256k1 signing key"),
    grantee_known: d("False when the grant's grantee is no role or user of the inventory"),
    keys_reached: d("How many signing keys in the account the identity's policy reaches"),
    principal_kind: d("Whether the identity is a role or a user"),
    statements: d("How many statements of the key policy let every principal sign"),
    via_group: d("True when the grant reaches the user through a group"),
    via_inline: d("True when the grant is in an inline policy of the identity itself"),
  },
  "V-018": {
    ...CALL_TIME,
    baseline_daily_max: d(
      "The most calls of this kind the principal made on one baseline day, the bar a spike is held against",
    ),
    baseline_days: d("Retained days before today on which these calls were read in this account"),
    before_install: d("True when the burst was made wholly before the install's first run watched; shown, never paged"),
    bursts: d("How many separate bursts by the reader the run's read window holds; the latest is the one cited"),
    by_root: d("True when a cited call was made by the root user"),
    calls: d("How many cited calls of this kind the principal made in the busiest hour, or the burst's minutes"),
    code: d("Which of the seven checks fired, such as SECRET_SWEEP_NEW, KMS_DECRYPT_SPIKE or INSTANCE_SECRET_HARVEST"),
    denied: d("How many of those calls AWS refused or answered as not found"),
    distinct: d("How many distinct secrets or parameters the calls that triggered the check referenced"),
    first_burst_at: d("When the first burst in the run's read window began, to the second, in UTC"),
    hostile_source: d("True when a cited call came from a Tor exit or an address on the threat feeds"),
    last_burst_at: d("When the latest burst, the one cited, began, to the second, in UTC"),
    learning: d("True when fewer than seven days of baseline exist, so the finding only shows the rule's shape"),
    outside_org: d("True when a cited call was made by a principal outside the organization"),
    principal_h: d("Keyed hash of the principal ARN, or the role ARN behind a session"),
    role_instance_h: d("Keyed immutable IAM role ID for the assessed sync principal"),
    sync_identity_h: d("Keyed grouping identifier for the role instance or the individual credential"),
    sessions: d("How many distinct AWS sessions made the cited calls"),
    sessions_shown: d("How many of those sessions are listed in the finding detail"),
    sync_context: d("Whether the observed calls differ from a verified sync baseline or the context is unknown"),
    principal_type: d("The identity type of the principal that made the first cited call"),
    read_capped: d("True when a read of the burst's calls stopped at its page budget, so it is cited as far as read"),
    window_minutes: d("The length of the burst's window, in minutes"),
  },
  "V-026": {
    ...CALL_TIME,
    baseline_days: d("Retained days before today on which the compute calls were read in this account"),
    by_root: d("True when a cited call was made by the root user"),
    calls: d("How many cited calls of this kind the principal made in the window"),
    code: d("Which of the six checks fired, such as GPU_LAUNCH_NEW, AI_CONTROLS_REMOVED or MAIL_SENDING_NEW"),
    denied: d("How many of those calls AWS refused, a quota or a permission stopping them"),
    hostile_source: d("True when a cited call came from a Tor exit or an address on the threat feeds"),
    instance_types: d("How many distinct accelerated instance types the cited launches asked for"),
    learning: d("True when fewer than seven days of baseline exist, so the finding only shows the rule's shape"),
    outside_org: d("True when a cited call was made by a principal outside the organization"),
    principal_h: d("Keyed hash of the principal that made the cited calls, the key that groups this finding"),
    principal_type: d("The identity type of the principal that made the first cited call"),
    regions: d("How many regions the cited calls reached"),
  },
  "V-034": {
    auth_type: r("The authentication type of the cited function URL; NONE means anyone on the internet may call it"),
    check: d("Which of the rule's checks produced the finding"),
    cors_open: d("True when the function URL's cross-origin settings allow every origin"),
    endpoint_h: d("Keyed hash of the function URL the finding is about"),
    principal_h: d("Keyed hash of the role or user the finding is about"),
    principal_kind: d("Whether the coding-agent identity is an IAM role or an IAM user"),
    tier: d("The privilege tier the identity's grants resolve to: administrator, key signing or privilege escalation"),
    tooling: r("Tooling class inferred from a function name, handler or layer"),
  },
  "V-043": {
    ...CALL_TIME,
    active_days: d("Retained days before today on which the principal made a call Warden learned"),
    admin_tier: d("True when the principal used the administration tier today or in the retained days"),
    before_install: d(
      "True when every call the finding groups was made before the install's first run watched; shown, never paged",
    ),
    bursts: d("How many separate bursts by the principal the run's read window holds; the latest is the one cited"),
    calls: d("How many learned calls the principal made today"),
    check: d("Which V-043 check fired, such as NEW_REGION, FIRST_PRIVILEGED_USE or COMPOSITE; the rule's own label"),
    checks: d("How many distinct checks fired on the principal inside the two-hour slot"),
    complete_days: d("Retained days before today that were read completely in the principal's account"),
    distinct_names: d("How many different IAM listings the principal made inside the burst's window"),
    events: d("How many of today's calls show the departure; only the first twenty-five are cited"),
    first_burst_at: d("When the first burst in the run's read window began, to the second, in UTC"),
    last_burst_at: d("When the latest burst, the one cited, began, to the second, in UTC"),
    median_x2: d("Twice the principal's median daily call count over its active days, kept whole"),
    new_values_30d: d("How many values of this dimension were new on a retained day after the principal's first"),
    noisy: d("True when the dimension changes so often that its new values fold into one row"),
    principal_h: d("Keyed hash of the principal whose routine the finding compares"),
    principal_type: d("The identity type of the principal, such as an IAM user or an assumed role"),
    read_capped: d("True when a read of the burst's calls stopped at its page budget, so it is cited as far as read"),
    value: d("The new value: a region, a call kind, a client class, an hour of the week, a tier or a slot"),
    values: d("How many new values the folded row stands for"),
    window_minutes: d("The length of the burst's window in minutes"),
    young: d("True when the principal was created less than thirty days ago"),
  },
  "V-044": {
    ...CALL_TIME,
    bait_fields: d("How many distinct fields carried the planted text, across the cited writes or on the record"),
    by_deployer: d("True when every grouped write was made by a deployment identity"),
    classed_asset: d("True when the record carrying the text is a classed asset, such as an identity or an audit log"),
    code: d("Which V-044 check fired: BAIT_WRITTEN, BAIT_PRESENT or BAIT_ATTEMPTED; the rule's own label"),
    days: d("How many distinct days in UTC the counted attempts over the window fall on"),
    event_names: d("How many distinct calls the grouped writes covered"),
    events: d("Total events the finding groups over the window; only the first twenty-five are cited"),
    events_cited: d("How many of those grouped events are cited on this finding, capped at twenty-five"),
    kind: d("The evidence kind of the record that carries the planted text"),
    outside: d("Of the counted attempts, how many came from a caller outside the organization"),
    principal_h: d("Keyed hash of the principal that made the grouped writes"),
    principal_type: d("The principal type of the writer, such as an IAM user or an assumed role"),
    refused: d("Of the counted attempts, how many the service refused"),
    sensitive_target: d("True when a grouped write went to IAM, a trail, a detector, a recorder or an analyzer"),
    target_h: d("Keyed stable id of the record that carries the planted text"),
    writer_h: d("Keyed hash of the principal whose cited write in the window touched this record"),
    writer_seen: d("True when a successful write in the window by a principal of the environment touched this record"),
  },
  "V-046": {
    advisory: d("The advisory id as the feed names it, such as a CVE or a distro bulletin"),
    band: d("Where the decision table put it after confidence: fix_now, this_week, plan or long_tail"),
    basis: d("What the match rests on: distro advisory, ecosystem advisory, engine range, declared image or artifact"),
    check: d("Which check fired, such as PACKAGE_VULNERABLE or EXPLOITED_EXPOSED; the rule's own label"),
    confidence: d("How sure the match is: confirmed, likely, unconfirmed or name_only"),
    epss: d("Exploit prediction score in thousandths from the feed; 100 is a one in ten chance"),
    exploited: d("here, wild, public or none: signs of an attack here, listed as exploited, a public exploit, nothing"),
    exposure: d("internet, inside, unknown or not_running: whether a proven path reaches it from the internet"),
    exposure_unknown: d("True when the path from the internet could not be told; the finding then says so"),
    feed_index: d("Position of the advisory record in the feed file the match cites"),
    feed_sha256: d("SHA-256 of the feed file holding the advisory record this match cites"),
    fix_available: d("True when the advisory or the scanner names a fixed version"),
    identity_h: d("Hash of the feed identity the match was made on; the package name itself is never kept"),
    impact: d("takeover, partial or unknown: what the flaw lets an attacker do, from the advisory or the CWE ids"),
    kev: d("True when the flaw is on the known exploited vulnerabilities list"),
    network_vector: d("True when the flaw can be used over a network, so exposure counts for it"),
    power: d("admin_or_jewel, data or little: how much the software's identity can reach"),
    receipt_h: d("Hash of the inventory receipt the match was made against"),
    reported_by: d("Who vouches for the inventory row: the instance, the node, AWS or a scanner"),
    row: d("The decision table row that gave the band, such as F2_wild_reach or L_rest"),
    running: d("running, stopped or registry_only: whether the software is running now"),
    source: d("Where the inventory row came from: Inspector, ECR, SSM, an SBOM, a declared tag or a platform read"),
    strength: d("The strongest sign of exploitation: here, kev, curated, public, epss or none"),
    table_band: d("The band the decision table gave before the confidence rule moved it"),
    target: d("What the match is on: a package, a binary, a kernel, an engine, a cluster component or an image"),
    code_impact: r("takeover, partial or unknown: the impact the scanner's CWE ids give a code finding"),
    image_registry_class: r(
      "Where the image lives: this account's ECR, another account's, a cache or a public registry",
    ),
    package_ecosystem: r("The package ecosystem of the cited inventory row, such as deb, npm or pypi"),
    package_reported_by: r("Who reported the cited package row: the instance, the node, AWS or a scanner"),
    package_source: r("Which source gave the cited package row: Inspector, ECR, SSM, an SBOM or a declared tag"),
    platform_source: d("Inventory source that reported the engine version"),
    platform_class: r("The kind of platform row cited: Kubernetes, AWS engine, CPE, distro kernel, OS or AMI"),
    platform_reported_by: r("Who reported the cited platform row: the instance, the node, AWS or a scanner"),
    scanner_status: r("The scanner finding's status on the cited Inspector record"),
    accounts: d("How many accounts hold a resource the grouped matches stand on"),
    group: d("The advisory group: aliases the feed joins along trusted edges, shown under one id"),
    matches: d("How many matches of the advisory group were counted over the environment"),
    resources: d("How many resources the grouped matches stand on; the first twenty-five are cited"),
  },
  "V-047": {
    ...CALL_TIME,
    advisory: d("The advisory id as the feed names it, such as a CVE or a distro bulletin"),
    band: d("Where the decision table put it after confidence: fix_now, this_week, plan or long_tail"),
    basis: d("What the match rests on: distro advisory, ecosystem advisory, engine range, declared image or artifact"),
    check: d("Which check fired, such as PACKAGE_VULNERABLE or EXPLOITED_EXPOSED; the rule's own label"),
    confidence: d("How sure the match is: confirmed, likely, unconfirmed or name_only"),
    epss: d("Exploit prediction score in thousandths from the feed; 100 is a one in ten chance"),
    exploited: d("here, wild, public or none: signs of an attack here, listed as exploited, a public exploit, nothing"),
    exposure: d("internet, inside, unknown or not_running: whether a proven path reaches it from the internet"),
    exposure_unknown: d("True when the path from the internet could not be told; the finding then says so"),
    feed_index: d("Position of the advisory record in the feed file the match cites"),
    feed_sha256: d("SHA-256 of the feed file holding the advisory record this match cites"),
    fix_available: d("True when the advisory or the scanner names a fixed version"),
    identity_h: d("Hash of the feed identity the match was made on; the package name itself is never kept"),
    impact: d("takeover, partial or unknown: what the flaw lets an attacker do, from the advisory or the CWE ids"),
    kev: d("True when the flaw is on the known exploited vulnerabilities list"),
    network_vector: d("True when the flaw can be used over a network, so exposure counts for it"),
    power: d("admin_or_jewel, data or little: how much the software's identity can reach"),
    receipt_h: d("Hash of the inventory receipt the match was made against"),
    reported_by: d("Who vouches for the inventory row: the instance, the node, AWS or a scanner"),
    row: d("The decision table row that gave the band, such as F2_wild_reach or L_rest"),
    running: d("running, stopped or registry_only: whether the software is running now"),
    source: d("Where the inventory row came from: Inspector, ECR, SSM, an SBOM, a declared tag or a platform read"),
    strength: d("The strongest sign of exploitation: here, kev, curated, public, epss or none"),
    table_band: d("The band the decision table gave before the confidence rule moved it"),
    target: d("What the match is on: a package, a binary, a kernel, an engine, a cluster component or an image"),
    code_impact: r("takeover, partial or unknown: the impact the scanner's CWE ids give a code finding"),
    image_registry_class: r(
      "Where the image lives: this account's ECR, another account's, a cache or a public registry",
    ),
    package_ecosystem: r("The package ecosystem of the cited inventory row, such as deb, npm or pypi"),
    package_reported_by: r("Who reported the cited package row: the instance, the node, AWS or a scanner"),
    package_source: r("Which source gave the cited package row: Inspector, ECR, SSM, an SBOM or a declared tag"),
    platform_source: d("Inventory source that reported the engine version"),
    platform_class: r("The kind of platform row cited: Kubernetes, AWS engine, CPE, distro kernel, OS or AMI"),
    platform_reported_by: r("Who reported the cited platform row: the instance, the node, AWS or a scanner"),
    scanner_status: r("The scanner finding's status on the cited Inspector record"),
    case_seed: d("True only for a proven malicious package that an estate-side source also reports"),
    corroborated: d("True when the scanner or an SBOM artifact hash agrees with the feed on this package"),
    here_records: d("How many records of post-exploitation evidence the finding cites"),
  },
  "V-048": {
    check: d("Which check fired, such as EKS_SUPPORT or AMI_OLD; the rule's own label"),
    product: d("What is out of date: a cluster, a managed engine, a runtime, an operating system, an image or an AMI"),
    source: d("Whose dates the finding rests on: aws for AWS's own API, feed for the advisory feed's lifecycle shard"),
    exposure: d("internet, inside, unknown or not_running: whether a proven path reaches it from the internet"),
    past_end: d("True when support, or extended support where there is some, has already ended"),
    days_left: d("Days from the run's date to the end of standard support; negative once it has passed"),
    in_extended: d("True when the version is in extended support now"),
    deprecated: d("True when AWS has marked the version, runtime or image deprecated"),
    extended_billing: d("True when extended support is billing for this cluster now"),
    extended_extra_month_usd: d("What extended support adds to a cluster's price each month, in dollars at list price"),
    extended_month_usd: d(
      "What a cluster in extended support costs a month for its control plane, in dollars at list price",
    ),
    max_age_days: d("The age limit in days an approver set for this kind of image; the kernel's policy value"),
    age_days: d("Whole days since the image was created or pushed"),
    fixable_high: d("How many high findings on the running image have a fix"),
    package_ecosystem: r("The package ecosystem of the cited inventory row, such as deb, npm or pypi"),
    package_reported_by: r("Who reported the cited package row: the instance, the node, AWS or a scanner"),
    package_source: r("Which source gave the cited package row: Inspector, ECR, SSM, an SBOM or a declared tag"),
    platform_source: d("Inventory source that reported the engine version"),
    platform_class: r("The kind of platform row cited: Kubernetes, AWS engine, CPE, distro kernel, OS or AMI"),
    platform_reported_by: r("Who reported the cited platform row: the instance, the node, AWS or a scanner"),
    image_registry_class: r(
      "Where the image lives: this account's ECR, another account's, a cache or a public registry",
    ),
  },
  "V-049": {
    check: d("Which check fired, such as CACHE_SECURITY_UPDATE or PATCHES_MISSING; the rule's own label"),
    service: d("Which cache service has the update: ElastiCache or MemoryDB"),
    aws_severity: d(
      "AWS's own severity for the update: critical, important, medium, low, or none where AWS gives none",
    ),
    past_apply_by: d("True when AWS's recommended apply-by date for the update has passed"),
    action: d("Which pending database action: system-update, db-upgrade or os-upgrade"),
    past_forced_date: d("True when the date on which AWS forces the maintenance has passed"),
    update_scheduled: d("True when AWS has scheduled an automatic software update for the domain"),
    patches: d("How many missing security patches Patch Manager reports on the instance"),
    cves: d("How many advisories the missing patches' CVE ids join"),
    kev: d("How many of those advisories are on the known exploited vulnerabilities list"),
    band: d("Where the decision table put the worst of them: fix_now, this_week, plan or long_tail"),
    row: d("The decision table row that gave the band, such as F2_wild_reach or P3_aws_update"),
    package_ecosystem: r("The package ecosystem of the cited inventory row, such as deb, npm or pypi"),
    package_reported_by: r("Who reported the cited package row: the instance, the node, AWS or a scanner"),
    package_source: r("Which source gave the cited package row: Inspector, ECR, SSM, an SBOM or a declared tag"),
    platform_source: d("Inventory source that reported the engine version"),
    platform_class: r("The kind of platform row cited: Kubernetes, AWS engine, CPE, distro kernel, OS or AMI"),
    platform_reported_by: r("Who reported the cited platform row: the instance, the node, AWS or a scanner"),
    image_registry_class: r(
      "Where the image lives: this account's ECR, another account's, a cache or a public registry",
    ),
  },
  "V-050": {
    option: d(
      "Which option of the check the group is: a resource type, a scan status reason, a registry class or a source",
    ),
    resources: d("How many resources are in the group; the first twenty-five are cited"),
    reach: d(
      "How many of those are reachable from the internet or have an identity that reaches administrator or a jewel",
    ),
    fix: d("The fix, by key, such as inspector_ec2 or ssm_agent; its text and price are built from the key"),
    fix_month_usd: d("What the fix costs a month for this many resources, in dollars at list price; zero when free"),
    fix_once_usd: d("What the fix costs once for this many resources, in dollars at list price; zero when none"),
    fix_now: d("How many of the grouped matches are in the Fix now band"),
    check: d("Which check fired, such as INSPECTOR_NOT_ENABLED or VISIBILITY_LOST; the rule's own label"),
    package_ecosystem: r("The package ecosystem of the cited inventory row, such as deb, npm or pypi"),
    package_reported_by: r("Who reported the cited package row: the instance, the node, AWS or a scanner"),
    package_source: r("Which source gave the cited package row: Inspector, ECR, SSM, an SBOM or a declared tag"),
    image_registry_class: r(
      "Where the image lives: this account's ECR, another account's, a cache or a public registry",
    ),
  },
  "V-045": {
    ...CALL_TIME,
    attached: d("True when a policy, group, boundary or login profile was added to the decoy since registration"),
    by_self: d("True when a grouped call came from Warden's own read session; a use or read is critical even then"),
    check: d("Which V-045 check fired, such as EMBER_KEY_USED, EMBER_SECRET_READ or EMBER_STATE; the rule's own label"),
    denied: d("How many of the grouped calls AWS refused; a refused use of a decoy is still a use"),
    ember_h: d("The decoy's registry hash, salted as in the signed registry; never the resource itself"),
    ember_kind: d("The kind of decoy: an access key, a role, a parameter, a secret or a KMS key"),
    events: d("Total events the finding groups over the window; only the first twenty-five are cited"),
    events_cited: d("How many of those grouped events are cited on this finding, capped at twenty-five"),
    field: d("Where in the first event the decoy was found, from a closed list such as caller_key or secret_id"),
    in_org: d("True when the caller belongs to the organization"),
    inactive: d("True when the decoy key is no longer Active"),
    missing: d("True when the decoy was not found in the latest wholesale read"),
    order_eligible: d("True for the checks a standing order may name: a key used, a role assumed, a KMS key used"),
    per_call: d(
      "True when this finding is one call by a principal that is not a deployment identity; a later call is a new finding",
    ),
    per_call_more: d(
      "True when this finding gathers one principal's calls past the first ten in the window, each of which had its own",
    ),
    policy_changed: d("True when the decoy KMS key's policy differs from the one at registration"),
    principal_h: d("Keyed hash of the caller, the key that groups this finding"),
    principal_type: d("The identity type of the caller"),
    regions: d("How many regions the grouped calls reached"),
    trust_changed: d("True when the decoy role's trust policy differs from the one at registration"),
  },
  "V-041": {
    ...ACTED,
    absence_based: d(
      "True when the finding rests on an absence claim, a record kind read cleanly in the account with no match",
    ),
    absence_of: d(
      "Record kind whose clean read backs the absence claim: iam.role, iam.saml_provider or iam.oidc_provider",
    ),
    age_band: d("Age of the identity, key or profile since creation as a band: 45d, 90d, 180d, 365d or 400d_or_never"),
    board_held: d(
      "Row shape kept from the board: aggregate for an account entry of one, apart for an own row at the floor",
    ),
    all_principals_dangling: d(
      "True when every Allow statement of the trust names only missing providers, so nobody can assume the role",
    ),
    attached: d(
      "True when the policy record shows an attachment count above zero, so something has this policy attached",
    ),
    broad_versions: d(
      "Count of non-default versions of this policy whose privilege tier is broader than the default version",
    ),
    broadest_tier: d(
      "Broadest tier among those non-default versions: admin, funds or privesc, as the rule reads the documents",
    ),
    certs_active: d("False says the cited credential report row shows neither signing certificate active"),
    check: d("Which clause of the rule produced this finding, such as role_idle or user_access_key_idle"),
    cited_profiles: d("How many of the accounts unjudged instance profile records this marker cites, capped at 25"),
    cited_users: d("How many of the accounts unjudged user, report row or key records this marker cites, capped at 25"),
    claims_nonuse: d(
      "True marks a claim of no recorded use or no attached consumer; a use older than the idle window is still non-use",
    ),
    client_ids: d("Number of client ids registered on this OIDC provider record"),
    collector: d("Collector whose unread data blocks the decision: iam or ec2"),
    consumer_eks_clusters: d(
      "Count of EKS cluster records naming this role as their cluster role, over every region this run read",
    ),
    consumer_gap: d(
      "Why partial: none, ec2_unread, eks_unread, k8s_not_resident, service_consumers_unread or account_consumers_unread",
    ),
    consumer_instance_profiles: d(
      "Count of instance profiles holding this role, from the profile records and the roles own list",
    ),
    consumer_instances: d(
      "Count of EC2 instances and live profile associations naming those instance profiles, regions read",
    ),
    consumer_irsa_service_accounts: d(
      "Count of Kubernetes service accounts annotated with this role, over the clusters read inside",
    ),
    consumer_nodegroups: d("Count of EKS node groups whose node role is this role, over every region this run read"),
    consumer_pod_identity: d(
      "Count of EKS Pod Identity associations naming this role, over every region this run read",
    ),
    consumer_scope: d(
      "complete when every consumer class this trust admits was read in the account, partial when one was not",
    ),
    credential_watch: d(
      "True when a key here was reported idle and deactivated inside the 14-day watch before deletion",
    ),
    decidable: d(
      "True when the evidence settles the clause; false marks the finding UNOBSERVED and names the collector",
    ),
    default_tier: d("Privilege tier the rule computes for the default version of this policy, such as scoped or data"),
    dormant_by_design: d(
      "True when a live allowlist entry declares this identity kept idle by design; lowered_by says if it lowered the floor",
    ),
    dormant_by_design_expired: d(
      "True when every allowlist entry naming this identity has lapsed, so none lowers the floor",
    ),
    dormant_by_design_expires: d("Date on which the allowlist entry naming this identity lapses"),
    dormant_by_design_kind: d(
      "Why the entry says the identity sits idle: break_glass, org_access, bootstrap or wardensec",
    ),
    dormant_by_design_misdated: d(
      "True when the allowlist entry naming this identity carries a review date later than this run",
    ),
    evidence_joined: d(
      "How many records the finding rests on, the anchor included, when the citation list had to be cut",
    ),
    evidence_truncated: d(
      "True when the citation list was cut at its cap, 25 joined records or 25 members, so the list is a sample",
    ),
    external_id_condition: d(
      "True when every Allow statement that lets an outsider in carries a restricting sts ExternalId condition",
    ),
    floor_without_allowlist: d(
      "Severity floor without the allowlist entry naming this identity, stated only when the entry lowered the floor",
    ),
    freshness_sensitive: d(
      "True marks a claim resting on a last-use timestamp, which moves as soon as the identity is used again",
    ),
    groups: d("Number of group memberships listed on this users record, whose grants the privilege tier also weighs"),
    identities: d(
      "How many identities of the account this one finding stands for, each a cited record unless the list was cut",
    ),
    identity: d("Which kind of identity the allowlist entry named: role or user"),
    idle_band: d(
      "Days since the last recorded use, as a floor: 45d, 90d, 180d, 365d; 400d_or_never is 400 days or more, or never",
    ),
    key_age_band: d("Age of this access key since it was created, as a band: 45d, 90d, 180d, 365d or 400d_or_never"),
    key_status: d("Status on the cited access key record: active or inactive"),
    key_use_state: d(
      "used when the key record shows volatile.AccessKeyLastUsed.LastUsedDate.days_before_read, never when it shows none",
    ),
    keys_active: d("Count of access key records joined to this user whose Status is Active"),
    known_external: d(
      "True when a live allowlist entry declares an outside account in this trust a known external party",
    ),
    launch_templates_read: d(
      "False says launch templates and launch configurations are unread, so a profile may be wired in one",
    ),
    lowering_withheld: d(
      "True when an entry or a quarantine would lower the floor but a policy was not read whole, so nothing lowered it",
    ),
    marker: d("Which unobserved marker this is: key for one access key, account for a whole accounts users"),
    mfa_active: d("Read from the cited credential report row: true when that user has an MFA device active"),
    missing_providers: d(
      "Count of identity providers this roles trust names that do not exist in the roles own account",
    ),
    non_role_consumers: d(
      "Always unread: Cognito pools and Client VPN endpoints can use a provider and are not collected",
    ),
    nondefault_versions: d("How many stored versions of this policy are not the default one"),
    org_role: d("Where the account sits in the organization: management, member, none or unobserved"),
    password_enabled: d(
      "Read from the cited credential report row: true when the user has console password sign-in enabled",
    ),
    password_use_state: d(
      "The cited report row's volatile.password_last_used_state: used, never, no_information or not_supported",
    ),
    privilege: d(
      "Privilege tier for removal priority after lifting any inline quarantine, with other restrictions retained",
    ),
    profiles_unjudged: d("How many instance profile records in this account the run could not judge, cited or not"),
    provider_kind: d("Kind of identity provider in question: saml, oidc_eks for a cluster issuer, or oidc_other"),
    quarantine_delete_after: d("The removal date on the roles quarantine, the day part of its delete-after tag"),
    quarantine_hold: d(
      "True when a removal date inside the watch caps this finding at medium; false when it caps nothing",
    ),
    quarantine_horizon_days: d(
      "Days from this run to the removal date, stated when that date sits beyond the watch allowed",
    ),
    quarantine_overdue: d("True when the removal date on the quarantine has passed and the role is still there"),
    quarantine_scheduled: d(
      "True when the quarantined role carries a removal date at all; false when nothing says when it ends",
    ),
    quarantine_watch: d(
      "True while the removal date on the quarantine is ahead and inside the watch, so nothing removes the identity yet",
    ),
    quarantined: d("True when an inline policy on the role denies every action on every resource with no condition"),
    removal_path: d(
      "Fix prescribed, such as delete, remove_statement, restrict_trust, detach_consumer or quarantine_then_delete",
    ),
    resource_policy_scope: d(
      "Always partial: only some resource policies are read, so a grant naming this identity may be unseen",
    ),
    role_class: d("Class the normalizer read from the roles path: service_linked, sso_reserved or customer"),
    roles_held: d("How many roles this instance profile record lists, zero for an empty one"),
    service_specific_credentials_read: d(
      "False says service-specific credentials are collected by nothing, so none can be ruled out",
    ),
    severity_without_quarantine: d(
      "Severity floor this finding would carry if the scheduled quarantine did not cap it",
    ),
    ssh_public_keys_read: d(
      "False says SSH public keys are collected by nothing, so none can be ruled out for this user",
    ),
    trust_management: d(
      "True when the organization's management account can assume this member account's role, so the role is kept",
    ),
    trust_account_roots: d(
      "Count of AWS account and account root principals named across the Allow statements of this trust",
    ),
    trust_external: d(
      "True when some Allow statement admits a principal outside the organization, or any principal at all",
    ),
    trust_federated: d("Count of distinct federated principals named across the Allow statements of this trust"),
    trust_services: d("Count of distinct AWS service principals named across the Allow statements of this trust"),
    trust_services_only: d(
      "True when every Allow statement names AWS services and nothing else, no account and no federation",
    ),
    trusting_roles: d("Roles in this account whose trust names this provider, always zero on this finding"),
    use_state: d(
      "idle when a use is recorded, never_since_creation, or none_in_tracking_window past the trackers reach",
    ),
    users_unjudged: d("How many user, report row or key records in this account the run could not judge, cited or not"),
  },
};

export const PROJECTED_FACT_LEGEND: Readonly<Partial<Record<RuleId, RuleLegend>>> = Object.fromEntries(
  [...new Set([...Object.keys(BASE_FACT_LEGEND), ...Object.keys(EXTRA_FACT_LEGEND)])].map((id) => [
    id,
    { ...BASE_FACT_LEGEND[id as RuleId], ...EXTRA_FACT_LEGEND[id as RuleId] },
  ]),
);

export const FACT_LEGEND: typeof PROJECTED_FACT_LEGEND = Object.fromEntries(
  [...new Set([...Object.keys(observedLegend), ...Object.keys(PROJECTED_FACT_LEGEND)])].map((key) => {
    const id = key as RuleId;
    return [id, { ...observedLegend[id], ...PROJECTED_FACT_LEGEND[id] }];
  }),
);
export interface FactSource {
  ref_index: number;
  field_path: string;
}

const at = (ref_index: number, field_path: string): FactSource => ({ ref_index, field_path });

export const FACT_SOURCE: Readonly<Partial<Record<RuleId, Readonly<Record<string, FactSource>>>>> = {
  "V-046": {
    package_ecosystem: at(0, "material.purl.ecosystem"),
    package_reported_by: at(0, "material.reported_by"),
    package_source: at(0, "material.source"),
    platform_class: at(0, "material.identity_class"),
    platform_reported_by: at(0, "material.reported_by"),
    image_registry_class: at(0, "material.registry_class"),
    scanner_status: at(0, "material.status"),
    code_impact: at(0, "material.code_impact"),
  },
  "V-047": {
    package_ecosystem: at(0, "material.purl.ecosystem"),
    package_reported_by: at(0, "material.reported_by"),
    package_source: at(0, "material.source"),
    platform_class: at(0, "material.identity_class"),
    platform_reported_by: at(0, "material.reported_by"),
    image_registry_class: at(0, "material.registry_class"),
    scanner_status: at(0, "material.status"),
    code_impact: at(0, "material.code_impact"),
  },
  "V-048": {
    package_ecosystem: at(0, "material.purl.ecosystem"),
    package_reported_by: at(0, "material.reported_by"),
    package_source: at(0, "material.source"),
    platform_class: at(0, "material.identity_class"),
    platform_reported_by: at(0, "material.reported_by"),
    image_registry_class: at(0, "material.registry_class"),
  },
  "V-049": {
    package_ecosystem: at(0, "material.purl.ecosystem"),
    package_reported_by: at(0, "material.reported_by"),
    package_source: at(0, "material.source"),
    platform_class: at(0, "material.identity_class"),
    platform_reported_by: at(0, "material.reported_by"),
    image_registry_class: at(0, "material.registry_class"),
  },
  "V-050": {
    package_ecosystem: at(0, "material.purl.ecosystem"),
    package_reported_by: at(0, "material.reported_by"),
    package_source: at(0, "material.source"),
    image_registry_class: at(0, "material.registry_class"),
  },
  "V-002": {
    event: at(0, "event_name"),
    in_org: at(0, "principal.in_org"),
    ip_class: at(0, "src.ip_class"),
    mfa: at(0, "principal.mfa"),
    principal_type: at(0, "principal.type"),
    pending_days: at(0, "material.PendingDeletionWindowInDays"),
  },
  "V-003": {
    event_name: at(0, "event_name"),
  },
  "V-008": {
    anchor_tid: at(0, "tid"),
    event: at(0, "event_name"),
    in_org_principal: at(0, "principal.in_org"),
    principal_type: at(0, "principal.type"),
    resource_kind: at(0, "kind"),
  },
  "V-009": {
    event: at(0, "event_name"),
    ip_class: at(0, "src.ip_class"),
    mfa: at(0, "principal.mfa"),
    principal_type: at(0, "principal.type"),
  },
  "V-012": {
    binding_scope: at(0, "material.scope"),
    deployer: at(0, "principal.is_deployer"),
    event_name: at(0, "event_name"),
    principal_type: at(0, "principal.type"),
  },
  "V-013a": {
    hop_limit: at(0, "material.MetadataOptions.HttpPutResponseHopLimit"),
    http_tokens: at(0, "material.MetadataOptions.HttpTokens"),
  },
  "V-014": {
    db_status: at(0, "material.DBInstanceStatus"),
    endpoint_port: at(0, "material.Endpoint.Port"),
    engine: at(0, "material.Engine"),
    publicly_accessible: at(0, "material.PubliclyAccessible"),
  },
  "V-014a": {
    endpoint_private_access: at(0, "material.resourcesVpcConfig.endpointPrivateAccess"),
    endpoint_public_access: at(0, "material.resourcesVpcConfig.endpointPublicAccess"),
  },
  "V-034": {
    auth_type: at(0, "material.AuthType"),
    tooling: at(0, "material.Tooling"),
  },
  "V-015": {
    block_public_acls: at(0, "material.PublicAccessBlockConfiguration.BlockPublicAcls"),
    block_public_policy: at(0, "material.PublicAccessBlockConfiguration.BlockPublicPolicy"),
    bucket_ref: at(0, "eid"),
    ignore_public_acls: at(0, "material.PublicAccessBlockConfiguration.IgnorePublicAcls"),
    policy_status_public: at(0, "material.PolicyStatus.IsPublic"),
    restrict_public_buckets: at(0, "material.PublicAccessBlockConfiguration.RestrictPublicBuckets"),
  },
  "V-015a": {
    block_public_acls: at(0, "material.PublicAccessBlockConfiguration.BlockPublicAcls"),
    block_public_policy: at(0, "material.PublicAccessBlockConfiguration.BlockPublicPolicy"),
    ignore_public_acls: at(0, "material.PublicAccessBlockConfiguration.IgnorePublicAcls"),
    restrict_public_buckets: at(0, "material.PublicAccessBlockConfiguration.RestrictPublicBuckets"),
    bucket_ref: at(0, "eid"),
  },
  "V-017a": {
    principal_type: at(0, "principal.type"),
  },
  "V-020a": {
    principal_h: at(0, "principal.arn_h"),
    principal_type: at(0, "principal.type"),
  },
};

// The retiring verifier (T3, until removes it) reads the legend as it stood before I12: these facts were marked
// read-from-record for it, and a seeded false claim may still land on them.
const T3_READ_FROM_RECORD: Readonly<Partial<Record<RuleId, ReadonlySet<string>>>> = {
  "V-009": new Set([
    "default_service_account",
    "external_id_condition",
    "host_matched",
    "namespace",
    "namespace_reserved",
    "principal_any",
    "principal_kind",
    "source_condition",
    "sub_condition",
    "sub_wildcard",
    "tag_condition",
  ]),
  "V-010": new Set(["boundary", "console", "instance_profile", "mfa", "principal", "trust_oidc", "trust_service"]),
  "V-011a": new Set(["rcp_type_enabled", "scp_type_enabled"]),
  "V-020a": new Set(["by_deployer", "ip_class", "net_h"]),
  "V-019a": new Set(["gd_severity"]),
  "V-017a": new Set(["in_org", "ip_class"]),
  "V-022": new Set([
    "key_1_active",
    "key_2_active",
    "keys_active",
    "mfa_active",
    "password_enabled",
    "self",
    "target_known",
  ]),
  "V-001": new Set(["detector", "name_shaped"]),
  "V-002": new Set([
    "action",
    "activate",
    "api",
    "audit",
    "authenticator",
    "destination_status",
    "destinations",
    "ebs_malware_protection",
    "eks_audit_logs",
    "enable",
    "enabled",
    "failing",
    "finding_ids",
    "is_logging",
    "key_state",
    "lifecycle_observed",
    "lifecycle_rules",
    "log_group",
    "logging",
    "logging_entries",
    "logging_observed",
    "management_events_off",
    "multi_region",
    "multi_region_off",
    "organization_trail",
    "pab_present",
    "pending_window_days",
    "policy_present",
    "read_made",
    "read_write_narrowed",
    "read_write_type",
    "relationship",
    "runtime_monitoring",
    "s3_data_events",
    "status",
    "validation",
    "validation_off",
    "versioning",
  ]),
  "V-003": new Set([
    "attachment_count",
    "boundary_usage_count",
    "by_deployer",
    "caller_deployer_via",
    "principal_type",
    "service_linked",
    "target_kind",
    "trust_services_only",
  ]),
  "V-004": new Set(["principal_type", "revocation"]),
  "V-008": new Set(["deployer", "encrypted", "key_manager", "public", "publicly_accessible"]),
  "V-013a": new Set(["enclave_host", "hop_limit_gt_1", "imdsv1"]),
  "V-014a": new Set(["any_ipv4", "any_ipv6", "public_access_cidrs_any"]),
  "V-014b": new Set(["internet_facing", "public_address", "source_ranges", "tls"]),
  "V-015a": new Set(["ownership", "policy_public"]),
  "V-012": new Set([
    "all_serviceaccounts",
    "anonymous",
    "authenticated",
    "authentication_mode",
    "binds_self",
    "bootstrap_admin",
    "eks_named",
    "entry_kind",
    "entry_type",
    "legacy_tokens_total",
    "masters",
    "namespace_serviceaccounts",
    "parse_ok",
    "role_self_reader",
    "self_binding",
    "self_reader",
    "stale_tokens_total",
    "system_named",
  ]),
  "V-041": new Set([
    "attached",
    "certs_active",
    "identity",
    "key_status",
    "key_use_state",
    "mfa_active",
    "password_enabled",
    "password_use_state",
    "provider_kind",
    "quarantine_delete_after",
    "quarantine_scheduled",
    "quarantined",
    "role_class",
    "trust_services_only",
  ]),
};
function t3Meaning(rule: RuleId, key: string, m: FactMeaning): FactMeaning {
  return m.derived && T3_READ_FROM_RECORD[rule]?.has(key) === true ? { ...m, derived: false } : m;
}
function meaningOf(rule: string, key: string): FactMeaning | undefined {
  const table = FACT_LEGEND[rule as RuleId];
  if (rule === "V-002" && ABSENT_REGION_FACT.test(key)) return table?.absent_region_1;
  if ((rule === "V-005" || rule === "V-018") && /^region_[1-9]\d*$/.test(key)) return FACT_LEGEND["V-005"]?.region_1;
  if (rule === "V-025" && /^absent_[a-z]{2}_([a-z]+_)+[0-9]+$/.test(key))
    return d("A planned Region had no collector receipt");
  return table?.[key];
}

export function legendFor(rule: string, keys: Iterable<string>): RuleLegend | undefined {
  const table = FACT_LEGEND[rule as RuleId];
  if (table === undefined) return undefined;
  const out: Record<string, FactMeaning> = {};
  for (const k of keys) {
    const m = meaningOf(rule, k);
    if (m !== undefined) out[k] = t3Meaning(rule as RuleId, k, m);
  }
  return Object.keys(out).length === 0 ? undefined : out;
}
export function isDerivedFact(rule: string | undefined, key: string): boolean {
  const m = rule === undefined ? undefined : meaningOf(rule, key);
  return m !== undefined && t3Meaning(rule as RuleId, key, m).derived;
}

export const LEGEND_TEXTS: ReadonlySet<string> = new Set(
  Object.values(FACT_LEGEND).flatMap((table) => Object.values(table ?? {}).map((m) => m.means)),
);
