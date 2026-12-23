import type { RuleId } from "../model/index.js";
import type { FactMeaning, RuleLegend } from "./legend.js";

const d = (means: string): FactMeaning => ({ means, derived: true });

const CALL_TIME: RuleLegend = {
  last_call_at: d("When the latest call, audit row or GuardDuty activity it groups was made, over all of them"),
  before_install: d(
    "True when every call it groups was made before the install's watch start: shown at INFO, never judged",
  ),
};

// Legend entries kept beside legend.ts so legend.ts stays below its line ceiling; merged into FACT_LEGEND.
export const EXTRA_FACT_LEGEND: Readonly<Partial<Record<RuleId, RuleLegend>>> = {
  "V-052": {
    ...CALL_TIME,
    check: d("Which rule check fired"),
    principal_h: d("Keyed identity of the caller this finding is filed against"),
    events: d("Recorded calls from this caller that carried an anchored marker"),
    rising_intent_ids: d("Three distinct identifiers rose within five minutes for the same principal"),
  },
  "V-100": {
    secrets: d("Number of observed secrets that have gone without rotation or changes for at least a year"),
    oldest_days: d("Whole days since the oldest observed secret in this finding was last rotated or changed"),
    complete: d("True when Warden read all planned Secrets Manager inventory for this account"),
  },
  "V-051": {
    lowered_by: d("The grade fell because the group has no users or regional storage has no reference to the key"),
    check: d("Which baseline check produced this finding, such as sg_admin_world or kms_rotation_off"),
    nodegroup_join: d(
      "How the instance met the node groups read: matched, ambiguous, group_unmatched (launched by a group none claims) or none",
    ),
    port_class: d("The widest class of port the open rules admit: all, database, admin, control_plane or other"),
    ipv4: d("True when an open rule admits every IPv4 address"),
    ipv6: d("True when an open rule admits every IPv6 address"),
    instances: d("Instances the run read that use the group, or that run in the region of the setting"),
    instances_at_least: d("Minimum number of instances observed in the incomplete inventory"),
    databases_at_least: d("Minimum number of database instances observed using the group"),
    public_users_at_least: d("Minimum number of publicly accessible users observed using the group"),
    databases: d("Database instances the run read that use the group"),
    public_users: d("Of those, instances with a public address and databases that are publicly accessible"),
    inbound_rules: d("Inbound rules on the default group"),
    outbound_rules: d("Outbound rules on the default group"),
    public_by_design: d(
      "True when Settings › Resources public on purpose lists the instance, or for a group every public user of it",
    ),
    age_days: d("Whole days since the access key was created"),
    in_use: d("True when a database or a volume the run read is encrypted with the key"),
    regional_storage_references: d(
      "Zero when complete regional volume and database reads found no reference to the key. Other uses remain unknown",
    ),
    interfaces: d("Zero when a complete regional inventory found no network interface using this security group"),
    window_days: d("The waiting period of the scheduled deletion in days, or minus one when the record has none"),
    publicly_accessible: d("True when the database instance is publicly accessible"),
    all_supported: d("True when the recorder is set to record every supported resource type"),
    exclusions: d("Resource types the recorder is set to exclude"),
    exclusions_other: d("Of those, the types other than the four global IAM types"),
    iam_recorded_elsewhere: d("True when the recorder excludes the global IAM types and another recorder records them"),
    attached: d("True when the volume is attached to an instance"),
  },
  "V-021": {
    code: d("Which allowlist check fired: OWN_EGRESS_TRUSTED or PINNED_THIRD_PARTY"),
    allowlist: d("Where the allowlist sits: security_group, load_balancer or ingress"),
    own_egress_ranges: d("How many of its single-address ranges are the estate's own egress addresses"),
    ranges: d("How many source ranges the allowlist holds"),
    pinned_hosts: d("How many single public addresses it pins that are neither the estate's egress nor declared"),
    lowered_by: d("The context that lowered the grade: declared_egress, every source range inside the declared egress"),
  },
  "V-041": {
    lowered_by: d("The grade fell because the identity is listed as idle by design or tagged as non-production"),
  },
  "V-009": {
    principals_added: d("How many principals the trust update added, from this run's diff of the role's trust"),
    principals_removed: d("How many principals the trust update removed, from this run's diff of the role's trust"),
  },
  "V-010": {
    lowered_by: d("The context that lowered the grade: deploy_service_trust, only a deployment service may assume it"),
    account_root_trust: d(
      "Whether the roles trust lets its own account root assume it: unconditioned, conditioned or none",
    ),
    key_posture: d("Conditional IAM key and MFA assessment over the observed policy layers"),
    grant_observed: d("Whether a collected identity or group policy grants administrative scope"),
    keys_with_recorded_use: d("Keys with use recorded by the last-used API"),
    keys_without_recorded_use: d("Keys with no use recorded by the last-used API"),
    access_key_1_last_used_state: d("Usage recorded in the credential report for its first key slot"),
    access_key_2_last_used_state: d("Usage recorded in the credential report for its second key slot"),
    observed_active_keys: d("Active access key records observed for the assessed IAM user"),
    observed_inactive_keys: d("Inactive access key records observed for the assessed IAM user"),
    mfa_enrolled: d("Whether the current credential report records an enrolled MFA device"),
    mfa_absent: d("Self-managed MFA policy result with the MFA condition key absent"),
    mfa_false: d("Self-managed MFA policy result in the counterfactual explicit-false context"),
    mfa_true: d("Self-managed MFA policy result in the explicit-true context"),
    mfa_admin_read: d("Result for an administrative IAM read in the MFA-authenticated context"),
    mfa_iam_wide: d("Whether the layers establish an IAM-wide grant in the MFA-authenticated context"),
    posture_gap: d("The missing evidence holding the administrative key conclusion"),
    posture_versions_unread: d("Whether the IAM policy version listing failed"),
    posture_identity_unread: d("Whether IAM identity collection or reconciliation was incomplete"),
    posture_boundary_unread: d("True when the permissions boundary could not be fully assessed"),
    posture_scp_unread: d("True when applicable service control policies could not be fully assessed"),
    posture_layer: d("The layer restricting the assessed combination"),
    posture_explicit_deny: d("True when an explicit deny statement restricted the assessed combination"),
  },
  "V-013a": {
    regions_weak_with_instances_at_least: d(
      "Minimum number of regions with weak defaults where an instance was observed",
    ),
    nodegroup_join: d(
      "How the instance met the node groups read: matched, ambiguous, group_unmatched (launched by a group none claims) or none",
    ),
  },
  "V-029": {
    ...CALL_TIME,
    code: d("Which V-029 check fired, such as ANONYMOUS_ALLOWED or SELF_NAMESPACE_WRITE_BY_NON_DEPLOYER"),
    cluster_key: d("Cluster name for the grouped EKS audit rows, empty when absent"),
    key: d("Grouping key for the cluster audit finding"),
    requests: d("Total EKS audit requests summed across the grouped rows"),
    rows: d("Number of EKS audit rows grouped into this finding"),
    rows_cited: d("Number of distinct EKS audit rows cited on this finding, up to the citation cap"),
    verb: d("Kubernetes API verb of the grouped audit request"),
    resource: d("Kubernetes resource type targeted by the grouped audit request"),
    identity: d("Caller identity class recorded on the audit row, such as service_account, iam_mapped or node"),
    deployer: d("True when the writer matched a configured admission manager or deployer identity"),
    install_own: d("True when the write matched Warden's own declared namespace work; shown at INFO, opens no case"),
    own_works: d("Set to unproven when the run held no proof of Warden's own namespace work"),
    target_is_wardensec: d("True when the impersonated user belonged to the Warden install"),
    kube_system: d("True when the grouped request targeted the kube-system namespace"),
    subresource: d("Kubernetes subresource targeted by the request, such as exec or attach"),
    self_namespace: d("True when the grouped request targeted Warden's own namespace"),
    cluster_wide: d("True when the secret list or watch had no namespace scope"),
    controller_agent: d("True when a grouped legacy-token row carried the controller-manager user agent"),
    namespaces_deleted: d("Count of namespace deletion requests within the grouped delete burst"),
    reason: d("Why the node identity claim failed verification, such as address_not_a_node or not_the_named_node"),
  },
  "V-043": {
    on_pace: d("True when the principal keeps a listing pace Warden watched; a burst on that pace is not told again"),
    watched_sittings: d(
      "How many listing sittings at least 45 minutes apart Warden watched, counted across its checks",
    ),
  },
};
