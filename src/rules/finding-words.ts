import type { Facts } from "../model/finding.js";

const STATIC_DISALLOWED = /[^A-Za-z0-9 ,.;:()/%=+×→'-]/g;
// A rule-authored fragment reduced to the StaticText charset: no markup, no id-shaped digit run.
export function staticText(raw: string): string | null {
  const cleaned = raw
    .replace(STATIC_DISALLOWED, " ")
    .replace(/[0-9]{12,}/g, "n")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 160)
    .trim();
  return cleaned.length === 0 ? null : cleaned;
}

export function nodePortEvidence(rule: string, facts: Readonly<Facts>): string[] {
  const out: string[] = [];
  const { node_port: port, node_port_protocol: protocol, matching_public_nodes: nodes } = facts;
  if (
    rule === "V-014b" &&
    typeof port === "number" &&
    typeof nodes === "number" &&
    (protocol === "TCP" || protocol === "UDP")
  ) {
    out.push(
      nodes === 0
        ? `${protocol} port ${port} matches the cited IPv4 ingress rule.`
        : `${protocol} port ${port} matches IPv4 ingress rules on ${nodes} public ${nodes === 1 ? "node" : "nodes"}.`,
    );
    const reasons: Readonly<Record<string, string>> = {
      InternetGatewayAndNetworkAclAllow: "The internet gateway route and ordered network ACL allow the scoped path.",
      NoDirectInternetGatewayRoute: "The effective subnet route has no direct internet gateway path.",
      NetworkAclDeniesNodePort: "The ordered network ACL denies the NodePort.",
      NetworkAclDeniesReturnPorts: "The ordered network ACL denies the assessed client return ports.",
      SubnetNetworkInventoryNotRead:
        "Effective route and network ACL inventory is unavailable for the interface subnet.",
      NetworkAclInboundScopeUnknown: "The ordered network ACL has incomplete or mixed inbound permissions.",
      NetworkAclReturnScopeUnknown: "The ordered network ACL has incomplete or mixed return permissions.",
      GatewayIngressRoutingUnsupported: "An internet gateway route table can redirect inbound traffic.",
      VpcBlockPublicAccessOrExclusionsUnknown: "VPC Block Public Access or its exclusions prevent a direct decision.",
      MatchingLoadBalancerPathNotRead: "No exact load balancer listener and healthy instance target could be joined.",
    };
    const tell = (reason: unknown): void => {
      if (typeof reason !== "string" || reason === "Read") return;
      const text = reasons[reason] ?? staticText(reason.replaceAll("_", " ").replace(/([a-z])([A-Z])/g, "$1 $2"));
      if (text !== null) out.push(text);
    };
    tell(facts.node_port_reason);
    tell(facts.node_port_lb_read);
    const unknown = facts.node_port_unknown_interfaces;
    if (facts.node_port_path === "direct" && typeof unknown === "number" && unknown > 0)
      out.push(`Other assessed interfaces with an unknown path: ${unknown}.`);
    tell(facts.node_port_other_unknown_reason);
    if (typeof facts.node_port_preserves_client_ip === "boolean")
      out.push(
        facts.node_port_preserves_client_ip
          ? "The matched load balancer target group preserves the client IP."
          : "The matched load balancer target group has client IP preservation off.",
      );
  }
  return out;
}

export function findingContextWords(rule: string, facts: Readonly<Facts>): string[] {
  const out = nodePortEvidence(rule, facts);
  if (rule === "V-002" && facts.check === "gd_feature_off") {
    const plans = [
      ...(facts.s3_data_events === false ? ["S3 data events"] : []),
      ...(facts.runtime_monitoring === false ? ["Runtime Monitoring"] : []),
      ...(facts.ebs_malware_protection === false ? ["EBS Malware Protection"] : []),
      ...(facts.eks_audit_logs === false ? ["EKS audit logs"] : []),
    ];
    if (plans.length > 0) out.push(`Disabled plans: ${plans.join(", ")}.`);
  }
  if (rule === "V-003" && facts.role_initial_identity_policy === "none_at_creation") {
    const words = ["Creation attached no identity policy."];
    if (facts.role_current_trust === "service_only") words.push("Current IAM trust names only AWS services.");
    else if (facts.role_current_trust === "other") words.push("Current IAM trust differs from service-only trust.");
    else if (facts.role_prior_iam_trust_other === true)
      words.push("An earlier IAM inventory showed trust other than service-only trust.");
    if (facts.role_iam_change_history === "incomplete")
      words.push("The IAM event read could not establish the role's full change history.");
    if (facts.role_trust_change_observed === true) words.push("A trust policy update was observed for this role.");
    else if (facts.role_related_trust_change_unverified === true)
      words.push(
        "A trust policy update named this role, but incomplete history could not bind it to the original role ID.",
      );
    if (facts.role_current_identity_policies_empty === true)
      words.push("Current IAM inventory lists no identity policies on this role.");
    if (facts.role_grant === "administrator_policy_attached")
      words.push("An AdministratorAccess policy attachment was observed.");
    if (facts.role_grant === "related_attachment_unverified")
      words.push(
        "An administrator attachment named this role, but incomplete history could not bind it to the original role ID.",
      );
    else if (facts.role_grant === "unobserved") words.push("Later grants could not be established from the evidence.");
    const currentGrant = facts.role_current_grant ?? (facts.role_current === "present" ? facts.role_grant : undefined);
    if (currentGrant === "admin") words.push("Current IAM policy evidence shows an administrator-level grant.");
    else if (currentGrant === "privesc") words.push("Current IAM policy evidence shows a privilege-escalation grant.");
    else if (currentGrant === "funds") words.push("Current IAM policy evidence shows a grant to billable resources.");
    if (facts.role_prior_iam_grant !== undefined)
      words.push("An earlier IAM inventory showed a high-privilege grant on this role.");
    if (facts.role_policy_changes_observed === true && facts.role_grant === "unobserved")
      words.push("Role policy, trust or boundary changes were observed.");
    if (facts.role_use_after_admin_attach === true)
      words.push(
        "A successful call from this role was observed after the attachment.",
        "The call does not establish which permission authorized it.",
      );
    else if (facts.role_use === "observed") words.push("Use of this role identity was observed.");
    else if (facts.role_use === "iam_no_last_use") words.push("IAM returned no last-use timestamp.");
    else words.push("Use of this role remains unobserved.");
    if (facts.role_current === "absent") words.push("The original role ID is absent from the current IAM inventory.");
    else if (facts.role_current === "deletion_observed")
      words.push("Deletion succeeded. Current presence could not be verified.");
    else if (facts.role_current === "present") words.push("The original role ID is present in IAM.");
    else words.push("Current presence could not be verified.");
    if (
      facts.role_current === "absent" ||
      facts.role_current === "deletion_observed" ||
      facts.role_current === "unknown"
    )
      words.push("The historical evidence does not establish current access.");
    if (typeof facts.role_delete_at === "string") {
      const actor = facts.role_deleted_by_creator_credential === true ? " using the creating credentials" : "";
      const deletion = staticText(`DeleteRole succeeded${actor} at ${facts.role_delete_at}.`);
      if (deletion !== null) words.push(deletion);
    }
    if (facts.role_related_delete_unverified === true)
      words.push("A deletion named this role, but incomplete history could not bind it to the original role ID.");
    out.push(...words);
  }
  if (rule === "V-018") {
    const { sessions, sessions_shown: shown, sync_context: sync } = facts;
    if (typeof sessions === "number" && typeof shown === "number") {
      out.push(`${sessions} ${sessions === 1 ? "session" : "sessions"} under one role. ${shown} shown in detail.`);
    }
    if (sync === "unknown") out.push("Routine sync context could not be established.");
    if (sync === "differs") out.push("The reads differ from the measured workload sync pattern.");
  }
  if (rule === "V-032") {
    const context = facts.deployer_context;
    const words =
      context === "matched"
        ? "The observed role matched the signed deployer list."
        : context === "unmatched"
          ? "The observed role did not match the signed deployer list."
          : context === "partial"
            ? "Deployment context varied or could only be checked for some calls."
            : "Deployment context could not be verified.";
    out.push(words);
  }
  return out;
}
