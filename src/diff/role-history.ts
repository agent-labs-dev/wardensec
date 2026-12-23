import type { EvidenceCitation, Finding, IsoDateTime } from "../model/index.js";

const NEW_ROLE = "IAM role created";
const EARLIER_NEW_ROLE = "IAM role created by a non-deployer principal";
const DELETED_ROLE = "A role with observed privilege evidence was deleted";
const SERVICE_ROLE = "IAM role created with service-only trust";
const ATTACHED = "administrator_policy_attached";
const PRIVILEGED = new Set(["admin", "privesc", "funds"]);

/** The creation event and immutable role ID identify the observation across scan boards. */
export function hasRoleHistory(f: Finding): boolean {
  return (
    f.rule_id === "V-003" &&
    f.facts.code === "NEW_ROLE_BY_NON_DEPLOYER" &&
    f.facts.role_initial_identity_policy === "none_at_creation" &&
    typeof f.facts.target_h === "string" &&
    f.evidence[0]?.fields.includes("request.role.roleId_h") === true
  );
}

function sameRole(f: Finding, before: Finding): boolean {
  return (
    hasRoleHistory(f) &&
    hasRoleHistory(before) &&
    f.fingerprint === before.fingerprint &&
    f.account === before.account &&
    f.facts.target_h === before.facts.target_h &&
    f.evidence[0]?.ref === before.evidence[0]?.ref
  );
}

function hasHistoricalCalls(f: Finding): boolean {
  return (
    f.facts.role_grant === ATTACHED ||
    f.facts.role_use === "observed" ||
    f.facts.role_policy_changes_observed === true ||
    f.facts.role_trust_change_observed === true ||
    typeof f.facts.role_delete_at === "string"
  );
}

/** Lifecycle may reuse an identical event citation from the verified earlier board for the same creation. */
export function historicalRoleCitation(f: Finding, before: Finding, c: EvidenceCitation): boolean {
  return (
    c.ref.startsWith("t/") &&
    sameRole(f, before) &&
    hasHistoricalCalls(before) &&
    before.evidence.some(
      (p) =>
        p.ref === c.ref &&
        p.ahash_at_eval === c.ahash_at_eval &&
        p.fields.length === c.fields.length &&
        p.fields.every((field, i) => field === c.fields[i]),
    )
  );
}

function priorIamGrant(f: Finding): string | undefined {
  // Previous-format contextual rows used role_grant as the snapshot tier until an attachment was witnessed.
  return [f.facts.role_current_grant, f.facts.role_grant, f.facts.role_prior_iam_grant].find(
    (tier): tier is string => typeof tier === "string" && PRIVILEGED.has(tier),
  );
}

/** Keep positive observations; live presence, policies and trust come exclusively from the new read. */
export function retainRoleHistory(f: Finding, before: Finding): Finding {
  if (!sameRole(f, before)) return f;
  const facts = { ...f.facts };
  const priorTier = priorIamGrant(before);
  if (before.facts.role_prior_iam_trust_other === true || before.facts.role_current_trust === "other")
    facts.role_prior_iam_trust_other = true;
  if (priorTier !== undefined && facts.role_current_grant !== priorTier) facts.role_prior_iam_grant = priorTier;
  if (before.facts.role_grant === ATTACHED) facts.role_grant = ATTACHED;
  if (before.facts.role_use === "observed") facts.role_use = "observed";
  if (before.facts.role_use_after_admin_attach === true) facts.role_use_after_admin_attach = true;
  if (before.facts.role_policy_changes_observed === true) facts.role_policy_changes_observed = true;
  if (before.facts.role_trust_change_observed === true) {
    facts.role_trust_change_observed = true;
    delete facts.role_related_trust_change_unverified;
  }
  if (typeof before.facts.role_delete_at === "string") {
    facts.role_delete_at = before.facts.role_delete_at;
    facts.role_deleted_by_creator_credential = before.facts.role_deleted_by_creator_credential ?? false;
    delete facts.role_related_delete_unverified;
    if (facts.role_current !== "absent") facts.role_current = "deletion_observed";
    delete facts.role_current_grant;
    delete facts.role_current_trust;
    delete facts.role_current_identity_policies_empty;
  }
  const last = before.facts.last_call_at;
  if (typeof last === "string" && (typeof facts.last_call_at !== "string" || last > facts.last_call_at)) {
    facts.last_call_at = last;
    if (before.facts.before_install !== true) delete facts.before_install;
  }

  const risky =
    facts.role_grant === ATTACHED ||
    priorTier !== undefined ||
    (typeof facts.role_current_grant === "string" && PRIVILEGED.has(facts.role_current_grant));
  const keepsSeverity =
    f.severity.floor === "info" &&
    before.severity.floor !== "info" &&
    (risky || facts.role_trust_change_observed === true || facts.role_prior_iam_trust_other === true);
  if (keepsSeverity) delete facts.condition;
  const title =
    risky && typeof facts.role_delete_at === "string"
      ? DELETED_ROLE
      : keepsSeverity
        ? NEW_ROLE
        : facts.role_use === "observed" && f.title !== NEW_ROLE && f.title !== EARLIER_NEW_ROLE
          ? SERVICE_ROLE
          : f.title;

  const refs = new Set(f.evidence.map((c) => c.ref));
  const evidence = [
    ...f.evidence,
    ...(hasHistoricalCalls(before) ? before.evidence.filter((c) => c.ref.startsWith("t/") && !refs.has(c.ref)) : []),
  ];
  return {
    ...f,
    title,
    facts,
    evidence,
    ...(keepsSeverity ? { severity: before.severity, attack: before.attack } : {}),
  };
}

/** If the creation itself drops out of the read, keep its known calls for the ordinary log window. */
export function holdRoleHistory(f: Finding, from: IsoDateTime | undefined): Finding | undefined {
  if (
    !hasRoleHistory(f) ||
    (!hasHistoricalCalls(f) &&
      priorIamGrant(f) === undefined &&
      f.facts.role_current_trust !== "other" &&
      f.facts.role_prior_iam_trust_other !== true)
  )
    return undefined;
  if (from === undefined || typeof f.facts.last_call_at !== "string" || f.facts.last_call_at < from) return undefined;
  const facts = { ...f.facts };
  facts.role_current = typeof facts.role_delete_at === "string" ? "deletion_observed" : "unknown";
  delete facts.role_current_grant;
  if (facts.role_current_trust === "other") facts.role_prior_iam_trust_other = true;
  delete facts.role_current_trust;
  delete facts.role_current_identity_policies_empty;
  facts.role_iam_change_history = "incomplete";
  facts.record_joined = false;
  if (facts.role_use === "iam_no_last_use") facts.role_use = "unobserved";
  const tier = priorIamGrant(f);
  if (tier !== undefined) {
    facts.role_prior_iam_grant = tier;
    if (facts.role_grant !== ATTACHED) facts.role_grant = "unobserved";
  }
  return { ...f, facts };
}

/** Late positive evidence can make an old creation actionable without a material IAM snapshot diff. */
export function roleHistoryChange(f: Finding, before: Finding) {
  if (!hasRoleHistory(f) || f.facts.condition === true || f.facts.before_install === true) return undefined;
  if (f.facts.role_use_after_admin_attach === true && before.facts.role_use_after_admin_attach !== true)
    return { path: "facts.role_use_after_admin_attach", from: false, to: true };
  if (f.facts.role_grant === ATTACHED && before.facts.role_grant !== ATTACHED)
    return { path: "facts.role_grant", from: before.facts.role_grant ?? "unobserved", to: ATTACHED };
  if (f.severity.floor !== "info" && before.severity.floor === "info")
    return { path: "severity.floor", from: before.severity.floor, to: f.severity.floor };
  return undefined;
}
