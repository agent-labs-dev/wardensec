/** The gate's refusal codes, plus GATE_REQUEST_INVALID for a request outside the union, GATE_OP_UNAVAILABLE for an
 * operation whose slice has not landed, and GATE_CHANGE_SET_FAILED for a change set CloudFormation would not create in
 * time, and ROLLBACK_BELOW_FLOOR and ROLLBACK_SCHEMA, and GATE_UPGRADE_SCHEMA.
 */
export const GATE_CODES = [
  "GATE_REQUEST_INVALID",
  "GATE_OP_UNAVAILABLE",
  "GATE_DECOMMISSION_IN_FORCE",
  "GATE_RELEASE_UNSIGNED",
  "RELEASE_IMAGE_MISSING",
  // The root chain a release was stocked with does not verify from the root built into the gate (a root not signed by
  // two root keys of the one before it from distinct custodies, a skipped serial, a root its own keys did not sign).
  "GATE_ROOT_CHAIN",
  "GATE_RELEASE_REVOKED",
  "GATE_RELEASE_CANDIDATE",
  "GATE_INDEX_ROLLBACK",
  "GATE_INDEX_EXPIRED",
  "GATE_INDEX_UNWITNESSED",
  "GATE_INDEX_FORKED",
  "GATE_TOO_OLD",
  "GATE_TEMPLATE_FOREIGN",
  "GATE_TEMPLATE_SHAPE",
  "GATE_PARAM_UNCLASSED",
  "GATE_PARAM_NEW",
  "GATE_PARAM_NOT_READ",
  "GATE_PAGER_RECIPIENT_REQUIRED",
  "GATE_SNS_SUBSCRIPTION_DECLINED",
  "GATE_PARAM_REAPPROVAL_INVALID",
  "GATE_PARAM_UNSIGNED",
  "GATE_PARAM_UNSUPPORTED",
  "GATE_PARAM_TRANSITION",
  "GATE_PARAM_PREREQUISITE",
  "GATE_CHANGE_UNDECLARED",
  "GATE_CHANGE_SET_FAILED",
  "GATE_EXECUTE_PENDING",
  "GATE_ALREADY_CURRENT",
  "GATE_ATTEMPT_UNKNOWN",
  "GATE_ATTEMPT_UNRECORDED",
  "GATE_MANIFEST_DISAGREES",
  "GATE_NEEDS_ADOPTION",
  "GATE_ADOPTION_UNSIGNED",
  "GATE_NEEDS_DEFEND",
  // a Defend stack, with Defend off because the install holds no Defend licence. Defend ships in every release; it
  // turns on only with a Defend licence, and none is issued yet.
  "GATE_NEEDS_DEFEND_LICENSE",
  "GATE_PLAN_STALE",
  "GATE_FOLD_DEGRADED",
  "GATE_CODE_MISMATCH",
  "GATE_KUBE_UNDECLARED",
  "GATE_KUBE_REFUSED",
  "GATE_KUBE_PLAN_FOREIGN",
  "GATE_KUBE_DRIFT",
  // An object the render would write is applied by another field manager (a GitOps controller, Helm, a client-side
  // apply). One delivery per install: the gate never shares an object.
  "GATE_KUBE_FOREIGN_MANAGER",
  // A kind of the render the cluster does not serve, which a cluster prerequisite serves (install/kube/prerequisites.ts):
  // the External Secrets Operator or the AWS Load Balancer Controller is not installed. Said in its fixed sentence.
  "GATE_KUBE_PREREQUISITE",
  // After an apply, a cluster controller did not act on Warden's own objects (install/kube/controllers.ts): the
  // External Secrets controller left no status or marked one not Ready, or no load balancer controller reconciled the
  // binding; or the API server refused an object because it could not call the load balancer controller's webhook.
  "GATE_KUBE_ESO_NOT_RECONCILING",
  "GATE_KUBE_ESO_NOT_READY",
  "GATE_KUBE_LBC_NOT_RECONCILING",
  "GATE_KUBE_LBC_WEBHOOK_UNREACHABLE",
  // a narrow asked while the console Deployment's rollout is still going (pending: ask again) or has stopped with
  // Progressing=False (stalled); the images policy keeps both releases until it settles.
  "GATE_KUBE_ROLLOUT_PENDING",
  "GATE_KUBE_ROLLOUT_STALLED",
  // The adoption watch's running-workload outcomes, and refusal of an unsupported release image format.
  "GATE_ADOPT_ROLLED_BACK",
  "GATE_ADOPT_UNHEALTHY",
  "GATE_ADOPT_HEALTH_UNPROVEN",
  "GATE_ADOPT_DIGEST_EVIDENCE_MISSING",
  "GATE_OBJECT_ENCRYPTED",
  // A rollback below the binding floor or the index minimum, or across a schema (3.17; section 7).
  "ROLLBACK_BELOW_FLOOR",
  "ROLLBACK_SCHEMA",
  // The bell: a ring behind a held lease (info), and a live value that is neither the effective state nor what the last
  // reconcile wrote (reported, then overwritten).
  "GATE_BELL_QUEUED",
  "GATE_DRIFT",
  // A genesis seal whose live value is not the signed one: reported, and never planned back.
  "GATE_SEAL_DRIFT",
  // An upgrade whose target cannot read a store the running release writes.
  "GATE_UPGRADE_SCHEMA",
  // The door: the address stored for an invite or reader does not hash to the record's email_hmac under the people key,
  // or a pre-genesis address is not the one the owner's door was made for. No user.
  "GATE_DOOR_ADDRESS_MISMATCH",
  // the sign-in pool refused to make a door: its address signs in already, its mail failed, or another refusal.
  "GATE_DOOR_ADDRESS_TAKEN",
  "GATE_DOOR_USERNAME_TAKEN",
  "GATE_DOOR_IDENTITY_CONFLICT",
  "GATE_DOOR_RESEND_FAILED",
  "GATE_DOOR_MAIL_FAILED",
  "GATE_DOOR_CREATE_REFUSED",
  // an applied `secret.stage` of the push step's secrets whose stored opening is missing or does not hash to its
  // fingerprint (the value reaches nobody), or whose proved value the gate could not write to the push step's secret.
  "GATE_STAGE_UNPROVED",
  "GATE_STAGE_UNWRITTEN",
  "GATE_STAGE_SUPERSEDED",
  // a pre-genesis plan or apply outside the gate's bootstrap window (GateBootstrap no, or 72 hours after A02).
  "GATE_BOOTSTRAP_CLOSED",
  // a record that derives wardensec-org parameters, in an account that holds no org stack: in an organisation that
  // stack is the administrator's, in the management account, and they re-apply it themselves.
  "GATE_ORG_ADMIN_ACT",
  // a signed wardensec-base value the live base does not hold: that stack is the AWS administrator's, no gate role
  // changes it, and the record stays unapplied until the administrator's own update sets it.
  "GATE_BASE_ADMIN_ACT",
  // The deploy window (src/install/deploy-window.ts): ten leases already live on role/Wardensec-Deploy, or thirty
  // window tags on it; the operation was not started. Next: run it again once the others finish (the bell closes what
  // they leave within 15 minutes).
  "GATE_DEPLOY_WINDOW_BUSY",
  // The window's policies did not read back attached after three settles, or CloudFormation refused the change set for
  // access twice within the window's first minute; the operation was not started. Next: run it again.
  "GATE_DEPLOY_NOT_SETTLED",
  // IAM refused or failed one of the window's own calls on role/Wardensec-Deploy; the operation was not started.
  // Next: warden footprint, which names who may change the role and its window grant.
  "GATE_DEPLOY_WINDOW_REFUSED",
  // A continued UPDATE_ROLLBACK_FAILED that did not complete, or a failed first create still rolling back: plan again
  // once it settles. NEEDS_DELETE: a failed delete left the stack; the detail names its delete.
  "GATE_STACK_STUCK",
  // the stack is mid-operation (CREATE_IN_PROGRESS and the like, a gate's own create among them): no change set is
  // made on it, and the detail names its status. Next: wait, it settles by itself; then plan again.
  "GATE_STACK_IN_PROGRESS",
  "GATE_STACK_NEEDS_DELETE",
  "GATE_STACK_FAILED_CREATE",
  // The recovery of a failed first create stopped at one of its own calls (a delete of a kept resource, the delete of the
  // emptied stack, or the wait for that delete); the detail names the call, the resource and the AWS error, and what was
  // removed before it. No change set was created. Next: plan again; the next plan proves what is left and removes it.
  "GATE_RECOVERY_FAILED",
  // The A17 readback: one is already recorded; no first signature to read back; the request names another
  // install, genesis or answer; or the hub update that records it was denied, the detail naming the policy.
  "GATE_READBACK_EXISTS",
  "GATE_READBACK_NO_GENESIS",
  "GATE_READBACK_MISMATCH",
  "GATE_READBACK_DENIED",
] as const;
export type GateCode = (typeof GATE_CODES)[number];

export const SUBSCRIPTION_DECLINED_WORDS =
  "Amazon SNS declined the subscription request. Check the topic permissions and sign a fresh plan to retry.";

/** These codes can describe an incomplete operation or an unavailable observation, rather than a decision. */
export function writerPending(code: GateCode): boolean {
  return (
    code === "GATE_DEPLOY_WINDOW_BUSY" ||
    code === "GATE_DEPLOY_NOT_SETTLED" ||
    code === "GATE_DEPLOY_WINDOW_REFUSED" ||
    code === "GATE_STACK_IN_PROGRESS" ||
    code === "GATE_STACK_STUCK" ||
    code === "GATE_FOLD_DEGRADED" ||
    code === "GATE_EXECUTE_PENDING" ||
    code === "GATE_ATTEMPT_UNKNOWN" ||
    code === "GATE_ATTEMPT_UNRECORDED" ||
    code === "GATE_KUBE_ROLLOUT_PENDING" ||
    code === "GATE_KUBE_DRIFT" ||
    code === "GATE_ADOPT_HEALTH_UNPROVEN" ||
    code === "GATE_KUBE_ESO_NOT_RECONCILING" ||
    code === "GATE_KUBE_ESO_NOT_READY" ||
    code === "GATE_KUBE_LBC_NOT_RECONCILING" ||
    code === "GATE_KUBE_LBC_WEBHOOK_UNREACHABLE"
  );
}
