import { z } from "zod";
import { isNamespaceInventory, type NamespaceInventory } from "../footprint/uninstall-namespace.js";
import {
  FREEZE_WRITERS,
  RETIRE_AWS_FAILURE,
  RETIRE_BATCH_PAUSED,
  RETIRE_CODES,
  RETIRE_STACK_ORDER,
  VERIFY_CLUSTER,
} from "../gate/retire/index.js";
import { MAX_LIVE_LEASES, MAX_WINDOW_TAGS, SERIAL_DEPLOY_ROLE_NAME, type WindowCode } from "./deploy-window.js";
import { isEcsRemovalDetail } from "./ecs-removal-cause.js";
import { RETRY_PENDING, RETRY_UNREAD } from "./ecs-retry-fence.js";
import { kubeIdentity } from "./kube/identity.js";
import { WINDOW_STATUS } from "./left-window-words.js";
import { REMOVAL_STACK_MISMATCH } from "./removal-stack-binding.js";
import { StackResourceId } from "./stack-resource-id.js";

export type RetireAnswer =
  | {
      ok: true;
      done: readonly string[];
      observations?: string[];
      namespace?: NamespaceInventory;
    }
  | { ok: false; code: string; detail?: string; done?: readonly string[]; retryAt?: number };

const DONE_ITEM = /^[A-Za-z]{1,64} [a-z0-9][-a-z0-9.]{0,252}$|^[A-Za-z]{1,64} x[0-9]{1,5}$/;
const readDoneItems = (raw: unknown): readonly string[] =>
  Array.isArray(raw) && raw.length <= 64 && raw.every((x) => typeof x === "string" && DONE_ITEM.test(x))
    ? (raw as string[])
    : [];

/** The retire's answer, by its own closed shape; a code AWS's step codes can carry (no underscores). */
export const clusterProof = z.object({
  ok: z.literal(true),
  step: z.literal(VERIFY_CLUSTER),
  namespace: z.custom<NamespaceInventory>(isNamespaceInventory).nullish(),
  done: z.array(z.literal("Cleanup pending")).max(1),
  data: z
    .array(
      z.tuple([
        z.string().refine(kubeIdentity),
        z.enum(["gone", "present", "kept-grant", "replaced", "after-signature"]),
      ]),
    )
    .max(512),
});

/**
 * The install service's busy window, in words: its answer's own detail is not one the uninstall prints. The role is the
 * install's own deploy role: Wardensec-DeployV2 on a fresh serial install, Wardensec-Deploy before it.
 */
const retireWindowBusy = (role: string) =>
  `The install service found the deploy window of role ${role} held by other work (${MAX_LIVE_LEASES} live leases or ${MAX_WINDOW_TAGS} window tags), so it deleted nothing at this step. Run \`warden uninstall\` again in a few minutes: it asks the install service again.${role === SERIAL_DEPLOY_ROLE_NAME ? ` ${WINDOW_STATUS}` : ""}`;

export function readRetire(v: unknown, role: string): RetireAnswer | null {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  if (o.ok === true && Array.isArray(o.done) && o.done.every((x) => typeof x === "string")) {
    if (o.namespace != null && !isNamespaceInventory(o.namespace)) return null;
    return { ok: true, done: o.done as string[], ...(o.namespace ? { namespace: o.namespace } : {}) };
  }
  if (o.ok === false && (RETIRE_CODES as readonly unknown[]).includes(o.code)) {
    const done = readDoneItems(o.done);
    const withDone = done.length > 0 ? { done } : {};
    if (o.step === "stacks" && o.code === "RETIRE_INCOMPLETE" && o.detail === RETIRE_BATCH_PAUSED)
      return { ok: false, code: "RetireBatchPaused", detail: RETIRE_BATCH_PAUSED, ...withDone };
    const message = typeof o.detail === "string" ? o.detail : "";
    const resourceChanged = RETIRE_STACK_ORDER.some((name) => {
      const prefix = `${name} was kept. Resource `;
      return (
        message.startsWith(prefix) &&
        /^[A-Za-z0-9 ()]+ changed since approval[.] A fresh uninstall approval is needed[.]$/.test(
          message.slice(prefix.length),
        )
      );
    });
    const camel = String(o.code)
      .toLowerCase()
      .split("_")
      .map((w) => (w === "" ? "" : `${w[0]?.toUpperCase()}${w.slice(1)}`))
      .join("");
    if (
      o.step === "stacks" &&
      (o.code === "RETIRE_DELETE_FAILED" || o.code === "RETIRE_INCOMPLETE" || o.code === "RETIRE_STEP_UNAVAILABLE") &&
      isEcsRemovalDetail(o.detail)
    )
      return { ok: false, code: camel, detail: o.detail, ...withDone };
    if (o.code === "RETIRE_INCOMPLETE" && (o.detail === RETRY_PENDING || o.detail === RETRY_UNREAD))
      return { ok: false, code: camel, detail: o.detail, ...withDone };
    if (
      (o.code === "RETIRE_ATTEMPT_REPLACED" || o.code === "RETIRE_WRITER_UNVERIFIED") &&
      typeof o.detail === "string" &&
      /^(?:This attempt was replaced by another session at [0-9TZ.:-]+|Could not confirm [A-Za-z '-]+, so run warden uninstall to resume)\.$/.test(
        o.detail,
      )
    )
      return { ok: false, code: o.code, detail: o.detail, ...withDone };
    const detail =
      typeof o.detail === "string" &&
      (/^[ -~]{1,256}$/.test(o.detail) ||
        (o.code === "RETIRE_KUBE_TIMEOUT" &&
          o.detail.length <= 32768 &&
          /^Kubernetes cleanup timed out after 3 minutes\. Still present: [a-zA-Z0-9., /-]+$/.test(o.detail))) &&
      (o.detail === "The deploy window could not detach its temporary policies after the delete." ||
        o.detail === "The signed removal window ended." ||
        (o.step === VERIFY_CLUSTER && o.code === "RETIRE_DELETE_FAILED" && o.detail === RETIRE_AWS_FAILURE) ||
        (o.code === "RETIRE_INCOMPLETE" &&
          (o.detail === "Continue the approved runtime removal after the hub." ||
            /^wardensec-[a-z0-9-]{1,64} (?:is still deleting|still stands); run this step again$/.test(o.detail))) ||
        (o.code === REMOVAL_STACK_MISMATCH &&
          o.detail.endsWith(", so run `warden uninstall --wait` to preview again.")) ||
        /^Kubernetes could not verify [a-zA-Z0-9./ -]+\. (The removal stopped\.|Kubernetes ownership could not be read\.)/.test(
          o.detail,
        ) ||
        o.detail === "Wardensec-Deploy changed since approval. Its deploy window was left alone." ||
        (o.step === "stacks" && resourceChanged) ||
        (o.code === "RETIRE_WRITER_UNVERIFIED" &&
          /^Could not verify that [A-Za-z0-9., /-]+ stopped, so check the workload and retirement permissions and run uninstall again\.$/.test(
            o.detail,
          )) ||
        ((o.step === "stacks" || o.step === VERIFY_CLUSTER) &&
          /^Kept Kubernetes resources: [A-Za-z]+ [a-z0-9.-]+ was replaced since approval\.$/.test(o.detail)) ||
        ((o.step === "cluster" || o.step === FREEZE_WRITERS) &&
          /^(Kubernetes ownership could not be read\.|Kept Kubernetes resources[ :]|Kubernetes cleanup timed out |A Kubernetes request could not be verified\.)/.test(
            o.detail,
          )) ||
        /^arn:[a-z0-9-]{1,32}:cloudformation:[a-z0-9-]{1,32}:[0-9]{12}:stack\/wardensec-[a-z0-9-]{1,32}\/[a-f0-9-]{36} (?:appeared after approval and was kept\. A new uninstall plan is required\.|was not in the pinned uninstall plan and was kept\.)$/.test(
          o.detail,
        ))
        ? o.detail
        : o.code === "RETIRE_DEPLOY_WINDOW_BUSY"
          ? retireWindowBusy(role)
          : undefined;
    return { ok: false, code: camel, ...(detail === undefined ? {} : { detail }), ...withDone };
  }
  return null;
}

export const Policies = z.object({
  Policies: z.array(z.object({ Id: z.string(), Name: z.string() })),
  NextToken: z.string().optional(),
});
export const StackResource = z.object({
  StackResourceDetail: z
    .object({
      StackId: z.string(),
      LogicalResourceId: z.string(),
      PhysicalResourceId: StackResourceId.optional(),
      ResourceType: z.string(),
    })
    .optional(),
});
export const OrgTags = z.object({
  Tags: z.array(z.object({ Key: z.string(), Value: z.string() })),
  NextToken: z.string().optional(),
});
export const TrailTags = z.object({
  ResourceTagList: z.array(
    z.object({
      ResourceId: z.string(),
      TagsList: z.array(z.object({ Key: z.string(), Value: z.string() })),
    }),
  ),
  NextToken: z.string().optional(),
});
export const Trails = z.object({ trailList: z.array(z.object({ TrailARN: z.string().min(1) })) });
export const Any = z.unknown();

export const DELETE_FAILED = "DeleteFailed";
/** The deploy window's refusals as step outcomes: nothing was asked of CloudFormation. */
export const WINDOW_FAILURE: Readonly<Record<WindowCode, string>> = Object.freeze({
  GATE_DEPLOY_WINDOW_BUSY: "DeployWindowBusy",
  GATE_DEPLOY_NOT_SETTLED: "DeployNotSettled",
  GATE_DEPLOY_WINDOW_REFUSED: "DeployWindowRefused",
});

/** The kinds a step acts on by the physical id the inventory names. */
export const PINNED_KINDS = new Set([
  "AWS::S3::Bucket",
  "AWS::ECR::Repository",
  "AWS::IAM::ManagedPolicy",
  "AWS::Route53::HostedZone",
  "AWS::KMS::Key",
  "AWS::KMS::Alias",
  "AWS::Logs::LogGroup",
  "AWS::ElasticLoadBalancingV2::LoadBalancer",
  "AWS::Cognito::UserPool",
  "AWS::ECS::TaskDefinition",
]);
export const PINNED_ACTIONS = new Set([
  "turn_off_deletion_protection",
  "empty_before_delete",
  "delete_retained",
  "schedule_key_deletion",
]);
export const WARDEN_STACK = /^wardensec-[a-z0-9-]{1,120}$/;
export const TRAIL_NAME = ":trail/wardensec-trail";
