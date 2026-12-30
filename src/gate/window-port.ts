import { AwsError, httpsTransport, type Transport } from "../awslite/http.js";
import type { CloudFormationClient } from "../awslite/svc/cloudformation.js";
import type { IamClient } from "../awslite/svc/iam.js";
import type { LambdaClient } from "../awslite/svc/lambda.js";
import {
  deployPolicyArns,
  FUSE_CLOCK_FUNCTION,
  FuseDamagedError,
  FuseDefaultChangedError,
  type FuseDriftNotice,
  FuseReadbackError,
  FuseVersionCapError,
  isFusePolicy,
  type StackRef,
  WindowDiagnostic,
  type WindowPort,
  windowDeployRoleName,
} from "../install/deploy-window.js";
import { iamReservation } from "../install/window-context.js";
import { parseUnknown } from "../json/parse.js";
import { type ObsLine, obsLine } from "../obs/line.js";

const gateFuseDriftLog = obsLine({ component: "gate" });
// The applier opens windows through this port in its own function: its lines carry its own name.
const applierFuseDriftLog = obsLine({ component: "applier" });

/** Emits a structured warning when a gate/retire/applier opener lowers an above-window fuse deadline. */
export function reportGateFuseDrift(
  fn: "head" | "retire" | "applier",
  notice: FuseDriftNotice,
  log: Pick<ObsLine, "warn"> = fn === "applier" ? applierFuseDriftLog : gateFuseDriftLog,
): void {
  log.warn("install_gate.deploy_window_stale", {
    fn,
    fuse_drift: true,
    previous_deadline_s: notice.previousDeadlineS,
    fuse_deadline_s: notice.deadlineS,
  });
}

const MAX_TAG_PAGES = 4;
const MAX_POLICY_PAGES = 10;
const UNTAG_BATCH = 50;

export interface GateWindowPortDeps {
  readonly iam: Pick<
    IamClient,
    | "listRoleTags"
    | "tagRole"
    | "untagRole"
    | "listAttachedRolePolicies"
    | "listRolePolicies"
    | "attachRolePolicy"
    | "detachRolePolicy"
    | "getPolicy"
    | "getPolicyVersion"
  >;
  readonly lambda: Pick<LambdaClient, "invoke">;
  readonly cfnIn: (region: string) => Pick<CloudFormationClient, "describeStacks" | "describeStackEvents">;
  readonly policyScope: "eks" | "ecs";
  readonly roleGeneration?: "2";
  readonly legacyHosting?: true;
  readonly partition: string;
  readonly account: string;
  readonly now: () => number;
  readonly sleep: (ms: number) => Promise<void>;
  readonly random: (n: number) => Uint8Array;
  readonly reportFuseDrift?: (notice: FuseDriftNotice) => void;
}

export function windowPolicyScope(hosting: "eks" | "ecs"): "eks" | "ecs" {
  return hosting;
}

/** Awslite signs before calling its transport. Observe the same request the transport will send. */
export function windowIamTransport(transport: Transport = httpsTransport()): Transport {
  return async (request) => {
    const verifySignedAttempt = iamReservation.getStore()?.signed;
    if (
      verifySignedAttempt &&
      request.method === "POST" &&
      /^Action=(?:TagRole|UntagRole|AttachRolePolicy|DetachRolePolicy)&/.test(request.body.toString("ascii"))
    ) {
      await verifySignedAttempt(request.headers["x-amz-date"], { ...request, hostname: request.host });
    }
    return transport(request);
  };
}

export function gateWindowPort(d: GateWindowPortDeps): WindowPort {
  const roleName = windowDeployRoleName(d);
  const beforeMutation = async () => {
    const check = iamReservation.getStore();
    if (d.roleGeneration === "2" && !check)
      throw new WindowDiagnostic("The serial deploy role requires a current journal reservation.");
    await check?.();
  };
  return {
    ...(d.roleGeneration === "2" ? { roleGeneration: d.roleGeneration } : {}),
    fuse: {
      async document(arn) {
        const before = await d.iam.getPolicy(arn);
        const v = await d.iam.getPolicyVersion(arn, before.defaultVersionId);
        if (!v.isDefaultVersion || v.versionId !== before.defaultVersionId) throw new FuseDefaultChangedError();
        const after = await d.iam.getPolicy(arn);
        if (after.defaultVersionId !== before.defaultVersionId) throw new FuseDefaultChangedError();
        return { text: v.document, versionId: v.versionId };
      },
      async requestDeadline(_arn, mode, requiredDeadlineS) {
        const raw = await d.lambda.invoke(FUSE_CLOCK_FUNCTION, null, { mode, requiredDeadlineS });
        let parsed: unknown;
        try {
          parsed = parseUnknown(raw);
        } catch {
          throw new FuseReadbackError("The fuse clock returned a malformed reply.");
        }
        if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
          throw new FuseReadbackError("The fuse clock returned an unexpected reply.");
        }
        const reply = parsed as Record<string, unknown>;
        if (reply.ok === true && typeof reply.deadline_s === "number" && Number.isSafeInteger(reply.deadline_s)) {
          return {
            deadlineS: reply.deadline_s,
            ...(typeof reply.version_id === "string" && reply.version_id ? { versionId: reply.version_id } : {}),
            ...(reply.drift === true ? { drift: true } : {}),
          };
        }
        const code = typeof reply.code === "string" ? reply.code : "";
        const detail = typeof reply.detail === "string" && reply.detail ? reply.detail : "The fuse clock refused.";
        if (code === "FUSE_DAMAGED" || code === "FUSE_MISSING") throw new FuseDamagedError(detail);
        if (code === "FUSE_VERSION_CAP") throw new FuseVersionCapError(detail);
        throw new FuseReadbackError(detail);
      },
    },
    ...(d.reportFuseDrift ? { reportFuseDrift: d.reportFuseDrift } : {}),
    policyScope: d.policyScope,
    ...(d.legacyHosting ? { legacyHosting: true } : {}),
    policyArns: deployPolicyArns(d.partition, d.account),
    async roleTags() {
      const out: Record<string, string> = {};
      let token: string | null = null;
      for (let page = 0; page < MAX_TAG_PAGES; page++) {
        const p = await d.iam.listRoleTags(roleName, token);
        for (const tag of p.items) {
          if (d.roleGeneration === "2" && Object.hasOwn(out, tag.key))
            throw new WindowDiagnostic("The serial deploy role listed a duplicate tag.");
          out[tag.key] = tag.value;
        }
        if (p.next === null) return out;
        token = p.next;
      }
      throw new WindowDiagnostic(`role/${roleName} lists more tags than IAM holds for a role`);
    },
    async tagRole(tags, prepare) {
      await prepare?.();
      await beforeMutation();
      await d.iam.tagRole(
        roleName,
        Object.entries(tags).map(([key, value]) => ({ key, value })),
      );
    },
    async untagRole(keys) {
      for (let i = 0; i < keys.length; i += UNTAG_BATCH) {
        await beforeMutation();
        await d.iam.untagRole(roleName, keys.slice(i, i + UNTAG_BATCH));
      }
    },
    async attachedPolicies() {
      const out: string[] = [];
      let token: string | null = null;
      for (let page = 0; page < MAX_POLICY_PAGES; page++) {
        const p = await d.iam.listAttachedRolePolicies(roleName, token);
        out.push(...p.items.map((x) => x.policyArn));
        if (p.next === null) return out;
        token = p.next;
      }
      throw new WindowDiagnostic(`role/${roleName} lists more attached policies than IAM allows a role`);
    },
    async inlinePolicies() {
      const out: string[] = [];
      let token: string | null = null;
      for (let page = 0; page < MAX_POLICY_PAGES; page++) {
        const p = await d.iam.listRolePolicies(roleName, token);
        out.push(...p.items);
        if (p.next === null) return out;
        token = p.next;
      }
      throw new WindowDiagnostic(`role/${roleName} lists more inline policies than one read holds`);
    },
    async attachPolicy(arn, _owner, prepare) {
      await beforeMutation();
      await prepare?.();
      await d.iam.attachRolePolicy(roleName, arn);
    },
    async detachPolicy(arn) {
      if (d.roleGeneration === "2" && isFusePolicy(arn))
        throw new WindowDiagnostic("Only role-deleting removal can detach the serial deploy fuse.");
      await beforeMutation();
      await d.iam.detachRolePolicy(roleName, arn);
    },
    async stackStatus(ref: StackRef) {
      try {
        const page = await d.cfnIn(ref.region).describeStacks(ref.exact?.stackId ?? ref.stack, null);
        const s = page.items[0];
        if (
          page.next !== null ||
          s === undefined ||
          page.items.length !== 1 ||
          (ref.exact !== undefined && s.stackId !== ref.exact.stackId)
        )
          throw new WindowDiagnostic("deployment window stack identity is unread");
        // An exact ARN still identifies the deleted incarnation. A name alone can be reused.
        return !ref.exact && s.stackStatus === "DELETE_COMPLETE" ? null : s.stackStatus;
      } catch (e) {
        if (ref.exact === undefined && e instanceof AwsError && e.code === "ValidationError") return null;
        throw e;
      }
    },
    async stackOperation(ref: StackRef) {
      // Events come newest first, so the first page holds the only one read.
      const page = await d
        .cfnIn(ref.region)
        .describeStackEvents(ref.exact?.stackId ?? ref.stack, null)
        .catch((e: unknown) => {
          if (ref.exact === undefined && e instanceof AwsError && e.code === "ValidationError")
            return { items: [], next: null };
          throw e;
        });
      const event = page.items[0];
      // An empty page with more behind it says nothing about the newest event.
      if (event === undefined && page.next !== null)
        throw new WindowDiagnostic("deployment window event page is unread");
      if (ref.exact !== undefined && event?.stackId !== ref.exact.stackId)
        throw new WindowDiagnostic("deployment window event identity is unread");
      return event?.clientRequestToken ?? null;
    },
    now: d.now,
    sleep: d.sleep,
    random: d.random,
  };
}
