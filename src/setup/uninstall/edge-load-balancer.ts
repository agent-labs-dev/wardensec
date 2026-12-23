import { createHash, randomUUID } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { z } from "zod";
import { AwsCallError, type AwsCaller } from "../../install/aws-call.js";
import { STACK_NAMES } from "../../install/contract.js";
import { settleLeftWindow, type WindowPort, windowDeployRoleName } from "../../install/deploy-window.js";
import { SetupWindowSessionEnded, WindowCleanupError } from "../../install/deploy-window-caller.js";
import { onlyEdgeProtectionChangeSet } from "../../install/edge-protection.js";
import { leftWindowWords } from "../../install/left-window-words.js";
import { deployRoleArn, type StackEvidence } from "../../install/removal-evidence.js";
import type { RemovalScope } from "../../install/removal-target.js";
import { codeOf } from "../../install/retained.js";
import { EdgeProtectionRoleError, readRemovalStack, removalResources } from "../../install/stack-removal.js";
import { canonTemplate } from "../../release/canon.js";
import { createEdgeUpdate, executeEdgeUpdate } from "../edge-door.js";
import { type FirewallOwner, recordedFirewall, verifyEdgeRemoval } from "./edge-firewall.js";
import type { StepRun } from "./execute.js";

const describe = z.object({
  ChangeSetId: z.string(),
  StackId: z.string(),
  Status: z.string(),
  ExecutionStatus: z.string(),
  NextToken: z.string().nullish(),
  Parameters: z
    .array(
      z.object({
        ParameterKey: z.string(),
        ParameterValue: z.string().optional(),
        ResolvedValue: z.string().optional(),
        UsePreviousValue: z.boolean().optional(),
      }),
    )
    .optional(),
  Tags: z.array(z.object({ Key: z.string(), Value: z.string() })).optional(),
  Capabilities: z.array(z.string()).optional(),
  NotificationARNs: z.array(z.string()).optional(),
  Changes: z
    .array(
      z.object({
        ResourceChange: z.object({
          LogicalResourceId: z.string(),
          ResourceType: z.string(),
          Action: z.string(),
          Replacement: z.string(),
          BeforeContext: z.string(),
          AfterContext: z.string(),
          Details: z
            .array(
              z.object({
                Target: z
                  .object({
                    RequiresRecreation: z.string().optional(),
                    Path: z.string().optional(),
                    BeforeValue: z.string().optional(),
                    AfterValue: z.string().optional(),
                  })
                  .optional(),
              }),
            )
            .optional(),
        }),
      }),
    )
    .catch([]),
});
const attrs = z.object({ Attributes: z.array(z.object({ Key: z.string(), Value: z.string() })) });
const waf = z.object({ WebACL: z.object({ ARN: z.string() }).optional() });
const capabilities = ["CAPABILITY_NAMED_IAM"];
type Proposal = z.infer<typeof describe>;
type RemovalStack = NonNullable<Awaited<ReturnType<typeof readRemovalStack>>>;

function changedSetting(r: Proposal, current: RemovalStack) {
  const expected = new Map((current.Parameters ?? []).map((p) => [p.ParameterKey, p]));
  if (
    !r.Parameters ||
    expected.size !== r.Parameters.length ||
    r.Parameters.some((p) => {
      const old = expected.get(p.ParameterKey);
      expected.delete(p.ParameterKey);
      if (!old || old.ParameterValue === undefined || old.ResolvedValue !== p.ResolvedValue) return true;
      if (p.ParameterKey === "EdgeDeletionProtection") return p.UsePreviousValue === true || p.ParameterValue !== "off";
      return p.ParameterValue === undefined ? p.UsePreviousValue !== true : p.ParameterValue !== old.ParameterValue;
    })
  )
    return "Parameters";
  const tags = (items: typeof r.Tags) => (items ?? []).map((t) => JSON.stringify([t.Key, t.Value])).sort();
  if (r.Tags !== undefined && !isDeepStrictEqual(tags(r.Tags), tags(current.Tags))) return "Tags";
  if (!isDeepStrictEqual([...(r.Capabilities ?? [])].sort(), capabilities)) return "Capabilities";
  if (!isDeepStrictEqual([...(r.NotificationARNs ?? [])].sort(), [...(current.NotificationARNs ?? [])].sort()))
    return "Notifications";
  return null;
}

export const edgeProtectionToken = (stackId: string, alb: string) =>
  `wd-edge-unprotect-${createHash("sha256").update(`${stackId}\n${alb}`).digest("hex").slice(0, 24)}`;

export async function unprotectEdgeForRemoval(d: {
  aws: AwsCaller;
  window?: WindowPort;
  scope: RemovalScope;
  stackId: string;
  alb: string;
  base?: FirewallOwner;
  evidence?: StackEvidence;
  verify: () => Promise<void>;
  sleep: (ms: number) => Promise<void>;
}): Promise<StepRun> {
  const { aws, scope, stackId, alb } = d,
    at = { region: scope.region };
  const fail = (failed: string) => ({ failed });
  const byId = async () => {
    const stack = await readRemovalStack(aws, scope, STACK_NAMES.edge, stackId);
    if (!stack) throw new Error("EdgeRemovalIdentity");
    if (stack.RoleARN !== deployRoleArn(scope)) throw new EdgeProtectionRoleError(stack.RoleARN);
    return stack;
  };
  const albPrefix = `arn:${scope.partition}:elasticloadbalancing:${scope.region}:${scope.account}:loadbalancer/app/wardensec-${scope.install}-e`;
  if (!alb.startsWith(albPrefix) || !/^([1-9][0-9]{0,11})\/[0-9a-f]{16}$/.test(alb.slice(albPrefix.length)))
    return fail("EdgeRemovalIdentity");
  const read = async () => {
    const val = await aws.call(
      "elasticloadbalancing",
      "DescribeLoadBalancerAttributes",
      { LoadBalancerArn: alb },
      attrs,
      at,
    );
    const found = val.Attributes.filter((a) => a.Key === "deletion_protection.enabled");
    if (found.length !== 1 || !["true", "false"].includes(found[0]?.Value ?? ""))
      throw new Error("EdgeProtectionUnread");
    return found[0]?.Value;
  };
  const prove = async () => {
    await d.verify();
    const s = await byId();
    const children = (await removalResources(aws, scope, stackId)).StackResourceSummaries ?? [];
    const own = children.filter(
      (c) => c.LogicalResourceId === "Alb" && c.ResourceType === "AWS::ElasticLoadBalancingV2::LoadBalancer",
    );
    if (own.length !== 1 || own[0]?.PhysicalResourceId !== alb) throw new Error("EdgeRemovalIdentity");
    const p = Object.fromEntries((s.Parameters ?? []).map((q) => [q.ParameterKey, q.ParameterValue]));
    const signed = d.base && (await recordedFirewall(aws, scope, d.base));
    const acl = p.EdgeWebAclArn;
    if (
      !signed ||
      signed.arn !== acl ||
      !acl ||
      !acl.startsWith(`arn:${scope.partition}:wafv2:${scope.region}:${scope.account}:regional/webacl/wardensec-edge/`)
    )
      throw new Error("EdgeFirewallIdentity");
    const hasAssociation = children.some(
      (c) =>
        c.LogicalResourceId === "WebAclAlbAssociation" &&
        c.ResourceStatus !== "DELETE_COMPLETE" &&
        c.ResourceStatus !== "CREATE_FAILED",
    );
    const associated = await aws.call("wafv2", "GetWebACLForResource", { ResourceArn: alb }, waf, at);
    if (associated.WebACL ? associated.WebACL.ARN !== acl : hasAssociation) throw new Error("EdgeFirewallIdentity");
    return s;
  };
  try {
    await d.verify();
    let protection: string | undefined;
    try {
      protection = await read();
    } catch (error) {
      if (
        !(error instanceof AwsCallError) ||
        !["LoadBalancerNotFound", "LoadBalancerNotFoundException"].includes(error.code) ||
        !d.evidence
      )
        throw error;
      await verifyEdgeRemoval(aws, scope, STACK_NAMES.edge, { id: stackId, evidence: d.evidence }, d.base, alb);
      protection = "absent";
    }
    const stack = protection === "absent" ? null : await prove();
    const token = edgeProtectionToken(stackId, alb);
    const window = d.window && { ...d.window, removalToken: token };
    if (!window)
      return {
        failed: "WindowCleanupUnverified",
        detail: "The deploy role could not be checked. Run `warden uninstall` again.",
      };
    // The writers are frozen by now, so nothing else closes an expired window another operation left on the role.
    const settle = async () => {
      await d.window?.recoverExpired?.(d.window);
      return settleLeftWindow(
        window,
        (m) =>
          m.region === scope.region &&
          m.exact?.stackId === stackId &&
          m.exact.owner === scope.install &&
          m.token === token,
      );
    };
    const left = await settle().catch((error: unknown) => ({ state: "unread" as const, code: codeOf(error) }));
    const detail = leftWindowWords(left, "unknown", windowDeployRoleName(window));
    if (detail !== null) return { failed: "WindowCleanupUnverified", detail };
    if (stack === null) return "absent";
    if (protection === "false") return "removed";
    if (!stack.Parameters?.some((p) => p.ParameterKey === "EdgeDeletionProtection" && p.ParameterValue === "on"))
      return fail("EdgeProtectionUnproved");
    const prefix = `${stackId.slice(0, stackId.indexOf(":stack/"))}:changeSet/${token}/`;
    const validId = (id: string) =>
      id.startsWith(prefix) && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(id.slice(prefix.length));
    const session = { window, door: aws, read: aws, region: scope.region, sleep: d.sleep };
    const create = () =>
      createEdgeUpdate(
        session,
        {
          stack: stackId,
          token,
          capabilities,
          notificationArns: stack.NotificationARNs ?? [],
          clientToken: randomUUID(),
          beforeCreate: byId,
          parameterKeys: (stack.Parameters ?? []).map((p) => p.ParameterKey),
          setting: { key: "EdgeDeletionProtection", value: "off" },
        },
        (result) => {
          if (!result.Id || result.StackId !== stackId || !validId(result.Id))
            throw new Error("EdgeProtectionChangeSetIdentity");
          return result.Id;
        },
        true,
      );
    const cs = (name: string) =>
      aws.call(
        "cloudformation",
        "DescribeChangeSet",
        { StackName: stackId, ChangeSetName: name, IncludePropertyValues: true },
        describe,
        at,
      );
    const template = async (id?: string) => {
      const response = await aws.call(
        "cloudformation",
        "GetTemplate",
        { StackName: stackId, TemplateStage: "Original", ...(id ? { ChangeSetName: id } : {}) },
        z.object({ TemplateBody: z.string().min(1) }),
        at,
      );
      return Buffer.from(response.TemplateBody);
    };
    const permitted = async (id: string, r: Proposal, current: RemovalStack) => {
      if (r.ChangeSetId !== id || r.StackId !== stackId) return "Identity";
      if (r.Status !== "CREATE_COMPLETE" || r.ExecutionStatus !== "AVAILABLE") return "Unavailable";
      const setting = changedSetting(r, current);
      if (setting) return setting;
      let before: Buffer, after: Buffer;
      try {
        before = await template();
        after = await template(r.ChangeSetId);
        // UsePreviousTemplate changes the protection parameter, so even the attribute expression stays intact.
        if (!canonTemplate(before).equals(canonTemplate(after))) return "Template";
      } catch {
        return "Template";
      }
      return onlyEdgeProtectionChangeSet(
        (r.Changes ?? []).map(({ ResourceChange: c }) => ({
          action: c.Action,
          replacement: c.Replacement,
          logicalId: c.LogicalResourceId,
          resourceType: c.ResourceType,
          beforeContext: c.BeforeContext,
          afterContext: c.AfterContext,
          details: c.Details?.map(({ Target: t }) => ({
            path: t?.Path,
            beforeValue: t?.BeforeValue,
            afterValue: t?.AfterValue,
            requiresRecreation: t?.RequiresRecreation,
          })),
        })),
        r.NextToken,
        alb.split("/")[2] ?? "",
        false,
        before,
        after,
      )
        ? null
        : "Rows";
    };
    const discard = async (id: string) => {
      await aws.call("cloudformation", "DeleteChangeSet", { StackName: stackId, ChangeSetName: id }, z.unknown(), at);
      for (let i = 0; ; i++) {
        try {
          const remaining = await aws.call(
            "cloudformation",
            "DescribeChangeSet",
            { StackName: stackId, ChangeSetName: id },
            z.object({ Status: z.string() }),
            at,
          );
          if (remaining.Status === "DELETE_COMPLETE") break;
        } catch (e) {
          if (e instanceof AwsCallError && ["ChangeSetNotFound", "ChangeSetNotFoundException"].includes(e.code)) break;
          throw e;
        }
        if (i >= 30) throw new Error("EdgeProtectionChangeSetDeletion");
        await d.sleep(2000);
      }
    };
    let made: Awaited<ReturnType<typeof create>>;
    try {
      made = await create();
    } catch (e) {
      if (!(e instanceof AwsCallError) || e.service !== "cloudformation" || e.action !== "CreateChangeSet") throw e;
      if (e.code !== "AlreadyExistsException") return { failed: "EdgeProtectionChangeSetCreate", awsError: e };
      let staleId: string;
      try {
        const existing = await aws.call(
          "cloudformation",
          "DescribeChangeSet",
          { StackName: stackId, ChangeSetName: token },
          z.object({ StackId: z.string(), ChangeSetId: z.string() }),
          at,
        );
        if (existing.StackId !== stackId || !validId(existing.ChangeSetId))
          return fail("EdgeProtectionChangeSetIdentity");
        staleId = existing.ChangeSetId;
        await discard(staleId);
      } catch {
        return fail("EdgeProtectionChangeSetDelete");
      }
      try {
        made = await create();
      } catch (e) {
        if (
          e instanceof WindowCleanupError ||
          e instanceof EdgeProtectionRoleError ||
          e instanceof SetupWindowSessionEnded
        )
          throw e;
        if (e instanceof AwsCallError) return { failed: "EdgeProtectionChangeSetCreate", awsError: e };
        return fail("EdgeProtectionChangeSetCreate");
      }
      if (made.ok && made.value === staleId) return fail("EdgeProtectionChangeSetIdentity");
    }
    if (!made.ok) return fail(made.code);
    const id = made.value;
    let actual = await cs(id);
    for (let i = 0; i < 90 && ["CREATE_PENDING", "CREATE_IN_PROGRESS"].includes(actual.Status); i++) {
      if (actual.ChangeSetId !== id || actual.StackId !== stackId) return fail("EdgeProtectionChangeSetIdentity");
      await d.sleep(2000);
      actual = await cs(id);
    }
    const current = await byId();
    let reason = await permitted(id, actual, current);
    if (reason) return fail(`EdgeProtectionChangeSet${reason}`);
    const ran = await executeEdgeUpdate(
      session,
      token,
      { stackId, owner: scope.install },
      async () => {
        const current = await prove();
        reason = await permitted(id, await cs(id), current);
        return reason ? null : id;
      },
      async (sleep) => {
        if (reason) return { value: false, settled: true };
        for (let i = 0; i < 120; i++) {
          const s = await byId();
          if (
            s?.StackStatus === "UPDATE_COMPLETE" &&
            s.Parameters?.some((v) => v.ParameterKey === "EdgeDeletionProtection" && v.ParameterValue === "off") &&
            (await read()) === "false"
          )
            return { value: true, settled: true };
          if (!s || /FAILED|ROLLBACK/.test(s.StackStatus)) return { value: false, settled: true };
          await sleep(5000);
        }
        return { value: false, settled: false };
      },
      true,
    );
    if (reason) return fail(`EdgeProtectionChangeSet${reason}`);
    return ran.ok && ran.value ? "removed" : fail("EdgeProtectionUnconfirmed");
  } catch (e) {
    if (e instanceof SetupWindowSessionEnded) throw e;
    if (e instanceof EdgeProtectionRoleError) return { failed: "EdgeProtectionChangeSetRole", detail: e.message };
    if (e instanceof WindowCleanupError)
      return {
        failed: "WindowCleanupUnverified",
        detail: `${e.message}: ${e.cleanup}. Run \`warden uninstall\` again.`,
      };
    if (e instanceof AwsCallError) return { failed: e.code, awsError: e };
    return fail(e instanceof Error && /^Edge[A-Za-z]+$/.test(e.message) ? e.message : "EdgeProtectionRefused");
  }
}
