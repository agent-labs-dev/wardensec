import { z } from "zod";
import { AwsCallError, failedWith } from "../install/aws-call.js";
import { STACK_NAMES } from "../install/contract.js";
import { WARDEN_GROUP_RESOURCES } from "../install/s3-path.js";
import { StackResourceId } from "../install/stack-resource-id.js";
import type { SetupAws } from "./aws.js";
import { describeEachResource } from "./stack-reads.js";

// THE READS SETUP MAKES FOR THE S3 PATH PROOF, through the setup door: the tags of the instances in Warden's node
// subnets and the security groups Warden's own stacks created. The proof itself is the one judge every caller uses
// (src/install/s3-path.ts); these readers only gather its facts, and a read that fails is reported as failed, never as
// an empty answer.

export type InstanceTagsRead =
  | { ok: true; tags: ReadonlyMap<string, Readonly<Record<string, string>>> }
  | { ok: false; why: string };

const Instances = z.object({
  Reservations: z
    .array(
      z.object({
        Instances: z
          .array(
            z.object({
              InstanceId: z.string().optional(),
              Tags: z.array(z.object({ Key: z.string().optional(), Value: z.string().optional() })).optional(),
            }),
          )
          .optional(),
      }),
    )
    .optional(),
  NextToken: z.string().optional(),
});

const BATCH = 100;

/** The instances' tags, read through the setup door; an instance that is not returned has no entry. */
export function instanceTagsReader(aws: SetupAws): (ids: readonly string[]) => Promise<InstanceTagsRead> {
  return async (ids) => {
    const tags = new Map<string, Record<string, string>>();
    try {
      for (let i = 0; i < ids.length; i += BATCH) {
        const out = await aws.call("ec2", "DescribeInstances", { InstanceIds: ids.slice(i, i + BATCH) }, Instances);
        for (const r of out.Reservations ?? []) {
          for (const inst of r.Instances ?? []) {
            if (inst.InstanceId === undefined) continue;
            const t: Record<string, string> = {};
            for (const tag of inst.Tags ?? []) if (tag.Key !== undefined) t[tag.Key] = tag.Value ?? "";
            tags.set(inst.InstanceId, t);
          }
        }
      }
    } catch {
      return { ok: false, why: "the instances could not be read" };
    }
    return { ok: true, tags };
  };
}

export type GroupsRead = { ok: true; ids: ReadonlySet<string> } | { ok: false; why: string };

// The security groups only Warden's own stacks create, by stack and logical id. A stack that does not exist yet
// holds none; any other failure is a read that failed, never an empty set.
const OWN_GROUPS: readonly (readonly [string, readonly string[]])[] = WARDEN_GROUP_RESOURCES.map(
  ([stack, logical]) => [STACK_NAMES[stack], logical] as const,
);

const StackResources = z.object({
  StackResources: z
    .array(z.object({ LogicalResourceId: z.string(), PhysicalResourceId: StackResourceId.optional() }))
    .optional(),
});

/** Warden's own security group ids, read through the setup door (cloudformation:DescribeStackResources, one logical id at a time). */
export function wardenGroupsReader(aws: SetupAws): () => Promise<GroupsRead> {
  return async () => {
    // One resource by its logical id: DescribeStackResources answers the first 100 resources of a stack and no more,
    // so a stack's resources are never read whole from it. The hub holds 208.
    const reads = OWN_GROUPS.flatMap(([stack, logicals]) => logicals.map((logicalId) => ({ stack, logicalId })));
    let described: (z.infer<typeof StackResources> | null)[];
    try {
      described = await describeEachResource(aws, reads, StackResources);
    } catch (e) {
      const what = e instanceof AwsCallError ? ` (${e.service}:${e.action} ${failedWith(e)})` : "";
      return { ok: false, why: `the resources of Warden's stacks could not be read${what}` };
    }
    const ids = new Set<string>();
    // A stack that does not exist, or one without this resource, holds none of Warden's groups.
    described.forEach((out, i) => {
      const { logicalId } = reads[i] as (typeof reads)[number];
      for (const r of out?.StackResources ?? []) {
        if (r.LogicalResourceId === logicalId && /^sg-[0-9a-f]{8,17}$/.test(r.PhysicalResourceId ?? "")) {
          ids.add(r.PhysicalResourceId as string);
        }
      }
    });
    return { ok: true, ids };
  };
}
