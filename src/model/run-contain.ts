import { z } from "zod";
import { AccountId, ClusterName, FindingId, IsoDateTime, Region, RunId, Sha256Hex } from "./primitives.js";

// (wiring audit 2): what the Contain panel reads of a finding beside the board it is on.

export const RUN_CONTAIN_MAX = 2_000;
/** The most a contain file holds: its writer stops adding entries there, and its readers read no more. */
export const RUN_CONTAIN_MAX_BYTES = 4 * 1024 * 1024;

const IAM_ARN = /^arn:aws(-[a-z]+)*:iam::[0-9]{12}:(role|user)\/[A-Za-z0-9_+=.@/-]{1,192}$/;

const IamTarget = z.strictObject({
  cloud: z.literal("aws"),
  account: AccountId,
  region: z.literal("global"),
  type: z.enum(["iam.role", "iam.user"]),
  arn: z.string().max(256).regex(IAM_ARN),
  unique_id: z
    .string()
    .regex(/^A[A-Z0-9]{15,127}$/)
    .optional(),
});

const regional = { cloud: z.literal("aws"), account: AccountId, region: Region };
const EntryTarget = z
  .strictObject({
    ...regional,
    type: z.literal("eks.access_entry"),
    arn: z
      .string()
      .max(256)
      .regex(/^arn:aws(-[a-z]+)*:eks:[a-z0-9-]+:[0-9]{12}:access-entry\/[A-Za-z0-9_.@/+=-]{1,200}$/),
    cluster: ClusterName,
    principal_arn: z.string().max(256).regex(IAM_ARN),
  })
  .refine((t) => {
    const [, partition, , , owner, principal] = t.principal_arn.split(":");
    const [kind, ...path] = (principal ?? "").split("/");
    const prefix = `arn:${partition}:eks:${t.region}:${t.account}:access-entry/${t.cluster}/${kind}/${owner}/`;
    const name = t.arn.slice(prefix.length, t.arn.lastIndexOf("/"));
    return (
      t.arn.startsWith(prefix) &&
      !t.arn.endsWith("/") &&
      name !== "" &&
      (name === path.join("/") || name === path.at(-1))
    );
  });
const InstanceTarget = z
  .strictObject({
    ...regional,
    type: z.literal("ec2.instance"),
    arn: z.string().regex(/^arn:aws(-[a-z]+)*:ec2:[a-z0-9-]+:[0-9]{12}:instance\/i-[0-9a-f]{8,17}$/),
    instance_id: z.string().regex(/^i-[0-9a-f]{8,17}$/),
  })
  .refine((t) => t.arn.endsWith(`:ec2:${t.region}:${t.account}:instance/${t.instance_id}`));
const BucketTarget = z
  .strictObject({
    cloud: z.literal("aws"),
    account: AccountId,
    region: z.literal("global"),
    type: z.literal("s3.bucket"),
    arn: z.string().regex(/^arn:aws(-[a-z]+)*:s3:::[a-z0-9.-]{3,63}$/),
    bucket: z.string().regex(/^(?!xn--)(?!.*\.\.)[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/),
  })
  .refine((t) => t.arn.endsWith(`:::${t.bucket}`));

const KeyTarget = IamTarget.extend({
  type: z.literal("iam.access_key"),
  unique_id: z.string().regex(/^AIDA[A-Z0-9]{12,28}$/),
  key_id: z
    .string()
    .regex(/^AKIA[A-Z0-9]{16}$/)
    .optional(),
  key_ref: z
    .string()
    .regex(/^[0-9a-f]{64}:[A-Z0-9]{4}$/)
    .optional(),
}).refine((t) => t.arn.includes(`:${t.account}:user/`) && (t.key_id === undefined) !== (t.key_ref === undefined));
const kube = {
  cloud: z.literal("k8s"),
  cluster_arn: z.string().regex(/^arn:aws:eks:[a-z0-9-]+:[0-9]{12}:cluster\/[\w.-]{1,100}$/),
  name: z.string().min(1).max(253),
  uid: z.uuid(),
};
export const ContainTarget = z.union([
  z.discriminatedUnion("type", [IamTarget, KeyTarget, EntryTarget, InstanceTarget, BucketTarget]),
  z.strictObject({ ...kube, kind: z.literal("Node") }),
  z.strictObject({ ...kube, kind: z.literal("CronJob"), namespace: z.string().min(1).max(63) }),
]);
export type ContainTarget = z.infer<typeof ContainTarget>;

export const ContainEvent = z.strictObject({
  account: AccountId,
  region: z.string().regex(/^[a-z]{2}(-[a-z]+)+-[0-9]$/),
  event_id: z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/),
});

/** A caller's ARN as a contain entry says who deleted or made a target. */
export const PRINCIPAL_ARN = /^arn:aws(-[a-z]+)*:(iam|sts)::[0-9]{12}:[A-Za-z0-9_+=,.@/:-]{1,200}$/;

// A target the finding was about that is gone: deleted, absent from a whole IAM read, or made again (another id).
export const ContainGone = z.strictObject({
  arn: z.string().max(256).regex(IAM_ARN),
  type: z.enum(["iam.role", "iam.user"]),
  why: z.enum(["deleted", "absent", "again"]),
  at: IsoDateTime.optional(),
  by: z.string().max(256).regex(PRINCIPAL_ARN).optional(),
});
export type ContainGone = z.infer<typeof ContainGone>;

export const FindingContainEntry = z.strictObject({
  finding_id: FindingId,
  targets: z.array(ContainTarget).max(16),
  trail_events: z.array(ContainEvent).max(8),
  gone: z.array(ContainGone).max(16).optional(),
});
export type FindingContainEntry = z.infer<typeof FindingContainEntry>;

/** runs/<run_id>.contain.json: written once by persist_post, bound to the board it sits beside by its report hash. */
export const RunContain = z.strictObject({
  v: z.literal(1),
  run_id: RunId,
  report_hash: Sha256Hex,
  findings: z.array(FindingContainEntry).max(RUN_CONTAIN_MAX),
});
export type RunContain = z.infer<typeof RunContain>;
