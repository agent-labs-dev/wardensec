// `exploited = here`: the closed list of post-exploitation evidence. Reconnaissance, brute force, discovery, policy,
// stealth and every other family are never evidence: a port probe says someone looked, not that anyone got in. An
// agent's statement is never evidence here.

import { z } from "zod";
import type { EvidenceRecord } from "./evidence.js";
import { IsoDateTime, KeyedHash } from "./primitives.js";

export const EVIDENCE_KINDS = ["remote_execution", "privilege_escalation"] as const;
export type EvidenceKind = (typeof EVIDENCE_KINDS)[number];

/** The closed list: a GuardDuty type prefix and the kind of evidence it is. Each entry ends at a field boundary. */
export const GUARDDUTY_HERE: readonly (readonly [string, EvidenceKind])[] = [
  // Backdoors and command and control.
  ["Backdoor:", "remote_execution"],
  ["Trojan:", "remote_execution"],
  ["Impact:EC2/MaliciousDomainRequest.", "remote_execution"],
  ["Impact:Runtime/MaliciousDomainRequest.", "remote_execution"],
  // Crypto-mining.
  ["CryptoCurrency:", "remote_execution"],
  ["Impact:EC2/BitcoinDomainRequest.", "remote_execution"],
  ["Impact:Runtime/BitcoinDomainRequest.", "remote_execution"],
  ["Impact:Runtime/CryptoMinerExecuted", "remote_execution"],
  // Code running.
  ["Execution:Runtime/", "remote_execution"],
  ["Execution:EC2/MaliciousFile", "remote_execution"],
  ["Execution:ECS/MaliciousFile", "remote_execution"],
  ["Execution:Container/MaliciousFile", "remote_execution"],
  ["Execution:Kubernetes/MaliciousFile", "remote_execution"],
  ["Execution:EKS/MaliciousFile", "remote_execution"],
  ["Execution:Lambda/MaliciousFile", "remote_execution"],
  // Runtime privilege escalation.
  ["PrivilegeEscalation:Runtime/", "privilege_escalation"],
];

/** A GuardDuty finding type as AWS writes it; anything else is no type. */
export function isGuardDutyType(t: unknown): t is string {
  if (typeof t !== "string" || t.length === 0 || t.length > 128) return false;
  let colon = -1;
  let slash = -1;
  for (let i = 0; i < t.length; i++) {
    const c = t.charCodeAt(i);
    const alnum = (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a);
    if (c === 0x3a) {
      if (colon !== -1 || i === 0) return false;
      colon = i;
    } else if (c === 0x2f) {
      if (slash !== -1 || colon === -1 || i === colon + 1) return false;
      slash = i;
    } else if (!(alnum || c === 0x2e || c === 0x5f || c === 0x26 || c === 0x21 || c === 0x2d)) return false;
  }
  return colon > 0 && slash > colon + 1 && slash < t.length - 1;
}

export function guardDutyKind(type: unknown): EvidenceKind | null {
  if (!isGuardDutyType(type)) return null;
  for (const [prefix, kind] of GUARDDUTY_HERE) if (type.startsWith(prefix)) return kind;
  return null;
}

const OpenFinding = z.looseObject({
  AccountId: z.string(),
  Region: z.string(),
  Type: z.string(),
  Resource: z.looseObject({ ResourceType: z.string() }),
  Service: z.looseObject({ Archived: z.literal(false) }),
});
const Activity = z.looseObject({ Service: z.looseObject({ EventFirstSeen: IsoDateTime, EventLastSeen: IsoDateTime }) });

function guardDutyActivity(record: EvidenceRecord) {
  if (record.kind !== "guardduty.finding" || record.cluster_attribution !== undefined) return undefined;
  const material = OpenFinding.safeParse(record.material);
  const activity = Activity.safeParse(record.volatile);
  if (!material.success || !activity.success) return undefined;
  const { AccountId, Region, Resource, Type } = material.data;
  const { EventFirstSeen: at, EventLastSeen: last } = activity.data.Service;
  if (AccountId !== record.source.account || Region !== record.source.region || guardDutyKind(Type) === null)
    return undefined;
  if (Date.parse(at) > Date.parse(last) || Date.parse(last) > Date.parse(record.observed_at)) return undefined;
  return { resource: Resource, type: Type, at, last };
}

const Instance = z.looseObject({
  ResourceType: z.literal("Instance"),
  InstanceDetails: z.looseObject({ InstanceId_h: KeyedHash }),
});

/** An open post-exploitation GuardDuty finding about an EC2 instance itself, with its service activity bounds. */
export function guardDutyInstance(record: EvidenceRecord) {
  const observation = guardDutyActivity(record);
  if (observation === undefined) return undefined;
  const { resource, ...activity } = observation;
  const parsed = Instance.safeParse(resource);
  return parsed.success ? { ...activity, instance: parsed.data.InstanceDetails.InstanceId_h } : undefined;
}

const EcsResource = z.looseObject({
  ResourceType: z.enum(["ECSCluster", "Container"]),
  EcsClusterDetails: z.looseObject({
    Arn_h: KeyedHash,
    TaskDetails: z.looseObject({ Arn_h: KeyedHash, TaskCreatedAt: IsoDateTime }),
  }),
  ContainerDetails: z.looseObject({ Id_h: KeyedHash }),
});
const LambdaResource = z.looseObject({
  ResourceType: z.literal("Lambda"),
  LambdaDetails: z.looseObject({ FunctionArn_h: KeyedHash, LastModifiedAt: IsoDateTime }),
});

export function guardDutyWorkload(record: EvidenceRecord) {
  const observation = guardDutyActivity(record);
  if (observation === undefined) return undefined;
  const { resource, ...activity } = observation;
  const ecs = EcsResource.safeParse(resource);
  const service = activity.type.slice(activity.type.indexOf(":") + 1, activity.type.indexOf("/"));
  if (ecs.success && (service === "Runtime" || service === "ECS" || service === "Container")) {
    const { EcsClusterDetails: cluster, ContainerDetails: container } = ecs.data;
    return {
      ...activity,
      kind: "ecs" as const,
      id: cluster.TaskDetails.Arn_h,
      cluster: cluster.Arn_h,
      created: cluster.TaskDetails.TaskCreatedAt,
      runtime: container.Id_h,
    };
  }
  const lambda = LambdaResource.safeParse(resource);
  if (!lambda.success || service !== "Lambda") return undefined;
  return {
    ...activity,
    kind: "lambda" as const,
    id: lambda.data.LambdaDetails.FunctionArn_h,
    created: lambda.data.LambdaDetails.LastModifiedAt,
  };
}

const EcsTasks = z.looseObject({
  ecs_tasks: z
    .array(
      z.looseObject({
        task_h: KeyedHash,
        cluster_h: KeyedHash,
        created_at: IsoDateTime,
        runtime_ids_h: z.array(KeyedHash).default([]),
        eni_h: KeyedHash.optional(),
        task_role_h: KeyedHash.optional(),
      }),
    )
    .default([]),
});

export function ecsImageTasks(record: EvidenceRecord) {
  if (record.kind !== "sw.image") return [];
  const tasks = EcsTasks.safeParse(record.material);
  return tasks.success ? tasks.data.ecs_tasks : [];
}
