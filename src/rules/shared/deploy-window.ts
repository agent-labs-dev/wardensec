import { parseStrict } from "../../authority/kernel/strictjson.js";
import {
  DEFEND_DEPLOY_POLICY_NAMES,
  DEPLOY_POLICY_NAMES,
  ECS_DEFEND_DEPLOY_POLICY_NAMES,
  ECS_DEPLOY_POLICY_COUNT,
  FUSE_POLICY_NAMES,
  fuseDeadlineState,
  isOpenWindowReceipt,
  parseFuseDocument,
  recordValue,
} from "../../install/deploy-window-fuse.js";
import type { EventRecord } from "../../model/index.js";

export function fuseClockArn(partition: string, account: string): string {
  return `arn:${partition}:iam::${account}:role/Wardensec-Applier-Fuse`;
}

// The lease and its companion attachment record are written together. Stack and closure markers
// have their own keys. An unknown key in a batch keeps the entire call visible.
export const WINDOW_TAG_KEY =
  /^wardensec:window:(?:idle|(?:(?:targets:)?(?:gate|retire|admin)|stack|proof):[a-f0-9]{16})$/;

const POLICIES = {
  eks: new Set([...DEPLOY_POLICY_NAMES, ...DEFEND_DEPLOY_POLICY_NAMES, FUSE_POLICY_NAMES.eks]),
  ecs: new Set([
    ...DEPLOY_POLICY_NAMES.slice(0, ECS_DEPLOY_POLICY_COUNT).map((name) => name.replace("Deploy-", "Deploy-Ecs-")),
    ...ECS_DEFEND_DEPLOY_POLICY_NAMES,
    FUSE_POLICY_NAMES.ecs,
  ]),
};

export function isDeployWindowPolicy(
  policyArn: unknown,
  partition: string,
  account: string,
  hosting?: "eks" | "ecs",
): boolean {
  const prefix = `arn:${partition}:iam::${account}:policy/`;
  if (typeof policyArn !== "string" || !policyArn.startsWith(prefix)) return false;
  const name = policyArn.slice(prefix.length);
  return hosting === undefined ? POLICIES.eks.has(name) || POLICIES.ecs.has(name) : POLICIES[hosting].has(name);
}

// Check newly recognized record and proof values while their contents are still available.
// Never carry the raw tag (which can include role and policy names) into the evidence store.
export function isDeployWindowTag(tag: unknown, partition: string, account: string, hosting?: "eks" | "ecs"): boolean {
  if (!tag || typeof tag !== "object" || Array.isArray(tag)) return false;
  const fields = tag as Record<string, unknown>;
  if (("key" in fields && "Key" in fields) || ("value" in fields && "Value" in fields)) return false;
  const key = fields.key ?? fields.Key;
  if (typeof key !== "string" || !WINDOW_TAG_KEY.test(key)) return false;
  const value = fields.value ?? fields.Value;
  if (typeof value !== "string") return false;
  if (key.startsWith("wardensec:window:proof:")) return value === "closed" || isOpenWindowReceipt(value);
  if (!key.startsWith("wardensec:window:targets:")) return true;
  if (hosting === undefined) return false;
  const arns = DEPLOY_POLICY_NAMES.map((name) => `arn:${partition}:iam::${account}:policy/${name}`);
  const record = recordValue(arns, value);
  return record?.every((arn) => isDeployWindowPolicy(arn, partition, account, hosting)) === true;
}

export function isDeployFuse(policyArn: unknown, partition: string, account: string, hosting: "eks" | "ecs"): boolean {
  return policyArn === `arn:${partition}:iam::${account}:policy/${FUSE_POLICY_NAMES[hosting]}`;
}

export function canonicalBoundedFuse(doc: unknown, eventTimeMs: number): boolean {
  if (typeof doc !== "string" || !Number.isFinite(eventTimeMs)) return false;
  // Reject ambiguous documents, including duplicate keys, before reading the deadline.
  try {
    if (!parseStrict(decodeURIComponent(doc)).ok) return false;
  } catch {
    return false;
  }
  const parsed = parseFuseDocument(doc);
  return parsed !== null && fuseDeadlineState(parsed.deadlineS, Math.floor(eventTimeMs / 1000)) === "live";
}

// The normalizer checks the raw document and exact issuer in the installed account, then retains this fact.
export function ownFuseRotation(e: EventRecord, hubAccount: string): boolean {
  return (
    e.account === hubAccount &&
    e.principal.account === hubAccount &&
    e.principal.type === "AssumedRole" &&
    e.principal.session_issuer_type === "Role" &&
    e.principal.session_issuer_h !== undefined &&
    e.event_source === "iam.amazonaws.com" &&
    e.error_code === undefined &&
    ((e.event_name === "CreatePolicyVersion" &&
      e.request.setAsDefault === true &&
      e.request["deployWindow.fuseRotation"] === true) ||
      (e.event_name === "DeletePolicyVersion" && e.request["deployWindow.fusePrune"] === true))
  );
}
