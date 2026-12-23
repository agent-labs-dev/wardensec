// LR-11 (critical): Warden's own (Principle 6).

import type { Json } from "../../authority/kernel/strictjson.js";
import {
  canonicalBoundedFuse,
  fuseClockArn,
  isDeployFuse,
  isDeployWindowPolicy,
  isDeployWindowTag,
  WINDOW_TAG_KEY,
} from "../../rules/shared/deploy-window.js";
import type { TrailEvent } from "../event.js";
import { callerIn, hit, type InstallDeploy, type LaneHit, type LaneRuleContext, succeeded } from "./lr-shared.js";

const PUT_POLICY: ReadonlySet<string> = new Set(["PutRolePolicy", "PutUserPolicy", "PutGroupPolicy"]);

// Public identifiers carried by audit events. The action catalogue tests these against every hold.
export const LANE_HOLD_KEYS = Object.freeze([
  "wardensec-held",
  "wardensec-key-held",
  "wardensec:isolated",
  "wardensec:isolation",
  "wardensec:suspended",
  "wardensec-fenced",
  "wardensec-fence-removing",
  "wardensec-perimeter",
  "wardensec-unshared",
]);
const HOLD_KEYS = new Set([...LANE_HOLD_KEYS, "wardensec:owner"]);

function reserved(key: unknown): boolean {
  if (typeof key !== "string") return false;
  const lower = key.toLowerCase();
  return HOLD_KEYS.has(lower) || WINDOW_TAG_KEY.test(lower);
}

function containsHold(tags: Json | undefined): boolean {
  if (Array.isArray(tags)) return tags.some((tag) => reserved(keyOfTag(tag)) || reserved(tag));
  return tags !== null && typeof tags === "object" && Object.keys(tags).some(reserved);
}

function protectedTags(e: TrailEvent): boolean {
  const rp = e.requestParameters;
  if (!rp) return false;
  for (const field of ["tagKeys", "TagKeys", "tagKeysToRemove", "keys"]) {
    const keys = rp.structure(field);
    if (Array.isArray(keys) && keys.some(reserved)) return true;
  }
  for (const tags of [
    rp.structure("tags"),
    rp.structure("Tags"),
    rp.structure("tagSet", "items"),
    rp.structure("tags", "items"),
    rp.structure("tagsToAdd"),
    rp.structure("tagsToRemove"),
  ]) {
    if (containsHold(tags)) return true;
  }
  const specs = rp.structure("tagSpecificationSet", "items");
  if (Array.isArray(specs)) {
    for (const item of specs as readonly Json[]) {
      if (item === null || typeof item !== "object" || Array.isArray(item)) continue;
      if (containsHold((item as { readonly [k: string]: Json }).tags)) return true;
    }
  }
  return false;
}

const SECRET_SUFFIX = /-[A-Za-z0-9]{6}$/;

function queueTarget(value: Json | undefined, region: string, account: string, name: string): boolean {
  if (typeof value !== "string") return false;
  const parsed = /^https?:\/\/([^/]+)\/([^/]+)\/([^/?#]+)$/i.exec(value);
  if (!parsed || parsed[2] !== account || parsed[3] !== name) return false;
  const host = parsed[1]?.toLowerCase();
  return (
    host === "queue.amazonaws.com" ||
    host === `${region}.queue.amazonaws.com` ||
    host === `sqs.${region}.amazonaws.com` ||
    host === `sqs.${region}.api.aws`
  );
}

function touchesOwn(e: TrailEvent, ctx: LaneRuleContext): boolean {
  if (protectedTags(e)) return true;
  const rp = e.requestParameters;
  const d = ctx.installDeploy;
  const owned = (arn: string) =>
    ctx.ownResourceArns.has(arn) ||
    (arn.includes(":logs:") &&
      arn.includes(":log-group:") &&
      ctx.ownResourceArns.has(arn.endsWith(":*") ? arn.slice(0, -2) : `${arn}:*`)) ||
    ctx.ownPrincipalArns.has(arn) ||
    d?.role.has(arn) ||
    d?.fuseClock?.has(arn) ||
    (d && isDeployWindowPolicy(arn, d.partition, d.account, d.hosting));
  const res = e.resources?.structure();
  if (Array.isArray(res)) {
    for (const r of (res as readonly Json[]).slice(0, 64)) {
      if (r === null || typeof r !== "object" || Array.isArray(r)) continue;
      const arn = (r as { readonly [k: string]: Json }).ARN;
      if (typeof arn === "string" && owned(arn)) return true;
    }
  }
  if (!rp) return false;
  for (const field of [
    "resourceArn",
    "resourceARN",
    "roleArn",
    "policyArn",
    "functionName",
    "keyId",
    "targetArn",
    "arn",
  ]) {
    const arn = rp.structure(field);
    if (typeof arn === "string" && owned(arn)) return true;
  }
  const service = e.eventSource.split(".")[0];
  if (service === "iam") {
    if (/^(?:Put|Delete)RolePolicy$/.test(e.eventName) && rp.shaped(/^WardensecFence-[a-f0-9]{12}$/, "policyName"))
      return true;
    if (
      rp.shaped(
        /^arn:aws(?:-[a-z]+)*:iam::\d{12}:policy\/Wardensec-Deploy-(?:Ecs-)?(?:Fuse|(?:Defend-)?[1-9]\d?)$/,
        "policyArn",
      )
    )
      return true;
    const role = rp.structure("roleName");
    if (typeof role === "string" && owned(`arn:${d?.partition ?? "aws"}:iam::${e.account}:role/${role}`)) return true;
  }
  const rule = service === "events" ? (rp.structure("rule") ?? rp.structure("name")) : undefined;
  if (rule === "wardensec-trail") return true;
  const alarms = new Set<string>();
  if (service === "monitoring" || service === "cloudwatch") {
    const names = rp.structure("alarmNames");
    if (Array.isArray(names)) for (const name of names) if (typeof name === "string") alarms.add(name);
    const name = rp.structure("alarmName");
    if (typeof name === "string") alarms.add(name);
    if (alarms.has("wardensec-deadman") || alarms.has("wardensec-deadman-log")) return true;
  }
  const arnService = service === "monitoring" ? "cloudwatch" : service;
  for (const arn of ctx.ownResourceArns) {
    const [, , svc, region, account, ...parts] = arn.split(":");
    if (svc !== arnService || (account && account !== e.account) || (region && region !== (e.awsRegion ?? e.region)))
      continue;
    const resource = parts.join(":");
    if (
      service === "events" &&
      typeof rule === "string" &&
      resource.startsWith("rule/") &&
      resource.endsWith(`/${rule}`)
    )
      return true;
    if (svc === "cloudwatch" && resource.startsWith("alarm:") && alarms.has(resource.slice(6))) return true;
    if (service === "logs" && resource.startsWith("log-group:")) {
      const group = resource.slice("log-group:".length).replace(/:\*$/, "");
      const id = rp.structure("logGroupIdentifier");
      if (
        rp.structure("logGroupName") === group ||
        id === group ||
        (typeof id === "string" && id.replace(/:\*$/, "") === arn.replace(/:\*$/, ""))
      )
        return true;
      continue;
    }
    if (service === "cloudformation") {
      const stack = rp.structure("stackName");
      if (stack === arn || (resource.startsWith("stack/") && stack === resource.split("/")[1])) return true;
      continue;
    }
    if (service === "secretsmanager") {
      const secret = rp.structure("secretId") ?? rp.structure("SecretId");
      if (typeof secret === "string" && resource.startsWith("secret:")) {
        const partial = arn.replace(SECRET_SUFFIX, "");
        if (
          secret === resource.slice(7).replace(SECRET_SUFFIX, "") ||
          secret === partial ||
          secret.replace(SECRET_SUFFIX, "") === partial
        )
          return true;
      }
      continue;
    }
    if (service === "sqs" && region && account) {
      const url = rp.structure("queueUrl") ?? rp.structure("queueURL") ?? rp.structure("QueueUrl");
      if (queueTarget(url, region, account, resource)) return true;
    }
    const field =
      service === "iam"
        ? resource.startsWith("role/")
          ? "roleName"
          : "policyName"
        : service === "s3"
          ? "bucketName"
          : service === "lambda"
            ? "functionName"
            : service === "logs"
              ? "logGroupName"
              : service === "sqs"
                ? "queueName"
                : "name";
    const name = rp.structure(field);
    if (
      typeof name === "string" &&
      (resource === name || resource.endsWith(`/${name}`) || resource.endsWith(`:${name}`))
    )
      return true;
  }
  return false;
}

const CLOUDFORMATION = "cloudformation.amazonaws.com";

// CloudFormation's own session of the install's deploy role: the install's deployment (normalise/events.ts
// isInstallDeploy). The same role's session used directly is judged.
function attested(e: TrailEvent, d: InstallDeploy): boolean {
  return e.userIdentity.type === "AssumedRole" && e.userIdentity.invokedBy === CLOUDFORMATION && callerIn(e, d.role);
}

const tagKeysOf = (v: Json | undefined, key: (x: Json) => Json | undefined): readonly Json[] | null =>
  Array.isArray(v) && v.length > 0 ? (v as readonly Json[]).map((x) => key(x) ?? null) : null;
const keyOfTag = (x: Json): Json | undefined =>
  x !== null && typeof x === "object" && !Array.isArray(x)
    ? ((x as { readonly [k: string]: Json }).key ?? (x as { readonly [k: string]: Json }).Key)
    : undefined;

function windowCall(e: TrailEvent, d: InstallDeploy): boolean {
  const rp = e.requestParameters;
  if (!succeeded(e) || e.eventSource !== "iam.amazonaws.com" || e.account !== d.account) return false;
  if (rp === null) return false;
  const issuer = e.userIdentity.sessionIssuer;
  if (e.userIdentity.type !== "AssumedRole" || issuer?.type !== "Role" || issuer.arn === null) return false;
  if (e.eventName === "CreatePolicyVersion" || e.eventName === "DeletePolicyVersion") {
    const clock = fuseClockArn(d.partition, d.account);
    if (d.hosting === undefined || d.fuseClock?.has(clock) === false || issuer.arn !== clock) return false;
    if (!isDeployFuse(rp.structure("policyArn"), d.partition, d.account, d.hosting)) return false;
    return (
      e.eventName === "DeletePolicyVersion" ||
      (rp.structure("setAsDefault") === true &&
        canonicalBoundedFuse(rp.structure("policyDocument"), Date.parse(e.eventTime ?? "")))
    );
  }
  if (!d.openers.has(issuer.arn)) return false;
  const roleName = rp.structure("roleName");
  if (typeof roleName !== "string" || !d.role.has(`arn:${d.partition}:iam::${d.account}:role/${roleName}`))
    return false;
  const marks = (keys: readonly Json[] | null): boolean =>
    keys?.every((k) => typeof k === "string" && WINDOW_TAG_KEY.test(k)) === true;
  switch (e.eventName) {
    case "AttachRolePolicy":
    case "DetachRolePolicy": {
      return (
        d.hosting !== undefined && isDeployWindowPolicy(rp.structure("policyArn"), d.partition, d.account, d.hosting)
      );
    }
    case "TagRole": {
      const tags = rp.structure("tags");
      return (
        Array.isArray(tags) &&
        tags.length > 0 &&
        tags.every((tag) => isDeployWindowTag(tag, d.partition, d.account, d.hosting))
      );
    }
    case "UntagRole":
      return marks(tagKeysOf(rp.structure("tagKeys"), (x) => x));
    default:
      return false;
  }
}

export function lr11(e: TrailEvent, ctx: LaneRuleContext): readonly LaneHit[] {
  if (callerIn(e, ctx.defendRoleArns)) {
    if (!PUT_POLICY.has(e.eventName) || e.eventSource !== "iam.amazonaws.com") return [];
    return [hit("LR-11", "critical", e, succeeded(e) ? "defend_policy_not_fence" : "defend_policy_refused")];
  }
  if (e.readOnly === true || e.userIdentity.type === "AWSService" || callerIn(e, ctx.ownPrincipalArns)) return [];
  const d = ctx.installDeploy;
  if (d !== undefined && attested(e, d)) return [];
  if (!touchesOwn(e, ctx)) return [];
  // The gate's window calls are shown, never handed off: a window it holds open is the stale alarm's to raise.
  return [
    hit(
      "LR-11",
      d !== undefined && windowCall(e, d) ? "info" : "critical",
      e,
      succeeded(e) ? "own_resource_write" : "own_resource_write_refused",
    ),
  ];
}
