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
import {
  attested,
  callerIn,
  hit,
  type InstallDeploy,
  type LaneHit,
  type LaneRuleContext,
  succeeded,
} from "./lr-shared.js";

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

// The request fields that name a network, load balancer or certificate target. A refused call may carry no `resources`
// list, so its request has to be enough.
const NAMED: Readonly<Record<string, readonly string[]>> = {
  ec2: [
    "groupId",
    "vpcEndpointId",
    "routeTableId",
    "associationId",
    "securityGroupRuleIds.items.securityGroupRuleId",
    // A rule edited in place: one rule or a list, bare or under item(s), as src/verifier/trail-confirm.ts reads it. On
    // EKS the group is the customer's, and the rule's own id is all that says it is Warden's.
    ...["securityGroupRule", "securityGroupRules"].flatMap((list) =>
      ["", ".item", ".items"].map((wrapper) => `${list}${wrapper}.securityGroupRuleId`),
    ),
  ],
  elasticloadbalancing: ["loadBalancerArn", "listenerArn", "ruleArn", "rulePriorities.ruleArn", "targetGroupArn"],
  acm: ["certificateArn"],
};
const RECORD_FIELD = "changeBatch.changes.resourceRecordSet.name";
// Ordinary callers use these on Warden's own resources: a task start opens an interface in a subnet, a controller
// registers a target, an install points the console's service at its targets, a tagger tags, setup writes a record. Only a
// call AWS denied is news here.
const NAMED_DENIED: Readonly<Record<string, readonly string[]>> = {
  ec2: ["vpcId", "subnetId", "resourcesSet.items.resourceId"],
  // A service's target group, and the one a blue/green deployment of it moves to. wardensec-edge-w2-registrations mails
  // the calls that worked.
  ecs: ["loadBalancers.targetGroupArn", "loadBalancers.advancedConfiguration.alternateTargetGroupArn"],
  elasticloadbalancing: ["resourceArns"],
  route53: ["hostedZoneId", "id", RECORD_FIELD],
};
// The group the ledger is echoed to. The inventory lists a log group by its name alone, and Warden's own services write
// to such groups in ordinary work, so these two calls are matched by the name. wardensec-watch-ledger mails the calls
// that worked and leaves the denied ones to this rule.
const LEDGER_CALLS: ReadonlySet<string> = new Set(["DeleteLogGroup", "PutLogGroupDeletionProtection"]);
const LEDGER_GROUP = /^(?:arn:aws[a-z-]*:logs:[a-z0-9-]+:\d{12}:log-group:)?\/wardensec\/ledger\/[a-z2-7]{8}(?::\*)?$/;
const REGISTRATIONS: ReadonlySet<string> = new Set(["RegisterTargets", "DeregisterTargets"]);
const DENIED = /^(?:Client\.)?(?:AccessDenied(?:Exception)?|UnauthorizedOperation)$/;

/** A field's path as a newer EC2 call writes it: the API's own case, with a list's item wrapper left as it is. */
const apiPath = (field: string): readonly string[] =>
  field.split(".").map((key) => (/^items?$/.test(key) ? key : key.charAt(0).toUpperCase() + key.slice(1)));

/** The strings at `path`, through every list on the way, as an EventBridge pattern reads them. */
function textsAt(value: Json | undefined, path: readonly string[]): readonly string[] {
  let at: readonly (Json | undefined)[] = [value];
  const step = (key: string) => {
    at = at.flat().map((v) => (isObject(v) && Object.hasOwn(v, key) ? v[key] : undefined));
  };
  for (const key of path) step(key);
  const found = at.flat();
  // EC2 writes a list of one as { content, tag }.
  at = found;
  step("content");
  return [...found, ...at].filter((v) => typeof v === "string");
}

const isObject = (v: Json | undefined): v is { readonly [k: string]: Json } =>
  v !== undefined && v !== null && typeof v === "object" && !Array.isArray(v);

/** A DNS name as the inventory holds it: a call may write a last dot, capitals or Route 53's octal escapes (\143). */
export const dnsName = (name: string): string =>
  name
    .replace(/\.$/, "")
    .replace(/\\([0-3][0-7]{2})/g, (_, code: string) => String.fromCharCode(Number.parseInt(code, 8)))
    .toLowerCase();

const HOSTED_ZONE = /^Z[A-Z0-9]+$/;

function namesOwnTarget(e: TrailEvent, ctx: LaneRuleContext, owned: (id: string) => boolean | undefined): boolean {
  const service = e.eventSource.split(".")[0] as string;
  const denied = DENIED.test(e.errorCode ?? "");
  if (REGISTRATIONS.has(e.eventName) && !denied) return false;
  if (service === "logs" && denied && LEDGER_CALLS.has(e.eventName)) {
    const rp = e.requestParameters;
    if ((rp?.shaped(LEDGER_GROUP, "logGroupName") ?? rp?.shaped(LEDGER_GROUP, "logGroupIdentifier") ?? null) !== null)
      return true;
  }
  // Any zone can hold a record of the console's name. Where Warden made the zone, only that zone's records are its own,
  // and the zone's id names them. In a customer's zone, which the inventory does not hold, the name is all there is.
  const zoneKnown = service === "route53" && [...ctx.ownResourceArns].some((id) => HOSTED_ZONE.test(id));
  const fields = [NAMED, ...(denied ? [NAMED_DENIED] : [])]
    .flatMap((by) => (Object.hasOwn(by, service) ? (by[service] as readonly string[]) : []))
    .filter((field) => !(zoneKnown && field === RECORD_FIELD));
  if (fields.length === 0) return false;
  const request = e.requestParameters?.structure();
  // Newer EC2 calls sit one level down, in the API's own case: ModifySecurityGroupRulesRequest.GroupId.
  const wrapped = e.requestParameters?.structure(`${e.eventName}Request`);
  return fields.some((field) =>
    [...textsAt(request, field.split(".")), ...textsAt(wrapped, apiPath(field))].some(
      (id) => owned(id) || (service === "route53" && (owned(id.replace("/hostedzone/", "")) || owned(dnsName(id)))),
    ),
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
  if (namesOwnTarget(e, ctx, owned)) return true;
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
