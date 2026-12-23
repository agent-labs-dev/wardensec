import { ECS_TASK, LISTENER_ARN, listenerConfig, sameNetwork, taskNetwork } from "./actions/table.js";
// The Defend records' strict parsers, shared by the verifier, console and scanner.
//
// Every body is strict: an unknown field is refused, every string is bounded and pattern-checked, free text holds no
// control, format or bidi character (the kernel's hasHiddenChar), an ARN is ASCII with no comma, a time is
// `YYYY-MM-DDTHH:MM:SSZ`. A record read from storage must be its own canonical form (the kernel's parseCanonical), so
// the bytes a keeper signed and the bytes the verifier judges are one string. The first fault answers `schema` with
// the path where it was found; the path is a closed member of the field names below, never a value.
//
// What the verifier itself writes (a step op, an inverse rule, a caveat, a refusal) is held to the action table's
// closed lists (actions/table.ts). An act's `action` is read by shape only: the judge refuses an action that is not
// in the catalogue, or a target it does not fit, as `not_allowed` (check 9), not as `schema`.

import { isBase64Url } from "../authority/kernel/body.js";
import { canon, hasHiddenChar, parseCanonical } from "../authority/kernel/canon.js";
import { parseUtcSeconds } from "../authority/kernel/clock.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { CREATION_HISTORY_REGION, HISTORY_HOLDS, type HistoryEvidence } from "../defend/creation-history-contract.js";
import { canonicalHost } from "./actions/fence.js";
import { CAVEATS, DEFEND_ENTRY_KINDS, INVERSE_RULES, REFUSAL_CODES, STEP_OP_IDS } from "./actions/table.js";

export { CAVEATS };

export const DEFEND_CTX = "wardensec.defend.v1";
/** The embedded plan's canonical size cap, and the act body's (the plan plus the header, evidence and note). */
export const MAX_PLAN_BYTES = 24 * 1024;
export const MAX_BODY_BYTES = 32 * 1024;
/** `not_after − created` per class. */
export const MAX_SPAN_S = Object.freeze({ standard: 15 * 60, critical: 60 * 60 });

export const INTENTS = Object.freeze(["apply", "renew", "revert"] as const);
export const CLASSES = Object.freeze(["standard", "critical"] as const);
export type DefendClass = (typeof CLASSES)[number];
export const BLAST_KEYS = Object.freeze([
  "sessions_24h",
  "instances_using_role",
  "functions_using_role",
  "pods_using_role",
  "keys_active",
  "enis",
  "pods_on_node",
  "other_policies_selecting",
  "asg_capacity_change",
  "access_entries",
  "aws_auth_mappings",
  "derived_sessions",
] as const);
export const AWS_TARGET_TYPES = Object.freeze([
  "iam.role",
  "iam.user",
  "iam.access_key",
  "ec2.instance",
  "s3.bucket",
  "eks.access_entry",
  // One address in one of Warden's two WAF block sets.
  "wafv2.ipset",
  // An EBS snapshot and an AMI shared outside the estate. Their ARNs carry no account; `account` is the owner.
  "ec2.snapshot",
  "ec2.image",
  "ecs.task",
  "elbv2.listener",
] as const);
export const K8S_KINDS = Object.freeze(["Pod", "Node", "CronJob"] as const);
export const VERDICTS = Object.freeze(["accepted", "drill_passed", "refused", "expired"] as const);

type Obj = { readonly [key: string]: Json };
export type Parsed<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly reason: "schema"; readonly path: string; readonly detail?: string };

const P = Object.freeze({
  roleArn: /^arn:aws(-[a-z]+)*:iam::[0-9]{12}:role\/[A-Za-z0-9_+=.@/-]{1,192}$/,
  sourceKeyId: /^(AKIA|ASIA)[A-Z0-9]{16}$/,
  actorId: /^a\/[A-Za-z0-9_-]{1,64}$/,
  statementId: /^s\/[A-Za-z0-9_-]{1,64}$/,
  vpc: /^vpc-[0-9a-f]{8,17}$/,
  account: /^[0-9]{12}$/,
  region: /^[a-z]{2}(-[a-z]+)+-[0-9]$/,
  instance: /^[a-z0-9-]{1,16}$/,
  sha256: /^[0-9a-f]{64}$/,
  ulid: /^[0-9A-HJKMNP-TV-Z]{26}$/,
  // ASCII, no comma, no space, no quote: a partition, a service, a region, an account, then the resource.
  arn: /^arn:aws(-[a-z]+)*:[a-z0-9-]{2,20}:([a-z]{2}(-[a-z]+)+-[0-9])?:([0-9]{12}|aws)?:[A-Za-z0-9_+=.@/:-]{1,200}$/,
  uniqueId: /^(AROA|AIDA)[A-Z0-9]{12,28}$/,
  keyId: /^AKIA[A-Z0-9]{16}$/,
  instanceId: /^i-[0-9a-f]{8,17}$/,
  bucket: /^(?!xn--)(?!.*\.\.)[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/,
  cluster: /^[0-9A-Za-z][A-Za-z0-9_-]{0,99}$/,
  dnsLabel: /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/,
  dnsSubdomain: /^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/,
  uuid: /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
  // A closed code read by shape (an action, a step op, an inverse rule, a refusal).
  code: /^[a-z][a-z0-9_]{0,47}$/,
  action: /^(aws|k8s)(\.[a-z0-9_]{1,32}){2,3}$/,
  runId: /^[0-9A-HJKMNP-TV-Z]{26}$/,
  findingId: /^f\/[1-9A-HJ-NP-Za-km-z]{10}$/,
  ruleId: /^V-[0-9]{3}[a-z]?$/,
  // A finding's citation exactly as a run writes it (model Eid | Tid): an evidence id or a CloudTrail event id.
  eid: /^(e\/[1-9A-HJ-NP-Za-km-z]{12}|t\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/,
  subject: /^[A-Za-z0-9_+=.@/:-]{1,256}$/,
  sub: /^[A-Za-z0-9._@:-]{1,128}$/,
  sshsig: /^-----BEGIN SSH SIGNATURE-----\n([A-Za-z0-9+/=]{1,76}\n){1,26}-----END SSH SIGNATURE-----\n?$/,
});

class Fault {
  constructor(
    readonly path: string,
    readonly detail?: string,
  ) {}
}

export function failSchema(path: string, detail?: string): never {
  throw new Fault(path, detail);
}

function obj(v: Json | undefined, path: string, required: readonly string[], optional: readonly string[] = []): Obj {
  if (typeof v !== "object" || v === null || Array.isArray(v)) failSchema(path);
  const o = v as Obj;
  for (const k of Object.keys(o)) if (!required.includes(k) && !optional.includes(k)) failSchema(`${path}.${k}`);
  for (const k of required) if (!Object.hasOwn(o, k)) failSchema(`${path}.${k}`);
  return o;
}

function str(v: Json | undefined, path: string, re: RegExp): string {
  if (typeof v !== "string" || !re.test(v)) failSchema(path);
  return v;
}

function oneOf<const T extends string>(v: Json | undefined, path: string, list: readonly T[]): T {
  if (typeof v !== "string" || !(list as readonly string[]).includes(v)) failSchema(path);
  return v as T;
}

function int(v: Json | undefined, path: string, lo: number, hi: number): number {
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < lo || v > hi) failSchema(path);
  return v;
}

function bool(v: Json | undefined, path: string): boolean {
  if (typeof v !== "boolean") failSchema(path);
  return v;
}

function time(v: Json | undefined, path: string): number {
  const ms = typeof v === "string" ? parseUtcSeconds(v) : null;
  if (ms === null) failSchema(path);
  return ms;
}

/** Free text: 1..max code points, one line, nothing hidden. */
function text(v: Json | undefined, path: string, max: number): string {
  if (typeof v !== "string" || hasHiddenChar(v)) failSchema(path);
  const n = [...v].length;
  if (n < 1 || n > max || v.trim() !== v) failSchema(path);
  return v;
}

function list<T>(v: Json | undefined, path: string, lo: number, hi: number, each: (x: Json, p: string) => T): T[] {
  if (!Array.isArray(v) || v.length < lo || v.length > hi) failSchema(path);
  return (v as readonly Json[]).map((x, i) => each(x, `${path}[${i}]`));
}

function opt<T>(o: Obj, key: string, path: string, read: (v: Json, p: string) => T): T | undefined {
  return Object.hasOwn(o, key) ? read(o[key] as Json, `${path}.${key}`) : undefined;
}

export const MAX_DATA_ITEMS = 64;

/** Bounded open data (step params, prior state): keys by pattern, strings without hidden characters, depth ≤ 4. */
function data(v: Json | undefined, path: string, depth = 0): Json {
  if (depth > 4) failSchema(path);
  if (v === null || typeof v === "boolean") return v;
  if (typeof v === "number") return Number.isSafeInteger(v) ? v : failSchema(path);
  if (typeof v === "string") return v.length <= 2048 && !hasHiddenChar(v) ? v : failSchema(path);
  if (Array.isArray(v)) return list(v, path, 0, MAX_DATA_ITEMS, (x, p) => data(x, p, depth + 1));
  const o = v as Obj;
  const keys = Object.keys(o);
  if (keys.length > 32) failSchema(path);
  for (const k of keys) {
    if (!/^[A-Za-z][A-Za-z0-9_.-]{0,63}$/.test(k)) failSchema(path);
    data(o[k], `${path}.${k}`, depth + 1);
  }
  return o;
}

export function parseChecked<T>(read: () => T): Parsed<T> {
  try {
    return { ok: true, value: read() };
  } catch (e) {
    if (e instanceof Fault) return { ok: false, reason: "schema", path: e.path, ...(e.detail && { detail: e.detail }) };
    throw e;
  }
}

// ---- 3.5.1 DefendTarget

// Each type's ARN by its own pattern: the service, and the resource type it names.
const TARGET_ARN: Readonly<Record<(typeof AWS_TARGET_TYPES)[number], RegExp>> = Object.freeze({
  "iam.role": /^arn:aws(-[a-z]+)*:iam::[0-9]{12}:role\/[A-Za-z0-9_+=.@/-]{1,192}$/,
  "iam.user": /^arn:aws(-[a-z]+)*:iam::[0-9]{12}:user\/[A-Za-z0-9_+=.@/-]{1,192}$/,
  "iam.access_key": /^arn:aws(-[a-z]+)*:iam::[0-9]{12}:user\/[A-Za-z0-9_+=.@/-]{1,192}$/,
  "ec2.instance": /^arn:aws(-[a-z]+)*:ec2:[a-z]{2}(-[a-z]+)+-[0-9]:[0-9]{12}:instance\/i-[0-9a-f]{8,17}$/,
  "s3.bucket": /^arn:aws(-[a-z]+)*:s3:::[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/,
  "eks.access_entry":
    /^arn:aws(-[a-z]+)*:eks:[a-z]{2}(-[a-z]+)+-[0-9]:[0-9]{12}:access-entry\/[A-Za-z0-9_.@/+=-]{1,200}$/,
  "wafv2.ipset":
    /^arn:aws(-[a-z]+)*:wafv2:[a-z]{2}(-[a-z]+)+-[0-9]:[0-9]{12}:(regional|global)\/ipset\/wardensec-block-v[46]\/[0-9a-f-]{36}$/,
  "ec2.snapshot": /^arn:aws(-[a-z]+)*:ec2:[a-z]{2}(-[a-z]+)+-[0-9]::snapshot\/snap-[0-9a-f]{8,17}$/,
  "ecs.task": ECS_TASK,
  "elbv2.listener": LISTENER_ARN,
  "ec2.image": /^arn:aws(-[a-z]+)*:ec2:[a-z]{2}(-[a-z]+)+-[0-9]::image\/ami-[0-9a-f]{8,17}$/,
});

export type DefendTarget = Obj & { readonly cloud: "aws" | "k8s" };

/**
 * `request`: a target as a plan request names it. A role or a user may be named by its ARN alone; the verifier
 * resolves its unique id with its own reads. A scan can name a key by an owner-bound digest. The verifier
 * resolves it against live IAM. Every target of a signed plan or act still carries all of its exact pins.
 */
export function readTarget(v: Json | undefined, path = "target", request = false): DefendTarget {
  const cloud = (v as Obj | null)?.cloud;
  if (cloud === "k8s") {
    const o = obj(v, path, ["cloud", "cluster_arn", "kind", "name", "uid"], ["namespace"]);
    str(o.cluster_arn, `${path}.cluster_arn`, P.arn);
    const kind = oneOf(o.kind, `${path}.kind`, K8S_KINDS);
    opt(o, "namespace", path, (x, p) => str(x, p, P.dnsLabel));
    // A node is cluster-scoped; a pod and a cronjob live in a namespace.
    if ((kind === "Node") === Object.hasOwn(o, "namespace")) failSchema(`${path}.namespace`);
    str(o.name, `${path}.name`, P.dnsSubdomain);
    str(o.uid, `${path}.uid`, P.uuid);
    return o as DefendTarget;
  }
  const o = obj(
    v,
    path,
    ["cloud", "account", "region", "type", "arn"],
    [
      "unique_id",
      "key_id",
      "key_ref",
      "instance_id",
      "bucket",
      "cluster",
      "principal_arn",
      "ipset_id",
      "address",
      "snapshot_id",
      "image_id",
      "tls_before",
      "tls_policy",
      "tls_clients",
    ],
  );
  if (cloud !== "aws") failSchema(`${path}.cloud`);
  const account = str(o.account, `${path}.account`, P.account);
  if (o.region !== "global") str(o.region, `${path}.region`, P.region);
  const type = oneOf(o.type, `${path}.type`, AWS_TARGET_TYPES);
  const arn = str(o.arn, `${path}.arn`, P.arn);
  if (arn.length > 256 || !TARGET_ARN[type].test(arn)) failSchema(`${path}.arn`);
  const [, , , arnRegion, arnAccount] = arn.split(":");
  // A snapshot's and an image's ARN name no account: their own id and region pin them instead.
  const ownerless = type === "ec2.snapshot" || type === "ec2.image";
  if (
    type === "s3.bucket"
      ? arn !== arn.replace(/:::.*$/, `:::${String(o.bucket)}`)
      : ownerless
        ? arnAccount !== "" ||
          arnRegion !== o.region ||
          !arn.endsWith(type === "ec2.snapshot" ? `/${String(o.snapshot_id)}` : `/${String(o.image_id)}`)
        : arnAccount !== account
  ) {
    failSchema(`${path}.arn`);
  }
  if (type === "ec2.instance" && (arnRegion !== o.region || !arn.endsWith(`:instance/${String(o.instance_id)}`))) {
    failSchema(`${path}.arn`);
  }
  // Each type carries exactly the pins it needs: an id that survives a delete and recreate under the same name.
  const pins: Record<(typeof AWS_TARGET_TYPES)[number], readonly string[]> = {
    "iam.role": ["unique_id"],
    "iam.user": ["unique_id"],
    "iam.access_key": ["unique_id", request && Object.hasOwn(o, "key_ref") ? "key_ref" : "key_id"],
    "ec2.instance": ["instance_id"],
    "s3.bucket": ["bucket"],
    "eks.access_entry": ["cluster", "principal_arn"],
    "wafv2.ipset": ["ipset_id", "address"],
    "ec2.snapshot": ["snapshot_id"],
    "ec2.image": ["image_id"],
    "ecs.task": [],
    "elbv2.listener": ["tls_before", "tls_policy", "tls_clients"],
  };
  for (const k of [
    "unique_id",
    "key_id",
    "key_ref",
    "instance_id",
    "bucket",
    "cluster",
    "principal_arn",
    "ipset_id",
    "address",
    "snapshot_id",
    "image_id",
    "tls_before",
    "tls_policy",
    "tls_clients",
  ]) {
    const unpinned = request && k === "unique_id" && (type === "iam.role" || type === "iam.user");
    if (pins[type].includes(k) !== Object.hasOwn(o, k) && !unpinned) failSchema(`${path}.${k}`);
  }
  if (o.unique_id !== undefined) {
    const u = str(o.unique_id, `${path}.unique_id`, P.uniqueId);
    if (u.startsWith("AROA") !== (type === "iam.role")) failSchema(`${path}.unique_id`);
  }
  opt(o, "key_id", path, (x, p) => str(x, p, P.keyId));
  opt(o, "key_ref", path, (x, p) => str(x, p, /^[0-9a-f]{64}:[A-Z0-9]{4}$/));
  opt(o, "instance_id", path, (x, p) => str(x, p, P.instanceId));
  opt(o, "bucket", path, (x, p) => str(x, p, P.bucket));
  opt(o, "cluster", path, (x, p) => str(x, p, P.cluster));
  opt(o, "principal_arn", path, (x, p) => str(x, p, P.arn));
  opt(o, "snapshot_id", path, (x, p) => str(x, p, /^snap-[0-9a-f]{8,17}$/));
  opt(o, "image_id", path, (x, p) => str(x, p, /^ami-[0-9a-f]{8,17}$/));
  if (type === "wafv2.ipset") {
    // The set's own id and region are in its ARN; the address is one canonical host of the set's family.
    const id = str(o.ipset_id, `${path}.ipset_id`, /^[0-9a-f-]{36}$/);
    if (arnRegion !== o.region || !arn.endsWith(`/${id}`)) failSchema(`${path}.arn`);
    const addr = str(o.address, `${path}.address`, /^[0-9a-f.:]{2,39}\/(32|128)$/);
    if (canonicalHost(addr) !== addr || addr.endsWith("/128") !== arn.includes("/wardensec-block-v6/")) {
      failSchema(`${path}.address`);
    }
  }
  if (type === "ecs.task" && (arnRegion !== o.region || /:task\/warden/i.test(arn))) failSchema(path);
  if (type === "elbv2.listener" && (arnRegion !== o.region || listenerConfig(o) === null)) failSchema(path);
  const global = type.startsWith("iam.") || type === "s3.bucket";
  if (global !== (o.region === "global")) failSchema(`${path}.region`);
  return o as DefendTarget;
}

// ---- 3.5.2 DefendEvidence

export function readEvidence(v: Json | undefined, path = "evidence"): Obj {
  if ((v as Obj | null)?.kind === "keeper_statement") {
    const o = obj(v, path, ["kind", "statement"]);
    text(o.statement, `${path}.statement`, 200);
    return o;
  }
  const o = obj(v, path, [
    "kind",
    "run_id",
    "chain_hash",
    "checkpoint",
    "finding_id",
    "rule_id",
    "title",
    "fingerprint",
    "subjects",
    "citations",
    "trail_events",
  ]);
  if (o.kind !== "finding") failSchema(`${path}.kind`);
  str(o.run_id, `${path}.run_id`, P.runId);
  str(o.chain_hash, `${path}.chain_hash`, P.sha256);
  oneOf(o.checkpoint, `${path}.checkpoint`, ["manifest", "rules"]);
  str(o.finding_id, `${path}.finding_id`, P.findingId);
  str(o.rule_id, `${path}.rule_id`, P.ruleId);
  text(o.title, `${path}.title`, 200);
  str(o.fingerprint, `${path}.fingerprint`, P.sha256);
  list(o.subjects, `${path}.subjects`, 1, 16, (x, p) => str(x, p, P.subject));
  list(o.citations, `${path}.citations`, 1, 16, (x, p) => {
    const c = obj(x, p, ["ref", "ahash"]);
    str(c.ref, `${p}.ref`, P.eid);
    return str(c.ahash, `${p}.ahash`, P.sha256);
  });
  list(o.trail_events, `${path}.trail_events`, 0, 8, (x, p) => readEventRef(x, p));
  return o;
}

export interface EventRef {
  readonly account: string;
  readonly region: string;
  readonly event_id: string;
}

function readEventRef(v: Json, p: string): EventRef {
  const e = obj(v, p, ["account", "region", "event_id"]);
  str(e.account, `${p}.account`, P.account);
  str(e.region, `${p}.region`, P.region);
  str(e.event_id, `${p}.event_id`, P.uuid);
  return e as unknown as EventRef;
}

function readItems(
  v: Json | undefined,
  path: string,
  each: (o: Obj, p: string) => void,
  keys: string[],
  request = false,
): Obj[] {
  return list(v, path, 1, 3, (x, p) => {
    const o = obj(x, p, keys);
    str(o.action, `${p}.action`, P.action);
    readTarget(o.target, `${p}.target`, request);
    int(o.time_box_s, `${p}.time_box_s`, 60, 72 * 3600);
    each(o, p);
    return o;
  });
}

function readActRef(o: Obj, path: string): void {
  // `act_ref` is present exactly when the intent names a live act.
  if ((o.intent === "apply") === Object.hasOwn(o, "act_ref")) failSchema(`${path}.act_ref`);
  opt(o, "act_ref", path, (x, p) => str(x, p, P.sha256));
}

// ---- 3.5.3 DefendPlanRequest

export function readPlanRequest(v: Json | undefined, path = "request"): Obj {
  const o = obj(
    v,
    path,
    ["v", "kind", "instance_id", "created", "actor_sub", "intent", "items", "evidence"],
    ["act_ref"],
  );
  if (o.v !== 1) failSchema(`${path}.v`);
  if (o.kind !== "defend.plan") failSchema(`${path}.kind`);
  str(o.instance_id, `${path}.instance_id`, P.instance);
  time(o.created, `${path}.created`);
  str(o.actor_sub, `${path}.actor_sub`, P.sub);
  oneOf(o.intent, `${path}.intent`, INTENTS);
  readActRef(o, path);
  readItems(o.items, `${path}.items`, () => undefined, ["action", "target", "time_box_s"], true);
  readEvidence(o.evidence, `${path}.evidence`);
  return o;
}

// ---- 3.5.4 DefendPlanResult

function readStep(v: Json, p: string, mode: "act" | "response" | "preview"): Obj {
  const withTarget = mode !== "preview";
  const keys = withTarget ? ["i", "op", "account", "region", "resource_arn", "params"] : ["i", "op", "params"];
  const s = obj(v, p, keys);
  int(s.i, `${p}.i`, 0, 23);
  // Response plans bind the operation again at execution. Single acts use the closed operation table.
  if (mode === "response") str(s.op, `${p}.op`, P.code);
  else oneOf(s.op, `${p}.op`, STEP_OP_IDS);
  if (withTarget) {
    str(s.account, `${p}.account`, P.account);
    if (s.region !== "global") str(s.region, `${p}.region`, P.region);
    str(s.resource_arn, `${p}.resource_arn`, P.arn);
  }
  if (typeof s.params !== "object" || s.params === null || Array.isArray(s.params)) failSchema(`${p}.params`);
  data(s.params, `${p}.params`);
  return s;
}

function distinct(xs: readonly string[], path: string): void {
  if (new Set(xs).size !== xs.length) failSchema(path);
}

/** The case and plan bind the same evidence, with no duplicate statements or events. */
export function readBecause(v: Json | undefined, p: string) {
  const b = obj(v, p, ["statement_ids", "events"]);
  const statement = (x: Json, q: string) => str(x, q, P.statementId) as `s/${string}`;
  const statement_ids = list(b.statement_ids, `${p}.statement_ids`, 0, 32, statement);
  const events = list(b.events, `${p}.events`, 0, 32, readEventRef);
  distinct(statement_ids, `${p}.statement_ids`);
  distinct(
    events.map((e) => e.event_id),
    `${p}.events`,
  );
  if (!statement_ids.length && !events.length) failSchema(p);
  return { statement_ids, events };
}

/** Shared by the case, request and plan readers. */
export const recordFields = Object.freeze({ P, obj, str, oneOf, int, bool, time, list, distinct });
export function readPlanBinding(v: Json | undefined, p: string, mode: "act" | "response") {
  const b = obj(v, p, ["target_identity", "forward", "inverse_rule", "class_inputs_sha256"]);
  str(b.target_identity, `${p}.target_identity`, P.subject);
  const fwd = list(b.forward, `${p}.forward`, 1, 24, (x, q) => readStep(x, q, mode));
  for (const [i, s] of fwd.entries()) if (s.i !== i) failSchema(`${p}.forward[${i}].i`);
  if (mode === "response") str(b.inverse_rule, `${p}.inverse_rule`, P.code);
  else oneOf(b.inverse_rule, `${p}.inverse_rule`, INVERSE_RULES);
  str(b.class_inputs_sha256, `${p}.class_inputs_sha256`, P.sha256);
  return { b, fwd };
}

/** The keys of a bound plan item: what a keeper signs (binding) and what is only shown (info). */
const BOUND_ITEM_KEYS = ["action", "target", "time_box_s", "binding", "info", "effective"];

/** One bound item's binding and info: a keeper-signed plan's, and a night watch firing's. */
function readBound(item: Obj, p: string): void {
  const { b, fwd } = readPlanBinding(item.binding, `${p}.binding`, "act");
  const info = obj(item.info, `${p}.info`, ["prior", "inverse_preview", "blast", "caveats"]);
  const t = item.target as Obj;
  if (item.action === "aws.ecs.task.isolate" || t.type === "ecs.task") {
    const step = fwd[0];
    const n = taskNetwork(step?.params);
    if (
      !n ||
      !sameNetwork(n, info.prior) ||
      item.action !== "aws.ecs.task.isolate" ||
      t.type !== "ecs.task" ||
      Number(item.time_box_s) > 3600 ||
      b.target_identity !== t.arn ||
      b.inverse_rule !== "restore_recorded_task_rules" ||
      fwd.length !== 1 ||
      step?.op !== "isolate_task_rules" ||
      step.account !== t.account ||
      step.region !== t.region ||
      step.resource_arn !== t.arn ||
      item.effective !== "partial"
    )
      failSchema(p);
  }
  data(info.prior, `${p}.info.prior`);
  list(info.inverse_preview, `${p}.info.inverse_preview`, 0, 24, (x, q) => readStep(x, q, "preview"));
  const blast = obj(info.blast, `${p}.info.blast`, [], BLAST_KEYS);
  for (const k of Object.keys(blast)) int(blast[k], `${p}.info.blast.${k}`, -100_000, 1_000_000);
  const cav = list(info.caveats, `${p}.info.caveats`, 0, CAVEATS.length, (x, q) => oneOf(x, q, CAVEATS));
  if (new Set(cav).size !== cav.length) failSchema(`${p}.info.caveats`);
  oneOf(item.effective, `${p}.effective`, ["complete", "partial"]);
}

export function readPlanResult(v: Json | undefined, path = "plan"): Obj {
  const o = obj(
    v,
    path,
    [
      "v",
      "plan_id",
      "request_sha256",
      "at",
      "verifier_build",
      "intent",
      "evidence_check",
      "class",
      "quorum",
      "terminal_required",
      "items",
    ],
    ["refusal"],
  );
  if (o.v !== 1) failSchema(`${path}.v`);
  str(o.plan_id, `${path}.plan_id`, P.ulid);
  str(o.request_sha256, `${path}.request_sha256`, P.sha256);
  time(o.at, `${path}.at`);
  str(o.verifier_build, `${path}.verifier_build`, P.sha256);
  oneOf(o.intent, `${path}.intent`, INTENTS);
  str(o.evidence_check, `${path}.evidence_check`, P.code);
  oneOf(o.class, `${path}.class`, CLASSES);
  int(o.quorum, `${path}.quorum`, 1, 2);
  bool(o.terminal_required, `${path}.terminal_required`);
  opt(o, "refusal", path, (x, p) => oneOf(x, p, REFUSAL_CODES));
  readItems(o.items, `${path}.items`, readBound, BOUND_ITEM_KEYS);
  return o;
}

// ---- 3.5.5 DefendActBody, DefendSignature, DefendActRequest

const NONCE = (x: Json | undefined, p: string): string => {
  if (!isBase64Url(x) || x.length < 22 || x.length > 64) failSchema(p);
  return x as string;
};

function readHeader(o: Obj, path: string, kind: string): { created: number; not_after: number } {
  if (o.v !== 1) failSchema(`${path}.v`);
  if (o.ctx !== DEFEND_CTX) failSchema(`${path}.ctx`);
  if (o.kind !== kind) failSchema(`${path}.kind`);
  str(o.instance_id, `${path}.instance_id`, P.instance);
  str(o.hub_account_id, `${path}.hub_account_id`, P.account);
  const created = time(o.created, `${path}.created`);
  const not_after = time(o.not_after, `${path}.not_after`);
  if (not_after <= created) failSchema(`${path}.not_after`);
  NONCE(o.nonce, `${path}.nonce`);
  text(o.note, `${path}.note`, 200);
  return { created, not_after };
}

export function readActBody(v: Json | undefined, path = "body"): Obj {
  // `ctx` first, so a body signed for another domain (an authority record, a run request) is named for its ctx.
  if ((v as Obj | null)?.ctx !== DEFEND_CTX) failSchema(`${path}.ctx`);
  const o = obj(
    v,
    path,
    [
      "v",
      "ctx",
      "kind",
      "instance_id",
      "hub_account_id",
      "created",
      "not_after",
      "nonce",
      "note",
      "intent",
      "drill",
      "plan",
      "evidence",
      "class",
    ],
    ["act_ref"],
  );
  const { created, not_after } = readHeader(o, path, "defend.act");
  oneOf(o.intent, `${path}.intent`, INTENTS);
  readActRef(o, path);
  bool(o.drill, `${path}.drill`);
  const cls = oneOf(o.class, `${path}.class`, CLASSES);
  if ((not_after - created) / 1000 > MAX_SPAN_S[cls]) failSchema(`${path}.not_after`);
  const plan = readPlanResult(o.plan, `${path}.plan`);
  if (Buffer.byteLength(canon(plan), "utf8") > MAX_PLAN_BYTES) failSchema(`${path}.plan`);
  if (plan.intent !== o.intent) failSchema(`${path}.plan.intent`);
  if (plan.refusal !== undefined) failSchema(`${path}.plan.refusal`);
  readEvidence(o.evidence, `${path}.evidence`);
  return o;
}

// ---- ((2)): a night watch firing's act body. A keeper signed the order; the verifier derives this body
// from that order and its own decision, writes it on the `standing_fired` entry, and the act's sessions bind to it as
// they bind to a keeper's body. It names the order, the night, the trigger event and the decision it was judged on,
// and exactly one bound item: one target, one action, its own time box.

export const FIRING_KIND = "defend.firing";
/**
 * The actions a firing may take: night watch's three (standing/derive.ts), and the two fences a managed template may
 * meet an existing caller with (standing/template-binders.ts).
 */
export const FIRING_ACTIONS = Object.freeze([
  "aws.iam.access_key.deactivate",
  "aws.iam.user.quarantine",
  "aws.iam.role.quarantine",
  "aws.iam.role.fence",
  "aws.iam.user.fence",
] as const);
/**
 * The identities a firing never acts on, as the act role's own IAM deny (NeverSelf) refuses them: Warden's own roles
 * and users, and AWS's reserved roles (Identity Center's permission sets, service-linked roles). Held `protected`.
 */
export const NEVER_ACTED_ON =
  /^arn:aws(?:-[a-z]+)*:iam::[0-9]{12}:(?:role\/OrganizationAccountAccessRole$|(?:role|user)\/(?:(?:aws-reserved|aws-service-role|wardensec)\/|(?:.*\/)?[Ww]ardensec-))/;
const NIGHT = /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/;

export function readFiringBody(v: Json | undefined, path = "firing"): Obj {
  if ((v as Obj | null)?.ctx !== DEFEND_CTX) failSchema(`${path}.ctx`);
  const o = obj(v, path, [
    "v",
    "ctx",
    "kind",
    "instance_id",
    "hub_account_id",
    "created",
    "order",
    "night",
    "trigger",
    "decision_sha256",
    "role",
    "intent",
    "drill",
    "class",
    "plan",
  ]);
  if (o.v !== 1) failSchema(`${path}.v`);
  if (o.kind !== FIRING_KIND) failSchema(`${path}.kind`);
  str(o.instance_id, `${path}.instance_id`, P.instance);
  str(o.hub_account_id, `${path}.hub_account_id`, P.account);
  time(o.created, `${path}.created`);
  str(o.order, `${path}.order`, P.sha256);
  str(o.night, `${path}.night`, NIGHT);
  const t = obj(o.trigger, `${path}.trigger`, ["event_id", "sha256"], ["history_binding"]);
  str(t.event_id, `${path}.trigger.event_id`, P.uuid);
  str(t.sha256, `${path}.trigger.sha256`, P.sha256);
  opt(t, "history_binding", path, (x, p) => str(x, p, P.sha256));
  str(o.decision_sha256, `${path}.decision_sha256`, P.sha256);
  oneOf(o.role, `${path}.role`, ["offspring", "origin"]);
  if (o.intent !== "apply") failSchema(`${path}.intent`);
  if (o.drill !== false) failSchema(`${path}.drill`);
  oneOf(o.class, `${path}.class`, CLASSES);
  const plan = obj(o.plan, `${path}.plan`, ["items"]);
  const items = readItems(plan.items, `${path}.plan.items`, readBound, BOUND_ITEM_KEYS);
  if (items.length !== 1) failSchema(`${path}.plan.items`);
  oneOf(items[0]?.action, `${path}.plan.items[0].action`, FIRING_ACTIONS);
  if (Buffer.byteLength(canon(o), "utf8") > MAX_BODY_BYTES) failSchema(path);
  return o;
}

export function readSignature(v: Json | undefined, path = "sig"): Obj {
  if ((v as Obj | null)?.kind === "sshsig") {
    const o = obj(v, path, ["kind", "credential_id", "sshsig"]);
    b64u(o.credential_id, `${path}.credential_id`, 16, 1366);
    if (typeof o.sshsig !== "string" || o.sshsig.length > 2048 || !P.sshsig.test(o.sshsig))
      failSchema(`${path}.sshsig`);
    return o;
  }
  const o = obj(v, path, ["kind", "credential_id", "authenticator_data", "client_data_json", "signature"]);
  if (o.kind !== "webauthn") failSchema(`${path}.kind`);
  b64u(o.credential_id, `${path}.credential_id`, 16, 1366);
  b64u(o.authenticator_data, `${path}.authenticator_data`, 50, 2048);
  b64u(o.client_data_json, `${path}.client_data_json`, 50, 4096);
  b64u(o.signature, `${path}.signature`, 64, 1024);
  return o;
}

function b64u(v: Json | undefined, path: string, lo: number, hi: number): string {
  if (!isBase64Url(v) || v.length < lo || v.length > hi) failSchema(path);
  return v as string;
}

export interface ActRequest {
  readonly body: Obj;
  /** The body's canonical text: the exact bytes every signature covers. */
  readonly body_c14n: string;
  readonly sigs: readonly Obj[];
}

/** An act request as stored: its own canonical form, `{body, sigs}`, one to four signatures with distinct credentials. */
export function parseActRequest(stored: string): Parsed<ActRequest> {
  return parseChecked(() => readActRequest(canonical(stored, "request"), "request"));
}

function readActRequest(v: Json | undefined, path: string): ActRequest {
  const o = obj(v, path, ["body", "sigs"]);
  const body = readActBody(o.body, `${path}.body`);
  const sigs = list(o.sigs, `${path}.sigs`, 1, 4, (x, p) => readSignature(x, p));
  if (new Set(sigs.map((s) => s.credential_id)).size !== sigs.length) failSchema(`${path}.sigs`);
  // The whole is canonical, so the body's canonical text is the substring a keeper signed.
  const body_c14n = canon(body);
  if (Buffer.byteLength(body_c14n, "utf8") > MAX_BODY_BYTES) failSchema(`${path}.body`);
  return Object.freeze({ body, body_c14n, sigs: Object.freeze(sigs) });
}

function canonical(stored: string, path: string): Json {
  if (typeof stored !== "string" || stored.length > 64 * 1024) failSchema(path);
  const parsed = parseCanonical(stored);
  if (!parsed.ok) failSchema(path);
  return parsed.value;
}

/** Parses a stored canonical record with one of the readers above. */
export function parseStored(stored: string, read: (v: Json, path: string) => Obj, path: string): Parsed<Obj> {
  return parseChecked(() => read(canonical(stored, path), path));
}

// ---- 3.5.6 DefendProposal, 3.5.7 DefendVerdict

export function readProposal(v: Json | undefined, path = "proposal"): Obj {
  const o = obj(v, path, ["v", "kind", "instance_id", "created", "order", "run_id", "finding_id", "events"]);
  if (o.v !== 1) failSchema(`${path}.v`);
  if (o.kind !== "defend.proposal") failSchema(`${path}.kind`);
  str(o.instance_id, `${path}.instance_id`, P.instance);
  time(o.created, `${path}.created`);
  str(o.order, `${path}.order`, P.sha256);
  str(o.run_id, `${path}.run_id`, P.runId);
  str(o.finding_id, `${path}.finding_id`, P.findingId);
  list(o.events, `${path}.events`, 1, 2, readEventRef);
  return o;
}

export function readVerdict(v: Json | undefined, path = "verdict"): Obj {
  const o = obj(v, path, ["v", "act_hash", "verdict", "at"], ["why", "act12"]);
  if (o.v !== 1) failSchema(`${path}.v`);
  const h = str(o.act_hash, `${path}.act_hash`, P.sha256);
  const verdict = oneOf(o.verdict, `${path}.verdict`, VERDICTS);
  // A refusal says why; nothing else does.
  if ((verdict === "refused") !== Object.hasOwn(o, "why")) failSchema(`${path}.why`);
  opt(o, "why", path, (x, p) => oneOf(x, p, REFUSAL_CODES));
  if (Object.hasOwn(o, "act12") && o.act12 !== h.slice(0, 12)) failSchema(`${path}.act12`);
  time(o.at, `${path}.at`);
  return o;
}

// ----: the Defend cancel (WDD1) and the mailed confirmation (WDDC). Shapes shared with the signer page
// (src/signer/page.ts DEFEND_CANCEL_KEYS, DEFEND_CONFIRM_KEYS).

export function readCancel(v: Json | undefined, path = "cancel"): Obj {
  if ((v as Obj | null)?.ctx !== DEFEND_CTX) failSchema(`${path}.ctx`);
  const o = obj(v, path, [
    "v",
    "ctx",
    "kind",
    "instance_id",
    "hub_account_id",
    "created",
    "not_after",
    "nonce",
    "note",
    "act_hash",
  ]);
  readHeader(o, path, "defend.cancel");
  str(o.act_hash, `${path}.act_hash`, P.sha256);
  return o;
}

export function readConfirm(v: Json | undefined, path = "confirm", words?: readonly string[]): Obj {
  const o = obj(v, path, ["v", "kind", "hub_account", "instance", "act_hash", "words", "not_after"]);
  if (o.v !== 1) failSchema(`${path}.v`);
  if (o.kind !== "defend.confirm") failSchema(`${path}.kind`);
  str(o.hub_account, `${path}.hub_account`, P.account);
  str(o.instance, `${path}.instance`, P.instance);
  str(o.act_hash, `${path}.act_hash`, P.sha256);
  list(o.words, `${path}.words`, 4, 4, (x, p) =>
    words === undefined ? str(x, p, /^[a-z]{3,8}$/) : oneOf(x, p, words),
  );
  time(o.not_after, `${path}.not_after`);
  return o;
}

// ---- DefendEntry (the undo ledger) and DefendHead

/** The one mode each call's credential is issued in. */
export const SESSION_MODES = Object.freeze(["observe", "prepare", "dryrun", "act", "revert", "confirm"] as const);
export type SessionMode = (typeof SESSION_MODES)[number];
export const DELIVERIES = Object.freeze(["eventbridge", "lookup", "proposal"] as const);
export const PAUSED_BY = Object.freeze(["keeper", "deviation", "tamper"] as const);
/** The kinds that carry the timings `t`. */
export const TIMED_KINDS = Object.freeze(["accepted", "applied", "read_back_ok", "reverted"] as const);
/** The kinds that are an act's final ledger verdict: the decided index. */
export const DECIDING_KINDS = Object.freeze(["accepted", "refused", "drill_passed"] as const);
/** Why a standing order's matching event was held for a keeper (firing.ts `HoldReason`). */
export const HOLD_REASONS = Object.freeze([
  "not_in_may_contain",
  "crown_jewel_account",
  "management_account",
  "node_may_be_reclaimed",
  "partial",
  "class_below_judge",
  "known_bad_not_reproved",
  "inventory_unavailable",
  "coverage_incomplete",
  "budget",
  "store_failed",
  // Night watch: the origin not in may_contain, a protected identity, an offspring used since it was made or whose use
  // cannot be read, the targets cap, a login profile on an older user, a creator on the order's automation list.
  "origin",
  "protected",
  "target_used",
  "use_unknown",
  "targets_cap",
  "not_offspring",
  "automation",
  // A creator with history (not unusual by the sweep's baselines), or one whose history cannot be read.
  "creator_usual",
  "creator_unknown",
  // A night watch target the verifier cannot carry out (no act path, or a target it cannot pin); held for a keeper,
  // never recorded as acted.
  "act_unavailable",
  // A night watch firing under a license without `defend`; held for a keeper, never bound to an act
  // (verifier/license.ts `firing`).
  "unlicensed",
  // A managed order (standing/managed.ts): its bundled template is not the one signed, its own bounds pass the
  // template's, the clause cannot judge the call, the target is on an excluded path, or the evidence a name needs is
  // unread.
  "template_changed",
  "order_bounds",
  "clause_unknown",
  "excluded",
  "evidence_unread",
] as const);
/** The kinds that name a CloudTrail event; the first three must. */
const EVENT_KINDS = ["standing_fired", "held_firing", "rehearsal_match", "firing_confirmed", "firing_contradicted"];
/** The kinds that are a step written ahead: they carry the call and the live prior the inverse restores. */
const INTENT_KINDS = ["intent", "revert_intent"];
/** People's live items at most: plans, the follow clause and single acts. A standing order's act never counts here. */
export const MAX_PEOPLE_ACTIVE = 50;
/** Standing orders' live acts at most, estate-wide, in a pool of their own, so a swarm never starves a person's plan. */
export const MAX_ORDER_ACTIVE = 100;
export const MAX_ACTIVE = MAX_PEOPLE_ACTIVE + MAX_ORDER_ACTIVE;
/** An act's items are 0..2; a plan's steps are items 1..60 (plan/challenge.ts `stepRef`, `plan12.n`). */
export const MAX_ITEM = 60;
/**
 * A signed plan's follow item `k` is ledger item `plan12.(FOLLOW_ITEM_BASE + k)`, one of the plan's own items, so
 * "Undo this plan" and "Renew this plan" cover it; k runs 1..MAX_FOLLOW_ITEMS (plan/records.ts MAX_FOLLOW_TARGETS).
 */
export const FOLLOW_ITEM_BASE = 100;
export const MAX_FOLLOW_ITEMS = 60;
/** A ledger item number: an act's or a plan step's (0..MAX_ITEM), or a follow item's (above FOLLOW_ITEM_BASE). */
function itemNo(v: Json | undefined, path: string, lo = 0): number {
  if (typeof v === "number" && v > FOLLOW_ITEM_BASE)
    return int(v, path, FOLLOW_ITEM_BASE + 1, FOLLOW_ITEM_BASE + MAX_FOLLOW_ITEMS);
  return int(v, path, lo, MAX_ITEM);
}
/** The ledger's sequence numbers are the 12-digit key under `defend/ledger/`. */
export const MAX_SEQ = 999_999_999_999;

const E = Object.freeze({
  act12: /^[0-9a-f]{12}$/,
  // wd-<mode letter>-<act32> (AWS), wd-<mode letter>-<plan ULID> (observe), wd-<mode letter>-<act12>-<uid32> (k8s).
  sessionName: /^wd-[oxdarc]-([0-9a-f]{32}|[0-9A-HJKMNP-TV-Z]{26}|[0-9a-f]{12}-[0-9a-f]{32})$/,
  sourceIdentity: /^wd-defend-([0-9a-f]{32}|[0-9A-HJKMNP-TV-Z]{26})$/,
  sessionKey: /^ASIA[A-Z0-9]{16}$/,
  requestId: /^[A-Za-z0-9-]{1,64}$/,
  // "ok", "already", or the AWS or Kubernetes error code the call answered (a closed shape, never free text).
  outcome: /^[A-Za-z][A-Za-z0-9.]{1,63}$/,
});

function readSession(v: Json | undefined, path: string): Obj {
  const s = obj(v, path, ["role_arn", "session_name", "source_identity", "access_key_id", "mode", "expires"]);
  str(s.role_arn, `${path}.role_arn`, P.arn);
  str(s.session_name, `${path}.session_name`, E.sessionName);
  str(s.source_identity, `${path}.source_identity`, E.sourceIdentity);
  str(s.access_key_id, `${path}.access_key_id`, E.sessionKey);
  oneOf(s.mode, `${path}.mode`, SESSION_MODES);
  time(s.expires, `${path}.expires`);
  return s;
}

function readCall(v: Json | undefined, path: string, intent: boolean): Obj {
  const c = obj(
    v,
    path,
    ["item", "step", "op", "account", "region", "resource_arn", "params", "session"],
    intent ? ["recorded_prior"] : ["aws_request_id", "outcome"],
  );
  itemNo(c.item, `${path}.item`);
  int(c.step, `${path}.step`, 0, 23);
  oneOf(c.op, `${path}.op`, STEP_OP_IDS);
  str(c.account, `${path}.account`, P.account);
  if (c.region !== "global") str(c.region, `${path}.region`, P.region);
  str(c.resource_arn, `${path}.resource_arn`, P.arn);
  if (typeof c.params !== "object" || c.params === null || Array.isArray(c.params)) failSchema(`${path}.params`);
  data(c.params, `${path}.params`);
  opt(c, "recorded_prior", path, (x, p) => data(x, p));
  readSession(c.session, `${path}.session`);
  opt(c, "aws_request_id", path, (x, p) => str(x, p, E.requestId));
  opt(c, "outcome", path, (x, p) => str(x, p, E.outcome));
  return c;
}

export function readHistoryEvidence(v: Json, account: Json | undefined, path: string): HistoryEvidence {
  const h = obj(v, path, ["account", "generation", "reason", "trigger_at", "trigger_sha256", "creator"]);
  if (str(h.account, path, P.account) !== account) failSchema(path);
  str(h.trigger_sha256, path, P.sha256);
  int(h.trigger_at, path, 0, Number.MAX_SAFE_INTEGER);
  if (h.creator !== null) str(h.creator, path, /^[0-9a-f]{32}$/);
  if (h.reason !== null) oneOf(h.reason, path, HISTORY_HOLDS);
  if (h.generation !== null) {
    const ref = obj(h.generation, path, ["number", "attempt", "sha256"]);
    int(ref.number, path, 1, Number.MAX_SAFE_INTEGER);
    str(ref.sha256, path, P.sha256);
    str(ref.attempt, path, P.uuid);
  } else if (h.reason !== "no_generation" && h.reason !== "unreadable") failSchema(path);
  return h as unknown as HistoryEvidence;
}

/**
 * One undo-ledger entry as stored: `hash` is SHA-256 of the canonical entry without it (checked by the ledger, not
 * here). Every entry carries `verifier_build` and `drill`; a refusal says why and nothing else does; only `accepted`
 * carries the request, and its `drill` is the body's; the timings ride only on the four timed kinds.
 */
export function readEntry(v: Json | undefined, path = "entry"): Obj {
  const o = obj(
    v,
    path,
    ["v", "seq", "prev_hash", "at", "verifier_build", "drill", "kind", "authority_anchor", "hash"],
    [
      "act",
      "act_hash",
      "request",
      "matches_suggestion",
      "order",
      "delivery",
      "event",
      "hold",
      "call",
      "expires_at",
      "bridge",
      "request_hash",
      "refusal",
      "pause",
      "t",
      "plan",
      "cursor",
      "step",
      "done",
      "firing",
      "follow",
      "task",
    ],
  );
  if (o.v !== 1) failSchema(`${path}.v`);
  int(o.seq, `${path}.seq`, 0, MAX_SEQ);
  str(o.prev_hash, `${path}.prev_hash`, P.sha256);
  time(o.at, `${path}.at`);
  str(o.verifier_build, `${path}.verifier_build`, P.sha256);
  const drill = bool(o.drill, `${path}.drill`);
  const kind = oneOf(o.kind, `${path}.kind`, DEFEND_ENTRY_KINDS);
  const a = obj(o.authority_anchor, `${path}.authority_anchor`, ["head", "hash", "count", "seq"]);
  str(a.head, `${path}.authority_anchor.head`, P.sha256);
  str(a.hash, `${path}.authority_anchor.hash`, P.sha256);
  int(a.count, `${path}.authority_anchor.count`, 0, MAX_SEQ);
  int(a.seq, `${path}.authority_anchor.seq`, 0, MAX_SEQ);
  str(o.hash, `${path}.hash`, P.sha256);
  // `act` is the first 12 hex of `act_hash`, and the one is never without the other.
  if (Object.hasOwn(o, "act") !== Object.hasOwn(o, "act_hash")) failSchema(`${path}.act`);
  const h = opt(o, "act_hash", path, (x, p) => str(x, p, P.sha256));
  if (h !== undefined && str(o.act, `${path}.act`, E.act12) !== h.slice(0, 12)) failSchema(`${path}.act`);
  if ((DECIDING_KINDS as readonly string[]).includes(kind) && h === undefined) failSchema(`${path}.act_hash`);
  // (4): a refusal embeds the request it refused when that request parses, so the scanner can judge it again.
  if (kind === "accepted" ? !Object.hasOwn(o, "request") : kind !== "refused" && Object.hasOwn(o, "request")) {
    failSchema(`${path}.request`);
  }
  const req = opt(o, "request", path, (x, p) => readActRequest(x, p));
  // A firing's act rides on its `standing_fired` entry: the body, its hash and its box, together or not at all.
  const firing = Object.hasOwn(o, "firing");
  if (firing && kind !== "standing_fired") failSchema(`${path}.firing`);
  if (kind === "standing_fired" && firing !== (h !== undefined)) failSchema(`${path}.act_hash`);
  if (kind === "standing_fired" && firing !== Object.hasOwn(o, "expires_at")) failSchema(`${path}.expires_at`);
  opt(o, "firing", path, (x, p) => readFiringBody(x, p));
  if (kind === "accepted" && req !== undefined && req.body.drill !== drill) failSchema(`${path}.drill`);
  // The verifier's own answer rides on every accepted act, and on nothing else.
  if ((kind === "accepted") !== Object.hasOwn(o, "matches_suggestion")) failSchema(`${path}.matches_suggestion`);
  opt(o, "matches_suggestion", path, (x, p) => bool(x, p));
  opt(o, "order", path, (x, p) => str(x, p, P.sha256));
  opt(o, "delivery", path, (x, p) => oneOf(x, p, DELIVERIES));
  const hasEvent = Object.hasOwn(o, "event");
  if ((EVENT_KINDS.slice(0, 3).includes(kind) && !hasEvent) || (!EVENT_KINDS.includes(kind) && hasEvent)) {
    failSchema(`${path}.event`);
  }
  opt(o, "event", path, (x, p) => {
    const e = obj(x, p, ["account", "region", "event_id", "event_time", "sha256"], ["history"]);
    if (Object.hasOwn(e, "history") && !EVENT_KINDS.slice(0, 3).includes(kind)) failSchema(`${p}.history`);
    str(e.account, `${p}.account`, P.account);
    str(e.region, `${p}.region`, P.region);
    str(e.event_id, `${p}.event_id`, P.uuid);
    time(e.event_time, `${p}.event_time`);
    opt(e, "history", p, (h, hp) => {
      if (e.region !== CREATION_HISTORY_REGION) failSchema(hp);
      if (readHistoryEvidence(h, e.account, hp).reason !== null && kind === "standing_fired") failSchema(hp);
    });
    return str(e.sha256, `${p}.sha256`, P.sha256);
  });
  // A held firing may say why (the held page and the keepers' mail read it); nothing else carries a reason. A held
  // firing says why it held; a rehearsal match may say why it would have held (the rehearsal report), and carries nothing
  // when it would have acted.
  if (Object.hasOwn(o, "hold") && kind !== "held_firing" && kind !== "rehearsal_match") failSchema(`${path}.hold`);
  opt(o, "hold", path, (x, p) => oneOf(x, p, HOLD_REASONS));
  const intent = INTENT_KINDS.includes(kind);
  if (intent && !Object.hasOwn(o, "call")) failSchema(`${path}.call`);
  opt(o, "call", path, (x, p) => readCall(x, p, intent));
  opt(o, "expires_at", path, (x, p) => time(x, p));
  if (kind === "revert_accepted") str(o.request_hash, `${path}.request_hash`, P.sha256);
  else if (kind === "renewed") opt(o, "request_hash", path, (x, p) => str(x, p, P.sha256));
  else if (Object.hasOwn(o, "request_hash")) failSchema(`${path}.request_hash`);
  if (kind === "revert_accepted" && (h === undefined || drill)) failSchema(path);
  if (Object.hasOwn(o, "bridge") && (kind !== "renewed" || o.bridge !== true)) failSchema(`${path}.bridge`);
  if ((kind === "refused") !== Object.hasOwn(o, "refusal")) failSchema(`${path}.refusal`);
  opt(o, "refusal", path, (x, p) => oneOf(x, p, REFUSAL_CODES));
  if ((kind === "paused") !== Object.hasOwn(o, "pause")) failSchema(`${path}.pause`);
  opt(o, "pause", path, (x, p) => readPause(x, p));
  readPlanFields(o, kind, h, path);
  // A follow firing's record rides on its `follow_fired` entry, and its keeper task on `keeper_task`.
  if ((kind === "follow_fired") !== Object.hasOwn(o, "follow")) failSchema(`${path}.follow`);
  if ((kind === "keeper_task") !== Object.hasOwn(o, "task")) failSchema(`${path}.task`);
  if ((kind === "follow_fired" || kind === "keeper_task") && h === undefined) failSchema(`${path}.act_hash`);
  opt(o, "follow", path, (x, p) => readFollowFired(x, p));
  opt(o, "task", path, (x, p) => readKeeperTask(x, p));
  if (Object.hasOwn(o, "t") && !(TIMED_KINDS as readonly string[]).includes(kind)) failSchema(`${path}.t`);
  opt(o, "t", path, (x, p) => {
    const t = obj(x, p, ["judge_ms", "hands_ms", "read_back_ms"]);
    int(t.judge_ms, `${p}.judge_ms`, 0, 3_600_000);
    int(t.hands_ms, `${p}.hands_ms`, 0, 3_600_000);
    return t.read_back_ms === null ? null : int(t.read_back_ms, `${p}.read_back_ms`, 0, 3_600_000);
  });
  return o;
}

// ----: the plan kinds. Every field is a closed value, a number or a pattern-checked id.

export const PLAN_TRANCHES = Object.freeze(["now", "held"] as const);
/** A step started: a tranche's step, or a follow item, which runs as the plan's item `FOLLOW_ITEM_BASE + k`. */
export const PLAN_CURSOR_TRANCHES = Object.freeze([...PLAN_TRANCHES, "follow"] as const);
/** One step's outcome (closed list, and stops and expiry). */
export const PLAN_STEP_OUTCOMES = Object.freeze([
  "applied",
  "already",
  "target_gone",
  "not_confirmed",
  "target_changed",
  "class_rose",
  "protected_now",
  "held_cap",
  "failed",
  "not_started",
  "expired",
] as const);
export type PlanStepOutcome = (typeof PLAN_STEP_OUTCOMES)[number];
/** What stops a plan's remaining steps ("Stops"). */
export const PLAN_STOPS = Object.freeze([
  "undo_approved",
  "paused",
  "ledger_tampered",
  "policy_tampered",
  "isolation_group_tampered",
  "enclave_unhealthy",
] as const);
export type PlanStop = (typeof PLAN_STOPS)[number];
/** Why a step ended as it did, beyond the outcome: a stop, the cap it waits on, or a step the ledger would not take. */
export const PLAN_STEP_WHY = Object.freeze([
  ...PLAN_STOPS,
  "live_items",
  "live_items_per_account",
  "live_acts_per_target",
  "not_allowed",
] as const);
/** The class fact that rose after T0 (`class_rose`), restated from the action table's CLASS_RAISES, which this module
 * cannot import (parse.test holds the two equal).
 */
export const PLAN_CLASS_ROSE_WHY = Object.freeze([
  "raised_by_settings",
  "crown_jewel_account",
  "not_a_subject",
  "keeper_statement",
  "live_cap",
  "cluster_node",
  "node_may_be_reclaimed",
  "console_signin",
  "multi_key_24h",
  "workload_consumer",
  "used_outside_estate",
] as const);
export type PlanClassRoseWhy = (typeof PLAN_CLASS_ROSE_WHY)[number];
/** The signed set that now protects a target (`protected_now`), one per judge/protect.ts PROTECTED_SOURCES. */
export const PLAN_PROTECTED_WHY = Object.freeze([
  "protected_wardensec",
  "protected_deploy",
  "protected_installer",
  "protected_customer",
  "protected_breakglass",
  "protected_deploy_assumers",
  "protected_instances",
  "protected_buckets",
  "protected_k8s_uids",
] as const);
export type PlanProtectedWhy = (typeof PLAN_PROTECTED_WHY)[number];
export type PlanStepWhy = (typeof PLAN_STEP_WHY)[number] | PlanClassRoseWhy | PlanProtectedWhy;
/**
 * What changed after the case's T0 that a case actor made, or nobody can attribute yet (attacker churn): a class fact
 * that would have raised the step, a live reading that would have protected it, a squatted offspring name, the
 * identity deleted and recreated under its name. A step carries them on its outcome; it ran as signed.
 */
export const PLAN_CHURN_WHAT = Object.freeze([
  ...PLAN_CLASS_ROSE_WHY,
  "deploy_assumer_unsigned",
  "name_looks_ours",
  "identity_recreated",
] as const);
export type PlanChurnWhat = (typeof PLAN_CHURN_WHAT)[number];
/** The outcomes of a step that ran, the only ones that carry churn. */
export const CHURN_OUTCOMES: readonly PlanStepOutcome[] = Object.freeze([
  "applied",
  "already",
  "failed",
  "not_confirmed",
]);
/** The most throttle wait one step can record: its whole retry budget (plan/retry.ts STEP_RETRY_MS). */
export const MAX_THROTTLE_MS = 60_000;
export const PLAN_STATES = Object.freeze(["complete", "partial", "failed", "expired_unexecuted"] as const);
export type PlanState = (typeof PLAN_STATES)[number];
const PLAN_FIELD = Object.freeze({
  plan_accepted: "plan",
  plan_cursor: "cursor",
  plan_step_outcome: "step",
  plan_done: "done",
} as Record<string, string>);
/** The outcomes that must say why. */
const WHY_REQUIRED: readonly string[] = ["held_cap", "not_started", "class_rose", "protected_now"];

function ascending(ns: readonly number[], path: string): void {
  for (let i = 1; i < ns.length; i++) if ((ns[i] as number) <= (ns[i - 1] as number)) failSchema(`${path}[${i}]`);
}

/**
 * The plan kinds' fields: each kind carries its own one (`plan`, `cursor`, `step`, `done`) and no other kind carries
 * any; each names the plan by `act_hash` (the plan hash). A tranche taken and a step started carry `expires_at` (the
 * plan's, and the step's box end); `forward` is the step's bound calls, each an op the action table holds.
 */
function readPlanFields(o: Obj, kind: string, h: string | undefined, path: string): void {
  for (const [k, field] of Object.entries(PLAN_FIELD)) {
    if ((kind === k) !== Object.hasOwn(o, field)) failSchema(`${path}.${field}`);
  }
  const field = PLAN_FIELD[kind];
  if (field === undefined) return;
  if (h === undefined) failSchema(`${path}.act_hash`);
  const p = `${path}.${field}`;
  if (kind === "plan_accepted") {
    const x = obj(o.plan, p, ["plan_id", "case_id", "tranche", "steps", "apply_at"]);
    str(x.plan_id, `${p}.plan_id`, /^[0-9A-HJKMNP-TV-Z]{26}$/);
    str(x.case_id, `${p}.case_id`, P.sha256);
    oneOf(x.tranche, `${p}.tranche`, PLAN_TRANCHES);
    ascending(
      list(x.steps, `${p}.steps`, 1, MAX_ITEM, (y, q) => int(y, q, 1, MAX_ITEM)),
      `${p}.steps`,
    );
    time(x.apply_at, `${p}.apply_at`);
    if (!Object.hasOwn(o, "expires_at")) failSchema(`${path}.expires_at`);
  } else if (kind === "plan_cursor") {
    const x = obj(o.cursor, p, ["tranche", "n", "act", "target_sha256", "class", "forward"]);
    const tranche = oneOf(x.tranche, `${p}.tranche`, PLAN_CURSOR_TRANCHES);
    // A follow item's cursor names a follow item, a tranche's a step; never the other's number.
    if ((tranche === "follow") !== itemNo(x.n, `${p}.n`, 1) > FOLLOW_ITEM_BASE) failSchema(`${p}.n`);
    str(x.act, `${p}.act`, P.action);
    str(x.target_sha256, `${p}.target_sha256`, P.sha256);
    oneOf(x.class, `${p}.class`, CLASSES);
    list(x.forward, `${p}.forward`, 1, 24, (y, q) => {
      const s = obj(y, q, ["i", "op", "account", "region", "resource_arn", "params"]);
      oneOf(s.op, `${q}.op`, STEP_OP_IDS);
      str(s.account, `${q}.account`, P.account);
      if (s.region !== "global") str(s.region, `${q}.region`, P.region);
      str(s.resource_arn, `${q}.resource_arn`, P.arn);
      if (typeof s.params !== "object" || s.params === null || Array.isArray(s.params)) failSchema(`${q}.params`);
      data(s.params, `${q}.params`);
      return int(s.i, `${q}.i`, 0, 23);
    }).forEach((i, k) => {
      if (i !== k) failSchema(`${p}.forward[${k}].i`);
    });
    if (!Object.hasOwn(o, "expires_at")) failSchema(`${path}.expires_at`);
  } else if (kind === "plan_step_outcome") {
    const x = obj(o.step, p, ["n", "outcome"], ["why", "code", "throttle_ms", "churn"]);
    int(x.n, `${p}.n`, 1, MAX_ITEM);
    const outcome = oneOf(x.outcome, `${p}.outcome`, PLAN_STEP_OUTCOMES);
    // A risen class says which fact rose, a newly protected target which signed set protects it.
    const whys: readonly string[] =
      outcome === "class_rose" ? PLAN_CLASS_ROSE_WHY : outcome === "protected_now" ? PLAN_PROTECTED_WHY : PLAN_STEP_WHY;
    opt(x, "why", p, (y, q) => oneOf(y, q, whys));
    if (WHY_REQUIRED.includes(outcome) && !Object.hasOwn(x, "why")) failSchema(`${p}.why`);
    opt(x, "throttle_ms", p, (y, q) => int(y, q, 1, MAX_THROTTLE_MS));
    if (Object.hasOwn(x, "code") && outcome !== "failed") failSchema(`${p}.code`);
    opt(x, "code", p, (y, q) => str(y, q, E.outcome));
    if (Object.hasOwn(x, "churn") && !CHURN_OUTCOMES.includes(outcome)) failSchema(`${p}.churn`);
    opt(x, "churn", p, (y, q) => {
      if (!Array.isArray(y) || y.length === 0 || y.length > PLAN_CHURN_WHAT.length) failSchema(q);
      const ws = (y as readonly Json[]).map((w, i) => oneOf(w, `${q}[${i}]`, PLAN_CHURN_WHAT));
      if (ws.some((w, i) => i > 0 && (ws[i - 1] as string) >= w)) failSchema(q);
    });
  } else {
    const x = obj(o.done, p, ["tranche", "state", "contained", "steps"]);
    oneOf(x.tranche, `${p}.tranche`, PLAN_TRANCHES);
    oneOf(x.state, `${p}.state`, PLAN_STATES);
    const steps = int(x.steps, `${p}.steps`, 1, MAX_ITEM);
    if (int(x.contained, `${p}.contained`, 0, MAX_ITEM) > steps) failSchema(`${p}.contained`);
  }
}

function readPause(v: Json | undefined, path: string): Obj {
  const o = obj(v, path, ["by"], ["until"]);
  oneOf(o.by, `${path}.by`, PAUSED_BY);
  opt(o, "until", path, (x, p) => time(x, p));
  return o;
}

/** The ledger's head: where the chain ends, the live items, the pause and the decided index's digest. */
export function readHead(v: Json | undefined, path = "head"): Obj {
  const o = obj(v, path, ["v", "seq", "hash", "active", "paused", "decided_index_sha256"]);
  if (o.v !== 1) failSchema(`${path}.v`);
  int(o.seq, `${path}.seq`, 0, MAX_SEQ);
  str(o.hash, `${path}.hash`, P.sha256);
  list(o.active, `${path}.active`, 0, MAX_ACTIVE, (x, p) => {
    const a = obj(x, p, ["act12", "item", "action", "target_sha256", "class", "expires_at"]);
    str(a.act12, `${p}.act12`, E.act12);
    itemNo(a.item, `${p}.item`);
    str(a.action, `${p}.action`, P.action);
    str(a.target_sha256, `${p}.target_sha256`, P.sha256);
    oneOf(a.class, `${p}.class`, CLASSES);
    return time(a.expires_at, `${p}.expires_at`);
  });
  if (o.paused !== null) readPause(o.paused, `${path}.paused`);
  str(o.decided_index_sha256, `${path}.decided_index_sha256`, P.sha256);
  return o;
}

// ----: a follow firing's record, and a keeper task a revert left.

/** What one follow firing came to (follow/intake.ts and act.ts), and its later confirmation or contradiction. */
export const FOLLOW_ENTRY_OUTCOMES = Object.freeze([
  "followed",
  "follow_held",
  "follow_cap",
  "follow_confirmed",
  "follow_contradicted",
] as const);
export type FollowEntryOutcome = (typeof FOLLOW_ENTRY_OUTCOMES)[number];
export const FOLLOW_CONTRADICTIONS = Object.freeze(["index_differs", "lookup_differs", "not_recorded"] as const);
/** The acts a follow item may take (plan/records.ts FOLLOW_ACTS, restated: records.ts imports this file). */
export const FOLLOW_ITEM_ACTIONS = Object.freeze([
  "aws.iam.user.quarantine",
  "aws.iam.role.quarantine",
  "aws.iam.access_key.deactivate",
  "aws.ec2.instance.isolate",
  "aws.iam.role.fence",
] as const);
/** Keeper tasks one firing records, and the identity and source lists it carries, at most. */
export const MAX_FOLLOW_TASKS = 16;
const FOLLOW_SOURCES_MAX = 60;
/**
 * An identity AWS wrote, in IAM's own character set (a comma is a legal name and session-name character) and length (a
 * 512-character path): a superset of every ARN follow/match.ts admits, so a firing the matcher accepts is recordable.
 */
export const FOLLOW_ARN_MAX = 680;
const IDENTITY_ARN = new RegExp(`^arn:aws(-[a-z]+)*:(iam|sts)::[0-9]{12}:[A-Za-z0-9_+=,.@/:-]{1,${FOLLOW_ARN_MAX}}$`);
/** A keeper task's resource id (follow/derive.ts resourceOk): an IAM name, a credential or mapping id, or an ARN. */
const TASK_ID = new RegExp(`^[A-Za-z0-9_+=,.@/:$-]{1,${FOLLOW_ARN_MAX}}$`);
const ACCESS_KEY = /^(AKIA|ASIA)[A-Z0-9]{16}$/;
const EVENT_NAME = /^[A-Za-z][A-Za-z0-9]{0,63}$/;
const RESOURCE_KIND = /^[a-z0-9]{2,16}\.[a-z_]{2,32}$/;

/**
 * A `follow_fired` entry's record: the event AWS wrote (its closed identity fields, for LookupEvents to be held to),
 * the firing's number `n` once admitted, and on the firing that acted, the derived body: each follow item bound
 * exactly as a plan step is bound (`binding`, built by the plan builder's own item function), numbered from `first_k`,
 * the sources its targets add, and the counts and keeper tasks it held. `decision_sha256` is the SHA-256 of this
 * record without itself (ledger.ts checks it), so a session binds to bytes the ledger holds.
 */
export function readFollowFired(v: Json | undefined, path = "follow"): Obj {
  const o = obj(
    v,
    path,
    ["outcome", "event", "decision_sha256"],
    ["n", "first_k", "items", "sources", "held", "tasks", "why", "page", "held_k"],
  );
  const outcome = oneOf(o.outcome, `${path}.outcome`, FOLLOW_ENTRY_OUTCOMES);
  const e = obj(o.event, `${path}.event`, [
    "account",
    "region",
    "event_id",
    "event_name",
    "event_time",
    "sha256",
    "identity",
  ]);
  str(e.account, `${path}.event.account`, P.account);
  str(e.region, `${path}.event.region`, P.region);
  str(e.event_id, `${path}.event.event_id`, P.uuid);
  str(e.event_name, `${path}.event.event_name`, EVENT_NAME);
  time(e.event_time, `${path}.event.event_time`);
  str(e.sha256, `${path}.event.sha256`, P.sha256);
  const id = obj(e.identity, `${path}.event.identity`, ["access_key_id", "arn", "issuer_arn"]);
  if (id.access_key_id !== null) str(id.access_key_id, `${path}.event.identity.access_key_id`, ACCESS_KEY);
  if (id.arn !== null) str(id.arn, `${path}.event.identity.arn`, IDENTITY_ARN);
  if (id.issuer_arn !== null) str(id.issuer_arn, `${path}.event.identity.issuer_arn`, IDENTITY_ARN);
  str(o.decision_sha256, `${path}.decision_sha256`, P.sha256);
  // An admitted firing has its number; a held or capped event that was never admitted has none.
  const admitted = outcome === "followed" || outcome === "follow_confirmed" || outcome === "follow_contradicted";
  if (admitted && !Object.hasOwn(o, "n")) failSchema(`${path}.n`);
  opt(o, "n", path, (x, p) => int(x, p, 1, MAX_FOLLOW_ITEMS));
  // The derived body rides only on the firing that acted (`followed`, or `follow_cap` when its own items hit a cap).
  const acted = Object.hasOwn(o, "items");
  if (acted && !(outcome === "followed" || (outcome === "follow_cap" && Object.hasOwn(o, "n"))))
    failSchema(`${path}.items`);
  for (const k of ["first_k", "sources", "tasks"]) if (Object.hasOwn(o, k) !== acted) failSchema(`${path}.${k}`);
  // A failed derivation or a deferred instance whose pin changed pages. A deferred hold names one item.
  const standIn = outcome === "follow_held" && Object.hasOwn(o, "page");
  if (Object.hasOwn(o, "held") !== (acted || standIn)) failSchema(`${path}.held`);
  if (o.held_k !== undefined) {
    if (!standIn || o.held !== 1) failSchema(path);
    int(o.held_k, `${path}.held_k`, 1, MAX_FOLLOW_ITEMS);
  }
  if (standIn) {
    if (o.page !== true || Object.hasOwn(o, "n")) failSchema(`${path}.page`);
    int(o.held, `${path}.held`, 1, MAX_FOLLOW_ITEMS);
  }
  if (acted) {
    const items = list(o.items, `${path}.items`, 0, MAX_FOLLOW_ITEMS, (x, p) => {
      const it = obj(x, p, BOUND_ITEM_KEYS);
      oneOf(it.action, `${p}.action`, FOLLOW_ITEM_ACTIONS);
      readTarget(it.target, `${p}.target`);
      int(it.time_box_s, `${p}.time_box_s`, 60, 72 * 3600);
      readBound(it, p);
      return it;
    });
    const first = int(o.first_k, `${path}.first_k`, 1, MAX_FOLLOW_ITEMS);
    if (first + items.length - 1 > MAX_FOLLOW_ITEMS) failSchema(`${path}.first_k`);
    const s = obj(o.sources, `${path}.sources`, ["access_key_ids", "principal_arns", "issuer_role_arns"]);
    list(s.access_key_ids, `${path}.sources.access_key_ids`, 0, FOLLOW_SOURCES_MAX, (x, q) => str(x, q, ACCESS_KEY));
    list(s.principal_arns, `${path}.sources.principal_arns`, 0, FOLLOW_SOURCES_MAX, (x, q) => str(x, q, IDENTITY_ARN));
    list(s.issuer_role_arns, `${path}.sources.issuer_role_arns`, 0, FOLLOW_SOURCES_MAX, (x, q) =>
      str(x, q, IDENTITY_ARN),
    );
    int(o.held, `${path}.held`, 0, MAX_FOLLOW_ITEMS);
    list(o.tasks, `${path}.tasks`, 0, MAX_FOLLOW_TASKS, (x, q) => {
      const t = obj(x, q, ["code", "kind", "account", "region", "id"]);
      str(t.code, `${q}.code`, P.code);
      str(t.kind, `${q}.kind`, RESOURCE_KIND);
      str(t.account, `${q}.account`, P.account);
      if (t.region !== "global") str(t.region, `${q}.region`, P.region);
      return str(t.id, `${q}.id`, TASK_ID);
    });
  }
  if (Object.hasOwn(o, "why") !== (outcome === "follow_contradicted")) failSchema(`${path}.why`);
  opt(o, "why", path, (x, p) => oneOf(x, p, FOLLOW_CONTRADICTIONS));
  if (Object.hasOwn(o, "page") && outcome !== "follow_cap" && !standIn) failSchema(`${path}.page`);
  opt(o, "page", path, (x, p) => bool(x, p));
  return o;
}

/** The keeper tasks a revert can leave: today the re-share a box's end never runs by itself. */
export const KEEPER_TASK_ENTRY_CODES = Object.freeze(["reshare_yourself"] as const);

/** A `keeper_task` entry's task: the inverse left to a person, on which item, and since when the act was in effect. */
export function readKeeperTask(v: Json | undefined, path = "task"): Obj {
  const t = obj(v, path, ["code", "item", "op", "account", "region", "resource_arn", "since"]);
  oneOf(t.code, `${path}.code`, KEEPER_TASK_ENTRY_CODES);
  itemNo(t.item, `${path}.item`);
  oneOf(t.op, `${path}.op`, STEP_OP_IDS);
  str(t.account, `${path}.account`, P.account);
  if (t.region !== "global") str(t.region, `${path}.region`, P.region);
  str(t.resource_arn, `${path}.resource_arn`, P.arn);
  time(t.since, `${path}.since`);
  return t;
}
