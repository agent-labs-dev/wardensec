// The follow clause's trigger test.
//
// An event reaches this only after the intake's authenticity check (src/verifier/intake/authentic.ts): an AWS source, an exact
// detail-type, an account inside Defend scope that is the record's own, a strict parse within 100 KiB. The clause then
// fires when, and only when:
//
//   - the event's name is in the closed list (Lambda's dated names read as their base names);
//   - the call succeeded (no `errorCode`);
//   - its `eventTime` lies between the case's first `seen` and the clause's `until`;
//   - and its kind holds:
//       creation a closed creation by a source;
//       grant_on_other AttachRolePolicy / PutRolePolicy by a source on a role other than the caller's own;
//       mfa_on_created EnableMFADevice by a source on a user the swarm created;
//       assume_out_of_estate AssumeRole by a source into a role in an account outside the estate;
//       session_by_fenced AssumeRole, AssumeRoleWithWebIdentity, GetSessionToken or GetFederationToken called by a
//                            principal under a session cutoff;
//       session_into_fenced a session minted into a role under a session cutoff.
//
// "A source" is read only from identity fields AWS wrote: `userIdentity.accessKeyId`, `userIdentity.arn` and
// `userIdentity.sessionContext.sessionIssuer.arn`, each only in its closed shape. The role a session went into is
// read from `responseElements.assumedRoleUser.arn`, which AWS wrote on success. The two "on" tests read
// `requestParameters.roleName` / `userName` in their closed name shape: on a call that succeeded, that is the
// resource AWS acted on. Nothing else an actor chose (user agent, address, policy text, descriptions) is read.
//
// Sources close transitively over follow targets: closeSources is a union, so it is monotone and order-free.

import type { Json } from "../../authority/kernel/strictjson.js";
import { own } from "../../rules/clauses/event-fields.js";
import type { AuthenticEvent, JsonObject } from "../intake/authentic.js";
import { FOLLOW_ARN_MAX } from "../parse.js";

export const CREATION_TRIGGERS = Object.freeze([
  "CreateUser",
  "CreateAccessKey",
  "CreateRole",
  "CreateLoginProfile",
  "RunInstances",
  "CreateOpenIDConnectProvider",
  "CreateSAMLProvider",
  "UpdateAssumeRolePolicy",
  "CreateFunction",
  "UpdateFunctionConfiguration",
  "CreateEventSourceMapping",
  "CreateServiceSpecificCredential",
  "CreateAccessEntry",
  "CreateVirtualMFADevice",
] as const);
export const GRANT_TRIGGERS = Object.freeze(["AttachRolePolicy", "PutRolePolicy"] as const);
export const SESSION_TRIGGERS = Object.freeze([
  "AssumeRole",
  "AssumeRoleWithWebIdentity",
  "GetSessionToken",
  "GetFederationToken",
] as const);
export const FOLLOW_TRIGGER_NAMES = Object.freeze([
  ...CREATION_TRIGGERS,
  ...GRANT_TRIGGERS,
  "EnableMFADevice",
  ...SESSION_TRIGGERS,
] as const);
export type FollowTrigger = (typeof FOLLOW_TRIGGER_NAMES)[number];

export const FOLLOW_KINDS = Object.freeze([
  "creation",
  "grant_on_other",
  "mfa_on_created",
  "assume_out_of_estate",
  "session_by_fenced",
  "session_into_fenced",
] as const);
export type FollowKind = (typeof FOLLOW_KINDS)[number];

export const NO_FIRE = Object.freeze([
  "not_trigger",
  "error",
  "outside_window",
  "no_source",
  "not_on_other",
  "not_created_user",
  "not_qualifying",
] as const);
export type NoFire = (typeof NO_FIRE)[number];

/** Which AWS-written field named the source. */
export type SourceField = "access_key" | "principal" | "issuer" | "fenced";

export type FollowMatch =
  | { readonly fires: true; readonly trigger: FollowTrigger; readonly kind: FollowKind; readonly source: SourceField }
  | { readonly fires: false; readonly why: NoFire };

export interface FollowSources {
  readonly access_key_ids: ReadonlySet<string>;
  readonly principal_arns: ReadonlySet<string>;
  readonly issuer_role_arns: ReadonlySet<string>;
}

/** What one clause's test reads besides the event. */
export interface FollowScope {
  /** The clause's signed sources, closed over the follow targets so far. */
  readonly sources: FollowSources;
  /** Principals the plan (or an earlier firing) fenced: role and user ARNs. */
  readonly fenced: ReadonlySet<string>;
  /** Users the swarm created (follow targets so far): user ARNs. */
  readonly created_users: ReadonlySet<string>;
  /** The estate's accounts: an assume into any other is out of the estate. */
  readonly estate_accounts: ReadonlySet<string>;
  /** The case's first `seen`, and the clause's `until`, epoch milliseconds. */
  readonly from_ms: number;
  readonly until_ms: number;
}

// ---- closed shapes ---------------------------------------------------------------------------------------------------

const ACCESS_KEY = /^(AKIA|ASIA)[A-Z0-9]{16}$/;
const NAME = "[A-Za-z0-9+=,.@_-]{1,64}";
const PATH = "(?:[A-Za-z0-9+=,.@_-]{1,512}\\/)*";
// Bounded to what a follow_fired record holds (parse.ts FOLLOW_ARN_MAX), so whatever joins the sources is recordable.
const BOUND = `(?=.{1,${FOLLOW_ARN_MAX}}$)`;
export const ROLE_ARN = new RegExp(`^${BOUND}arn:aws(?:-[a-z]+)*:iam::([0-9]{12}):role\\/${PATH}(${NAME})$`);
export const USER_ARN = new RegExp(`^${BOUND}arn:aws(?:-[a-z]+)*:iam::([0-9]{12}):user\\/${PATH}(${NAME})$`);
const ASSUMED_ARN = new RegExp(
  `^arn:aws(?:-[a-z]+)*:sts::([0-9]{12}):assumed-role\\/(${NAME})\\/[A-Za-z0-9+=,.@_-]{2,64}$`,
);
const PRINCIPAL_ARN = /^arn:aws(?:-[a-z]+)*:(?:iam|sts)::[0-9]{12}:[A-Za-z0-9+=,.@_/-]{1,600}$/;
const RESOURCE_NAME = new RegExp(`^${NAME}$`);
const DATED = /^(CreateFunction|UpdateFunctionConfiguration|CreateEventSourceMapping)20\d{2}[0-9]{4}(v\d)?$/;

const TRIGGERS: ReadonlySet<string> = new Set(FOLLOW_TRIGGER_NAMES);

/** The closed trigger an event name is, reading Lambda's dated names (CreateFunction20150331) as their base. */
export function triggerName(name: string): FollowTrigger | null {
  if (TRIGGERS.has(name)) return name as FollowTrigger;
  const m = DATED.exec(name);
  return m === null ? null : (m[1] as FollowTrigger);
}

function obj(v: Json | undefined): JsonObject | null {
  return v !== null && v !== undefined && typeof v === "object" && !Array.isArray(v) ? (v as JsonObject) : null;
}
function shaped(v: Json | undefined, re: RegExp): string | null {
  return typeof v === "string" && re.test(v) ? v : null;
}

/** account + name of a role or user ARN (paths dropped: an assumed-role ARN carries none). */
function accountName(arn: string, re: RegExp): string | null {
  const m = re.exec(arn);
  return m === null ? null : `${m[1]}:${m[2]}`;
}

/** The identity fields AWS wrote, each in its closed shape or null. */
export interface WrittenIdentity {
  readonly access_key_id: string | null;
  readonly arn: string | null;
  readonly issuer_arn: string | null;
}

export function writtenIdentity(detail: JsonObject): WrittenIdentity {
  const u = obj(own(detail, "userIdentity"));
  const issuer = obj(own(obj(own(u, "sessionContext")), "sessionIssuer"));
  return {
    access_key_id: shaped(own(u, "accessKeyId"), ACCESS_KEY),
    arn: shaped(own(u, "arn"), PRINCIPAL_ARN),
    issuer_arn: shaped(own(issuer, "arn"), ROLE_ARN),
  };
}

/** The role a session went into, as account:name, from responseElements AWS wrote; null when there is none. */
export function assumedRole(detail: JsonObject): string | null {
  const arn = shaped(own(obj(own(obj(own(detail, "responseElements")), "assumedRoleUser")), "arn"), ASSUMED_ARN);
  return arn === null ? null : accountName(arn, ASSUMED_ARN);
}

function sourceOf(id: WrittenIdentity, s: FollowSources): SourceField | null {
  if (id.access_key_id !== null && s.access_key_ids.has(id.access_key_id)) return "access_key";
  if (id.arn !== null && s.principal_arns.has(id.arn)) return "principal";
  if (id.issuer_arn !== null && (s.issuer_role_arns.has(id.issuer_arn) || s.principal_arns.has(id.issuer_arn))) {
    return "issuer";
  }
  return null;
}

function namesOf(arns: ReadonlySet<string>, re: RegExp): Set<string> {
  const out = new Set<string>();
  for (const a of arns) {
    const n = accountName(a, re);
    if (n !== null) out.add(n);
  }
  return out;
}

/** The trigger test for one authentic event against one clause's scope. */
export function matchFollow(e: AuthenticEvent, scope: FollowScope): FollowMatch {
  const no = (why: NoFire): FollowMatch => ({ fires: false, why });
  const trigger = triggerName(e.event_name);
  if (trigger === null) return no("not_trigger");
  const d = e.detail;
  const err = own(d, "errorCode");
  if (err !== undefined && err !== null) return no("error");
  const at = Date.parse(e.event_time);
  if (!(at >= scope.from_ms && at <= scope.until_ms)) return no("outside_window");

  const id = writtenIdentity(d);
  const source = sourceOf(id, scope.sources);
  const fire = (kind: FollowKind, field: SourceField): FollowMatch => ({ fires: true, trigger, kind, source: field });

  if ((SESSION_TRIGGERS as readonly string[]).includes(trigger)) {
    const into = assumedRole(d);
    if (into !== null && namesOf(scope.fenced, ROLE_ARN).has(into)) return fire("session_into_fenced", "fenced");
    const byFenced =
      (id.issuer_arn !== null && scope.fenced.has(id.issuer_arn)) ||
      (id.arn !== null && USER_ARN.test(id.arn) && scope.fenced.has(id.arn));
    if (byFenced) return fire("session_by_fenced", "fenced");
    if (source === null) return no("no_source");
    if (trigger === "AssumeRole" && into !== null && !scope.estate_accounts.has(into.slice(0, 12))) {
      return fire("assume_out_of_estate", source);
    }
    return no("not_qualifying");
  }

  if (source === null) return no("no_source");
  const req = obj(own(d, "requestParameters"));
  if ((GRANT_TRIGGERS as readonly string[]).includes(trigger)) {
    const roleName = shaped(own(req, "roleName"), RESOURCE_NAME);
    if (roleName === null) return no("not_qualifying");
    const self = id.issuer_arn === null ? null : accountName(id.issuer_arn, ROLE_ARN);
    return self === `${e.account}:${roleName}` ? no("not_on_other") : fire("grant_on_other", source);
  }
  if (trigger === "EnableMFADevice") {
    const userName = shaped(own(req, "userName"), RESOURCE_NAME);
    if (userName === null || !namesOf(scope.created_users, USER_ARN).has(`${e.account}:${userName}`)) {
      return no("not_created_user");
    }
    return fire("mfa_on_created", source);
  }
  return fire("creation", source);
}

/** Targets a firing added, by the field they join (derives them from responseElements). */
export interface SourceAdditions {
  readonly access_key_ids?: readonly string[];
  readonly principal_arns?: readonly string[];
  readonly issuer_role_arns?: readonly string[];
}

/** The sources closed over more targets: a union of shaped identifiers; anything off its shape never joins. */
export function closeSources(s: FollowSources, add: SourceAdditions): FollowSources {
  const join = (have: ReadonlySet<string>, more: readonly string[] | undefined, re: RegExp): ReadonlySet<string> => {
    const out = new Set(have);
    for (const x of more ?? []) if (re.test(x)) out.add(x);
    return out;
  };
  return {
    access_key_ids: join(s.access_key_ids, add.access_key_ids, ACCESS_KEY),
    principal_arns: join(s.principal_arns, add.principal_arns, PRINCIPAL_ARN),
    issuer_role_arns: join(s.issuer_role_arns, add.issuer_role_arns, ROLE_ARN),
  };
}
