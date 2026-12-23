import type { EventRecord, EvidenceRecord, Facts, KeyedHash } from "../../model/index.js";
import { KeyedHash as Hash } from "../../model/index.js";
import type { Privilege } from "../iam/privilege.js";

const IAM = "iam.amazonaws.com";
const ADMIN = /^arn:aws(?:-[a-z]+)*:iam::aws:policy\/AdministratorAccess$/;
export const ROLE_WRITES = new Set([
  "CreateRole",
  "DeleteRole",
  "AttachRolePolicy",
  "DetachRolePolicy",
  "PutRolePolicy",
  "AddRoleToInstanceProfile",
  "TagRole",
  "DeleteRolePolicy",
  "UpdateAssumeRolePolicy",
  "PutRolePermissionsBoundary",
  "DeleteRolePermissionsBoundary",
]);
const MUTATIONS = new Set(
  [...ROLE_WRITES].filter(
    (n) => n !== "CreateRole" && n !== "DeleteRole" && n !== "AddRoleToInstanceProfile" && n !== "TagRole",
  ),
);
const valid = (e: EventRecord) => e.error_code === undefined;
const byTime = (a: EventRecord, b: EventRecord) => a.time.localeCompare(b.time) || a.tid.localeCompare(b.tid);
const key = (account: string, h: KeyedHash) => `${account}/${h}`;

export interface RoleHistory {
  writes: ReadonlyMap<string, readonly EventRecord[]>;
  uses: ReadonlyMap<string, readonly EventRecord[]>;
}

export function roleHistory(events: readonly EventRecord[]): RoleHistory {
  const writes = new Map<string, EventRecord[]>();
  const uses = new Map<string, EventRecord[]>();
  const names = new Set<string>();
  const ids = new Set<string>();
  for (const e of events) {
    if (
      !valid(e) ||
      e.event_source !== IAM ||
      e.event_name !== "CreateRole" ||
      e.read_only ||
      e.lineage?.role_h === undefined
    )
      continue;
    const id = Hash.safeParse(e.request["role.roleId_h"]);
    if (!id.success) continue;
    names.add(key(e.account, e.lineage.role_h));
    ids.add(key(e.account, id.data));
  }
  function index(target: Map<string, EventRecord[]>, k: string, event: EventRecord) {
    const list = target.get(k);
    if (list === undefined) target.set(k, [event]);
    else list.push(event);
  }
  for (const e of events) {
    if (!valid(e)) continue;
    if (e.event_source === IAM && !e.read_only && e.lineage?.role_h !== undefined && ROLE_WRITES.has(e.event_name)) {
      const name = key(e.account, e.lineage.role_h);
      if (names.has(name)) index(writes, name, e);
    }
    const id = Hash.safeParse(e.request["roleUse.issuerId_h"]);
    if (id.success && e.principal.type === "AssumedRole") {
      const issuer = key(e.principal.account, id.data);
      if (ids.has(issuer)) index(uses, issuer, e);
    }
  }
  for (const list of [...writes.values(), ...uses.values()]) list.sort(byTime);
  return { writes, uses };
}

function sameOperator(a: EventRecord, b: EventRecord): boolean {
  const p = a.principal;
  const q = b.principal;
  return (
    (p.type === "AssumedRole" || p.type === "IAMUser") &&
    p.type === q.type &&
    p.in_org &&
    q.in_org &&
    p.account === a.account &&
    q.account === a.account &&
    p.arn_h === q.arn_h &&
    p.access_key_h !== undefined &&
    p.access_key_h === q.access_key_h
  );
}

function adminPolicy(e: EventRecord): boolean {
  return typeof e.request.policyArn === "string" && ADMIN.test(e.request.policyArn);
}

export interface RoleContext {
  facts: Facts;
  grant?: EventRecord;
  policyChange?: EventRecord;
  profile?: EventRecord;
  trustChange?: EventRecord;
  use?: EventRecord;
  deletion?: EventRecord;
  privilege?: Privilege;
  risky: boolean;
  // Complete, trust-covered history with no later policy, trust or boundary write and no observed use.
  quiet: boolean;
  service: boolean;
  sameSessionCleanup: boolean;
  riskRetired: boolean;
}

/** Join the evidence of one immutable creation. Role-name writes require covered lifetime and a single generation. */
export function roleContext(
  create: EventRecord,
  history: RoleHistory,
  current: EvidenceRecord | undefined,
  currentTrustIsService: boolean | undefined,
  iamCurrent: boolean,
  coverage: { trust: boolean; from: string; to: string } | undefined,
  currentPrivilege: (record: EvidenceRecord) => Privilege,
): RoleContext | undefined {
  const id = Hash.safeParse(create.request["role.roleId_h"]);
  if (!id.success || create.lineage?.role_h === undefined) return undefined;

  const serviceAtCreation = create.request["role.serviceOnlyAtCreation"] === true;
  const writes = history.writes.get(key(create.account, create.lineage.role_h)) ?? [];
  const complete = coverage !== undefined && coverage.from <= create.time && create.time <= coverage.to;
  const generations = new Set(writes.filter((e) => e.event_name === "CreateRole").map((e) => e.time));
  const simultaneous = writes.some((e) => e.tid !== create.tid && e.time === create.time);
  const observed: EventRecord[] = [];
  let nextCreation: string | undefined;
  if (!simultaneous) {
    for (const e of writes) {
      if (e.time <= create.time) continue;
      if (e.event_name === "CreateRole") {
        nextCreation = e.time;
        break;
      }
      if (!generations.has(e.time)) observed.push(e);
      if (e.event_name === "DeleteRole") break;
    }
  }
  const later = complete ? observed.filter((e) => e.time <= coverage.to) : [];
  const deletion = later.find((e) => e.event_name === "DeleteRole");
  const possibleGrant = !complete && observed.some((e) => e.event_name === "AttachRolePolicy" && adminPolicy(e));
  const uses = history.uses.get(key(create.account, id.data))?.filter((e) => e.time > create.time) ?? [];
  let grant: EventRecord | undefined;
  let activeGrant: EventRecord | undefined;
  let lastLimit: string | undefined;
  let afterGrant: EventRecord | undefined;
  let cursor = 0;
  for (const use of uses) {
    if (!coverage || use.time > coverage.to || (nextCreation !== undefined && use.time >= nextCreation)) break;
    while (cursor < later.length) {
      const e = later[cursor];
      if (!e || e.time > use.time) break;
      cursor++;
      if (e.event_name === "AttachRolePolicy" && adminPolicy(e)) {
        grant ??= e;
        if (e.time !== lastLimit) activeGrant = e;
      } else if (
        e.event_name === "DeleteRole" ||
        (e.event_name === "DetachRolePolicy" && (adminPolicy(e) || e.request.policyArn === undefined)) ||
        e.event_name === "PutRolePermissionsBoundary" ||
        e.event_name === "DeleteRolePermissionsBoundary" ||
        e.event_name === "PutRolePolicy" ||
        e.event_name === "DeleteRolePolicy"
      ) {
        activeGrant = undefined;
        lastLimit = e.time;
      }
    }
    if (activeGrant && activeGrant.time < use.time) {
      grant = activeGrant;
      afterGrant = use;
      break;
    }
  }
  grant ??= later.find((e) => e.event_name === "AttachRolePolicy" && adminPolicy(e));
  const use = afterGrant ?? uses[0];
  const profile = later.find(
    (e) => e.event_name === "AddRoleToInstanceProfile" && typeof e.request.instanceProfileName === "string",
  );
  const change = later.find((e) => MUTATIONS.has(e.event_name));
  const trustChange = later.find((e) => e.event_name === "UpdateAssumeRolePolicy");
  const relatedTrustChange = observed.some((e) => e.event_name === "UpdateAssumeRolePolicy");
  const service = serviceAtCreation && currentTrustIsService !== false && !relatedTrustChange;
  const privilege = current === undefined || deletion !== undefined ? undefined : currentPrivilege(current);
  const tier = privilege?.tier;
  // Events carry only a digest of an inline or customer-managed policy. Without a current IAM read of the role, such a
  // write may grant administrator or escalation rights, so it counts as risky until the read proves otherwise.
  const unprovenWrite =
    privilege === undefined &&
    later.some(
      (e) =>
        e.event_name === "PutRolePolicy" ||
        e.event_name === "AttachRolePolicy" ||
        e.event_name === "DeleteRolePermissionsBoundary",
    );
  const privileged = grant !== undefined || tier === "admin" || tier === "privesc" || tier === "funds";
  const risky = privileged || unprovenWrite;

  const last = (current?.volatile.RoleLastUsed as { LastUsedDate?: unknown } | undefined)?.LastUsedDate;
  const useSeen = use !== undefined || (typeof last === "string" && last > create.time);
  const currentState =
    current !== undefined && deletion === undefined
      ? "present"
      : current === undefined && iamCurrent
        ? "absent"
        : deletion !== undefined
          ? "deletion_observed"
          : "unknown";
  // A matched deletion describes the two calls. Use can only be established by positive evidence.
  const quiet = complete && coverage.trust && profile === undefined && change === undefined && !useSeen;
  const sameSessionCleanup =
    service &&
    !risky &&
    coverage?.trust === true &&
    profile === undefined &&
    change === undefined &&
    !useSeen &&
    deletion !== undefined &&
    current === undefined &&
    sameOperator(create, deletion);
  const facts: Facts = {
    target_h: id.data,
    role_service_trust_at_creation: serviceAtCreation,
    role_initial_identity_policy: "none_at_creation",
    role_current: currentState,
    role_iam_change_history: complete && coverage.trust ? "covered" : "incomplete",
    ...(currentTrustIsService === undefined || deletion !== undefined
      ? {}
      : { role_current_trust: currentTrustIsService ? "service_only" : "other" }),
    ...(tier === undefined ? {} : { role_current_grant: tier }),
    ...(trustChange !== undefined
      ? { role_trust_change_observed: true }
      : relatedTrustChange
        ? { role_related_trust_change_unverified: true }
        : {}),
    role_use: useSeen
      ? "observed"
      : currentState === "present" && current?.volatile.RoleLastUseEmpty === true
        ? "iam_no_last_use"
        : "unobserved",
    role_grant:
      grant !== undefined
        ? "administrator_policy_attached"
        : possibleGrant
          ? "related_attachment_unverified"
          : (tier ?? "unobserved"),
    role_use_after_admin_attach: afterGrant !== undefined,
    role_policy_changes_observed: change !== undefined,
    ...(profile === undefined ? {} : { role_added_to_instance_profile: true }),
    ...(!complete && observed.some((e) => e.event_name === "DeleteRole")
      ? { role_related_delete_unverified: true }
      : {}),
    ...(deletion === undefined && current?.volatile.RoleIdentityPoliciesEmpty === true
      ? { role_current_identity_policies_empty: true }
      : {}),
    ...(deletion === undefined
      ? {}
      : {
          role_delete_at: deletion.time,
          role_deleted_by_creator_credential: sameOperator(create, deletion),
        }),
  };
  return {
    facts,
    ...(grant === undefined ? {} : { grant }),
    ...(profile === undefined ? {} : { profile }),
    ...(change === undefined || change.tid === grant?.tid || change.tid === trustChange?.tid
      ? {}
      : { policyChange: change }),
    ...(trustChange === undefined ? {} : { trustChange }),
    ...(use === undefined ? {} : { use }),
    ...(deletion === undefined ? {} : { deletion }),
    ...(privilege === undefined ? {} : { privilege }),
    risky,
    quiet,
    service,
    sameSessionCleanup,
    riskRetired: privileged && deletion !== undefined,
  };
}
