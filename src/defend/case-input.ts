// What Defend reads of a case: `CaseForDefend`, a narrow contract over the shared
// `Case`, its `Actor`s and A's `CasePlanRequest`. The first fault answers `schema` with a path of field names, never a
// value.

import { createHash } from "node:crypto";
import { canon, parseCanonical } from "../authority/kernel/canon.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { canonicalHost } from "../verifier/actions/fence.js";
import type { DefendTarget, EventRef, Parsed } from "../verifier/parse.js";
import { failSchema as fail, parseChecked, readBecause, readTarget, recordFields } from "../verifier/parse.js";
import { PLAN_ACTION_IDS, type PlanActionId } from "../verifier/plan/records.js";

/** Pin the full key to its owner. Only the suffix is for display, never for matching a key. */
export function accessKeyReference(owner: DefendTarget, keyId: string): string {
  const digest = createHash("sha256")
    .update(canon([owner.account, owner.unique_id, keyId]))
    .digest("hex");
  return `${digest}:${keyId.slice(-4)}`;
}

/** Scan records can request a key action without publishing the access key ID. */
export function scanTarget(t: DefendTarget): DefendTarget {
  if (t.type !== "iam.access_key" || typeof t.key_id !== "string") return t;
  const { key_id, ...owner } = t;
  return { ...owner, key_ref: accessKeyReference(t, key_id) };
}

export const DEFEND_ACTOR_KINDS = Object.freeze([
  "principal",
  "session",
  "access_key",
  "source_ip",
  "asn",
  "user_agent",
  "workload",
] as const);
export type DefendActorKind = (typeof DEFEND_ACTOR_KINDS)[number];
export const DEFEND_ACTOR_ENTRIES = Object.freeze(["lineage", "linked"] as const);
export type DefendActorEntry = (typeof DEFEND_ACTOR_ENTRIES)[number];
export const DEFEND_ACTOR_ROLES = Object.freeze(["origin", "child", "member", "infrastructure"] as const);
export type DefendActorRole = (typeof DEFEND_ACTOR_ROLES)[number];
export const DEFEND_CASE_STATUSES = Object.freeze(["active_attack", "suspected", "contained", "closed"] as const);
export type DefendCaseStatus = (typeof DEFEND_CASE_STATUSES)[number];
export const PLAN_URGENCIES = Object.freeze(["active_attack", "suspected"] as const);

export type ActorId = `a/${string}`;
export type StatementId = `s/${string}`;

/** At most this many actors in one case input; a larger case is split into parts. */
export const MAX_CASE_ACTORS = 400;
export const MAX_REQUEST_ITEMS = 200;
export const MAX_KEYS_USED = 32;
/** A stored case input's length cap, in characters. */
export const MAX_CASE_INPUT_BYTES = 512 * 1024;

/** An actor's exact target, by the actor's kind. Server-side only: never in a payload a surface renders. */
export type ExactTarget =
  | { readonly kind: "k8s.node" | "k8s.cronjob"; readonly target: DefendTarget }
  | { readonly kind: "ecs.task"; readonly target: DefendTarget }
  /** principal: a role or a user. */
  | { readonly kind: "iam.role"; readonly target: DefendTarget }
  | { readonly kind: "iam.user"; readonly target: DefendTarget }
  /** access_key: the long-term key, with its user. */
  | { readonly kind: "iam.access_key"; readonly target: DefendTarget }
  /** session: the role or user that issued it. AWS cannot end one session alone. */
  | { readonly kind: "sts.session"; readonly issuer: DefendTarget }
  /** workload, an instance: the instance, its VPC and the role of its instance profile. */
  | {
      readonly kind: "ec2.instance";
      readonly target: DefendTarget;
      readonly vpc_id: string;
      readonly role: DefendTarget | null;
    }
  /** workload, a pod: the pod, the instance of its node and the role it runs as. */
  | {
      readonly kind: "k8s.pod";
      readonly target: DefendTarget;
      readonly node: { readonly target: DefendTarget; readonly vpc_id: string } | null;
      readonly role: DefendTarget | null;
    }
  /** source_ip: one canonical host. */
  | { readonly kind: "ip"; readonly address: string };
export type ExactKind = ExactTarget["kind"];

/** Which exact kinds each actor kind may carry; asn and user_agent carry none. */
export const EXACT_KINDS_OF: Readonly<Record<DefendActorKind, readonly ExactKind[]>> = Object.freeze({
  principal: ["iam.role", "iam.user"],
  access_key: ["iam.access_key"],
  session: ["sts.session"],
  workload: ["ecs.task", "ec2.instance", "k8s.pod", "k8s.node", "k8s.cronjob"],
  source_ip: ["ip"],
  asn: [],
  user_agent: [],
});

export interface DefendActorFacts {
  /** The lineage actor whose AWS-written creator field names it as this principal's or workload's creator. */
  readonly created_by: ActorId | null;
  /** When it was created, with `created_by`. */
  readonly created_at: string | null;
  /** A's shared-role test (A1.5, INT 3.13): no caller but the lineage used the role in the last 24 hours. */
  readonly shared_role_test_passed: boolean;
  /** A workload: the case shows calls from the workload's own addresses, not only its stolen credentials elsewhere. */
  readonly acting_itself: boolean;
  /** A session: the credential actor that minted it, when the case names it. */
  readonly source_credential: ActorId | null;
  /** A user principal: the access-key actors the case shows it used. */
  readonly keys_used: readonly ActorId[];
  /** The case saw the actor's calls through a VPC endpoint. */
  readonly via_endpoint: boolean;
  /** AWS's policy simulator (A1.5 blast radius) says the actor may create principals or keys, or assume roles. */
  readonly can_create_or_assume: boolean;
}

/** A CloudTrail event by the fields AWS wrote: where, and its id. */
export type DefendEventRef = EventRef;

export interface DefendActor {
  readonly actor_id: ActorId;
  readonly kind: DefendActorKind;
  readonly entry: DefendActorEntry;
  readonly role_in_case: DefendActorRole;
  readonly generation?: number;
  readonly first_seen: string;
  readonly last_seen: string;
  readonly exact: ExactTarget | null;
  readonly facts: DefendActorFacts;
  /** What the case proved about the actor: the confirmed statements and the CloudTrail events they cite. */
  readonly because: { readonly statement_ids: readonly StatementId[]; readonly events: readonly DefendEventRef[] };
  /** A keeper added this actor in the signed body. Only a linked actor needs adding; its steps are always held. */
  readonly keeper_added: boolean;
}

/** A's request item, narrowed: an act on one lineage actor, with the statements that justify it. */
export interface DefendRequestItem {
  readonly act: PlanActionId;
  readonly actor_id: ActorId;
  readonly statement_ids: readonly StatementId[];
}

export interface CaseForDefend {
  readonly case_id: string;
  readonly case_sha256: string;
  readonly status: DefendCaseStatus;
  readonly updated_at: string;
  readonly actors: readonly DefendActor[];
  /** Lookups only. The verifier must match the cited grantee and read the entry and grant live. */
  readonly access_entries?: readonly DefendTarget[];
  /** The scan's admin-tier identities, only for accounts with complete IAM coverage. No grant of authority. */
  readonly admin_candidates?: readonly DefendTarget[];
  /** A's `CasePlanRequest`, narrowed; null when A made none (agents off still makes one in the lane). */
  readonly request: {
    readonly built_at: string;
    readonly urgency: (typeof PLAN_URGENCIES)[number];
    readonly items: readonly DefendRequestItem[];
  } | null;
}

type Obj = { readonly [key: string]: Json };
const { P, obj, str, oneOf, bool, time, list, distinct } = recordFields;
function nullable<T>(v: Json | undefined, path: string, read: (x: Json, p: string) => T): T | null {
  return v === null ? null : read(v as Json, path);
}
/** The verifier's own target reader, held to one type or kind. */
function targetOf(v: Json | undefined, path: string, type: string): DefendTarget {
  let t: DefendTarget;
  try {
    t = readTarget(v, path, true);
  } catch {
    fail(path);
  }
  if ((t.cloud === "k8s" ? t.kind : t.type) !== type) fail(path);
  return t;
}

function readExact(v: Json, p: string, kind: DefendActorKind): ExactTarget {
  const e = obj(v, p, ["kind"], ["target", "issuer", "vpc_id", "role", "node", "address"]);
  const k = oneOf(e.kind, `${p}.kind`, EXACT_KINDS_OF[kind]);
  const only = (keys: readonly string[]): void => {
    obj(v, p, ["kind", ...keys]);
  };
  switch (k) {
    case "k8s.node":
    case "k8s.cronjob":
      only(["target"]);
      return { kind: k, target: targetOf(e.target, `${p}.target`, k === "k8s.node" ? "Node" : "CronJob") };
    case "ecs.task":
    case "iam.role":
    case "iam.user":
    case "iam.access_key":
      only(["target"]);
      return { kind: k, target: targetOf(e.target, `${p}.target`, k) };
    case "sts.session": {
      only(["issuer"]);
      const t = obj(e.issuer, `${p}.issuer`, ["type"], ["cloud", "account", "region", "arn", "unique_id"]);
      return {
        kind: k,
        issuer: targetOf(e.issuer, `${p}.issuer`, oneOf(t.type, `${p}.issuer.type`, ["iam.role", "iam.user"])),
      };
    }
    case "ec2.instance":
      only(["target", "vpc_id", "role"]);
      return {
        kind: k,
        target: targetOf(e.target, `${p}.target`, "ec2.instance"),
        vpc_id: str(e.vpc_id, `${p}.vpc_id`, P.vpc),
        role: nullable(e.role, `${p}.role`, (x, q) => targetOf(x, q, "iam.role")),
      };
    case "k8s.pod":
      only(["target", "node", "role"]);
      return {
        kind: k,
        target: targetOf(e.target, `${p}.target`, "Pod"),
        node: nullable(e.node, `${p}.node`, (x, q) => {
          const n = obj(x, q, ["target", "vpc_id"]);
          return {
            target: targetOf(n.target, `${q}.target`, "ec2.instance"),
            vpc_id: str(n.vpc_id, `${q}.vpc_id`, P.vpc),
          };
        }),
        role: nullable(e.role, `${p}.role`, (x, q) => targetOf(x, q, "iam.role")),
      };
    case "ip": {
      only(["address"]);
      if (canonicalHost(e.address) !== e.address) fail(`${p}.address`);
      return { kind: k, address: e.address as string };
    }
  }
}

const FACT_KEYS = [
  "created_by",
  "created_at",
  "shared_role_test_passed",
  "acting_itself",
  "source_credential",
  "keys_used",
  "via_endpoint",
  "can_create_or_assume",
] as const;

function readFacts(v: Json | undefined, p: string, kind: DefendActorKind): DefendActorFacts {
  const f = obj(v, p, FACT_KEYS);
  const created_by = nullable(f.created_by, `${p}.created_by`, (x, q) => str(x, q, P.actorId) as ActorId);
  const created_at = nullable(f.created_at, `${p}.created_at`, (x, q) => {
    time(x, q);
    return x as string;
  });
  // A creation is one fact: who and when, both or neither.
  if ((created_by === null) !== (created_at === null)) fail(`${p}.created_at`);
  const facts: DefendActorFacts = {
    created_by,
    created_at,
    shared_role_test_passed: bool(f.shared_role_test_passed, `${p}.shared_role_test_passed`),
    acting_itself: bool(f.acting_itself, `${p}.acting_itself`),
    source_credential: nullable(
      f.source_credential,
      `${p}.source_credential`,
      (x, q) => str(x, q, P.actorId) as ActorId,
    ),
    keys_used: list(f.keys_used, `${p}.keys_used`, 0, MAX_KEYS_USED, (x, q) => str(x, q, P.actorId) as ActorId),
    via_endpoint: bool(f.via_endpoint, `${p}.via_endpoint`),
    can_create_or_assume: bool(f.can_create_or_assume, `${p}.can_create_or_assume`),
  };
  distinct(facts.keys_used, `${p}.keys_used`);
  // Each fact belongs to the kinds it describes; a stray one is a shape fault, not a silent extra.
  if (facts.created_by !== null && kind !== "principal" && kind !== "workload" && kind !== "access_key") {
    fail(`${p}.created_by`);
  }
  if (facts.acting_itself && kind !== "workload") fail(`${p}.acting_itself`);
  if (facts.source_credential !== null && kind !== "session") fail(`${p}.source_credential`);
  if (facts.keys_used.length > 0 && kind !== "principal") fail(`${p}.keys_used`);
  return facts;
}

function readActor(v: Json, p: string): DefendActor {
  const a = obj(
    v,
    p,
    [
      "actor_id",
      "kind",
      "entry",
      "role_in_case",
      "first_seen",
      "last_seen",
      "exact",
      "facts",
      "because",
      "keeper_added",
    ],
    ["generation"],
  );
  const actor_id = str(a.actor_id, `${p}.actor_id`, P.actorId) as ActorId;
  const kind = oneOf(a.kind, `${p}.kind`, DEFEND_ACTOR_KINDS);
  const entry = oneOf(a.entry, `${p}.entry`, DEFEND_ACTOR_ENTRIES);
  oneOf(a.role_in_case, `${p}.role_in_case`, DEFEND_ACTOR_ROLES);
  if (a.generation !== undefined) {
    if (
      typeof a.generation !== "number" ||
      !Number.isSafeInteger(a.generation) ||
      a.generation < 0 ||
      a.generation > 64
    ) {
      fail(`${p}.generation`);
    }
  }
  if (time(a.last_seen, `${p}.last_seen`) < time(a.first_seen, `${p}.first_seen`)) fail(`${p}.last_seen`);
  const exact = nullable(a.exact, `${p}.exact`, (x, q) => readExact(x, q, kind));
  const facts = readFacts(a.facts, `${p}.facts`, kind);
  const because = readBecause(a.because, `${p}.because`);
  const keeper_added = bool(a.keeper_added, `${p}.keeper_added`);
  // A keeper adds only what the case's own lineage would not have put in the plan.
  if (keeper_added && entry !== "linked") fail(`${p}.keeper_added`);
  if (facts.created_by === actor_id || facts.source_credential === actor_id) fail(`${p}.facts`);
  return { ...(a as unknown as DefendActor), exact, facts, because };
}

function read(v: Json | undefined, path: string): CaseForDefend {
  const c = obj(
    v,
    path,
    ["case_id", "case_sha256", "status", "updated_at", "actors", "request"],
    ["access_entries", "admin_candidates"],
  );
  if (c.admin_candidates !== undefined) {
    const candidates = list(c.admin_candidates, `${path}.admin_candidates`, 1, 40, (x, q) => {
      const t = readTarget(x, q);
      if (t.type !== "iam.role" && t.type !== "iam.user") fail(q);
      return t;
    });
    distinct(
      candidates.map((t) => String(t.unique_id)),
      `${path}.admin_candidates`,
    );
    distinct(
      candidates.map((t) => String(t.arn)),
      `${path}.admin_candidates`,
    );
  }
  if (c.access_entries !== undefined) {
    const entries = list(c.access_entries, `${path}.access_entries`, 1, 40, (x, q) =>
      targetOf(x, q, "eks.access_entry"),
    );
    distinct(
      entries.map((t) => String(t.arn)),
      `${path}.access_entries`,
    );
  }
  str(c.case_id, `${path}.case_id`, P.sha256);
  str(c.case_sha256, `${path}.case_sha256`, P.sha256);
  oneOf(c.status, `${path}.status`, DEFEND_CASE_STATUSES);
  time(c.updated_at, `${path}.updated_at`);
  const actors = list(c.actors, `${path}.actors`, 0, MAX_CASE_ACTORS, readActor);
  distinct(
    actors.map((a) => a.actor_id),
    `${path}.actors`,
  );
  const byId = new Map(actors.map((a) => [a.actor_id, a]));
  actors.forEach((a, i) => {
    const q = `${path}.actors[${i}].facts`;
    // References stay inside the case: a creator and a minting credential are lineage actors of this case, and a user's
    // keys are this case's access-key actors.
    for (const [k, ref] of [
      ["created_by", a.facts.created_by],
      ["source_credential", a.facts.source_credential],
    ] as const) {
      if (ref !== null && byId.get(ref)?.entry !== "lineage") fail(`${q}.${k}`);
    }
    if (a.facts.source_credential !== null) {
      const k = byId.get(a.facts.source_credential)?.kind;
      if (k !== "access_key" && k !== "session") fail(`${q}.source_credential`);
    }
    a.facts.keys_used.forEach((id, j) => {
      if (byId.get(id)?.kind !== "access_key") fail(`${q}.keys_used[${j}]`);
    });
  });
  let request: CaseForDefend["request"] = null;
  if (c.request !== null) {
    const r = obj(c.request, `${path}.request`, ["built_at", "urgency", "items"]);
    time(r.built_at, `${path}.request.built_at`);
    oneOf(r.urgency, `${path}.request.urgency`, PLAN_URGENCIES);
    const items = list(r.items, `${path}.request.items`, 0, MAX_REQUEST_ITEMS, (x, q) => {
      const it = obj(x, q, ["act", "actor_id", "statement_ids"]);
      oneOf(it.act, `${q}.act`, PLAN_ACTION_IDS);
      const id = str(it.actor_id, `${q}.actor_id`, P.actorId) as ActorId;
      // 5.1 A-3: only lineage actors feed A's code map; a linked actor is context.
      if (byId.get(id)?.entry !== "lineage") fail(`${q}.actor_id`);
      const st = list(it.statement_ids, `${q}.statement_ids`, 1, 32, (s, sp) => str(s, sp, P.statementId));
      distinct(st, `${q}.statement_ids`);
      return it as unknown as DefendRequestItem;
    });
    distinct(
      items.map((i) => `${i.act} ${i.actor_id}`),
      `${path}.request.items`,
    );
    request = { built_at: r.built_at as string, urgency: r.urgency as "active_attack" | "suspected", items };
  }
  return { ...(c as unknown as CaseForDefend), actors, request };
}

/** Reads a case input strictly. */
export function readCaseForDefend(v: unknown, path = "case"): Parsed<CaseForDefend> {
  return parseChecked(() => read(v as Json, path));
}

/** Parses a stored case input: canonical JSON only, then the strict reader. */
export function parseCaseForDefend(stored: string, path = "case"): Parsed<CaseForDefend> {
  if (typeof stored !== "string" || stored.length > MAX_CASE_INPUT_BYTES) return { ok: false, reason: "schema", path };
  const parsed = parseCanonical(stored);
  if (!parsed.ok) return { ok: false, reason: "schema", path };
  return readCaseForDefend(parsed.value, path);
}

// The case page and verifier share the unsigned requests that select a response.
/** At most this many linked actors one ask adds (the record's per-step actor cap). */
export const MAX_LINKED_ASKED = 40;

export const CASE_RESOURCE_ASK_KIND = "defend.case_resource_request";

export interface CaseResourceAsk {
  readonly event_id: string;
  readonly time_box_s: number;
}
export function readCaseResourceAsk(v: Json | undefined): CaseResourceAsk | null {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
  const o = v as Obj;
  const { event_id, time_box_s } = o;
  if (Object.keys(o).length !== 2 || typeof event_id !== "string" || !P.uuid.test(event_id)) return null;
  if (typeof time_box_s !== "number" || !Number.isSafeInteger(time_box_s)) return null;
  return { event_id, time_box_s };
}

export const CREATED_RESOURCE_ACTS = {
  CreateRole: "aws.iam.role.quarantine",
  CreateUser: "aws.iam.user.quarantine",
} as const;
