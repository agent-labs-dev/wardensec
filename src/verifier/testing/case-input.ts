// Test builders for case inputs (src/defend/case-input.ts) and the actor table's context (judge/actor-acts.ts).
// Every target here passes the verifier's own target reader.

import type { ActorId, CaseForDefend, DefendActor, DefendActorFacts, ExactTarget } from "../../defend/case-input.js";
import type { ActorTableContext, DefendInventory, RoleInventory, UserInventory } from "../judge/actor-acts.js";
import { BUILT_ACTS } from "../judge/actor-acts.js";
import type { DefendTarget } from "../parse.js";

export const ACCOUNT = "111122223333";
export const T0 = "2026-10-20T10:00:00Z";
export const T1 = "2026-10-20T10:20:00Z";
export const CASE_ID = "c".repeat(64);
export const CASE_SHA = "d".repeat(64);

const pad = (s: string, n: number): string =>
  s
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, "X")
    .padEnd(n, "0")
    .slice(0, n);

export function roleTarget(name: string, account = ACCOUNT): DefendTarget {
  return {
    cloud: "aws",
    account,
    region: "global",
    type: "iam.role",
    arn: `arn:aws:iam::${account}:role/${name}`,
    unique_id: `AROA${pad(name, 16)}`,
  } as DefendTarget;
}
export function userTarget(name: string, account = ACCOUNT): DefendTarget {
  return {
    cloud: "aws",
    account,
    region: "global",
    type: "iam.user",
    arn: `arn:aws:iam::${account}:user/${name}`,
    unique_id: `AIDA${pad(name, 16)}`,
  } as DefendTarget;
}
export function keyTarget(user: string, key: string, account = ACCOUNT): DefendTarget {
  return {
    cloud: "aws",
    account,
    region: "global",
    type: "iam.access_key",
    arn: `arn:aws:iam::${account}:user/${user}`,
    unique_id: `AIDA${pad(user, 16)}`,
    key_id: `AKIA${pad(key, 16)}`,
  } as DefendTarget;
}
export function instanceTarget(id: string, account = ACCOUNT): DefendTarget {
  return {
    cloud: "aws",
    account,
    region: "us-east-1",
    type: "ec2.instance",
    arn: `arn:aws:ec2:us-east-1:${account}:instance/${id}`,
    instance_id: id,
  } as DefendTarget;
}
export function podTarget(name: string): DefendTarget {
  return {
    cloud: "k8s",
    cluster_arn: `arn:aws:eks:us-east-1:${ACCOUNT}:cluster/prod`,
    kind: "Pod",
    namespace: "default",
    name,
    uid: "0f0e0d0c-0b0a-4908-8706-050403020100",
  } as DefendTarget;
}

export const NO_FACTS: DefendActorFacts = Object.freeze({
  created_by: null,
  created_at: null,
  shared_role_test_passed: false,
  acting_itself: false,
  source_credential: null,
  keys_used: [],
  via_endpoint: false,
  can_create_or_assume: false,
});

/** A CloudTrail event id for tests: a UUID from a small number. */
export function eventId(n: number): string {
  return `00000000-0000-4000-8000-${n.toString(16).padStart(12, "0")}`;
}

export function actor(
  id: string,
  kind: DefendActor["kind"],
  exact: ExactTarget | null,
  over: Partial<Omit<DefendActor, "facts">> & { facts?: Partial<DefendActorFacts> } = {},
): DefendActor {
  const { facts, ...rest } = over;
  return {
    actor_id: `a/${id}` as ActorId,
    kind,
    entry: "lineage",
    role_in_case: "member",
    first_seen: T0,
    last_seen: T1,
    exact,
    keeper_added: false,
    because: { statement_ids: [`s/${id}`], events: [{ account: ACCOUNT, region: "us-east-1", event_id: eventId(1) }] },
    ...rest,
    facts: { ...NO_FACTS, ...facts },
  };
}

export function caseOf(actors: readonly DefendActor[], over: Partial<CaseForDefend> = {}): CaseForDefend {
  return {
    case_id: CASE_ID,
    case_sha256: CASE_SHA,
    status: "active_attack",
    updated_at: T1,
    actors,
    request: null,
    ...over,
  };
}

export const NO_CONSUMERS: RoleInventory = Object.freeze({ consumers: [], refresh_h: 1, outside_use: null });
export const PLAIN_USER: UserInventory = Object.freeze({
  console_signin: false,
  keys_used_24h: 1,
  workload_consumer: false,
});

export function inventory(o: Partial<{ [K in keyof DefendInventory]: Record<string, unknown> }> = {}): DefendInventory {
  return {
    roles: new Map(Object.entries(o.roles ?? {})) as DefendInventory["roles"],
    users: new Map(Object.entries(o.users ?? {})) as DefendInventory["users"],
    instances: new Map(Object.entries(o.instances ?? {})) as DefendInventory["instances"],
  };
}

export const RANGES = Object.freeze({
  own: ["10.0.0.0/8"],
  keepers: ["192.0.2.10/32"],
  aws: { pinned: "test", ipv4: ["52.0.0.0/8"], ipv6: [] },
  shared: { pinned: "test", ipv4: ["100.64.0.0/10"], ipv6: [] },
});

export const BLOCK_V4 = Object.freeze({
  account: ACCOUNT,
  region: "us-east-1",
  arn: `arn:aws:wafv2:us-east-1:${ACCOUNT}:regional/ipset/wardensec-block-v4/00000000-0000-4000-8000-000000000004`,
  ipset_id: "00000000-0000-4000-8000-000000000004",
});

export function tableContext(
  actors: readonly DefendActor[],
  o: Partial<Omit<ActorTableContext, "actors">> = {},
): ActorTableContext {
  return {
    actors: new Map(actors.map((a) => [a.actor_id, a])),
    inventory: inventory(),
    available: BUILT_ACTS,
    block_sets: { v4: null, v6: null },
    addresses: RANGES,
    ...o,
  };
}
