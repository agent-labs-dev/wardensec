import { describe, expect, it } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { ACTOR_ENTRIES, ACTOR_KINDS, ACTOR_ROLES, type Actor } from "../intel/actor.js";
import { CASE_STATUSES } from "../intel/casefile.js";
import {
  actor,
  caseOf,
  instanceTarget,
  keyTarget,
  podTarget,
  roleTarget,
  userTarget,
} from "../verifier/testing/case-input.js";
import {
  type CaseForDefend,
  DEFEND_ACTOR_ENTRIES,
  DEFEND_ACTOR_KINDS,
  DEFEND_ACTOR_ROLES,
  DEFEND_CASE_STATUSES,
  type DefendActor,
  parseCaseForDefend,
  readCaseForDefend,
} from "./case-input.js";

// The case input is a narrow, strict contract: no text rides along, targets are exact
// and read by the verifier's own reader, only lineage actors feed a request, and a keeper adds only a linked actor.

const KEY = actor(
  "key1",
  "access_key",
  { kind: "iam.access_key", target: keyTarget("ci", "k1") },
  { role_in_case: "origin" },
);
const USER = actor(
  "user1",
  "principal",
  { kind: "iam.user", target: userTarget("ci") },
  { facts: { keys_used: ["a/key1"] } },
);
const ROLE = actor(
  "role1",
  "principal",
  { kind: "iam.role", target: roleTarget("evil") },
  {
    role_in_case: "child",
    facts: { created_by: "a/key1", created_at: "2026-10-20T10:05:00Z" },
  },
);
const SESS = actor(
  "sess1",
  "session",
  { kind: "sts.session", issuer: roleTarget("app") },
  {
    facts: { source_credential: "a/key1" },
  },
);
const INST = actor(
  "inst1",
  "workload",
  {
    kind: "ec2.instance",
    target: instanceTarget("i-0123456789abcdef0"),
    vpc_id: "vpc-0123abcd",
    role: roleTarget("web"),
  },
  { facts: { acting_itself: true } },
);
const POD = actor("pod1", "workload", { kind: "k8s.pod", target: podTarget("api-7"), node: null, role: null });
const IP = actor("ip1", "source_ip", { kind: "ip", address: "203.0.113.7/32" });
const ASN = actor("asn1", "asn", null, { entry: "linked" });
const LINKED = actor(
  "ip2",
  "source_ip",
  { kind: "ip", address: "203.0.113.8/32" },
  {
    entry: "linked",
    keeper_added: true,
  },
);

const FULL: CaseForDefend = caseOf([KEY, USER, ROLE, SESS, INST, POD, IP, ASN, LINKED], {
  request: {
    built_at: "2026-10-20T10:21:00Z",
    urgency: "active_attack",
    items: [{ act: "aws.iam.access_key.deactivate", actor_id: "a/key1", statement_ids: ["s/minted-1"] }],
  },
});

const json = (c: unknown): Json => JSON.parse(JSON.stringify(c)) as Json;
// biome-ignore lint/suspicious/noExplicitAny: a test edits arbitrary paths of a JSON copy.
type Loose = Record<string, any>;
function edit(c: CaseForDefend, f: (x: Loose) => void): Json {
  const x = json(c) as Loose;
  f(x);
  return x as Json;
}
function refusedAt(v: Json): string {
  const r = readCaseForDefend(v);
  expect(r.ok).toBe(false);
  return r.ok ? "" : r.path;
}

describe("CaseForDefend", () => {
  it("reads a case with every actor kind, and a stored one only as canonical JSON", () => {
    const r = readCaseForDefend(json(FULL));
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.actors.map((a) => a.kind)).toEqual([
      "access_key",
      "principal",
      "principal",
      "session",
      "workload",
      "workload",
      "source_ip",
      "asn",
      "source_ip",
    ]);
    expect(parseCaseForDefend(canon(json(FULL))).ok).toBe(true);
    expect(parseCaseForDefend(JSON.stringify(FULL, null, 1)).ok).toBe(false);
    expect(parseCaseForDefend("x".repeat(600_000)).ok).toBe(false);
  });

  it("keeps the shared record's closed lists: kinds, entries, roles and statuses", () => {
    expect([...DEFEND_ACTOR_KINDS]).toEqual([...ACTOR_KINDS]);
    expect([...DEFEND_ACTOR_ENTRIES]).toEqual([...ACTOR_ENTRIES]);
    expect([...DEFEND_ACTOR_ROLES]).toEqual([...ACTOR_ROLES]);
    expect([...DEFEND_CASE_STATUSES]).toEqual([...CASE_STATUSES]);
    // A actor's own fields carry over without its value handle.
    const narrow = (
      a: Actor,
    ): Pick<
      DefendActor,
      "actor_id" | "kind" | "entry" | "role_in_case" | "first_seen" | "last_seen" | "generation"
    > => ({
      actor_id: a.actor_id,
      kind: a.kind,
      entry: a.entry,
      role_in_case: a.role_in_case,
      first_seen: a.first_seen,
      last_seen: a.last_seen,
      ...(a.generation === undefined ? {} : { generation: a.generation }),
    });
    expect(typeof narrow).toBe("function");
  });

  it("refuses text riding along: an actor's value handle, a narrative, a headline, any unknown field", () => {
    expect(refusedAt(edit(FULL, (x) => (x.actors[0].value = "attacker-says-hi")))).toBe("case.actors[0].value");
    expect(refusedAt(edit(FULL, (x) => (x.narrative = [])))).toBe("case.narrative");
    expect(refusedAt(edit(FULL, (x) => (x.headline = { id: "h", slots: {} })))).toBe("case.headline");
    expect(refusedAt(edit(FULL, (x) => (x.actors[0].facts.note = "x")))).toBe("case.actors[0].facts.note");
    expect(refusedAt(edit(FULL, (x) => (x.request.items[0].why = "x")))).toBe("case.request.items[0].why");
  });

  it("holds each exact target to the actor's kind and to the verifier's target reader", () => {
    // A principal cannot carry a key; a source address cannot carry a role.
    expect(refusedAt(edit(FULL, (x) => (x.actors[1].exact = json(KEY.exact))))).toBe("case.actors[1].exact.kind");
    expect(refusedAt(edit(FULL, (x) => (x.actors[6].exact = json(ROLE.exact))))).toBe("case.actors[6].exact.kind");
    // An asn carries no target at all.
    expect(refusedAt(edit(FULL, (x) => (x.actors[7].exact = json(IP.exact))))).toBe("case.actors[7].exact.kind");
    // The target itself is the verifier's: a role ARN in a user target, a unique id of the wrong family.
    expect(refusedAt(edit(FULL, (x) => (x.actors[1].exact.target.arn = roleTarget("ci").arn)))).toBe(
      "case.actors[1].exact.target",
    );
    expect(refusedAt(edit(FULL, (x) => (x.actors[2].exact.target.unique_id = "AIDA0000000000000000")))).toBe(
      "case.actors[2].exact.target",
    );
    // A role exact holding a user target.
    expect(refusedAt(edit(FULL, (x) => (x.actors[2].exact.target = json(userTarget("ci")))))).toBe(
      "case.actors[2].exact.target",
    );
    // An address is one canonical host.
    expect(refusedAt(edit(FULL, (x) => (x.actors[6].exact.address = "203.0.113.0/24")))).toBe(
      "case.actors[6].exact.address",
    );
    expect(refusedAt(edit(FULL, (x) => (x.actors[4].exact.vpc_id = "vpc-x")))).toBe("case.actors[4].exact.vpc_id");
    expect(refusedAt(edit(FULL, (x) => (x.actors[3].exact.extra = 1)))).toBe("case.actors[3].exact.extra");
  });

  it("lets a request item name only a lineage actor of the case", () => {
    const named = (id: string) =>
      edit(FULL, (x) => (x.request.items = [{ act: "aws.iam.role.fence", actor_id: id, statement_ids: ["s/x"] }]));
    expect(readCaseForDefend(named("a/role1")).ok).toBe(true);
    expect(refusedAt(named("a/ip2"))).toBe("case.request.items[0].actor_id");
    expect(refusedAt(named("a/nobody"))).toBe("case.request.items[0].actor_id");
    expect(refusedAt(edit(FULL, (x) => (x.request.items[0].act = "aws.iam.role.delete")))).toBe(
      "case.request.items[0].act",
    );
    expect(refusedAt(edit(FULL, (x) => (x.request.items[0].statement_ids = [])))).toBe(
      "case.request.items[0].statement_ids",
    );
    expect(refusedAt(edit(FULL, (x) => x.request.items.push(x.request.items[0])))).toBe("case.request.items");
  });

  it("lets an approver add only a linked actor, and keeps references inside the case's lineage", () => {
    expect(refusedAt(edit(FULL, (x) => (x.actors[0].keeper_added = true)))).toBe("case.actors[0].keeper_added");
    // A creator is a lineage actor of this case, with a time; a minting credential is a key or a session.
    expect(refusedAt(edit(FULL, (x) => (x.actors[2].facts.created_by = "a/ip2")))).toBe(
      "case.actors[2].facts.created_by",
    );
    expect(refusedAt(edit(FULL, (x) => (x.actors[2].facts.created_at = null)))).toBe("case.actors[2].facts.created_at");
    expect(refusedAt(edit(FULL, (x) => (x.actors[3].facts.source_credential = "a/role1")))).toBe(
      "case.actors[3].facts.source_credential",
    );
    expect(refusedAt(edit(FULL, (x) => (x.actors[1].facts.keys_used = ["a/role1"])))).toBe(
      "case.actors[1].facts.keys_used[0]",
    );
    expect(refusedAt(edit(FULL, (x) => (x.actors[2].facts.created_by = "a/role1")))).toBe("case.actors[2].facts");
    // Facts belong to their kinds.
    expect(refusedAt(edit(FULL, (x) => (x.actors[6].facts.acting_itself = true)))).toBe(
      "case.actors[6].facts.acting_itself",
    );
    expect(refusedAt(edit(FULL, (x) => (x.actors[0].facts.source_credential = "a/key1")))).toBe(
      "case.actors[0].facts.source_credential",
    );
  });

  it("stands every actor on a record the case proved", () => {
    expect(refusedAt(edit(FULL, (x) => (x.actors[0].because = { statement_ids: [], events: [] })))).toBe(
      "case.actors[0].because",
    );
    expect(refusedAt(edit(FULL, (x) => (x.actors[0].because.events[0].event_id = "not-a-uuid")))).toBe(
      "case.actors[0].because.events[0].event_id",
    );
    expect(refusedAt(edit(FULL, (x) => x.actors[0].because.events.push(x.actors[0].because.events[0])))).toBe(
      "case.actors[0].because.events",
    );
  });

  it("refuses duplicate actors, times out of order and an unknown status", () => {
    expect(refusedAt(edit(FULL, (x) => x.actors.push(x.actors[0])))).toBe("case.actors");
    expect(refusedAt(edit(FULL, (x) => (x.actors[0].last_seen = "2026-10-20T09:00:00Z")))).toBe(
      "case.actors[0].last_seen",
    );
    expect(refusedAt(edit(FULL, (x) => (x.status = "fine")))).toBe("case.status");
    expect(refusedAt(edit(FULL, (x) => (x.case_id = "x")))).toBe("case.case_id");
  });
});
