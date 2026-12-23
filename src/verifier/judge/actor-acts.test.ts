import { describe, expect, it } from "vitest";
import type { DefendActor, ExactTarget } from "../../defend/case-input.js";
import { readTarget } from "../parse.js";
import { CONSUMER_KINDS, type PlanActionId } from "../plan/records.js";
import {
  actor,
  BLOCK_V4,
  caseOf,
  instanceTarget,
  inventory,
  keyTarget,
  NO_CONSUMERS,
  PLAIN_USER,
  podTarget,
  roleTarget,
  tableContext,
  userTarget,
} from "../testing/case-input.js";
import { type ActorRow, actorActs, actorTable, BUILT_ACTS, OFFERED_ACTS, targetRaises } from "./actor-acts.js";

// The table maps each actor kind to its contain acts in order, with the class rules: any fence on a role with a
// consumer or on a node role is critical; a role with consumers gets the perimeter first; linked actors added by a
// keeper are always held.

const ROLE_WEB = roleTarget("web");
const IRSA: Record<string, unknown> = {
  [String(ROLE_WEB.unique_id)]: { consumers: ["irsa"], refresh_h: 1, outside_use: null },
};

const brief = (r: ActorRow) => r.acts.map((a) => `${a.act}:${a.tranche}:${a.class}`);

function run(
  a: DefendActor,
  others: readonly DefendActor[] = [],
  o: Parameters<typeof tableContext>[1] = {},
): ActorRow {
  return actorActs(a, tableContext([a, ...others], o));
}

describe("the actor table: keys and users", () => {
  const key = actor("k", "access_key", { kind: "iam.access_key", target: keyTarget("ci", "k1") });
  const users = { [String(userTarget("ci").unique_id)]: PLAIN_USER };

  it("deactivates a key, then fences its user so the sessions it minted end too", () => {
    const r = run(key, [], { inventory: inventory({ users }) });
    expect(brief(r)).toEqual(["aws.iam.access_key.deactivate:now:standard", "aws.iam.user.fence:now:standard"]);
    expect(r.acts[1]?.target).toEqual(userTarget("ci"));
    expect(r.acts[1]?.fence).toBe(true);
    expect(r.acts.map((a) => a.rule)).toEqual(["key_deactivate", "key_user_fence"]);
  });

  it("raises a key's user fence when the user signs in to the console or a workload uses it", () => {
    const signin = { [String(userTarget("ci").unique_id)]: { ...PLAIN_USER, console_signin: true } };
    expect(brief(run(key, [], { inventory: inventory({ users: signin }) }))[1]).toBe(
      "aws.iam.user.fence:held:critical",
    );
    // An absent inventory raises every fact the row admits.
    expect(run(key).acts.every((a) => a.class === "critical" && a.tranche === "held")).toBe(true);
  });

  it("quarantines a user the attacker created or nothing runs as; fences any other and deactivates its keys", () => {
    const made = actor(
      "u",
      "principal",
      { kind: "iam.user", target: userTarget("ci") },
      {
        facts: { created_by: "a/k", created_at: "2026-10-20T10:05:00Z" },
      },
    );
    const r = run(made, [key], { inventory: inventory({ users }) });
    expect(brief(r)).toEqual(["aws.iam.user.quarantine:now:standard"]);
    expect(r.acts[0]?.facts.created).toEqual({ at: "2026-10-20T10:05:00Z", by: "a/k" });

    const pipeline = { [String(userTarget("ci").unique_id)]: { ...PLAIN_USER, workload_consumer: true } };
    const used = actor(
      "u",
      "principal",
      { kind: "iam.user", target: userTarget("ci") },
      { facts: { keys_used: ["a/k"] } },
    );
    const f = run(used, [key], { inventory: inventory({ users: pipeline }) });
    expect(f.acts.map((a) => a.act)).toEqual(["aws.iam.user.fence", "aws.iam.access_key.deactivate"]);
    expect(f.acts[1]?.actor_ids).toEqual(["a/u", "a/k"]);
    expect(f.acts[1]?.target).toEqual(keyTarget("ci", "k1"));
  });
});

describe("the actor table: roles", () => {
  const role = (o: Parameters<typeof actor>[3] = {}, t = ROLE_WEB) =>
    actor("r", "principal", { kind: "iam.role", target: t }, o);

  it("quarantines the attacker's own role, whatever uses it", () => {
    const r = run(
      role({ facts: { created_by: "a/k", created_at: "2026-10-20T10:05:00Z" } }),
      [actor("k", "access_key", null)],
      { inventory: inventory({ roles: IRSA }) },
    );
    expect(r.acts.map((a) => a.act)).toEqual(["aws.iam.role.quarantine"]);
    // Its class still follows live facts: something runs as it.
    expect(r.acts[0]?.class).toBe("critical");
  });

  it("withholds the unverified perimeter while still offering a held fence", () => {
    const r = run(role(), [], { available: OFFERED_ACTS, inventory: inventory({ roles: IRSA }) });
    expect(brief(r)).toEqual(["aws.iam.role.fence:held:critical"]);
    expect(r.tasks).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          code: "perimeter_unread",
          target: ROLE_WEB,
        }),
      ]),
    );
  });

  it("puts the perimeter first on a role with consumers, and offers the time fence critical and held", () => {
    const r = run(role(), [], { inventory: inventory({ roles: IRSA }) });
    expect(brief(r)).toEqual(["aws.iam.role.perimeter:now:standard", "aws.iam.role.fence:held:critical"]);
    expect(r.acts[1]?.facts.consumers).toEqual({ kinds: ["irsa"], refresh_h: 1 });
    expect(r.acts[1]?.held_by).toEqual(["critical"]);
    expect(r.tasks).toEqual([{ code: "restart_workloads", target: ROLE_WEB, actor_ids: ["a/r"] }]);
  });

  it("makes the perimeter critical when the role was used from outside the estate", () => {
    const outside = { addresses: 2, last_at: "2026-10-19T08:00:00Z" };
    const roles = { [String(ROLE_WEB.unique_id)]: { consumers: ["lambda"], refresh_h: 2, outside_use: outside } };
    const r = run(role(), [], { inventory: inventory({ roles }) });
    expect(brief(r)[0]).toBe("aws.iam.role.perimeter:held:critical");
    expect(r.acts[0]?.facts.outside_use).toEqual(outside);
  });

  it("makes any fence on a role with a consumer of any kind, a node role included, critical and held", () => {
    for (const kind of CONSUMER_KINDS) {
      const roles = { [String(ROLE_WEB.unique_id)]: { consumers: [kind], refresh_h: 3, outside_use: null } };
      for (const a of [role(), role({ facts: { shared_role_test_passed: true } })]) {
        const fences = run(a, [], { inventory: inventory({ roles }) }).acts.filter(
          (x) => x.act === "aws.iam.role.fence",
        );
        expect(fences.length, kind).toBe(1);
        expect(
          fences.every((f) => f.class === "critical" && f.tranche === "held"),
          kind,
        ).toBe(true);
      }
    }
  });

  it("fences a role nothing uses, and quarantines it when the shared-role test passed", () => {
    const roles = { [String(ROLE_WEB.unique_id)]: NO_CONSUMERS };
    expect(brief(run(role(), [], { inventory: inventory({ roles }) }))).toEqual(["aws.iam.role.fence:now:standard"]);
    expect(
      brief(run(role({ facts: { shared_role_test_passed: true } }), [], { inventory: inventory({ roles }) })),
    ).toEqual(["aws.iam.role.quarantine:now:standard"]);
  });

  it("treats a role missing from the inventory as one with consumers", () => {
    expect(brief(run(role()))).toEqual(["aws.iam.role.perimeter:held:critical", "aws.iam.role.fence:held:critical"]);
  });

  it("quarantines a role nothing uses when signed settings switch fences off", () => {
    const roles = { [String(ROLE_WEB.unique_id)]: NO_CONSUMERS };
    const available = new Set([...BUILT_ACTS].filter((a) => a !== "aws.iam.role.fence"));
    expect(brief(run(role(), [], { inventory: inventory({ roles }), available }))).toEqual([
      "aws.iam.role.quarantine:now:standard",
    ]);
  });

  it("gives an Identity Center role no act, only the keeper task for the identity source", () => {
    const sso = roleTarget("aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123");
    const r = run(role({}, sso));
    expect(r.acts).toEqual([]);
    expect(r.context).toBe("identity_center_role");
    expect(r.tasks.map((t) => t.code)).toEqual(["disable_in_identity_source"]);
  });
});

describe("the actor table: sessions and workloads", () => {
  it("puts the perimeter on a session's issuer with consumers, else its fence, and brings in its source credential", () => {
    const s = actor("s", "session", { kind: "sts.session", issuer: ROLE_WEB }, { facts: { source_credential: "a/k" } });
    const k = actor("k", "access_key", { kind: "iam.access_key", target: keyTarget("ci", "k1") });
    const r = run(s, [k], { inventory: inventory({ roles: IRSA }) });
    expect(brief(r)).toEqual(["aws.iam.role.perimeter:now:standard"]);
    expect(r.also).toEqual(["a/k"]);
    const roles = { [String(ROLE_WEB.unique_id)]: NO_CONSUMERS };
    expect(brief(run(s, [k], { inventory: inventory({ roles }) }))).toEqual(["aws.iam.role.fence:now:standard"]);
    const u = actor("s", "session", { kind: "sts.session", issuer: userTarget("ci") });
    const users = { [String(userTarget("ci").unique_id)]: PLAIN_USER };
    expect(brief(run(u, [], { inventory: inventory({ users }) }))).toEqual(["aws.iam.user.fence:now:standard"]);
  });

  const inst = (): ExactTarget => ({
    kind: "ec2.instance",
    target: instanceTarget("i-0123456789abcdef0"),
    vpc_id: "vpc-0123abcd",
    role: ROLE_WEB,
  });
  const instances = { "i-0123456789abcdef0": { cluster_node: false, node_may_be_reclaimed: false } };

  it("isolates an instance, then quarantines its role when the box itself acts", () => {
    const w = actor("w", "workload", inst(), { facts: { acting_itself: true } });
    const r = run(w, [], { inventory: inventory({ roles: IRSA, instances }) });
    expect(brief(r)).toEqual(["aws.ec2.instance.isolate:now:standard", "aws.iam.role.quarantine:held:critical"]);
  });

  it("isolates an instance whose stolen credentials act elsewhere, and puts the perimeter on its role", () => {
    const w = actor("w", "workload", inst());
    const r = run(w, [], { inventory: inventory({ roles: IRSA, instances }) });
    expect(brief(r)).toEqual([
      "aws.ec2.instance.isolate:now:standard",
      "aws.iam.role.perimeter:now:standard",
      "aws.iam.role.fence:held:critical",
    ]);
    // A cluster node's isolation is critical.
    const node = { "i-0123456789abcdef0": { cluster_node: true, node_may_be_reclaimed: false } };
    expect(brief(run(w, [], { inventory: inventory({ roles: IRSA, instances: node }) }))[0]).toBe(
      "aws.ec2.instance.isolate:held:critical",
    );
  });

  it("isolates a pod when the act is available; otherwise a keeper task and its node's isolation at critical", () => {
    const pod: ExactTarget = {
      kind: "k8s.pod",
      target: podTarget("api-7"),
      node: { target: instanceTarget("i-0123456789abcdef1"), vpc_id: "vpc-0123abcd" },
      role: ROLE_WEB,
    };
    const w = actor("p", "workload", pod);
    const instances2 = { "i-0123456789abcdef1": { cluster_node: false, node_may_be_reclaimed: false } };
    const withPod = new Set<PlanActionId>([...BUILT_ACTS, "k8s.pod.isolate"]);
    expect(
      run(w, [], {
        inventory: inventory({ roles: IRSA, instances: instances2 }),
        available: withPod,
        podObserved: (t) => t === pod.target,
      }).acts[0]?.act,
    ).toBe("k8s.pod.isolate");
    const available = new Set([...BUILT_ACTS].filter((a) => a !== "k8s.pod.isolate"));
    const r = run(w, [], { inventory: inventory({ roles: IRSA, instances: instances2 }), available });
    expect(brief(r)).toEqual(["aws.ec2.instance.isolate:held:critical"]);
    expect(r.acts[0]?.raises).toEqual(["forced"]);
    expect(r.tasks.map((t) => t.code)).toEqual(["isolate_pod_yourself"]);
    expect(run(w, [], { inventory: inventory({ roles: IRSA, instances: instances2 }) })).toEqual(r);
    expect(
      run(w, [], {
        inventory: inventory({ roles: IRSA, instances: instances2 }),
        available: withPod,
        podObserved: () => false,
      }),
    ).toEqual(r);
  });
});

describe("the actor table: addresses, networks and links", () => {
  const ip = (address: string, o: Parameters<typeof actor>[3] = {}) =>
    actor("i", "source_ip", { kind: "ip", address }, o);

  it("adds a lineage address to the fences and blocks it when a referenced block set exists", () => {
    const r = run(ip("198.50.113.7/32"), [], { block_sets: { v4: BLOCK_V4, v6: null } });
    expect(r.deny_source).toBe("198.50.113.7/32");
    expect(brief(r)).toEqual(["aws.wafv2.ipset.block:now:standard"]);
    expect(r.acts[0]?.target.address).toBe("198.50.113.7/32");
    // No block set: the address only narrows the fences.
    const bare = run(ip("198.50.113.7/32"));
    expect(bare.acts).toEqual([]);
    expect(bare.deny_source).toBe("198.50.113.7/32");
  });

  it("never blocks or fences a shared, own, keeper or AWS address", () => {
    for (const [a, code] of [
      ["100.64.1.1/32", "shared_address"],
      ["10.1.2.3/32", "own_address"],
      ["192.0.2.10/32", "keeper_address"],
      ["52.1.2.3/32", "aws_address"],
    ] as const) {
      const r = run(ip(a), [], { block_sets: { v4: BLOCK_V4, v6: null } });
      expect(r.acts).toEqual([]);
      expect(r.deny_source).toBeNull();
      expect(r.address_refused).toBe(code);
    }
  });

  it("gives a network no act and a user agent nothing; a network gets the edge keeper task", () => {
    const asn = run(actor("n", "asn", null));
    expect(asn.acts).toEqual([]);
    expect(asn.context).toBe("no_aws_control");
    expect(asn.tasks.map((t) => t.code)).toEqual(["block_network_at_edge"]);
    expect(run(actor("ua", "user_agent", null)).tasks).toEqual([]);
  });

  it("gives a linked actor nothing unless a keeper added it, and then holds every step", () => {
    const linked = actor("r", "principal", { kind: "iam.role", target: ROLE_WEB }, { entry: "linked" });
    expect(run(linked, [], { inventory: inventory({ roles: IRSA }) }).context).toBe("linked_not_added");
    const added = { ...linked, keeper_added: true };
    const r = run(added, [], { inventory: inventory({ roles: IRSA }) });
    expect(brief(r)).toEqual(["aws.iam.role.perimeter:held:standard", "aws.iam.role.fence:held:critical"]);
    expect(r.acts[0]?.held_by).toEqual(["linked"]);
    // A linked address is a held block at most; it never narrows the fences.
    const lip = run(ip("198.50.113.9/32", { entry: "linked", keeper_added: true }), [], {
      block_sets: { v4: BLOCK_V4, v6: null },
    });
    expect(brief(lip)).toEqual(["aws.wafv2.ipset.block:held:standard"]);
    expect(lip.deny_source).toBeNull();
  });
});

describe("the actor table, over every kind, entry and inventory", () => {
  const exacts: Record<DefendActor["kind"], (ExactTarget | null)[]> = {
    principal: [
      { kind: "iam.role", target: ROLE_WEB },
      { kind: "iam.user", target: userTarget("ci") },
    ],
    access_key: [{ kind: "iam.access_key", target: keyTarget("ci", "k1") }],
    session: [
      { kind: "sts.session", issuer: ROLE_WEB },
      { kind: "sts.session", issuer: userTarget("ci") },
    ],
    workload: [
      { kind: "ec2.instance", target: instanceTarget("i-0123456789abcdef0"), vpc_id: "vpc-0123abcd", role: ROLE_WEB },
      { kind: "k8s.pod", target: podTarget("p"), node: null, role: ROLE_WEB },
    ],
    source_ip: [{ kind: "ip", address: "198.50.113.7/32" }],
    asn: [null],
    user_agent: [null],
  };
  const inventories = [
    inventory(),
    inventory({ roles: IRSA, users: { [String(userTarget("ci").unique_id)]: PLAIN_USER } }),
    inventory({ roles: { [String(ROLE_WEB.unique_id)]: NO_CONSUMERS } }),
  ];
  const all: DefendActor[] = [];
  for (const [kind, xs] of Object.entries(exacts)) {
    for (const exact of xs) {
      for (const entry of ["lineage", "linked"] as const) {
        for (const keeper_added of entry === "linked" ? [false, true] : [false]) {
          for (const facts of [{}, { acting_itself: kind === "workload" }, { shared_role_test_passed: true }]) {
            all.push(actor("x", kind as DefendActor["kind"], exact, { entry, keeper_added, facts }));
          }
        }
      }
    }
  }

  it("never puts a step for an actor without a lineage statement in the now tranche", () => {
    for (const a of all) {
      for (const inv of inventories) {
        const r = run(a, [], { inventory: inv, block_sets: { v4: BLOCK_V4, v6: null } });
        if (a.entry === "linked")
          expect(r.acts.every((x) => x.tranche === "held" && x.held_by.includes("linked"))).toBe(true);
      }
    }
  });

  it("holds every critical step, fences only roles and users, and targets only what the verifier reads", () => {
    for (const a of all) {
      for (const inv of inventories) {
        const r = run(a, [], { inventory: inv, block_sets: { v4: BLOCK_V4, v6: null } });
        for (const x of r.acts) {
          if (x.class === "critical") expect(x.tranche).toBe("held");
          expect(x.fence).toBe(x.act === "aws.iam.role.fence" || x.act === "aws.iam.user.fence");
          expect(readTarget(x.target as never)).toEqual(x.target);
          expect(BUILT_ACTS.has(x.act)).toBe(true);
          if (x.act === "aws.iam.role.fence" && x.facts.consumers !== undefined) expect(x.class).toBe("critical");
        }
      }
    }
  });

  it("reads a bare target's raises from its type, for steps no actor row made", () => {
    expect(targetRaises("aws.iam.role.fence", ROLE_WEB, inventory({ roles: IRSA }))).toEqual(["workload_consumer"]);
    expect(targetRaises("aws.iam.role.perimeter", ROLE_WEB, inventory({ roles: IRSA }))).toEqual([]);
    expect(targetRaises("aws.iam.user.fence", userTarget("ci"), inventory())).toEqual([
      "console_signin",
      "workload_consumer",
    ]);
    expect(targetRaises("aws.ec2.instance.isolate", instanceTarget("i-0123456789abcdef0"), inventory())).toEqual([
      "cluster_node",
      "node_may_be_reclaimed",
    ]);
  });

  it("offers only available acts", () => {
    const none = new Set<PlanActionId>();
    for (const a of all) expect(run(a, [], { available: none }).acts).toEqual([]);
  });

  it("runs over a whole case in the case's actor order", () => {
    const k = actor("k", "access_key", { kind: "iam.access_key", target: keyTarget("ci", "k1") });
    const r = actor("r", "principal", { kind: "iam.role", target: ROLE_WEB });
    const rows = actorTable(caseOf([r, k]), {
      inventory: inventory(),
      available: BUILT_ACTS,
      block_sets: { v4: null, v6: null },
      addresses: tableContext([]).addresses,
    });
    expect(rows.map((x) => x.actor_id)).toEqual(["a/r", "a/k"]);
  });
});
