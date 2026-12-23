import { describe, expect, it } from "vitest";
import { actionOf, DEFEND_ACTION_IDS } from "../actions/table.js";
import { BUILT_ACTS } from "../judge/actor-acts.js";
import { secureEdge } from "../judge/secure-edges.js";
import { handOf } from "./routed.js";

const opsOf = (id: string): string[] => {
  const a = actionOf(id);
  if (a === null) throw new Error(id);
  return [a.apply, ...(a.alternate === null ? [] : [a.alternate])].flatMap((p) => [...p.steps, ...p.inverse]);
};

describe("the acts this build plans", () => {
  it("are exactly those whose every op a hand makes, so no signed step reaches a call nothing makes", () => {
    for (const id of DEFEND_ACTION_IDS) {
      expect(BUILT_ACTS.has(id), id).toBe(opsOf(id).every((op) => handOf(op) !== null));
    }
    for (const id of BUILT_ACTS) for (const op of opsOf(id)) expect(handOf(op), `${id} ${op}`).not.toBeNull();
    expect([...BUILT_ACTS]).toContain("aws.iam.role.quarantine");
    for (const id of ["k8s.pod.isolate", "k8s.node.cordon", "k8s.cronjob.suspend"] as const) {
      expect(BUILT_ACTS.has(id), id).toBe(true);
    }
  });

  it("route public buckets and rogue access entries through their secure steps", () => {
    for (const [kind, type] of [
      ["open_bucket", "s3.bucket"],
      ["grant_access_entry", "eks.access_entry"],
    ] as const) {
      const edge = { kind, attacker_created: false, target: { cloud: "aws", type }, because: [] } as never;
      const r = secureEdge(edge, BUILT_ACTS);
      expect(r.steps, kind).toHaveLength(1);
      expect(r.not_planned, kind).toEqual([]);
    }
  });
});
