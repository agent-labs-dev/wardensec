import { describe, expect, it } from "vitest";
import type { FoldState } from "../../authority/kernel/fold.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { foldWith, type Signed } from "../__fixtures__/fold.js";
import { type EffectiveParam, effectiveState, type GateFacts, type SeenCluster } from "../effective.js";
import { CLUSTER_ACCESS, READER_ACCESS_PARAM } from "./clusters.js";
import { DERIVERS } from "./index.js";

// ("Narrowing never deletes"): reader-role access entries for every cluster scope.clusters has ever included, per
// member account and Region; entries only grow; Warden's own cluster is the cluster stack's, never a member
// parameter (member StackSet never targets the hub); a cluster whose
// authentication mode refuses access entries is a guided step, never a failed reconcile.

const NOW = Date.parse("2027-04-04T00:00:00Z");
const REC = "c".repeat(64);
const HUB = "111122223333";
const MEMBER = "444455556666";
const arn = (account: string, name: string, region = "eu-west-1") => `arn:aws:eks:${region}:${account}:cluster/${name}`;
const OWN = arn(HUB, "home");
const A = arn(MEMBER, "alpha");
const B = arn(MEMBER, "beta");
const C = arn(MEMBER, "gamma", "us-east-1");
const LEGACY = arn(MEMBER, "legacy");

const api = (x: string): SeenCluster => ({ arn: x, auth_mode: "API" });
const both = (x: string): SeenCluster => ({ arn: x, auth_mode: "API_AND_CONFIG_MAP" });
const configMap = (x: string): SeenCluster => ({ arn: x, auth_mode: "CONFIG_MAP" });
const unread = (x: string): SeenCluster => ({ arn: x, auth_mode: null });

const withOwn = (signed: readonly Signed[] = [], own: string | null = OWN) =>
  foldWith(signed, {
    genesis: (own === null ? { hub: null } : { hub: { cluster_arn: own } }) as unknown as FoldState["genesis"],
  });
const scope = (value: Json, by: string | null = REC): Signed => ({ key: "scope.clusters", value, by });

/** Every member stack instance live and empty unless given. The hub has no member stack, as in production. */
function facts(clusters: readonly SeenCluster[] | null, live: Record<string, string | null> = {}): GateFacts {
  const keys = new Set<string>();
  for (const c of clusters ?? []) {
    const [, , , region, account] = c.arn.split(":");
    if (account !== HUB) keys.add(`${account}/${region}`);
  }
  const member_live = new Map<string, Record<string, string> | null>();
  for (const k of keys) member_live.set(k, {});
  for (const [k, v] of Object.entries(live)) member_live.set(k, v === null ? null : { [READER_ACCESS_PARAM]: v });
  return { clusters, member_live };
}

const run = (fold: FoldState, f: GateFacts) => effectiveState(fold, NOW, f, [CLUSTER_ACCESS]);
const entries = (eff: ReturnType<typeof run>) =>
  Object.fromEntries(
    eff.params.filter((p) => p.name === READER_ACCESS_PARAM).map((p) => [`${p.account}/${p.region}`, p.value]),
  );

describe("reader access entries from scope.clusters", () => {
  it("grants every watched cluster that allows access entries, per account and Region, as member parameters", () => {
    const eff = run(withOwn(), facts([api(OWN), api(A), both(B), api(C)]));
    expect(eff.refused).toEqual([]);
    expect(entries(eff)).toEqual({
      [`${MEMBER}/eu-west-1`]: "alpha,beta",
      [`${MEMBER}/us-east-1`]: "gamma",
    });
    const p = eff.params.find((x) => x.account === MEMBER && x.region === "eu-west-1") as EffectiveParam;
    expect(p).toEqual({
      stack: "member",
      name: READER_ACCESS_PARAM,
      account: MEMBER,
      region: "eu-west-1",
      value: "alpha,beta",
      rows: ["scope.clusters"],
    });
    expect(eff.steps).toEqual([]);
  });

  it("admits an explicit clusterless ECS install without weakening unknown EKS facts", () => {
    const noHub = withOwn([scope({ mode: "only", clusters: [A] })], null);
    const seen = facts([api(A), api(B)]);
    expect(entries(run(noHub, { ...seen, on_ecs: true }))).toEqual({ [`${MEMBER}/eu-west-1`]: "alpha" });
    expect(run(noHub, seen).refused.length).toBeGreaterThan(0);
  });

  it("grants only the chosen clusters under only, and all but the excepted under except", () => {
    const seen = [api(OWN), api(A), api(B), api(C)];
    expect(entries(run(withOwn([scope({ mode: "only", clusters: [OWN, A] })]), facts(seen)))).toEqual({
      [`${MEMBER}/eu-west-1`]: "alpha",
    });
    expect(entries(run(withOwn([scope({ mode: "except", clusters: [B, C] })]), facts(seen)))).toEqual({
      [`${MEMBER}/eu-west-1`]: "alpha",
    });
  });

  it("never lets narrowing remove an entry: what the stack holds stays, and widening again is instant", () => {
    // The live member stack already holds alpha and beta (granted while the scope was all).
    const live = { [`${MEMBER}/eu-west-1`]: "alpha,beta" };
    const narrowed = withOwn([scope({ mode: "except", clusters: [B, C] })]);
    expect(entries(run(narrowed, facts([api(OWN), api(A), api(B)], live)))).toEqual({
      [`${MEMBER}/eu-west-1`]: "alpha,beta",
    });
    // A held entry stays even when this run did not see its cluster: nothing here ever deletes one.
    expect(entries(run(narrowed, facts([api(OWN), api(A)], live)))[`${MEMBER}/eu-west-1`]).toBe("alpha,beta");
    // An instance with nothing wanted gets no value at all, so its stack is left exactly as it is.
    const none = withOwn([scope({ mode: "only", clusters: [OWN] })]);
    expect(entries(run(none, facts([api(OWN), api(A), api(B)], live)))).toEqual({});
  });

  it("keeps every cluster an earlier only named, even after the scope moved on (ever included)", () => {
    const fold = withOwn([scope({ mode: "only", clusters: [OWN, A] }), scope({ mode: "only", clusters: [OWN, B] })]);
    expect(entries(run(fold, facts([api(OWN), api(A), api(B), api(C)])))[`${MEMBER}/eu-west-1`]).toBe("alpha,beta");
  });

  // The own cluster's entries live in the cluster stack, and no member stack exists in the hub. The old rule demanded a
  // hub member_live entry and refused every scope.clusters record for good without one.
  it("leaves Warden's own cluster to the cluster stack and needs no member stack in the hub", () => {
    for (const fold of [withOwn(), withOwn([scope({ mode: "only", clusters: [A] })])]) {
      const eff = run(fold, facts([api(OWN), api(A)]));
      expect(eff.refused).toEqual([]);
      expect(entries(eff)).toEqual({ [`${MEMBER}/eu-west-1`]: "alpha" });
    }
    // Only the own cluster wanted: nothing to write, nothing refused.
    const ownOnly = run(withOwn([scope({ mode: "only", clusters: [OWN] })]), facts([api(OWN)]));
    expect(ownOnly).toMatchObject({ params: [], refused: [] });
    // A hub member stack that was read and failed is still proof missing.
    const failed = run(withOwn(), facts([api(OWN), api(arn(HUB, "other"))], { [`${HUB}/eu-west-1`]: null }));
    expect(failed.refused[0]?.code).toBe("GATE_PARAM_NOT_READ");
    // A non-hub account's member stack unread still refuses.
    const noLive = run(withOwn(), facts([api(A)], { [`${MEMBER}/eu-west-1`]: null }));
    expect(noLive.refused[0]?.code).toBe("GATE_PARAM_NOT_READ");
  });

  it("reports a cluster that refuses access entries as the guided step, and still applies the rest", () => {
    const eff = run(withOwn(), facts([api(OWN), api(A), configMap(LEGACY), unread(B)]));
    expect(eff.refused).toEqual([]);
    expect(entries(eff)[`${MEMBER}/eu-west-1`]).toBe("alpha");
    expect(eff.steps).toEqual([
      { check: "eks_access_entries", subject: B, reason: "cluster_unread" },
      { check: "eks_access_entries", subject: LEGACY, reason: "mode_config_map" },
    ]);
    // An unwatched cluster in CONFIG_MAP mode is nobody's step.
    const only = run(withOwn([scope({ mode: "only", clusters: [OWN, A] })]), facts([api(A), configMap(LEGACY)]));
    expect(only.steps).toEqual([]);
  });

  it("does not report a step for a cluster that already holds its entry", () => {
    const live = { [`${MEMBER}/eu-west-1`]: "beta" };
    expect(run(withOwn(), facts([api(OWN), unread(B)], live)).steps).toEqual([]);
  });

  it("derives nothing it cannot prove: the cluster list or a member stack unread refuses the row, never a guess", () => {
    const noList = run(withOwn(), facts(null));
    expect(noList.params).toEqual([]);
    expect(noList.refused).toEqual([
      { rows: ["scope.clusters"], code: "GATE_PARAM_NOT_READ", detail: "not read: the clusters" },
    ]);
    const noLive = run(withOwn(), facts([api(OWN), api(A)], { [`${MEMBER}/eu-west-1`]: null }));
    expect(noLive.params).toEqual([]);
    expect(noLive.refused[0]?.code).toBe("GATE_PARAM_NOT_READ");
    expect(noLive.refused[0]?.detail).toBe("not read: the member stack in 1 account and Region");
  });

  it("refuses when genesis does not name Warden's own cluster (fail closed)", () => {
    const eff = run(withOwn([], null), facts([api(A)]));
    expect(eff.params).toEqual([]);
    expect(eff.refused[0]).toEqual({
      rows: ["scope.clusters"],
      code: "GATE_PARAM_NOT_READ",
      detail: "not read: Warden's own cluster",
    });
  });

  // a console-founded genesis carries no hub facts; the gate's own CLUSTER_ARN names the resident cluster, so a
  // signed scope.clusters now derives member access values where it was refused not read before.
  it("derives from a signed scope with no hub facts once the gate names its own cluster", () => {
    const fold = withOwn([scope({ mode: "only", clusters: [OWN, A] })], null);
    const eff = run(fold, { ...facts([api(OWN), api(A), api(B)]), own_cluster_arn: OWN });
    expect(eff.refused).toEqual([]);
    expect(entries(eff)).toEqual({ [`${MEMBER}/eu-west-1`]: "alpha" });
  });

  it("keeps only well-formed clusters of the stack's own account and Region from what a stack holds", () => {
    const live = { [`${MEMBER}/eu-west-1`]: "alpha,bad name,,beta" };
    expect(entries(run(withOwn(), facts([api(OWN), api(A)], live)))[`${MEMBER}/eu-west-1`]).toBe("alpha,beta");
    // A seen ARN outside the closed shape never reaches a parameter or a step.
    const odd = { arn: "arn:aws:eks:eu-west-1:444455556666:cluster/a,b", auth_mode: "CONFIG_MAP" };
    const eff = run(withOwn(), facts([api(OWN), odd]));
    expect(eff.steps).toEqual([]);
    expect(entries(eff)[`${MEMBER}/eu-west-1`]).toBeUndefined();
  });

  it("refuses a list longer than a stack parameter holds rather than truncate it", () => {
    const many = Array.from({ length: 60 }, (_, i) =>
      api(arn(MEMBER, `c${String(i).padStart(2, "0")}${"x".repeat(80)}`)),
    );
    const eff = run(withOwn(), facts([api(OWN), ...many]));
    expect(eff.params).toEqual([]);
    expect(eff.refused[0]?.code).toBe("GATE_TEMPLATE_SHAPE");
  });

  it("is registered with the gate", () => {
    expect(DERIVERS).toContain(CLUSTER_ACCESS);
  });
});
