import { describe, expect, it } from "vitest";
import { ACCOUNT, keeperId, Ledger, newKey } from "../../../testing/authority-ledger.js";
import { fold } from "../fold.js";
import { readGenesis } from "../genesis.js";
import type { Json } from "../strictjson.js";

// Genesis hub facts: `GenesisBody.install` gains `hub: {account_id, home_region, cluster_arn, install_id}`, read by the
// gate at A13, so the organisation hand-off can derive every hub value from signed facts. The hub account is the
// header's; the cluster is an EKS cluster in that account and home region; the install id is the one the authority
// bucket is named with. A genesis without the block still reads (installs founded before it), and says it carries none.

const K1 = keeperId(1);
const INSTALL_ID = "abcd2345";
const REGION = "us-east-2";
const CLUSTER = `arn:aws:eks:${REGION}:${ACCOUNT}:cluster/prod-main`;
const HUB = { account_id: ACCOUNT, home_region: REGION, cluster_arn: CLUSTER, install_id: INSTALL_ID };

function founded(hub: Json | undefined, instance = INSTALL_ID) {
  const L = new Ledger(ACCOUNT, instance);
  const a = newKey(K1);
  const probe = L.genesis([a]);
  const base = probe.body.install as Record<string, Json>;
  const L2 = new Ledger(ACCOUNT, instance);
  const g = L2.genesis([a], undefined, hub === undefined ? {} : { install: { ...base, hub } });
  return { L: L2, g };
}

const facts = (hub: Json | undefined, instance?: string) => readGenesis(founded(hub, instance).g.body_c14n);

describe("genesis hub facts", () => {
  it("reads the hub's account, home region, cluster and install id, and the fold exposes them", () => {
    const r = facts(HUB);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.facts.hub).toEqual(HUB);
    const { L } = founded(HUB);
    const s = fold(L.input(), L.now());
    expect(s.genesis?.hub).toEqual(HUB);
  });

  it("preserves an explicitly clusterless ECS hub", () => {
    const hub = { ...HUB, cluster_arn: null };
    const { L } = founded(hub);
    expect(fold(L.input(), L.now()).genesis?.hub).toEqual(hub);
  });

  it("is absent on a genesis founded without it", () => {
    const r = facts(undefined);
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.facts.hub).toBeNull();
  });

  it("refuses a hub account that is not the header's", () => {
    expect(facts({ ...HUB, account_id: "999988887777" }).ok).toBe(false);
  });

  it("refuses a cluster outside the hub account or its home region, or not an EKS cluster", () => {
    expect(facts({ ...HUB, cluster_arn: `arn:aws:eks:${REGION}:999988887777:cluster/prod-main` }).ok).toBe(false);
    expect(facts({ ...HUB, cluster_arn: `arn:aws:eks:eu-west-1:${ACCOUNT}:cluster/prod-main` }).ok).toBe(false);
    expect(facts({ ...HUB, cluster_arn: `arn:aws:ecs:${REGION}:${ACCOUNT}:cluster/prod-main` }).ok).toBe(false);
    expect(facts({ ...HUB, cluster_arn: `arn:aws:eks:${REGION}:${ACCOUNT}:cluster/` }).ok).toBe(false);
    expect(facts({ ...HUB, cluster_arn: `${CLUSTER}\n` }).ok).toBe(false);
  });

  it("refuses an install id that is not the bucket's, or not an install id", () => {
    expect(facts({ ...HUB, install_id: "zzzz2345" }).ok).toBe(false);
    expect(facts({ ...HUB, install_id: "ABCD2345" }, "ABCD2345").ok).toBe(false);
    expect(facts({ ...HUB, install_id: "abcd" }, "abcd").ok).toBe(false);
  });

  it("refuses a malformed region, a missing or extra field, and a non-object", () => {
    expect(facts({ ...HUB, home_region: "US-EAST-2", cluster_arn: CLUSTER.replace(REGION, "US-EAST-2") }).ok).toBe(
      false,
    );
    const { install_id: _, ...short } = HUB;
    expect(facts(short).ok).toBe(false);
    expect(facts({ ...HUB, extra: "x" }).ok).toBe(false);
    expect(facts(null).ok).toBe(false);
    expect(facts("hub").ok).toBe(false);
  });
});
