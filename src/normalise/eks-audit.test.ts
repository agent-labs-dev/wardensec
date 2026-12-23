import { describe, expect, it } from "vitest";
import { ACCOUNT, RUN_ID, T0 } from "../model/__fixtures__/samples.js";
import { type EvidenceKind, EvidenceRecord, sha256Hex } from "../model/index.js";
import { keyedHasher, seededRng } from "./__fixtures__/ctx.js";
import { type NormaliseContext, normaliseEvidence } from "./evidence.js";
import { HandleTable } from "./handles.js";

// The eks-audit kinds at the boundary (I5): every estate name — IAM ARN, Kubernetes username, binding, namespace —
// leaves as a keyed hash with an untrusted handle; the reserved vocabulary (system:masters, kube-system) stays
// literal; the record keys under the cluster and is attributed to it on the control plane's word.

const keyed = keyedHasher();
const CLUSTER = "web";

function ctx(over: Partial<NormaliseContext> = {}): NormaliseContext {
  return {
    run_id: RUN_ID,
    account: ACCOUNT,
    region: "us-west-2",
    cluster: CLUSTER,
    clusters: [CLUSTER],
    observed_at: T0,
    source: {
      api: "logs:GetQueryResults",
      page: 1,
      response_sha256: sha256Hex("page"),
      request: { query: "authenticator", hours: 24 },
    },
    keyed,
    handles: new HandleTable({ rng: seededRng(7) }),
    ...over,
  };
}

function ok(kind: EvidenceKind, raw: unknown, c = ctx()) {
  const r = normaliseEvidence(kind, raw, c);
  if (!r.ok) throw new Error(`${r.reason}: ${r.detail}`);
  return r.record;
}

describe("eks-audit kinds at the boundary", () => {
  it("an authenticator mapping: ARN and username hashed, the reserved group literal, keyed under the cluster", () => {
    const c = ctx();
    const record = ok(
      "eksaudit.principal",
      {
        clusterName: CLUSTER,
        decision: "granted",
        arn: `arn:aws:iam::${ACCOUNT}:user/alice`,
        username: "kubernetes-admin",
        groups: ["system:masters", "developers"],
        count: 4,
        first: "2026-09-16T11:00:00.000Z",
        last: "2026-09-16T11:59:59.000Z",
      },
      c,
    );
    expect(EvidenceRecord.safeParse(record).success).toBe(true);
    expect(record.source.cluster).toBe(CLUSTER);
    expect(record.cluster_attribution).toEqual({ cluster: CLUSTER, basis: "control_plane_log" });
    expect(record.material).toEqual({
      decision: "granted",
      arn_h: keyed(`arn:aws:iam::${ACCOUNT}:user/alice`),
      username_h: keyed("kubernetes-admin"),
      groups: ["system:masters"],
      groups_h: [keyed("developers")],
    });
    expect(record.untrusted["material.username"]).toMatch(/^STR#/);
    expect(record.untrusted["material.groups[1]"]).toMatch(/^STR#/);
    expect(record.volatile).toEqual({ count: 4, first: "2026-09-16T11:00:00.000Z", last: "2026-09-16T11:59:59.000Z" });
    expect(JSON.stringify(record)).not.toContain("alice");
    expect(JSON.stringify(record)).not.toContain("kubernetes-admin");
    expect(record.resource.stable_id_h).toBe(
      keyed(`${CLUSTER}:granted|arn:aws:iam::${ACCOUNT}:user/alice|kubernetes-admin`),
    );
  });

  it("a classified request: names hashed, kube-system literal, a foreign namespace hashed, the agent class a vocabulary", () => {
    const record = ok("eksaudit.awsauth_write", {
      clusterName: CLUSTER,
      username: "kubernetes-admin",
      verb: "patch",
      resource: "configmaps",
      namespace: "kube-system",
      decision: "allow",
      code: 200,
      has_credential: false,
      bound: false,
      impersonated: false,
      aws_auth: true,
      agent_class: "other",
      count: 1,
      first: "2026-09-16T11:00:00.000Z",
      last: "2026-09-16T11:00:00.000Z",
      sources: 1,
    });
    expect(record.material).toMatchObject({
      verb: "patch",
      resource: "configmaps",
      namespace: "kube-system",
      decision: "allow",
      code: 200,
      aws_auth: true,
      agent_class: "other",
    });
    expect(record.material.username).toBeUndefined();
    expect(record.material.username_h).toBe(keyed("kubernetes-admin"));
    expect(record.untrusted["material.username"]).toMatch(/^STR#/);
    const foreign = ok("eksaudit.sensitive_verb", {
      clusterName: CLUSTER,
      username: "system:serviceaccount:payments:api",
      verb: "get",
      resource: "secrets",
      namespace: "payments",
      decision: "allow",
      code: 200,
      has_credential: true,
      bound: true,
      impersonated: false,
      aws_auth: false,
      agent_class: "controller_manager",
      count: 12,
      first: "2026-09-16T11:00:00.000Z",
      last: "2026-09-16T11:59:59.000Z",
      sources: 1,
    });
    expect(foreign.material.namespace_h).toBe(keyed("payments"));
    expect(foreign.material.namespace).toBeUndefined();
    expect(foreign.untrusted["material.namespace"]).toMatch(/^STR#/);
    expect(foreign.volatile).toEqual({
      count: 12,
      first: "2026-09-16T11:00:00.000Z",
      last: "2026-09-16T11:59:59.000Z",
      sources: 1,
    });
    // The two records are different kinds of the same tuple, and different eids.
    expect(foreign.eid).not.toBe(record.eid);
  });

  it("an exercised binding and a stream: the role stays literal only in the reserved vocabulary; silence is material", () => {
    const rbac = ok("eksaudit.rbac_use", {
      clusterName: CLUSTER,
      username: "system:serviceaccount:payments:api",
      binding_kind: "ClusterRoleBinding",
      binding: "payments-admin",
      role_kind: "ClusterRole",
      role: "cluster-admin",
      subject_kind: "ServiceAccount",
      subject: "api/payments",
      count: 9,
      first: "2026-09-16T11:00:00.000Z",
      last: "2026-09-16T11:59:59.000Z",
    });
    expect(rbac.material).toMatchObject({
      binding_kind: "ClusterRoleBinding",
      role_kind: "ClusterRole",
      role: "cluster-admin",
      subject_kind: "ServiceAccount",
    });
    expect(rbac.material.binding_h).toBe(keyed("payments-admin"));
    const stream = ok("eksaudit.stream", {
      clusterName: CLUSTER,
      stream: "audit",
      streams: 2,
      events: 0,
      bytes: 0,
      from: "2026-09-16T11:00:00.000Z",
      to: "2026-09-16T12:00:00.000Z",
    });
    expect(stream.material).toEqual({ stream: "audit", active: false });
    expect(stream.volatile).toEqual({
      streams: 2,
      events: 0,
      bytes: 0,
      from: "2026-09-16T11:00:00.000Z",
      to: "2026-09-16T12:00:00.000Z",
    });
    expect(stream.resource.type).toBe("EKS::ControlPlaneStream");
  });

  it("attributes nothing when the run's discovery does not name the cluster: never a guessed row", () => {
    const r = normaliseEvidence(
      "eksaudit.stream",
      { clusterName: CLUSTER, stream: "audit", streams: 1, events: 1, bytes: 1, from: T0, to: T0 },
      ctx({ cluster: undefined, clusters: [] }),
    );
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.record.cluster_attribution).toBeUndefined();
  });
});
