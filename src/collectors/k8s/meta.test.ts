import { describe, expect, it } from "vitest";
import { keyedHash } from "../../fieldpolicy/index.js";
import { KEY, PLANTED, policy } from "./__fixtures__/cluster.js";
import {
  controllerIdentity,
  iamArnHash,
  imageDigest,
  reduceMeta,
  stableId,
  tokenOr,
  tokens,
  truncate,
} from "./meta.js";
import { MAX_UNTRUSTED_CHARS } from "./types.js";

describe("reduceMeta", () => {
  const meta = {
    name: "api",
    namespace: "payments",
    uid: "0d1e2f3a-1111-2222-3333-444455556666",
    creationTimestamp: "2026-09-01T00:00:00Z",
    labels: { tier: "backend", app: "api" },
    annotations: {
      "kubectl.kubernetes.io/last-applied-configuration": `{"value":"${PLANTED.AWS_ACCESS_KEY_ID}"}`,
      owner: "team-a",
    },
    ownerReferences: [{ kind: "ReplicaSet", name: "api-7d9f8b6c5", controller: true }],
  };

  it("emits names, sorted labels and annotation keys as untrusted strings, annotation values as fingerprints only", () => {
    const r = reduceMeta(meta, policy());
    expect(r.untrusted["material.name"]).toBe("api");
    expect(r.untrusted["material.namespace"]).toBe("payments");
    expect(r.untrusted["material.labels[0].key"]).toBe("app");
    expect(r.untrusted["material.labels[1].key"]).toBe("tier");
    expect(r.untrusted["material.annotations[0].key"]).toBe("kubectl.kubernetes.io/last-applied-configuration");
    expect(r.fingerprints["material.annotations[0].value"]).toEqual({
      detector: "aws_access_key_id",
      hmac: keyedHash(KEY, PLANTED.AWS_ACCESS_KEY_ID),
    });
    expect(r.fingerprints["material.annotations[1].value"]).toBeUndefined();
    expect(r.untrusted["material.labels[0].value"]).toBe("api");
    expect(r.untrusted["material.labels[1].value"]).toBe("backend");
    expect(r.material).toMatchObject({
      system_namespace: false,
      labels_count: 2,
      annotations_count: 2,
      owner_kind: "ReplicaSet",
    });
    expect(r.untrusted["material.owner_name"]).toBe("api-7d9f8b6c5");
    expect(JSON.stringify(r)).not.toContain(PLANTED.AWS_ACCESS_KEY_ID);
    expect(JSON.stringify(r)).not.toContain("team-a");
  });

  it("a credential-shaped label value survives only as a fingerprint, never as a side-table string", () => {
    const r = reduceMeta({ ...meta, labels: { key: PLANTED.AWS_ACCESS_KEY_ID, app: "api" } }, policy());
    expect(r.untrusted["material.labels[0].value"]).toBe("api");
    expect(r.untrusted["material.labels[1].value"]).toBeUndefined();
    expect(r.fingerprints["material.labels[1].value"]).toEqual({
      detector: "aws_access_key_id",
      hmac: keyedHash(KEY, PLANTED.AWS_ACCESS_KEY_ID),
    });
    expect(JSON.stringify(r)).not.toContain(PLANTED.AWS_ACCESS_KEY_ID);
  });

  it("keeps uid and creation time volatile by default and material for identity kinds", () => {
    const r = reduceMeta(meta, policy());
    expect(r.volatile).toEqual({ uid: meta.uid, created_at: meta.creationTimestamp });
    expect(r.material.uid).toBeUndefined();
    const id = reduceMeta(meta, policy(), "material", { identityMaterial: true });
    expect(id.material).toMatchObject({ uid: meta.uid, created_at: meta.creationTimestamp });
    expect(id.volatile).toEqual({});
  });

  it("truncates long untrusted strings", () => {
    const r = reduceMeta({ name: "x".repeat(5000) }, policy());
    expect(r.untrusted["material.name"]).toHaveLength(MAX_UNTRUSTED_CHARS);
    expect(truncate("short")).toBe("short");
  });
});

describe("controllerIdentity", () => {
  it("collapses ReplicaSet pods onto their Deployment and CronJob Jobs onto the CronJob", () => {
    expect(
      controllerIdentity({
        name: "api-7d9f8b6c5-abcde",
        labels: { "pod-template-hash": "7d9f8b6c5" },
        ownerReferences: [{ kind: "ReplicaSet", name: "api-7d9f8b6c5", controller: true }],
      }),
    ).toEqual({ kind: "Deployment", name: "api" });
    expect(
      controllerIdentity({
        name: "wardensec-29281234-x1y2z",
        ownerReferences: [{ kind: "Job", name: "wardensec-29281234", controller: true }],
      }),
    ).toEqual({ kind: "CronJob", name: "wardensec" });
    expect(
      controllerIdentity({ name: "db-0", ownerReferences: [{ kind: "StatefulSet", name: "db", controller: true }] }),
    ).toEqual({
      kind: "StatefulSet",
      name: "db",
    });
    expect(controllerIdentity({ name: "bare" })).toEqual({ kind: "Pod", name: "bare" });
    expect(
      controllerIdentity({
        name: "rs-only-x",
        ownerReferences: [{ kind: "ReplicaSet", name: "rs-only", controller: true }],
      }),
    ).toEqual({
      kind: "ReplicaSet",
      name: "rs-only",
    });
  });
});

describe("identifiers", () => {
  it("keyed-hashes only format-validated IAM ARNs", () => {
    const p = policy();
    const arn = "arn:aws:iam::123456789012:role/payments-api";
    expect(iamArnHash(p, arn)).toBe(keyedHash(KEY, arn));
    expect(iamArnHash(p, "not an arn")).toBeUndefined();
    expect(iamArnHash(p, "arn:aws:s3:::bucket")).toBeUndefined();
    expect(iamArnHash(p, undefined)).toBeUndefined();
  });

  it("extracts image digests and builds stable ids", () => {
    expect(imageDigest(`docker-pullable://repo/img@sha256:${"c".repeat(64)}`)).toBe(`sha256:${"c".repeat(64)}`);
    expect(imageDigest("repo/img:tag")).toBeUndefined();
    expect(stableId("c", "Pod", "n", "ns")).toBe("c/Pod/ns/n");
    expect(stableId("c", "Node", "n")).toBe("c/Node/n");
    expect(tokenOr("free text here", "fallback")).toBe("fallback");
    expect(tokens(["b", "a", "bad value"])).toEqual(["a", "b", "invalid"]);
  });
});
