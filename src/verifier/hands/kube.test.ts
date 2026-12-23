import { expect, it, vi } from "vitest";
import { podTarget } from "../testing/case-input.js";
import type { Obj } from "./common.js";
import { quarantine } from "./containment.js";
import { kubeHand } from "./kube.js";

it("waits for a matching terminating quarantine policy without another delete", async () => {
  const target = podTarget("api");
  const hash = "a".repeat(64);
  const arn = String(target.cluster_arn);
  const labels = { [quarantine]: `${target.uid}-${hash.slice(0, 12)}` };
  const metadata = {
    name: `wardensec-quarantine-${labels[quarantine]}`,
    namespace: "default",
    uid: "policy-uid",
    resourceVersion: "31",
    labels,
    finalizers: ["networking.k8s.aws/resources"],
    deletionTimestamp: "2026-10-20T10:25:00Z",
    ownerReferences: [{ apiVersion: "v1", kind: "Pod", name: "api", uid: target.uid }],
  };
  const policy = {
    apiVersion: "networking.k8s.io/v1",
    kind: "NetworkPolicy",
    metadata,
    spec: { podSelector: { matchLabels: labels }, policyTypes: ["Ingress", "Egress"] },
  };
  const pod = {
    apiVersion: "v1",
    kind: "Pod",
    metadata: { name: "api", namespace: "default", uid: target.uid, resourceVersion: "1" },
    spec: {},
  };
  let current: Obj | null = policy as Obj;
  const reader = {
    getObject: (path: string) => Promise.resolve(path.includes("/networkpolicies/") ? current : (pod as Obj)),
  };
  let ms = 0;
  const write = vi.fn();
  const hand = kubeHand({
    target,
    reader,
    writer: () => ({ write }),
    nodeGroupHash: undefined,
    now: () => ms,
    sleep: (delay) => {
      ms += delay;
      return Promise.resolve();
    },
  });
  const call = {
    item: 0,
    step: 0,
    op: "unlabel_pod",
    account: arn.split(":")[4] as string,
    region: "us-east-1",
    resource_arn: arn,
    params: {},
    recorded_prior: { Uid: String(target.uid), Value: null },
  };
  expect(await hand.observe(hash, call)).toBe("none");
  await expect(hand.call(hash, call)).rejects.toThrow("readback pending");
  expect(write).not.toHaveBeenCalled();
  current = { ...policy, metadata: { ...metadata, finalizers: ["other.test/foreign"] } } as Obj;
  expect(await hand.call(hash, call)).toEqual({ outcome: "QuarantinePolicyChanged" });
  current = { ...policy, spec: { podSelector: {} } } as Obj;
  expect(await hand.call(hash, call)).toEqual({ outcome: "QuarantinePolicyChanged" });
  current = null;
  expect(await hand.call(hash, call)).toEqual({ outcome: "already" });
  expect(await hand.observe(hash, call)).toBe("effect");
  expect(write).not.toHaveBeenCalled();
});
