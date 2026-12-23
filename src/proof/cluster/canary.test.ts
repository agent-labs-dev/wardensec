import { describe, expect, it } from "vitest";
import {
  type CanaryCluster,
  type CanaryReport,
  canaryProbe,
  canaryTarget,
  decideGate,
  parseCanaryReport,
  placeF1,
  runClusterGate,
} from "./canary.js";
import { NOT_TESTED_GATE, NOT_TESTED_NETWORK } from "./names.js";

const RUN = "r1a2b3";
const IMAGE = `registry.invalid/wardensec@sha256:${"1".repeat(64)}`;
const CLOSED: CanaryReport = { imds: "unreachable", service: "unreachable", pod: "unreachable", control: "reached" };

describe("the cluster gate's verdict (section 6.5)", () => {
  it("runs F1 on Fargate when the canary reaches neither the metadata address nor the canary Service", () => {
    expect(decideGate("prod", "fargate", CLOSED)).toEqual({ f1: "run", cluster: "prod", place: "fargate" });
  });

  it("runs F1 on a node only when the same canary fails there: the cluster enforces network policy", () => {
    expect(decideGate("prod", "node", CLOSED)).toEqual({ f1: "run", cluster: "prod", place: "node" });
  });

  for (const [what, report] of [
    ["169.254.169.254", { ...CLOSED, imds: "reached" }],
    ["the canary Service", { ...CLOSED, service: "reached" }],
    ["the canary Service's pod", { ...CLOSED, pod: "reached" }],
  ] as const) {
    for (const place of ["fargate", "node"] as const) {
      it(`drops F1 and prints the not-tested line when the canary on ${place} reaches ${what}`, () => {
        const g = decideGate("prod", place, report);
        expect(g.f1).toBe("dropped");
        expect(g.f1 === "dropped" && g.line).toBe(NOT_TESTED_NETWORK);
        expect(NOT_TESTED_NETWORK).toBe("not tested: cluster does not enforce network policy");
      });
    }
  }

  it("drops F1 (never assumes it safe) when the gate shows no result or its own control call failed", () => {
    expect(decideGate("prod", "fargate", null)).toMatchObject({ f1: "dropped", line: NOT_TESTED_GATE });
    expect(decideGate("prod", "fargate", { ...CLOSED, control: "unreachable" })).toMatchObject({
      f1: "dropped",
      line: NOT_TESTED_GATE,
    });
    expect(decideGate("prod", "node", { ...CLOSED, imds: "unknown" })).toMatchObject({
      f1: "dropped",
      line: NOT_TESTED_GATE,
    });
  });

  it("prints the network line, not the gate line, when a reach and a failed control come together", () => {
    expect(decideGate("prod", "fargate", { ...CLOSED, imds: "reached", control: "unknown" })).toMatchObject({
      line: NOT_TESTED_NETWORK,
    });
  });

  it("places F1 on Fargate whenever the cluster can take a profile, and on a node only otherwise", () => {
    expect(placeF1({ privateSubnets: ["subnet-0a"], fargateInRegion: true })).toBe("fargate");
    expect(placeF1({ privateSubnets: [], fargateInRegion: true })).toBe("node");
    expect(placeF1({ privateSubnets: ["subnet-0a"], fargateInRegion: false })).toBe("node");
  });
});

describe("the canary's report", () => {
  it("reads the probe's termination message, and anything else as no result", () => {
    const text = JSON.stringify({
      v: 1,
      results: { imds: "unreachable", service: "unreachable", pod: "unreachable", control: "reached" },
    });
    expect(parseCanaryReport(text)).toEqual(CLOSED);
    expect(parseCanaryReport(null)).toBeNull();
    expect(parseCanaryReport("{")).toBeNull();
    expect(parseCanaryReport(JSON.stringify({ v: 2, results: {} }))).toBeNull();
    expect(parseCanaryReport(JSON.stringify({ v: 1, results: { imds: "maybe" } }))).toEqual({
      imds: "unknown",
      service: "unknown",
      pod: "unknown",
      control: "unknown",
    });
  });
});

describe("the canary objects", () => {
  it("are run-labeled, restricted, token-free pods and a ClusterIP Service in the canary namespace", () => {
    const [backend, svc] = canaryTarget(RUN, IMAGE);
    expect(backend).toMatchObject({ kind: "Pod", metadata: { namespace: "wardensec-proof-canary" } });
    expect(svc).toMatchObject({
      kind: "Service",
      spec: { type: "ClusterIP" },
      metadata: { name: `wdp-${RUN}-canary` },
    });
    const probe = canaryProbe(RUN, IMAGE, { service: "10.100.0.10", pod: "10.0.12.34" });
    expect(probe).toMatchObject({
      kind: "Pod",
      metadata: { namespace: "wardensec-proof", labels: { "wardensec-proof": RUN } },
      spec: { automountServiceAccountToken: false, restartPolicy: "Never" },
    });
    for (const pod of [backend, probe]) {
      const spec = pod?.spec as Record<string, unknown>;
      expect(spec.securityContext).toMatchObject({ runAsNonRoot: true, seccompProfile: { type: "RuntimeDefault" } });
      const c = (spec.containers as { securityContext: unknown; image: string }[])[0];
      expect(c?.image).toBe(IMAGE);
      expect(c?.securityContext).toMatchObject({ allowPrivilegeEscalation: false, capabilities: { drop: ["ALL"] } });
      expect(spec.hostNetwork).toBeUndefined();
      expect(spec.nodeName).toBeUndefined();
    }
    const args = (probe.spec as { containers: { command: string[] }[] }).containers[0]?.command ?? [];
    expect(JSON.parse(args[3] ?? "[]")).toEqual([
      { name: "imds", host: "169.254.169.254", port: 80 },
      { name: "service", host: "10.100.0.10", port: 80 },
      { name: "pod", host: "10.0.12.34", port: 8080 },
    ]);
  });

  // The release image declares VOLUME /tmp. Without its own mount a pod gets a writable /tmp on the node's disk.
  it("give both pods an explicit small, read-only, memory-backed /tmp over the image's volume", () => {
    const [backend] = canaryTarget(RUN, IMAGE);
    const probe = canaryProbe(RUN, IMAGE, { service: "10.100.0.10", pod: "10.0.12.34" });
    for (const pod of [backend, probe]) {
      const spec = pod?.spec as {
        containers: { volumeMounts?: unknown; securityContext: unknown }[];
        volumes?: unknown;
      };
      expect(spec.containers[0]?.volumeMounts).toEqual([{ name: "tmp", mountPath: "/tmp", readOnly: true }]);
      expect(spec.volumes).toEqual([{ name: "tmp", emptyDir: { medium: "Memory", sizeLimit: "1Mi" } }]);
      expect(spec.containers[0]?.securityContext).toMatchObject({ readOnlyRootFilesystem: true });
    }
  });

  it("refuses an address that is not an IPv4 address", () => {
    expect(() => canaryProbe(RUN, IMAGE, { service: "x; rm -rf /", pod: "10.0.0.1" })).toThrow();
  });
});

describe("running the gate", () => {
  function fake(report: CanaryReport | null, addresses: { service: string; pod: string } | null = null) {
    const seen: string[] = [];
    const k: CanaryCluster = {
      create(objs) {
        for (const o of objs) seen.push(`create ${o.kind} ${o.metadata.namespace}/${o.metadata.name}`);
        return Promise.resolve();
      },
      addresses: () => Promise.resolve(addresses ?? { service: "10.100.0.10", pod: "10.0.12.34" }),
      terminationMessage(ns, name) {
        seen.push(`wait ${ns}/${name}`);
        return Promise.resolve(report === null ? null : JSON.stringify({ v: 1, results: report }));
      },
      remove(objs) {
        for (const o of objs) seen.push(`remove ${o.kind} ${o.metadata.namespace}/${o.metadata.name}`);
        return Promise.resolve();
      },
    };
    return { k, seen };
  }
  const FACTS = { privateSubnets: ["subnet-0a"], fargateInRegion: true };

  it("plants the target, probes from the proof namespace, removes everything, and runs F1 on Fargate", async () => {
    const { k, seen } = fake(CLOSED);
    expect(await runClusterGate({ run: RUN, cluster: "prod", image: IMAGE, facts: FACTS }, k)).toEqual({
      f1: "run",
      cluster: "prod",
      place: "fargate",
    });
    expect(seen).toEqual([
      `create Pod wardensec-proof-canary/wdp-${RUN}-canary-target`,
      `create Service wardensec-proof-canary/wdp-${RUN}-canary`,
      `create Pod wardensec-proof/wdp-${RUN}-canary`,
      `wait wardensec-proof/wdp-${RUN}-canary`,
      `remove Pod wardensec-proof/wdp-${RUN}-canary`,
      `remove Pod wardensec-proof-canary/wdp-${RUN}-canary-target`,
      `remove Service wardensec-proof-canary/wdp-${RUN}-canary`,
    ]);
  });

  it("drops F1 with the network line when the live canary reaches the metadata address", async () => {
    const { k } = fake({ ...CLOSED, imds: "reached" });
    const g = await runClusterGate({ run: RUN, cluster: "prod", image: IMAGE, facts: FACTS }, k);
    expect(g).toMatchObject({ f1: "dropped", line: NOT_TESTED_NETWORK });
  });

  it("drops F1 with the gate line, and still cleans up, when the canary never finishes or a call throws", async () => {
    const { k, seen } = fake(null);
    expect(await runClusterGate({ run: RUN, cluster: "prod", image: IMAGE, facts: FACTS }, k)).toMatchObject({
      f1: "dropped",
      line: NOT_TESTED_GATE,
    });
    expect(seen.filter((s) => s.startsWith("remove"))).toHaveLength(3);
    const { k: k2, seen: seen2 } = fake(CLOSED);
    k2.addresses = () => Promise.reject(new Error("api down"));
    expect(await runClusterGate({ run: RUN, cluster: "prod", image: IMAGE, facts: FACTS }, k2)).toMatchObject({
      f1: "dropped",
      line: NOT_TESTED_GATE,
    });
    // The probe was never made, so only the target and its Service are removed.
    expect(seen2.filter((s) => s.startsWith("remove"))).toHaveLength(2);
  });
});
