import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { AwsCallError } from "../install/aws-call.js";
import { KUBERNETES_FALLBACK } from "../launch/network.js";
import { SETUP_ACTIONS } from "./actions.js";
import type { SetupAws } from "./aws.js";
import { judgeKubernetes, readServedVersions, type ServedVersions } from "./kube-versions.js";

// DescribeClusterVersions shape with the oldest supported minor in extended support.
const RAW = [
  ["1.32", "EXTENDED_SUPPORT", "2026-03-23", "2027-03-23"],
  ["1.33", "EXTENDED_SUPPORT", "2026-07-29", "2027-07-29"],
  ["1.34", "EXTENDED_SUPPORT", "2026-12-02", "2027-12-02"],
  ["1.35", "STANDARD_SUPPORT", "2027-03-27", "2028-03-27"],
  ["1.36", "STANDARD_SUPPORT", "2027-07-01", "2028-07-01"],
  ["1.37", "STANDARD_SUPPORT", "2027-11-01", "2028-11-01"],
] as const;
const page = (rows: readonly (readonly [string, string, string, string])[] = RAW) => ({
  clusterVersions: rows.map(([clusterVersion, versionStatus, std, ext]) => ({
    clusterVersion,
    versionStatus,
    endOfStandardSupportDate: new Date(`${std}T00:00:00Z`),
    endOfExtendedSupportDate: new Date(`${ext}T00:00:00Z`),
  })),
});

function aws(routes: Record<string, (input: Readonly<Record<string, unknown>>) => unknown>): SetupAws & {
  calls: string[];
} {
  const calls: string[] = [];
  return {
    calls,
    call: (service, action, input, output) => {
      calls.push(`${service}:${action}`);
      const route = routes[`${service}:${action}`];
      try {
        if (route === undefined) throw new AwsCallError(service, action, "AccessDeniedException", 403);
        return Promise.resolve(output.parse(route(input)));
      } catch (e) {
        return Promise.reject(e);
      }
    },
  };
}

const live = (rows?: Parameters<typeof page>[0]) =>
  readServedVersions(aws({ "eks:DescribeClusterVersions": () => page(rows) }));

describe("reading what EKS serves", () => {
  it("reads eks:DescribeClusterVersions through setup's door and keeps the versions EKS supports, with their dates", async () => {
    expect(SETUP_ACTIONS.some(([s, a]) => s === "eks" && a === "DescribeClusterVersions")).toBe(true);
    const served = await live();
    expect(served).toEqual({
      read: true,
      versions: RAW.map(([version, status, , ext]) => ({ version, status, endOfExtendedSupport: ext })),
    });
  });

  it("drops a version EKS lists as UNSUPPORTED, and reads dates sent as strings", async () => {
    const served = await readServedVersions(
      aws({
        "eks:DescribeClusterVersions": () => ({
          clusterVersions: [
            { clusterVersion: "1.31", versionStatus: "UNSUPPORTED", endOfExtendedSupportDate: "2026-11-26T00:00:00Z" },
            {
              clusterVersion: "1.32",
              versionStatus: "EXTENDED_SUPPORT",
              endOfExtendedSupportDate: "2027-03-23T00:00:00Z",
            },
          ],
        }),
      }),
    );
    expect(served).toEqual({
      read: true,
      versions: [{ version: "1.32", status: "EXTENDED_SUPPORT", endOfExtendedSupport: "2027-03-23" }],
    });
  });

  it("says it did not read when the call fails or lists nothing", async () => {
    const refused = await readServedVersions(aws({}));
    expect(refused).toMatchObject({ read: false });
    expect((refused as { why: string }).why).toContain("AccessDeniedException");
    const empty = await readServedVersions(aws({ "eks:DescribeClusterVersions": () => ({ clusterVersions: [] }) }));
    expect(empty).toMatchObject({ read: false });
  });
});

describe("judging a cluster's Kubernetes version against what EKS serves", () => {
  it("passes 1.32 in extended support and says until when EKS supports it", async () => {
    const v = judgeKubernetes("1.32", await live());
    expect(v).toMatchObject({ ok: true, fallback: false });
    expect(v.sentence).toBe("Kubernetes 1.32: EKS supports it until 2027-03-23.");
  });

  it("passes 1.37, the newest EKS lists", async () => {
    const v = judgeKubernetes("1.37", await live());
    expect(v).toMatchObject({ ok: true, fallback: false });
    expect(v.sentence).toBe("Kubernetes 1.37: EKS supports it until 2028-11-01.");
  });

  it("passes a version with a patch part, as the cluster reports it", async () => {
    expect(judgeKubernetes("1.34.2", await live())).toMatchObject({ ok: true });
  });

  it("refuses 1.31, which EKS no longer lists, CLUSTER_TOO_OLD, naming the oldest version EKS serves", async () => {
    const v = judgeKubernetes("1.31", await live());
    expect(v).toMatchObject({ ok: false, id: "CLUSTER_TOO_OLD", fallback: false, oldest: "1.32" });
    expect(v.sentence).toContain("Kubernetes 1.31");
    expect(v.sentence).toContain("EKS no longer serves");
    expect(v.sentence).toContain("oldest it serves is 1.32");
  });

  it("keeps the chart minimum when a stale EKS list still includes 1.31", async () => {
    const stale = await live([["1.31", "EXTENDED_SUPPORT", "2025-11-26", "2026-11-26"], ...RAW]);
    const v = judgeKubernetes("v1.31.14", stale);
    expect(v).toMatchObject({ ok: false, id: "CLUSTER_TOO_OLD", fallback: false, oldest: "1.32" });
    expect(v.sentence).toContain("this release requires Kubernetes 1.32 or later");
    expect(judgeKubernetes("1.32", stale)).toMatchObject({ ok: true, fallback: false });
  });

  it("refuses a version newer than any EKS lists CLUSTER_TOO_NEW", async () => {
    const v = judgeKubernetes("1.38", await live());
    expect(v).toMatchObject({ ok: false, id: "CLUSTER_TOO_NEW", fallback: false });
    expect(v.sentence).toContain("newest it lists is 1.37");
  });

  it("refuses a version that is not a version", async () => {
    expect(judgeKubernetes("", await live())).toMatchObject({ ok: false, id: "CLUSTER_TOO_OLD" });
    expect(judgeKubernetes("one.thirty", await live())).toMatchObject({ ok: false, id: "CLUSTER_TOO_OLD" });
  });

  it("falls back to the release's own list when the read failed, and says so", async () => {
    const failed: ServedVersions = await readServedVersions(aws({}));
    const ok = judgeKubernetes("1.32", failed);
    expect(ok).toMatchObject({ ok: true, fallback: true });
    expect(ok.sentence).toContain("Kubernetes 1.32");
    expect(ok.sentence).toContain("EKS's own list was not read");
    expect(ok.sentence).toContain(`${KUBERNETES_FALLBACK.min} to ${KUBERNETES_FALLBACK.max}`);
    expect(judgeKubernetes("1.37", failed)).toMatchObject({ ok: true, fallback: true });
    expect(judgeKubernetes("1.31", failed)).toMatchObject({
      ok: false,
      id: "CLUSTER_TOO_OLD",
      fallback: true,
      oldest: "1.32",
    });
    expect(judgeKubernetes("1.38", failed)).toMatchObject({ ok: false, id: "CLUSTER_TOO_NEW", fallback: true });
    expect(judgeKubernetes("1.31", failed).sentence).toContain("EKS's own list was not read");
    // A read that was never made (an older caller, a test) is the same as one that failed.
    expect(judgeKubernetes("1.32", null)).toMatchObject({ ok: true, fallback: true });
  });
});

describe("the fallback pin", () => {
  it("is 1.32 to 1.37, reviewed each release", () => {
    expect(KUBERNETES_FALLBACK).toEqual({ min: "1.32", max: "1.37" });
  });

  // The oldest and the newest supported version are the two the admission envtests run against in CI (deps.allowlist
  // `# envtest` is the newest, `# envtest-oldest` the oldest), so what the preflight admits was tested at both ends.
  it("starts at the oldest apiserver CI's envtests run and ends at the newest", () => {
    const allow = readFileSync(fileURLToPath(new URL("../../deps.allowlist", import.meta.url)), "utf8");
    const minor = (header: string): string | undefined => {
      const at = allow.split("\n").findIndex((l) => l.trim() === header);
      const line = allow
        .split("\n")
        .slice(at + 1)
        .find((l) => l.startsWith("kube-apiserver@"));
      return /^kube-apiserver@(\d+\.\d+)\.\d+$/.exec(line ?? "")?.[1];
    };
    expect(minor("# envtest-oldest")).toBe(KUBERNETES_FALLBACK.min);
    expect(minor("# envtest")).toBe(KUBERNETES_FALLBACK.max);
  });
});
