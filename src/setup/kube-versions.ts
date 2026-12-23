import { z } from "zod";
import { callAllListed } from "../install/aws-call.js";
import { KUBERNETES_FALLBACK } from "../launch/network.js";
import type { SetupAws } from "./aws.js";
import { raiseSetupRefusal } from "./refusal.js";

export { KUBERNETES_FALLBACK };

// A00 and A05 judge the cluster's version by what EKS serves (eks:DescribeClusterVersions), here; unread, the fallback.

export interface ServedVersion {
  version: string;
  status: "STANDARD_SUPPORT" | "EXTENDED_SUPPORT";
  endOfExtendedSupport: string | null;
}
export type ServedVersions = { read: true; versions: readonly ServedVersion[] } | { read: false; why: string };

export type KubernetesVerdict =
  | { ok: true; sentence: string; fallback: boolean }
  | {
      ok: false;
      id: "CLUSTER_TOO_OLD" | "CLUSTER_TOO_NEW";
      sentence: string;
      fallback: boolean;
      oldest: string;
      newest: string;
    };

const Timestamp = z.union([z.date(), z.string(), z.number()]);
const ClusterVersions = z.object({
  clusterVersions: z
    .array(
      z.object({
        clusterVersion: z.string().optional(),
        versionStatus: z.string().optional(),
        endOfExtendedSupportDate: Timestamp.optional(),
      }),
    )
    .optional(),
  nextToken: z.string().optional(),
});

function day(t: z.infer<typeof Timestamp> | undefined): string | null {
  if (t === undefined) return null;
  const d = t instanceof Date ? t : new Date(t);
  return Number.isNaN(d.getTime()) ? null : d.toISOString().slice(0, 10);
}

/** The major and minor of a cluster version ("1.32", "1.32.4", "v1.32"), or null when it is not one. */
export function minorOf(version: string): [number, number] | null {
  const m = /^v?(\d{1,3})\.(\d{1,3})(?:\.|-|$)/.exec(version.trim());
  return m === null ? null : [Number(m[1]), Number(m[2])];
}

const compare = (a: readonly [number, number], b: readonly [number, number]): number => a[0] - b[0] || a[1] - b[1];
const dotted = (m: readonly [number, number]): string => `${m[0]}.${m[1]}`;

/** The versions EKS serves here. A failure or an empty list is "not read", never "none". */
export async function readServedVersions(aws: SetupAws): Promise<ServedVersions> {
  try {
    const out = await callAllListed(aws, "eks", "DescribeClusterVersions", {}, ClusterVersions, "clusterVersions");
    const versions: ServedVersion[] = [];
    for (const v of out.clusterVersions ?? []) {
      const status = v.versionStatus;
      if (status !== "STANDARD_SUPPORT" && status !== "EXTENDED_SUPPORT") continue;
      const m = minorOf(v.clusterVersion ?? "");
      if (m === null) continue;
      versions.push({ version: dotted(m), status, endOfExtendedSupport: day(v.endOfExtendedSupportDate) });
    }
    if (versions.length === 0) return { read: false, why: "eks:DescribeClusterVersions listed no supported version" };
    versions.sort((a, b) => compare(minorOf(a.version) as [number, number], minorOf(b.version) as [number, number]));
    return { read: true, versions };
  } catch (e) {
    const what = e instanceof Error ? e.message : String(e);
    return { read: false, why: `eks:DescribeClusterVersions: ${what.slice(0, 200)}` };
  }
}

const NOT_READ = "EKS's own list was not read, so this release's own list was used";

/** Judges the control plane's version; `served` null or unread judges by the fallback pin and says so. */
export function judgeKubernetes(version: string, served: ServedVersions | null): KubernetesVerdict {
  const live = served?.read === true ? served.versions : null;
  const fallback = live === null;
  const fb = [minorOf(KUBERNETES_FALLBACK.min), minorOf(KUBERNETES_FALLBACK.max)] as [
    [number, number],
    [number, number],
  ];
  // A live list can add newer minors, but it cannot lower the chart minimum.
  const first = live?.find((entry) => {
    const minor = minorOf(entry.version);
    return minor !== null && compare(minor, fb[0]) >= 0;
  });
  const oldest = first ? (minorOf(first.version) as [number, number]) : fb[0];
  const newest =
    live === null ? fb[1] : (minorOf((live[live.length - 1] as ServedVersion).version) as [number, number]);
  const range = `${dotted(fb[0])} to ${dotted(fb[1])}`;
  const m = minorOf(version);
  const shown = version.trim() === "" ? "(version not reported)" : version.trim().slice(0, 40);
  const why = fallback ? ` (${NOT_READ}: ${range})` : "";
  if (m === null || compare(m, oldest) < 0) {
    return {
      ok: false,
      id: raiseSetupRefusal("CLUSTER_TOO_OLD", "PREFLIGHT"),
      fallback,
      oldest: dotted(oldest),
      newest: dotted(newest),
      sentence:
        m === null
          ? `Kubernetes ${shown}: not a version this release can read; the oldest EKS serves is ${dotted(oldest)}${why}.`
          : live !== null && live.some((entry) => entry.version === dotted(m))
            ? `Kubernetes ${shown}: this release requires Kubernetes ${dotted(fb[0])} or later. EKS upgrades a control plane one minor version at a time.`
            : `Kubernetes ${shown}: EKS no longer serves it; the oldest it serves is ${dotted(oldest)}. EKS upgrades a control plane one minor version at a time${why}.`,
    };
  }
  if (compare(m, newest) > 0) {
    return {
      ok: false,
      id: raiseSetupRefusal("CLUSTER_TOO_NEW", "PREFLIGHT"),
      fallback,
      oldest: dotted(oldest),
      newest: dotted(newest),
      sentence: `Kubernetes ${shown}: newer than any version this release knows; the newest it lists is ${dotted(newest)}. Install a release that names ${dotted(m)}${why}.`,
    };
  }
  if (live === null) {
    return {
      ok: true,
      fallback: true,
      sentence: `Kubernetes ${dotted(m)}: inside the ${range} this release supports. ${NOT_READ}.`,
    };
  }
  const entry = live.find((v) => v.version === dotted(m));
  if (entry === undefined) {
    return {
      ok: false,
      id: raiseSetupRefusal("CLUSTER_TOO_OLD", "PREFLIGHT"),
      fallback: false,
      oldest: dotted(oldest),
      newest: dotted(newest),
      sentence: `Kubernetes ${dotted(m)}: EKS no longer serves it; the oldest it serves is ${dotted(oldest)}. EKS upgrades a control plane one minor version at a time.`,
    };
  }
  return {
    ok: true,
    fallback: false,
    sentence:
      entry.endOfExtendedSupport === null
        ? `Kubernetes ${entry.version}: EKS lists it as ${entry.status === "EXTENDED_SUPPORT" ? "in extended support" : "supported"}.`
        : `Kubernetes ${entry.version}: EKS supports it until ${entry.endOfExtendedSupport}.`,
  };
}
