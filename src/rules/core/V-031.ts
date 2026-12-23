import { z } from "zod";
import type { EvidenceRecord, Facts, FieldPath, Finding } from "../../model/index.js";
import { fingerprintFor, ruleMajor } from "../../model/index.js";
import { cite, makeFinding, resourceOf } from "../build.js";
import { verified } from "../facts/index.js";
import { type CheckDecl, type Rule, type RuleCtx, stateCoverage, stateSnapshot } from "../types.js";

// V-031 Privileged workload posture (row V-031; aws-05). Records from a reader that predates a leaf (no
// `host_path_sensitive`) are undecided on that check, never clean. A pod made by hand (no controller) is always its own
// finding, whatever it copies.
const RULE_ID = "V-031";
const VERSION = "1.0";
const SOURCES = ["aws K8-05"] as const;
const MAX_CITATIONS = 25;

export const TITLES = {
  PRIVILEGED: "Workload runs a privileged container",
  HOST_NAMESPACE: "Workload shares the node's process, IPC or network namespace",
  HOST_MOUNT: "Workload mounts a sensitive directory of the node",
  ROOT: "Workload runs a container as root",
} as const;
type Code = keyof typeof TITLES;

const CHECK: Readonly<Record<Code, string>> = {
  PRIVILEGED: "privileged",
  HOST_NAMESPACE: "host_namespace",
  HOST_MOUNT: "host_mount",
  ROOT: "root",
};

const NEEDS = ["k8s.workload", "k8s.pod"] as const;
const CHECKS: readonly CheckDecl[] = (Object.keys(TITLES) as Code[]).map((code) => ({
  id: CHECK[code],
  mode: "state",
  needs: [...NEEDS],
  titles: [TITLES[code]],
}));

const Container = z.looseObject({
  image_h: z.string().nullable().optional(),
  privileged: z.boolean().optional(),
  run_as_root: z.boolean().nullable().optional(),
});
const Spec = z
  .looseObject({
    host_network: z.boolean().optional(),
    host_pid: z.boolean().optional(),
    host_ipc: z.boolean().optional(),
    pod_run_as_root: z.boolean().nullable().optional(),
    containers: z.array(Container).optional(),
    init_containers: z.array(Container).optional(),
    ephemeral_containers: z.union([z.number(), z.array(Container)]).optional(),
    volumes: z.looseObject({ host_path_sensitive: z.number().optional() }).optional(),
  })
  .optional();
const K8sMaterial = z.looseObject({
  system_namespace: z.boolean().optional(),
  owner_kind: z.string().optional(),
  spec: Spec,
  template: Spec,
});
type Ctr = z.infer<typeof Container>;

interface Posture {
  key: "spec" | "template";
  privileged: { at: FieldPath; image: string }[];
  hostPid: boolean;
  hostIpc: boolean;
  hostNetwork: boolean;
  // undefined: the reader did not carry the leaf, so the check is undecided.
  sensitiveMounts: number | undefined;
  roots: FieldPath[];
  // Everything above and the images, as one comparable string.
  signature: string;
}

function postureOf(record: EvidenceRecord, includeOwned: boolean): Posture | null {
  const parsed = K8sMaterial.safeParse(record.material);
  if (!parsed.success || parsed.data.system_namespace !== false) return null;
  if (!includeOwned && record.kind === "k8s.workload" && parsed.data.owner_kind !== undefined) return null;
  const key = record.kind === "k8s.pod" ? "spec" : "template";
  const spec = parsed.data[key];
  if (spec === undefined) return null;
  const list: { at: string; c: Ctr }[] = [
    ...(spec.containers ?? []).map((c, i) => ({ at: `material.${key}.containers[${i}]`, c })),
    ...(spec.init_containers ?? []).map((c, i) => ({ at: `material.${key}.init_containers[${i}]`, c })),
    ...(Array.isArray(spec.ephemeral_containers) ? spec.ephemeral_containers : []).map((c, i) => ({
      at: `material.${key}.ephemeral_containers[${i}]`,
      c,
    })),
  ];
  const privileged: Posture["privileged"] = [];
  const roots: FieldPath[] = [];
  const sig: unknown[] = [];
  for (const { at, c } of list) {
    const root = c.run_as_root ?? spec.pod_run_as_root ?? null;
    if (c.privileged === true) privileged.push({ at: `${at}.privileged`, image: String(c.image_h ?? "") });
    if (root === true) roots.push(c.run_as_root === true ? `${at}.run_as_root` : `material.${key}.pod_run_as_root`);
    sig.push([c.image_h ?? null, c.privileged === true, root === true]);
  }
  const mounts = spec.volumes?.host_path_sensitive;
  const p: Posture = {
    key,
    privileged,
    hostPid: spec.host_pid === true,
    hostIpc: spec.host_ipc === true,
    hostNetwork: spec.host_network === true,
    sensitiveMounts: mounts,
    roots: [...new Set(roots)],
    signature: "",
  };
  p.signature = JSON.stringify([sig, p.hostPid, p.hostIpc, p.hostNetwork, (mounts ?? 0) > 0]);
  return p;
}

// The namespace join key the collector writes (collectors/k8s/keys.ts nsKey): a reserved literal or a keyed hash.
const JoinVolatile = z.looseObject({ join: z.looseObject({ ns: z.string().optional() }).optional() });
function joinNs(record: EvidenceRecord): string | undefined {
  const v = JoinVolatile.safeParse(record.volatile);
  return v.success ? v.data.join?.ns : undefined;
}

const PodController = z.looseObject({ controller_kind: z.string().optional() });
function controllerOf(record: EvidenceRecord): string | undefined {
  const m = PodController.safeParse(record.material);
  return m.success ? m.data.controller_kind : undefined;
}

function usable(ctx: RuleCtx): boolean {
  return stateCoverage(ctx)
    .receiptsFor("k8s")
    .some((r) => r.status === "OK" || r.status === "PARTIAL");
}

function byEid(a: EvidenceRecord, b: EvidenceRecord): number {
  return a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0;
}

function finding(
  rule: Rule,
  ctx: RuleCtx,
  code: Code,
  record: EvidenceRecord,
  fields: FieldPath[],
  floor: "medium" | "high",
  facts: Facts,
): Finding {
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base: floor,
    ceiling: rule.band[1],
    band: rule.band,
    basis: [
      verified("reach", `k8s_workload_${CHECK[code]}`, true, {
        source: record.kind,
        kind: "evidence",
        observed_at: record.observed_at,
        refs: [record.eid],
      }),
    ],
  });
  return makeFinding(rule, ctx.clock, {
    conditionKeys: [CHECK[code], record.eid],
    mode: "state",
    title: TITLES[code],
    account: record.source.account,
    region: record.source.region,
    ...(record.source.cluster === undefined ? {} : { cluster: record.source.cluster }),
    resources: [resourceOf(record)],
    evidence: [cite(record, fields.slice(0, MAX_CITATIONS))],
    facts: { check: CHECK[code], workload_kind: record.kind === "k8s.pod" ? "pod" : "template", ...facts },
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: ["T1611"], sources: [...SOURCES] },
    exposure: graded.exposure,
  });
}

function findingsFor(rule: Rule, ctx: RuleCtx, record: EvidenceRecord, p: Posture): Finding[] {
  const out: Finding[] = [];
  if (p.privileged.length > 0) {
    out.push(
      finding(
        rule,
        ctx,
        "PRIVILEGED",
        record,
        p.privileged.map((x) => x.at),
        "high",
        {
          privileged_containers: p.privileged.length,
        },
      ),
    );
  }
  if (p.hostPid || p.hostIpc || p.hostNetwork) {
    const fields: FieldPath[] = [];
    if (p.hostPid) fields.push(`material.${p.key}.host_pid`);
    if (p.hostIpc) fields.push(`material.${p.key}.host_ipc`);
    if (p.hostNetwork) fields.push(`material.${p.key}.host_network`);
    out.push(
      finding(rule, ctx, "HOST_NAMESPACE", record, fields, p.hostPid || p.hostIpc ? "high" : "medium", {
        host_pid: p.hostPid,
        host_ipc: p.hostIpc,
        host_network: p.hostNetwork,
      }),
    );
  }
  if ((p.sensitiveMounts ?? 0) > 0) {
    out.push(
      finding(rule, ctx, "HOST_MOUNT", record, [`material.${p.key}.volumes.host_path_sensitive`], "high", {
        sensitive_mounts: p.sensitiveMounts ?? 0,
      }),
    );
  }
  if (p.roots.length > 0) {
    out.push(finding(rule, ctx, "ROOT", record, p.roots, "medium", { root_containers: p.roots.length }));
  }
  return out;
}

function postureFindings(rule: Rule, ctx: RuleCtx): Finding[] {
  const snapshot = stateSnapshot(ctx);
  // The posture of every workload template per cluster, owned ones included: a pod that matches one is that workload's
  // finding, or its owner's.
  const declared = new Set<string>();
  const out: Finding[] = [];
  const workloads = [...snapshot.byKind("k8s.workload")].sort(byEid);
  for (const w of workloads) {
    const declaredPosture = postureOf(w, true);
    const ns = joinNs(w);
    if (declaredPosture !== null && ns !== undefined) {
      declared.add(JSON.stringify([w.source.cluster ?? "", ns, declaredPosture.signature]));
    }
    const p = postureOf(w, false);
    if (p !== null) out.push(...findingsFor(rule, ctx, w, p));
  }
  for (const pod of [...snapshot.byKind("k8s.pod")].sort(byEid)) {
    const p = postureOf(pod, false);
    if (p === null) continue;
    // Only a pod a controller made can be its workload's finding; a pod made by hand is always its own.
    const ns = joinNs(pod);
    const owned = controllerOf(pod) !== undefined && controllerOf(pod) !== "Pod";
    if (owned && ns !== undefined && declared.has(JSON.stringify([pod.source.cluster ?? "", ns, p.signature]))) {
      continue;
    }
    out.push(...findingsFor(rule, ctx, pod, p));
  }
  return out;
}

export const V031: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Privileged workload posture",
  titles: Object.values(TITLES),
  pack: "core",
  mode: ["state"],
  band: ["medium", "high"],
  sources: [...SOURCES],
  needs: [...NEEDS],
  checkFact: "check",
  checks: CHECKS,
  remediation: "R-09",
  fixtures: {
    positive: [
      "fixtures/rules/V-031/pos/privileged-host-namespaces-and-mounts.json",
      "fixtures/rules/V-031/pos/root-containers-and-hand-made-pod.json",
    ],
    negative: ["fixtures/rules/V-031/neg/system-namespace-non-root-and-unreadable.json"],
    empty: ["fixtures/rules/V-031/empty/k8s-receipt-failed.json"],
  },
  evaluate(ctx) {
    return usable(ctx) ? postureFindings(V031, ctx) : [];
  },
  fingerprint(f) {
    return fingerprintFor(RULE_ID, ruleMajor(VERSION), [String(f.facts.check), f.evidence[0]?.ref ?? ""]);
  },
};
