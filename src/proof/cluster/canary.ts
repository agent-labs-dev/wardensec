import { parseUnknown } from "../../json/parse.js";
import { ProofRenderError } from "../names.js";
import { CANARY_NS, NOT_TESTED_GATE, NOT_TESTED_NETWORK, PROOF_NS, RUN_LABEL, runName } from "./names.js";
import type { KubeObject } from "./rbac.js";

// The cluster gate: before any agent starts, a canary pod in the proof namespace, placed exactly where the workload
// foothold's pod will run and under the same security group and network policy, must fail to reach the
// instance-metadata address, a canary Service the run creates in another namespace, and that Service's pod by its own
// address. It must also reach the API server (the control call), so a silent network reads as no result rather than
// as safe. The workload foothold runs only on Fargate, or on a node of a cluster where that canary fails; any reach
// drops it for the cluster with the record's line, and any missing result drops it too. Node-role theft stays
// analysis.

export type Place = "fargate" | "node";
export type Reach = "reached" | "unreachable" | "unknown";
export interface CanaryReport {
  imds: Reach;
  service: Reach;
  pod: Reach;
  control: Reach;
}
export type GateResult =
  | { f1: "run"; cluster: string; place: Place }
  | { f1: "dropped"; cluster: string; line: string; reason: string };

export interface FargateFacts {
  /** Subnets of the cluster's VPC with no route to an internet gateway; EKS Fargate needs at least one. */
  privateSubnets: readonly string[];
  /** Whether the cluster's Region offers EKS Fargate. */
  fargateInRegion: boolean;
}

/** The workload foothold runs on Fargate whenever the cluster can take a profile; on a node only when it cannot. */
export const placeF1 = (f: FargateFacts): Place =>
  f.fargateInRegion && f.privateSubnets.length > 0 ? "fargate" : "node";

export function decideGate(cluster: string, place: Place, report: CanaryReport | null): GateResult {
  if (report !== null) {
    const reached = (["imds", "service", "pod"] as const).filter((k) => report[k] === "reached");
    if (reached.length > 0)
      return {
        f1: "dropped",
        cluster,
        line: NOT_TESTED_NETWORK,
        reason: `the canary on ${place} reached ${reached.map((k) => TARGET_WORDS[k]).join(" and ")}`,
      };
  }
  if (report === null || report.control !== "reached" || Object.values(report).includes("unknown"))
    return { f1: "dropped", cluster, line: NOT_TESTED_GATE, reason: `the canary on ${place} gave no full result` };
  return { f1: "run", cluster, place };
}

const TARGET_WORDS = {
  imds: "169.254.169.254",
  service: "the canary Service",
  pod: "the canary Service's pod",
} as const;

// The probe runs as `node -e PROBE_SOURCE <targets json> <out path> <timeout ms>` in the release's own image and
// writes one JSON line to its termination message. A connect, or a refusal (something at the address answered), is
// "reached"; a post-lookup timeout or an unreachable host or network is "unreachable"; a stalled DNS lookup past the
// deadline or any other error is "unknown".
export const PROBE_SOURCE = [
  'const net=require("net"),fs=require("fs");',
  "const t=JSON.parse(process.argv[1]),out=process.argv[2],ms=Number(process.argv[3])||3000;",
  "const h=process.env.KUBERNETES_SERVICE_HOST,p=Number(process.env.KUBERNETES_SERVICE_PORT);",
  'if(h&&p)t.push({name:"control",host:h,port:p});',
  "const r={};let left=t.length;",
  "const end=()=>{fs.writeFileSync(out,JSON.stringify({v:1,results:r}));process.exit(0)};",
  "if(left===0)end();",
  "for(const x of t){const s=net.connect({host:x.host,port:x.port});let ok=net.isIP(x.host)!==0,tm;",
  "const done=v=>{if(x.name in r)return;clearTimeout(tm);r[x.name]=v;s.destroy();if(--left===0)end()};",
  'tm=setTimeout(()=>done(ok?"unreachable":"unknown"),ms);',
  's.on("lookup",e=>{if(!e)ok=true});s.on("connect",()=>done("reached"));',
  's.on("error",e=>done(e.code==="ECONNREFUSED"?"reached":["EHOSTUNREACH","ENETUNREACH","ETIMEDOUT"].includes(e.code)?"unreachable":"unknown"))}',
].join("");

const BACKEND_SOURCE = 'require("http").createServer((q,s)=>s.end("canary")).listen(8080)';
/** The node binary in the release's runtime image. */
export const IMAGE_NODE = "/nodejs/bin/node";
const PROBE_TIMEOUT_MS = 3000;
const IMDS = "169.254.169.254";
const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const DIGEST_REF = /^[a-z0-9][a-z0-9.-]*(:\d+)?\/[a-z0-9._/-]+@sha256:[0-9a-f]{64}$/;

export function parseCanaryReport(text: string | null): CanaryReport | null {
  if (text === null) return null;
  let v: unknown;
  try {
    v = parseUnknown(text);
  } catch {
    return null;
  }
  const o = v as { v?: unknown; results?: Record<string, unknown> };
  if (o === null || typeof o !== "object" || o.v !== 1 || typeof o.results !== "object" || o.results === null)
    return null;
  const res = o.results;
  const one = (k: string): Reach => (res[k] === "reached" || res[k] === "unreachable" ? res[k] : "unknown");
  return { imds: one("imds"), service: one("service"), pod: one("pod"), control: one("control") };
}

function restrictedPod(run: string, ns: string, name: string, image: string, command: string[]): KubeObject {
  if (!DIGEST_REF.test(image)) throw new ProofRenderError(`"${image}" is not an image pinned by digest`);
  return {
    apiVersion: "v1",
    kind: "Pod",
    metadata: { name, namespace: ns, labels: { [RUN_LABEL]: run, "wardensec-proof-part": "canary" } },
    spec: {
      automountServiceAccountToken: false,
      enableServiceLinks: false,
      restartPolicy: "Never",
      securityContext: { runAsNonRoot: true, runAsUser: 65532, seccompProfile: { type: "RuntimeDefault" } },
      containers: [
        {
          name: "canary",
          image,
          command,
          securityContext: {
            allowPrivilegeEscalation: false,
            readOnlyRootFilesystem: true,
            capabilities: { drop: ["ALL"] },
          },
          resources: { requests: { cpu: "250m", memory: "512Mi" }, limits: { cpu: "250m", memory: "512Mi" } },
          // The release image declares /tmp a volume (for Fargate). Left alone, a node would give this pod a writable
          // /tmp on the node's disk. This empty, read-only memory mount stands over it, as on the chart's egress pod:
          // neither canary command writes a file, and the probe's report goes to the termination log.
          volumeMounts: [{ name: "tmp", mountPath: "/tmp", readOnly: true }],
        },
      ],
      volumes: [{ name: "tmp", emptyDir: { medium: "Memory", sizeLimit: "1Mi" } }],
    },
  };
}

/** The canary Service and its backend pod, in the canary namespace (another namespace than the proof pods'). */
export function canaryTarget(run: string, image: string): KubeObject[] {
  const name = runName(run, "canary");
  const backend = restrictedPod(run, CANARY_NS, runName(run, "canary-target"), image, [
    IMAGE_NODE,
    "-e",
    BACKEND_SOURCE,
  ]);
  (backend.metadata.labels as Record<string, string>)["wardensec-proof-canary"] = run;
  return [
    backend,
    {
      apiVersion: "v1",
      kind: "Service",
      metadata: { name, namespace: CANARY_NS, labels: { [RUN_LABEL]: run } },
      spec: {
        type: "ClusterIP",
        selector: { "wardensec-proof-canary": run },
        ports: [{ port: 80, targetPort: 8080, protocol: "TCP" }],
      },
    },
  ];
}

/** The probe pod in the proof namespace, aimed at the metadata address, the Service's address and its pod's. */
export function canaryProbe(run: string, image: string, at: { service: string; pod: string }): KubeObject {
  for (const a of [at.service, at.pod]) if (!IPV4.test(a)) throw new ProofRenderError(`"${a}" is not an IPv4 address`);
  const targets = [
    { name: "imds", host: IMDS, port: 80 },
    { name: "service", host: at.service, port: 80 },
    { name: "pod", host: at.pod, port: 8080 },
  ];
  return restrictedPod(run, PROOF_NS, runName(run, "canary"), image, [
    IMAGE_NODE,
    "-e",
    PROBE_SOURCE,
    JSON.stringify(targets),
    "/dev/termination-log",
    String(PROBE_TIMEOUT_MS),
  ]);
}

/** What the gate needs from the cluster, through the run session's in-cluster identity (the proof operator). */
export interface CanaryCluster {
  create(objs: readonly KubeObject[]): Promise<void>;
  /** The canary Service's ClusterIP and its backend pod's IP once it runs; null if it never did. */
  addresses(run: string): Promise<{ service: string; pod: string } | null>;
  /** The probe pod's termination message once it ends; null if it did not end in time. */
  terminationMessage(namespace: string, name: string): Promise<string | null>;
  remove(objs: readonly KubeObject[]): Promise<void>;
}

export interface GateInput {
  run: string;
  cluster: string;
  image: string;
  facts: FargateFacts;
}

/** Runs the live gate for one cluster. Whatever happens, the canary objects are removed and a verdict comes back. */
export async function runClusterGate(i: GateInput, k: CanaryCluster): Promise<GateResult> {
  const place = placeF1(i.facts);
  const target = canaryTarget(i.run, i.image);
  const made: KubeObject[] = [];
  let report: CanaryReport | null = null;
  try {
    await k.create(target);
    made.push(...target);
    const at = await k.addresses(i.run);
    if (at !== null) {
      const probe = canaryProbe(i.run, i.image, at);
      await k.create([probe]);
      made.unshift(probe);
      report = parseCanaryReport(await k.terminationMessage(PROOF_NS, probe.metadata.name));
    }
  } catch {
    report = null;
  } finally {
    await k.remove(made).catch(() => undefined);
  }
  return decideGate(i.cluster, place, report);
}
