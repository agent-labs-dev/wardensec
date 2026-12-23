import { type ControllersRecord, esoReason, isControllersRecord } from "./controllers.js";

// `gate/cluster.json`: the cluster's endpoint and CA as the gate head read them with eks:DescribeCluster, for the two
// functions in the cluster's VPC that hold no EKS read, the hands and retire-kube; and the gate's last measurement of
// the two cluster controllers after an apply (install/kube/controllers.ts), which R11 reads. It is the one gate key the
// gate may replace, so each writer keeps what the other wrote.

export const CLUSTER_KEY = "gate/cluster.json";

export interface GateClusterRecord {
  v: 1;
  cluster_arn: string;
  endpoint: string;
  certificate_authority: string;
  controllers?: ControllersRecord;
}

const FIELDS = ["v", "cluster_arn", "endpoint", "certificate_authority"] as const;
const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const isStr = (v: unknown, max: number): v is string => typeof v === "string" && v.length > 0 && v.length <= max;

/** The record, strictly: its four fields, each a bounded string, and at most a well-formed measurement. */
export function parseClusterRecord(bytes: Uint8Array): GateClusterRecord | null {
  let v: unknown;
  try {
    v = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    return null;
  }
  if (!isRecord(v)) return null;
  const measured = Object.hasOwn(v, "controllers");
  if (
    Object.keys(v).length !== FIELDS.length + (measured ? 1 : 0) ||
    !FIELDS.every((k) => Object.hasOwn(v, k)) ||
    v.v !== 1 ||
    !isStr(v.cluster_arn, 256) ||
    !isStr(v.endpoint, 300) ||
    !isStr(v.certificate_authority, 16 * 1024) ||
    (measured && !isControllersRecord(v.controllers))
  ) {
    return null;
  }
  return v as unknown as GateClusterRecord;
}

/** The bytes the head writes: the four fields in a fixed order, then the measurement when there is one. */
export function clusterRecordBytes(r: Omit<GateClusterRecord, "v">): Uint8Array {
  const controllers =
    r.controllers === undefined
      ? undefined
      : {
          ...r.controllers,
          eso: {
            ...r.controllers.eso,
            reason: r.controllers.eso.reason === null ? null : esoReason(r.controllers.eso.reason),
          },
          lbc: {
            ...r.controllers.lbc,
            reason: r.controllers.lbc.reason === null ? null : "Unknown",
          },
        };
  const rec: GateClusterRecord = {
    v: 1,
    cluster_arn: r.cluster_arn,
    endpoint: r.endpoint,
    certificate_authority: r.certificate_authority,
    ...(controllers === undefined ? {} : { controllers }),
  };
  return new TextEncoder().encode(JSON.stringify(rec));
}
