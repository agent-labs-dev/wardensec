import { AwsError } from "../awslite/http.js";
import type { S3Client } from "../awslite/s3.js";
import type { EksClient } from "../awslite/svc/eks.js";
import { endpointOf } from "../install/kube/address.js";
import {
  CLUSTER_KEY,
  clusterRecordBytes,
  type GateClusterRecord,
  parseClusterRecord,
} from "../install/kube/cluster-record.js";
import { type ControllersRecord, isControllersRecord } from "../install/kube/controllers.js";

import { readStoredVersion } from "../state/stored-version.js";

// `gate/cluster.json`'s one writer: the head reads its own cluster with eks:DescribeCluster and records the endpoint
// and CA for the two functions in the cluster's VPC that hold no EKS read, the hands and retire-kube. The cluster is
// the gate's own (CLUSTER_ARN, set by the template), never a caller's.
//
// - Absent: written write-once. The same bytes: nothing is written. Other bytes (the CA rotated, the endpoint moved):
//   replaced only if the object still holds what was read (IfMatch), so two head runs never interleave a write.
// - What EKS answered is held to the shapes the readers take (an https host, a PEM CA) before it is written; a cluster
//   still being created has neither, and nothing is written.
// - A write the bucket refuses (403) is "refused", apart from "unread": the readers keep the last record, so a refusal
//   is a stale endpoint or CA; the head counts it (ClusterRecordRefused), and a presence alarm pages on it.
// - Every outcome is a closed word, never what EKS or S3 said.
// - The record also holds the controllers' last measurement (recordControllers): each writer keeps the other's part.

export type ClusterRecordOutcome = "written" | "replaced" | "unchanged" | "unread" | "raced" | "refused";

export interface ClusterRecordDeps {
  readonly eks: Pick<EksClient, "describeCluster">;
  readonly s3: Pick<S3Client, "getObject" | "putObjectIfAbsent" | "putObjectIfMatch">;
  readonly bucket: string;
  readonly clusterArn: string;
}

const CLUSTER_NAME = /:cluster\/([0-9A-Za-z][A-Za-z0-9_-]{0,99})$/;

/** Writes the cluster record when it is missing or differs from what EKS says; never throws. */
export async function writeClusterRecord(d: ClusterRecordDeps): Promise<ClusterRecordOutcome> {
  const name = CLUSTER_NAME.exec(d.clusterArn)?.[1];
  if (name === undefined) return "unread";
  let fresh: Omit<GateClusterRecord, "v">;
  try {
    const c = await d.eks.describeCluster(name);
    if (c.arn !== d.clusterArn || c.endpoint === null || c.certificateAuthority === null) return "unread";
    const certificate_authority = c.certificateAuthority.toString("base64");
    // The readers' own check: an https host and a PEM certificate, or nothing is written.
    endpointOf(c.endpoint.toLowerCase(), certificate_authority);
    fresh = { cluster_arn: d.clusterArn, endpoint: c.endpoint, certificate_authority };
    if (parseClusterRecord(clusterRecordBytes(fresh)) === null) return "unread";
  } catch {
    return "unread";
  }
  return replaceRecord(d, (held) => {
    const controllers = held !== null && held.cluster_arn === d.clusterArn ? held.controllers : undefined;
    return clusterRecordBytes({ ...fresh, ...(controllers === undefined ? {} : { controllers }) });
  });
}

/** Keeps a measurement in the record, over the endpoint and CA the bell wrote there; never throws. */
export function recordControllers(
  d: Omit<ClusterRecordDeps, "eks">,
  controllers: ControllersRecord,
): Promise<ClusterRecordOutcome> {
  if (!isControllersRecord(controllers)) return Promise.resolve("unread");
  return replaceRecord(d, (held) =>
    held === null || held.cluster_arn !== d.clusterArn ? null : clusterRecordBytes({ ...held, controllers }),
  );
}

/**
 * Reads the record and writes what `next` makes of it (null: nothing): write-once when absent, IfMatch over what was
 * read when present, nothing when the bytes are the same.
 */
async function replaceRecord(
  d: Pick<ClusterRecordDeps, "s3" | "bucket">,
  next: (held: GateClusterRecord | null) => Uint8Array | null,
): Promise<ClusterRecordOutcome> {
  try {
    const held = await readStoredVersion(
      async () => {
        try {
          const o = await d.s3.getObject(d.bucket, CLUSTER_KEY, { maxBytes: 64 * 1024 });
          if (o.etag === null) throw new Error("Missing cluster record version");
          return { body: new Uint8Array(o.body), etag: o.etag };
        } catch (e) {
          if (e instanceof AwsError && (e.status === 404 || e.code === "NoSuchKey")) return null;
          throw e;
        }
      },
      ({ body }) => ({ body, record: parseClusterRecord(body) }),
    );
    const bytes = next(held.value?.record ?? null);
    if (bytes === null) return "unread";
    const opts = { contentType: "application/json" } as const;
    if (held.etag === null) {
      const r = await d.s3.putObjectIfAbsent(d.bucket, CLUSTER_KEY, bytes, opts);
      return r.ok ? "written" : "raced";
    }
    if (Buffer.from(held.value.body).equals(Buffer.from(bytes))) return "unchanged";
    const r = await d.s3.putObjectIfMatch(d.bucket, CLUSTER_KEY, bytes, held.etag, opts);
    return r.ok ? "replaced" : "raced";
  } catch (e) {
    return e instanceof AwsError && e.status === 403 ? "refused" : "unread";
  }
}
