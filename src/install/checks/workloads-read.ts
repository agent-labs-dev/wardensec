import { z } from "zod";
import type { RowDeps } from "../context.js";
import { KubeClientError } from "../kube/address.js";
import { KubeTokenError } from "../kube/token.js";
import type { WorkloadsRead } from "../kube/workloads.js";
import type { InstallContext } from "./types.js";

const DescribeClusterOutput = z.object({
  cluster: z
    .object({
      arn: z.string().optional(),
      endpoint: z.string().optional(),
      certificateAuthority: z.object({ data: z.string().optional() }).optional(),
    })
    .optional(),
});

/** The install's pods through setup's EKS token; a closed reason, never the server's words, when unread. */
export async function readWorkloads(
  reader: NonNullable<RowDeps["workloads"]>,
  deps: RowDeps,
  ctx: InstallContext,
): Promise<WorkloadsRead> {
  try {
    const described = await ctx.aws.call(
      "eks",
      "DescribeCluster",
      { name: deps.settings.clusterName },
      DescribeClusterOutput,
    );
    const access = {
      arn: described.cluster?.arn ?? "",
      endpoint: described.cluster?.endpoint ?? "",
      caBase64: described.cluster?.certificateAuthority?.data ?? "",
    };
    return access.arn === "" || access.endpoint === "" || access.caBase64 === ""
      ? { read: false, why: "the cluster's endpoint was not described" }
      : await reader(access);
  } catch (e) {
    // A closed reason, never the server's words.
    return {
      read: false,
      why: e instanceof KubeClientError ? e.code : e instanceof KubeTokenError ? "no EKS token" : "the read failed",
    };
  }
}
