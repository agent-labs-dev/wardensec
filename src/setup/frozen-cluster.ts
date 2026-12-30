import { z } from "zod";
import { KubeDeleter } from "../gate/retire/kube.js";
import { AwsCallError, type AwsCaller } from "../install/aws-call.js";
import { endpointOf, kubeTransport } from "../install/kube/address.js";
import { clusterOfArn, tokenSource } from "../install/kube/token.js";
import { AwsWriterUnverified } from "../install/removal-evidence.js";
import { stoppedCluster, stoppedClusterFailure } from "../install/uninstall-ports.js";
import type { StoppedDeps } from "./uninstall/stopped-plan.js";
import { uninstallCredentials } from "./uninstall-gate.js";

/** The stopped uninstall's check of the writers in the cluster, under the administrator's own cluster access. */
export function frozenClusterCheck(
  admin: AwsCaller,
  d: Parameters<typeof uninstallCredentials>[0] & Parameters<typeof stoppedCluster>[3],
): NonNullable<StoppedDeps["verifyFrozenCluster"]> {
  return async (name, scope, controls) => {
    const arn = `arn:${scope.partition}:eks:${scope.region}:${scope.account}:cluster/${name}`;
    const subject = `Kubernetes writers in ${name}`;
    try {
      const { cluster } = await admin.call(
        "eks",
        "DescribeCluster",
        { name },
        z.object({
          cluster: z.object({
            arn: z.literal(arn),
            endpoint: z.string(),
            certificateAuthority: z.object({ data: z.string() }),
          }),
        }),
      );
      const endpoint = endpointOf(cluster.endpoint, cluster.certificateAuthority.data);
      const kube = new KubeDeleter({
        host: endpoint.host,
        transport: kubeTransport(endpoint, process.env),
        token: tokenSource(uninstallCredentials(d), clusterOfArn(arn)),
      });
      if (!controls) throw new AwsWriterUnverified(subject);
      await stoppedCluster(kube, scope.install, controls, d);
    } catch (error) {
      if (
        error instanceof AwsCallError &&
        error.service === "eks" &&
        error.action === "DescribeCluster" &&
        error.code === "ResourceNotFoundException" &&
        error.httpStatus === 404
      )
        return;
      throw stoppedClusterFailure(error, name);
    }
  };
}
