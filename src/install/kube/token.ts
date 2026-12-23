import type { Credentials } from "../../awslite/sigv4.js";
import { type EksCluster, eksToken, type MintedToken } from "../../awslite/svc/eks-token.js";

/**
 * Mints the EKS token: a presigned `GET https://sts.<region>.<domain>/?Action=GetCallerIdentity&Version=2011-06-15`
 * signing `host` and `x-k8s-aws-id`, with the payload hash of an empty body.
 */
export * from "../../awslite/svc/eks-token.js";

/** A token source for one cluster: mints on first use and again once the last token's reuse window has passed. */
export function tokenSource(
  credentials: () => Promise<Credentials>,
  cluster: EksCluster,
  now: () => Date = () => new Date(),
): () => Promise<string> {
  let current: MintedToken | null = null;
  return async () => {
    const at = now();
    if (current !== null && at.getTime() < current.reuseUntil.getTime()) return current.token;
    current = eksToken(await credentials(), cluster, at);
    return current.token;
  };
}
