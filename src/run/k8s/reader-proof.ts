import type { K8sTransport } from "../../collectors/k8s/client.js";
import { findUndeclared } from "../../gate/kube/plan.js";
import { isObject } from "../../install/kube/address.js";
import { type KubeObject, refOf } from "../../install/kube/client.js";
import { eksReaderGrant, readerAccessDigest } from "../../install/kube/reader-grant.js";
import { clusterOfArn } from "../../install/kube/token.js";
import type { EksReaderProof } from "../../model/eks-reader-proof.js";
import { sha256Hex } from "../../model/primitives.js";

export async function proveEksReader(
  transport: K8sTransport,
  proof: EksReaderProof,
  ca: Uint8Array,
  endpoint: string,
  signal?: AbortSignal,
): Promise<boolean> {
  if (proof.caSha256 !== sha256Hex(ca) || proof.endpoint !== new URL(endpoint).href) return false;
  const grant = eksReaderGrant(proof.arn, clusterOfArn(proof.arn).account, proof.installId);
  if (readerAccessDigest(grant, endpoint, proof.caSha256) !== proof.accessPlan) return false;
  const expected = (JSON.parse(grant.manifest) as { items: KubeObject[] }).items;
  const uids = [proof.roleUid, proof.bindingUid];
  const base = "/apis/rbac.authorization.k8s.io/v1";
  for (const [i, object] of expected.entries()) {
    const ref = refOf(object);
    const plural = ref.kind === "ClusterRole" ? "clusterroles" : "clusterrolebindings";
    const live = await transport.get(`${base}/${plural}/${ref.name}`, undefined, {
      ...(signal ? { signal } : {}),
      maxBytes: 65536,
    });
    if (
      live.status !== 200 ||
      !isObject(live.body) ||
      !isObject(live.body.metadata) ||
      live.body.metadata.uid !== uids[i] ||
      findUndeclared(ref.kind, object, live.body).length !== 0
    )
      return false;
  }
  return true;
}
