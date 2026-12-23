import type { S3Client } from "../../awslite/s3.js";
import { type KubeRef, refOf } from "../../install/kube/address.js";
import { readAppliedChart } from "../../install/kube/chart-records.js";
import { chartObjectKey } from "../../install/kube/identity.js";

/** Follow the gate's last measured apply to its render, even if adoption moved ahead of that apply. */
export async function appliedChartRefs(
  s3: Pick<S3Client, "getObject">,
  bucket: string,
  clusterArn: string,
  installed: readonly KubeRef[],
): Promise<readonly KubeRef[]> {
  const read = async (key: string, maxBytes: number) => (await s3.getObject(bucket, key, { maxBytes })).body;
  const render = await readAppliedChart(read, clusterArn);
  const refs = render.objects.map(refOf);
  const rendered = new Set(refs.map(chartObjectKey));
  if (
    !refs.length ||
    refs.some((r) => r.namespace !== null && r.namespace !== "wardensec") ||
    !installed.every((r) => rendered.has(chartObjectKey(r)))
  )
    throw new Error("incomplete applied chart");
  return refs;
}
