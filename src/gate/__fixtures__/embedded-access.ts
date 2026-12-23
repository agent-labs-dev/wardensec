import { parseAllDocuments } from "yaml";
import type { KubeObject } from "../../install/kube/address.js";
import { consoleTargetPrefix } from "../../model/console-target.js";
import { installImageRepositoryUri } from "../../release/image-source.js";
import { eksAccessManifest } from "../../setup/eks-access.js";
import type { FakeCluster } from "../kube/__fixtures__/apiserver-defaults.js";
import { cacheRepositoryOf } from "../pullthrough.js";
import { ACCOUNT, CLUSTER_VERSION, ENV, type HeadWorld, INSTALL, REGION } from "./head-world.js";

export function seedEmbeddedAccess(
  w: HeadWorld,
  cluster: FakeCluster,
  networkGroups?: readonly [string, string],
): void {
  const chart = w.rel.m.chart;
  const archive = w.rel.contents.get(`warden-${chart.version}.tgz`);
  if (!archive) throw new Error("fixture has no chart");
  const repo =
    w.rel.m.min_launcher >= 3
      ? installImageRepositoryUri(ACCOUNT, REGION, INSTALL)
      : cacheRepositoryOf(ENV.CLUSTER_ARN);
  const access = eksAccessManifest(
    archive,
    chart.tgz_sha256,
    INSTALL,
    CLUSTER_VERSION,
    `${repo}@${w.rel.m.image.index}`,
    w.rel.sha,
    undefined,
    consoleTargetPrefix("aws", REGION, ACCOUNT, INSTALL),
    undefined,
    networkGroups,
  );
  for (const doc of parseAllDocuments(access)) cluster.put(doc.toJS() as KubeObject);
}
