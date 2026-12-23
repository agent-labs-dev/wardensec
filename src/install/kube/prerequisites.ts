import { KUBE_KINDS, type KubeKind } from "./address.js";

// The cluster prerequisites: the two controllers Warden's chart relies on and does not
// install. The chart always renders an external-secrets.io/v1 SecretStore and three ExternalSecrets, and, when the
// console edge is planned, an elbv2.k8s.aws TargetGroupBinding. A cluster that does not serve those kinds refuses
// them with a bare 404 at A11, after every stack exists; so A00 reads the served APIs before any stack, R9 reads them
// again, and A11 turns the 404 into the same fixed sentence. A served kind says nothing of a running controller: that
// is measured after an apply that gives the controllers something to answer (controllers.ts).
//
// Every sentence here is fixed text: no server answer, name or message is ever part of it (Principle 10). The console's
// words never say "operator" (a person is a keeper there), so the External Secrets Operator is named as the External
// Secrets controller (ESO) in every sentence a page can show.

export type PrerequisiteId = "external-secrets" | "load-balancer-controller";

export interface ClusterPrerequisite {
  readonly id: PrerequisiteId;
  /** The API group and version the chart's objects are written in. */
  readonly groupVersion: string;
  /** The kinds of the chart this prerequisite serves. */
  readonly kinds: readonly KubeKind[];
  /** The resources discovery must list for the group version (the kinds' plurals). */
  readonly resources: readonly string[];
  /** What is missing, and what it stops, in one fixed sentence. */
  readonly sentence: string;
  /** How to install it, for the named cluster. */
  readonly command: (cluster: string) => string;
  /** The line the install skill, the docs and the Footprint page list it with. */
  readonly listed: string;
}

/**
 * The External Secrets Operator's chart version the CI admission envtest installs the CRDs of
 * (.github/workflows/ci.yml ESO_CRDS_URL); a test keeps the two equal. external-secrets.io/v1 is served from 0.17.
 */
export const ESO_CHART_VERSION = "2.10.0";
export const ESO_MIN_VERSION = "0.17";

const plurals = (kinds: readonly KubeKind[]) => kinds.map((k) => KUBE_KINDS[k].plural);
const groupOf = (kinds: readonly KubeKind[]): string => {
  const versions = [...new Set(kinds.map((k) => KUBE_KINDS[k].apiVersion))];
  if (versions.length !== 1) throw new Error("a prerequisite serves one group version");
  return versions[0] as string;
};

const ESO_KINDS: readonly KubeKind[] = ["SecretStore", "ExternalSecret"];
const LBC_KINDS: readonly KubeKind[] = ["TargetGroupBinding"];

export const EXTERNAL_SECRETS: ClusterPrerequisite = Object.freeze({
  id: "external-secrets",
  groupVersion: groupOf(ESO_KINDS),
  kinds: ESO_KINDS,
  resources: plurals(ESO_KINDS),
  sentence: `The cluster does not serve ${groupOf(ESO_KINDS)} SecretStore and ExternalSecret, so Warden's secrets cannot reach its pods: install the External Secrets controller (ESO) ${ESO_MIN_VERSION} or later, cluster-wide, and keep the cluster's IAM OIDC provider, through which its reader assumes wardensec-secrets-reader; then run warden setup again.`,
  command: () =>
    `helm repo add external-secrets https://charts.external-secrets.io && helm install external-secrets external-secrets/external-secrets --namespace external-secrets --create-namespace --version ${ESO_CHART_VERSION} --set installCRDs=true`,
  listed: `The External Secrets controller (ESO) ${ESO_MIN_VERSION} or later (it serves ${groupOf(ESO_KINDS)}), with the cluster's IAM OIDC provider for its reader.`,
});

export const LOAD_BALANCER_CONTROLLER: ClusterPrerequisite = Object.freeze({
  id: "load-balancer-controller",
  groupVersion: groupOf(LBC_KINDS),
  kinds: LBC_KINDS,
  resources: plurals(LBC_KINDS),
  sentence: `The cluster does not serve ${groupOf(LBC_KINDS)} TargetGroupBinding, so nothing can register the console behind its load balancer: install the AWS Load Balancer Controller with its IAM role, as AWS's guide for it shows; then run warden setup again.`,
  command: (cluster: string) =>
    `helm repo add eks https://aws.github.io/eks-charts && helm install aws-load-balancer-controller eks/aws-load-balancer-controller --namespace kube-system --set clusterName=${cluster} --set serviceAccount.create=false --set serviceAccount.name=aws-load-balancer-controller`,
  listed: `The AWS Load Balancer Controller (it serves ${groupOf(LBC_KINDS)} TargetGroupBinding), for the console's place behind the console endpoint load balancer.`,
});

/** The heading the Footprint page lists them under. */
export const CLUSTER_PREREQUISITES_TITLE = "Relied on in your cluster, not installed by Warden";

/** What is measured of them, said under the list wherever it is shown. */
export const CLUSTER_PREREQUISITES_MEASURED =
  "Setup reads that the cluster serves both before any stack exists. After an apply that creates their objects or changes an ExternalSecret's or the TargetGroupBinding's spec, the install service reads that both act on Warden's own objects: the External Secrets controller marks its SecretStore and ExternalSecrets Ready, and the load balancer controller reconciles its TargetGroupBinding. The step that deploys the scanner to your cluster stops and names the cause when one does not. An apply that leaves them as they were measures nothing and says so.";

export const CLUSTER_PREREQUISITES: readonly ClusterPrerequisite[] = Object.freeze([
  EXTERNAL_SECRETS,
  LOAD_BALANCER_CONTROLLER,
]);

/** The group versions the cluster serves, by prerequisite: true only when discovery listed every resource. */
export type ServedApis = Readonly<Record<PrerequisiteId, boolean>>;

/** The cluster an API reader is pointed at: its ARN, endpoint and CA as eks:DescribeCluster reports them. */
export interface ClusterAccess {
  readonly arn: string;
  readonly endpoint: string;
  readonly caBase64: string;
}

/** Reads what the cluster serves. Throws KubeClientError when the API server cannot be asked or does not answer. */
export type ClusterApiReader = (cluster: ClusterAccess) => Promise<ServedApis>;

/** The one read discovery takes: the resource names a group version serves, or null when it is not served. */
export interface DiscoveryClient {
  servedResources(groupVersion: string): Promise<readonly string[] | null>;
}

export async function readServedApis(client: DiscoveryClient): Promise<ServedApis> {
  const out: Record<string, boolean> = {};
  for (const p of CLUSTER_PREREQUISITES) {
    const served = await client.servedResources(p.groupVersion);
    out[p.id] = served !== null && p.resources.every((r) => served.includes(r));
  }
  return out as ServedApis;
}

/** The prerequisites missing from what was served, in their fixed order; the controller only when the edge is planned. */
export function missingPrerequisites(served: ServedApis, opts: { edgePlanned: boolean }): ClusterPrerequisite[] {
  return CLUSTER_PREREQUISITES.filter(
    (p) => !served[p.id] && (p.id !== "load-balancer-controller" || opts.edgePlanned),
  );
}

/** The prerequisite that serves a kind of the chart, or null for a kind the cluster serves itself. */
export function prerequisiteOfKind(kind: string): ClusterPrerequisite | null {
  return CLUSTER_PREREQUISITES.find((p) => (p.kinds as readonly string[]).includes(kind)) ?? null;
}
