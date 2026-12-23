import { sha256Hex } from "../../model/primitives.js";
import { eksEndpointUrl } from "./endpoint.js";
import { clusterOfArn } from "./token.js";

export const READER_ROLE = "Wardensec-Hub-ReadOnly";

type ReaderRule =
  | { apiGroups: string[]; resources: string[]; verbs: string[] }
  | { nonResourceURLs: string[]; verbs: string[] };

function resources(apiGroup: string, names: string[]): ReaderRule {
  return { apiGroups: [apiGroup], resources: names, verbs: ["get", "list", "watch"] };
}

export function eksReaderGrant(clusterArn: string, hubAccount: string, installId: string) {
  const { partition } = clusterOfArn(clusterArn);
  if (!/^[0-9]{12}$/.test(hubAccount) || !/^[a-z2-7]{8}$/.test(installId)) {
    throw new Error("The EKS reader grant requires a valid install and account.");
  }

  const principalArn = `arn:${partition}:iam::${hubAccount}:role/${READER_ROLE}`;
  const username = `arn:${partition}:sts::${hubAccount}:assumed-role/${READER_ROLE}/{{SessionName}}`;
  const group = `wardensec-reader-${installId}`;
  const labels = { "app.kubernetes.io/part-of": "wardensec", "wardensec.ai/install-id": installId };
  const metadata = { name: group, labels };
  const apiGroup = "rbac.authorization.k8s.io";
  const apiVersion = `${apiGroup}/v1`;
  const ruleSet: ReaderRule[] = [
    resources("", ["namespaces", "nodes", "pods", "serviceaccounts", "configmaps", "endpoints", "services"]),
    resources("apps", ["deployments", "daemonsets", "statefulsets"]),
    resources("batch", ["cronjobs"]),
    resources(apiGroup, ["clusterroles", "roles", "clusterrolebindings", "rolebindings"]),
    resources("networking.k8s.io", ["ingresses", "networkpolicies"]),
    resources("admissionregistration.k8s.io", [
      "validatingadmissionpolicies",
      "validatingadmissionpolicybindings",
      "validatingwebhookconfigurations",
      "mutatingwebhookconfigurations",
    ]),
    resources("external-secrets.io", ["externalsecrets"]),
    {
      nonResourceURLs: [
        "/api",
        "/api/v1",
        "/apis",
        "/apis/external-secrets.io",
        "/apis/elbv2.k8s.aws",
        "/metrics",
        "/version",
      ],
      verbs: ["get"],
    },
  ];
  const manifest = `${JSON.stringify(
    {
      apiVersion: "v1",
      kind: "List",
      items: [
        { apiVersion, kind: "ClusterRole", metadata, rules: ruleSet },
        {
          apiVersion,
          kind: "ClusterRoleBinding",
          metadata,
          roleRef: { apiGroup, kind: "ClusterRole", name: group },
          subjects: [{ apiGroup, kind: "Group", name: group }],
        },
      ],
    },
    null,
    2,
  )}\n`;

  return {
    clusterArn,
    principalArn,
    username,
    group,
    installId,
    manifest,
    manifestSha256: sha256Hex(manifest),
  };
}

export type EksReaderGrant = ReturnType<typeof eksReaderGrant>;

export function readerAccessDigest(grant: EksReaderGrant, endpoint: string, caSha256: string): string {
  return sha256Hex(
    JSON.stringify([
      grant.clusterArn,
      eksEndpointUrl(grant.clusterArn, endpoint).href,
      caSha256,
      grant.installId,
      grant.manifestSha256,
    ]),
  );
}
