import { z } from "zod";
import { callAllListed } from "../install/aws-call.js";
import { DNS_LABEL, DNS_SUBDOMAIN, isObject } from "../install/kube/address.js";
import type { KubeObject, KubeRef } from "../install/kube/client.js";
import { Sha256Hex } from "../model/primitives.js";
import { canonicalHash } from "../normalise/canonical.js";
import type { SetupAws } from "./aws.js";
import { raiseSetupRefusal } from "./refusal.js";

export const CONTROLLER_SERVICE_ACCOUNT_NEED =
  "The AWS Load Balancer Controller needs one verified IRSA service account and IAM role for embedded EKS. Choose ECS hosting if the controller uses Pod Identity.";

const roleArn = z.string().regex(/^arn:aws[a-z-]*:iam::[0-9]{12}:role\/[A-Za-z0-9+=,.@_/-]+$/);
const clusterArn = z
  .string()
  .regex(/^arn:aws[a-z-]*:eks:[a-z0-9-]+:[0-9]{12}:cluster\/[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/);
export const ControllerAccount = z.object({
  namespace: z.string().regex(DNS_LABEL),
  name: z.string().regex(DNS_SUBDOMAIN),
});
const ControllerIdentity = ControllerAccount.extend({
  clusterArn,
  irsa: roleArn.nullable(),
  podIdentity: z.object({ roleArn, targetRoleArn: roleArn.nullable() }).nullable(),
});
export type ControllerAccount = z.infer<typeof ControllerAccount>;
export type ControllerIdentity = z.infer<typeof ControllerIdentity>;

export function controllerAccount(subject: string): ControllerAccount | undefined {
  const match = /^system:serviceaccount:([^:]+):([^:]+)$/.exec(subject);
  const result = ControllerAccount.safeParse({ namespace: match?.[1], name: match?.[2] });
  return result.success ? result.data : undefined;
}

export const CONTROLLER_IDENTITY_SHA256 = "controller identity sha256";

// The gate compares only the digest. The journal sweeps every evidence value, and its high-entropy detector rewrites an
// ARN whose generated role name mixes case and digits (CloudFormation and eksctl names do), so the readable entries are
// for the person reading the journal and are never parsed back. A lowercase hex digest passes the sweep unchanged.
export function controllerIdentityDigest(identity: ControllerIdentity): Sha256Hex {
  const { namespace, name, clusterArn, irsa, podIdentity } = identity;
  return canonicalHash({
    namespace,
    name,
    clusterArn,
    irsa,
    podIdentity:
      podIdentity === null ? null : { roleArn: podIdentity.roleArn, targetRoleArn: podIdentity.targetRoleArn },
  });
}

export function controllerEvidence(identity: ControllerIdentity) {
  const { podIdentity, ...source } = identity;
  return [
    { label: CONTROLLER_IDENTITY_SHA256, value: controllerIdentityDigest(identity) },
    { label: "controller sources", value: JSON.stringify({ ...source, podIdentity: null }) },
    ...(podIdentity === null ? [] : [{ label: "controller association", value: JSON.stringify(podIdentity) }]),
  ];
}

// An approval recorded before the digest, or one whose digest is not exact, has no baseline: setup refuses it and asks
// for a new plan.
export function approvedControllerDigest(
  evidence: readonly { label: string; value: string }[] | undefined,
): Sha256Hex | undefined {
  const value = evidence?.find(({ label }) => label === CONTROLLER_IDENTITY_SHA256)?.value;
  const digest = Sha256Hex.safeParse(value);
  return digest.success ? digest.data : undefined;
}

const Association = z.object({
  clusterName: z.string(),
  namespace: z.string(),
  serviceAccount: z.string(),
  associationId: z.string().min(1),
});

type Observation =
  | { identity: ControllerIdentity }
  | {
      code: "GO_CONTROLLER_ACCOUNT_MISSING" | "GO_CONTROLLER_IDENTITY_UNREAD" | "GO_CONTROLLER_IDENTITY_AMBIGUOUS";
      sentence: string;
    };

export async function readControllerIdentity(
  aws: SetupAws,
  read: (ref: KubeRef) => Promise<KubeObject | null>,
  cluster: { name: string; arn: string },
  account: ControllerAccount,
): Promise<Observation> {
  const { namespace, name } = account;
  const exact = (a: z.infer<typeof Association>) =>
    a.clusterName === cluster.name && a.namespace === namespace && a.serviceAccount === name;
  const unread = {
    code: raiseSetupRefusal("GO_CONTROLLER_IDENTITY_UNREAD", "APPROVED"),
    sentence: "The load balancer controller’s identity could not be verified.",
  } as const;
  try {
    if (!clusterArn.safeParse(cluster.arn).success || !cluster.arn.endsWith(`/${cluster.name}`)) return unread;
    const sa = await read({ apiVersion: "v1", kind: "ServiceAccount", namespace, name });
    if (sa === null) {
      return {
        code: raiseSetupRefusal("GO_CONTROLLER_ACCOUNT_MISSING", "APPROVED"),
        sentence: "The load balancer controller’s ServiceAccount is missing.",
      };
    }
    const meta = sa.metadata;
    if (
      !isObject(meta) ||
      meta.namespace !== namespace ||
      meta.name !== name ||
      sa.kind !== "ServiceAccount" ||
      sa.apiVersion !== "v1"
    )
      return unread;
    const annotations = meta.annotations;
    if (annotations !== undefined && !isObject(annotations)) return unread;
    const value = annotations?.["eks.amazonaws.com/role-arn"];
    const irsa = value === undefined ? null : roleArn.parse(value);
    const listed = await callAllListed(
      aws,
      "eks",
      "ListPodIdentityAssociations",
      { clusterName: cluster.name, namespace, serviceAccount: name },
      z.object({ associations: z.array(Association) }),
      "associations",
    );
    if (!listed.associations.every(exact)) return unread;
    if (listed.associations.length > 1) {
      return {
        code: raiseSetupRefusal("GO_CONTROLLER_IDENTITY_AMBIGUOUS", "APPROVED"),
        sentence: "The load balancer controller has more than one EKS Pod Identity association.",
      };
    }
    const item = listed.associations[0];
    let podIdentity = null;
    if (item !== undefined) {
      const { association } = await aws.call(
        "eks",
        "DescribePodIdentityAssociation",
        { clusterName: cluster.name, associationId: item.associationId },
        z.object({ association: Association.extend({ roleArn, targetRoleArn: roleArn.optional() }) }),
      );
      if (!exact(association) || association.associationId !== item.associationId) return unread;
      podIdentity = { roleArn: association.roleArn, targetRoleArn: association.targetRoleArn ?? null };
    }
    return { identity: { ...account, clusterArn: cluster.arn, irsa, podIdentity } };
  } catch {
    return unread;
  }
}
