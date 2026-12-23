import { z } from "zod";
import type { KindSpec } from "./collect.js";
import { saKey } from "./keys.js";
import { iamArnHash, K8sObject, reduceMeta, resourceType, stableId } from "./meta.js";

// k8s.serviceaccount: uid and creation time are material here — a recreated SA is a new identity and the true
// revocation state (H2).

const ServiceAccount = K8sObject.extend({
  automountServiceAccountToken: z.boolean().optional(),
  secrets: z.array(z.looseObject({ name: z.string().optional() })).optional(),
  imagePullSecrets: z.array(z.looseObject({ name: z.string().optional() })).optional(),
});

export const IRSA_ANNOTATION = "eks.amazonaws.com/role-arn";

export const serviceAccountsSpec: KindSpec<z.infer<typeof ServiceAccount>> = {
  kind: "k8s.serviceaccount",
  api: "k8s:core/v1/serviceaccounts",
  path: "/api/v1/serviceaccounts",
  schema: ServiceAccount,
  reduce(sa, _page, ctx) {
    const r = reduceMeta(sa.metadata, ctx.policy, "material", { identityMaterial: true });
    const irsa = sa.metadata.annotations?.[IRSA_ANNOTATION];
    Object.assign(r.material, {
      automount: sa.automountServiceAccountToken ?? null,
      secrets_count: (sa.secrets ?? []).length,
      image_pull_secrets_count: (sa.imagePullSecrets ?? []).length,
      is_default: sa.metadata.name === "default",
      is_self: sa.metadata.name === ctx.self.service_account && sa.metadata.namespace === ctx.self.namespace,
      irsa_annotated: irsa !== undefined,
      irsa_role_arn_h: iamArnHash(ctx.policy, irsa) ?? null,
    });
    // The attack graph's join key (src/collectors/k8s/keys.ts). Volatile: the SA's ahash does not move for it.
    if (sa.metadata.namespace !== undefined)
      r.volatile.join = saKey(ctx.policy, sa.metadata.namespace, sa.metadata.name);
    return {
      ...r,
      kind: "k8s.serviceaccount",
      resource_type: resourceType("v1", "ServiceAccount"),
      stable_id: stableId(ctx.scope.cluster, "ServiceAccount", sa.metadata.name, sa.metadata.namespace),
      asset_class: "identity",
    };
  },
};
