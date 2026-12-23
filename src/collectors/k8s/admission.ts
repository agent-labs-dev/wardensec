import canonicalize from "canonicalize";
import { z } from "zod";
import { type JsonValue, sha256Hex } from "../../model/index.js";
import type { KindSpec } from "./collect.js";
import { K8sObject, reduceMeta, resourceType, stableId, tokenOr, tokens, truncate } from "./meta.js";

// k8s.vap (ValidatingAdmissionPolicy + Binding) and k8s.webhook (Validating/MutatingWebhookConfiguration). CEL
// expressions are free text and never stored: `spec_sha256` over the RFC 8785 form of the spec is the self-check
// fingerprint of `wardensec-guard` and what drives CHANGED.

const ADM_API = "admissionregistration.k8s.io/v1";

const ResourceRule = z.looseObject({
  apiGroups: z.array(z.string()).optional(),
  apiVersions: z.array(z.string()).optional(),
  operations: z.array(z.string()).optional(),
  resources: z.array(z.string()).optional(),
  scope: z.string().optional(),
});

function resourceRules(rules: z.infer<typeof ResourceRule>[] | undefined): JsonValue[] {
  return (rules ?? []).map((rr) => ({
    api_groups: tokens((rr.apiGroups ?? []).map((g) => (g === "" ? "core" : g))),
    api_versions: tokens(rr.apiVersions),
    operations: tokens(rr.operations),
    resources: tokens(rr.resources),
    scope: tokenOr(rr.scope, "*"),
  }));
}

export function specSha256(spec: unknown): string {
  return sha256Hex(canonicalize(spec) ?? "null");
}

const Vap = K8sObject.extend({
  spec: z
    .looseObject({
      failurePolicy: z.string().optional(),
      matchConstraints: z.looseObject({ resourceRules: z.array(ResourceRule).optional() }).optional(),
      validations: z.array(z.looseObject({ expression: z.string().optional() })).optional(),
      variables: z.array(z.looseObject({ name: z.string().optional() })).optional(),
      paramKind: z.unknown().optional(),
    })
    .optional(),
});

export const vapsSpec: KindSpec<z.infer<typeof Vap>> = {
  kind: "k8s.vap",
  api: "k8s:admissionregistration.k8s.io/v1/validatingadmissionpolicies",
  path: "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies",
  schema: Vap,
  optional: true,
  reduce(vap, _page, ctx) {
    const r = reduceMeta(vap.metadata, ctx.policy);
    Object.assign(r.material, {
      object_kind: "ValidatingAdmissionPolicy",
      failure_policy: tokenOr(vap.spec?.failurePolicy, "Fail"),
      validations_count: (vap.spec?.validations ?? []).length,
      variables_count: (vap.spec?.variables ?? []).length,
      has_param_kind: vap.spec?.paramKind !== undefined,
      resource_rules: resourceRules(vap.spec?.matchConstraints?.resourceRules),
      spec_sha256: specSha256(vap.spec ?? {}),
      is_self: vap.metadata.name === ctx.self.vap,
    });
    return {
      ...r,
      kind: "k8s.vap",
      resource_type: resourceType(ADM_API, "ValidatingAdmissionPolicy"),
      stable_id: stableId(ctx.scope.cluster, "ValidatingAdmissionPolicy", vap.metadata.name),
    };
  },
};

const VapBinding = K8sObject.extend({
  spec: z
    .looseObject({
      policyName: z.string().optional(),
      validationActions: z.array(z.string()).optional(),
      matchResources: z.unknown().optional(),
      paramRef: z.unknown().optional(),
    })
    .optional(),
});

export const vapBindingsSpec: KindSpec<z.infer<typeof VapBinding>> = {
  kind: "k8s.vap",
  api: "k8s:admissionregistration.k8s.io/v1/validatingadmissionpolicybindings",
  path: "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings",
  schema: VapBinding,
  optional: true,
  reduce(b, _page, ctx) {
    const r = reduceMeta(b.metadata, ctx.policy);
    if (b.spec?.policyName !== undefined) r.untrusted["material.policy_name"] = truncate(b.spec.policyName);
    Object.assign(r.material, {
      object_kind: "ValidatingAdmissionPolicyBinding",
      validation_actions: tokens(b.spec?.validationActions),
      denies: (b.spec?.validationActions ?? []).includes("Deny"),
      has_match_resources: b.spec?.matchResources !== undefined,
      has_param_ref: b.spec?.paramRef !== undefined,
      spec_sha256: specSha256(b.spec ?? {}),
      policy_is_self: b.spec?.policyName === ctx.self.vap,
      is_self: b.metadata.name === ctx.self.vap,
    });
    return {
      ...r,
      kind: "k8s.vap",
      resource_type: resourceType(ADM_API, "ValidatingAdmissionPolicyBinding"),
      stable_id: stableId(ctx.scope.cluster, "ValidatingAdmissionPolicyBinding", b.metadata.name),
    };
  },
};

const Webhook = z.looseObject({
  name: z.string(),
  clientConfig: z
    .looseObject({
      service: z
        .looseObject({
          namespace: z.string(),
          name: z.string(),
          path: z.string().optional(),
          port: z.number().optional(),
        })
        .optional(),
      url: z.string().optional(),
      caBundle: z.string().optional(),
    })
    .optional(),
  rules: z.array(ResourceRule).optional(),
  failurePolicy: z.string().optional(),
  sideEffects: z.string().optional(),
  timeoutSeconds: z.number().optional(),
  matchPolicy: z.string().optional(),
  namespaceSelector: z.unknown().optional(),
  objectSelector: z.unknown().optional(),
  reinvocationPolicy: z.string().optional(),
});

const WebhookConfiguration = K8sObject.extend({ webhooks: z.array(Webhook).optional() });
type WebhookConfiguration = z.infer<typeof WebhookConfiguration>;

function webhookSpec(
  kind: "ValidatingWebhookConfiguration" | "MutatingWebhookConfiguration",
  plural: string,
): KindSpec<WebhookConfiguration> {
  return {
    kind: "k8s.webhook",
    api: `k8s:admissionregistration.k8s.io/v1/${plural}`,
    path: `/apis/admissionregistration.k8s.io/v1/${plural}`,
    schema: WebhookConfiguration,
    reduce(cfg, _page, ctx) {
      const r = reduceMeta(cfg.metadata, ctx.policy);
      const hooks: JsonValue[] = (cfg.webhooks ?? []).map((w, i) => {
        const path = `material.webhooks[${i}]`;
        r.untrusted[`${path}.name`] = truncate(w.name);
        const svc = w.clientConfig?.service;
        if (svc !== undefined) {
          r.untrusted[`${path}.service_namespace`] = truncate(svc.namespace);
          r.untrusted[`${path}.service_name`] = truncate(svc.name);
        }
        // A URL target may embed a credential: content-bearing, fingerprint only.
        const fp = ctx.policy.scan(`${path}.url`, w.clientConfig?.url, w.name);
        if (fp !== undefined) r.fingerprints[`${path}.url`] = fp;
        const ca = w.clientConfig?.caBundle;
        return {
          failure_policy: tokenOr(w.failurePolicy, "Fail"),
          side_effects: tokenOr(w.sideEffects, "Unknown"),
          timeout_seconds: w.timeoutSeconds ?? 10,
          match_policy: tokenOr(w.matchPolicy, "Equivalent"),
          reinvocation_policy: tokenOr(w.reinvocationPolicy, "Never"),
          target: svc !== undefined ? "service" : w.clientConfig?.url !== undefined ? "url" : "none",
          ca_bundle_sha256: ca === undefined ? null : sha256Hex(Buffer.from(ca, "base64")),
          has_namespace_selector: w.namespaceSelector !== undefined,
          has_object_selector: w.objectSelector !== undefined,
          rules: resourceRules(w.rules),
          matches_all: (w.rules ?? []).some(
            (rr) =>
              (rr.apiGroups ?? []).includes("*") &&
              (rr.resources ?? []).includes("*") &&
              (rr.operations ?? []).includes("*"),
          ),
        };
      });
      Object.assign(r.material, {
        webhook_kind: kind === "ValidatingWebhookConfiguration" ? "Validating" : "Mutating",
        webhooks: hooks,
        webhook_count: hooks.length,
        spec_sha256: specSha256(cfg.webhooks ?? []),
      });
      return {
        ...r,
        kind: "k8s.webhook",
        resource_type: resourceType(ADM_API, kind),
        stable_id: stableId(ctx.scope.cluster, kind, cfg.metadata.name),
      };
    },
  };
}

export const validatingWebhooksSpec = webhookSpec("ValidatingWebhookConfiguration", "validatingwebhookconfigurations");
export const mutatingWebhooksSpec = webhookSpec("MutatingWebhookConfiguration", "mutatingwebhookconfigurations");
