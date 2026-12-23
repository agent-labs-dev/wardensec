import { z } from "zod";
import type { ApiName } from "../../model/index.js";
import type { KindSpec } from "./collect.js";
import { K8sObject, reduceMeta, resourceType, stableId, tokenOr, truncate } from "./meta.js";

// k8s.externalsecret (external-secrets.io, an optional group): sync status and which remote keys each object pulls, so
// a reference to the `wardensec/` secret path from outside the wardensec namespaces (validation 6) is visible in
// evidence as well as refused at admission.

const RemoteRef = z.looseObject({ key: z.string(), property: z.string().optional() });
const ExternalSecret = K8sObject.extend({
  spec: z
    .looseObject({
      refreshInterval: z.string().optional(),
      secretStoreRef: z.looseObject({ name: z.string().optional(), kind: z.string().optional() }).optional(),
      target: z.looseObject({ name: z.string().optional(), creationPolicy: z.string().optional() }).optional(),
      data: z.array(z.looseObject({ secretKey: z.string().optional(), remoteRef: RemoteRef })).optional(),
      dataFrom: z
        .array(
          z.looseObject({
            extract: z.looseObject({ key: z.string() }).optional(),
            find: z.looseObject({ path: z.string().optional() }).optional(),
          }),
        )
        .optional(),
    })
    .optional(),
  status: z
    .looseObject({
      conditions: z
        .array(z.looseObject({ type: z.string(), status: z.string(), reason: z.string().optional() }))
        .optional(),
      refreshTime: z.string().optional(),
    })
    .optional(),
});

export const WARDEN_SECRET_PREFIX = "wardensec/";

export function externalSecretsSpecFor(version: string): KindSpec<z.infer<typeof ExternalSecret>> {
  const apiVersion = `external-secrets.io/${version}`;
  return {
    kind: "k8s.externalsecret",
    api: `k8s:external-secrets.io/${version}/externalsecrets` as ApiName,
    path: `/apis/external-secrets.io/${version}/externalsecrets`,
    schema: ExternalSecret,
    optional: true,
    reduce(es, _page, ctx) {
      const r = reduceMeta(es.metadata, ctx.policy);
      const spec = es.spec;
      const keys: string[] = [];
      for (const d of spec?.data ?? []) keys.push(d.remoteRef.key);
      (spec?.dataFrom ?? []).forEach((d) => {
        if (d.extract !== undefined) keys.push(d.extract.key);
      });
      keys.forEach((k, i) => {
        r.untrusted[`material.refs[${i}].remote_key`] = truncate(k);
      });
      if (spec?.secretStoreRef?.name !== undefined)
        r.untrusted["material.store_name"] = truncate(spec.secretStoreRef.name);
      if (spec?.target?.name !== undefined) r.untrusted["material.target_name"] = truncate(spec.target.name);
      const finds = (spec?.dataFrom ?? []).filter((d) => d.find !== undefined);
      const findWarden = finds.some((d) => d.find?.path === undefined || d.find.path.startsWith("wardensec"));
      const ready = (es.status?.conditions ?? []).find((c) => c.type === "Ready");
      Object.assign(r.material, {
        store_kind: tokenOr(spec?.secretStoreRef?.kind, "SecretStore"),
        refresh_interval: tokenOr(spec?.refreshInterval, "unset"),
        creation_policy: tokenOr(spec?.target?.creationPolicy, "Owner"),
        data_count: (spec?.data ?? []).length,
        data_from_count: (spec?.dataFrom ?? []).length,
        find_count: finds.length,
        refs_wardensec_prefix: keys.some((k) => k.startsWith(WARDEN_SECRET_PREFIX)) || findWarden,
        in_wardensec_namespace:
          es.metadata.namespace === ctx.self.namespace || es.metadata.namespace === `${ctx.self.namespace}-sink`,
      });
      r.volatile.ready = ready?.status === "True";
      r.volatile.reason = tokenOr(ready?.reason, "Unknown");
      return {
        ...r,
        kind: "k8s.externalsecret",
        resource_type: resourceType(apiVersion, "ExternalSecret"),
        stable_id: stableId(ctx.scope.cluster, "ExternalSecret", es.metadata.name, es.metadata.namespace),
        asset_class: "secret_store",
      };
    },
  };
}
