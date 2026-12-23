import { z } from "zod";
import { collectPages } from "../../awslite/protocol.js";
import { eksClient } from "../../awslite/svc/eks.js";
import { logsClient } from "../../awslite/svc/logs.js";
import { organizationsClient } from "../../awslite/svc/organizations.js";
import type { ServiceOptions } from "../../awslite/svc/service.js";
import { JsonValue } from "../../model/primitives.js";
import { sorted } from "../shared-observations.js";
export type Details = (kind: "filters" | "access" | "resource-policy" | "policies", id: string) => Promise<JsonValue>;
export function sharedDetails(options: ServiceOptions): Details {
  const bounds = { maxPages: 100, maxItems: 5000 };
  return async (kind, id) => {
    if (kind === "filters") {
      const logs = logsClient(options);
      const rows = await collectPages((token) => logs.describeMetricFilters({ logGroupName: id }, token), bounds);
      if (rows.some((r) => r.logGroupName !== id)) throw new Error("Unexpected log group");
      return sorted(rows);
    }
    if (kind === "access") {
      const eks = eksClient(options);
      const principals = await collectPages((token) => eks.listAccessEntries(id, token), bounds);
      const entries = [];
      for (const principal of principals) {
        const entry = await eks.describeAccessEntry(id, principal);
        if (entry.principalArn !== principal) throw new Error("Unexpected access entry");
        const policies = await collectPages((token) => eks.listAssociatedAccessPolicies(id, principal, token), bounds);
        entries.push({ ...entry, kubernetesGroups: [...entry.kubernetesGroups].sort(), policies: sorted(policies) });
      }
      return sorted(entries);
    }
    const org = organizationsClient(options);
    if (kind === "resource-policy") {
      const policy = await org.describeResourcePolicy();
      return policy === null ? null : JsonValue.parse(policy);
    }
    const filter = z.enum(["RESOURCE_CONTROL_POLICY", "SERVICE_CONTROL_POLICY"]).parse(id);
    const policies = await collectPages((token) => org.listPolicies(filter, token), bounds);
    const out = [];
    for (const p of policies.filter((p) => p.name.startsWith("Wardensec-"))) {
      const doc = await org.describePolicy(p.id);
      if (doc.id !== p.id || doc.type !== filter) throw new Error("Unexpected organization policy");
      out.push(doc);
    }
    return sorted(out);
  };
}

export function nodeAccessClient(options: ServiceOptions) {
  const client = eksClient(options);
  return { describeAccessEntry: client.describeAccessEntry, deleteAccessEntry: client.deleteAccessEntry };
}
