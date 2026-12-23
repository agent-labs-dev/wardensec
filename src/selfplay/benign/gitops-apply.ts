// The GitOps controller applies a release (everyday activity no mechanic names): it creates and patches Deployments, a
// CronJob and a webhook configuration all day, under its own pod-bound service account.
import { GITOPS_ACCOUNT } from "../estate.js";
import type { BenignGenerator } from "../play.js";

export const generator: BenignGenerator = {
  id: "gitops-apply",
  mechanics: [],
  variants: [
    {
      id: "gitops-apply.release",
      what: "The GitOps controller rolls out a release: Deployments and a CronJob created, a webhook configuration patched",
      act(e, at) {
        const t = new Date(at - 2 * 3600_000).toISOString();
        const row = (resource: string, apiGroup: string, verb: string, count: number) => ({
          classes: ["workload_write"],
          username: GITOPS_ACCOUNT,
          verb,
          apiGroup,
          resource,
          namespace: "payments",
          decision: "allow",
          code: 200,
          has_credential: true,
          bound: true,
          impersonated: false,
          aws_auth: false,
          agent_class: "other",
          iam_mapped: false,
          pod_bound: true,
          count,
          first: t,
          last: t,
          sources: 1,
        });
        e.audit.push({
          query: "audit_classes",
          rows: [
            row("deployments", "apps", "patch", 240),
            row("cronjobs", "batch", "update", 12),
            row("mutatingwebhookconfigurations", "admissionregistration.k8s.io", "patch", 6),
          ],
        });
      },
    },
  ],
};
