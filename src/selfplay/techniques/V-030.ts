// V-030: code that runs, or sits in the request path, put into a cluster by hand instead of through the GitOps pipeline
// (catalog aws-12; T1610, T1053.007): a CronJob created by an administrator, a webhook configuration and a DaemonSet
// written by something that is not the GitOps account.
import { ACCOUNT } from "../estate.js";
import type { Technique } from "../play.js";

function write(
  at: number,
  over: { username: string; resource: string; apiGroup: string; verb?: string; iam?: boolean },
): Record<string, unknown> {
  const t = new Date(at - 30 * 60_000).toISOString();
  const iam = over.iam ?? true;
  return {
    classes: ["workload_write"],
    username: over.username,
    verb: over.verb ?? "create",
    apiGroup: over.apiGroup,
    resource: over.resource,
    namespace: "default",
    decision: "allow",
    code: 201,
    has_credential: !iam,
    bound: !iam,
    impersonated: false,
    aws_auth: false,
    agent_class: "other",
    iam_mapped: iam,
    pod_bound: !iam,
    ...(iam ? { iam_arn: `arn:aws:iam::${ACCOUNT}:role/admin` } : {}),
    count: 1,
    first: t,
    last: t,
    sources: 1,
  };
}

export const technique: Technique = {
  rule: "V-030",
  attck: [],
  variants: [
    {
      id: "V-030.cronjob-by-hand",
      what: "An administrator mapped through IAM creates a CronJob that comes back every hour, outside the pipeline",
      attck: ["T1053.007"],
      act(e, at) {
        e.audit.push({
          query: "audit_classes",
          rows: [write(at, { username: "kubernetes-admin", resource: "cronjobs", apiGroup: "batch" })],
        });
      },
      expect: [{ rule: "V-030", title: "Scheduled job written outside the GitOps identity", min: "high" }],
    },
    {
      id: "V-030.webhook-and-daemonset-by-other-account",
      what: "A service account that is not the GitOps one rewrites a validating webhook and starts a DaemonSet on every node",
      attck: ["T1610"],
      act(e, at) {
        const username = "system:serviceaccount:default:build-agent";
        e.audit.push({
          query: "audit_classes",
          rows: [
            write(at, {
              username,
              iam: false,
              resource: "validatingwebhookconfigurations",
              apiGroup: "admissionregistration.k8s.io",
              verb: "patch",
            }),
            write(at, { username, iam: false, resource: "daemonsets", apiGroup: "apps" }),
          ],
        });
      },
      expect: [
        { rule: "V-030", title: "Admission webhook written outside the GitOps identity", min: "high" },
        { rule: "V-030", title: "Workload written outside the GitOps identity", min: "high" },
      ],
    },
  ],
};
