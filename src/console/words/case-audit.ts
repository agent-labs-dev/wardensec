import { failureCopy } from "./failure-copy.js";
export const CASE_AUDIT_WORDS = {
  observed: "The Kubernetes audit log recorded this group of requests.",
  exec: "The Kubernetes audit log recorded this group of requests. Command arguments were withheld.",
  pod_unavailable: failureCopy` This group has no single pod name to show.`,
  timeline: "Kubernetes audit requests recorded.",
  fields: {
    actor: "Actor",
    impersonated_user: "Impersonated user",
    cluster: "Cluster",
    namespace: "Namespace",
    pod: "Pod",
    workload: "Workload",
    object: "Target object",
    verb: "Request verb",
    resource: "Resource",
    action: "Operation",
    first: "First request (UTC)",
    last: "Last request (UTC)",
    count: "Requests in this group",
    response: "Response code",
  },
} as const;
