// What Warden's own runtime has and lacks when it runs on ECS (Fargate) and not in an EKS cluster, in the words every
// surface uses: the setup card, the board's coverage lines and the assurance panel. One place, so no page says less
// than another and none claims on ECS what only EKS gives (admission control, per-pod network policy, the Kubernetes
// audit log, secrets in memory volumes). Plain sentences; a keeper reads them as written.

/** The heading the board's coverage lines carry for them; the console part shows it as a sub-heading. */
export const ECS_NOT_THERE_HEADING = "Not there on ECS hosting";

export const ECS_ADMISSION_LINE =
  "Hosting on ECS has no admission control. Warden registers only task definitions that match the signed release, and pages within minutes if anyone else registers, changes, schedules or runs one, or starts one with a changed command, in the Region Warden runs in; no task in another Region can use its roles. An account administrator can still start a changed task before that page.";

export const ECS_NETWORK_LINE =
  "Network: security groups and Warden's egress proxy limit where its tasks connect. There is no Kubernetes network policy or per-task policy engine, and DNS lookups are not filtered.";

export const ECS_AUDIT_LINE =
  "Warden's own runtime is watched through AWS's record of ECS changes, not a Kubernetes audit log.";

export const ECS_KUBERNETES_LINE =
  "Watch reads EKS settings through AWS APIs. Approved readers can read Kubernetes objects in this account during full scans. ECS hosting has no EKS audit logs or in-cluster enforcement.";

export const ECS_DECOY_LINE =
  "ECS supports decoys with keeper approval. Email, pager, Slack and signed webhooks work on both hostings.";

export const ECS_ZONE_LINE = "One zone: if that zone fails, the console and scans stop until it returns.";

export const ECS_PREVIEW_LINE = "One worker previews custom rules on stored data.";

export const ECS_SCAN_LINE = "Scheduled change scans run every 5 minutes alongside continuous live-event monitoring.";

export const ECS_ONE_ACCOUNT_LINE = "ECS hosting watches this account. You do not need to run `warden handoff org`.";

/** The coverage lines of an ECS install, in the order the board shows them. */
export const ECS_NOT_THERE_LINES: readonly string[] = [
  ECS_ADMISSION_LINE,
  ECS_NETWORK_LINE,
  ECS_AUDIT_LINE,
  ECS_KUBERNETES_LINE,
  ECS_DECOY_LINE,
  ECS_ZONE_LINE,
  ECS_PREVIEW_LINE,
  ECS_SCAN_LINE,
];

/** The scan schedule, said where the console cannot read it: an EventBridge schedule, not a Kubernetes CronJob. */
export const ECS_SCHEDULE_WORDS = {
  enable: "Enable the wardensec-scanner schedule in EventBridge Scheduler.",
  /** The status bar's next-run cell. */
  next: "unknown (this console does not read the ECS schedule)",
  /** The first-run banner and the setup row, where a time is not given. */
  first: `On ECS the scan schedule is an Amazon EventBridge schedule that this console does not read, so it cannot say when the next scan starts. ${ECS_SCAN_LINE}`,
} as const;

/** Whether a surface speaks for an ECS install: the loaded config says so, nothing else does. */
export const isEcsHosting = (config: { readonly hosting?: "ecs" } | undefined): boolean => config?.hosting === "ecs";
