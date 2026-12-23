import { z } from "zod";
import { InClusterTransport, K8sApiError, type K8sTransport, listAll } from "../collectors/k8s/client.js";
import type { KubeReads } from "./types.js";

// The console's two Kubernetes reads (Role console-reads): the wardensec CronJob, and the Jobs in the
// scanner's namespace whose active ones become "running" when the wardensec CronJob owns them.

export const SCANNER_NAMESPACE = "wardensec";
export const SCANNER_CRONJOB = "wardensec";
// A status bar that waits on a slow apiserver is worse than one that says "unknown".
const READ_TIMEOUT_MS = 5_000;
const MAX_CRONJOB_BYTES = 256 * 1024;
const MAX_JOBS_BYTES = 4 * 1024 * 1024;

const CronJobView = z.looseObject({
  spec: z.looseObject({
    schedule: z.string().min(1).max(256),
    suspend: z.boolean().optional(),
    jobTemplate: z.unknown().optional(),
  }),
  status: z.looseObject({ lastScheduleTime: z.string().max(64).optional() }).optional(),
});

const ScannerResources = z.object({
  spec: z.object({
    template: z.object({
      spec: z.object({
        containers: z
          .array(
            z.object({
              name: z.string(),
              resources: z
                .object({
                  requests: z.object({ memory: z.string().regex(/^[1-9][0-9]{0,14}(?:[KMG]i|[kMG])?$/) }),
                })
                .optional(),
            }),
          )
          .max(16),
      }),
    }),
  }),
});

const OwnerReference = z.looseObject({
  apiVersion: z.string().max(128),
  kind: z.string().max(64),
  name: z.string().max(253),
});

const JobView = z.looseObject({
  metadata: z.looseObject({
    name: z.string().min(1).max(253),
    ownerReferences: z.array(OwnerReference).max(64).optional(),
  }),
  status: z
    .looseObject({
      active: z.number().int().nonnegative().optional(),
      startTime: z.string().max(64).optional(),
    })
    .optional(),
});

export class InClusterKubeReads implements KubeReads {
  private transport: Promise<K8sTransport> | null = null;

  constructor(
    private readonly connect: () => Promise<K8sTransport> = () => InClusterTransport.fromEnv(),
    private readonly namespace = SCANNER_NAMESPACE,
    private readonly cronJobName = SCANNER_CRONJOB,
  ) {}

  // Connected on first use rather than at construction, so the console serves its pages (with "unknown" in the status
  // bar) in a pod whose token mount is missing; a failed connection is tried again on the next read.
  private async client(): Promise<K8sTransport> {
    const pending = this.transport ?? this.connect();
    this.transport = pending;
    try {
      return await pending;
    } catch (e) {
      if (this.transport === pending) this.transport = null;
      throw e;
    }
  }

  async cronJob(): ReturnType<KubeReads["cronJob"]> {
    const transport = await this.client();
    const path = `/apis/batch/v1/namespaces/${this.namespace}/cronjobs/${this.cronJobName}`;
    const res = await transport.get(path, undefined, {
      signal: AbortSignal.timeout(READ_TIMEOUT_MS),
      maxBytes: MAX_CRONJOB_BYTES,
    });
    if (res.status === 404) return null;
    if (res.status < 200 || res.status >= 300) throw new K8sApiError(res.status, path, "Status");
    const parsed = CronJobView.safeParse(res.body);
    if (!parsed.success) throw new K8sApiError(res.status, path, "MalformedCronJob");
    const resources = ScannerResources.safeParse(parsed.data.spec.jobTemplate);
    const memoryRequest = resources.data?.spec.template.spec.containers.find((c) => c.name === "container")?.resources
      ?.requests.memory;
    return {
      ...(memoryRequest === undefined ? {} : { memoryRequest }),
      schedule: parsed.data.spec.schedule,
      suspend: parsed.data.spec.suspend === true,
      lastScheduleTime: parsed.data.status?.lastScheduleTime ?? null,
    };
  }

  async activeJobs(): Promise<{ name: string; startTime: string | null }[]> {
    const transport = await this.client();
    const path = `/apis/batch/v1/namespaces/${this.namespace}/jobs`;
    const active: { name: string; startTime: string | null }[] = [];
    const out = await listAll(transport, path, {
      signal: AbortSignal.timeout(READ_TIMEOUT_MS),
      maxBytes: MAX_JOBS_BYTES,
      onPage: (page) => {
        for (const item of page.items) {
          const job = JobView.safeParse(item);
          if (!job.success || (job.data.status?.active ?? 0) === 0) continue;
          if (!this.ownedByScanner(job.data.metadata.ownerReferences)) continue;
          active.push({ name: job.data.metadata.name, startTime: job.data.status?.startTime ?? null });
        }
        return true;
      },
    });
    if (out.error !== undefined) throw out.error;
    // A list cut short (an expired continue token) says nothing about the Jobs it did not reach.
    if (!out.exhausted) throw new K8sApiError(0, path, "Incomplete");
    return active.sort((a, b) => (a.startTime ?? "").localeCompare(b.startTime ?? "") || a.name.localeCompare(b.name));
  }

  private ownedByScanner(owners: readonly z.infer<typeof OwnerReference>[] | undefined): boolean {
    return (owners ?? []).some(
      (o) => o.kind === "CronJob" && o.name === this.cronJobName && o.apiVersion.startsWith("batch/"),
    );
  }
}

// ---- the schedule ----

// The dialect itself lives in model/cron.ts, shared with the dead-man self-check, and is re-exported here because this
// is where the console reads it.
export { nextCronRun } from "../model/cron.js";
