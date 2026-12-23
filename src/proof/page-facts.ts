import { z } from "zod";

export const SWARM_HOSTINGS = ["ecs", "eks"] as const;
export const SWARM_WORKLOADS = ["scripted", "agent-driven"] as const;

const Commit = z.string().regex(/^[a-f0-9]{40}$/);
const Instant = z.iso.datetime().regex(/:\d{2}(?:\.\d{3})?Z$/);
const Link = z
  .url({ protocol: /^https$/ })
  .refine((value) => {
    const url = new URL(value);
    return !url.username && !url.password;
  })
  .transform((value) => new URL(value).href);
const Step = z.object({
  id: z.string().regex(/^[a-z0-9][a-z0-9_-]{0,79}$/),
  started_at: Instant,
  first_true_page_at: Instant.nullable(),
  aws_first_true_pages: z.array(
    z.object({
      service: z.string().regex(/^[a-z][a-z0-9-]{0,63}$/),
      at: Instant.nullable(),
    }),
  ),
  containment: z.object({ at: Instant, authority: z.enum(["signed_plan", "signed_standing_order"]) }).nullable(),
  undo_readback_at: Instant.nullable(),
});

/** Public fields of the measurement record. Extra run details stay with the producer. */
export const SwarmRunRecordSchema = z.object({
  schema: z.literal("swarm-measure/1"),
  basis: z.literal("measured"),
  candidate_commit: Commit,
  hosting: z.enum(SWARM_HOSTINGS),
  workload: z.enum(SWARM_WORKLOADS),
  run: Link,
  method: Link,
  started_at: Instant,
  ended_at: Instant,
  steps: z.array(Step).min(1),
});

export type SwarmRunRecord = z.input<typeof SwarmRunRecordSchema>;

function readRun(input: unknown): SwarmRunRecord {
  const parsed = SwarmRunRecordSchema.safeParse(input);
  if (!parsed.success) {
    const paths = parsed.error.issues.map(({ path }) => path.join(".") || "record");
    throw new Error(`Invalid swarm run record fields: ${paths.join(", ")}.`);
  }
  const run = parsed.data;
  const start = Date.parse(run.started_at);
  const end = Date.parse(run.ended_at);
  const ids = new Set<string>();
  if (end <= start) throw new Error("Invalid swarm run record window.");
  for (const step of run.steps) {
    const begun = Date.parse(step.started_at);
    const contained = step.containment?.at ?? null;
    const aws = step.aws_first_true_pages;
    const observations = [step.first_true_page_at, ...aws.map(({ at }) => at), contained, step.undo_readback_at];
    if (
      ids.has(step.id) ||
      new Set(aws.map(({ service }) => service)).size !== aws.length ||
      begun < start ||
      begun > end ||
      observations.some((at) => at !== null && (Date.parse(at) < begun || Date.parse(at) > end)) ||
      (contained !== null &&
        step.undo_readback_at !== null &&
        Date.parse(step.undo_readback_at) < Date.parse(contained))
    ) {
      throw new Error("Invalid step ID or observation order in swarm run record.");
    }
    ids.add(step.id);
  }
  return run;
}

function compareFirstPage(warden: number | null, aws: number | null) {
  if (warden === null || aws === null) return "not_comparable";
  if (warden === aws) return "tie";
  return warden < aws ? "warden_faster" : "aws_faster";
}

function publishableRun(record: SwarmRunRecord) {
  return {
    run: record.run,
    method: record.method,
    started_at: record.started_at,
    ended_at: record.ended_at,
    steps: record.steps.map((step) => {
      const start = Date.parse(step.started_at);
      const elapsed = (at: string | null) => (at === null ? null : Date.parse(at) - start);
      const warden = elapsed(step.first_true_page_at);
      return {
        id: step.id,
        first_true_page_ms: warden,
        aws: step.aws_first_true_pages.map(({ service, at }) => {
          const ms = elapsed(at);
          return { service, first_true_page_ms: ms, first_page_comparison: compareFirstPage(warden, ms) };
        }),
        containment_ms: elapsed(step.containment?.at ?? null),
        containment_authority: step.containment?.authority ?? null,
        undo_readback_at: step.undo_readback_at,
      };
    }),
  };
}

/** Shared facts for proof and release notes, filtered to the exact candidate as built. */
export function proofPageFacts(candidate: string, inputs: readonly unknown[]) {
  if (!Commit.safeParse(candidate).success) throw new Error("Expected a full candidate commit.");
  const runs = inputs
    .map(readRun)
    .filter((run) => run.candidate_commit === candidate)
    .sort((a, b) => (a.run < b.run ? -1 : a.run === b.run ? 0 : 1));
  if (new Set(runs.map(({ run }) => run)).size !== runs.length) throw new Error("Duplicate swarm run record link.");

  return {
    schema: "proof-page-facts/1" as const,
    candidate_commit: candidate,
    measurements: SWARM_HOSTINGS.flatMap((hosting) =>
      SWARM_WORKLOADS.map((workload) => {
        const records = runs.filter((run) => run.hosting === hosting && run.workload === workload);
        return records.length
          ? { hosting, workload, status: "measured" as const, runs: records.map(publishableRun) }
          : { hosting, workload, status: "not_measured" as const, label: "Not measured on this candidate" };
      }),
    ),
  };
}
