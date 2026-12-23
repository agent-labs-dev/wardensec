import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import { proofPageFacts, SwarmRunRecordSchema } from "../../src/proof/page-facts.js";

const Step = SwarmRunRecordSchema.shape.steps.element;
const Containment = Step.shape.containment.unwrap();
const AwsPage = Step.shape.aws_first_true_pages.element;
const Ref = z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9_./:-]{0,255}$/);
const ResourceObservation = z.strictObject({ id: Ref, at: Step.shape.started_at, ref: Ref });
const StepObservation = z.strictObject({
  ...Step.shape,
  pager_ref: Ref.nullable(),
  aws_first_true_pages: z.array(z.strictObject({ ...AwsPage.shape, ref: Ref.nullable() })),
  containment: z.strictObject({ ...Containment.shape, ref: Ref }).nullable(),
  undo_ref: Ref.nullable(),
});
const Observation = z.strictObject({
  ...SwarmRunRecordSchema.omit({ basis: true }).shape,
  schema: z.literal("swarm-observations/1"),
  expected_steps: z.array(Step.shape.id).min(1),
  aws_services: z.array(AwsPage.shape.service).min(1),
  steps: z.array(StepObservation).min(1),
  cost: z.strictObject({ usd_micros: z.int().nonnegative(), ref: Ref }).nullable(),
  created: z.array(ResourceObservation),
  removed: z.array(ResourceObservation),
});

function reject(...problems: string[]) {
  return { schema: "swarm-measure-rejection/1" as const, status: "invalid" as const, problems };
}

function sameUniqueIds(expected: readonly string[], observed: readonly string[]) {
  const ids = new Set(expected);
  return (
    ids.size === expected.length &&
    new Set(observed).size === ids.size &&
    observed.length === ids.size &&
    observed.every((id) => ids.has(id))
  );
}

function tally<T>(items: readonly T[], observed: (item: T) => boolean) {
  const count = items.filter(observed).length;
  return { observed: count, not_observed: items.length - count };
}

/** Records observations supplied by the batch proof. References identify evidence the collector verified. */
export function recordSwarmMeasurement(input: unknown) {
  const parsed = Observation.safeParse(input);
  if (!parsed.success) {
    const problems = parsed.error.issues.map(({ path, code }) =>
      path.at(-1) === "authority"
        ? `Expected signed containment authority at ${path.join(".")}.`
        : `Invalid observation field: ${path.join(".") || "record"} (${code}).`,
    );
    return reject(...problems);
  }
  const { schema: _schema, expected_steps, aws_services, ...run } = parsed.data;
  const record = { ...run, schema: "swarm-measure/1" as const, basis: "measured" as const };
  try {
    proofPageFacts(run.candidate_commit, [record]);
  } catch {
    return reject("Invalid run window, step identity, or observation time.");
  }

  const problems: string[] = [];
  if (
    !sameUniqueIds(
      expected_steps,
      run.steps.map(({ id }) => id),
    )
  ) {
    problems.push("The step observations do not match the expected steps.");
  }
  for (const step of run.steps) {
    if (
      !sameUniqueIds(
        aws_services,
        step.aws_first_true_pages.map(({ service }) => service),
      )
    ) {
      problems.push(`The AWS observations do not match the expected services for step ${step.id}.`);
    }
    if (
      (step.first_true_page_at === null) !== (step.pager_ref === null) ||
      step.aws_first_true_pages.some(({ at, ref }) => (at === null) !== (ref === null))
    ) {
      problems.push(`Page times and evidence references must be paired for step ${step.id}.`);
    }
    if (
      (step.containment === null) !== (step.undo_readback_at === null) ||
      (step.undo_readback_at === null) !== (step.undo_ref === null)
    ) {
      problems.push(`Containment and its undo readback must be paired for step ${step.id}.`);
    }
  }

  const start = Date.parse(run.started_at);
  const end = Date.parse(run.ended_at);
  const creationTimes = new Map(run.created.map(({ id, at }) => [id, Date.parse(at)]));
  if (
    !sameUniqueIds(
      run.created.map(({ id }) => id),
      run.removed.map(({ id }) => id),
    ) ||
    [...creationTimes.values()].some((at) => at < start || at > end) ||
    run.removed.some(({ id, at }) => Date.parse(at) < (creationTimes.get(id) ?? Infinity) || Date.parse(at) > end)
  ) {
    problems.push("Teardown readbacks do not match in-window resource creations.");
  }
  if (problems.length) return reject(...problems);

  const containment = tally(run.steps, (step) => step.containment !== null);
  return {
    ...record,
    summary: {
      first_true_pages: tally(run.steps, (step) => step.first_true_page_at !== null),
      containment,
      aws_first_true_pages: aws_services.map((service) => ({
        service,
        ...tally(run.steps, (step) =>
          step.aws_first_true_pages.some((page) => page.service === service && page.at !== null),
        ),
      })),
      all_steps_contained: containment.not_observed === 0,
    },
  };
}

function readObservations(): unknown {
  try {
    return JSON.parse(readFileSync(0, "utf8"));
  } catch {
    return null;
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const record = recordSwarmMeasurement(readObservations());
  process.stdout.write(`${JSON.stringify(record, null, 2)}\n`);
  process.exitCode = record.schema === "swarm-measure/1" ? 0 : 1;
}
