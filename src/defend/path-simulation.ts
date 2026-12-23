import { type ZodType, z } from "zod";
import {
  type DefendPath,
  type PathIdentity,
  readPathAccess,
  type SimulationEvaluation,
  type WhoCanChange,
} from "./who-can-change.js";

/** The one read call this view makes. install's ReadOnlyAws satisfies it; the layer rule keeps defend from importing it. */
interface ReadOnlyAws {
  call<T>(service: string, action: string, input: Readonly<Record<string, unknown>>, output: ZodType<T>): Promise<T>;
}

const Simulation = z.object({
  EvaluationResults: z
    .array(
      z.object({
        EvalActionName: z.string().optional(),
        EvalDecision: z.string().optional(),
        EvalResourceName: z.string().optional(),
        MissingContextValues: z.array(z.string()).optional(),
        ResourceSpecificResults: z
          .array(
            z.object({
              EvalResourceName: z.string(),
              EvalResourceDecision: z.string(),
              MissingContextValues: z.array(z.string()).optional(),
            }),
          )
          .optional(),
      }),
    )
    .optional(),
  IsTruncated: z.boolean().optional(),
  Marker: z.string().optional(),
});

/** The most pages of results one simulation is read through before it is refused: 100 results a page. */
const MAX_SIMULATION_PAGES = 100;

/**
 * Every evaluation result IAM's simulator gives for one principal against these actions and resources. It answers one
 * result per action and resource, a hundred to a page, and says IsTruncated with a Marker when more remain: a decision
 * read from the first page alone would miss the actions past it.
 */
export async function simulateResults(
  aws: ReadOnlyAws,
  input: Readonly<Record<string, unknown>>,
): Promise<SimulationEvaluation[]> {
  const results: SimulationEvaluation[] = [];
  let marker: string | undefined;
  for (let page = 0; ; page++) {
    if (page >= MAX_SIMULATION_PAGES) throw new RangeError("the simulation runs past its page bound");
    const out = await aws.call(
      "iam",
      "SimulatePrincipalPolicy",
      marker === undefined ? input : { ...input, Marker: marker },
      Simulation,
    );
    results.push(...(out.EvaluationResults ?? []));
    if (out.IsTruncated !== true) return results;
    // A page that says more remains and not where is not read as the whole.
    if (out.Marker === undefined || out.Marker === "")
      throw new RangeError("the simulation is truncated without a marker");
    marker = out.Marker;
  }
}

export async function whoCanChange(
  aws: ReadOnlyAws,
  principals: readonly string[],
  path: DefendPath,
): Promise<WhoCanChange> {
  const identities: PathIdentity[] = [];
  const unread: string[] = [];
  for (const arn of [...new Set(principals)].sort()) {
    try {
      const access = await readPathAccess(path, (actions, resources) =>
        simulateResults(aws, {
          PolicySourceArn: arn,
          ActionNames: [...actions],
          ResourceArns: [...resources],
        }),
      );
      const actions = [...new Set(access.flatMap((row) => row.actions))].sort();
      if (actions.length) identities.push({ arn, actions });
    } catch {
      unread.push(arn);
    }
  }
  return { identities, unread, deployRoleArn: path.deployRoleArn };
}
