import type { RuntimePorts } from "../../agent/runtime.js";
import type { ModelPrices } from "../../llm/spend.js";
import type { Read } from "../../model/estate-read.js";
import type { RunArtifacts, StepContext } from "../lifecycle.js";
import type { FollowupPorts } from "./followup.js";
import type { AgentGrant, AgentModelDeps, FlightAnswer } from "./ports.js";

/** The seams the agents step takes from StageDeps; production answers each from AWS. */
export interface AgentsSeams {
  readonly installed?: Pick<AgentModelDeps, "hubStack" | "make">;
  readonly converse?: (
    ctx: StepContext,
    a: RunArtifacts,
    models: readonly string[],
  ) => Promise<RuntimePorts["converse"] | null>;
  readonly grant?: (ctx: StepContext, a: RunArtifacts) => Promise<Read<AgentGrant>>;
  readonly followup?: (ctx: StepContext, a: RunArtifacts) => FollowupPorts;
  readonly flight?: (ctx: StepContext, a: RunArtifacts) => Promise<FlightAnswer>;
  readonly prices?: () => ModelPrices | null;
}
