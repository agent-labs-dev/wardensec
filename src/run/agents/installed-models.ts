import type { AgentBudget } from "../../agent/ceilings.js";
import type { AgentPolicy } from "../../agent/policy.js";
import type { RuntimePorts } from "../../agent/runtime.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import { type Caps, LANES, type Lane } from "../../authority/kernel/policykeys/model-target.js";
import type { HubSession } from "../../aws/identity.js";
import { MAX_TOKENS_CEILING } from "../../awslite/svc/bedrock-runtime.js";
import { currentSignedModelRoute } from "../../gate/derived/agent-models.js";
import type { ModelsLock } from "../../model/config.js";
import { stateKeys } from "../../model/manifest.js";
import type { SignedModelRoute } from "../../model/scanner-route.js";
import type { StateStore } from "../../state/s3.js";
import type { StepContext } from "../lifecycle.js";
import { type AgentModelDeps, hubStackOf } from "./ports.js";
import { openSignedModelClients } from "./signed-model-ports.js";
import { LanePaused, type ModelInvocation, signedLaneClient } from "./signed-model-runtime.js";
import { type LanePause, signedLaneState } from "./signed-model-state.js";

export interface InstalledLanes {
  readonly scope: readonly SignedModelRoute[];
  readonly policy: AgentPolicy;
  readonly lock: ModelsLock;
  readonly pauses: Map<Lane, LanePause>;
}

export function installedLanesOf(
  ctx: StepContext,
  hub: HubSession,
  fold: FoldState,
  policy: AgentPolicy,
  lock: ModelsLock,
): InstalledLanes {
  const scope: SignedModelRoute[] = [];
  const pauses = new Map<Lane, LanePause>();
  const signedModels: Partial<Record<Lane, string>> = {};
  const signedModelBackings: Partial<Record<Lane, string>> = {};
  const signedModelPrices: Partial<Record<Lane, Caps["price"]>> = {};
  const roles = { ...lock.roles };
  const setLimits = <K extends Lane>(lane: K, max_in: number, max_out: number) => {
    roles[lane] = { ...roles[lane], max_in, max_out };
  };
  const policyMap = fold.policy["agents.model_target"];
  for (const lane of LANES) {
    const route = currentSignedModelRoute(fold, lane, {
      partition: hub.partition,
      account: hub.account,
      region: ctx.run.home_region,
      installId: ctx.run.config.config.instance_id,
    });
    if (!route.ok) {
      if (typeof policyMap === "object" && policyMap !== null && Object.hasOwn(policyMap, lane))
        pauses.set(lane, "route");
      continue;
    }
    if (route.value === null) continue;
    scope.push(route.value);
    const target = route.value.choice.target;
    signedModels[lane] = target.invokeId;
    signedModelPrices[lane] = target.caps.price;
    // These bindings are read back before invocation in signed-model-ports.ts.
    if (
      (target.kind === "system-profile" || target.kind === "application-profile" || target.kind === "provisioned") &&
      target.backingModelArn
    ) {
      signedModelBackings[lane] = target.backingModelArn;
    }
    setLimits(lane, target.caps.maxIn, Math.min(target.caps.maxOut, MAX_TOKENS_CEILING));
  }
  return {
    scope,
    policy: { ...policy, signedModels, signedModelBackings, signedModelPrices },
    lock: { ...lock, roles },
    pauses,
  };
}

export async function installedModelConverse(
  ctx: StepContext,
  hub: HubSession,
  lanes: InstalledLanes,
  store: StateStore,
  ports: Pick<AgentModelDeps, "hubStack" | "make"> = {},
): Promise<{ converse: RuntimePorts["converse"]; probe: (budget: AgentBudget) => Promise<ReadonlySet<Lane>> } | null> {
  if (lanes.scope.length === 0) return null;
  const stack = await (ports.hubStack?.() ?? hubStackOf(ctx, hub)).catch(() => null);
  const opened = await openSignedModelClients(ctx, hub, stack, lanes.scope, ports.make);
  if (!opened.ok) {
    for (const route of lanes.scope) lanes.pauses.set(route.choice.ref.lane, "route");
    return null;
  }
  const record = async (event: ModelInvocation): Promise<void> => {
    const suffix = event.outcome === "attempted" ? "attempted" : "outcome";
    const written = await store.putBytesOnce(
      stateKeys.agentInvocation(store.scope, event.runId, event.invocationId, suffix),
      Buffer.from(JSON.stringify(event)),
      "application/json",
    );
    if (suffix === "attempted" && written !== "written")
      throw new LanePaused(event.purpose === "probe" ? "unknown" : "transient");
  };
  const clients = new Map<Lane, ReturnType<typeof signedLaneClient>>();
  return {
    converse(request, lane) {
      const client = lane === undefined ? undefined : clients.get(lane);
      return client === undefined ? Promise.reject(new LanePaused("route")) : client.converse(request);
    },
    async probe(budget) {
      for (const route of lanes.scope) {
        const lane = route.choice.ref.lane;
        const client = opened.value.get(lane);
        if (client === undefined) {
          lanes.pauses.set(lane, "route");
          continue;
        }
        const signed = signedLaneClient({
          route,
          client,
          record,
          budget,
          runId: ctx.run.run_id,
          state: signedLaneState(store, route.choice.ref),
          now: () => ctx.run.clock.now(),
          pause: (why) => lanes.pauses.set(lane, why),
        });
        try {
          await signed.probe();
          clients.set(lane, signed);
        } catch {
          if (!lanes.pauses.has(lane)) lanes.pauses.set(lane, "transient");
        }
      }
      return new Set(lanes.pauses.keys());
    },
  };
}
