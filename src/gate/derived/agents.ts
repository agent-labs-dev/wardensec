import type { FoldState } from "../../authority/kernel/fold.js";
import { type Read, read } from "../../model/estate-read.js";
import { laneEndpointPolicy, MODEL_GRANT_PARAMS } from "../../model/scanner-route.js";
import type { DeriveContext, Deriver, EffectiveRow } from "../effective.js";
import { type AgentModelGrant, signedModelParams } from "./agent-models.js";

/** The one partition this release runs in (config.yaml `partition` is the literal aws). */
const PARTITION = "aws";
const ROWS = ["llm.enabled", "agents.models", "agents.allow_global_profile", "agents.model_target"] as const;

/** Legacy shared lists always reconcile to empty. Signed roles use their own parameters below. */
export function agentModelGrantRead(
  _state: Pick<FoldState, "status" | "policy">,
  _homeRegion: string | null,
  _account: string | null,
): Read<AgentModelGrant> {
  return read({ models: [], routed: [] });
}

/** The estate reads this family gives the plan's value environment (install/values.ts ESTATE_READS). */
export function agentEstateReads(
  state: Pick<FoldState, "status" | "policy">,
  homeRegion: string | null,
  account: string | null,
): {
  readonly "authority.agentModelArns": Read<string[]>;
  readonly "authority.agentRoutedModelArns": Read<string[]>;
} {
  const grant = agentModelGrantRead(state, homeRegion, account);
  if (!grant.ok) return { "authority.agentModelArns": grant, "authority.agentRoutedModelArns": grant };
  return {
    "authority.agentModelArns": read([...grant.value.models]),
    "authority.agentRoutedModelArns": read([...grant.value.routed]),
  };
}

export const AGENT_MODELS: Deriver = {
  rows: ROWS,
  derive(_rows: ReadonlyMap<string, EffectiveRow>, ctx: DeriveContext) {
    const legacy = MODEL_GRANT_PARAMS.filter((name) => ctx.hub_live?.[name] !== undefined).map((name) => ({
      stack: "hub" as const,
      name,
      value: "",
      rows: [],
    }));
    const state = ctx.signed_model_state;
    const installId = state?.install?.instance_id;
    if (state !== undefined && installId !== undefined && ctx.hub_account_id !== null && ctx.home_region !== null) {
      const planned = signedModelParams(
        state,
        { partition: PARTITION, account: ctx.hub_account_id, region: ctx.home_region, installId },
        ctx.hub_live,
      );
      if (!planned.ok) return { refusal: "GATE_PARAM_NOT_READ", detail: planned.notRead } as const;
      const endpoint = laneEndpointPolicy(planned.value.routes);
      if (!endpoint.ok) return { refusal: "GATE_PARAM_NOT_READ", detail: endpoint.notRead } as const;
      return [
        ...Object.entries(planned.value.params).map(([name, value]) => ({
          stack: "hub" as const,
          name,
          value,
          rows: [...ROWS],
        })),
        ...legacy,
      ];
    }
    return legacy;
  },
};
