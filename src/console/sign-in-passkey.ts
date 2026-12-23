import { createHash } from "node:crypto";
import type { FoldState } from "../authority/kernel/fold.js";
import { consoleProvider } from "../model/config.js";
import { atGenesis } from "./pages/params.js";
import type { RequestContext } from "./types.js";

export type SignInPasskeyOffer = "on" | "off" | "none";

const sha256 = (v: string): string => createHash("sha256").update(v, "utf8").digest("hex");

export async function signInPasskeyOffer(
  ctx: Pick<RequestContext, "deps">,
  folded?: FoldState | null,
): Promise<SignInPasskeyOffer> {
  const cfg = ctx.deps.config.config.console;
  if (consoleProvider(cfg) !== "alb-cognito" || !cfg.edge.cognito_domain || !cfg.edge.client_id || !cfg.hostname) {
    return "none";
  }
  const reader = typeof ctx.deps.authority?.fold === "function" ? ctx.deps.authority : ctx.deps.people;
  const state = folded !== undefined ? folded : ((await reader?.fold?.().catch(() => null)) ?? null);
  if (
    state === null ||
    state.status !== "folded" ||
    (state.degraded ?? null) !== null ||
    state.genesis == null ||
    !Array.isArray(state.install_records?.params)
  ) {
    return "none";
  }
  const row = state.install_records.params.find((p) => p.stack === "edge" && p.name === "PasskeySignIn");
  if (row === undefined) return "none";
  if (row.value_sha256 === sha256("off") && (row.shown === null || row.shown === "off")) {
    return "off";
  }
  if (row.value_sha256 !== sha256("on") || (row.shown !== null && row.shown !== "on")) {
    return "none";
  }
  if (row.by === null) {
    if (!atGenesis(state, row)) return "none";
  } else {
    const entries = await ctx.deps.gateJournal?.().catch(() => null);
    if (!entries?.some((e) => e.outcome === "applied" && e.record_sha256 === row.by)) return "none";
  }
  const callbacks = await ctx.deps.signInCallbacks?.().catch(() => null);
  if (!Array.isArray(callbacks) || !callbacks.includes(`https://${cfg.hostname}/sign-in/passkey/return`)) {
    return "none";
  }
  return "on";
}
