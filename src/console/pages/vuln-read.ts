import { errorInfo } from "../../obs/errors.js";
import { type CanonicalAdvisoryStatus, classifyAdvisoryStatus } from "../model/advisory-fetch.js";
import { captureRead } from "../model/read-model.js";
import type { AdvisoryStatus, VulnReadState } from "../model/vulns.js";
import type { RequestContext } from "../types.js";
import { vulnStateSentence } from "../words/vuln-state.js";

// The vulnerability pages say a scan that matched nothing, or a match not read, in the state's own sentence (the one
// Now and Health print), never as "could not be read".

export type VulnHeld = { readonly kind: "first_run" } | { readonly kind: "said"; readonly sentence: string };

/** The fetch function's status, or null when no reader is wired or it could not be read. */
export async function readAdvisoryStatus(ctx: Pick<RequestContext, "deps">): Promise<AdvisoryStatus | null> {
  const read = ctx.deps.advisoryStatus;
  if (read === undefined) return null;
  try {
    return await read();
  } catch (e) {
    ctx.deps.log.debug("console.read.failed", { read: "advisory_status", error: errorInfo(e) });
    return null;
  }
}

/** Read and classify the advisory feed status once via the typed read model; returns undefined when no reader is wired. */
export async function readCanonicalAdvisory(
  ctx: Pick<RequestContext, "deps" | "now">,
  held?: number | null,
): Promise<CanonicalAdvisoryStatus | undefined> {
  if (ctx.deps.advisoryStatus === undefined) return undefined;
  const result = await captureRead("advisoryStatus", ctx.now, ctx.deps.advisoryStatus);
  return classifyAdvisoryStatus(result.kind === "ok" ? result.value : null, ctx.now.getTime(), {
    readFailed: result.kind === "failed",
    ...(result.kind === "failed" && { cause: result.cause }),
    ...(held === undefined ? {} : { held }),
  });
}

/** A scan that matched nothing, with what the fetch did beside it, so its sentence says that and not "not downloaded". */
export async function withFetch(ctx: Pick<RequestContext, "deps">, s: VulnReadState): Promise<VulnReadState> {
  return s.kind === "unmatched" || s.kind === "model" ? { ...s, fetch: await readAdvisoryStatus(ctx) } : s;
}

/** The newest full scan's match, or null when no state reader is wired and the page asks its own reader. */
export async function readVulnState(
  ctx: Pick<RequestContext, "deps" | "now">,
  purpose: "summary" | "decisions" = "summary",
): Promise<VulnReadState | null> {
  const read = ctx.deps.vulnsState;
  return read === undefined ? null : await withFetch(ctx, await read(purpose));
}

export function heldBy(s: VulnReadState, now_ms: number): VulnHeld | null {
  if (s.kind === "model") return null;
  if (s.kind === "first_run") return { kind: "first_run" };
  const sentence = vulnStateSentence(s, now_ms);
  return sentence === null ? null : { kind: "said", sentence };
}

/** A detail page's sentence, or null: its own reader then tells no scan yet from a read that failed. */
export async function vulnHeld(
  ctx: Pick<RequestContext, "deps" | "now">,
): Promise<Extract<VulnHeld, { kind: "said" }> | null> {
  const s = await readVulnState(ctx).catch(() => null);
  const held = s === null ? null : heldBy(s, ctx.now.getTime());
  return held?.kind === "said" ? held : null;
}
