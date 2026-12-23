import type { Handle } from "../model/primitives.js";

// The agents' tools (A1.4). Code runs them for the model, never the model itself, and each result is projected before
// the model sees it.

/** Closed reasons a tool has no answer. */
export type ToolCode = "FQ_GRAPH_UNAVAILABLE";

export type ToolResult<T> = { readonly ok: true; readonly value: T } | { readonly ok: false; readonly code: ToolCode };

/** FQ's `reach` from one handle to another. */
export function graph(_from: Handle, _to: Handle): ToolResult<readonly Handle[]> {
  return { ok: false, code: "FQ_GRAPH_UNAVAILABLE" };
}
