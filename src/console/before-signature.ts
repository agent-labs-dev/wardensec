import type { ConsoleDeps } from "./types.js";

export async function beforeFirstSignature(deps: Pick<ConsoleDeps, "authority">): Promise<boolean> {
  const authority = deps.authority;
  if (authority === undefined) return false;
  try {
    const state = await authority.fold();
    return state.status === "awaiting_genesis" && state.degraded === null;
  } catch {
    return false;
  }
}
