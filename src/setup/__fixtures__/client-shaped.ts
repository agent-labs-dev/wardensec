import { GateRequest, nonAsciiParams, nonAsciiSentence } from "../gate-client.js";

/**
 * Every request a Gate fake receives is first held to what the setup client checks before anything is sent (its
 * request schema, and printable ASCII in a plan's values): a request the real client would refuse fails the test that
 * built it.
 */
export function requireClientShape(request: unknown): void {
  const parsed = GateRequest.safeParse(request);
  const op = typeof request === "object" && request !== null ? (request as { op?: unknown }).op : undefined;
  if (!parsed.success) {
    throw new Error(
      `the setup client would refuse this ${String(op)} request before sending it: ${parsed.error.issues
        .map((issue) => `${issue.path.join(".") || "(request)"} ${issue.message}`)
        .join("; ")}`,
    );
  }
  const foreign = parsed.data.op === "plan" ? nonAsciiParams(parsed.data.keeper_params) : [];
  if (foreign.length > 0)
    throw new Error(`the setup client would refuse this plan request before sending it: ${nonAsciiSentence(foreign)}`);
}

/** A Gate fake behind the setup client's request checks; its own `send` keeps its object. */
export function clientShaped<T extends { readonly executor: "workstation" | "gate"; send(request: never): unknown }>(
  gate: T,
): T {
  const send = (gate.send as (request: unknown) => unknown).bind(gate);
  return {
    ...gate,
    send: (request: unknown) => {
      requireClientShape(request);
      return send(request);
    },
  } as T;
}
