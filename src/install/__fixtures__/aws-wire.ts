import { PAGED_OPERATIONS } from "../aws-call.js";

/**
 * Test-only: AWS sends a paged operation's truncation flag on every page, so a fake's answer that names neither the flag
 * nor a continuation is given the `false` the wire would carry. An answer that sets the flag, or names a continuation
 * without it, is passed on untouched, so a test of an incomplete or contradictory page still sees what it wrote.
 */
export function onTheWire(service: string, action: string, answer: unknown): unknown {
  const key = `${service}:${action}`;
  const op = Object.hasOwn(PAGED_OPERATIONS, key) ? PAGED_OPERATIONS[key] : undefined;
  if (op?.truncated === undefined || answer === null || typeof answer !== "object" || Array.isArray(answer))
    return answer;
  const fields = Object.keys(answer);
  if (fields.includes(op.truncated) || op.continuation.some(([, response]) => fields.includes(response))) return answer;
  return { ...answer, [op.truncated]: false };
}
