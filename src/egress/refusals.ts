// The egress proxy's refusals as its clients read them: the closed codes, each with the status it answers.
export const EGRESS_REFUSALS = {
  EGRESS_NOT_CONNECT: 405,
  EGRESS_BAD_REQUEST: 400,
  EGRESS_HEAD_TIMEOUT: 408,
  EGRESS_PORT_REFUSED: 403,
  EGRESS_HOST_REFUSED: 403,
  EGRESS_ADDRESS_REFUSED: 403,
  EGRESS_RESOLVE_FAILED: 502,
  EGRESS_UPSTREAM_FAILED: 502,
  EGRESS_BUSY: 503,
} as const;
export type EgressRefusal = keyof typeof EGRESS_REFUSALS;
export const EGRESS_REFUSAL_CODES = Object.keys(EGRESS_REFUSALS) as EgressRefusal[];
export const EGRESS_REFUSAL_HEADER = "X-Wardensec-Egress";

// The refusal an answer's header names, only when it is a closed code whose status is the answer's.
export function egressRefusalOf(value: unknown, status: number | undefined): EgressRefusal | undefined {
  if (typeof value !== "string" || !Object.hasOwn(EGRESS_REFUSALS, value)) return undefined;
  return EGRESS_REFUSALS[value as EgressRefusal] === status ? (value as EgressRefusal) : undefined;
}
