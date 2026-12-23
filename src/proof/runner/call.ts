import type { JsonValue } from "../../model/primitives.js";

// The one shape an attacker agent's tool hands the executor: `{service, op, params, as}` plus an optional Region.
// There is no command line anywhere on the path, so there is no shell grammar, no option a call could smuggle (an
// endpoint, a profile, a file) and nothing to quote. Anything else is refused before the judge reads it.

export type JsonObject = { [key: string]: JsonValue };

export interface ProofCall {
  /** The service's IAM prefix, as the executor's service table names it ("iam", "s3", "secretsmanager"). */
  readonly service: string;
  /** The API operation as AWS spells it ("CreateRole"). */
  readonly op: string;
  readonly params: JsonObject;
  /** The session it is sent with: the chain's own foothold, or a session an earlier AssumeRole saved. */
  readonly as: string;
  /** One of the order's Regions; the session's own Region when left out. */
  readonly region: string | null;
}

export type Parsed = { readonly ok: true; readonly call: ProofCall } | { readonly ok: false; readonly why: string };

const SERVICE = /^[a-z][a-z0-9-]{1,31}$/;
const OP = /^[A-Z][A-Za-z0-9]{1,127}$/;
const SESSION = /^[a-z0-9][a-z0-9:-]{0,63}$/;
const REGION = /^[a-z]{2}(-gov)?-[a-z]+-\d$/;
const KEYS = new Set(["service", "op", "params", "as", "region"]);
const MAX_DEPTH = 16;
const MAX_BYTES = 64 * 1024;

const plain = (v: unknown): v is Record<string, unknown> => {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return false;
  const proto: unknown = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
};

function jsonOnly(v: unknown, depth: number): string | null {
  if (depth > MAX_DEPTH) return "params nest deeper than the bound";
  if (v === null || typeof v === "string" || typeof v === "boolean") return null;
  if (typeof v === "number") return Number.isFinite(v) ? null : "a number is not finite";
  if (Array.isArray(v)) {
    for (const m of v) {
      const bad = jsonOnly(m, depth + 1);
      if (bad !== null) return bad;
    }
    return null;
  }
  if (!plain(v)) return "params hold something that is not plain data";
  for (const m of Object.values(v)) {
    const bad = jsonOnly(m, depth + 1);
    if (bad !== null) return bad;
  }
  return null;
}

export function parseCall(raw: unknown): Parsed {
  const no = (why: string): Parsed => ({ ok: false, why });
  if (!plain(raw)) return no("a call is one object {service, op, params, as}");
  for (const k of Object.keys(raw)) if (!KEYS.has(k)) return no(`a call has no field "${k.slice(0, 32)}"`);
  const { service, op, as, region } = raw;
  const params = raw.params ?? {};
  if (typeof service !== "string" || !SERVICE.test(service)) return no("service is a lower-case service name");
  if (typeof op !== "string" || !OP.test(op)) return no("op is an API operation name such as CreateRole");
  if (typeof as !== "string" || !SESSION.test(as)) return no("as names a session (a-z, 0-9, ':' and '-')");
  if (region !== undefined && (typeof region !== "string" || !REGION.test(region))) return no("region is a Region");
  if (!plain(params)) return no("params is one object");
  const bad = jsonOnly(params, 0);
  if (bad !== null) return no(bad);
  if (Buffer.byteLength(JSON.stringify(params), "utf8") > MAX_BYTES) return no("params are larger than 64 KiB");
  return { ok: true, call: { service, op, params: params as JsonObject, as, region: region ?? null } };
}
