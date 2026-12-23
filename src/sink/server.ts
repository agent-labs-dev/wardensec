import { agentCeilingsOf } from "../agent/policy.js";
import { canaryValues, makeCanaries } from "../llm/canary.js";
import type { LoadedConfig } from "../model/config.js";
import type { ObsLog } from "../obs/log.js";
import type { DetectorPackId } from "../redact/redact.js";
import { SinkLimits } from "./limits.js";
import { type ErrorResponse, type PreflightResponse, SinkError, type SinkSecretsResponse } from "./protocol.js";

// The sink: the preflight and the secrets fingerprint routes and the per-run model caps, in the scanner's own process.

export interface SinkHttpRequest {
  method: string;
  path: string;
  headers: Readonly<Record<string, string | undefined>>;
  body: string;
  // Set by the HTTP layer when it ran the TokenReview on the headers before buffering a large body, so the route does
  // not ask the API server twice.
  authenticated?: boolean;
  // The peer's address as the socket saw it: with the subject, the key a failed authentication is charged to.
  remote?: string;
}

export interface SinkHttpResponse {
  status: number;
  body: PreflightResponse | SinkSecretsResponse | ErrorResponse;
}

export interface SinkDeps {
  // The first 8 hex of sha256 over each secret value this process booted with (protocol.ts SinkSecretsResponse).
  secret_fingerprints?: SinkSecretsResponse;
  limits: SinkLimits;
  packs?: readonly DetectorPackId[];
  canaries?: readonly string[];
  log?: ObsLog;
}

function error(code: SinkError["code"], detail?: string): SinkHttpResponse {
  const body: ErrorResponse = detail === undefined ? { error: code } : { error: code, detail: detail.slice(0, 200) };
  return { status: new SinkError(code).status, body };
}

// The API server is asked once per request and never while this caller's per-minute failure budget is spent. Every
// request is made in-process by the scanner (local.ts) and arrives pre-authenticated; one that is not is refused,
// because nothing else may reach these handlers.
function authenticate(req: SinkHttpRequest, _deps: SinkDeps): SinkHttpResponse | null {
  return req.authenticated === true ? null : error("UNAUTHENTICATED", "not an in-process request");
}

export async function handleSinkRequest(req: SinkHttpRequest, deps: SinkDeps): Promise<SinkHttpResponse> {
  if (req.path === "/v1/preflight") {
    if (req.method !== "GET") return error("METHOD_NOT_ALLOWED");
    const denied = await authenticate(req, deps);
    if (denied !== null) return denied;
    // No model route and no Slack bot: the preflight pins nothing and says so with two empty ids.
    const body: PreflightResponse = {
      ok: true,
      slack_pinned: { team_id: "", bot_id: "" },
      pin_source: "unverified",
      llm_enabled: false,
      tiers: {},
      codes: [],
    };
    return { status: 200, body };
  }

  // The fingerprints of the values this process is running, for the console's Config page.
  if (req.path === "/v1/secrets") {
    if (req.method !== "GET") return error("METHOD_NOT_ALLOWED");
    const denied = await authenticate(req, deps);
    if (denied !== null) return denied;
    const body: SinkSecretsResponse = deps.secret_fingerprints ?? { model_key: null };
    return { status: 200, body };
  }

  return error("NOT_FOUND");
}

export interface SinkBootOptions {
  config: LoadedConfig;
  log?: ObsLog;
  detector_packs?: readonly DetectorPackId[];
}

// Wires the real dependencies: the walls' detector packs and canaries, and the caps. Nothing to dial and no secret.
export function buildSinkDeps(options: SinkBootOptions): SinkDeps {
  const { config } = options;
  const packs = options.detector_packs ?? config.policy.detectors.packs;
  // The sink's own canaries: its prompt-leak token in a digest is a real leak, not a vacuous check.
  const canaryList = canaryValues(makeCanaries());
  // The ceilings the Overview card names; a smaller day pool bounds a run too.
  const ceilings = agentCeilingsOf(config);
  const deps: SinkDeps = {
    canaries: canaryList,
    packs,
    limits: new SinkLimits({
      max_calls_per_run: config.config.llm.max_calls_per_run,
      spend_cap_run_usd: Math.min(ceilings.normal.run_usd, ceilings.day_usd),
      spend_cap_day_usd: ceilings.day_usd,
    }),
    // No model key: the field stays for the console's reader.
    secret_fingerprints: { model_key: null },
  };
  if (options.log !== undefined) deps.log = options.log;
  return deps;
}
