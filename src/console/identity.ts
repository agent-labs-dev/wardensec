import {
  type ConsoleConfig,
  type ConsoleProvider,
  consoleProvider,
  EDGE_CONFIG_KEYS,
  edgeArnParts,
} from "../model/config.js";
import { ConfigInvalidError } from "../model/errors.js";
import {
  type AlbFailure,
  type AlbKeySource,
  type AlbPins,
  albTokenProof,
  HttpAlbKeySource,
  verifyAlbToken,
} from "./alb.js";

// Who is asking: the one seam between the console and whatever authenticated the request before it arrived.

export interface Identity {
  // "cognito:" + sub.
  key: string;
  // Lower-cased.
  email: string;
}

export type IdentityFailure = AlbFailure;

export type IdentityVerdict =
  | { ok: true; identity: Identity }
  | { ok: false; reason: IdentityFailure; status: 401 | 503 };

export type IdentityHeader = "x-amzn-oidc-data";

export const IDENTITY_HEADERS = {
  "alb-cognito": "x-amzn-oidc-data",
} as const satisfies Record<ConsoleProvider, IdentityHeader>;

// What a first passkey enrolment records in place of a git commit: the edge's own signed statement that this person
// stood at the door, with the key it verified under (src/model/enrolment.ts EdgeIdentity).
export interface EdgeProof {
  provider: "alb-cognito";
  token: string;
  kid: string;
  key_pem: string;
}

export interface IdentityVerifier {
  readonly provider: ConsoleProvider;
  readonly header: IdentityHeader;
  // Trusted ALB public-key resolver for this edge, shared with the credential ledger verifier.
  readonly albKeys?: AlbKeySource;
  verify(value: string | string[] | undefined, nowMs: number): Promise<IdentityVerdict>;
  // Present only where the provider signs something the scanner can re-check offline.
  proof?(value: string | string[] | undefined, nowMs: number): Promise<EdgeProof | null>;
}

export type IdentityFetch = (url: string, init: RequestInit) => Promise<Response>;

export function albVerifier(pins: AlbPins, keys: AlbKeySource): IdentityVerifier {
  return {
    provider: "alb-cognito",
    header: IDENTITY_HEADERS["alb-cognito"],
    albKeys: keys,
    verify: (value, nowMs) => verifyAlbToken(value, pins, keys, nowMs),
    async proof(value, nowMs) {
      const got = await albTokenProof(value, pins, keys, nowMs);
      return got === null ? null : { provider: "alb-cognito", ...got };
    },
  };
}

const REGION = /^[a-z]{2}(-[a-z]+)+-[0-9]$/;

function refuse(path: string, message: string): never {
  throw new ConfigInvalidError("CONFIG_INVALID", "console", [{ path, message }]);
}

// The verifier the console's configuration names, for a console running in `region`.
export function verifierFor(consoleConfig: ConsoleConfig, region: string, fetchFn?: IdentityFetch): IdentityVerifier {
  const provider = consoleProvider(consoleConfig);
  if (provider === null) {
    return refuse(
      "console.provider",
      "no console provider: set console.edge from the console endpoint stack's ValuesForRender (alb-cognito)",
    );
  }
  const edge = consoleConfig.edge;
  const missing = EDGE_CONFIG_KEYS.filter((key) => edge[key] === undefined || edge[key] === null);
  const { alb_arn: albArn, client_id: clientId, user_pool_id: userPoolId } = edge;
  if (
    missing.length > 0 ||
    albArn === undefined ||
    albArn === null ||
    clientId === undefined ||
    clientId === null ||
    userPoolId === undefined ||
    userPoolId === null
  ) {
    return refuse("console.edge", `alb-cognito needs every console.edge value; missing: ${missing.join(", ")}`);
  }
  if (!REGION.test(region)) return refuse("region", "the console's home region is not an AWS region");
  const albRegion = edgeArnParts(albArn)?.region;
  if (albRegion !== region) {
    return refuse(
      "console.edge.alb_arn",
      `the load balancer is in ${String(albRegion)}, but this console runs in ${region}: sign-in keys are fetched only for the console's own region`,
    );
  }
  const poolRegion = userPoolId.slice(0, userPoolId.indexOf("_"));
  if (poolRegion !== region) {
    return refuse(
      "console.edge.user_pool_id",
      `the user pool is in ${poolRegion}, but this console runs in ${region}: the issuer is pinned to the console's own region`,
    );
  }
  return albVerifier({ albArn, clientId, userPoolId, region }, new HttpAlbKeySource(region, fetchFn));
}
