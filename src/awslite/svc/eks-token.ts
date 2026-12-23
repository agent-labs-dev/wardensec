import { createHmac } from "node:crypto";
import {
  ALGORITHM,
  amzDate,
  type Credentials,
  deriveSigningKey,
  SigningError,
  sha256Hex,
  stringToSign,
  uriEncode,
} from "../sigv4.js";

// The bearer token the gate's hands present to the EKS API server.

const SERVICE = "sts";
export const TOKEN_PREFIX = "k8s-aws-v1.";
export const CLUSTER_ID_HEADER = "x-k8s-aws-id";
/** What STS is told. The authenticator also refuses a signing date more than 15 minutes old. */
export const PRESIGN_EXPIRES_SECONDS = 60;
/** How long a minted token is used when credential expiry is farther away: one minute inside the authenticator's 15-minute window. */
export const TOKEN_REUSE_MS = 14 * 60_000;
/** Margin before a credential's expiry so a cached token is never presented with an expired session. */
export const TOKEN_EXPIRY_SKEW_MS = 60_000;
/** Cap when credentials carry no expiry: well inside the SDK's refresh margin on a 1-hour chained session. */
export const TOKEN_UNKNOWN_EXPIRY_REUSE_MS = 60_000;

export class KubeTokenError extends Error {
  override readonly name = "KubeTokenError";
}

export interface EksCluster {
  readonly partition: "aws" | "aws-us-gov" | "aws-cn";
  readonly region: string;
  readonly account: string;
  readonly name: string;
}

const PARTITION_DOMAIN: Readonly<Record<EksCluster["partition"], string>> = Object.freeze({
  aws: "amazonaws.com",
  "aws-us-gov": "amazonaws.com",
  "aws-cn": "amazonaws.com.cn",
});
const REGION = /^[a-z]{2}(-[a-z]+)+-[0-9]{1,2}$/;
// EKS cluster names: a letter or digit, then letters, digits, hyphens and underscores, 100 characters at most.
const CLUSTER_NAME = /^[0-9A-Za-z][A-Za-z0-9_-]{0,99}$/;
const CLUSTER_ARN = /^arn:(aws|aws-us-gov|aws-cn):eks:([a-z0-9-]{1,32}):([0-9]{12}):cluster\/([^/]{1,100})$/;

/** Parses the gate's CLUSTER_ARN. The refusal never quotes the value. */
export function clusterOfArn(arn: string): EksCluster {
  const m = CLUSTER_ARN.exec(arn);
  if (!m) throw new KubeTokenError("the cluster ARN is not an EKS cluster ARN");
  const [, partition, region, account, name] = m as unknown as [
    string,
    EksCluster["partition"],
    string,
    string,
    string,
  ];
  if (!REGION.test(region)) throw new KubeTokenError("the cluster ARN's region is not a region name");
  if (!CLUSTER_NAME.test(name)) throw new KubeTokenError("the cluster ARN's name is not an EKS cluster name");
  return Object.freeze({ partition, region, account, name });
}

/** The regional STS host the token names. Regional, never global, so the call stays in the cluster's region. */
export function stsHost(cluster: Pick<EksCluster, "partition" | "region">): string {
  return `${SERVICE}.${cluster.region}.${PARTITION_DOMAIN[cluster.partition]}`;
}

export interface MintedToken {
  readonly token: string;
  /** When the caller must stop using it and mint another. */
  readonly reuseUntil: Date;
}

const ACCESS_KEY_ID = /^[A-Za-z0-9]{1,128}$/;
const TOKEN_TEXT = /^[\x21-\x7e]{1,32768}$/;

export function eksToken(creds: Credentials, cluster: EksCluster, at: Date): MintedToken {
  if (!ACCESS_KEY_ID.test(creds.accessKeyId)) throw new KubeTokenError("the access key id is malformed");
  if (creds.secretAccessKey.length === 0 || creds.secretAccessKey.length > 256) {
    throw new KubeTokenError("the secret access key is empty or too long");
  }
  if (creds.sessionToken !== undefined && !TOKEN_TEXT.test(creds.sessionToken)) {
    throw new KubeTokenError("the session token is malformed");
  }
  if (creds.expiration !== undefined && Number.isNaN(creds.expiration.getTime())) {
    throw new KubeTokenError("the credential expiration is not a date");
  }
  if (!REGION.test(cluster.region) || !CLUSTER_NAME.test(cluster.name)) {
    throw new KubeTokenError("the cluster is not one a token can name");
  }
  let date: string;
  try {
    date = amzDate(at);
  } catch (e) {
    throw new KubeTokenError(e instanceof SigningError ? e.message : "the signing time is not a date");
  }
  const day = date.slice(0, 8);
  const host = stsHost(cluster);
  const credentialScope = `${day}/${cluster.region}/${SERVICE}/aws4_request`;
  const signedHeaders = `host;${CLUSTER_ID_HEADER}`;
  const params: [string, string][] = [
    ["Action", "GetCallerIdentity"],
    ["Version", "2011-06-15"],
    ["X-Amz-Algorithm", ALGORITHM],
    ["X-Amz-Credential", `${creds.accessKeyId}/${credentialScope}`],
    ["X-Amz-Date", date],
    ["X-Amz-Expires", String(PRESIGN_EXPIRES_SECONDS)],
    ["X-Amz-SignedHeaders", signedHeaders],
  ];
  if (creds.sessionToken !== undefined) params.push(["X-Amz-Security-Token", creds.sessionToken]);
  const encoded = params.map(([k, v]) => [uriEncode(k, false), uriEncode(v, false)] as const);
  encoded.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  const query = encoded.map(([k, v]) => `${k}=${v}`).join("&");
  const canonical = [
    "GET",
    "/",
    query,
    `host:${host}\n${CLUSTER_ID_HEADER}:${cluster.name}\n`,
    signedHeaders,
    sha256Hex(""),
  ].join("\n");
  const signature = createHmac("sha256", deriveSigningKey(creds.secretAccessKey, day, cluster.region, SERVICE))
    .update(stringToSign(canonical, date, credentialScope), "utf8")
    .digest("hex");
  const url = `https://${host}/?${query}&X-Amz-Signature=${signature}`;
  const reuseUntilMs =
    creds.expiration === undefined
      ? at.getTime() + TOKEN_UNKNOWN_EXPIRY_REUSE_MS
      : Math.min(at.getTime() + TOKEN_REUSE_MS, creds.expiration.getTime() - TOKEN_EXPIRY_SKEW_MS);
  return Object.freeze({
    token: TOKEN_PREFIX + Buffer.from(url, "utf8").toString("base64url"),
    reuseUntil: new Date(reuseUntilMs),
  });
}

export function eksEndpointUrl(arn: string, endpoint: string): URL {
  const selected = clusterOfArn(arn);
  const url = new URL(endpoint);
  const ipv4 = selected.partition === "aws-cn" ? ".amazonwebservices.com.cn" : ".eks.amazonaws.com";
  const dualStack = selected.partition === "aws-cn" ? ".api.amazonwebservices.com.cn" : ".api.aws";
  const label = "[a-z0-9](?:[a-z0-9-]*[a-z0-9])?";
  const regionalSuffixes = [`.${selected.region}${ipv4}`, `.${selected.region}${dualStack}`];
  const nameIsRegional = regionalSuffixes.some(
    (ending) =>
      url.hostname.endsWith(ending) &&
      new RegExp(`^${label}(?:\\.${label})*$`).test(url.hostname.slice(0, -ending.length)),
  );
  if (
    url.protocol !== "https:" ||
    url.port !== "" ||
    url.username !== "" ||
    url.password !== "" ||
    url.pathname !== "/" ||
    url.search !== "" ||
    url.hash !== "" ||
    !nameIsRegional
  )
    throw new Error("The selected EKS cluster returned an unexpected API endpoint.");
  return url;
}
