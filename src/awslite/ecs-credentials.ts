import type { SessionCredentials } from "./svc/sts.js";

const KEY_ID = /^[A-Z0-9]{16,128}$/;
const SECRET = /^[\x21-\x7e]{16,256}$/;
const TOKEN = /^[\x21-\x7e]{16,32768}$/;
const RELATIVE_URI = /^\/v2\/credentials\/[A-Za-z0-9-]{1,128}$/;
const CONTAINER_HOST = "http://169.254.170.2";

/** ECS injects a relative path. Resolve it only at the link-local ECS credential endpoint. */
function ecsCredentialUrl(env: Readonly<Record<string, string | undefined>>): string {
  const uri = env.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI;
  if (uri === undefined || !RELATIVE_URI.test(uri)) {
    throw new Error("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI is not an ECS task credential path");
  }
  return `${CONTAINER_HOST}${uri}`;
}

export async function readEcsCredentials(
  env: Readonly<Record<string, string | undefined>>,
  get: (url: string) => Promise<{ readonly ok: boolean; json(): Promise<unknown> }>,
): Promise<SessionCredentials> {
  const res = await get(ecsCredentialUrl(env));
  if (!res.ok) throw new Error("the task credential endpoint refused");
  const raw: unknown = await res.json();
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("the task credentials are malformed");
  }
  const body = raw as Record<string, unknown>;
  const { AccessKeyId: accessKeyId, SecretAccessKey: secretAccessKey, Token: sessionToken, Expiration } = body;
  if (
    typeof accessKeyId !== "string" ||
    !KEY_ID.test(accessKeyId) ||
    typeof secretAccessKey !== "string" ||
    !SECRET.test(secretAccessKey) ||
    typeof sessionToken !== "string" ||
    !TOKEN.test(sessionToken)
  ) {
    throw new Error("the task credentials are malformed");
  }
  const expires = typeof Expiration === "string" ? Date.parse(Expiration) : Number.NaN;
  if (Number.isNaN(expires)) throw new Error("the task credentials carry no expiry");
  return { accessKeyId, secretAccessKey, sessionToken, expiration: new Date(expires) };
}
