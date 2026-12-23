import type { Credentials } from "./sigv4.js";

// What an awslite function reads from the Lambda execution environment: the role's credentials and the region. These
// names are reserved: a function's own configuration cannot set them.

export type Environment = Readonly<Record<string, string | undefined>>;

export class EnvironmentError extends Error {
  override readonly name = "EnvironmentError";
}

const REGION = /^[a-z]{2}(-[a-z0-9]+){1,3}-\d{1,2}$/;
const ACCESS_KEY_ID = /^[A-Z0-9]{16,128}$/;
const SECRET = /^[\x21-\x7e]{16,256}$/;
const TOKEN = /^[\x21-\x7e]{16,32768}$/;

function required(env: Environment, name: string, shape: RegExp): string {
  const value = env[name];
  if (value === undefined || value === "") throw new EnvironmentError(`${name} is not set`);
  if (!shape.test(value)) throw new EnvironmentError(`${name} is malformed`);
  return value;
}

export function lambdaRegion(env: Environment): string {
  return required(env, "AWS_REGION", REGION);
}

// The execution role's credentials as Lambda holds them now. The session token is required: a Lambda role's credentials
// are always temporary, so a long-term key here means the environment is not what it claims to be.
export function lambdaCredentials(env: Environment): Credentials {
  return {
    accessKeyId: required(env, "AWS_ACCESS_KEY_ID", ACCESS_KEY_ID),
    secretAccessKey: required(env, "AWS_SECRET_ACCESS_KEY", SECRET),
    sessionToken: required(env, "AWS_SESSION_TOKEN", TOKEN),
  };
}

// A credential source for an awslite client: reads the environment on every call.
export function lambdaCredentialSource(env: Environment): () => Credentials {
  return () => lambdaCredentials(env);
}
