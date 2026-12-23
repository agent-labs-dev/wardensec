import { type Environment, EnvironmentError, lambdaCredentialSource, lambdaRegion } from "../awslite/lambda.js";
import { s3Client } from "../awslite/s3.js";
import { INSTALL_ID_SHAPE } from "../install/hub-names.js";
import { awsReads, CALL_DEADLINE_MS, type ChecksConfig, s3Claims } from "./aws.js";
import { CHECK_REFUSED, HUB_TOPICS, parseCheckRequest } from "./catalogue.js";
import { RELEASE_MODELS_LOCK } from "./models.js";
import { type ChecksDeps, type ChecksResponse, createChecks } from "./run.js";

// The checks function's Lambda entry: wardensec-checks, invoked through its live alias by the console role and nobody
// else (wardensec-hub.yaml ChecksInvokeByConsole).

export { createChecks } from "./run.js";

const BUCKET = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;
const ROLE_NAME = /^[\w+=,.@-]{1,64}$/;
const ACCOUNT = /^\d{12}$/;
const PARTITION = /^aws(-[a-z]+)*$/;
const FUNCTION_ARN =
  /^arn:(aws(?:-[a-z]+)*):lambda:[a-z0-9-]+:(\d{12}):function:wardensec-checks(?::[A-Za-z0-9_$-]{1,128})?$/;

export class ChecksConfigError extends Error {
  override readonly name = "ChecksConfigError";
}

/** The account and partition the function runs in, from the ARN Lambda invoked it by; nothing in the event can say. */
export function placeOf(context: unknown): { account: string; partition: string } {
  const arn = (context as { invokedFunctionArn?: unknown } | null)?.invokedFunctionArn;
  const m = typeof arn === "string" ? FUNCTION_ARN.exec(arn) : null;
  if (m?.[1] === undefined || m[2] === undefined) {
    throw new ChecksConfigError("the function ARN is not the checks function's");
  }
  return { partition: m[1], account: m[2] };
}

/** The function's configuration from its environment, every value checked for shape. */
export function configFromEnvironment(env: Environment, place: { account: string; partition: string }): ChecksConfig {
  const region = lambdaRegion(env);
  const stateBucket = env.WARDEN_STATE_BUCKET ?? "";
  if (!BUCKET.test(stateBucket)) throw new ChecksConfigError("WARDEN_STATE_BUCKET is malformed");
  const instanceId = env.WARDEN_INSTALL_ID ?? "";
  if (!INSTALL_ID_SHAPE.test(instanceId)) throw new ChecksConfigError("WARDEN_INSTALL_ID is unset or malformed");
  const spokeRole = env.WARDEN_SPOKE_ROLE ?? "";
  if (!ROLE_NAME.test(spokeRole)) throw new ChecksConfigError("WARDEN_SPOKE_ROLE is malformed");
  if (!PARTITION.test(place.partition) || !ACCOUNT.test(place.account)) {
    throw new ChecksConfigError("the function's place is malformed");
  }
  const topics = Object.fromEntries(
    HUB_TOPICS.map((name) => [name, `arn:${place.partition}:sns:${region}:${place.account}:${name}`]),
  ) as Record<(typeof HUB_TOPICS)[number], string>;
  return { region, account: place.account, partition: place.partition, stateBucket, instanceId, spokeRole, topics };
}

let warm: ChecksDeps | null = null;

export async function handler(event: unknown, context: unknown): Promise<ChecksResponse> {
  const request = parseCheckRequest(event);
  if (!request.ok || request.check === "bedrock_access") {
    return { refused: CHECK_REFUSED };
  }
  if (warm === null) {
    try {
      const env: Environment = process.env;
      const config = configFromEnvironment(env, placeOf(context));
      const credentials = lambdaCredentialSource(env);
      const s3 = s3Client({ region: config.region, credentials, deadlineMs: CALL_DEADLINE_MS });
      warm = {
        instance: config.instanceId,
        now: () => new Date(),
        claims: s3Claims(s3, config.stateBucket),
        reads: awsReads({ config, credentials, s3 }),
        lock: RELEASE_MODELS_LOCK,
      };
    } catch (e) {
      if (!(e instanceof ChecksConfigError || e instanceof EnvironmentError)) throw e;
      // A function that cannot read its own configuration reads nothing, so it claims nothing.
      return { check: request.check, status: "unknown", source: null, at: null, items: [] };
    }
  }
  return await createChecks(warm)(event);
}
