import {
  AgentCallError,
  agentErrorCode,
  type BedrockRuntimeClient,
  type BedrockRuntimeOptions,
  bedrockRuntimeClient,
  type ConverseInput,
  type ConverseReply,
  type Message,
  type TurnMode,
} from "../awslite/svc/bedrock-runtime.js";
import type { SignedModelRoute } from "../model/scanner-route.js";

// The agents' model credentials (A1.2). Model calls never use the scanner's read roles, which deny bedrock:Invoke* and
// keep doing so. Every refusal is a closed code; AWS's own words never pass through.

export type { ConverseInput, ConverseReply, Message, TurnMode };
// the loop (runtime.ts) takes a client's converse as a port.
export { agentErrorCode };

export function isUnsentCall(error: unknown): boolean {
  return error instanceof AgentCallError && error.attempts === 0;
}

export const AGENT_INVOKE_ROLE = "Wardensec-Agent-Invoke";
/** The invoke role's own inline policy: the hub stack's AgentModelArns and AgentRoutedModelArns, as it wrote them. */
export const AGENT_INVOKE_POLICY = "InvokePinnedModels";
export const INVOKE_ACTION = "bedrock:InvokeModel";
/** STS's shortest session: a leaked credential is worth fifteen minutes at most. */
export const INVOKE_SESSION_SECONDS = 900;
/** A session closer to its end than this is refused rather than started. */
const MIN_REMAINING_MS = 60_000;
/**
 * At most this many ARNs, both hub lists together (the gate refuses a choice past it: MAX_AGENT_MODEL_ARNS). The worst
 * choice the release's serving table and allow lists admit, from any Region, is 27 ARNs and an 820-character session
 * policy (credentials.test.ts measures every choice), inside STS's 2,048-character cap.
 */
export const MAX_MODELS = 32;
/** STS refuses a session policy whose plaintext is longer than this. */
export const SESSION_POLICY_MAX_CHARS = 2048;

const PARTITION = /^aws(-[a-z]+)*$/;
const ACCOUNT = /^[0-9]{12}$/;
const SESSION_NAME = /^wardensec-agent-[a-z0-9-]{1,40}$/;
const MODEL_ARN =
  /^arn:aws(-[a-z]+)*:bedrock:([a-z]{2}(-[a-z]+)+-[0-9]|\*)?:([0-9]{12})?:(foundation-model|inference-profile)\/[A-Za-z0-9._:-]{1,128}$/;
const FOUNDATION_MODEL_ARN = /^(arn:aws(?:-[a-z]+)*:bedrock):[^:]*::foundation-model\/(.+)$/;

export type InvokeCredentialsCode =
  | "INVOKE_BAD_INPUT"
  | "INVOKE_ASSUME_FAILED"
  | "INVOKE_WRONG_ROLE"
  | "INVOKE_EXPIRED"
  | "INVOKE_NOT_MINE";

const WORDS: Readonly<Record<InvokeCredentialsCode, string>> = {
  INVOKE_BAD_INPUT: "the request for model credentials is malformed",
  INVOKE_ASSUME_FAILED: "the model-invoke role could not be assumed",
  INVOKE_WRONG_ROLE: "the session returned is not the model-invoke role in the hub",
  INVOKE_EXPIRED: "the model credentials are expiring or expired",
  INVOKE_NOT_MINE: "these are not model credentials this module made",
};

export class InvokeCredentialsError extends Error {
  override readonly name = "InvokeCredentialsError";
  constructor(readonly code: InvokeCredentialsCode) {
    super(WORDS[code]);
  }
}

/** What the caller's STS port is asked; a subset of awslite's AssumeRoleInput. */
export interface AssumeInvokeRequest {
  readonly roleArn: string;
  readonly roleSessionName: string;
  readonly durationSeconds: number;
  readonly policy: string;
}

/** What it must answer; a subset of awslite's AssumedRole. */
export interface AssumedInvoke {
  readonly credentials: {
    readonly accessKeyId: string;
    readonly secretAccessKey: string;
    readonly sessionToken: string;
    readonly expiration: Date;
  };
  readonly assumedRoleArn: string;
  readonly packedPolicySize?: number;
}

export type AssumePort = (input: AssumeInvokeRequest) => Promise<AssumedInvoke>;

declare const INVOKE_ONLY: unique symbol;

/** Model credentials. Carries no key material and fits no other client's credentials slot. */
export interface InvokeOnlyCredentials {
  readonly [INVOKE_ONLY]: "invoke-only";
  readonly roleArn: string;
  readonly models: readonly string[];
  readonly expiresAtMs: number;
}

interface Keys {
  readonly accessKeyId: string;
  readonly secretAccessKey: string;
  readonly sessionToken: string;
}

const KEYS = new WeakMap<object, Keys>();

/**
 * The session policy: InvokeModel on these models, the hub's AgentModelArns and AgentRoutedModelArns together. Refuses
 * anything that is not a Bedrock model ARN, and a policy longer than STS takes. An inference profile routes to its model
 * in several regions, so each model's foundation-model ARNs are written once with any region. It carries no condition:
 * a session's permission is the intersection of its session policy with the role's own policy and boundary, so the
 * role's exact regions, and its rule that a routed model is called only through a chosen profile, still bind.
 */
export function sessionPolicy(models: readonly string[]): string {
  if (models.length === 0 || models.length > MAX_MODELS || new Set(models).size !== models.length) {
    throw new InvokeCredentialsError("INVOKE_BAD_INPUT");
  }
  for (const m of models)
    if (typeof m !== "string" || !MODEL_ARN.test(m)) throw new InvokeCredentialsError("INVOKE_BAD_INPUT");
  const policy = JSON.stringify({
    Version: "2012-10-17",
    Statement: [
      { Sid: "PinnedModelsOnly", Effect: "Allow", Action: INVOKE_ACTION, Resource: sessionResources(models) },
    ],
  });
  if (policy.length > SESSION_POLICY_MAX_CHARS) throw new InvokeCredentialsError("INVOKE_BAD_INPUT");
  return policy;
}

// The models in order, with a model named in more than one region written once with any region.
function sessionResources(models: readonly string[]): string[] {
  const regions = new Map<string, number>();
  for (const m of models) {
    const fm = FOUNDATION_MODEL_ARN.exec(m);
    if (fm !== null) regions.set(`${fm[1]}|${fm[2]}`, (regions.get(`${fm[1]}|${fm[2]}`) ?? 0) + 1);
  }
  const out = new Set<string>();
  for (const m of models) {
    const fm = FOUNDATION_MODEL_ARN.exec(m);
    const many = fm !== null && (regions.get(`${fm[1]}|${fm[2]}`) ?? 0) > 1;
    out.add(many && fm !== null ? `${fm[1]}:*::foundation-model/${fm[2]}` : m);
  }
  return [...out];
}

export interface InvokeAsk {
  readonly partition: string;
  readonly hubAccountId: string;
  /** The pinned model ARNs: the hub's AgentModelArns and AgentRoutedModelArns together, as its grant holds them. */
  readonly models: readonly string[];
  readonly sessionName: string;
  readonly nowMs: number;
}

/** Assume Wardensec-Agent-Invoke with the session policy, and hand back credentials only the model client opens. */
export async function assumeInvokeOnly(assume: AssumePort, ask: InvokeAsk): Promise<InvokeOnlyCredentials> {
  if (!PARTITION.test(ask.partition) || !ACCOUNT.test(ask.hubAccountId) || !SESSION_NAME.test(ask.sessionName)) {
    throw new InvokeCredentialsError("INVOKE_BAD_INPUT");
  }
  return await assumePinnedRole(assume, ask, AGENT_INVOKE_ROLE, sessionPolicy(ask.models), false);
}

export async function assumeSignedModel(
  assume: AssumePort,
  ask: Omit<InvokeAsk, "models">,
  route: SignedModelRoute,
): Promise<InvokeOnlyCredentials> {
  if (
    !PARTITION.test(ask.partition) ||
    !ACCOUNT.test(ask.hubAccountId) ||
    !SESSION_NAME.test(ask.sessionName) ||
    !/^Wardensec-Model-(lead|triage|hunt|refuter)-[a-f0-9]{39}$/.test(route.roleName) ||
    route.choice.ref.accountId !== ask.hubAccountId ||
    route.policy.length > SESSION_POLICY_MAX_CHARS ||
    route.roleArn !== `arn:${ask.partition}:iam::${ask.hubAccountId}:role/${route.roleName}`
  ) {
    throw new InvokeCredentialsError("INVOKE_BAD_INPUT");
  }
  return await assumePinnedRole(
    assume,
    { ...ask, models: [route.choice.target.invokeId] },
    route.roleName,
    route.policy,
    true,
  );
}

async function assumePinnedRole(
  assume: AssumePort,
  ask: InvokeAsk,
  roleName: string,
  policy: string,
  requirePackedSize: boolean,
): Promise<InvokeOnlyCredentials> {
  const roleArn = `arn:${ask.partition}:iam::${ask.hubAccountId}:role/${roleName}`;
  let answer: AssumedInvoke;
  try {
    answer = await assume({
      roleArn,
      roleSessionName: ask.sessionName,
      durationSeconds: INVOKE_SESSION_SECONDS,
      policy,
    });
  } catch {
    throw new InvokeCredentialsError("INVOKE_ASSUME_FAILED");
  }
  if (
    requirePackedSize &&
    (answer.packedPolicySize === undefined ||
      !Number.isInteger(answer.packedPolicySize) ||
      answer.packedPolicySize < 0 ||
      answer.packedPolicySize > 100)
  )
    throw new InvokeCredentialsError("INVOKE_ASSUME_FAILED");
  const session = `arn:${ask.partition}:sts::${ask.hubAccountId}:assumed-role/${roleName}/${ask.sessionName}`;
  if (answer.assumedRoleArn !== session) throw new InvokeCredentialsError("INVOKE_WRONG_ROLE");
  const c = answer.credentials;
  const expiresAtMs = c.expiration instanceof Date ? c.expiration.getTime() : Number.NaN;
  if (!(expiresAtMs - ask.nowMs >= MIN_REMAINING_MS)) throw new InvokeCredentialsError("INVOKE_EXPIRED");
  for (const v of [c.accessKeyId, c.secretAccessKey, c.sessionToken]) {
    if (typeof v !== "string" || v === "") throw new InvokeCredentialsError("INVOKE_ASSUME_FAILED");
  }
  const creds = Object.freeze({ roleArn, models: Object.freeze([...ask.models]), expiresAtMs });
  KEYS.set(creds, { accessKeyId: c.accessKeyId, secretAccessKey: c.secretAccessKey, sessionToken: c.sessionToken });
  return creds as unknown as InvokeOnlyCredentials;
}

const pinned = (models: readonly string[], modelId: string): boolean =>
  models.some((arn) => arn === modelId || arn.endsWith(`/${modelId}`));

/**
 * A Bedrock Runtime client signing with these credentials, and the only way to use them. It refuses a model that is not
 * pinned and a session past its end, before any request, with the client's own closed codes.
 */
export function invokeOnlyClient(
  creds: InvokeOnlyCredentials,
  opts: Omit<BedrockRuntimeOptions, "credentials">,
  make: (opts: BedrockRuntimeOptions) => BedrockRuntimeClient = bedrockRuntimeClient,
): BedrockRuntimeClient {
  const keys = KEYS.get(creds);
  if (keys === undefined) throw new InvokeCredentialsError("INVOKE_NOT_MINE");
  const now = opts.now ?? (() => new Date());
  const client = make({ ...opts, credentials: () => keys });
  return {
    converse(input) {
      if (now().getTime() >= creds.expiresAtMs) {
        return Promise.reject(new AgentCallError("AGENT_NO_ACCESS", null, null, 0));
      }
      if (!pinned(creds.models, input.modelId)) {
        return Promise.reject(new AgentCallError("AGENT_MODEL_UNAVAILABLE", null, null, 0));
      }
      return client.converse(input);
    },
  };
}
