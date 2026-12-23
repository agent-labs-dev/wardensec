import type { AwsCallError } from "../install/aws-call.js";
import { type CfnRequestEnvelope, CfnResponse, CUSTOM_RESOURCE_REASON_MAX_CHARS } from "../install/custom-resources.js";
import type { LaunchLog } from "./log.js";

// CloudFormation waits on a presigned S3 URL for each custom resource request: the helper PUTs one JSON response there,
// or the stack waits until the resource's ServiceTimeout.

// A check's answer that the stack must not go on: one sentence naming the fix, shown as ResourceStatusReason.
export class Refusal extends Error {
  constructor(readonly sentence: string) {
    super(sentence);
    this.name = "Refusal";
  }
}

export function refuse(sentence: string): never {
  throw new Refusal(sentence);
}

// How a refused edge launch is resumed, in the words the operator sees on the Events tab.
export const RETRY_OR_RELAUNCH = "choose Retry, or delete this stack and launch again from 4Continue";

// Any read that fails is a refusal naming the call and the role that needs it, never a default.
export function readFailure(e: AwsCallError, roleName: string): string {
  return `The launch helper could not call ${e.service}:${e.action} (${e.code}). Its role ${roleName} must allow it: relaunch with this release's template, or choose Retry if AWS was briefly unavailable.`;
}

export type PutFn = (url: string, body: string) => Promise<{ status: number }>;
export type SleepFn = (ms: number) => Promise<void>;

export const RESPONSE_ATTEMPTS = 4;
export const RESPONSE_TIMEOUT_MS = 10_000;
const RETRY_BASE_MS = 500;

export type Outcome =
  | { status: "SUCCESS"; physicalResourceId: string; data?: Readonly<Record<string, string>> }
  | { status: "FAILED"; physicalResourceId: string; reason: string };

// One sentence for ResourceStatusReason: whitespace collapsed, at most 400 characters, ending in a full stop.
export function reasonSentence(text: string): string {
  const flat = text.replace(/\s+/g, " ").trim();
  const ended =
    flat === "" ? "The console endpoint helper failed without a reason." : /[.!?]$/.test(flat) ? flat : `${flat}.`;
  if (ended.length <= CUSTOM_RESOURCE_REASON_MAX_CHARS) return ended;
  return `${ended.slice(0, CUSTOM_RESOURCE_REASON_MAX_CHARS - 1).trimEnd()}…`;
}

export function responseBody(request: CfnRequestEnvelope, outcome: Outcome): string {
  const body: CfnResponse = {
    Status: outcome.status,
    PhysicalResourceId: outcome.physicalResourceId,
    StackId: request.StackId,
    RequestId: request.RequestId,
    LogicalResourceId: request.LogicalResourceId,
  };
  if (outcome.status === "FAILED") body.Reason = reasonSentence(outcome.reason);
  else if (outcome.data !== undefined) body.Data = { ...outcome.data };
  return JSON.stringify(CfnResponse.parse(body));
}

export const fetchPut: PutFn = async (url, body) => {
  const response = await fetch(url, {
    method: "PUT",
    body,
    // The presigned URL signs no content type; CloudFormation's own responder sends an empty one.
    headers: { "content-type": "" },
    redirect: "error",
    signal: AbortSignal.timeout(RESPONSE_TIMEOUT_MS),
  });
  return { status: response.status };
};

export const realSleep: SleepFn = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// True once CloudFormation's bucket accepted the response.
export async function sendResponse(
  url: string,
  body: string,
  deps: { put: PutFn; sleep: SleepFn; log: LaunchLog },
): Promise<boolean> {
  for (let attempt = 1; attempt <= RESPONSE_ATTEMPTS; attempt++) {
    try {
      const { status } = await deps.put(url, body);
      if (status >= 200 && status < 300) return true;
      deps.log.warn("launch.response.unsent", { attempt, http_status: status });
    } catch {
      // The request did not complete: no status to report.
      deps.log.warn("launch.response.unsent", { attempt, http_status: null });
    }
    if (attempt < RESPONSE_ATTEMPTS) await deps.sleep(RETRY_BASE_MS * 2 ** (attempt - 1));
  }
  return false;
}
