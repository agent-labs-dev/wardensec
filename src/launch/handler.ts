import type { z } from "zod";
import { type AwsActionPair, AwsCallError, type AwsCaller, runtimeAwsCaller } from "../install/aws-call.js";
import { HELPER_ACTIONS } from "../install/contract.js";
import {
  AddressCheckData,
  AddressCheckRequest,
  BootstrapOperatorData,
  BootstrapOperatorRequest,
  CfnRequestEnvelope,
  CUSTOM_RESOURCE_TYPES,
  EdgeChecksData,
  EdgeChecksRequest,
} from "../install/custom-resources.js";
import { classifyAwsError } from "../obs/errors.js";
import { closedMember } from "../obs/fields.js";
import { addressCheck, type CheckContext } from "./address.js";
import { bootstrapOperator } from "./bootstrap.js";
import { type DnsEnv, publicDnsEnv } from "./dns.js";
import { edgeChecks } from "./edge-checks.js";
import { type LaunchFailure, type LaunchLog, launchLog } from "./log.js";
import {
  fetchPut,
  type Outcome,
  type PutFn,
  Refusal,
  readFailure,
  realSleep,
  refuse,
  responseBody,
  type SleepFn,
  sendResponse,
} from "./respond.js";

// The launch helper's Lambda entry (src/install/contract.ts LAMBDA_ENTRIES.helper): one function serves the custom
// resource types.

export interface HandlerDeps {
  aws: AwsCaller;
  dns: DnsEnv;
  put: PutFn;
  sleep: SleepFn;
  log: LaunchLog;
  now: () => number;
}

export interface LambdaContext {
  getRemainingTimeInMillis(): number;
}

// Time kept back to send the response before Lambda stops the function.
export const RESPONSE_MARGIN_MS = 30_000;
const DEFAULT_BUDGET_MS = 14 * 60_000;

const PHYSICAL_IDS: Readonly<Record<string, string>> = {
  [CUSTOM_RESOURCE_TYPES.addressCheck]: "wardensec-address-check",
  [CUSTOM_RESOURCE_TYPES.edgeChecks]: "wardensec-edge-checks",
  [CUSTOM_RESOURCE_TYPES.bootstrapOperator]: "wardensec-bootstrap-operator",
};

// The calls the helper may make, as one closed list for its log lines ("service:Action", as HELPER_ACTIONS names them).
type HelperCall = (typeof HELPER_ACTIONS)[keyof typeof HELPER_ACTIONS][number];
const HELPER_CALLS: readonly HelperCall[] = Object.values(HELPER_ACTIONS).flat();
const RESOURCE_TYPES = Object.values(CUSTOM_RESOURCE_TYPES);

export function helperActionPairs(): AwsActionPair[] {
  const all = [...HELPER_ACTIONS.address, ...HELPER_ACTIONS.edgeRead, ...HELPER_ACTIONS.edgeSetupOnly];
  return [...new Set<string>(all)].map((pair) => {
    const [service, action] = pair.split(":") as [AwsActionPair[0], string];
    return [service, action] as const;
  });
}

function propertiesSentence(type: string, error: z.ZodError): string {
  const issue = error.issues[0];
  const path = issue?.path.map(String).join(".") ?? "";
  return `${type} received properties this helper does not accept (${path || "request"}: ${issue?.message ?? "invalid"}). Launch the template from the same release as the helper.`;
}

async function run(req: CfnRequestEnvelope, raw: unknown, deps: HandlerDeps, ctx: CheckContext): Promise<Outcome> {
  const physicalResourceId = req.PhysicalResourceId ?? PHYSICAL_IDS[req.ResourceType ?? ""] ?? req.LogicalResourceId;
  const old = req.RequestType === "Update" ? req.OldResourceProperties : undefined;
  switch (req.ResourceType) {
    case CUSTOM_RESOURCE_TYPES.addressCheck: {
      const parsed = AddressCheckRequest.safeParse(raw);
      if (!parsed.success) refuse(propertiesSentence(req.ResourceType, parsed.error));
      const data = AddressCheckData.parse(await addressCheck(ctx, parsed.data.ResourceProperties));
      return { status: "SUCCESS", physicalResourceId, data };
    }
    case CUSTOM_RESOURCE_TYPES.edgeChecks: {
      const parsed = EdgeChecksRequest.safeParse(raw);
      if (!parsed.success) refuse(propertiesSentence(req.ResourceType, parsed.error));
      const data = EdgeChecksData.parse(await edgeChecks(ctx, parsed.data.ResourceProperties, old));
      return { status: "SUCCESS", physicalResourceId, data };
    }
    case CUSTOM_RESOURCE_TYPES.bootstrapOperator: {
      const parsed = BootstrapOperatorRequest.safeParse(raw);
      if (!parsed.success) refuse(propertiesSentence(req.ResourceType, parsed.error));
      const data = BootstrapOperatorData.parse(
        await bootstrapOperator(
          { aws: deps.aws, now: deps.now, sleep: deps.sleep },
          parsed.data.ResourceProperties,
          old,
        ),
      );
      return { status: "SUCCESS", physicalResourceId, data };
    }
    default:
      refuse(
        `The launch helper serves ${Object.values(CUSTOM_RESOURCE_TYPES).join(", ")}, not ${String(req.ResourceType).slice(0, 64)}. Launch the template from the same release as the helper.`,
      );
  }
}

function withDeadline<T>(work: Promise<T>, ms: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise<never>((_, reject) => {
    timer = setTimeout(
      () =>
        reject(
          new Refusal(
            "The launch check did not finish before the helper's time ran out. Choose Retry; if it happens again, check that the cluster's AWS APIs and public DNS answer.",
          ),
        ),
      Math.max(ms, 0),
    );
  });
  return Promise.race([work, late]).finally(() => clearTimeout(timer));
}

function failureSentence(e: unknown, roleName: string): string {
  if (e instanceof Refusal) return e.sentence;
  if (e instanceof AwsCallError) return readFailure(e, roleName);
  return `The launch helper failed unexpectedly (${e instanceof Error ? e.name : "error"}). Choose Retry; if it fails again, delete the stack and launch again from this release's link.`;
}

function failureOf(e: unknown): LaunchFailure {
  if (e instanceof Refusal) return "refusal";
  if (e instanceof AwsCallError) return "aws";
  return "unexpected";
}

async function respond(
  req: CfnRequestEnvelope,
  outcome: Outcome,
  failure: LaunchFailure | null,
  deps: HandlerDeps,
  log: LaunchLog,
): Promise<void> {
  let body: string;
  let why = failure;
  try {
    body = responseBody(req, outcome);
  } catch {
    why = "unformed";
    body = responseBody(req, {
      status: "FAILED",
      physicalResourceId: outcome.physicalResourceId,
      reason:
        "The launch helper produced a response CloudFormation would not accept. Choose Retry; if it fails again, launch the template from the same release as the helper.",
    });
  }
  log.info("launch.response", {
    request_type: req.RequestType,
    resource_type: closedMember(RESOURCE_TYPES, req.ResourceType),
    status: why === "unformed" ? "FAILED" : outcome.status,
    failure: why,
  });
  await sendResponse(req.ResponseURL, body, { put: deps.put, sleep: deps.sleep, log });
}

export function createHandler(deps: HandlerDeps): (event: unknown, context?: LambdaContext) => Promise<void> {
  return async (event, context) => {
    // obsLine never throws: the answer to CloudFormation matters more than a log line.
    const log = deps.log;
    const parsed = CfnRequestEnvelope.safeParse(event);
    if (!parsed.success) {
      log.warn("launch.request.refused", { issues: parsed.error.issues.length });
      return;
    }
    const req = parsed.data;
    const physicalResourceId = req.PhysicalResourceId ?? req.LogicalResourceId;
    if (req.RequestType === "Delete") {
      await respond(req, { status: "SUCCESS", physicalResourceId }, null, deps, log);
      return;
    }

    let outcome: Outcome;
    let failure: LaunchFailure | null = null;
    const token = req.ServiceToken ?? String(req.ResourceProperties.ServiceToken ?? "");
    const functionName = /:function:([A-Za-z0-9_-]{1,64})$/.exec(token)?.[1] ?? "unknown";
    try {
      const stack = /^arn:aws:cloudformation:([a-z0-9-]+):([0-9]{12}):stack\//.exec(req.StackId);
      const budget =
        context === undefined ? DEFAULT_BUDGET_MS : context.getRemainingTimeInMillis() - RESPONSE_MARGIN_MS;
      const ctx: CheckContext = {
        aws: deps.aws,
        dns: deps.dns,
        region: stack?.[1] ?? "",
        account: stack?.[2] ?? "",
        stackId: req.StackId,
        functionName,
        now: deps.now,
        sleep: deps.sleep,
        deadlineMs: deps.now() + budget,
        log,
      };
      log.info("launch.request.received", {
        request_type: req.RequestType,
        resource_type: closedMember(RESOURCE_TYPES, req.ResourceType),
      });
      outcome = await withDeadline(run(req, event, deps, ctx), budget);
    } catch (e) {
      if (e instanceof AwsCallError) {
        log.warn("launch.aws.failed", {
          aws_call: closedMember(HELPER_CALLS, `${e.service}:${e.action}`),
          error_class: classifyAwsError(e.code, e.httpStatus),
          http_status: e.httpStatus,
        });
      }
      failure = failureOf(e);
      outcome = { status: "FAILED", physicalResourceId, reason: failureSentence(e, functionName) };
    }
    await respond(req, outcome, failure, deps, log);
  };
}

function unavailableAws(): AwsCaller {
  return {
    call: (service, action) => Promise.reject(new AwsCallError(service, action, "InvalidRegion", null)),
  };
}

export function runtimeDeps(env: Readonly<Record<string, string | undefined>> = process.env): HandlerDeps {
  let aws: AwsCaller;
  try {
    aws = runtimeAwsCaller({ region: env.AWS_REGION ?? "", allow: helperActionPairs() });
  } catch {
    aws = unavailableAws();
  }
  return { aws, dns: publicDnsEnv(), put: fetchPut, sleep: realSleep, log: launchLog(), now: Date.now };
}

export async function handler(event: unknown, context?: LambdaContext): Promise<void> {
  await createHandler(runtimeDeps())(event, context);
}
