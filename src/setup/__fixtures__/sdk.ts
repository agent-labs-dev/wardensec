import { type QueryInput, serializeQuery } from "../../awslite/query.js";
import { onTheWire } from "../../install/__fixtures__/aws-wire.js";
import { AWS_SDK_CLIENTS } from "../../install/aws-call.js";
import { CREDENTIALS_PKG } from "../credentials.js";

// Test-only: an SDK loader for the real setup dispatch (`setupDispatch(argv, { loader })`) that answers every
// `<service>:<Action>` from `handlers` and records each call, so a test drives the setup entry's own door end to end
// with only AWS replaced. An unhandled call is AccessDenied, as AWS answers a call nobody granted.

export const SDK_ARN = "arn:aws:sts::123456789012:assumed-role/Wardensec-Deploy/you@example.com";
export const SDK_ACCOUNT = "123456789012";

export type SdkCall = { service: string; action: string; input: Record<string, unknown> };
export type SdkHandler = (input: Record<string, unknown>) => unknown;
export type RegionalSdkHandler = (input: Record<string, unknown>, region?: string) => unknown;

export function confirmedSetupRoute(address: string): SdkHandler {
  return ({ TopicArn }) => {
    if (
      typeof TopicArn !== "string" ||
      !/^arn:aws[a-z-]*:sns:[a-z0-9-]+:[0-9]{12}:wardensec-(?:pager(?:-global)?|notice)$/.test(TopicArn)
    )
      return { Subscriptions: [] };
    return {
      Subscriptions: [
        {
          Endpoint: address,
          Protocol: "email",
          SubscriptionArn: `${TopicArn}:11111111-1111-4111-8111-111111111111`,
        },
      ],
    };
  };
}

export class SdkError extends Error {
  readonly $metadata: { httpStatusCode: number };
  constructor(code: string, status: number, message = code) {
    super(message);
    this.name = code;
    this.$metadata = { httpStatusCode: status };
  }
}

export function missingStackError(stack: unknown): SdkError {
  return new SdkError("ValidationError", 400, `Stack with id ${String(stack)} does not exist`);
}

type Middleware = (next: (args: unknown) => Promise<unknown>) => (args: unknown) => Promise<unknown>;

export function sdkLoader(
  handlers: Readonly<Record<string, RegionalSdkHandler>>,
  identity = { Arn: SDK_ARN, Account: SDK_ACCOUNT },
  expiresAt = new Date("2026-10-23T18:00:00Z"),
  serverClock?: () => number,
  authorize?: (call: SdkCall, accessKeyId: string | undefined) => void,
) {
  const calls: SdkCall[] = [];
  const byPkg = new Map<string, { service: string; spec: { pkg: string; client: string } }>(
    Object.entries(AWS_SDK_CLIENTS).map(([service, spec]) => [spec.pkg, { service, spec }]),
  );
  const loader = (pkg: string): Promise<unknown> => {
    if (pkg === CREDENTIALS_PKG) {
      return Promise.resolve({
        fromNodeProviderChain: () => () => Promise.resolve({ accessKeyId: "ASIAEXAMPLE", expiration: expiresAt }),
      });
    }
    const hit = byPkg.get(pkg);
    if (hit === undefined) return Promise.reject(new Error(`setup asked for ${pkg}`));
    const { service, spec } = hit;
    class Client {
      constructor(private readonly options: { region?: string; credentials?: { accessKeyId: string } } = {}) {}
      send(cmd: { action: string; input: Record<string, unknown> }): Promise<unknown> {
        const call = { service, action: cmd.action, input: cmd.input };
        calls.push(call);
        authorize?.(call, this.options.credentials?.accessKeyId);
        if (
          service === "sts" &&
          cmd.action === "GetCallerIdentity" &&
          handlers["sts:GetCallerIdentity"] === undefined
        ) {
          return Promise.resolve(identity);
        }
        const h = handlers[`${service}:${cmd.action}`];
        if (h === undefined) {
          if (service === "lambda" && cmd.action === "GetAccountSettings")
            return Promise.resolve({ AccountLimit: { ConcurrentExecutions: 10, UnreservedConcurrentExecutions: 10 } });
          return Promise.reject(new SdkError("AccessDenied", 403));
        }
        try {
          const answer = h(cmd.input, this.options.region);
          return answer instanceof Promise
            ? answer.then((a: unknown) => onTheWire(service, cmd.action, a))
            : Promise.resolve(onTheWire(service, cmd.action, answer));
        } catch (e) {
          return Promise.reject(e);
        }
      }
    }
    class ClockedClient extends Client {
      override send(cmd: {
        action: string;
        input: Record<string, unknown>;
        middlewares: Middleware[];
      }): Promise<unknown> {
        if (!serverClock || !cmd.middlewares.length) return super.send(cmd);
        const terminal = async () => ({
          output: await super.send(cmd),
          response: { headers: { date: new Date(serverClock()).toUTCString() } },
        });
        const chain = cmd.middlewares.reduceRight<(args: unknown) => Promise<unknown>>(
          (next, mw) => mw(next),
          terminal,
        );
        const request = {
          method: "POST",
          hostname: `${service}.amazonaws.com`,
          path: "/",
          body: service === "iam" ? serializeQuery("query", cmd.action, "2010-05-08", cmd.input as QueryInput) : "",
          headers: { "x-amz-date": new Date(serverClock()).toISOString().replace(/[:-]|\.\d{3}/g, "") },
        };
        return chain({ request }).then((result) => (result as { output: unknown }).output);
      }
    }
    return Promise.resolve(
      new Proxy({} as Record<string, unknown>, {
        get(_t, name) {
          if (name === spec.client) return serverClock ? ClockedClient : Client;
          if (typeof name === "string" && name.endsWith("Command")) {
            const action = name.slice(0, -"Command".length);
            return class {
              readonly action = action;
              readonly middlewares: Middleware[] = [];
              readonly middlewareStack = serverClock
                ? { add: (mw: Middleware) => void this.middlewares.push(mw) }
                : undefined;
              constructor(readonly input: Record<string, unknown>) {}
            };
          }
          return undefined;
        },
      }),
    );
  };
  return { loader, calls };
}
