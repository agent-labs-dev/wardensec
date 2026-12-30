import { AwsError, httpsTransport, type Transport } from "../awslite/http.js";
import type { QueryInput } from "../awslite/query.js";
import type { ServiceOptions } from "../awslite/svc/service.js";
import { CFN_GUARDED_READS } from "./cfn-reconciliation-table.js";
import {
  RenewalRefused,
  verifiedWindowCall,
  type WindowLease,
  type WindowPort,
  windowGuardReentered,
} from "./deploy-window.js";
import {
  dispatchCloudFormation,
  heldDispatchCheck,
  serialStackRequest,
  serialStackRequestBytes,
  stackDepartureContext,
  type WindowGuard,
  windowContext,
  windowGuardCheck,
} from "./window-context.js";

export function withWindowDispatch<T>(
  port: WindowPort,
  lease: WindowLease,
  run: () => Promise<T>,
  check?: () => Promise<void>,
): Promise<T> {
  // The guard's own evidence (the serial journal authority's wardensec-base read, among others) is read outside the
  // window it authorizes: guarded again, every check would re-enter this guard until the lease ran out. The one send
  // it admits runs inside the window again, as it always did. Should anything still bring this lease's guard back from
  // inside its own checks, it stops at once with the reason, having sent nothing.
  const guard: WindowGuard = (send, denied, replay, beforeSend) => {
    if (windowGuardCheck.getStore() === lease) return Promise.reject(windowGuardReentered(lease));
    return windowContext.exit(() =>
      windowGuardCheck.run(lease, () =>
        verifiedWindowCall(
          port,
          lease,
          () => windowGuardCheck.exit(() => windowContext.run(guard, send)),
          denied,
          replay,
          async () => {
            beforeSend?.();
            if (check) await check();
          },
        ),
      ),
    );
  };
  const guarded = () =>
    windowContext.run(guard, () =>
      lease.dispatchDeadline
        ? heldDispatchCheck.run(() => {
            if (lease.dispatchDeadline && port.now() > lease.dispatchDeadline())
              throw new RenewalRefused("cap", "The remaining operation and close budget expired before dispatch.");
          }, run)
        : run(),
    );
  return (lease.journalPort ?? port).serialWindow ? serialStackRequest.run(null, guarded) : guarded();
}

let shared: Transport | undefined;

/**
 * The options of a CloudFormation client that writes inside the window: the dispatch that claims a request, and the
 * transport that holds the claimed request to its send limit. Awslite signs before it calls its transport, so the
 * limit is checked on the signed request itself, next to the wire.
 */
export function windowStackOptions<O extends ServiceOptions>(opts: O) {
  shared ??= httpsTransport();
  const send = opts.transport ?? shared;
  const transport: Transport = (request) => {
    const action = /^Action=([A-Za-z]+)&/.exec(request.body.toString("latin1"))?.[1];
    // A read claims nothing, so only a write has a limit.
    if (!action || !CFN_GUARDED_READS.has(action)) {
      const departure = stackDepartureContext.getStore();
      departure?.track();
      departure?.leave(request.headers["x-amz-date"]);
    }
    return send(request);
  };
  return { ...opts, transport, dispatch: dispatchWindowQuery };
}

export function dispatchWindowQuery<T>(
  operation: string,
  send: () => Promise<T>,
  region: string,
  input: QueryInput,
): Promise<T> {
  const dispatch = () =>
    dispatchCloudFormation(
      send,
      (error) => error instanceof AwsError && error.operation === operation && error.kind === "denied",
    );
  if (serialStackRequest.getStore() === undefined) return dispatch();
  const request = CFN_GUARDED_READS.has(operation) ? null : serialStackRequestBytes(region, operation, input);
  return serialStackRequest.run(request, dispatch);
}
