import { AwsError } from "../awslite/http.js";
import type { QueryInput } from "../awslite/query.js";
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
