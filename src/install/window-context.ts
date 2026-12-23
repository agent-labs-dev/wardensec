import { AsyncLocalStorage } from "node:async_hooks";
import { canon } from "../authority/kernel/canon.js";

export type WindowGuard = <T>(
  send: () => Promise<T>,
  denied: (error: unknown) => boolean,
  allowReplay: boolean,
  beforeSend?: () => void,
) => Promise<T>;
export const heldDispatchCheck = new AsyncLocalStorage<() => void>();
export const freshRoleAdmission = new AsyncLocalStorage<() => Promise<void>>();
export interface SignedIamRequest {
  readonly method?: unknown;
  readonly hostname?: unknown;
  readonly path?: unknown;
  readonly body?: unknown;
  readonly headers?: Readonly<Record<string, unknown>>;
}
export type IamReservationCheck = (() => Promise<void>) & {
  /** Present for reservations that must record the date of the signed request before transport. */
  signed?: (amzDate: unknown, request?: SignedIamRequest) => Promise<void>;
};
export const iamReservation = new AsyncLocalStorage<IamReservationCheck>();
export const windowContext = new AsyncLocalStorage<WindowGuard>();
/** The lease whose deploy-window guard is running its own checks: a guarded call from inside them re-entered it. */
export const windowGuardCheck = new AsyncLocalStorage<object>();

export function dispatchCloudFormation<T>(
  send: () => Promise<T>,
  denied: (error: unknown) => boolean,
  allowReplay = true,
  beforeSend?: () => void,
): Promise<T> {
  const guard = windowContext.getStore();
  return guard ? guard(send, denied, allowReplay, beforeSend) : send();
}

/** The exact CloudFormation request that will be handed to the caller after the window check. */
export const serialStackRequest = new AsyncLocalStorage<Uint8Array | null>();
export function serialStackRequestBytes(region: string, action: string, input: Readonly<Record<string, unknown>>) {
  const present = (value: unknown): unknown => {
    if (Array.isArray(value)) return value.map(present);
    if (value === null || typeof value !== "object") return value;
    return Object.fromEntries(
      Object.entries(value).flatMap(([key, value]) => (value === undefined ? [] : [[key, present(value)]])),
    );
  };
  return Buffer.from(canon({ region, action, input: present(input) }));
}
