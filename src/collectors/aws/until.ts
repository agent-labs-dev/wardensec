import { PutObjectCommand } from "@aws-sdk/client-s3";
import { AbortedError } from "../../model/aborted.js";

interface Sender {
  send(command: never, options?: never): Promise<unknown>;
}

/**
 * The client for as long as `signal` stands. Past it no call leaves, and a read still out ends with its retries. A put
 * already sent runs to its end: cut off, it could still land, and its writer would never learn the version it left.
 */
export function clientUntil<C extends Sender>(client: C, signal: AbortSignal): C {
  const send = (command: object, options?: { abortSignal?: AbortSignal }): Promise<unknown> => {
    if (signal.aborted) return Promise.reject(new AbortedError());
    if (command instanceof PutObjectCommand) return client.send(command as never, options as never);
    const abortSignal = options?.abortSignal === undefined ? signal : AbortSignal.any([signal, options.abortSignal]);
    return client.send(command as never, { ...options, abortSignal } as never);
  };
  return { send } as unknown as C;
}
