import { type Transport, TransportError } from "../awslite/http.js";
import { parseJsonBody } from "../awslite/json.js";
import { exchange } from "../awslite/protocol.js";
import { restPath } from "../awslite/restjson.js";
import type { Credentials } from "../awslite/sigv4.js";
import { clientOptions } from "../awslite/svc/service.js";
import { NOTARY_ALIAS, NOTARY_DEADLINE_MS, NOTARY_FUNCTION } from "./invoke.js";
import type { PublicationReference } from "./publication-state.js";

export class PublicationCheckTimeout extends Error {
  constructor(message = "The Notary record check timed out. Try again when the install can finish the check.") {
    super(message);
  }
}

export function invokeNotaryPublication(region: string, credentials: Credentials, transport?: Transport) {
  const options = clientOptions("lambda", {
    region,
    credentials: () => credentials,
    deadlineMs: NOTARY_DEADLINE_MS,
    transport,
  });
  const path = restPath("/2015-03-31/functions/{FunctionName}/invocations", { FunctionName: NOTARY_FUNCTION });
  return async (ref: PublicationReference): Promise<unknown> => {
    const result = await exchange(
      options,
      {
        method: "POST",
        path,
        query: [["Qualifier", NOTARY_ALIAS]],
        headers: { "content-type": "application/json" },
        body: Buffer.from(
          JSON.stringify({ op: "read_publication", ref: { seq: ref.seq, body_sha256: ref.body_sha256 } }),
        ),
      },
      { maxResponseBytes: 135_168 },
    );
    if (result.status !== 200) throw new Error("The Notary invocation failed.");
    // Keep absent fields absent and preserve unexpected fields so the command can reject them.
    const value = parseJsonBody(result.body);
    if (result.headers["x-amz-function-error"] !== undefined) {
      const error =
        value !== null && typeof value === "object" && !Array.isArray(value)
          ? (value as Record<string, unknown>)
          : null;
      if (
        error?.errorType === "Sandbox.Timedout" ||
        error?.errorType === "TimeoutError" ||
        (typeof error?.errorMessage === "string" && /Task timed out after/.test(error.errorMessage))
      )
        throw new PublicationCheckTimeout();
      throw new Error("The Notary function could not finish the record check.");
    }
    return value;
  };
}

export async function observeNotaryCall(work: () => Promise<unknown>): Promise<unknown> {
  const until = performance.now() + NOTARY_DEADLINE_MS;
  let expired = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const limit = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      expired = true;
      reject(new PublicationCheckTimeout());
    }, NOTARY_DEADLINE_MS);
  });
  const read = async () => {
    const reply = await work();
    if (expired || performance.now() >= until) throw new PublicationCheckTimeout();
    return reply;
  };
  try {
    return await Promise.race([read(), limit]);
  } catch (error) {
    if (error instanceof TransportError && error.failure === "deadline") throw new PublicationCheckTimeout();
    throw error;
  } finally {
    clearTimeout(timer);
  }
}

export async function observeNotaryPublication(
  ref: PublicationReference,
  region: string,
  credentials: () => Promise<Credentials>,
  makeClient: (
    region: string,
    identity: Credentials,
  ) => (ref: PublicationReference) => Promise<unknown> = invokeNotaryPublication,
): Promise<unknown> {
  const until = performance.now() + NOTARY_DEADLINE_MS;
  let expired = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const limit = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      expired = true;
      reject(new PublicationCheckTimeout());
    }, NOTARY_DEADLINE_MS);
  });
  const requireTime = () => {
    if (expired || performance.now() >= until) throw new PublicationCheckTimeout();
  };
  const read = async () => {
    const identity = await credentials();
    requireTime();
    const invoke = makeClient(region, identity);
    requireTime();
    const reply = await invoke(ref);
    requireTime();
    return reply;
  };
  try {
    return await Promise.race([read(), limit]);
  } catch (error) {
    if (error instanceof TransportError && error.failure === "deadline") throw new PublicationCheckTimeout();
    throw error;
  } finally {
    clearTimeout(timer);
  }
}
