import { restJsonClient, restPath } from "../awslite/restjson.js";
import { doc, int, opt, req, str, struct } from "../awslite/shape.js";
import type { Credentials } from "../awslite/sigv4.js";
import { clientOptions } from "../awslite/svc/service.js";

/** The notary's fixed name and alias. */
export const NOTARY_FUNCTION = "wardensec-authority-notary";
export const NOTARY_ALIAS = "live";
/** The notary folds before it answers: a minute is generous, two is awslite's ceiling. */
export const NOTARY_DEADLINE_MS = 60_000;

export type NotarySubmitPayload = {
  readonly op: "submit";
  readonly record: string;
  readonly door?: string;
  readonly confirmed?: string;
};

export type NotaryReadPublicationPayload = {
  readonly op: "read_publication";
  readonly ref: { readonly seq: number; readonly body_sha256: string };
};

/** The notary's raw answer to `{op: "submit", record}` or `{op: "read_publication", ref}`, read back as data. */
export type NotaryInvoke = (payload: NotarySubmitPayload | NotaryReadPublicationPayload) => Promise<unknown>;

const ANSWER = struct({
  status: req(int()),
  outcome: req(str({ pattern: /^(landed|refused)$/ })),
  seq: opt(int()),
  record_hash: opt(str({ pattern: /^[0-9a-f]{64}$/ })),
  reason: opt(str({ pattern: /^[a-z_]{1,48}$/ })),
  evidence: opt(doc()),
});

/** The notary through its live alias, signed with the caller's current AWS credentials. */
export function invokeNotary(region: string, creds: Credentials): (payload: NotarySubmitPayload) => Promise<unknown> {
  const client = restJsonClient(
    clientOptions("lambda", { region, credentials: () => creds, deadlineMs: NOTARY_DEADLINE_MS }),
  );
  const path = restPath("/2015-03-31/functions/{FunctionName}/invocations", { FunctionName: NOTARY_FUNCTION });
  return async (payload) => {
    const r = await client.call(
      "Invoke",
      {
        method: "POST",
        path,
        query: [["Qualifier", payload.confirmed === undefined ? NOTARY_ALIAS : "found"]],
        body:
          payload.door === undefined
            ? { op: payload.op, record: payload.record }
            : {
                op: payload.op,
                record: payload.record,
                door: payload.door,
                ...(payload.confirmed === undefined ? {} : { confirmed: payload.confirmed }),
              },
      },
      ANSWER,
    );
    // An unhandled error in the function answers 200 with this header: whatever it carries is not an answer.
    if (r.headers["x-amz-function-error"] !== undefined) throw new Error("function error");
    return r.value;
  };
}
