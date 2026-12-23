import { closeSync, openSync, readFileSync, writeSync } from "node:fs";
import { InvokeCommand } from "@aws-sdk/client-lambda";
import { GetObjectCommand } from "@aws-sdk/client-s3";
import { GetCallerIdentityCommand } from "@aws-sdk/client-sts";
import { ClientFactory } from "../aws/clients.js";
import { httpsTransport, type Transport } from "../awslite/http.js";
import { type DynamoDbClient, dynamoDbClient } from "../awslite/svc/dynamodb.js";
import { createRequestHandler } from "../net/http.js";
import type { ObsLog } from "../obs/log.js";
import { PROOF_LOG_BASE } from "../proof/attestor-fn.js";
import { dynamoRunTable } from "../proof/live/run-table.js";
import {
  type ClientPorts,
  type LocalFiles,
  type ModuleFunction,
  ProofClientError,
  type PublishLog,
} from "../proof/live/runner-client.js";
import { recordsBucket, STATE_TABLE } from "../proof/module/names.js";
import { resolveHomeRegion, ulid } from "../run/lifecycle.js";
import { awsCredentials } from "./authority.js";

// The keeper's terminal's reach for a Proof run: the install's own Proof module in the hub and nothing else. The run
// state table, the module's three functions (runner, Proof-Stop, attestor), a read of the proof records bucket and the
// Proof log's publish and withdraw endpoints, all as the caller's own session (the SDK's default chain). Nothing here
// reads or changes a scope account: the runner, Proof-Stop and the attestor do that, each inside its own boundary.

/** The hub calls the terminal makes, as plain functions so a test hands in stubs and nothing reaches AWS. */
export interface HubAws {
  readonly account: string;
  readonly region: string;
  /** The caller's ARN as STS names it: who the stop and teardown record as asking. */
  readonly caller: string;
  readonly dynamo: DynamoDbClient;
  /** lambda:Invoke, request and response; `error` is Lambda's X-Amz-Function-Error, if any. */
  invoke(fn: ModuleFunction, payload: string): Promise<{ readonly error: string | null; readonly body: Uint8Array }>;
  /** s3:GetObject; null when there is no such key. */
  getObject(bucket: string, key: string): Promise<Uint8Array | null>;
}

const MAX_LOG_RECEIPT = 64 * 1024;
const MAX_ANSWER = 6 * 1024 * 1024;
const WHO_CHAR = /[^A-Za-z0-9 ._@:+=,/()-]/g;

/** Who asked, from the caller's ARN: its role and session (or user) name, in the runner client's printable words. */
export function terminalWho(caller: string): string {
  const m = /^arn:aws[a-z-]*:(?:sts|iam)::\d{12}:(?:assumed-role|role|user)\/(.+)$/.exec(caller);
  const name = (m?.[1] ?? "").replace(WHO_CHAR, "-");
  const who = name === "" ? "approver terminal" : `approver terminal (${name})`;
  return who.length <= 80 ? who : `${who.slice(0, 79)})`;
}

/** Files on the keeper's machine: a missing file reads as null, and a new file is never written over another (`wx`). */
export const diskFiles: LocalFiles = {
  read(path) {
    try {
      return readFileSync(path);
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") return null;
      throw e;
    }
  },
  writeNew(path, bytes) {
    const fd = openSync(path, "wx", 0o600);
    try {
      writeSync(fd, bytes);
    } finally {
      closeSync(fd);
    }
  },
};

/** The Proof log's publish and withdraw endpoints over HTTPS: one POST each, bounded, no redirects. */
export function proofLog(transport: Transport = httpsTransport(), base = PROOF_LOG_BASE): PublishLog {
  const u = new URL(base);
  if (u.protocol !== "https:") throw new ProofClientError("the Proof log is reached over HTTPS only");
  return {
    async post(path, body) {
      const r = await transport({
        method: "POST",
        host: u.host,
        path: `${u.pathname.replace(/\/$/, "")}${path}`,
        queryString: "",
        headers: { "content-type": "application/json", "content-length": String(Buffer.byteLength(body)) },
        body: Buffer.from(body, "utf8"),
        maxResponseBytes: MAX_LOG_RECEIPT,
        deadlineMs: 20_000,
      });
      return { status: r.status, body: r.body.toString("utf8") };
    },
  };
}

export interface HubPortOptions {
  readonly log?: PublishLog;
  readonly local?: LocalFiles;
  readonly now?: () => number;
  readonly sleep?: (ms: number) => Promise<void>;
}

/** The runner client's ports over the hub's calls: the module's table, functions, records bucket and the Proof log. */
export function hubClientPorts(aws: HubAws, o: HubPortOptions = {}): ClientPorts {
  return {
    table: dynamoRunTable(aws.dynamo, STATE_TABLE),
    invoke: {
      async invoke(fn, payload) {
        const r = await aws.invoke(fn, JSON.stringify(payload));
        if (r.error !== null) throw new ProofClientError(`${fn} failed (${r.error.slice(0, 64)})`);
        if (r.body.length > MAX_ANSWER) throw new ProofClientError(`${fn}'s answer is too large`);
        try {
          return JSON.parse(Buffer.from(r.body).toString("utf8")) as unknown;
        } catch {
          throw new ProofClientError(`${fn}'s answer is not JSON`);
        }
      },
    },
    records: {
      bucket: recordsBucket(aws.account, aws.region),
      get: (key) => aws.getObject(recordsBucket(aws.account, aws.region), key),
    },
    log: o.log ?? proofLog(),
    local: o.local ?? diskFiles,
    now: o.now ?? (() => Date.now()),
    sleep: o.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms))),
  };
}

const ACCOUNT = /^\d{12}$/;

/** The hub calls as the caller's own session, in the install's home Region. */
export async function openHubAws(env: NodeJS.ProcessEnv, log: ObsLog): Promise<HubAws> {
  const region = resolveHomeRegion(env);
  const clients = new ClientFactory({ runId: ulid(Date.now()), env, requestHandler: createRequestHandler(env), log });
  const who = await clients.client("sts", { region }).send(new GetCallerIdentityCommand({}));
  const account = who.Account ?? "";
  if (!ACCOUNT.test(account) || who.Arn === undefined) throw new ProofClientError("STS did not name this session");
  const creds = await awsCredentials(env, log);
  const lambda = clients.client("lambda", { region });
  const s3 = clients.client("s3", { region });
  return {
    account,
    region,
    caller: who.Arn,
    dynamo: dynamoDbClient({ region, credentials: () => creds }),
    async invoke(fn, payload) {
      const r = await lambda.send(
        new InvokeCommand({ FunctionName: fn, InvocationType: "RequestResponse", Payload: Buffer.from(payload) }),
      );
      return { error: r.FunctionError ?? null, body: r.Payload ?? new Uint8Array() };
    },
    async getObject(bucket, key) {
      try {
        const r = await s3.send(new GetObjectCommand({ Bucket: bucket, Key: key }));
        if (r.Body === undefined) return null;
        return await r.Body.transformToByteArray();
      } catch (e) {
        const name = (e as { name?: unknown }).name;
        if (name === "NoSuchKey" || name === "NotFound") return null;
        throw e;
      }
    },
  };
}
