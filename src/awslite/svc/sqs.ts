import { createHash } from "node:crypto";
import { AwsError, DEFAULT_DEADLINE_MS } from "../http.js";
import { jsonClient } from "../json.js";
import { type Page, ProtocolInputError } from "../protocol.js";
import { bool, list, map, opt, req, str, struct } from "../shape.js";
import {
  checkPattern,
  checkText,
  checkToken,
  checkWhole,
  clientOptions,
  malformedAnswer,
  type ServiceOptions,
  utf8Bytes,
} from "./service.js";

// SQS (JSON 1.0): the forward path's queues (3.8 step 13: redrive from ForwardDlq, then delete) and Defend's trail
// queue. A message body is checked against the MD5 SQS computed for it, as the SDK checks it, so a body cut or changed
// on the way is refused, never handed on.

const TARGET = "AmazonSQS";

const QUEUE_PATH = /^(\d{12})\/([A-Za-z0-9_-]{1,80}(\.fifo)?)$/;
const QUEUE_NAME = /^[A-Za-z0-9_-]{1,80}(\.fifo)?$/;
const ACCOUNT_ID = /^\d{12}$/;
const RECEIPT_HANDLE = /^[\x21-\x7e]{1,1024}$/;
const MESSAGE_ID = /^[\x21-\x7e]{1,128}$/;
const MD5_HEX = /^[0-9a-f]{32}$/;
// A batch entry's id: SQS's own rule, unique in the batch.
const ENTRY_ID = /^[A-Za-z0-9_-]{1,80}$/;
const ERROR_CODE = /^[A-Za-z0-9_.]{1,128}$/;
const MAX_BATCH = 10;
const MAX_POLICY_BYTES = 20_480;
// SQS's characters for a body: tab, new line, carriage return, and every character from space up but the surrogates
// and U+FFFE, U+FFFF.
const BODY_CHARACTERS = /^[\t\n\r\x20-\u{d7ff}\u{e000}-\u{fffd}\u{10000}-\u{10ffff}]*$/u;
// A message is up to 1 MiB.
const MAX_BODY_BYTES = 1_048_576;
// Ten messages of up to 1 MiB each, which JSON escaping can grow.
const RECEIVE_BYTES = 24 * 1024 * 1024;

export type SystemAttributeName =
  | "All"
  | "SenderId"
  | "SentTimestamp"
  | "ApproximateReceiveCount"
  | "ApproximateFirstReceiveTimestamp"
  | "AWSTraceHeader"
  | "SequenceNumber"
  | "MessageDeduplicationId"
  | "MessageGroupId"
  | "DeadLetterQueueSourceArn";
const SYSTEM_ATTRIBUTES: ReadonlySet<string> = new Set<SystemAttributeName>([
  "All",
  "SenderId",
  "SentTimestamp",
  "ApproximateReceiveCount",
  "ApproximateFirstReceiveTimestamp",
  "AWSTraceHeader",
  "SequenceNumber",
  "MessageDeduplicationId",
  "MessageGroupId",
  "DeadLetterQueueSourceArn",
]);

export interface ReceiveOptions {
  // 1 to 10; SQS's default of 1 when left out.
  readonly maxNumberOfMessages?: number | undefined;
  // 0 to 20 seconds. A long poll needs a client deadline longer than the wait.
  readonly waitTimeSeconds?: number | undefined;
  readonly visibilityTimeout?: number | undefined;
  readonly systemAttributes?: readonly SystemAttributeName[] | undefined;
}

export interface QueueMessage {
  readonly messageId: string;
  readonly receiptHandle: string;
  readonly body: string;
  readonly md5OfBody: string;
  readonly attributes: Readonly<Record<string, string>>;
}

export interface DeleteEntry {
  readonly id: string;
  readonly receiptHandle: string;
}

// Which entries SQS deleted and which it did not, by the caller's ids. Every entry sent is in exactly one list.
export interface DeleteBatchResult {
  readonly deleted: readonly string[];
  readonly failed: readonly { readonly id: string; readonly code: string }[];
}

export interface SqsClient {
  receiveMessage(queueUrl: string, opts?: ReceiveOptions): Promise<readonly QueueMessage[]>;
  deleteMessage(queueUrl: string, receiptHandle: string): Promise<void>;
  deleteMessageBatch(queueUrl: string, entries: readonly DeleteEntry[]): Promise<DeleteBatchResult>;
  sendMessage(
    queueUrl: string,
    body: string,
    opts?: { readonly delaySeconds?: number },
  ): Promise<{ messageId: string }>;
  changeMessageVisibility(queueUrl: string, receiptHandle: string, visibilityTimeout: number): Promise<void>;
  /** The URL of a queue by name in `ownerAccount`, or null when there is none (the install's name check). */
  getQueueUrl(queueName: string, ownerAccount: string): Promise<string | null>;
  /** One page of the queue URLs in this client's region (the resource-policy collector's listing). */
  listQueues(token: string | null): Promise<Page<string>>;
  /** The queue's access policy text, or null when it has none. Nothing else of the queue's attributes is read. */
  getQueuePolicy(queueUrl: string): Promise<string | null>;
}

function md5(body: string): string {
  return createHash("md5").update(body, "utf8").digest("hex");
}

function checkBody(body: string): string {
  if (typeof body !== "string" || body.length === 0) throw new ProtocolInputError("message body is empty");
  if (!BODY_CHARACTERS.test(body)) throw new ProtocolInputError("message body holds a character SQS refuses");
  if (Buffer.byteLength(body, "utf8") > MAX_BODY_BYTES) throw new ProtocolInputError("message body is over 1 MiB");
  return body;
}

export function sqsClient(opts: ServiceOptions): SqsClient {
  const client = jsonClient({ ...clientOptions("sqs", opts), version: "1.0", targetPrefix: TARGET });
  const queueHost = `https://sqs.${opts.region}.${opts.dnsSuffix ?? "amazonaws.com"}/`;
  const deadlineMs = opts.deadlineMs ?? DEFAULT_DEADLINE_MS;

  function queue(url: string): string {
    checkText(url, "queue URL", { max: 1024 });
    if (!url.startsWith(queueHost) || !QUEUE_PATH.test(url.slice(queueHost.length))) {
      throw new ProtocolInputError("queue URL is not a queue in this client's region");
    }
    return url;
  }

  function handle(v: string): string {
    return checkPattern(v, RECEIPT_HANDLE, "receipt handle");
  }

  function checksumMismatch(operation: string, status: number, requestId: string | null): AwsError {
    return new AwsError("sqs", operation, "malformed", status, "ChecksumMismatch", requestId);
  }

  return {
    async receiveMessage(queueUrl, o = {}) {
      const wait = o.waitTimeSeconds === undefined ? undefined : checkWhole(o.waitTimeSeconds, 0, 20, "wait time");
      // SQS holds a long poll open for the whole wait; a deadline shorter than that would read a quiet queue as a
      // broken transport.
      if (wait !== undefined && wait * 1000 + 2000 > deadlineMs) {
        throw new ProtocolInputError("the client's deadline is shorter than the wait");
      }
      const attributes = o.systemAttributes ?? [];
      for (const a of attributes) {
        if (!SYSTEM_ATTRIBUTES.has(a)) throw new ProtocolInputError("system attribute is not one SQS has");
      }
      const r = await client.call(
        "ReceiveMessage",
        {
          QueueUrl: queue(queueUrl),
          MessageSystemAttributeNames: o.systemAttributes === undefined ? undefined : [...attributes],
          MaxNumberOfMessages:
            o.maxNumberOfMessages === undefined ? undefined : checkWhole(o.maxNumberOfMessages, 1, 10, "message count"),
          VisibilityTimeout:
            o.visibilityTimeout === undefined ? undefined : checkWhole(o.visibilityTimeout, 0, 43_200, "visibility"),
          WaitTimeSeconds: wait,
        },
        struct({
          Messages: opt(
            list(
              struct({
                MessageId: req(str({ pattern: MESSAGE_ID })),
                ReceiptHandle: req(str({ pattern: RECEIPT_HANDLE })),
                MD5OfBody: req(str({ pattern: MD5_HEX })),
                Body: req(str({ maxLength: MAX_BODY_BYTES })),
                Attributes: opt(map(str({ maxLength: 2048 }), { maxEntries: 16 })),
              }),
              { maxItems: 10 },
            ),
          ),
        }),
        { maxResponseBytes: RECEIVE_BYTES },
      );
      const messages = r.value.Messages ?? [];
      for (const m of messages) {
        if (md5(m.Body) !== m.MD5OfBody) throw checksumMismatch("ReceiveMessage", r.status, r.requestId);
      }
      return messages.map((m) => ({
        messageId: m.MessageId,
        receiptHandle: m.ReceiptHandle,
        body: m.Body,
        md5OfBody: m.MD5OfBody,
        attributes: m.Attributes ?? Object.freeze(Object.create(null) as Record<string, string>),
      }));
    },

    async deleteMessage(queueUrl, receiptHandle) {
      await client.call(
        "DeleteMessage",
        { QueueUrl: queue(queueUrl), ReceiptHandle: handle(receiptHandle) },
        struct({}),
      );
    },

    async deleteMessageBatch(queueUrl, entries) {
      if (!Array.isArray(entries) || entries.length === 0 || entries.length > MAX_BATCH) {
        throw new ProtocolInputError("a delete batch holds 1 to 10 entries");
      }
      const ids = new Set<string>();
      const wire = entries.map((e) => {
        const id = checkPattern(e.id, ENTRY_ID, "batch entry id");
        if (ids.has(id)) throw new ProtocolInputError("a batch entry id is used twice");
        ids.add(id);
        return { Id: id, ReceiptHandle: handle(e.receiptHandle) };
      });
      const r = await client.call(
        "DeleteMessageBatch",
        { QueueUrl: queue(queueUrl), Entries: wire },
        struct({
          Successful: opt(list(struct({ Id: req(str({ pattern: ENTRY_ID })) }), { maxItems: MAX_BATCH })),
          Failed: opt(
            list(
              struct({
                Id: req(str({ pattern: ENTRY_ID })),
                SenderFault: opt(bool()),
                Code: req(str({ pattern: ERROR_CODE })),
                Message: opt(str({ maxLength: 2048 })),
              }),
              { maxItems: MAX_BATCH },
            ),
          ),
        }),
      );
      // The answer must account for each entry sent exactly once; anything else is not an answer to act on, since a
      // message counted deleted that was not would be read again, and one counted kept that was gone is a lie.
      const deleted = (r.value.Successful ?? []).map((e) => e.Id);
      const failed = (r.value.Failed ?? []).map((e) => ({ id: e.Id, code: e.Code }));
      const answered = [...deleted, ...failed.map((f) => f.id)];
      if (answered.length !== ids.size || new Set(answered).size !== ids.size || answered.some((id) => !ids.has(id))) {
        throw new AwsError("sqs", "DeleteMessageBatch", "malformed", r.status, "BatchAnswerMismatch", r.requestId);
      }
      return { deleted, failed };
    },

    async sendMessage(queueUrl, body, o = {}) {
      const r = await client.call(
        "SendMessage",
        {
          QueueUrl: queue(queueUrl),
          MessageBody: checkBody(body),
          DelaySeconds: o.delaySeconds === undefined ? undefined : checkWhole(o.delaySeconds, 0, 900, "delay"),
        },
        struct({ MessageId: req(str({ pattern: MESSAGE_ID })), MD5OfMessageBody: req(str({ pattern: MD5_HEX })) }),
      );
      // SQS says which bytes it stored; they must be the ones sent.
      if (r.value.MD5OfMessageBody !== md5(body)) throw checksumMismatch("SendMessage", r.status, r.requestId);
      return { messageId: r.value.MessageId };
    },

    async getQueueUrl(queueName, ownerAccount) {
      checkPattern(queueName, QUEUE_NAME, "queue name");
      checkPattern(ownerAccount, ACCOUNT_ID, "account id");
      try {
        const r = await client.call(
          "GetQueueUrl",
          { QueueName: queueName, QueueOwnerAWSAccountId: ownerAccount },
          struct({ QueueUrl: req(str({ maxLength: 1024 })) }),
        );
        const url = queue(r.value.QueueUrl);
        // The answer must be the queue asked about, in the account asked about.
        if (url.slice(queueHost.length) !== `${ownerAccount}/${queueName}`) {
          throw new AwsError("sqs", "GetQueueUrl", "malformed", r.status, "QueueUrlMismatch", r.requestId);
        }
        return url;
      } catch (e) {
        if (e instanceof AwsError && /^(QueueDoesNotExist|AWS\.SimpleQueueService\.NonExistentQueue)$/.test(e.code)) {
          return null;
        }
        throw e;
      }
    },

    async listQueues(token) {
      const r = await client.call(
        "ListQueues",
        { MaxResults: 1000, NextToken: checkToken(token, 4096) },
        struct({
          QueueUrls: opt(list(str({ maxLength: 1024 }), { maxItems: 1000 })),
          NextToken: opt(str({ maxLength: 4096 })),
        }),
        { maxResponseBytes: 4 * 1024 * 1024 },
      );
      // Every URL must be a queue of this client's region, as every other call here requires.
      return { items: (r.value.QueueUrls ?? []).map(queue), next: r.value.NextToken };
    },

    async getQueuePolicy(queueUrl) {
      const r = await client.call(
        "GetQueueAttributes",
        { QueueUrl: queue(queueUrl), AttributeNames: ["Policy"] },
        struct({ Attributes: opt(map(str({ maxLength: MAX_POLICY_BYTES }), { maxEntries: 16 })) }),
        { maxResponseBytes: 256 * 1024 },
      );
      const policy = r.value.Attributes?.Policy;
      if (policy !== undefined && utf8Bytes(policy) > MAX_POLICY_BYTES)
        throw malformedAnswer("sqs", "GetQueueAttributes", r);
      return policy === undefined || policy === "" ? null : policy;
    },

    async changeMessageVisibility(queueUrl, receiptHandle, visibilityTimeout) {
      await client.call(
        "ChangeMessageVisibility",
        {
          QueueUrl: queue(queueUrl),
          ReceiptHandle: handle(receiptHandle),
          VisibilityTimeout: checkWhole(visibilityTimeout, 0, 43_200, "visibility"),
        },
        struct({}),
      );
    },
  };
}
