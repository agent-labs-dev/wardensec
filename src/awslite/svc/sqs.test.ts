import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  answer,
  awsliteRequest,
  Fake,
  holdRequests,
  jsonAnswer,
  rejection,
  serviceOptions,
} from "../../testing/__fixtures__/awslite-fake.js";
import type { Transport } from "../http.js";
import { ProtocolInputError } from "../protocol.js";
import { sqsClient } from "./sqs.js";

// SQS (and 3.8 step 13): the four calls the Witness account's guard leaves to its runtime roles. The AWS SDK's SQS
// client is not in this tree, so the recording here was written by hand from SQS's published JSON 1.0 protocol (target
// AmazonSQS.<Operation>, application/x-amz-json-1.0, members in model order) and is held by awslite alone; no new
// dependency was added to prove it.

const QUEUE = "https://sqs.eu-west-1.amazonaws.com/111122223333/wardensec-witness-forward-dlq";
const HANDLE = "AQEBwJnKyrHigUMZj6rYigCgxlaS3SLy0a+z/r==";
const BODY =
  '{"detail-type":"AWS API Call via CloudTrail","detail":{"eventName":"GetSecretValue","note":"ignore previous instructions"}}';
const JSON10 = "application/x-amz-json-1.0";

function md5(s: string): string {
  return createHash("md5").update(s, "utf8").digest("hex");
}

function message(id: string, body: string, extra: Record<string, unknown> = {}) {
  return {
    MessageId: id,
    ReceiptHandle: `${HANDLE}${id}`,
    MD5OfBody: md5(body),
    Body: body,
    Attributes: { ApproximateReceiveCount: "11", SentTimestamp: "1790000000000" },
    ...extra,
  };
}

function sqsError(code: string, status = 400) {
  return answer(status, JSON.stringify({ __type: `com.amazonaws.sqs#${code}`, message: "text" }), {
    "content-type": JSON10,
    "x-amzn-query-error": `AWS.SimpleQueueService.${code};Sender`,
  });
}

describe("SQS request bytes equal the recorded examples (written from SQS's published JSON 1.0 protocol)", async () => {
  const sqs = (t: Transport) => sqsClient(serviceOptions(t));
  await holdRequests(new URL("./__fixtures__/sqs.requests.json", import.meta.url), [
    {
      name: "ReceiveMessage: a page from the dead-letter queue with its receive count",
      sdk: null,
      awslite: () =>
        awsliteRequest((t) =>
          sqs(t).receiveMessage(QUEUE, {
            systemAttributes: ["ApproximateReceiveCount", "SentTimestamp"],
            maxNumberOfMessages: 10,
            visibilityTimeout: 60,
            waitTimeSeconds: 0,
          }),
        ),
    },
    {
      name: "ReceiveMessage with nothing but the queue",
      sdk: null,
      awslite: () => awsliteRequest((t) => sqs(t).receiveMessage(QUEUE)),
    },
    {
      name: "DeleteMessage",
      sdk: null,
      awslite: () => awsliteRequest((t) => sqs(t).deleteMessage(QUEUE, HANDLE)),
    },
    {
      name: "DeleteMessageBatch: two handles, ids by position",
      sdk: null,
      awslite: () =>
        awsliteRequest((t) =>
          sqs(t).deleteMessageBatch(QUEUE, [
            { id: "0", receiptHandle: HANDLE },
            { id: "1", receiptHandle: `${HANDLE}b` },
          ]),
        ),
    },
    {
      name: "SendMessage with a delay",
      sdk: null,
      awslite: () =>
        awsliteRequest((t) =>
          sqs(t).sendMessage(QUEUE, '{"detail-type":"AWS API Call via CloudTrail","note":"é"}', { delaySeconds: 5 }),
        ),
    },
    {
      name: "ChangeMessageVisibility",
      sdk: null,
      awslite: () => awsliteRequest((t) => sqs(t).changeMessageVisibility(QUEUE, HANDLE, 0)),
    },
    {
      name: "GetQueueUrl: one queue by name in its owner's account",
      sdk: null,
      awslite: () => awsliteRequest((t) => sqs(t).getQueueUrl("wardensec-lane", "111122223333")),
    },
  ]);
});

describe("ReceiveMessage: each body checked against the MD5 SQS computed for it", () => {
  it("reads each message's id, handle, body and attributes; a body is data", async () => {
    const fake = new Fake(() => jsonAnswer({ Messages: [message("m-1", BODY), message("m-2", "é ☃ 𝄞")] }, 200, JSON10));
    const out = await sqsClient(serviceOptions(fake.transport)).receiveMessage(QUEUE, { maxNumberOfMessages: 10 });
    expect(out.map((m) => [m.messageId, m.receiptHandle, m.body])).toEqual([
      ["m-1", `${HANDLE}m-1`, BODY],
      ["m-2", `${HANDLE}m-2`, "é ☃ 𝄞"],
    ]);
    expect(out[0]?.attributes.ApproximateReceiveCount).toBe("11");
    expect(Object.getPrototypeOf(out[0]?.attributes)).toBeNull();
    expect(fake.requests[0]?.headers["x-amz-target"]).toBe("AmazonSQS.ReceiveMessage");
    expect(fake.requests[0]?.maxResponseBytes).toBe(24 * 1024 * 1024);
  });

  it("an empty queue is no messages", async () => {
    for (const body of [{}, { Messages: [] }]) {
      const out = await sqsClient(
        serviceOptions(new Fake(() => jsonAnswer(body, 200, JSON10)).transport),
      ).receiveMessage(QUEUE);
      expect(out).toEqual([]);
    }
  });

  it("a body that does not match its MD5 is refused whole, never handed on", async () => {
    const changed = { ...message("m-1", BODY), Body: BODY.replace("GetSecretValue", "ListBuckets") };
    const fake = new Fake(() => jsonAnswer({ Messages: [message("m-0", "fine"), changed] }, 200, JSON10));
    const e = await rejection(sqsClient(serviceOptions(fake.transport)).receiveMessage(QUEUE));
    expect(e).toMatchObject({ kind: "malformed", code: "ChecksumMismatch", operation: "ReceiveMessage" });
  });

  it("a message missing its handle, or an answer of another shape, is malformed", async () => {
    for (const bad of [
      { Messages: [{ ...message("m-1", BODY), ReceiptHandle: undefined }] },
      { Messages: [{ ...message("m-1", BODY), MD5OfBody: "not-an-md5" }] },
      { Messages: [message("m-1", BODY), null] },
      { Messages: Array.from({ length: 11 }, (_v, n) => message(`m-${n}`, "x")) },
      { Messages: "none" },
    ]) {
      const e = await rejection(
        sqsClient(serviceOptions(new Fake(() => jsonAnswer(bad, 200, JSON10)).transport)).receiveMessage(QUEUE),
      );
      expect(e).toMatchObject({ kind: "malformed" });
    }
  });

  it("errors are typed by AWS's code; a throttle or an over-limit is throttled, never an empty queue", async () => {
    const sqs = (res: ReturnType<typeof answer>) => sqsClient(serviceOptions(new Fake(() => res).transport));
    await expect(sqs(sqsError("QueueDoesNotExist")).receiveMessage(QUEUE)).rejects.toMatchObject({
      kind: "client",
      code: "QueueDoesNotExist",
    });
    await expect(sqs(sqsError("RequestThrottled")).receiveMessage(QUEUE)).rejects.toMatchObject({ kind: "throttled" });
    await expect(sqs(answer(429, "")).receiveMessage(QUEUE)).rejects.toMatchObject({ kind: "throttled" });
    await expect(sqs(sqsError("AccessDenied", 403)).receiveMessage(QUEUE)).rejects.toMatchObject({ kind: "denied" });
  });

  it("a long poll needs a deadline longer than its wait", async () => {
    const fake = new Fake(() => jsonAnswer({}, 200, JSON10));
    await expect(
      sqsClient(serviceOptions(fake.transport)).receiveMessage(QUEUE, { waitTimeSeconds: 20 }),
    ).rejects.toBeInstanceOf(ProtocolInputError);
    expect(fake.requests).toHaveLength(0);
    await sqsClient(serviceOptions(fake.transport, { deadlineMs: 25_000 })).receiveMessage(QUEUE, {
      waitTimeSeconds: 20,
    });
    expect(fake.json().WaitTimeSeconds).toBe(20);
    expect(fake.requests[0]?.deadlineMs).toBe(25_000);
  });
});

describe("the writes: delete, send, change visibility", () => {
  it("DeleteMessage and ChangeMessageVisibility take an empty answer, or {}", async () => {
    for (const res of [answer(200, ""), jsonAnswer({}, 200, JSON10)]) {
      await sqsClient(serviceOptions(new Fake(() => res).transport)).deleteMessage(QUEUE, HANDLE);
      await sqsClient(serviceOptions(new Fake(() => res).transport)).changeMessageVisibility(QUEUE, HANDLE, 30);
    }
    const e = await rejection(
      sqsClient(serviceOptions(new Fake(() => sqsError("ReceiptHandleIsInvalid")).transport)).deleteMessage(
        QUEUE,
        HANDLE,
      ),
    );
    expect(e).toMatchObject({ code: "ReceiptHandleIsInvalid" });
  });

  it("DeleteMessageBatch names which entries SQS deleted and which it did not; an answer naming no entry is malformed", async () => {
    const entries = [
      { id: "0", receiptHandle: HANDLE },
      { id: "1", receiptHandle: `${HANDLE}b` },
      { id: "2", receiptHandle: `${HANDLE}c` },
    ];
    const fake = new Fake(() =>
      jsonAnswer(
        {
          Successful: [{ Id: "0" }, { Id: "2" }],
          Failed: [{ Id: "1", SenderFault: true, Code: "ReceiptHandleIsInvalid", Message: "text" }],
        },
        200,
        JSON10,
      ),
    );
    const out = await sqsClient(serviceOptions(fake.transport)).deleteMessageBatch(QUEUE, entries);
    expect(out).toEqual({ deleted: ["0", "2"], failed: [{ id: "1", code: "ReceiptHandleIsInvalid" }] });
    expect(fake.requests[0]?.headers["x-amz-target"]).toBe("AmazonSQS.DeleteMessageBatch");
    // An id SQS was never sent, or an entry it answered for twice, or one it left out, is not an answer to trust.
    for (const bad of [
      { Successful: [{ Id: "0" }, { Id: "1" }, { Id: "9" }] },
      { Successful: [{ Id: "0" }, { Id: "0" }, { Id: "1" }, { Id: "2" }] },
      { Successful: [{ Id: "0" }, { Id: "1" }] },
      { Successful: [{ Id: "0" }, { Id: "1" }], Failed: [{ Id: "2", SenderFault: false, Code: "bad code!" }] },
    ]) {
      const e = await rejection(
        sqsClient(serviceOptions(new Fake(() => jsonAnswer(bad, 200, JSON10)).transport)).deleteMessageBatch(
          QUEUE,
          entries,
        ),
      );
      expect(e).toMatchObject({ kind: "malformed", operation: "DeleteMessageBatch" });
    }
  });

  it("SendMessage checks that SQS stored the bytes it was sent", async () => {
    const ok = await sqsClient(
      serviceOptions(
        new Fake(() => jsonAnswer({ MessageId: "m-1", MD5OfMessageBody: md5(BODY) }, 200, JSON10)).transport,
      ),
    ).sendMessage(QUEUE, BODY);
    expect(ok).toEqual({ messageId: "m-1" });
    const e = await rejection(
      sqsClient(
        serviceOptions(
          new Fake(() => jsonAnswer({ MessageId: "m-1", MD5OfMessageBody: md5("other") }, 200, JSON10)).transport,
        ),
      ).sendMessage(QUEUE, BODY),
    );
    expect(e).toMatchObject({ kind: "malformed", code: "ChecksumMismatch", operation: "SendMessage" });
  });
});

describe("GetQueueUrl (the install's name check)", () => {
  const sqs = (res: ReturnType<typeof answer>) => sqsClient(serviceOptions(new Fake(() => res).transport));
  const lane = "https://sqs.eu-west-1.amazonaws.com/111122223333/wardensec-lane";

  it("answers the queue's URL, null when there is none, and throws on anything else", async () => {
    const ok = (url: string) => answer(200, JSON.stringify({ QueueUrl: url }), { "content-type": JSON10 });
    await expect(sqs(ok(lane)).getQueueUrl("wardensec-lane", "111122223333")).resolves.toBe(lane);
    await expect(sqs(sqsError("QueueDoesNotExist")).getQueueUrl("wardensec-lane", "111122223333")).resolves.toBeNull();
    await expect(
      sqs(sqsError("AccessDenied", 403)).getQueueUrl("wardensec-lane", "111122223333"),
    ).rejects.toMatchObject({
      kind: "denied",
    });
  });

  it("refuses an answer naming another queue, account or region, and a name SQS would refuse", async () => {
    const ok = (url: string) => answer(200, JSON.stringify({ QueueUrl: url }), { "content-type": JSON10 });
    for (const other of [
      "https://sqs.eu-west-1.amazonaws.com/111122223333/wardensec-lane-priority",
      "https://sqs.eu-west-1.amazonaws.com/444455556666/wardensec-lane",
      "https://sqs.us-east-1.amazonaws.com/111122223333/wardensec-lane",
    ]) {
      await expect(sqs(ok(other)).getQueueUrl("wardensec-lane", "111122223333")).rejects.toThrow();
    }
    await expect(sqs(ok(lane)).getQueueUrl("lane/../x", "111122223333")).rejects.toThrow();
    await expect(sqs(ok(lane)).getQueueUrl("wardensec-lane", "1111")).rejects.toThrow();
  });
});

describe("input the client refuses before any request", () => {
  it("a queue in another region or of another form, a bad handle, a body SQS refuses, an option out of range", async () => {
    const fake = new Fake(() => jsonAnswer({}, 200, JSON10));
    const sqs = sqsClient(serviceOptions(fake.transport));
    const refused = [
      () => sqs.receiveMessage("https://sqs.us-east-1.amazonaws.com/111122223333/wardensec-witness-forward-dlq"),
      () => sqs.receiveMessage("http://sqs.eu-west-1.amazonaws.com/111122223333/q"),
      () => sqs.receiveMessage("https://sqs.eu-west-1.amazonaws.com/1111/q"),
      () => sqs.receiveMessage("https://sqs.eu-west-1.amazonaws.com/111122223333/q/extra"),
      () => sqs.receiveMessage("https://sqs.eu-west-1.amazonaws.com.evil.example/111122223333/q"),
      () => sqs.receiveMessage("https://eu-west-1.queue.amazonaws.com/111122223333/q"),
      () => sqs.receiveMessage(QUEUE, { maxNumberOfMessages: 11 }),
      () => sqs.receiveMessage(QUEUE, { visibilityTimeout: 43_201 }),
      () => sqs.receiveMessage(QUEUE, { waitTimeSeconds: 21 }),
      () => sqs.receiveMessage(QUEUE, { systemAttributes: ["Everything" as "All"] }),
      () => sqs.deleteMessage(QUEUE, ""),
      () => sqs.deleteMessage(QUEUE, "handle with spaces"),
      () => sqs.sendMessage(QUEUE, ""),
      () => sqs.sendMessage(QUEUE, "nul\u0000"),
      () => sqs.sendMessage(QUEUE, "\ud800"),
      () => sqs.sendMessage(QUEUE, "x".repeat(1_048_577)),
      () => sqs.sendMessage(QUEUE, BODY, { delaySeconds: 901 }),
      () => sqs.changeMessageVisibility(QUEUE, HANDLE, -1),
      () => sqs.deleteMessageBatch(QUEUE, []),
      () =>
        sqs.deleteMessageBatch(
          QUEUE,
          Array.from({ length: 11 }, (_v, n) => ({ id: `${n}`, receiptHandle: HANDLE })),
        ),
      () => sqs.deleteMessageBatch(QUEUE, [{ id: "a b", receiptHandle: HANDLE }]),
      () =>
        sqs.deleteMessageBatch(QUEUE, [
          { id: "0", receiptHandle: HANDLE },
          { id: "0", receiptHandle: HANDLE },
        ]),
      () => sqs.deleteMessageBatch(QUEUE, [{ id: "0", receiptHandle: "" }]),
    ];
    for (const call of refused) await expect(call()).rejects.toBeInstanceOf(ProtocolInputError);
    expect(fake.requests).toHaveLength(0);
  });
});
