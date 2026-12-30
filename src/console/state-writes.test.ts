import { GetObjectCommand, PutObjectCommand, S3Client } from "@aws-sdk/client-s3";
import { mockClient } from "aws-sdk-client-mock";
import { beforeEach, describe, expect, it } from "vitest";
import { createObsLogger } from "../log.js";
import { logId } from "../obs/fields.js";
import { answering } from "./read-context.js";
import { ConsoleStateStore } from "./state-writes.js";

// A console write the bucket refused: the page says fixed words, the log says why, and neither the key, which can hold a
// person's id or a plan's, nor S3's message is in it.

const s3 = mockClient(S3Client);
beforeEach(() => s3.reset());

const KEY = "wardensec/prod/console/defend/practice/acme-person.txt";
const failure = (name: string, status: number) =>
  Object.assign(new Error(`User: arn:aws:iam::111122223333:role/acme is not authorized on ${KEY}`), {
    name,
    $fault: "client",
    $metadata: { httpStatusCode: status, requestId: "REQ0123456789" },
  });

function store() {
  const lines: string[] = [];
  const log = createObsLogger({ level: "debug", destination: { write: (l: string) => void lines.push(l) } });
  const state = new ConsoleStateStore(
    { s3: new S3Client({ region: "eu-west-1" }), bucket: "acme-state", instance_id: "prod" as never, log },
    log,
  );
  return {
    state,
    lines,
    failed: () => lines.map((l) => JSON.parse(l)).filter((l) => l.msg === "console.write.failed"),
  };
}

const REQUEST = "0123456789abcdef0123456789abcdef";
const request = { request_id: logId("trace_id", REQUEST), path: logId("route", "/defend/practice") };

describe("a console write that failed", () => {
  it("is one error line: S3's code and status, the request and its route, and the error still reaches the page", async () => {
    s3.on(PutObjectCommand).rejects(failure("AccessDenied", 403));
    const { state, lines, failed } = store();
    await expect(
      answering.run(request, () => state.putBytesOnce(KEY, Buffer.from("practice secret"), "text/plain")),
    ).rejects.toMatchObject({ code: "STATE_WRITE_FAILED" });
    expect(failed()).toEqual([
      expect.objectContaining({
        level: "error",
        request_id: REQUEST,
        path: "/defend/practice",
        error: expect.objectContaining({ name: "AccessDenied", http_status: 403, wrapped: "STATE_WRITE_FAILED" }),
      }),
    ]);
    expect(lines.join("")).not.toMatch(/acme|arn:|practice secret|not authorized/);
  });

  it("says nothing of a write that landed, or of a condition that was lost", async () => {
    const { state, failed } = store();
    s3.on(PutObjectCommand).resolves({});
    await state.putBytesConditional(KEY, Buffer.from("x"), "text/plain", { ifNoneMatch: true });
    s3.on(PutObjectCommand).rejects(failure("PreconditionFailed", 412));
    await expect(
      state.putBytesConditional(KEY, Buffer.from("x"), "text/plain", { ifNoneMatch: true }),
    ).rejects.toMatchObject({ code: "STATE_PRECONDITION_FAILED" });
    s3.on(GetObjectCommand).resolves({ Body: { transformToByteArray: async () => Buffer.from("y") } as never });
    await expect(state.putBytesOnce(KEY, Buffer.from("x"), "text/plain")).rejects.toMatchObject({
      code: "STATE_OVERWRITE_REFUSED",
    });
    expect(failed()).toEqual([]);
  });
});
