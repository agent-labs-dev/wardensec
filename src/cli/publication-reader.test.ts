import { Readable } from "node:stream";
import { describe, expect, it, vi } from "vitest";
import { readBeforeDeadline } from "../authority/read-deadline.js";
import { publicationSdkReleaseObjects, publicationSdkRuns, publicationSdkSources } from "./publication-reader.js";

// Publication listing inventory: SDK hub versions, release objects and role tags; Notary hub
// versions, mailbox objects, checkpoint objects, release objects and role tags; both run stream
// listings and first-event listings. Empty advancing pages retain their token. Streamed reads
// are the SDK hub record and release object below and all Notary requests through the scoped
// awslite transport (including hub, mailbox, checkpoint and release objects).
it("joins empty advancing first-event pages through the operator publication adapter", async () => {
  const signal = new AbortController().signal;
  const sdk = vi
    .fn()
    .mockResolvedValueOnce({ events: [], nextForwardToken: "later" })
    .mockResolvedValueOnce({ events: [{ message: "event", ingestionTime: 42 }], nextForwardToken: "end" });
  const operator = publicationSdkRuns(
    { send: sdk } as unknown as Parameters<typeof publicationSdkRuns>[0],
    "logs",
    signal,
  );
  await expect(operator.first("stream")).resolves.toEqual({ message: "event", ingested_at: 42 });
  expect(sdk.mock.calls.map(([command]) => command.input.nextToken)).toEqual([undefined, "later"]);
});

it("continues through an empty truncated release listing page", async () => {
  const send = vi
    .fn()
    .mockResolvedValueOnce({ Contents: [], IsTruncated: true, NextContinuationToken: "later" })
    .mockResolvedValueOnce({ Contents: [{ Key: "release", LastModified: new Date(42) }], IsTruncated: false });
  const s3 = { send } as unknown as Parameters<typeof publicationSdkReleaseObjects>[0];
  const objects = publicationSdkReleaseObjects(s3, "release", "111122223333", new AbortController().signal);
  if (!objects.list) throw new Error("publication release listing is unavailable");
  await expect(objects.list("prefix")).resolves.toEqual([{ key: "release", lm: 42 }]);
  expect(send.mock.calls.map(([command]) => command.input.ContinuationToken)).toEqual([undefined, "later"]);
});

describe.each(["hub record", "release object"] as const)("%s response body", (kind) => {
  it.each(["missing length", "over limit", "already aborted", "abort during body"] as const)(
    "destroys and joins a body when %s",
    async (scenario) => {
      const controller = new AbortController();
      let finish: () => void = () => undefined;
      let onDestroy: () => void = () => undefined;
      let onRead: () => void = () => undefined;
      const destroyed = new Promise<void>((resolve) => {
        onDestroy = resolve;
      });
      const reading = new Promise<void>((resolve) => {
        onRead = resolve;
      });
      const body = new Readable({
        read() {
          onRead();
        },
        destroy(error, close) {
          finish = () => close(error);
          onDestroy();
        },
      });
      const s3 = {
        send: () => {
          if (scenario === "already aborted") controller.abort();
          const ContentLength = scenario === "missing length" ? undefined : scenario === "over limit" ? 10 ** 9 : 5;
          return Promise.resolve({ Body: body, ContentLength });
        },
      } as unknown as Parameters<typeof publicationSdkSources>[0];
      const iam = {} as Parameters<typeof publicationSdkSources>[1];
      const ledgers = {} as Parameters<typeof publicationSdkSources>[4];
      const read =
        kind === "hub record"
          ? publicationSdkSources(s3, iam, "bucket", controller.signal, ledgers).hub.getObject("record", "version", 100)
          : publicationSdkReleaseObjects(s3, "release", "111122223333", controller.signal).get("object");
      let settled = false;
      const observed = read.catch((error: unknown) => {
        settled = true;
        return error;
      });
      if (scenario === "abort during body") {
        await reading;
        controller.abort();
      }
      await destroyed;
      expect(body.destroyed).toBe(true);
      expect(settled).toBe(false);
      finish();
      expect(await observed).toBeInstanceOf(Error);
    },
  );
});

it("names an SDK response body whose destruction does not settle within the observation's grace", async () => {
  vi.useFakeTimers();
  let close: () => void = () => undefined;
  try {
    const pending = new Set<string>();
    const body = new Readable({
      read() {
        // Wait for the observation to abort the body.
      },
      destroy(error, done) {
        pending.add("response body");
        close = () => {
          pending.delete("response body");
          done(error);
        };
      },
    });
    const send = vi.fn().mockResolvedValue({ Body: body, ContentLength: 5 });
    const s3 = { send } as unknown as Parameters<typeof publicationSdkReleaseObjects>[0];
    const result = readBeforeDeadline(100, (scope) => {
      const objects = publicationSdkReleaseObjects(s3, "release", "111122223333", scope.signal, scope);
      return scope.step("object request", () => objects.get("object"));
    }).catch((error: unknown) => error);
    await vi.advanceTimersByTimeAsync(100);
    expect([...pending]).toEqual(["response body"]);
    expect(body.destroyed).toBe(true);
    expect(send.mock.calls[0]?.[1].abortSignal.aborted).toBe(true);
    await vi.advanceTimersByTimeAsync(250);
    expect(await result).toMatchObject({ unsettled: ["object request", ...pending] });
  } finally {
    close();
    vi.useRealTimers();
  }
});
