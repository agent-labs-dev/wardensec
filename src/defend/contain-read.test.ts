import { describe, expect, it } from "vitest";
import { text, timeline } from "../console/__fixtures__/contain.js";
import { BUCKET, fakeBucket, INSTANCE, silentLog } from "../state/__fixtures__/fakes.js";
import { StateStore } from "../state/s3.js";
import { readTimelineTexts, timelineDir } from "./contain-read.js";

// review: the contain timeline records are read from where the verifier writes them, through the state store the
// console and the sweep both use, and a read that did not complete is unread, never a part.

function store() {
  const bucket = fakeBucket();
  const state = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
  return { bucket, state };
}

describe("the stored contain timelines", () => {
  it("reads every record under defend/timeline/ and nothing else", async () => {
    const { bucket, state } = store();
    const a = timeline({ plan_hash: "a".repeat(64) });
    const b = timeline({ plan_hash: "b".repeat(64) });
    bucket.objects.set(`${timelineDir(INSTANCE)}aaaaaaaaaaaa.json`, new TextEncoder().encode(text(a)));
    bucket.objects.set(`${timelineDir(INSTANCE)}bbbbbbbbbbbb.json`, new TextEncoder().encode(text(b)));
    bucket.objects.set(`${timelineDir(INSTANCE)}notes.txt`, new TextEncoder().encode("x"));
    expect(((await readTimelineTexts(state, INSTANCE)) ?? []).sort()).toEqual([text(a), text(b)].sort());
  });

  it("is unread when the listing stops at its cap or a record cannot be fetched", async () => {
    const partial = {
      listKeys: () => Promise.resolve({ keys: [`${timelineDir(INSTANCE)}aaaaaaaaaaaa.json`], complete: false }),
      getBytes: () => Promise.resolve(new Uint8Array()),
    };
    expect(await readTimelineTexts(partial, INSTANCE)).toBeNull();
    const gone = {
      listKeys: () => Promise.resolve({ keys: [`${timelineDir(INSTANCE)}aaaaaaaaaaaa.json`], complete: true }),
      getBytes: () => Promise.resolve(null),
    };
    expect(await readTimelineTexts(gone, INSTANCE)).toBeNull();
  });
});

it("reports an unread first page even when the caller accepts partial records", async () => {
  const notes: string[] = [];
  const read = await readTimelineTexts(
    {
      listKeys: async () => ({ keys: [], complete: false, failure: { page: 1, reason: "read failed" } }),
      getBytes: async () => null,
    },
    INSTANCE,
    (note) => notes.push(note),
  );
  expect(notes).toEqual([expect.stringContaining("Contain timeline page 1 could not be read")]);
  expect(read).toBeNull();
});
