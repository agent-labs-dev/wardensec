import { expect, it } from "vitest";
import { customHitEventKey, serialiseLaneCustomHits } from "../model/lane-custom-hits.js";
import { type LaneHitsStore, readLaneCustomHits } from "./lane-custom-hits.js";

it("bounds the wake read and withholds partial results when its object budget stops it", async () => {
  const from = Date.parse("2026-10-20T08:20:00Z");
  const through = Date.parse("2026-10-20T08:40:00Z");
  const cycles = [
    "20261020T081959Z-00000001",
    "20261020T082000Z-00000002",
    "20261020T083000Z-00000003",
    "20261020T084001Z-00000004",
  ];
  const record = (cycle: string) => ({ cycle, hits: [], noisy: { "CR-001": 1 } });
  const key = (cycle: string) =>
    customHitEventKey(cycle, "123456789012", "00000000-0000-4000-8000-111111111111", record(cycle));
  const objects = new Map(
    cycles.map((cycle) => [`wardensec/fixture/${key(cycle)}`, Buffer.from(serialiseLaneCustomHits(record(cycle)))]),
  );
  const reads: string[] = [];
  const store: LaneHitsStore = {
    prefix: "wardensec/fixture",
    listKeys: (dir) =>
      Promise.resolve({ keys: [...objects.keys()].filter((key) => key.startsWith(dir)), complete: true }),
    getBytes: (key) => {
      reads.push(key);
      return Promise.resolve(objects.get(key) ?? null);
    },
  };
  const limits = { objects: 1, bytes: 1024, hits: 100, signal: new AbortController().signal };
  expect(await readLaneCustomHits(store, from, through, limits)).toEqual({ hits: [], noisy: {}, unread: true });
  expect(reads).toEqual([`${store.prefix}/${key("20261020T082000Z-00000002")}`]);
  reads.length = 0;
  expect(await readLaneCustomHits(store, from, through, { ...limits, objects: 2 })).toEqual({
    hits: [],
    noisy: { "CR-001": 2 },
    unread: false,
  });
  expect(reads).toHaveLength(2);
});
