import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { inflate, inflatesInFlight } from "../state/inflate.js";
import { VirtualClock } from "./__fixtures__/virtual-clock.js";

const MiB = 1024 * 1024;

describe("VirtualClock.drive", () => {
  it("holds time still while objects inflate, however many turns of the event loop they take", async () => {
    const clock = new VirtualClock(0);
    const large = gzipSync(Buffer.alloc(16 * MiB));
    const seen: string[] = [];
    const reads = async () => {
      for (const name of ["first", "second"]) {
        await inflate(large, 16 * MiB);
        seen.push(`${name} read at ${clock.now()}`);
      }
    };
    const timer = clock.sleep(1_000).then(() => seen.push(`timer at ${clock.now()}`));
    await clock.drive(Promise.all([reads(), timer]));
    expect(seen).toEqual(["first read at 0", "second read at 0", "timer at 1000"]);
  });

  it("moves time again after an inflate that failed", async () => {
    const clock = new VirtualClock(0);
    const refused = inflate(Buffer.from("not gzip"), MiB).catch(() => clock.now());
    expect(inflatesInFlight()).not.toBeNull();
    expect(await clock.drive(Promise.all([refused, clock.sleep(1_000).then(() => clock.now())]))).toEqual([0, 1_000]);
    expect(inflatesInFlight()).toBeNull();
  });
});
