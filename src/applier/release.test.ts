import { describe, expect, it } from "vitest";
import type { AdoptionView } from "../authority/kernel/fold.js";
import { A, BUILT_IN, Bucket, DAY, indexText, release, stock, T0 } from "../gate/__fixtures__/stocked.js";
import { applierRelease, bindingDeploymentSequence } from "./release.js";

const attestedStore = (bucket: Bucket, firstSeen: number) => ({
  get: (key: string) => bucket.get(key),
  list: (prefix: string) => bucket.list(prefix),
  firstSeen: (key: string) => Promise.resolve(bucket.objects.has(key) ? firstSeen : null),
});

describe("the applier's read-only release verification", () => {
  it("permits the signed release as soon as the publication is stocked, with no post-stocking hold", async () => {
    const bucket = new Bucket();
    const offered = release();
    stock(bucket, offered, [indexText({ serial: 1, releases: [offered] })]);
    const input = {
      release_sha256: offered.sha,
      builtInRoot: BUILT_IN,
      allowTestRoots: true,
      allowCandidate: false,
      now: T0 + 3 * DAY,
    };
    await expect(applierRelease(attestedStore(bucket, T0), input, offered.m.seq)).resolves.toEqual({
      state: "publication_unread",
    });
    const denied = {
      ...attestedStore(bucket, T0),
      firstSeen: () => Promise.reject(new Error("private S3 response")),
    };
    await expect(applierRelease(denied, input, offered.m.seq)).resolves.toEqual({ state: "publication_unread" });
    bucket.objects.set(`publication/${offered.sha}`, Buffer.from("2027-04-04T00:00:00Z"));
    const good = await applierRelease(attestedStore(bucket, T0), input, offered.m.seq);
    expect(good).toMatchObject({ release_sha256: offered.sha });
    // No post-stocking hold: the signed release.adopt kernel floor is the only wait, so the
    // stocked publication is permitted even at the first-seen instant.
    await expect(
      applierRelease(attestedStore(bucket, T0), { ...input, now: T0 }, offered.m.seq),
    ).resolves.toMatchObject({ release_sha256: offered.sha });
    await expect(applierRelease(attestedStore(bucket, T0), input, offered.m.seq + 1)).resolves.toBeNull();
    expect(bucket.puts).toEqual([]);
  });

  it("ignores a backdated publication body: readiness comes from first-seen metadata, not object contents", async () => {
    const bucket = new Bucket();
    const offered = release();
    stock(bucket, offered, [indexText({ serial: 1, releases: [offered] })]);
    bucket.objects.set(`publication/${offered.sha}`, Buffer.from("2000-01-01T00:00:00Z"));
    const input = {
      release_sha256: offered.sha,
      builtInRoot: BUILT_IN,
      allowTestRoots: true,
      allowCandidate: false,
      now: T0 + 4 * DAY,
    };
    const store = attestedStore(bucket, input.now);
    // The backdated body grants nothing and delays nothing: the stocked publication is permitted at once.
    await expect(applierRelease(store, input, offered.m.seq)).resolves.toMatchObject({
      release_sha256: offered.sha,
    });
  });

  it("does not let an age record admit a release with insufficient vendor signatures", async () => {
    if (A === undefined) throw new Error("missing release signing fixture");
    const bucket = new Bucket();
    const offered = release();
    stock(bucket, offered, [indexText({ serial: 1, releases: [offered] })], { releaseSigners: [A] });
    bucket.objects.set(`publication/${offered.sha}`, Buffer.from("2027-04-04T00:00:00Z"));
    await expect(
      applierRelease(
        attestedStore(bucket, T0),
        {
          release_sha256: offered.sha,
          builtInRoot: BUILT_IN,
          allowTestRoots: true,
          allowCandidate: false,
          now: T0 + 3 * DAY,
        },
        offered.m.seq,
      ),
    ).resolves.toBeNull();
  });
});

it("verifies the adopted release history and refuses an older release below its signed rollback floor", async () => {
  const bucket = new Bucket();
  const first = release({ seq: 15, name: "v1.0.0" });
  const next = release({ seq: 20, name: "v1.1.0" });
  const index = indexText({ serial: 1, releases: [first, next] });
  stock(bucket, first, [index]);
  stock(bucket, next, [index]);
  const adoption = (row: typeof first, seq: number, belowFloor = false): AdoptionView => ({
    body_sha256: seq === 0 ? null : "7".repeat(64),
    seq,
    version: row.m.release,
    release_sha256: row.sha,
    release_seq: row.m.seq,
    rollback: seq === 2,
    below_floor: belowFloor,
    lane: "effective",
    active_ms: null,
    effective_at: null,
  });
  const history = [adoption(first, 0), adoption(next, 1)];
  await expect(bindingDeploymentSequence(bucket, BUILT_IN, history, next.sha, true)).resolves.toBe(20);
  await expect(bindingDeploymentSequence(bucket, BUILT_IN, history, first.sha, true)).resolves.toBeNull();
  await expect(
    bindingDeploymentSequence(bucket, BUILT_IN, [...history, adoption(first, 2)], first.sha, true),
  ).resolves.toBeNull();
  await expect(
    bindingDeploymentSequence(bucket, BUILT_IN, [...history, adoption(first, 2, true)], first.sha, true),
  ).resolves.toBe(15);
  await expect(
    bindingDeploymentSequence(
      bucket,
      BUILT_IN,
      [adoption(first, 0), { ...adoption(next, 1), release_seq: 21 }],
      next.sha,
      true,
    ),
  ).resolves.toBeNull();
});
