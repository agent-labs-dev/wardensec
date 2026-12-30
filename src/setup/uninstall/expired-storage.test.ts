import { describe, expect, it } from "vitest";
import { recordKey } from "../../authority/kernel/record.js";
import { AwsCallError, type AwsCaller } from "../../install/aws-call.js";
import { memoryNamesIo } from "../__fixtures__/retained-estate.js";
import { removeExpiredSignedStorage, versionsDigest } from "./expired-storage.js";

const scope = { install: "abcd2345", account: "111122223333", region: "us-east-1", partition: "aws" };
const authority = `wardensec-authority-${scope.account}-${scope.install}-g01`;
const state = `wardensec-state-${scope.account}-${scope.install}`;
const before = Date.parse("2036-11-30T08:00:00Z");
const ends = { first: Date.parse("2036-11-30T08:01:33Z"), last: Date.parse("2036-12-02T00:00:00Z") };

function signedStorage() {
  const buckets = new Map([
    [
      authority,
      [
        { Key: recordKey(0), VersionId: "r0" },
        { Key: recordKey(1), VersionId: "r1" },
      ],
    ],
    [state, [{ Key: "state/head.json", VersionId: "s1" }]],
  ]);
  // Each version's own retention date: the last one decides, not the first.
  const until = new Map([
    ["r0", ends.first],
    ["r1", ends.last],
    ["s1", ends.first],
  ]);
  const writes: string[] = [];
  let failDelete = false;
  const aws: AwsCaller = {
    call(service, action, input, output) {
      const name = String(input.Bucket);
      const versions = buckets.get(name);
      let reply: unknown;
      if (action === "ListBuckets")
        reply = { Buckets: [...buckets.keys()].map((Name) => ({ Name, CreationDate: new Date(before) })) };
      else if (versions === undefined) throw new AwsCallError(service, action, "NotFound", 404);
      else if (action === "GetBucketTagging") reply = { TagSet: [{ Key: "wardensec:install", Value: scope.install }] };
      else if (action === "ListObjectVersions") {
        const from = Number(input.KeyMarker ?? 0);
        const next = String(from + 1000);
        const more = versions.length > from + 1000;
        reply = {
          IsTruncated: more,
          Versions: versions.slice(from, from + 1000),
          ...(more ? { NextKeyMarker: next, NextVersionIdMarker: next } : {}),
        };
      } else if (action === "GetObjectRetention")
        reply = {
          Retention: { Mode: "COMPLIANCE", RetainUntilDate: new Date(until.get(String(input.VersionId)) ?? 0) },
        };
      else if (action === "GetObjectLegalHold") reply = { LegalHold: { Status: "OFF" } };
      else if (action === "DeleteObjects") {
        const asked = (input.Delete as { Objects: { Key: string; VersionId: string }[] }).Objects;
        writes.push(`versions ${name} ${asked.map((v) => v.VersionId).join(",")}`);
        buckets.set(
          name,
          versions.filter((v) => !asked.some((a) => a.VersionId === v.VersionId)),
        );
        reply = { Deleted: asked };
      } else if (action === "DeleteBucket") {
        writes.push(`bucket ${name}`);
        if (failDelete) throw new AwsCallError(service, action, "AccessDenied", 403);
        expect(versions).toEqual([]);
        buckets.delete(name);
        reply = {};
      } else throw new Error(action);
      return Promise.resolve(output.parse(reply));
    },
  };
  const io = memoryNamesIo();
  return {
    aws,
    buckets,
    writes,
    failDelete: (value: boolean) => {
      failDelete = value;
    },
    run: async (now: number, typed: string) => {
      const printed: string[] = [];
      const asked: string[] = [];
      const result = await removeExpiredSignedStorage({
        aws,
        scope,
        authority,
        state,
        io,
        dir: "/journal",
        now,
        print: (lines) => printed.push(...lines),
        ask: (q) => {
          asked.push(q);
          return Promise.resolve(typed);
        },
      });
      return { result, printed, asked };
    },
  };
}

describe("after a signed removal, the kept records go only once every version's lock has ended", () => {
  it("names a state bucket the inventory did not record, and never reports the removal finished without it", async () => {
    const s = signedStorage();
    s.buckets.delete(state);
    const printed: string[] = [];
    const result = await removeExpiredSignedStorage({
      aws: s.aws,
      scope,
      authority,
      state: undefined,
      io: memoryNamesIo(),
      dir: "/journal",
      now: ends.last,
      print: (lines) => printed.push(...lines),
      ask: () => Promise.resolve(scope.install),
    });
    expect(result).toBe("kept");
    expect(printed).toContain(
      "The removal's inventory names no state bucket, so none was offered. Check with warden footprint --after-uninstall.",
    );
  });

  it("offers nothing while any one version is still locked", async () => {
    const s = signedStorage();
    const out = await s.run(ends.last - 1, scope.install);
    expect(out.result).toBe("kept");
    expect(out.asked).toEqual([]);
    expect(out.printed).toContain(
      `${authority} is kept until 2036-12-02T00:00:00.000Z because it holds the signed records under a lock. Run warden uninstall after that time.`,
    );
    expect(s.writes).toEqual([]);
  });

  it("lists the exact versions and deletes nothing without a fresh confirmation", async () => {
    const s = signedStorage();
    const out = await s.run(ends.last, "no");
    expect(out.asked).toEqual([`To delete exactly these, type the install id: ${scope.install}`]);
    const records = [
      { Key: recordKey(0), VersionId: "r0" },
      { Key: recordKey(1), VersionId: "r1" },
    ];
    expect(out.printed).toEqual(
      expect.arrayContaining([
        `  ${authority}: 2 versions (SHA-256 ${versionsDigest(records)})`,
        `    ${recordKey(0)} r0`,
        `    ${recordKey(1)} r1`,
        `  ${state}: 1 version (SHA-256 ${versionsDigest([{ Key: "state/head.json", VersionId: "s1" }])})`,
        "    state/head.json s1",
        "Nothing else is deleted. A version that appears after this list stops the removal.",
        "Nothing was deleted.",
      ]),
    );
    expect(out.result).toBe("kept");
    expect(s.writes).toEqual([]);
  });

  it.each([5_000, 10_000])(
    "still offers a state bucket that holds %i events discarded under a pause",
    async (count) => {
      const s = signedStorage();
      const versions = s.buckets.get(state) ?? [];
      for (let n = 0; n < count; n++)
        for (const Key of [
          `defend/notices/discarded/${n}.json`,
          `defend/notices/discards/event/${n}.json`,
          `defend/notices/discards/places/${n}.json`,
          `defend/slots/event/${n}.json`,
        ])
          versions.push({ Key, VersionId: `v${versions.length}` });
      expect(versions).toHaveLength(4 * count + 1);
      const out = await s.run(ends.last, "no");
      expect(out.result).toBe("kept");
      expect(out.asked).toEqual([`To delete exactly these, type the install id: ${scope.install}`]);
      expect(out.printed).toContain(`  ${state}: ${4 * count + 1} versions (SHA-256 ${versionsDigest(versions)})`);
      expect(s.writes).toEqual([]);
    },
  );

  it("deletes exactly the listed versions, then the empty buckets, after the install id is typed", async () => {
    const s = signedStorage();
    const out = await s.run(ends.last, scope.install);
    expect(out.result).toBe("removed");
    expect(s.writes).toEqual([
      `versions ${authority} r0,r1`,
      `bucket ${authority}`,
      `versions ${state} s1`,
      `bucket ${state}`,
    ]);
    expect(s.buckets.size).toBe(0);
  });

  it("resumes an interrupted removal from its recorded list and stops on a version added since", async () => {
    const s = signedStorage();
    s.failDelete(true);
    const cut = await s.run(ends.last, scope.install);
    expect(cut.result).toBe("unread");
    expect(cut.printed.join("\n")).toContain("s3:DeleteBucket answered AccessDenied");
    expect(s.buckets.get(authority)).toEqual([]);
    s.failDelete(false);
    s.buckets.get(authority)?.push({ Key: recordKey(2), VersionId: "r2" });
    const grown = await s.run(ends.last, scope.install);
    expect(grown.result).toBe("unread");
    expect(grown.printed.join("\n")).toContain("The bucket gained versions after cleanup began.");
    expect(s.buckets.has(authority)).toBe(true);
    s.buckets.set(authority, []);
    const done = await s.run(ends.last, scope.install);
    expect(done.result).toBe("removed");
    expect(s.buckets.size).toBe(0);
  });
});
