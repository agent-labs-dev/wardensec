import { describe, expect, it } from "vitest";
import { GENESIS_CLAIM_KEY } from "../../authority/kernel/genesis-claim.js";
import { recordKey } from "../../authority/kernel/record.js";
import { SURVIVOR_SENTENCES } from "../../footprint/uninstall-words.js";
import { AwsCallError, type AwsCaller } from "../../install/aws-call.js";
import { reportStoppedStorage, stoppedStoragePlan } from "../../install/retained.js";
import { memoryNamesIo } from "../__fixtures__/retained-estate.js";
import { type Kept, staysLines } from "./kept.js";

import { stoppedStorageReads } from "./leftovers.js";

const scope = { install: "abcd2345", account: "111122223333", region: "us-east-1", partition: "aws" };
const authority = `wardensec-authority-${scope.account}-${scope.install}-g01`;
const state = `wardensec-state-${scope.account}-${scope.install}`;
const now = Date.parse("2026-11-30T08:00:00Z");
const expiry = Date.parse("2036-11-30T08:01:33Z");
const ledger = { key: "11111111-2222-4333-8444-555555555555", alias: `alias/wardensec-ledger-${scope.install}` };

function storage(afterDelete?: "absent" | "denied" | "network" | "present" | "stale listing") {
  const files = memoryNamesIo();
  files.mkdir(`/journal/${scope.install}`);
  const buckets = new Map([
    [authority, [{ Key: GENESIS_CLAIM_KEY, VersionId: "claim-v1" }]],
    [state, []],
  ]);
  const writes: string[] = [];
  let failDelete = false;
  const aws: AwsCaller = {
    call(service, action, input, output) {
      const name = String(input.Bucket);
      const versions = buckets.get(name);
      let reply: unknown;
      if (afterDelete && !buckets.has(state) && name === state) {
        if (action === "HeadBucket") return Promise.resolve(output.parse({}));
        if (action === "GetBucketTagging") {
          expect(input.ExpectedBucketOwner).toBe(scope.account);
          if (afterDelete === "denied") throw new AwsCallError(service, action, "AccessDenied", 403);
          if (afterDelete === "network") throw new Error("connection lost");
          if (afterDelete === "present") return Promise.resolve(output.parse({ TagSet: [] }));
          throw new AwsCallError(service, action, "NoSuchBucket", 404);
        }
      }
      if (action === "ListBuckets" && input.Prefix === state && afterDelete === "stale listing" && !buckets.has(state))
        reply = { Buckets: [{ Name: state, CreationDate: new Date(now) }] };
      else if (action === "ListBuckets")
        reply = { Buckets: [...buckets.keys()].map((Name) => ({ Name, CreationDate: new Date(now) })) };
      else if (versions === undefined) throw new AwsCallError(service, action, "NotFound", 404);
      else if (action === "GetBucketTagging") reply = { TagSet: [{ Key: "wardensec:install", Value: scope.install }] };
      else if (action === "ListObjectVersions") reply = { IsTruncated: false, Versions: versions };
      else if (action === "GetObject") {
        expect(input).toMatchObject({ Key: GENESIS_CLAIM_KEY, VersionId: "claim-v1" });
        reply = {
          ContentLength: 9,
          Body: { transformToByteArray: () => Promise.resolve(Buffer.from('"stopped"')) },
        };
      } else if (action === "GetObjectRetention")
        reply = { Retention: { Mode: "COMPLIANCE", RetainUntilDate: new Date(expiry) } };
      else if (action === "GetObjectLegalHold") reply = { LegalHold: { Status: "OFF" } };
      else if (action === "DeleteObjects") {
        writes.push(`versions ${name}`);
        reply = { Deleted: versions };
        buckets.set(name, []);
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
  return {
    buckets,
    writes,
    failDelete: (value: boolean) => {
      failDelete = value;
    },
    report: (at: number, mode: Parameters<typeof reportStoppedStorage>[6], kept: { ledger?: typeof ledger } = {}) =>
      reportStoppedStorage(
        aws,
        scope,
        { authority, state, ...kept },
        files,
        "/journal",
        at,
        mode,
        stoppedStorageReads(aws),
      ),
  };
}

describe("stopped uninstall compliance retention", () => {
  it("defers the claim lock date until the actual S3 readback", async () => {
    expect(stoppedStoragePlan({ authority, state }, now, 30)).toEqual([
      expect.stringContaining("will read and show which kept versions"),
      expect.stringContaining("Your account's IAM rules"),
      expect.stringContaining(state),
      expect.stringContaining("warden uninstall"),
    ]);
    const fixture = storage();
    const first = await fixture.report(now, "initial");
    expect(first.lines).toContain(
      `${authority} is kept until 2036-11-30T08:01:33.000Z because it holds the stopped-removal claim under a lock. Run warden uninstall after that time.`,
    );
    expect(first.removed).toEqual([state]);
    expect(fixture.writes).toEqual([`bucket ${state}`]);
    expect((await fixture.report(expiry - 1, "resume")).lines).toEqual([
      first.lines[0],
      expect.stringContaining("1 GiB for 10 years costs $2.76"),
      expect.stringContaining("Your account's IAM rules"),
    ]);
    expect(fixture.writes).toEqual([`bucket ${state}`]);
  });

  // Live: one screen said an administrator can schedule the key's deletion and that the key stays with the locked
  // records for ten years, and neither said what the key costs.
  it("says once why the ledger key stays, what may be done with it and what it costs", async () => {
    const what = `${ledger.key} and ${ledger.alias}`;
    const plan = stoppedStoragePlan({ authority, state, ledger }, now, 30, scope.region);
    expect(plan.filter((line) => line.includes(ledger.key))).toEqual([
      `${what} will be kept: they encrypt the ledger log group that uninstall removes, and the locked buckets use S3 encryption, not this key. After removal, and after checking for other uses, an administrator can remove the alias and schedule the key's deletion; until then the key costs $1.00 a month. Left alone, both stay until the locks end (expected at 2036-11-30T08:00:00.000Z).`,
    ]);
    expect(plan.join("\n")).not.toContain("stay with the locked records");
    // A Region without a list price is said as that, never as a price.
    expect(stoppedStoragePlan({ authority, state, ledger }, now, 30, "xx-nowhere-1").join("\n")).toContain(
      "until then the key is billed monthly at the regional KMS rate.",
    );
    const fixture = storage();
    await fixture.report(now, "initial", { ledger });
    const later = await fixture.report(expiry - 1, "resume", { ledger });
    expect(later.lines.filter((line) => line.includes(ledger.key))).toEqual([
      `${what} are kept: they encrypted the ledger log group that uninstall removed, and the locked buckets use S3 encryption, not this key. After checking for other uses, an administrator can remove the alias and schedule the key's deletion; until then the key costs $1.00 a month. Left alone, both stay until 2036-11-30T08:01:33.000Z: run warden uninstall after that time.`,
    ]);
    expect(later.lines.join("\n")).not.toContain("are kept with the locked records");
    // The report hands back the pair its line explained, and only when it printed that line.
    expect(later.said).toEqual(ledger);
    expect((await storage().report(now, "initial")).said).toBeUndefined();
  });

  it("leaves the ledger key and alias out of the list of what stays on a screen whose storage lines explain them", () => {
    const row = (name: string, kind: string, reason: Kept["reason"]): Kept => ({
      stack: "wardensec-hub",
      name,
      kind,
      reason,
    });
    const kept = [
      row(authority, "AWS::S3::Bucket", "object_lock"),
      row(ledger.key, "AWS::KMS::Key", "ledger_key"),
      row(ledger.alias, "AWS::KMS::Alias", "ledger_key"),
    ];
    const plain = staysLines(kept, [], scope);
    expect(plain.filter((line) => line.includes(SURVIVOR_SENTENCES.ledger_key))).toHaveLength(2);
    // With the storage lines beside it, the screen holds one explanation: theirs. Every other row is unchanged.
    const beside = staysLines(kept, [], scope, ledger);
    expect(beside).toEqual(plain.filter((line) => !line.includes(SURVIVOR_SENTENCES.ledger_key)));
    expect(beside).toHaveLength(2);
    const screen = [...beside, ...stoppedStoragePlan({ authority, state, ledger }, now, 30, scope.region)];
    expect(screen.filter((line) => line.includes(ledger.key) || line.includes(ledger.alias))).toHaveLength(1);
    // Another key that is kept for the same reason is not the pair the storage lines named, and keeps its row.
    const other = row("99999999-2222-4333-8444-555555555555", "AWS::KMS::Key", "ledger_key");
    expect(staysLines([...kept, other], [], scope, ledger).filter((line) => line.includes(other.name))).toHaveLength(1);
    // With only the pair kept, the heading still stands above the storage lines, never "no AWS resources to keep".
    expect(staysLines(kept.slice(1), [], scope, ledger)).toEqual(["What stays, and why:"]);
  });

  it.each(["absent", "stale listing", "denied", "network", "present"] as const)(
    "checks the state bucket directly after deletion when the directory or head lags (%s)",
    async (answer) => {
      const fixture = storage(answer);
      const first = await fixture.report(now, "initial");
      const absent = answer === "absent" || answer === "stale listing";
      expect(first.unread, first.failures.join("\n")).toBe(!absent);
      expect(first.failures).toHaveLength(absent ? 0 : 1);
      expect(first.gone).toEqual(absent ? [state] : []);
      expect(first.removed).toEqual(first.gone);
      expect((await fixture.report(now, "read")).unread).toBe(!absent);
      expect(fixture.writes).toEqual([`bucket ${state}`]);
    },
  );

  it("continues after an interruption between claim-version removal and bucket removal", async () => {
    const fixture = storage();
    await fixture.report(now, "initial");
    fixture.failDelete(true);
    const failed = await fixture.report(expiry, "resume");
    expect(failed.unread).toBe(true);
    expect(failed.failures).toEqual([
      `${authority}: removal or retention could not be verified (s3:DeleteBucket answered AccessDenied). Run warden uninstall after checking it.`,
    ]);
    expect(failed.lines.join("\n")).not.toContain("could not be verified");
    expect(fixture.buckets.get(authority)).toEqual([]);
    fixture.failDelete(false);
    const done = await fixture.report(expiry, "resume");
    expect(done.failures).toEqual([]);
    expect(done.removed).toEqual([authority]);
    expect(fixture.buckets.has(authority)).toBe(false);
  });

  it("refuses every storage write when there is a first signature", async () => {
    const fixture = storage();
    fixture.buckets.get(authority)?.push({ Key: recordKey(0), VersionId: "first" });
    expect((await fixture.report(expiry, "resume")).unread).toBe(true);
    expect(fixture.writes).toEqual([]);
  });

  it("runs footprint readback without taking any delete action", async () => {
    const fixture = storage();
    expect((await fixture.report(now, "read")).lines.join("\n")).toContain("2036-11-30T08:01:33.000Z");
    expect(fixture.writes).toEqual([]);
  });
});
