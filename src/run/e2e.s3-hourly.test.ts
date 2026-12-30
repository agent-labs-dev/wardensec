import { S3Client } from "@aws-sdk/client-s3";
import { expect, it } from "vitest";
import { TRAIL_BUCKET } from "../collectors/aws/__fixtures__/s3.js";
import { ulid } from "../model/ulid.js";
import { HandleTable } from "../normalise/handles.js";
import { HOME_REGION, HUB, makeOfflineEstate } from "./__fixtures__/estate.js";
import { liveRun } from "./__fixtures__/live-runs.js";
import { defaults, scan, sdkReplies } from "./__fixtures__/s3-predicates.js";
import { compositionOf } from "./composition.js";
import { readBucket } from "./tick-reads.js";
import { composedOf, serialiseTickRecords, tickCycleId, tickRecordsKey } from "./tick-records.js";

it.each([
  { policy: "bad", acl: "denied" },
  { policy: "bad", acl: "missingGrants" },
  { policy: "denied", acl: "bad" },
  { policy: "missing", acl: "bad" },
  { policy: "malformed", acl: "bad" },
  { policy: "good", acl: "bad" },
] as const)(
  "keeps independent bucket evidence on the hourly board for policy=$policy and acl=$acl",
  async ({ policy, acl }) => {
    const estate = makeOfflineEstate();
    const reads = {
      ...defaults,
      ownership: "bad",
      policy: policy === "denied" ? "malformed" : "bad",
      policyStatus: "bad",
      acl: "bad",
    } as const;
    const { result, store, findings } = await scan(reads, estate);
    const prior = findings.find((f) => f.facts.check === "public_read");
    expect(prior?.facts).toMatchObject({ policy_public: true, acl_public: true });
    estate.clock.advance(30 * 60_000);
    sdkReplies({ ...reads, acl, policy, policyStatus: "good" });
    const target = {
      api: "s3:GetBucketPolicy",
      collector: "s3",
      account: HUB,
      region: HOME_REGION,
      id: TRAIL_BUCKET,
    } as const;
    const answer = await readBucket(new S3Client({ region: HOME_REGION }), TRAIL_BUCKET, new AbortController().signal);
    const { keyed, assets } = compositionOf(result.artifacts);
    const now = estate.clock.now();
    const tickRun = ulid(now);
    const { record } = composedOf(
      target,
      answer,
      (p) => ({
        run_id: tickRun,
        account: HUB,
        region: HOME_REGION,
        observed_at: p.observed_at,
        source: { api: p.api, page: 1, response_sha256: p.response_sha256, request: {} },
        keyed,
        handles: new HandleTable(),
        assets,
      }),
      new Date(now).toISOString(),
      HOME_REGION,
    );
    if (record === undefined) throw new Error("Bucket refresh produced no record");
    const cycle = tickCycleId(now, tickRun);
    await store.putBytesOnce(
      `${store.prefix}/${tickRecordsKey(cycle)}`,
      Buffer.from(serialiseTickRecords({ v: 1, cycle, records: [record], gone: [] })),
      "application/json",
    );
    estate.clock.advance(30 * 60_000);
    const hourly = await liveRun(estate, 2, { profile: "log", again: true });
    const board = await store.withProfile("log").getFindings(hourly.run_id);
    const rows = board?.findings.filter((f) => f.facts.check === "public_read");
    expect(rows).toHaveLength(1);
    expect(rows?.[0]).toMatchObject({
      fingerprint: prior?.fingerprint,
      severity: { assigned: "critical" },
      facts: { observed: true },
    });
    const facts = rows?.[0]?.facts;
    if (policy === "bad") {
      expect(facts).toMatchObject({ policy_public: true, policy_basis: "statements", acl_read: false });
      expect(facts).not.toHaveProperty("acl_public");
      expect(facts).not.toHaveProperty("acl_grants");
    } else if (policy === "good") {
      expect(facts).toMatchObject({ acl_public: true, policy_public: false });
      expect(board?.findings).not.toContainEqual(
        expect.objectContaining({
          state: "UNOBSERVED",
          facts: expect.objectContaining({ api: "s3:GetBucketPolicy" }),
        }),
      );
    } else {
      expect(facts).toMatchObject({ acl_public: true, policy_read: false });
      expect(facts).not.toHaveProperty("public_statements");
      expect(board?.findings).toContainEqual(
        expect.objectContaining({
          state: "UNOBSERVED",
          facts: expect.objectContaining({ observed: false, api: "s3:GetBucketPolicy", reason: "DetailNotRead" }),
        }),
      );
    }
    expect(record.material.Reads).toMatchObject({ policy: policy === "bad" || policy === "good", acl: acl === "bad" });
  },
  60_000,
);

it("catches a public bucket that is not the trail's in the daily scan", async () => {
  const reads = { ...defaults, policy: "bad", policyStatus: "bad" } as const;
  const { findings, manifest } = await scan(reads, makeOfflineEstate(), 1, ["public-site"]);
  const open = findings.filter((f) => f.facts.check === "public_read");
  expect(open).toHaveLength(2);
  expect(new Set(open.map((f) => f.facts.bucket_ref)).size).toBe(2);
  for (const f of open) expect(f).toMatchObject({ severity: { assigned: "critical" }, facts: { policy_public: true } });
  expect(findings.filter((f) => f.facts.check === "bucket_detail_unread")).toEqual([]);
  expect(manifest.coverage.receipts.find((r) => r.collector === "s3" && r.account === HUB)?.status).toBe("OK");
}, 60_000);
