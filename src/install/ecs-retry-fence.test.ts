import { describe, expect, it } from "vitest";
import { s3Client } from "../awslite/s3.js";
import { Bucket, s3Error } from "../testing/__fixtures__/awslite-bucket.js";
import { ecsRetryFence, RetryPersistenceUnavailable, RetrySubmissionPending } from "./ecs-retry-fence.js";

const scope = {
  account: "111111111111",
  install: "abcd2345",
  approval: "01JA0000000000000000000000",
  root: "original-approved-root",
  token: "original-token",
};
const prior = { start: 1000, end: 3000, blockers: [], inventoryCanSettle: true };
function fixture() {
  const bucket = new Bucket(`wardensec-state-${scope.account}-${scope.install}`, "us-east-1");
  const faults = { deny: false, lost: false, missingReadDenied: false };
  const client = s3Client({
    region: "us-east-1",
    credentials: () => ({ accessKeyId: "ASIAEXAMPLE", secretAccessKey: "example-secret" }),
    transport: async (request) => {
      if (faults.deny && request.method === "PUT" && request.headers["if-match"])
        return Promise.resolve(s3Error(403, "AccessDenied"));
      const response = await bucket.transport(request);
      if (faults.lost && request.method === "PUT" && request.headers["if-match"])
        return Promise.reject(new Error("lost acknowledgement"));
      if (faults.missingReadDenied && response.status === 404) return Promise.resolve(s3Error(403, "AccessDenied"));
      return Promise.resolve(response);
    },
  });
  return { bucket, faults, fresh: (check = () => undefined) => ecsRetryFence(client, scope, check) };
}
describe("durable ECS submission reservation", () => {
  it("uses conditional initialization when missing-key reads are denied without ListBucket", async () => {
    const x = fixture();
    x.faults.missingReadDenied = true;
    expect((await x.fresh().load()).preceding).toBeNull();
    expect(x.bucket.objects).toHaveLength(1);
  });
  it("grants a single writer and survives restart independently of IAM state", async () => {
    const x = fixture();
    const a = x.fresh();
    const b = x.fresh();
    const [one, two] = await Promise.all([a.load(), b.load()]);
    const grants = await Promise.allSettled([a.reserve(one, prior), b.reserve(two, prior)]);
    expect(grants.filter((g) => g.status === "fulfilled")).toHaveLength(1);
    expect(await a.unchanged(one)).toBe(false);
    const restarted = x.fresh();
    const pending = await restarted.load();
    expect(pending.preceding).toEqual({ start: 1000, end: 3000 });
    expect(await restarted.unchanged(pending)).toBe(true);
    await expect(restarted.reserve(pending, prior)).rejects.toBeInstanceOf(RetrySubmissionPending);
    await restarted.reserve(pending, { ...prior, start: 4000, end: 6000 });
    expect((await x.fresh().load()).preceding).toEqual({ start: 4000, end: 6000 });
  });
  it("does not grant after a lost reservation acknowledgement, even though the write persisted", async () => {
    const x = fixture();
    const old = await x.fresh().load();
    x.faults.lost = true;
    await expect(x.fresh().reserve(old, prior)).rejects.toBeInstanceOf(RetryPersistenceUnavailable);
    x.faults.lost = false;
    const restarted = x.fresh();
    const pending = await restarted.load();
    await expect(restarted.reserve(pending, prior)).rejects.toBeInstanceOf(RetrySubmissionPending);
  });
  it("prevents submission on failed persistence or expiry and does not change the preceding attempt", async () => {
    const x = fixture();
    const old = await x.fresh().load();
    x.faults.deny = true;
    await expect(x.fresh().reserve(old, prior)).rejects.toBeInstanceOf(RetryPersistenceUnavailable);
    x.faults.deny = false;
    await expect(
      x
        .fresh(() => {
          throw new Error("signed window ended");
        })
        .reserve(old, prior),
    ).rejects.toBeInstanceOf(RetryPersistenceUnavailable);
    expect((await x.fresh().load()).preceding).toBeNull();
  });
});
