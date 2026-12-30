import { describe, expect, it } from "vitest";
import type { EventRecord, EvidenceRecord, Finding } from "../../model/index.js";
import { ACCOUNT, baseInput, healthyReceipts, receipt } from "../__fixtures__/estate.js";
import { BUCKET_NAME, h, healthyEvidence, tamperEvent, trailBucketRecord } from "../__fixtures__/V-002.js";
import { HELD_MAX_AGE_HOURS } from "../checks.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { V002 } from "./V-002.js";

// An hourly check reads no inventory: V-002's tamper checks resolve the trail, its bucket and key, the detector and the
// cluster against the held full run's state, as V-003 and V-027 do, so a write on the trail bucket is told as one. A
// target the held state does not know, or a held state that cannot be read, still files the call, unresolved.

const OPS = h("arn:aws:iam::123456789012:user/ops-a");
const lifecycle = (bucket: string) =>
  tamperEvent("PutBucketLifecycleConfiguration", {
    principal_h: OPS,
    resource: { type: "AWS::S3::Bucket", arn_h: h(`arn:aws:s3:::${bucket}`) },
    request: { "lifecycle.rules": 1, "lifecycle.expirationDays": 1 },
  });

function hourly(
  events: ReturnType<typeof lifecycle>[],
  held?: Input["held"],
  receipts = [receipt("cloudtrail-events")],
  evidence: EvidenceRecord[] = [],
): Finding[] {
  const input = baseInput({
    evidence,
    events,
    receipts,
    run: { run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMP", hub_account: ACCOUNT, profile: "log" },
    ...(held === undefined ? {} : { held }),
  });
  return runEngine([V002], buildRuleCtx(RuleCtxInput.parse(input)), "detect").findings;
}

const held = (evidence: EvidenceRecord[], status: "read" | "unreadable" = "read", age = 2): Input["held"] => ({
  status,
  run_id: status === "read" ? "01J9Q3ZK2M7HX8ABCDEFGHJKMN" : null,
  age_hours: status === "read" ? age : null,
  receipts: status === "read" ? healthyReceipts() : [],
  evidence: status === "read" ? evidence : [],
});

describe("V-002 tamper checks in an hourly check", () => {
  it("resolve the trail bucket from the held full run's state and cite that state's record", () => {
    const [f, ...rest] = hourly([lifecycle(BUCKET_NAME)], held(healthyEvidence()));
    expect(rest).toEqual([]);
    expect(f).toMatchObject({
      state: "NEW",
      facts: { check: "ev_bucket", target: "trail_bucket", state_age_hours: 2 },
    });
    const bucket = healthyEvidence().find((r) => r.kind === "s3.bucket") as EvidenceRecord;
    expect(f?.evidence.map((c) => c.ref)).toContain(bucket.eid);
  });

  it("file nothing for a lifecycle write on a bucket the held state knows is no trail's", () => {
    const app = trailBucketRecord({ name: "some-app-bucket" });
    expect(hourly([lifecycle("some-app-bucket")], held([...healthyEvidence(), app]))).toEqual([]);
    // A bucket made since the held run is not known there: the call is filed, unresolved.
    expect(hourly([lifecycle("some-app-bucket")], held(healthyEvidence()))[0]?.facts.check).toBe(
      "ev_bucket_unresolved",
    );
  });

  it("resolve nothing against a held state older than the checks allow: the call is filed, unresolved", () => {
    const app = trailBucketRecord({ name: "some-app-bucket" });
    const stale = held([...healthyEvidence(), app], "read", HELD_MAX_AGE_HOURS + 1);
    expect(hourly([lifecycle("some-app-bucket")], stale)[0]?.facts.check).toBe("ev_bucket_unresolved");
    const fresh = held([...healthyEvidence(), app], "read", HELD_MAX_AGE_HOURS);
    expect(hourly([lifecycle("some-app-bucket")], fresh)).toEqual([]);
  });

  it("still file the call, unresolved, when the held state cannot be read", () => {
    const [f] = hourly([lifecycle(BUCKET_NAME)], held([], "unreadable"));
    expect(f).toMatchObject({ state: "UNOBSERVED", facts: { check: "ev_bucket_unresolved", target: "unresolved" } });
  });

  describe("a write that decides who can reach the bucket", () => {
    const write = (name: string, bucket: string, request: EventRecord["request"] = {}) =>
      tamperEvent(name, {
        principal_h: OPS,
        source: "s3.amazonaws.com",
        resource: { type: "AWS::S3::Bucket", arn_h: h(`arn:aws:s3:::${bucket}`) },
        request: { bucketName_h: h(bucket), ...request },
      });

    it.each([
      ["PutBucketPolicy", "Trail bucket lifecycle or policy changed"],
      ["PutBucketAcl", "Trail bucket access settings changed"],
      ["PutBucketPublicAccessBlock", "Trail bucket access settings changed"],
      ["DeleteBucketPublicAccessBlock", "Trail bucket access settings changed"],
    ])("files %s on the trail's bucket and on no other", (name, title) => {
      const [f, ...rest] = hourly([write(name, BUCKET_NAME)], held(healthyEvidence()));
      expect(rest).toEqual([]);
      expect(f).toMatchObject({
        title,
        severity: { floor: "high" },
        facts: { check: "ev_bucket", event: name, target: "trail_bucket", by_deployer: false },
      });
      const app = trailBucketRecord({ name: "some-app-bucket" });
      expect(hourly([write(name, "some-app-bucket")], held([...healthyEvidence(), app]))).toEqual([]);
    });

    it("places a bucket no read listed by the name the trail delivers to", () => {
      const posture = [receipt("cloudtrail-events"), receipt("cloudtrail-posture")];
      expect(hourly([write("PutBucketPolicy", "made-today")], held(healthyEvidence()), posture)).toEqual([]);
      expect(hourly([write("PutBucketPolicy", "made-today")], held(healthyEvidence()))[0]?.facts.check).toBe(
        "ev_bucket_unresolved",
      );
      const unlisted = healthyEvidence().filter((r) => r.kind !== "s3.bucket");
      expect(hourly([write("PutBucketPolicy", BUCKET_NAME)], held(unlisted))[0]?.facts).toMatchObject({
        check: "ev_bucket",
        target: "trail_bucket",
      });
    });

    it("leaves a public access block alone once a later read shows it fully on", () => {
      const on = (observed_at: string) =>
        healthyEvidence().map((r) => (r.kind === "s3.bucket" ? ({ ...r, observed_at } as EvidenceRecord) : r));
      const call = write("PutBucketPublicAccessBlock", BUCKET_NAME);
      const at = (minutes: number) => new Date(Date.parse(call.time) + minutes * 60_000).toISOString();
      expect(hourly([call], held(on(at(5))))).toEqual([]);
      expect(hourly([call], held(on(at(-5))))).toHaveLength(1);
      expect(hourly([write("DeleteBucketPublicAccessBlock", BUCKET_NAME)], held(on(at(5))))).toHaveLength(1);
      // That read answers for the last write alone: the one before it may have opened the bucket.
      const again = { ...write("PutBucketPublicAccessBlock", BUCKET_NAME), time: at(2) } as EventRecord;
      expect(hourly([call, again], held(on(at(5)))).map((f) => f.evidence[0]?.ref)).toEqual([call.tid]);
      const refused = { ...call, error_code: "AccessDenied" } as EventRecord;
      expect(hourly([refused], held(on(at(5))))).toHaveLength(1);
    });

    it("knows the bucket of a trail made since the last full scan", () => {
      const made = healthyEvidence().flatMap((r) =>
        r.kind === "cloudtrail.trail"
          ? [{ ...r, material: { ...r.material, S3BucketName_h: h("made-today") } } as EvidenceRecord]
          : [],
      );
      const posture = [receipt("cloudtrail-events"), receipt("cloudtrail-posture")];
      for (const name of ["PutBucketPolicy", "DeleteBucketPolicy"])
        expect(hourly([write(name, "made-today")], held(healthyEvidence()), posture, made)[0]?.facts.check).toBe(
          "ev_bucket",
        );
    });
  });
});
