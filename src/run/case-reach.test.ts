import { describe, expect, it } from "vitest";
import type { EvidenceStore } from "../intel/store.js";
import { bucketOfArn, bucketReads, bucketReadsSentence } from "./case-reach.js";

const A = "111111111111";
const B = "222222222222";
const BUCKET = "arn:aws:s3:::payroll";

const data = (...extra: Record<string, unknown>[]) => ({
  FieldSelectors: [
    { Field: "eventCategory", Equals: ["Data"] },
    { Field: "resources.type", Equals: ["AWS::S3::Object"] },
    ...extra,
  ],
});
const arnStarts = (v: string) => ({ Field: "resources.ARN", StartsWith: [v] });
// A logging multi-Region trail in account A with these advanced selectors.
const trail = (selectors: unknown[], over: Record<string, unknown> = {}) => ({
  Status: { IsLogging: true },
  IsMultiRegionTrail: true,
  AdvancedEventSelectors: selectors,
  ...over,
});

function store(trails: Record<string, unknown>[], opts: { bucketAccount?: string | null; trailAccount?: string } = {}) {
  const evidence = new Map<string, unknown>(
    trails.map((m, i) => [
      `e/t${i}`,
      { material: m, source: { account: opts.trailAccount ?? A, region: "eu-west-1" } },
    ]),
  );
  if (opts.bucketAccount !== null)
    evidence.set("e/b", { material: {}, source: { account: opts.bucketAccount ?? A }, resource: { handle: "h-b" } });
  const byKind = new Map<string, string[]>([["s3.bucket", opts.bucketAccount === null ? [] : ["e/b"]]]);
  if (trails.length > 0)
    byKind.set(
      "cloudtrail.trail",
      trails.map((_, i) => `e/t${i}`),
    );
  return { evidence, byKind } as unknown as EvidenceStore;
}
const state = (trails: Record<string, unknown>[], opts?: Parameters<typeof store>[1], arn = BUCKET) =>
  bucketReads(store(trails, opts), arn, "h-b").state;

describe("whether a trail records object reads of a reachable bucket", () => {
  it("reads only S3 bucket ARNs", () => {
    expect(bucketOfArn("arn:aws:s3:::payroll")).toBe("payroll");
    expect(bucketOfArn("arn:aws-us-gov:s3:::payroll")).toBe("payroll");
    expect(bucketOfArn("arn:aws:s3:::payroll/*")).toBeNull();
    expect(bucketOfArn("arn:aws:kms:eu-west-1:111111111111:key/x")).toBeNull();
  });

  it("counts the usual StartsWith prefix, all buckets, and the partition's own prefix, and cites the trail", () => {
    expect(bucketReads(store([trail([data(arnStarts("arn:aws:s3:::payroll/"))])]), BUCKET, "h-b")).toEqual({
      state: "selected",
      trails: ["e/t0"],
    });
    expect(state([trail([data()])])).toBe("selected");
    expect(state([trail([data(arnStarts("arn:aws:s3"))])])).toBe("selected");
    const gov = "arn:aws-us-gov:s3:::payroll";
    expect(state([trail([data(arnStarts("arn:aws-us-gov:s3:::payroll/"))])], {}, gov)).toBe("selected");
    expect(state([trail([data(arnStarts("arn:aws:s3:::payroll/"))])], {}, gov)).toBe("not_selected");
  });

  it("never counts a selector for other buckets, and only some objects is not all of them", () => {
    expect(state([trail([data(arnStarts("arn:aws:s3:::builds/"))])])).toBe("not_selected");
    expect(state([trail([data(arnStarts("arn:aws:s3:::payroll/logs/"))])])).toBe("undecidable");
    expect(state([trail([data({ Field: "resources.ARN", Equals: ["arn:aws:s3:::payroll/key.csv"] })])])).toBe(
      "undecidable",
    );
    expect(state([trail([data({ Field: "resources.ARN", NotStartsWith: ["arn:aws:s3:::payroll/"] })])])).toBe(
      "undecidable",
    );
  });

  it("does not count write-only selectors as recording reads", () => {
    expect(state([trail([data({ Field: "readOnly", Equals: ["false"] })])])).toBe("not_selected");
    expect(state([trail([data({ Field: "readOnly", Equals: ["true"] })])])).toBe("selected");
    expect(
      state([
        trail([], { EventSelectors: [{ ReadWriteType: "WriteOnly", DataResources: [{ Type: "AWS::S3::Object" }] }] }),
      ]),
    ).toBe("not_selected");
  });

  it("leaves event-name narrowing and hashed basic selectors undecided", () => {
    expect(state([trail([data({ Field: "eventName", Equals: ["PutObject"] })])])).toBe("undecidable");
    expect(
      state([trail([], { EventSelectors: [{ ReadWriteType: "All", DataResources: [{ Type: "AWS::S3::Object" }] }] })]),
    ).toBe("undecidable");
  });

  it("counts a trail only where it reaches: its account or organization, and every Region", () => {
    expect(state([trail([data()], { IsMultiRegionTrail: false })])).toBe("undecidable");
    expect(state([trail([data()])], { trailAccount: B })).toBe("not_selected");
    expect(state([trail([data()], { IsOrganizationTrail: true })], { trailAccount: B })).toBe("selected");
    expect(state([trail([data()])], { bucketAccount: null })).toBe("undecidable");
  });

  it("says not read when a trail or its status was not read, never yes or no, and skips trails not logging", () => {
    expect(state([trail([data()], { Status: undefined })])).toBe("unread");
    expect(state([trail([data()], { Status: undefined }), trail([data(arnStarts("arn:aws:s3:::builds/"))])])).toBe(
      "unread",
    );
    expect(state([])).toBe("unread");
    expect(state([trail([data()], { Status: { IsLogging: false } })])).toBe("not_selected");
    // A proof from one trail stands whatever another trail's read.
    expect(state([trail([data()], { Status: undefined }), trail([data()])])).toBe("selected");
  });

  it("names the bucket in every sentence", () => {
    for (const s of ["selected", "not_selected", "undecidable", "unread"] as const)
      expect(bucketReadsSentence(s, { estate: "payroll" })).toContainEqual({ estate: "payroll" });
  });
});
