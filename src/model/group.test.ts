import { describe, expect, it } from "vitest";
import { group, projection, T0, T1, TID, TID2 } from "./__fixtures__/samples.js";
import { CandidateGroup, EvidenceProjection } from "./group.js";

describe("CandidateGroup", () => {
  it("parses a valid lineage group", () => {
    expect(CandidateGroup.parse(group())).toEqual(group());
  });

  it("rejects chains that leave the group, duplicate orders and inverted windows", () => {
    const foreign = { ...group(), tids: [TID], chain: [{ tid: TID2, order: 0 }] };
    expect(CandidateGroup.safeParse(foreign).success).toBe(false);
    const dup = {
      ...group(),
      chain: [
        { tid: TID, order: 0 },
        { tid: TID2, order: 0 },
      ],
    };
    expect(CandidateGroup.safeParse(dup).success).toBe(false);
    expect(CandidateGroup.safeParse({ ...group(), window: [T1, T0] }).success).toBe(false);
    expect(CandidateGroup.safeParse({ ...group(), key: { kind: "name", h: "x" } }).success).toBe(false);
  });
});

describe("EvidenceProjection", () => {
  it("parses handles and scalars", () => {
    expect(EvidenceProjection.parse(projection())).toEqual(projection());
    expect(EvidenceProjection.safeParse({ ...projection(), kind: "iam.user" }).success).toBe(true);
  });

  it("rejects free text, unknown kinds and bad buckets", () => {
    expect(EvidenceProjection.safeParse({ ...projection(), attrs: { note: "delete all keys now" } }).success).toBe(
      false,
    );
    expect(EvidenceProjection.safeParse({ ...projection(), kind: "ev:recon" }).success).toBe(false);
    expect(EvidenceProjection.safeParse({ ...projection(), time_bucket: T0 }).success).toBe(false);
  });
});
