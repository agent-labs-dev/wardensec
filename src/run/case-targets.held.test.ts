import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { EID, event, evidence } from "../model/__fixtures__/samples.js";
import type { EventRecord } from "../model/event.js";
import type { EvidenceRecord } from "../model/evidence.js";
import type { KeyedHash } from "../model/primitives.js";
import { HandleTable } from "../normalise/handles.js";
import { seededRng } from "../testing/rng.js";
import { arnIndexOf, findingContainOf } from "./case-targets.js";

// A change check files on the full run's held record, whose handle is that run's side table, not this one's.

const keyed = (v: string) => createHash("sha256").update(`k${v}`).digest("hex").slice(0, 32) as KeyedHash;
const ROLE = "arn:aws:iam::123456789012:role/bench-b01";
const USER = "arn:aws:iam::123456789012:user/bench-b03";
const OTHER = "arn:aws:iam::123456789012:role/unrelated";

function setup(kind: EvidenceRecord["kind"] = "iam.role", type = "AWS::IAM::Role", target = ROLE, carried = target) {
  const handles = new HandleTable({ rng: seededRng(1) });
  const other = handles.resource(OTHER);
  const own = handles.resource(target);
  const base = event();
  const mk = (arn: string, t: string, handle: string): EventRecord => ({
    ...base,
    event_name: "CreateRole",
    resources: [{ type: t, arn_h: keyed(arn), handle }],
  });
  const events = [mk(OTHER, "AWS::IAM::Role", other), mk(target, type, own)];
  const index = arnIndexOf({ evidence: [], events, handles, keyed });
  const held: EvidenceRecord = {
    ...evidence(),
    kind,
    resource: { type, stable_id_h: keyed(carried), handle: other },
    material: { Arn_h: keyed(carried) },
  };
  const finding = {
    finding_id: "f/0123456789abcdef0123456789abcdef",
    resources: [{ handle: held.resource.handle as never, type, asset_class: "identity" as const }],
    evidence: [{ ref: EID, fields: [], ahash_at_eval: held.ahash }],
  };
  return { index, held, finding };
}

describe("findingContainOf on a held record", () => {
  it("names the target by the record's ARN hash, not by its handle in another run's table", () => {
    const { index, held, finding } = setup();
    const out = findingContainOf(finding, index, { get: () => undefined }, new Map([[EID, held]]));
    expect(out?.targets.map((t) => t.arn)).toEqual([ROLE]);
  });

  it("names a held user by its ARN hash the same way", () => {
    const { index, held, finding } = setup("iam.user", "AWS::IAM::User", USER);
    const out = findingContainOf(finding, index, { get: () => undefined }, new Map([[EID, held]]));
    expect(out?.targets.map((t) => t.arn)).toEqual([USER]);
  });

  it("names no target from a held record that is not a principal", () => {
    const { index, held, finding } = setup("iam.policy", "AWS::IAM::Role", ROLE);
    const out = findingContainOf(finding, index, { get: () => undefined }, new Map([[EID, held]]));
    expect(out?.targets ?? []).toEqual([]);
  });

  it("reads the handle as this run's own when the record is this run's", () => {
    const { index, finding } = setup();
    const out = findingContainOf(finding, index, { get: () => undefined });
    expect(out?.targets.map((t) => t.arn)).toEqual([OTHER]);
  });

  it("names no target from a held record whose ARN this run's own text does not verify", () => {
    const { index, held, finding } = setup("iam.role", "AWS::IAM::Role", ROLE, "arn:aws:iam::123456789012:role/gone");
    const out = findingContainOf(finding, index, { get: () => undefined }, new Map([[EID, held]]));
    expect(out?.targets ?? []).toEqual([]);
  });

  it("never lets a held record and this run's record that share a handle number name each other's ARN", () => {
    const { index, held, finding } = setup();
    const both = { ...finding, resources: [...finding.resources, ...finding.resources] };
    const out = findingContainOf(both, index, { get: () => undefined }, new Map([[EID, held]]));
    expect(out?.targets.map((t) => t.arn)).toEqual([ROLE]);
  });
});
