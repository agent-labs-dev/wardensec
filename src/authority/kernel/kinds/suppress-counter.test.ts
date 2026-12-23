import { describe, expect, it } from "vitest";
import { readSuppress } from "./exceptions.js";
import type { JsonObject } from "./read.js";

// The contested proposal's tick box is a field of the signed `suppress` body. It is optional, it is only ever the
// boolean true, and the body stays closed to every other field.

const T0 = Date.UTC(2026, 9, 3, 12, 0, 0);
const H = (c: string) => c.repeat(64);

function own(over: Record<string, unknown> = {}): JsonObject {
  return {
    target: { rule_id: "V-013a", fingerprint: H("a"), ahash: H("b"), max_severity: "high", finding_id: "1111111111" },
    reason: "Known batch job",
    expires: "2026-10-10T12:00:00Z",
    effect: {},
    ...over,
  } as JsonObject;
}

describe("a suppress body's read_counter_evidence", () => {
  it("is read with or without the field, and the field never changes what the record suppresses", () => {
    const plain = readSuppress(own(), T0);
    const ticked = readSuppress(own({ read_counter_evidence: true }), T0);
    expect(plain).not.toBeNull();
    expect(ticked).toEqual(plain);
  });

  it("refuses the field when it is anything but true", () => {
    for (const v of [false, "true", 1, null, "yes"]) {
      expect(readSuppress(own({ read_counter_evidence: v }), T0), String(v)).toBeNull();
    }
  });

  it("stays closed to every other extra field", () => {
    expect(readSuppress(own({ read_counter_ack: true }), T0)).toBeNull();
    expect(readSuppress(own({ read_counter_evidence: true, extra: 1 }), T0)).toBeNull();
  });
});
