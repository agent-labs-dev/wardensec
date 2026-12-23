import { describe, expect, it } from "vitest";
import { BASELINE_DIMENSIONS, USE_TIERS } from "../../../model/aggregates.js";
import { UaClass } from "../../../model/event.js";
import { HOUR, keeperId, Ledger, newKey, type Placed } from "../../../testing/authority-ledger.js";
import { KIND_CLASSES } from "../body.js";
import { type FoldState, fold } from "../fold.js";
import type { Json } from "../strictjson.js";
import {
  ACCEPT_DIMENSIONS,
  ACCEPT_TIERS,
  ACCEPT_UA_CLASSES,
  acceptInForce,
  BASELINE_ACCEPT_MS,
  readBaselineAccept,
} from "./baseline-accept.js";
import type { JsonObject } from "./read.js";

// `baseline.accept` is quiet, names one principal, one dimension and one value in that dimension's own closed form, and
// teaches for 400 days from its signing.

const K1 = keeperId(1);
const P = "0123456789abcdef0123456789abcdef";
const CREATED = Date.parse("2026-10-22T09:00:00Z");
const body = (over: Record<string, Json> = {}): Record<string, Json> => ({
  principal_h: P,
  dimension: "network",
  value: "fedcba9876543210fedcba9876543210",
  cites: ["f/2bWkFqL7nR"],
  reason: "The new office network",
  ...over,
});

describe("baseline.accept", () => {
  it("is quiet, and its vocabularies are the scanner's", () => {
    expect(KIND_CLASSES["baseline.accept"]).toEqual(["quiet"]);
    expect([...ACCEPT_DIMENSIONS]).toEqual([...BASELINE_DIMENSIONS]);
    expect([...ACCEPT_UA_CLASSES]).toEqual([...UaClass.options]);
    expect([...ACCEPT_TIERS]).toEqual([...USE_TIERS]);
  });

  it("reads one value of one dimension, for 400 days from its signing", () => {
    const a = readBaselineAccept(body() as JsonObject, CREATED);
    expect(a).toMatchObject({ principal_h: P, dimension: "network", expires_ms: CREATED + BASELINE_ACCEPT_MS });
    expect(a !== null && acceptInForce(a, CREATED + BASELINE_ACCEPT_MS - 1)).toBe(true);
    expect(a !== null && acceptInForce(a, CREATED + BASELINE_ACCEPT_MS)).toBe(false);
    for (const [dimension, value] of [
      ["region", "eu-west-1"],
      ["api_family", "iam:mint"],
      ["ua_class", "terraform"],
      ["hour", "167"],
      ["tier", "funds"],
    ] as const) {
      expect(readBaselineAccept(body({ dimension, value }) as JsonObject, CREATED), dimension).not.toBeNull();
    }
  });

  it("refuses an ARN, a value of another dimension, an unknown dimension, extra fields and empty citations", () => {
    for (const bad of [
      body({ principal_h: "arn:aws:iam::123456789012:user/alice" }),
      body({ dimension: "region", value: "fedcba9876543210fedcba9876543210" }),
      body({ dimension: "hour", value: "168" }),
      body({ dimension: "ua_class", value: "curl/8.0" }),
      body({ dimension: "everything", value: "x" }),
      body({ cites: [] }),
      body({ cites: ["f/2bWkFqL7nR", "f/2bWkFqL7nR"] }),
      body({ expires: "2030-01-01T00:00:00Z" }),
      body({ reason: "" }),
    ]) {
      expect(readBaselineAccept(bad as JsonObject, CREATED), JSON.stringify(bad)).toBeNull();
    }
  });

  it("folds: applied after its quiet lock, refused when malformed", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const run = (): FoldState => fold(L.input(), L.now());
    const decision = (s: FoldState, p: Placed) => s.decisions.find((d) => d.body_sha256 === p.body_sha256);
    const p = L.put("baseline.accept", K1, body(), { key: a });
    expect(decision(run(), p)?.cls).toBe("quiet");
    expect(run().intel_records.baseline_accepts).toEqual([]);
    const bad = L.put("baseline.accept", K1, body({ dimension: "network", value: "us-east-1" }), {
      key: a,
      refused: true,
    });
    expect(run().refused.find((r) => r.body_sha256 === bad.body_sha256)?.reason).toBe("bad_body");
    L.wait(13 * HOUR);
    const applied = run().intel_records.baseline_accepts;
    expect(applied).toHaveLength(1);
    expect(applied[0]).toMatchObject({ principal_h: P, dimension: "network" });
  });
});
