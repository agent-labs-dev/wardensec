import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { canonicalJson } from "../statement.js";
import { drill, sealed } from "./__fixtures__/drill-runs.js";
import { measure } from "./measure.js";
import { DrillRefused } from "./refusals.js";
import { scriptCounts, scriptSha256 } from "./script.js";
import { drillStatementSha256, leafPaths, leaks, STATEMENT_SOURCES, STATEMENT_STRINGS } from "./statement.js";

vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// The statement built from recorded runs: its fields, that every field has a read behind it, that no count defaults
// when a read is missing, that it names no account, ARN, user or licence, and one fixture run pinned byte for byte so
// the verifier and the site can be built against the same shape.

const EXAMPLE = new URL("./__fixtures__/statement-example.json", import.meta.url);

describe("the statement of a recorded run", () => {
  it("is the pinned example, but the order's record hash, which carries a fresh signature each run", async () => {
    const d = await sealed({ defend: "on", seen: { miss: ["role-03"] }, act: { hold: { "user-06": "budget" } } });
    const pinned = JSON.parse(readFileSync(EXAMPLE, "utf8")) as typeof d.st;
    expect(d.st.order.record_sha256).toBe(d.view.body_sha256);
    const st = { ...d.st, order: { ...d.st.order, record_sha256: pinned.order.record_sha256 } };
    expect(canonicalJson(st)).toBe(canonicalJson(pinned));
  });

  it("has the design's fields and no others", async () => {
    const { st } = await sealed({ defend: "on" });
    expect(Object.keys(st).sort()).toEqual(
      [
        "schema",
        "id",
        "subject",
        "release",
        "hosting",
        "drill",
        "order",
        "defend",
        "window",
        "steps",
        "caller",
        "first_notice_s",
        "other_acts",
        "cleanup",
        "coverage",
        "open_findings",
        "validity",
      ].sort(),
    );
    expect(Object.keys(st.steps[0] ?? {}).sort()).toEqual(
      [
        "move",
        "made",
        "refused_by_your_controls",
        "seen",
        "first_seen_s",
        "worst_seen_s",
        "contained",
        "median_contained_s",
        "worst_contained_s",
        "held_for_a_person",
        "held_reasons",
      ].sort(),
    );
    expect(st.steps.map((s) => s.move)).toEqual(["read", "user", "key", "role"]);
  });

  it("binds the order: its id and drill hash are the signed order's run id and pack", async () => {
    const d = await sealed({ defend: "on" });
    expect(d.st.id).toBe(d.view.order.run_id);
    expect(d.st.drill.sha256).toBe(d.view.order.pack_sha256);
    expect(d.st.drill.sha256).toBe(scriptSha256());
    expect(d.st.order.record_sha256).toBe(d.view.body_sha256);
  });

  it("adds up: each move's made and refused are the script's count, and seen and contained never pass made", async () => {
    for (const o of [{ defend: "on" as const }, { defend: "on" as const, seen: { miss: ["key-01"] } }]) {
      const { st } = await sealed(o);
      const counts = scriptCounts();
      for (const s of st.steps) {
        expect(s.made + s.refused_by_your_controls).toBe(counts[s.move]);
        expect(s.seen).toBeLessThanOrEqual(s.made);
        if (s.contained !== null) expect(s.contained + (s.held_for_a_person ?? 0)).toBeLessThanOrEqual(s.made);
      }
      expect(Date.parse(st.window.first_move)).toBeLessThanOrEqual(Date.parse(st.window.last_move));
      expect(Date.parse(st.window.last_move)).toBeLessThanOrEqual(Date.parse(st.window.ended));
      expect(Date.parse(st.validity.expires) - Date.parse(st.validity.issued)).toBe(90 * 86_400_000);
      expect(() => canonicalJson(st)).not.toThrow();
    }
  });

  it("names no account, ARN, user, key or licence", async () => {
    const d = await sealed({ defend: "on" });
    const text = canonicalJson(d.st);
    expect(text).not.toMatch(/arn:|111122223333|wd-drill-|AKIA|AWSReservedSSO|alice/);
    expect(leaks(d.st, [])).toEqual([]);
    expect(leaks({ ...d.st, subject: { domain: "arn:aws:iam::111122223333:root" } }, [])).toEqual([
      "subject.domain does not read as its field",
    ]);
    expect(leaks({ ...d.st, id: "lic00001" }, ["lic00001"])).toEqual(["a private value"]);
  });

  it("allows only what each field says: every string matches its own field's pattern or list", async () => {
    const d = await sealed({ defend: "on", act: { hold: { "user-06": "budget" } } });
    expect(leaks(d.st, [])).toEqual([]);
    expect(Object.keys(STATEMENT_STRINGS).every((p) => p in STATEMENT_SOURCES)).toBe(true);
    const step = d.st.steps[1] as (typeof d.st.steps)[number];
    const steps = (reasons: string[]) => [d.st.steps[0], { ...step, held_reasons: reasons }, ...d.st.steps.slice(2)];
    expect(leaks({ ...d.st, steps: steps(["budget"]) }, [])).toEqual([]);
    // A reason outside the verifier's list, an ARN in a free field, a name where an order id goes.
    expect(leaks({ ...d.st, steps: steps(["arn:aws:iam::111122223333:user/alice"]) }, [])).toEqual([
      "steps[].held_reasons[] does not read as its field",
    ]);
    expect(leaks({ ...d.st, steps: steps(["wd_drill_x"]) }, [])).toEqual([
      "steps[].held_reasons[] does not read as its field",
    ]);
    const orders = [{ ...(d.st.defend.orders[0] as object), id: "wd-drill-q4m8x2k7" }];
    expect(leaks({ ...d.st, defend: { ...d.st.defend, orders } }, [])).toEqual([
      "defend.orders[].id does not read as its field",
    ]);
    expect(leaks({ ...d.st, note: "anything" }, [])).toEqual(["a string at note"]);
  });
});

describe("no count without a read", () => {
  it("lists a read behind every field of a statement, Defend on and off", async () => {
    for (const st of [(await sealed({ defend: "on" })).st, (await sealed({ defend: "off" }, "detection_only")).st]) {
      const missing = [...new Set(leafPaths(st))].filter((p) => !(p in STATEMENT_SOURCES));
      expect(missing).toEqual([]);
    }
  });

  it("refuses to measure when Watch's findings, Warden's notices or Defend's ledger were not read", async () => {
    const d = await drill({ defend: "on" });
    const unread = { read_at: null, unread: "AccessDenied" } as const;
    for (const over of [{ findings: unread }, { notices: unread }, { defend: unread }, { defend: null }]) {
      const e = (() => {
        try {
          measure({ ...d.records, ...over } as never, d.r.names, true);
        } catch (x) {
          return x;
        }
        return null;
      })();
      expect(e).toBeInstanceOf(DrillRefused);
      expect((e as DrillRefused).refusals[0]?.code).toBe("record_unread");
    }
  });

  it("refuses to measure a move CloudTrail has not delivered yet", async () => {
    const d = await drill({ defend: "on" });
    const trail = d.records.trail;
    if (trail.read_at === null) throw new Error("unread");
    const short = { ...trail, items: trail.items.filter((e) => e.eventName !== "CreateRole") };
    expect(() => measure({ ...d.records, trail: short }, d.r.names, true)).toThrow(/record_unread/);
  });

  it("hashes the canonical statement", async () => {
    const { st } = await sealed({ defend: "on" });
    expect(drillStatementSha256(st)).toBe(drillStatementSha256(JSON.parse(JSON.stringify(st))));
  });
});
