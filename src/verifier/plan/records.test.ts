import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { canon } from "../../authority/kernel/canon.js";
import { parseActRequest } from "../parse.js";
import {
  CAP_KEYS,
  MAX_PLAN_BODY_BYTES,
  PLAN_ACTION_IDS,
  parsePlan,
  planCaps,
  type ResponsePlan,
  readResponsePlan,
} from "./records.js";

// The response plan's strict records, held to the recorded vectors written by Python (__vectors__/make-plans.py), not
// to this code's own output: every valid plan parses, and every refused one is refused as `schema` at the recorded
// path.

interface Vector {
  name: string;
  record: string;
  text: string;
  expect: { ok: boolean; path?: string; detail?: string };
}
const DIR = join(import.meta.dirname, "__vectors__", "plans");
const VECTORS: Vector[] = readdirSync(DIR)
  .filter((f) => f.endsWith(".json"))
  .sort()
  .map((f) => JSON.parse(readFileSync(join(DIR, f), "utf8")) as Vector);
const swarm = (): ResponsePlan => JSON.parse((VECTORS[0] as Vector).text) as ResponsePlan;

describe("the response plan record", () => {
  it("parses every valid recorded plan and refuses every other at its recorded path", () => {
    expect(VECTORS.filter((v) => v.record === "plan" && v.expect.ok)).toHaveLength(2);
    for (const v of VECTORS) {
      const r = parsePlan(v.text);
      if (v.record === "plan_words_mismatch" || v.expect.ok) expect(r.ok, v.name).toBe(true);
      else
        expect(r, v.name).toEqual({
          ok: false,
          reason: "schema",
          path: v.expect.path,
          ...(v.expect.detail && { detail: v.expect.detail }),
        });
    }
  });

  it("reads a parsed value the same as its stored text", () => {
    const p = swarm();
    expect(readResponsePlan(p)).toEqual({ ok: true, value: p });
    expect(parsePlan(canon(p)).ok).toBe(true);
  });

  it("refuses an unknown field at any depth, so no narrative rides along", () => {
    const where: [string, (p: Record<string, unknown> & ResponsePlan) => void][] = [
      ["plan.steps[1].facts.narrative", (p) => Object.assign(p.steps[1]?.facts as object, { narrative: "x" })],
      ["plan.steps[0].dry_run.note", (p) => Object.assign(p.steps[0]?.dry_run as object, { note: "x" })],
      ["plan.follow.reason", (p) => Object.assign(p.follow as object, { reason: "x" })],
      ["plan.caps.model_score", (p) => Object.assign(p.caps as object, { model_score: 1 })],
    ];
    for (const [path, mut] of where) {
      const p = swarm() as Record<string, unknown> & ResponsePlan;
      mut(p);
      expect(readResponsePlan(p), path).toEqual({ ok: false, reason: "schema", path });
    }
  });

  it("holds every linked, unconfirmed or critical step out of the now waiting step, whatever else the step says", () => {
    for (const [i, field, value] of [
      [3, "entry", "linked"],
      [3, "evidence", "unconfirmed"],
      [2, "class", "critical"],
    ] as const) {
      for (const k of [0, 1]) {
        const p = swarm() as unknown as { steps: Record<string, unknown>[] };
        const s = p.steps[k] as Record<string, unknown>;
        s[field] = value;
        if (field === "evidence") s.caveats = [...(s.caveats as string[]), "evidence_unconfirmed"];
        const r = readResponsePlan(p as never);
        expect(r.ok, `${i} ${field} on step ${k}`).toBe(false);
      }
    }
  });

  it("counts caps from the steps: created targets never count toward the unheld cap", () => {
    const p = swarm();
    expect(planCaps(p.steps, p.follow)).toEqual(p.caps);
    expect(Object.keys(p.caps).sort()).toEqual([...CAP_KEYS].sort());
    const s0 = p.steps[0];
    expect(s0?.tranche === "now" && s0.facts.created !== undefined).toBe(true);
    expect(p.caps.unheld_steps).toBe(1);
  });

  it("names the containment and listener policy actions", () => {
    expect(PLAN_ACTION_IDS).toHaveLength(17);
    expect(PLAN_ACTION_IDS).toContain("aws.ecs.task.isolate");
    expect(PLAN_ACTION_IDS).toContain("aws.elbv2.listener.set_tls_policy");
    expect(new Set(PLAN_ACTION_IDS).size).toBe(PLAN_ACTION_IDS.length);
  });

  it("refuses a body over 160 KiB, and a plan body is never an action", () => {
    const big = swarm() as unknown as { preview: string[] };
    big.preview = Array.from({ length: 1000 }, (_, i) => `${i} ${"x".repeat(200)}`);
    expect(Buffer.byteLength(canon(big), "utf8")).toBeGreaterThan(MAX_PLAN_BODY_BYTES);
    expect(readResponsePlan(big as never)).toEqual({ ok: false, reason: "schema", path: "plan" });
    const asAct = parseActRequest(canon({ body: swarm(), sigs: [] }));
    expect(asAct).toEqual({ ok: false, reason: "schema", path: "request.body.ctx" });
  });
});
