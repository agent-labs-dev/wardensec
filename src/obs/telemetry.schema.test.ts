import { gunzipSync, gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { z } from "zod";
import { CollectorId } from "../model/receipt.js";
import type { PersistStep } from "../state/persist.js";
import { baseDraft, cellTiming, largeDraft, REFERENCE_ESTATE, span, ulid } from "./__fixtures__/telemetry.js";
import { CAPS } from "./bounded.js";
import { errorInfo } from "./errors.js";
import { ID_PATTERNS } from "./fields.js";
import { CELL_STATUSES } from "./labels.js";
import {
  buildTelemetry,
  decodeTelemetry,
  ErrorInfoWire,
  encodeTelemetry,
  errorInfoWire,
  fitTelemetry,
  Hist,
  PERSIST_SPAN_STEPS,
  RunTelemetry,
  ScopeVector,
  SPAN_NAMES,
  Span,
  schemaIssue,
  TELEMETRY_MAX_BYTES,
  TELEMETRY_RAW_MAX_BYTES,
} from "./telemetry.js";

// The run telemetry record (.1): strict, closed, and under 1 MiB for the reference estate.

const built = () => buildTelemetry(baseDraft(), { scopeSize: 0 });

// Every string the record may hold has a fixed grammar: an id, a timestamp, a closed token or a hash. None has a
// space, a control, a quote or a bracket, so no free text can hide in one.
const SAFE_STRING = /^[A-Za-z0-9._:/+-]{1,128}$/;

function strings(value: unknown, out: string[] = []): string[] {
  if (typeof value === "string") out.push(value);
  else if (Array.isArray(value)) for (const v of value) strings(v, out);
  else if (value !== null && typeof value === "object") {
    for (const [k, v] of Object.entries(value)) {
      out.push(k);
      strings(v, out);
    }
  }
  return out;
}

describe("RunTelemetry: shape", () => {
  it("a minimal built record is valid", () => {
    expect(RunTelemetry.safeParse(built()).success).toBe(true);
  });

  it("refuses an unknown key at the top and inside", () => {
    expect(RunTelemetry.safeParse({ ...built(), note: "x" }).success).toBe(false);
    const t = built();
    expect(RunTelemetry.safeParse({ ...t, memory: { ...t.memory, extra: 1 } }).success).toBe(false);
    const own = JSON.parse(`{"__proto__": 1}`) as object;
    expect(
      RunTelemetry.safeParse({ ...t, collect: { ...t.collect, status: { ...t.collect.status, ...own } } }).success,
    ).toBe(false);
  });

  it("holds the fixed fields to their literals", () => {
    expect(RunTelemetry.safeParse({ ...built(), v: 2 }).success).toBe(false);
    expect(RunTelemetry.safeParse({ ...built(), instance_id: "a2b3c4d5" }).success).toBe(true);
    expect(RunTelemetry.safeParse({ ...built(), instance_id: "Other/1" }).success).toBe(false);
  });

  it("refuses free text in every kind of string field", () => {
    const t = built();
    const bad: object[] = [
      { ...t, run_id: "run-1" },
      { ...t, trace_id: "0".repeat(32) },
      { ...t, release: "rel ease" },
      { ...t, rulepack_version: "1.0 ; drop" },
      { ...t, image_digest: "sha256:abc" },
      { ...t, started: "2026-10-01 03:00:00" },
      { ...t, started: "2026-10-01T03:00:00+01:00" },
      { ...t, profile: "Full" },
      { ...t, license: { ...t.license, kid: "wd1 key" } },
      { ...t, integrity: { ...t.integrity, rc: { ...t.integrity.rc, prev16: "XYZ" } } },
    ];
    for (const b of bad) expect(RunTelemetry.safeParse(b).success).toBe(false);
  });

  it("closed-key counts carry every key of their domain, and no other", () => {
    const t = built();
    const { OK: _ok, ...missing } = t.collect.status;
    expect(RunTelemetry.safeParse({ ...t, collect: { ...t.collect, status: missing } }).success).toBe(false);
    expect(Object.keys(t.collect.status)).toEqual([...CELL_STATUSES]);
    expect(Object.keys(t.collect.by_collector)).toEqual([...CollectorId.options]);
  });

  it("a scope vector has one status slot per collector, each a status index or -1", () => {
    const row = {
      account: "123456789012",
      region: "eu-west-1",
      cluster: null,
      status_by_collector: CollectorId.options.map(() => 0),
      expected: 1,
      ok: 1,
      worst: "OK",
      error_class: null,
    };
    expect(ScopeVector.safeParse(row).success).toBe(true);
    expect(ScopeVector.safeParse({ ...row, status_by_collector: [0] }).success).toBe(false);
    expect(ScopeVector.safeParse({ ...row, status_by_collector: row.status_by_collector.map(() => -2) }).success).toBe(
      false,
    );
    expect(
      ScopeVector.safeParse({ ...row, status_by_collector: row.status_by_collector.map(() => CELL_STATUSES.length) })
        .success,
    ).toBe(false);
    expect(ScopeVector.safeParse({ ...row, account: "12345678901a" }).success).toBe(false);
  });

  it("a histogram has one count per bucket plus the overflow bucket", () => {
    const ok = { b: "ttx_s", c: new Array(15).fill(0), sum: 0, n: 0 };
    expect(Hist.safeParse(ok).success).toBe(true);
    expect(Hist.safeParse({ ...ok, c: new Array(14).fill(0) }).success).toBe(false);
    expect(Hist.safeParse({ ...ok, b: "made_up" }).success).toBe(false);
    expect(Hist.safeParse({ ...ok, sum: Number.POSITIVE_INFINITY }).success).toBe(false);
  });

  it("span names and attributes are closed", () => {
    const s = span(1, "cell", 5);
    expect(Span.safeParse(s).success).toBe(true);
    expect(Span.safeParse({ ...s, name: "collect.made-up" }).success).toBe(false);
    expect(Span.safeParse({ ...s, attrs: { ...s.attrs, message: 1 } }).success).toBe(false);
    expect(Span.safeParse({ ...s, attrs: { account: "acct" } }).success).toBe(false);
    expect(Span.safeParse({ ...s, attrs: { collector: "iam; drop" } }).success).toBe(false);
    expect(Span.safeParse({ ...s, attrs: { cells_elided: 4 } }).success).toBe(true);
    expect(SPAN_NAMES).toContain("collect.iam");
    expect(SPAN_NAMES).toContain("persist.manifest");
    expect(SPAN_NAMES).toContain("investigate.phase_b");
  });

  it("the persist span names are the persist steps, both ways", () => {
    type Missing = Exclude<PersistStep, (typeof PERSIST_SPAN_STEPS)[number]>;
    const none: Missing[] = [];
    expect(none).toEqual([]);
    expect(new Set(PERSIST_SPAN_STEPS).size).toBe(PERSIST_SPAN_STEPS.length);
  });
});

describe("ErrorInfo on the wire", () => {
  it("carries the closed record and never the message or own properties", () => {
    const e = Object.assign(new Error("bucket secret-payroll-0042 denied"), {
      name: "AccessDenied",
      BucketName: "secret-payroll-0042",
      $metadata: { httpStatusCode: 403, requestId: "ABCDEF0123456789" },
    });
    const wire = errorInfoWire(errorInfo(e));
    expect(ErrorInfoWire.safeParse(wire).success).toBe(true);
    expect(JSON.stringify(wire)).not.toContain("secret");
    expect(wire.error_class).toBe("access_denied");
    expect(wire.code.len).toBe("AccessDenied".length);
  });

  it("a step error must be the wire form", () => {
    const d = baseDraft();
    d.steps = [
      {
        step: "collect_aws",
        span_id: "00000000000000a1",
        start_ms: 0,
        duration_ms: 1,
        wall_ms: 1,
        outcome: "failed",
        error: errorInfoWire(errorInfo(new Error("x"))),
        heap_peak_mb: 1,
        rss_peak_mb: 1,
      },
    ];
    const t = buildTelemetry(d, { scopeSize: 0 });
    expect(RunTelemetry.safeParse(t).success).toBe(true);
    const step = t.steps[0];
    if (step === undefined) throw new Error("no step");
    expect(RunTelemetry.safeParse({ ...t, steps: [{ ...step, error: { ...step.error, message: "x" } }] }).success).toBe(
      false,
    );
  });
});

describe("the reference estate: 400 accounts, every bounded array at its cap", () => {
  const { draft, scopeSize } = largeDraft();
  const record = buildTelemetry(draft, { scopeSize });
  const encoded = encodeTelemetry(record);

  it("encodes under 1 MiB with nothing trimmed", () => {
    expect(scopeSize).toBe(REFERENCE_ESTATE.accounts * (REFERENCE_ESTATE.regions + 1) + REFERENCE_ESTATE.clusters);
    if (!encoded.ok) throw new Error(`refused: ${encoded.reason}`);
    expect(encoded.bytes).toBe(encoded.body.byteLength);
    expect(encoded.bytes).toBeLessThan(TELEMETRY_MAX_BYTES);
    expect(TELEMETRY_MAX_BYTES).toBe(1024 * 1024);
    expect(encoded.trimmed).toEqual({ spans: 0, slowest: 0, calls: 0 });
  });

  it("decodes back to the same record", () => {
    if (!encoded.ok) throw new Error("refused");
    const back = decodeTelemetry(encoded.body);
    if (!back.ok) throw new Error(`refused: ${back.reason}`);
    expect(back.record).toEqual(record);
  });

  it("holds no string outside a fixed grammar", () => {
    if (!encoded.ok) throw new Error("refused");
    const all = strings(JSON.parse(gunzipSync(encoded.body).toString("utf8")));
    expect(all.length).toBeGreaterThan(1000);
    for (const s of all) expect(SAFE_STRING.test(s), s).toBe(true);
  });

  it("encoding is deterministic", () => {
    const again = encodeTelemetry(buildTelemetry(largeDraft().draft, { scopeSize }));
    if (!encoded.ok || !again.ok) throw new Error("refused");
    expect(Buffer.compare(encoded.body, again.body)).toBe(0);
  });
});

describe("fitTelemetry: trim order when the record is over its cap", () => {
  // A size function that counts JSON bytes, so the order is easy to see.
  const size = (r: unknown) => Buffer.byteLength(JSON.stringify(r));

  function withCalls() {
    const d = baseDraft();
    d.spans = Array.from({ length: 300 }, (_, i) => span(i, i === 0 ? "run" : "cell", 1000 - i));
    d.collect.slowest = Array.from({ length: CAPS.slowest }, (_, i) => cellTiming(i, 5000 - i));
    // Calls with a status from the broker's pending domain: fitTelemetry trims, it does not validate.
    d.intel.calls = Array.from({ length: CAPS.calls }, (_, i) => ({
      status: "ok" as never,
      latency_ms: i,
      tokens_in: 1,
      tokens_out: 1,
      usd_reported_micros: 1,
      usd_list_micros: null,
      accepted: true,
    }));
    return buildTelemetry(d, { scopeSize: 0 });
  }

  it("leaves a record under the cap alone", () => {
    const r = withCalls();
    const f = fitTelemetry(r, size, size(r));
    expect(f.fits).toBe(true);
    expect(f.trimmed).toEqual({ spans: 0, slowest: 0, calls: 0 });
    expect(f.record).toEqual(r);
  });

  it("trims spans first, from the end of their order, and counts them", () => {
    const r = withCalls();
    const f = fitTelemetry(r, size, size(r) - 2000);
    expect(f.fits).toBe(true);
    expect(f.trimmed.spans).toBeGreaterThan(0);
    expect(f.trimmed.slowest).toBe(0);
    expect(f.trimmed.calls).toBe(0);
    expect(f.record.spans).toEqual(r.spans.slice(0, r.spans.length - f.trimmed.spans));
    expect(f.record.spans_elided).toBe(r.spans_elided + f.trimmed.spans);
    expect(f.bytes).toBeLessThanOrEqual(size(r) - 2000);
    // As many as fit are kept: one more span would not fit.
    const oneMore = { ...f.record, spans: r.spans.slice(0, f.record.spans.length + 1) };
    expect(size(oneMore)).toBeGreaterThan(size(r) - 2000);
  });

  it("then the slowest cells, then the planner calls", () => {
    const r = withCalls();
    const noSpans = size({ ...r, spans: [] });
    const noSlowest = size({ ...r, spans: [], collect: { ...r.collect, slowest: [] } });
    const f1 = fitTelemetry(r, size, noSpans - 500);
    expect(f1.record.spans).toEqual([]);
    expect(f1.trimmed.spans).toBe(r.spans.length);
    expect(f1.trimmed.slowest).toBeGreaterThan(0);
    expect(f1.trimmed.calls).toBe(0);
    expect(f1.record.collect.slowest_elided).toBe(f1.trimmed.slowest);

    const f2 = fitTelemetry(r, size, noSlowest - 300);
    expect(f2.fits).toBe(true);
    expect(f2.record.collect.slowest).toEqual([]);
    expect(f2.trimmed.calls).toBeGreaterThan(0);
    expect(f2.record.intel.calls_elided).toBe(f2.trimmed.calls);
    expect(f2.record.intel.calls).toEqual(r.intel.calls.slice(0, CAPS.calls - f2.trimmed.calls));
  });

  it("says so when even all three trimmed do not fit, and never touches anything else", () => {
    const r = withCalls();
    const f = fitTelemetry(r, size, 100);
    expect(f.fits).toBe(false);
    expect(f.record.spans).toEqual([]);
    expect(f.record.collect.slowest).toEqual([]);
    expect(f.record.intel.calls).toEqual([]);
    expect(f.record.self_codes).toEqual(r.self_codes);
    expect(f.record.collect.by_scope).toEqual(r.collect.by_scope);
  });

  it("encodeTelemetry refuses an over-cap record rather than write one", () => {
    const { draft, scopeSize } = largeDraft({ accounts: 20, regions: 4, clusters: 1 });
    const r = buildTelemetry(draft, { scopeSize });
    const out = encodeTelemetry(r, { maxBytes: 64 });
    expect(out.ok).toBe(false);
    if (out.ok) return;
    expect(out.reason).toBe("over_cap");
  });

  it("encodeTelemetry refuses an invalid record and names no value", () => {
    const r = { ...built(), release: "has space; and text" };
    const out = encodeTelemetry(r as never);
    expect(out.ok).toBe(false);
    if (out.ok) return;
    expect(out.reason).toBe("invalid");
    expect(JSON.stringify(out)).not.toContain("space");
    expect(out).toMatchObject({ issues: 1, first: ["release:invalid_format"] });
  });

  it("names the first three issues by schema path and code, an undeclared key as _", () => {
    const r = built();
    const steps = [{ duration_ms: "secret-value" }];
    const out = encodeTelemetry({ ...r, trace_id: "secret-value", steps, "secret-key": 1 } as never);
    expect(out).toMatchObject({ ok: false, reason: "invalid" });
    if (out.ok || out.reason !== "invalid") return;
    expect(out.issues).toBeGreaterThan(3);
    expect(out.first).toEqual([
      "trace_id:invalid_format",
      "steps._.step:invalid_value",
      "steps._.span_id:invalid_type",
    ]);
    expect(JSON.stringify(out)).not.toContain("secret");
    const record = z.strictObject({ by: z.record(z.string(), z.number()) });
    const bad = record.safeParse({ by: { "secret-key": "x" } });
    expect(bad.error?.issues.map((i) => schemaIssue(record, i))).toEqual(["by._:invalid_type"]);
  });
});

describe("decodeTelemetry: a reader never trusts the object", () => {
  it("refuses a body that is not gzip", () => {
    expect(decodeTelemetry(Buffer.from("{}"))).toEqual({ ok: false, reason: "gzip" });
  });

  it("refuses a body that inflates past the raw ceiling", () => {
    const bomb = gzipSync(Buffer.alloc(TELEMETRY_RAW_MAX_BYTES + 1, 0x20));
    expect(decodeTelemetry(bomb)).toEqual({ ok: false, reason: "too_large" });
  });

  it("refuses text that is not JSON, and JSON that is not the record", () => {
    expect(decodeTelemetry(gzipSync(Buffer.from("not json")))).toEqual({ ok: false, reason: "json" });
    expect(decodeTelemetry(gzipSync(Buffer.from(JSON.stringify({ v: 1, run_id: ulid(1) }))))).toEqual({
      ok: false,
      reason: "invalid",
    });
  });

  it("refuses a run id outside its grammar", () => {
    const t = { ...built(), run_id: "../../etc/passwd" };
    expect(ID_PATTERNS.run_id.test(t.run_id)).toBe(false);
    expect(decodeTelemetry(gzipSync(Buffer.from(JSON.stringify(t))))).toEqual({ ok: false, reason: "invalid" });
  });
});
