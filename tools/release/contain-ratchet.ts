// The contain ratchet: a release carries `contain-bench.json` (tools/bench/contain.ts) and assembly refuses it when
// Warden's own p95 has regressed by more than 20 percent against the pinned baseline, or when a promise of 5.1 is
// broken.

import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";
import { z } from "zod";
import { canonicalJson, type Json } from "../../src/release/canon.js";

export const BASELINE_FILE = fileURLToPath(new URL("../bench/contain-baseline.json", import.meta.url));
/** A p95 may rise by this much over the baseline before the release is refused. */
export const REGRESSION_LIMIT = 0.2;

/**
 * The figures that are Warden's own: detection on the tick and the sweep, detect-to-plan on the lane, the now
 * tranche without its throttle wait, and the AWS calls in sequence on the critical path.
 */
export const RATCHETED = ["detection_lag", "detect_to_plan", "sign_to_now_tranche", "sequential_aws_calls"] as const;
export type Ratcheted = (typeof RATCHETED)[number];

const Stat = z.object({ n: z.number(), p50: z.number(), p95: z.number() }).nullable();

const Bench = z.looseObject({
  v: z.literal(1),
  basis: z.enum(["assumed", "measured"]),
  figures_s: z.looseObject({
    detection_lag: Stat,
    detect_to_plan: Stat,
    sign_to_now_tranche: Stat,
  }),
  sequential_aws_calls: Stat,
  promises: z.array(
    z.looseObject({ id: z.string(), limit_s: z.number(), p95_s: z.number().nullable(), held: z.boolean() }),
  ),
});
export type Bench = z.infer<typeof Bench>;

const Baseline = z.strictObject({
  v: z.literal(1),
  basis: z.enum(["assumed", "measured"]),
  p95: z.strictObject({
    detection_lag: z.number().nullable(),
    detect_to_plan: z.number().nullable(),
    sign_to_now_tranche: z.number().nullable(),
    sequential_aws_calls: z.number().nullable(),
  }),
});
export type Baseline = z.infer<typeof Baseline>;

export function parseBench(bytes: Uint8Array): Bench | null {
  try {
    const r = Bench.safeParse(JSON.parse(Buffer.from(bytes).toString("utf8")));
    return r.success ? r.data : null;
  } catch {
    return null;
  }
}

function p95Of(b: Bench, f: Ratcheted): number | null {
  return f === "sequential_aws_calls" ? (b.sequential_aws_calls?.p95 ?? null) : (b.figures_s[f]?.p95 ?? null);
}

/** The baseline a bench pins. */
export function baselineOf(b: Bench): Baseline {
  return {
    v: 1,
    basis: b.basis,
    p95: Object.fromEntries(RATCHETED.map((f) => [f, p95Of(b, f)])) as Baseline["p95"],
  };
}

export function parseBaseline(bytes: Uint8Array): Baseline | null {
  try {
    const r = Baseline.safeParse(JSON.parse(Buffer.from(bytes).toString("utf8")));
    return r.success ? r.data : null;
  } catch {
    return null;
  }
}

/** Why this bench must not ship, or [] when it may: a promise broken, or a Warden p95 more than 20 percent over. */
export function ratchet(b: Bench, base: Baseline): string[] {
  const out: string[] = [];
  for (const p of b.promises) {
    if (p.held) continue;
    const reason =
      p.p95_s === null
        ? "no qualifying timing"
        : p.p95_s > p.limit_s
          ? `p95 ${p.p95_s} s over ${p.limit_s} s`
          : "a scoped scenario missed the containment or timing requirement";
    out.push(`promise ${p.id} broken: ${reason}`);
  }
  if (b.basis !== base.basis) {
    out.push(
      `the bench is ${b.basis} and the baseline ${base.basis}: pin the baseline from this bench in a reviewed change`,
    );
    return out;
  }
  for (const f of RATCHETED) {
    const was = base.p95[f];
    const now = p95Of(b, f);
    if (was === null) continue;
    if (now === null) out.push(`${f} is absent from the bench; the baseline has it`);
    else if (now > was * (1 + REGRESSION_LIMIT)) {
      const pct = Math.round(((now - was) / was) * 100);
      out.push(`${f} p95 ${now} is ${pct} percent over the baseline ${was} (the limit is ${REGRESSION_LIMIT * 100})`);
    }
  }
  return out;
}

/** The assembly gate: the release's bench file against the pinned baseline. */
export function containGate(bench: Uint8Array, baseline: Uint8Array = readFileSync(BASELINE_FILE)): string[] {
  const b = parseBench(bench);
  if (b === null) return ["contain-bench.json is not a contain benchmark"];
  const base = parseBaseline(baseline);
  if (base === null) return ["the pinned baseline is not readable"];
  return ratchet(b, base);
}

export function baselineBytes(b: Bench): Buffer {
  return Buffer.from(`${canonicalJson(baselineOf(b) as unknown as Json)}\n`, "utf8");
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const [cmd, file] = process.argv.slice(2);
  const bytes = file === undefined ? undefined : readFileSync(file);
  const b = bytes === undefined ? null : parseBench(bytes);
  if ((cmd !== "check" && cmd !== "pin") || b === null) {
    process.stderr.write("usage: contain-ratchet.ts check|pin <contain-bench.json>\n");
    process.exit(2);
  }
  if (cmd === "pin") writeFileSync(BASELINE_FILE, baselineBytes(b));
  else {
    const problems = containGate(bytes as Uint8Array);
    if (problems.length > 0) {
      process.stderr.write(`${problems.join("\n")}\n`);
      process.exit(1);
    }
  }
}
