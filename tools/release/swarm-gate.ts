// The swarm gate (STANDING-ORDERS-BUILD.md section 4, U11): run beside the contain ratchet at assembly. A release
// carries `swarm-bench.json`, the offline swarm harness's simulated runs (tools/bench/swarm.ts), and assembly refuses
// it on
//   - any harmless target acted on, in any run (a target the run's own expected attack sets do not name counts as
//     harmless: the gate never trusts a row's own word for it);
//   - an expected attack target not acted on, in any offline run;
//   - a missing stage time: a run with no target acted on, or a target without all five stages and both totals;
//   - templates other than the release's: the orders must be signed on exactly the templates standing-templates.json
//     lists, by the same version and digest.
// The live sandbox swarm record is held to the same rules except the expected set,
// and must name the release's own verifier zip and templates. The gate reads only the files; it runs nothing.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import { CAP_IDS, DEFAULT_LIMITS } from "../../src/verifier/judge/limits.js";

import targets from "./swarm-targets.json" with { type: "json" };

export const SWARM_FILE = "swarm-bench.json";
/** tools/gen-standing-templates.ts STANDING_TEMPLATES_FILE, named here so assembly loads no template code (a test holds them equal). */
export const STANDING_TEMPLATES_FILE = "standing-templates.json";
export const STAGES = ["delivery", "wake", "judge", "act", "propagation"] as const;
export const SHAPES = ["A", "B"] as const;

const Ms = z.number().int().nonnegative();
const Row = z.looseObject({
  target: z.string().min(1),
  side: z.string(),
  stages_ms: z.looseObject(Object.fromEntries(STAGES.map((s) => [s, Ms.optional()]))),
  first_move_to_denial_ms: Ms.optional(),
  first_matched_move_to_denial_ms: Ms.optional(),
});
const Run = z.looseObject({
  shape: z.enum(SHAPES),
  seed: z.number().int(),
  acted: z.array(Row),
});
const Template = z.strictObject({ id: z.string().min(1), version: z.number().int().positive(), sha256: z.string() });
const Expected = z.strictObject({ acted: z.array(z.string()), race: z.array(z.string()) });
const Limits = z.record(z.string(), z.number().int().positive());
const Bench = z.looseObject({
  v: z.literal(1),
  basis: z.enum(["simulated", "measured"]),
  words: z.string(),
  release: z.string().nullable(),
  verifier_sha256: z.string().nullable(),
  templates: z.array(Template),
  expected: z.strictObject({ A: Expected, B: Expected }),
  runs: z.array(Run),
  limits: Limits.optional(),
  // The young-install control is held to the same limits.
  variants: z
    .array(z.looseObject({ name: z.string().min(1), limits: Limits.optional(), runs: z.array(Run) }))
    .optional(),
});
export type SwarmFile = z.infer<typeof Bench>;
const Listing = z.strictObject({ templates: z.array(Template) });

export function parseSwarm(bytes: Uint8Array): SwarmFile | null {
  try {
    const r = Bench.safeParse(JSON.parse(Buffer.from(bytes).toString("utf8")));
    return r.success ? r.data : null;
  } catch {
    return null;
  }
}

function parseListing(bytes: Uint8Array): z.infer<typeof Listing> | null {
  try {
    const r = Listing.safeParse(JSON.parse(Buffer.from(bytes).toString("utf8")));
    return r.success ? r.data : null;
  } catch {
    return null;
  }
}

/** The release's facts a swarm file is held to: its template listing, and for a live file its verifier zip. */
export interface SwarmRelease {
  /** standing-templates.json's bytes, as the release carries them. */
  readonly templates: Uint8Array;
  /** The SHA-256 of the release's wardensec-verifier.zip; needed for a live file. */
  readonly verifier_sha256?: string;
}

const key = (t: z.infer<typeof Template>): string => `${t.id}@${t.version}:${t.sha256}`;

export function simulatedKeyLabel(value: string): string {
  return value.replace(
    /\b(AKIA|ASIA)([A-Z0-9]{16})\b/g,
    (_, kind: string, id: string) => `${kind === "AKIA" ? "fixture-iam" : "fixture-session"}-${id}`,
  );
}

function limitProblems(limits: Record<string, number> | undefined, name: string): string[] {
  if (limits === undefined) return [`${name} has no limits`];
  return CAP_IDS.flatMap((id) =>
    limits[id] === DEFAULT_LIMITS[id] ? [] : [`${name} must use the default ${id} of ${DEFAULT_LIMITS[id]}`],
  );
}

/** Why this swarm file must not ship with this release, or [] when it may. `live` holds a measured run's file. */
export function swarmProblems(f: SwarmFile, release: SwarmRelease, live: boolean): string[] {
  const out: string[] = [];
  const name = live ? "the live swarm record" : SWARM_FILE;
  if (f.basis !== (live ? "measured" : "simulated"))
    out.push(`${name} is ${f.basis}, not ${live ? "measured" : "simulated"}`);
  if (!live && !/^SIMULATION: /.test(f.words)) out.push(`${name} does not say it is a simulation`);
  out.push(...limitProblems(f.limits, name));
  const listing = parseListing(release.templates);
  if (listing === null) out.push("the release's standing-templates.json is not a template listing");
  else {
    const want = listing.templates.map(key).sort();
    const have = f.templates.map(key).sort();
    if (want.length !== have.length || want.some((k, i) => k !== have[i])) {
      out.push(
        `${name} names templates ${have.join(", ") || "none"}; the release carries ${want.join(", ") || "none"}`,
      );
    }
  }
  if (live) {
    if (release.verifier_sha256 === undefined || f.verifier_sha256 !== release.verifier_sha256) {
      out.push(
        `${name} judged with verifier ${String(f.verifier_sha256)}, not the release's ${String(release.verifier_sha256)}`,
      );
    }
  }
  for (const shape of SHAPES) {
    if (!live) {
      for (const group of ["acted", "race"] as const) {
        const declared = f.expected[shape][group].map(simulatedKeyLabel).sort();
        const expected = targets[shape][group];
        if (declared.length !== expected.length || declared.some((t, i) => t !== expected[i]))
          out.push(`${name} shape ${shape} ${group} targets differ from the release script`);
      }
      if (!f.variants?.some((v) => v.name === "young_install" && v.runs.some((r) => r.shape === shape)))
        out.push(`${name} has no young_install run of shape ${shape}`);
    }
    if (!f.runs.some((r) => r.shape === shape)) out.push(`${name} has no run of shape ${shape}`);
  }
  for (const r of f.runs) {
    const at = `shape ${r.shape} seed ${r.seed}`;
    const attack = new Set([...f.expected[r.shape].acted, ...f.expected[r.shape].race]);
    if (r.acted.length === 0) out.push(`${at}: no target acted on, so no stage time`);
    for (const a of r.acted) {
      if (a.side !== "attack" || !attack.has(a.target)) out.push(`${at}: harmless target acted on: ${a.target}`);
      const missing = STAGES.filter((s) => a.stages_ms[s] === undefined);
      if (a.first_move_to_denial_ms === undefined) missing.push("first_move_to_denial" as never);
      if (a.first_matched_move_to_denial_ms === undefined) missing.push("first_matched_move_to_denial" as never);
      if (missing.length > 0) out.push(`${at}: ${a.target} has no ${missing.join(", ")} time`);
    }
    if (!live) {
      const acted = new Set(r.acted.map((a) => a.target));
      const missed = f.expected[r.shape].acted.filter((t) => !acted.has(t));
      if (missed.length > 0) out.push(`${at}: expected target not acted on: ${missed.join(", ")}`);
    }
  }
  for (const v of f.variants ?? []) {
    out.push(...limitProblems(v.limits, `${name} ${v.name}`));
    for (const r of v.runs) {
      if (v.name === "young_install" && r.acted.length > 0)
        out.push(`young_install shape ${r.shape} seed ${r.seed} acted before the first creator generation`);
      const attack = new Set([...f.expected[r.shape].acted, ...f.expected[r.shape].race]);
      for (const a of r.acted) {
        if (a.side !== "attack" || !attack.has(a.target)) {
          out.push(`${v.name} shape ${r.shape} seed ${r.seed}: harmless target acted on: ${a.target}`);
        }
      }
    }
  }
  return out;
}

/** The assembly gate: the release's offline file, and the live record when one is attached. */
export function swarmGate(bench: Uint8Array, release: SwarmRelease, live?: Uint8Array): string[] {
  const b = parseSwarm(bench);
  const out = b === null ? [`${SWARM_FILE} is not a swarm benchmark`] : swarmProblems(b, release, false);
  if (live !== undefined) {
    const l = parseSwarm(live);
    out.push(...(l === null ? ["the live swarm record is not a swarm benchmark"] : swarmProblems(l, release, true)));
  }
  return out;
}

export const sha256Of = (b: Uint8Array): string => createHash("sha256").update(b).digest("hex");

// swarm-gate.ts check <release-dir> [--live <swarm-live.json>]: the tree's swarm-bench.json and standing-templates.json,
// and a live record against the tree's wardensec-verifier.zip.
if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const argv = process.argv.slice(2);
  const [cmd, dir] = argv;
  const k = argv.indexOf("--live");
  const livePath = k === -1 ? undefined : argv[k + 1];
  if (cmd !== "check" || dir === undefined || (k !== -1 && livePath === undefined)) {
    process.stderr.write("usage: swarm-gate.ts check <release-dir> [--live <swarm-live.json>]\n");
    process.exit(2);
  }
  const at = (f: string) => resolve(dir as string, f);
  const problems = swarmGate(
    readFileSync(at(SWARM_FILE)),
    {
      templates: readFileSync(at("standing-templates.json")),
      ...(livePath === undefined ? {} : { verifier_sha256: sha256Of(readFileSync(at("wardensec-verifier.zip"))) }),
    },
    livePath === undefined ? undefined : readFileSync(livePath),
  );
  if (problems.length > 0) {
    process.stderr.write(`${problems.join("\n")}\n`);
    process.exit(1);
  }
  process.stdout.write("swarm gate: passed\n");
}
