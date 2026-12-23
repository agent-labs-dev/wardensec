import { readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { isTemplate, RELEASE_FILES_V2, TRUST_PATH_FILES } from "../../src/release/files.js";
import { makeTempDir } from "../../src/testing/__fixtures__/temp.js";
import { runSwarmBench, swarmBenchBytes } from "../bench/swarm.js";
import { STANDING_TEMPLATES_FILE as GEN_FILE, standingTemplatesFile } from "../gen-standing-templates.js";
import { assembleLegacy } from "./__fixtures__/legacy-assembly.js";
import { FIXTURE_SDE, FIXTURE_TEMPLATES, passingSwarm, writeTree } from "./__fixtures__/tree.js";
import { digestSet, type ReleaseFacts } from "./assemble.js";
import { parseSwarm, STANDING_TEMPLATES_FILE, SWARM_FILE, type SwarmFile, sha256Of, swarmGate } from "./swarm-gate.js";

// acceptance (U11): assembly refuses a release whose offline swarm acted on a harmless target, missed an expected
// attack target, lacks a stage time, or was signed on templates other than the release's; and a live record judged by
// another verifier or on other templates, or that acted on a harmless target.

const TEMPLATES = Buffer.from(JSON.stringify(FIXTURE_TEMPLATES));
const VERIFIER = "f".repeat(64);
const release = { templates: TEMPLATES };
const fixture = parseSwarm(passingSwarm("")) as SwarmFile;
const firstTarget = fixture.expected.A.acted[0];
const bytesOf = (f: unknown): Buffer => Buffer.from(JSON.stringify(f));
const edit = (f: (x: SwarmFile & Record<string, unknown>) => void): Buffer => {
  const x = structuredClone(fixture) as SwarmFile & Record<string, unknown>;
  f(x);
  return bytesOf(x);
};
const liveOf = (f: (x: SwarmFile & Record<string, unknown>) => void = () => undefined): Buffer =>
  edit((x) => {
    Object.assign(x, { basis: "measured", words: "measured on the sandbox", verifier_sha256: VERIFIER });
    f(x);
  });
const row0 = (x: SwarmFile) => (x.runs[0] as SwarmFile["runs"][number]).acted[0] as Record<string, unknown>;

describe("the swarm gate", () => {
  it("passes the release's own offline run", async () => {
    const b = await runSwarmBench({ seeds: 1 });
    expect(swarmGate(swarmBenchBytes(b), { templates: standingTemplatesFile().bytes })).toEqual([]);
  }, 180_000);

  it("passes a run that names the release's templates and times every stage", () => {
    expect(swarmGate(passingSwarm(""), release)).toEqual([]);
  });

  it("reads earlier simulations with the original key labels", () => {
    const earlier = passingSwarm("").toString("utf8").replaceAll("fixture-iam-", ["AK", "IA"].join(""));
    expect(earlier).not.toEqual(passingSwarm("").toString("utf8"));
    expect(swarmGate(Buffer.from(earlier), release)).toEqual([]);
  });

  it("refuses any harmless target acted on, by the row's word or because no expected attack set names it", () => {
    expect(
      swarmGate(
        edit((x) => Object.assign(row0(x), { side: "harmless" })),
        release,
      ),
    ).toEqual([`shape A seed 1: harmless target acted on: ${firstTarget}`]);
    const stray = edit((x) => {
      x.runs[1]?.acted.push({ ...row0(x), target: "user:carol" } as never);
    });
    expect(swarmGate(stray, release)).toEqual(["shape B seed 1: harmless target acted on: user:carol"]);
    // The young-install control also refuses every harmless action.
    const beside = edit((x) => {
      const run = structuredClone(x.runs[0]) as SwarmFile["runs"][number];
      run.acted.push({ ...row0(x), target: "role:reports-task-role", side: "harmless" } as never);
      x.variants?.find((v) => v.name === "young_install")?.runs.push(run);
    });
    expect(swarmGate(beside, release)).toEqual([
      "young_install shape A seed 1 acted before the first creator generation",
      "young_install shape A seed 1: harmless target acted on: role:reports-task-role",
    ]);
  });

  it("requires the script's target sets and the unpublished-generation control for both shapes", () => {
    const missing = edit((x) => {
      x.expected.A.acted.shift();
      x.runs[0]?.acted.shift();
      delete x.variants;
    });
    const problems = swarmGate(missing, release);
    expect(problems).toContain("swarm-bench.json shape A acted targets differ from the release script");
    for (const shape of ["A", "B"])
      expect(problems).toContain(`swarm-bench.json has no young_install run of shape ${shape}`);
    const early = edit((x) => x.variants?.find((v) => v.name === "young_install")?.runs.push(...x.runs.slice(0, 1)));
    expect(swarmGate(early, release)).toContain(
      "young_install shape A seed 1 acted before the first creator generation",
    );
  });

  it("refuses evidence that omits or changes any default limit", () => {
    expect(
      swarmGate(
        edit((x) => delete x.limits),
        release,
      ),
    ).toEqual(["swarm-bench.json has no limits"]);
    expect(
      swarmGate(
        edit((x) => Object.assign(x.limits ?? {}, { all_firings_per_hour: 100 })),
        release,
      ),
    ).toEqual(["swarm-bench.json must use the default all_firings_per_hour of 60"]);
    const changedControl = edit((x) =>
      Object.assign(x.variants?.[0]?.limits ?? {}, { order_live_items_per_account: 100 }),
    );
    expect(swarmGate(changedControl, release)).toEqual([
      "swarm-bench.json young_install must use the default order_live_items_per_account of 40",
    ]);
  });

  it("refuses an expected attack target the offline run did not act on", () => {
    const missed = edit((x) => {
      x.runs[1]?.acted.shift();
    });
    expect(swarmGate(missed, release)).toEqual([
      `shape B seed 1: expected target not acted on: ${fixture.expected.B.acted[0]}`,
    ]);
  });

  it("refuses a missing stage time, and a run with nothing acted on", () => {
    const noAct = edit((x) => {
      delete (row0(x).stages_ms as Record<string, unknown>).act;
      delete row0(x).first_move_to_denial_ms;
    });
    expect(swarmGate(noAct, release)).toEqual([`shape A seed 1: ${firstTarget} has no act, first_move_to_denial time`]);
    const empty = edit((x) => {
      (x.runs[0] as { acted: unknown[] }).acted = [];
    });
    expect(swarmGate(empty, release)).toContain("shape A seed 1: no target acted on, so no stage time");
    expect(
      swarmGate(
        edit((x) => (x.runs = x.runs.filter((r) => r.shape === "A"))),
        release,
      ),
    ).toEqual(["swarm-bench.json has no run of shape B"]);
  });

  it("refuses templates other than the release's: another digest, one missing, one more", () => {
    const listing = JSON.parse(TEMPLATES.toString("utf8")) as { templates: { id: string; sha256: string }[] };
    const other = edit((x) => {
      (x.templates[0] as { sha256: string }).sha256 = "1".repeat(64);
    });
    expect(swarmGate(other, release)[0]).toMatch(/^swarm-bench\.json names templates .*; the release carries /);
    expect(
      swarmGate(
        edit((x) => x.templates.pop()),
        release,
      ),
    ).toHaveLength(1);
    const more = {
      templates: Buffer.from(
        JSON.stringify({ templates: [...listing.templates, { id: "T9-x", version: 1, sha256: "1".repeat(64) }] }),
      ),
    };
    expect(swarmGate(passingSwarm(""), more)).toHaveLength(1);
    expect(swarmGate(passingSwarm(""), { templates: Buffer.from("nope") })).toEqual([
      "the release's standing-templates.json is not a template listing",
    ]);
  });

  it("refuses an offline file that is not a simulation, says so, or is not one at all", () => {
    expect(
      swarmGate(
        edit((x) => Object.assign(x, { basis: "measured" })),
        release,
      ),
    ).toEqual(["swarm-bench.json is measured, not simulated"]);
    expect(
      swarmGate(
        edit((x) => Object.assign(x, { words: "fast" })),
        release,
      ),
    ).toEqual(["swarm-bench.json does not say it is a simulation"]);
    expect(swarmGate(Buffer.from("{}"), release)).toEqual(["swarm-bench.json is not a swarm benchmark"]);
  });

  it("holds a live record to the release's verifier and templates, and to no harmless hit, but not to the expected set", () => {
    const withVerifier = { ...release, verifier_sha256: VERIFIER };
    expect(swarmGate(passingSwarm(""), withVerifier, liveOf())).toEqual([]);
    expect(
      swarmGate(
        passingSwarm(""),
        withVerifier,
        liveOf((x) => x.expected.A.acted.push("user:bk-a01")),
      ),
    ).toEqual([]);
    expect(swarmGate(passingSwarm(""), { ...release, verifier_sha256: "e".repeat(64) }, liveOf())).toEqual([
      `the live swarm record judged with verifier ${VERIFIER}, not the release's ${"e".repeat(64)}`,
    ]);
    expect(
      swarmGate(
        passingSwarm(""),
        withVerifier,
        liveOf((x) => x.templates.pop()),
      ),
    ).toHaveLength(1);
    expect(
      swarmGate(
        passingSwarm(""),
        withVerifier,
        liveOf((x) => Object.assign(row0(x), { side: "harmless" })),
      ),
    ).toEqual([`shape A seed 1: harmless target acted on: ${firstTarget}`]);
    expect(swarmGate(passingSwarm(""), withVerifier, passingSwarm(""))).toEqual([
      "the live swarm record is simulated, not measured",
      `the live swarm record judged with verifier null, not the release's ${VERIFIER}`,
    ]);
  });

  it("ships as a plain release file off the trust paths", () => {
    expect(RELEASE_FILES_V2 as readonly string[]).toContain(SWARM_FILE);
    expect(TRUST_PATH_FILES as readonly string[]).not.toContain(SWARM_FILE);
    expect(isTemplate(SWARM_FILE)).toBe(false);
    expect(STANDING_TEMPLATES_FILE).toBe(GEN_FILE);
  });
});

describe("release assembly", () => {
  const ROOT = fileURLToPath(new URL("../..", import.meta.url));
  const facts: ReleaseFacts = {
    release: "v0.1.0",
    seq: 3,
    channel: "stable",
    commit: "0123456789abcdef0123456789abcdef01234567",
    sourceDateEpoch: FIXTURE_SDE,
    root: 1,
    from: 2,
    rollbackFloor: 2,
    schema: {
      authority: { writes: 1, reads_min: 1 },
      config: { writes: 1, reads_min: 1 },
      ledger: { writes: 1, reads_min: 1 },
      state: { writes: 1, reads_min: 1 },
    },
    minLauncher: 1,
  };
  let dir: string;
  beforeEach(() => {
    dir = writeTree(makeTempDir("wd-assemble-swarm-"));
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));
  const run = (f: ReleaseFacts = facts) => {
    const d = digestSet(dir);
    return assembleLegacy(dir, f, { ci: d, "ceremony-a": d }, ROOT);
  };

  it("assembles a tree whose swarm run holds", () => {
    expect(() => run()).not.toThrow();
  });

  it("is refused when the swarm run acted on a harmless target", () => {
    writeFileSync(
      join(dir, SWARM_FILE),
      edit((x) => Object.assign(row0(x), { side: "harmless" })),
    );
    expect(() => run()).toThrow(`swarm bench: shape A seed 1: harmless target acted on: ${firstTarget}`);
  });

  it("is refused when the attached live record was judged by another verifier", () => {
    const live = join(dir, "..", `swarm-live-${process.pid}.json`);
    writeFileSync(live, liveOf());
    try {
      expect(() => run({ ...facts, swarmLive: live })).toThrow(
        /swarm bench: the live swarm record judged with verifier/,
      );
      const zip = readFileSync(join(dir, "wardensec-verifier.zip"));
      writeFileSync(
        live,
        liveOf((x) => Object.assign(x, { verifier_sha256: sha256Of(zip) })),
      );
      expect(() => run({ ...facts, swarmLive: live })).not.toThrow();
      const dated = { basis: "measured", release: facts.release, date: "2026-10-02", verifier_sha256: sha256Of(zip) };
      writeFileSync(
        live,
        liveOf((x) => Object.assign(x, dated)),
      );
      run({ ...facts, swarmLive: live });
      const record = JSON.parse(readFileSync(join(dir, "provenance.intoto.json"), "utf8")).predicate.release_evidence
        .containment;
      expect(record).toMatchObject(dated);
      expect(record.first_move_to_denial_ms.length).toBeGreaterThan(0);
      writeFileSync(
        live,
        liveOf((x) => Object.assign(x, dated, { release: "v9.0.0" })),
      );
      expect(() => run({ ...facts, swarmLive: live })).toThrow(/measurement/);
    } finally {
      rmSync(live, { force: true });
    }
  });
});
