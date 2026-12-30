// biome-ignore lint/style/noRestrictedImports: test only. The ratchet reads the parent commit's score with git.
import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { beforeAll, describe, expect, it } from "vitest";
import type { Finding, Sev } from "../../src/model/index.js";
import type { FullPipeRun } from "../../src/replay/fullpipe.js";
import { BENIGN_MECHANICS } from "../../src/rules/benign/catalog.js";
import { loadCatalog, PHASE1_RULE_IDS } from "../../src/rules/catalog.js";
import { RULES } from "../../src/rules/index.js";
import { BENIGN, OUT_OF_SCOPE, TECHNIQUES } from "../../src/selfplay/corpus.js";
import { DAY_MS } from "../../src/selfplay/estate.js";
import {
  type BenignGenerator,
  type Expectation,
  playBenign,
  playVariant,
  scoreVariant,
  T0,
  type Technique,
  type Variant,
} from "../../src/selfplay/play.js";
import { GENERATOR, type Played, play, readScore, renderScore, type Score } from "../../src/selfplay/score.js";
import { Rand } from "../../src/testing/rng.js";
import { drops, parentScore, ROOT, unexcused } from "./ratchet.js";

// one technique per phase-1 rule, each a set of variants an adversary would run, replayed through the full pipeline
// over the self-play estate and scored on the variant's own records. Benign generators beside them, and every number
// pinned in tools/selfplay-score.json and ratcheted against the parent commit: a variant that stops being detected, or
// a benign variant that starts raising a finding, fails the build unless a reviewed ratchet entry says why.

// Phase-1 rules with no technique, and why (src/selfplay/corpus.ts OUT_OF_SCOPE since: the map lists them).
const NO_TECHNIQUE = OUT_OF_SCOPE;

// the corpus moved to src/selfplay so the image can replay it (`warden selfplay --verify`). Its lists are closed;
// each directory's files and the list agree one to one, in order.
async function listed<T>(dir: string, key: string): Promise<{ file: string; value: T }[]> {
  const url = new URL(`../../src/selfplay/${dir}/`, import.meta.url);
  const out: { file: string; value: T }[] = [];
  for (const file of readdirSync(url)
    .filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts"))
    .sort()) {
    const mod = (await import(new URL(file, url).href)) as Record<string, T | undefined>;
    if (mod[key] === undefined) throw new Error(`${dir}/${file} exports no ${key}`);
    out.push({ file, value: mod[key] as T });
  }
  return out;
}

// Catalogue mechanics with no benign generator, and why.
const NO_GENERATOR: Readonly<Record<string, string>> = {
  "instance-own-public-address":
    "the replay harness takes the classifier's inventories from the environment, not from the ec2 pages (src/replay/fullpipe.ts), so a generator would replay the environment's configuration, not the collector's handling",
  "own-vpc-endpoint":
    "the replay harness builds the classifier without the DescribeVpcEndpoints ids (src/replay/fullpipe.ts); the same reason as instance-own-public-address",
  "snapshot-block-public-access-state":
    "a statement V-008 adds beside a public share, not an activity: there is nothing benign to generate",
  "dormant-by-design":
    "needs a dated idle history longer than the two-day replay and a signed allowlist entry; pinned by its rule test",
};

const SCORE_FILE = new URL("../selfplay-score.json", import.meta.url);
const fileText = readFileSync(SCORE_FILE, "utf8");
const pinned: Score = readScore(fileText);

let played: Played;
let control: FullPipeRun;

beforeAll(async () => {
  played = await play(pinned.ratchet);
  control = played.control;
}, 180_000);

describe("self-play techniques", () => {
  it("covers every phase-1 rule, and every later rule the registry holds, with a technique of its own name, or says why not", async () => {
    const files = await listed<Technique>("techniques", "technique");
    expect(files.map((f) => f.value)).toEqual([...TECHNIQUES]);
    for (const { file, value } of files) expect(file).toBe(`${value.rule}.ts`);
    const covered = TECHNIQUES.map((t) => t.rule).sort();
    const catalog = loadCatalog();
    const phaseOf = (id: string) => catalog.rules.find((e) => e.id === id)?.phase;
    const later = RULES.filter((r) => phaseOf(r.id) === 2 || phaseOf(r.id) === 3).map((r) => r.id);
    const expected = [...PHASE1_RULE_IDS, ...later].filter((id) => NO_TECHNIQUE[id] === undefined).sort();
    expect(covered).toEqual(expected);
    for (const id of Object.keys(NO_TECHNIQUE)) expect(PHASE1_RULE_IDS).toContain(id);
  });

  it("names only ATT&CK ids the rule's catalog entry cites, and only titles the rule declares", () => {
    const catalog = loadCatalog();
    for (const technique of TECHNIQUES) {
      const entry = catalog.rules.find((r) => r.id === technique.rule);
      const cited = (entry?.sources ?? []).filter((s) => s.startsWith("attck ")).map((s) => s.slice(6));
      for (const id of technique.attck) expect(cited, `${technique.rule} ${id}`).toContain(id);
      const rule = RULES.find((r) => r.id === technique.rule);
      const titles = new Set([rule?.title, ...(rule?.titles ?? [])]);
      for (const v of technique.variants) {
        expect(v.id.startsWith(`${technique.rule}.`), v.id).toBe(true);
        expect(v.expect.length, v.id).toBeGreaterThan(0);
        for (const x of v.expect) {
          expect(x.rule, v.id).toBe(technique.rule);
          expect(titles.has(x.title), `${v.id}: ${x.title}`).toBe(true);
        }
      }
    }
  });

  it("has unique variant ids, every one pinned", () => {
    const ids = TECHNIQUES.flatMap((t) => t.variants.map((v) => v.id));
    expect(new Set(ids).size).toBe(ids.length);
    expect(ids.sort()).toEqual(Object.keys(pinned.variants).sort());
  });

  it("detects every variant on the variant's own records, as pinned", () => {
    for (const [id, hits] of Object.entries(pinned.variants)) {
      const r = played.attack.get(id);
      expect(r?.hits, id).toEqual([...hits].sort());
      expect(r?.findings, id).toEqual(pinned.variant_findings?.[id]);
    }
    for (const t of TECHNIQUES) {
      const detected = t.variants.filter((v) => played.attack.get(v.id)?.detected === true).length;
      expect(detected, t.rule).toBe(pinned.techniques[t.rule]?.detected);
    }
  });

  it("counts only findings a customer is told about, above info", () => {
    for (const [id, r] of played.attack) {
      for (const f of r.findings) {
        expect(["NEW", "CHANGED", "REOPENED", "BASELINE"], `${id}: ${f.check}`).toContain(f.state);
        expect(f.severity, `${id}: ${f.check}`).not.toBe("info");
      }
    }
    for (const v of TECHNIQUES.flatMap((t) => t.variants)) {
      for (const x of v.expect) expect(x.min, `${v.id}: ${x.title}`).not.toBe("info");
    }
  });

  it("does not count a check that is still learning its baseline", async () => {
    const variants = TECHNIQUES.flatMap((t) => t.variants).filter((v) => v.prior_days !== undefined);
    expect(variants.map((v) => v.id)).toEqual([
      "V-018.secret-sweep",
      "V-018.parameter-path-decrypt",
      "V-026.model-access-and-logging-cut",
    ]);
    for (const { prior_days: _mature, ...v } of variants) {
      const r = await playVariant(v, control);
      expect(r.detected, v.id).toBe(false);
      expect(r.fresh.length, v.id).toBeGreaterThan(0);
    }
  });

  it("misses a variant whose check is filed too low, in a state nobody is told, or beside one that never fired", () => {
    const V026 = TECHNIQUES.find((t) => t.rule === "V-026")?.variants[0] as Variant;
    const [first, second] = V026.expect;
    const at = T0 + DAY_MS;
    // A finding of each expected check, on a record the quiet day does not hold.
    const template = control.findings[0] as Finding;
    const filed = (x: Expectation | undefined, over: Partial<Finding> = {}): Finding => ({
      ...template,
      rule_id: x?.rule ?? "",
      title: x?.title ?? "",
      state: "NEW",
      severity: { floor: "info", ceiling: "critical", assigned: "critical", reasons: [] },
      facts: { ...template.facts, code: "PROBE", check: "PROBE" },
      evidence: [{ ref: `t/${new Rand(at).uuid()}`, fields: [], ahash_at_eval: "a".repeat(64) }],
      ...over,
    });
    const score = (...findings: Finding[]) => scoreVariant(V026, { ...control, findings }, control);
    const other = filed(second);
    expect(score(filed(first), other).detected).toBe(true);
    expect(score(other)).toMatchObject({ detected: false, hits: [`V-026 ${second?.title}`] });
    const info = { floor: "info", ceiling: "critical", assigned: "info", reasons: [] } as const;
    expect(score(filed(first, { severity: { ...info, reasons: [] } }), other).detected).toBe(false);
    for (const state of ["LEARNING", "UNOBSERVED", "SUPPRESSED", "SHADOW", "RESOLVED", "PERSISTING"] as const) {
      expect(score(filed(first, { state }), other).detected, state).toBe(false);
    }
  });

  it("runs every rule without an error on the quiet day, and pins what the base environment leaves open", () => {
    expect(control.errors).toEqual([]);
    expect(control.rejected).toEqual([]);
    expect(control.receipts.every((r) => r.status === "OK")).toBe(true);
    const open = control.findings.filter((f) => f.state !== "UNOBSERVED").map((f) => `${f.rule_id} ${f.title}`);
    expect(open.sort()).toEqual(pinned.control_day_open);
  });

  it("scores strictly: a finding the base already carries, or one not on the variant's records, earns nothing", async () => {
    const noop = (expect: Variant["expect"]): Variant => ({
      id: "noop",
      what: "nothing",
      attck: [],
      act: () => undefined,
      expect,
    });
    const standing = await playVariant(
      noop([
        { rule: "V-041", title: "IAM role trusts an identity provider that does not exist in its account", min: "low" },
      ]),
      control,
    );
    expect(standing.detected).toBe(false);
    // The V-010 variant's records, credited to an expectation the variant did not cause.
    const borrowed = TECHNIQUES.flatMap((t) => t.variants).find((v) => v.id === "V-010.inline-star-star");
    const wrong = await playVariant(
      {
        ...(borrowed as Variant),
        expect: [{ rule: "V-002", title: "GuardDuty detector absent in an enabled region", min: "low" }],
      },
      control,
    );
    expect(wrong.detected).toBe(false);
  });
});

describe("corpus location", () => {
  it("keeps no technique or generator under tools/selfplay, where the image cannot replay it", () => {
    for (const dir of ["techniques", "benign"]) {
      expect(existsSync(new URL(`./${dir}/`, import.meta.url)), `tools/selfplay/${dir} -> src/selfplay/${dir}`).toBe(
        false,
      );
    }
  });
});

describe("benign generators", () => {
  it("names each generator after its file, prefixes its variant ids, and cites only catalog mechanics", async () => {
    const known = new Set(BENIGN_MECHANICS.map((m) => m.id));
    const ids: string[] = [];
    const files = await listed<BenignGenerator>("benign", "generator");
    expect(files.map((f) => f.value)).toEqual([...BENIGN]);
    for (const { file, value } of files) {
      expect(file).toBe(`${value.id}.ts`);
      expect(value.variants.length, value.id).toBeGreaterThan(0);
      for (const m of value.mechanics) expect(known.has(m), `${value.id}: ${m}`).toBe(true);
      for (const v of value.variants) {
        expect(v.id.startsWith(`${value.id}.`), v.id).toBe(true);
        ids.push(v.id);
      }
    }
    expect(new Set(ids).size).toBe(ids.length);
    expect(ids.sort()).toEqual(Object.keys(pinned.benign).sort());
  });

  it("exercises every catalog mechanic with a generator, or says why not", () => {
    const covered = new Set(BENIGN.flatMap((b) => b.mechanics));
    for (const m of BENIGN_MECHANICS) {
      expect(covered.has(m.id) || NO_GENERATOR[m.id] !== undefined, m.id).toBe(true);
      expect(covered.has(m.id) && NO_GENERATOR[m.id] !== undefined, m.id).toBe(false);
    }
    for (const id of Object.keys(NO_GENERATOR)) expect(BENIGN_MECHANICS.map((m) => m.id)).toContain(id);
  });

  it("raises exactly the pinned false positives on each benign variant's own records", () => {
    for (const [id, fps] of Object.entries(pinned.benign))
      expect(played.quiet.get(id)?.false_positives, id).toEqual(fps);
  });

  it("counts a finding above info on a generator's own records as a false positive, and nothing on base records", async () => {
    const hostile = TECHNIQUES.flatMap((t) => t.variants).find((v) => v.id === "V-010.inline-star-star") as Variant;
    const loud = await playBenign(
      { id: "probe.hostile", what: "an attack posing as benign", act: hostile.act },
      control,
    );
    expect(loud.false_positives.some((f) => f.startsWith("V-010 "))).toBe(true);
    const idle = await playBenign({ id: "probe.idle", what: "nothing", act: () => undefined }, control);
    expect(idle.false_positives).toEqual([]);
  });
});

describe("score and ratchet", () => {
  it("is exactly what the corpus scores today, with the generator version and the synthetic label", () => {
    expect(pinned.generator).toBe(GENERATOR);
    expect(pinned.label).toMatch(/^Synthetic and offline/);
    expect(played.score).toEqual(pinned);
  });

  // The Dockerfile test stage has no .git and says so; everywhere else the ratchet runs and never passes blind.
  it.skipIf(process.env.WD_NO_GIT_HISTORY === "1")(
    "holds every number at or above the parent commit's, unless a ratchet entry added here excuses it",
    () => {
      const git = (args: string[]): string | null => {
        try {
          return execFileSync("git", ["-C", ROOT, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
        } catch {
          return null;
        }
      };
      const parent = parentScore(fileText, git);
      if (parent === null) {
        // Only the commit that introduces the score file has no parent score.
        expect(pinned.ratchet).toEqual([]);
        return;
      }
      expect(unexcused(parent, pinned)).toEqual([]);
    },
  );

  it("names a technique or a removed rule, a reason and a reviewer in every ratchet entry", () => {
    const keys = new Set([...Object.keys(pinned.techniques), ...BENIGN.map((b) => b.id), "control-day", "vulns"]);
    // Or a removed rule: a technique that leaves with its rule is excused by an entry naming the rule it was.
    const removedRule = (t: string): boolean => /^V-[0-9]{3}[a-z]?$/.test(t) && !RULES.some((x) => x.id === t);
    for (const r of pinned.ratchet) {
      expect(keys.has(r.technique) || removedRule(r.technique), r.technique).toBe(true);
      expect(r.reason.trim(), r.technique).not.toBe("");
      expect(r.reviewer.trim(), r.technique).not.toBe("");
    }
  });

  describe("the ratchet rule", () => {
    const base = (): Score => ({
      schema: 1,
      generator: GENERATOR,
      label: "Synthetic and offline",
      corpus: { attack: 2, benign: 1 },
      techniques: { "V-001": { variants: 2, detected: 2, recall: 1 } },
      variants: { "V-001.a": ["V-001 A"], "V-001.b": ["V-001 B"] },
      benign: { "deployer.x": [] },
      benign_false_positives: 0,
      control_day_open: ["V-002 X"],
      ratchet: [],
    });

    it("finds a recall drop, a missed check, a removed variant, a new false positive and a noisier quiet day", () => {
      const now = base();
      now.techniques["V-001"] = { variants: 1, detected: 0, recall: 0 };
      now.variants = { "V-001.a": [] };
      now.benign = { "deployer.x": ["V-003 critical New role"] };
      now.control_day_open = ["V-002 X", "V-041 Y"];
      expect(drops(base(), now).map((d) => d.technique)).toEqual([
        "V-001",
        "V-001",
        "V-001",
        "deployer",
        "control-day",
      ]);
      expect(unexcused(base(), now)).toHaveLength(5);
    });

    it("finds a check that still fires at a lower severity", () => {
      const at = (severity: Sev): Score => ({
        ...base(),
        variant_findings: { "V-001.a": [{ check: "V-001 A", state: "NEW", severity }] },
      });
      expect(drops(at("high"), at("medium"))).toEqual([{ technique: "V-001", what: "V-001.a severity fell: V-001 A" }]);
      expect(drops(at("high"), base())).toHaveLength(1);
      expect(drops(at("high"), at("critical"))).toEqual([]);
      expect(drops(base(), at("low"))).toEqual([]);
    });

    it("lets a ratchet entry added in this commit excuse its own technique only", () => {
      const now = base();
      now.variants = { "V-001.a": ["V-001 A"], "V-001.b": [] };
      now.benign = { "deployer.x": ["V-003 critical New role"] };
      now.ratchet = [{ technique: "V-001", reason: "check split in two", reviewer: "keeper@example.test" }];
      expect(unexcused(base(), now).map((d) => d.technique)).toEqual(["deployer"]);
    });

    it("does not let an entry carried from the parent, or one without a reviewer, excuse a new drop", () => {
      const parent = base();
      parent.ratchet = [{ technique: "V-001", reason: "old", reviewer: "keeper@example.test" }];
      const now = { ...base(), ratchet: [...parent.ratchet], variants: { "V-001.a": ["V-001 A"], "V-001.b": [] } };
      expect(unexcused(parent, now)).toHaveLength(1);
      const unsigned = {
        ...base(),
        ratchet: [{ technique: "V-001", reason: "why", reviewer: " " }],
        variants: { "V-001.a": ["V-001 A"], "V-001.b": [] },
      };
      expect(unexcused(base(), unsigned)).toHaveLength(1);
    });

    it("never lets a ratchet entry be removed", () => {
      const parent = base();
      parent.ratchet = [{ technique: "V-001", reason: "old", reviewer: "keeper@example.test" }];
      const now = { ...base(), ratchet: [{ technique: "V-001", reason: "new", reviewer: "keeper@example.test" }] };
      expect(unexcused(parent, now).map((d) => d.technique)).toEqual(["ratchet"]);
    });

    // The fake answers rev-parse for the named revisions, merge-base from `base` (null: no main), show from files, and
    // --is-shallow-repository from `shallow` (null: git cannot say).
    const fake =
      (
        files: Record<string, string | undefined>,
        revs: string[],
        base: string | null = "HEAD-ID",
        shallow: boolean | null = null,
      ) =>
      (args: string[]): string | null => {
        if (args[1] === "--is-shallow-repository") return shallow === null ? null : `${shallow}\n`;
        if (args[0] === "rev-parse") {
          const rev = args[2] as string;
          return revs.includes(rev) ? (rev === "HEAD" ? "HEAD-ID\n" : "x\n") : null;
        }
        if (args[0] === "merge-base") return base === null ? null : `${base}\n`;
        return files[(args[1] as string).split(":")[0] as string] ?? null;
      };

    // On main itself (the merge-base is HEAD): the commit before the change, as before.
    it("reads main's own parent on main: HEAD while the score is being changed, HEAD^ once it is committed", () => {
      const a = renderScore(base());
      const b = renderScore({ ...base(), control_day_open: [] });
      expect(parentScore(b, fake({ HEAD: a, "HEAD^": "{}" }, ["HEAD", "HEAD^"]))?.control_day_open).toEqual([
        "V-002 X",
      ]);
      expect(parentScore(a, fake({ HEAD: a, "HEAD^": b }, ["HEAD", "HEAD^"]))?.control_day_open).toEqual([]);
      expect(parentScore(a, fake({ HEAD: a }, ["HEAD", "HEAD^"]))).toBeNull();
      expect(parentScore(a, fake({}, ["HEAD"]))).toBeNull();
      expect(() => parentScore(a, fake({ HEAD: a }, ["HEAD"]))).toThrow(/parent commit is not in this clone/);
      expect(() => parentScore(a, fake({}, []))).toThrow(/no git history/);
    });

    it("holds the repository's first commit to its own score, and a shallow clone to nothing until it is fetched", () => {
      const a = renderScore(base());
      expect(parentScore(a, fake({ HEAD: a }, ["HEAD"], "HEAD-ID", false))).toEqual(base());
      expect(() => parentScore(a, fake({ HEAD: a }, ["HEAD"], "HEAD-ID", true))).toThrow(
        /parent commit is not in this clone/,
      );
      // A score changed on top of the first commit is still held to the committed one.
      const lowered = renderScore({ ...base(), variants: { "V-001.a": ["V-001 A"], "V-001.b": [] } });
      expect(parentScore(lowered, fake({ HEAD: a }, ["HEAD"], "HEAD-ID", false))).toEqual(base());
    });

    // Commit A lowers recall and rewrites the score, commit B touches something else. Measured
    // against HEAD^ (= A) at B, the drop had already become the bar. The branch is held to its merge-base with main
    // instead.
    it("holds a branch to its merge-base with main, so a drop committed before the tip is still caught", () => {
      const before = base();
      const lowered = { ...base(), variants: { "V-001.a": ["V-001 A"], "V-001.b": [] } };
      const at = renderScore(lowered);
      const git = fake({ HEAD: at, "HEAD^": at, BASE: renderScore(before) }, ["HEAD", "HEAD^"], "BASE");
      const ref = parentScore(at, git);
      expect(ref).toEqual(before);
      expect(unexcused(ref as NonNullable<typeof ref>, lowered).length).toBeGreaterThan(0);
      // A branch cut before the score file existed has nothing to hold it to yet.
      expect(parentScore(at, fake({ HEAD: at, "HEAD^": at }, ["HEAD", "HEAD^"], "BASE"))).toBeNull();
      // No main to measure against: never pass blind.
      expect(() => parentScore(at, fake({ HEAD: at }, ["HEAD", "HEAD^"], null))).toThrow(/no main branch/);
    });

    it("finds a vulnerability corpus whose recall, precision or passing cases fell, and lets a reviewed entry excuse it", () => {
      const withVulns = (over: Partial<NonNullable<Score["vulns"]>> = {}): Score => ({
        ...base(),
        vulns: {
          cases: 2,
          expectations: 4,
          passed: 4,
          recall: 1,
          precision: 1,
          results: { a: "pass", b: "pass" },
          ...over,
        },
      });
      const parent = withVulns();
      expect(drops(parent, withVulns())).toEqual([]);
      const worse = withVulns({ passed: 3, recall: 0.5, precision: 0.5, results: { a: "pass", b: "fail" } });
      expect(drops(parent, worse).map((d) => d.what)).toEqual([
        "recall 1 -> 0.5",
        "precision 1 -> 0.5",
        "answers as designed 4/4 -> 3/4",
        "case b no longer passes",
      ]);
      expect(drops(parent, withVulns({ results: { a: "pass" } })).map((d) => d.what)).toEqual(["case b removed"]);
      expect(drops(parent, base()).map((d) => d.what)).toEqual(["the vulnerability corpus score removed"]);
      expect(drops(base(), withVulns())).toEqual([]);
      const excused = {
        ...worse,
        ratchet: [{ technique: "vulns", reason: "case split in two", reviewer: "keeper@example.test" }],
      };
      expect(unexcused(parent, excused)).toEqual([]);
      expect(unexcused(parent, worse)).toHaveLength(4);
    });

    it("accepts a commit that only adds detections, variants or quiet benign variants", () => {
      const now = base();
      now.variants["V-001.c"] = [];
      now.variants["V-001.a"] = ["V-001 A", "V-001 A2"];
      now.benign["deployer.y"] = [];
      expect(drops(base(), now)).toEqual([]);
    });
  });
});
