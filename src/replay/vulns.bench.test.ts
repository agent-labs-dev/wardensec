import { describe, expect, it } from "vitest";
import { CORPUS, type CorpusCase } from "../selfplay/vuln-corpus.js";
import { startCpuTimer } from "../testing/__fixtures__/cpu-time.js";
import { BOUNDS, measureDelta, measureWholeRun, runCorpus } from "./vulns.bench.js";

// The precision corpus, and the whole-run bounds every release is held to.

describe("the precision corpus", () => {
  const { score, failures } = runCorpus();

  it("answers every question as the design says, and says which one failed when it does not", () => {
    expect(failures).toEqual([]);
    expect(score.passed).toBe(score.expectations);
    expect(Object.values(score.results).every((r) => r === "pass")).toBe(true);
  });

  it("holds one case per door the design names", () => {
    const ids = new Set(CORPUS.map((c) => c.id));
    for (const id of [
      "kernel-kev-fixed-by-usn",
      "python3-urllib3-backport",
      "nginx-from-debian",
      "fat-jar-on-ssm-host",
      "withdrawn-advisory",
      "lying-tag",
      "unparseable-version",
      "scanner-hand-over",
      "lapsed-inspector-coverage",
      "mixed-digest-daemonset",
      "private-package-named-like-a-squatter",
      "hash-confirmed-malicious",
      "forged-surge",
      "recon-probe-on-vulnerable-host",
    ]) {
      expect(ids.has(id), id).toBe(true);
    }
    expect(new Set([...ids]).size).toBe(CORPUS.length);
  });

  it("finds every known-affected environment and no known-not-affected one: recall and precision are 1", () => {
    expect(score.recall).toBe(1);
    expect(score.precision).toBe(1);
    expect(score.cases).toBe(CORPUS.length);
  });

  it("the trap that started the rule: a fat jar on an SSM host is could not tell, never not affected", () => {
    const c = CORPUS.find((x) => x.id === "fat-jar-on-ssm-host") as CorpusCase;
    const { score: s } = runCorpus([c]);
    expect(s.results["fat-jar-on-ssm-host"]).toBe("pass");
    const wrong: CorpusCase = {
      ...c,
      id: "fat-jar-called-clean",
      expect: [
        { kind: "answer", resource: "i-3", advisory: "GHSA-jfh8-c2jp-5v3q", answer: "not_affected", by: "absence" },
      ],
    };
    const bad = runCorpus([wrong]);
    expect(bad.score.results["fat-jar-called-clean"]).toBe("fail");
    expect(bad.failures[0]?.got).toBe("could not tell (ecosystem_not_listed)");
  });

  it("can fail: a wrong expectation is named, and a false positive lowers precision", () => {
    const c = CORPUS.find((x) => x.id === "distro-fix-applied") as CorpusCase;
    const wrong: CorpusCase = {
      ...c,
      id: "distro-fix-called-affected",
      expect: [{ kind: "answer", resource: "i-1", advisory: "USN-6900-1", answer: "affected", by: "match" }],
    };
    const r = runCorpus([wrong]);
    expect(r.failures).toHaveLength(1);
    expect(r.score.recall).toBe(0);
    // A case that says "not affected" where the chain says affected is a false positive.
    const plain = CORPUS.find((x) => x.id === "affected-plain") as CorpusCase;
    const fp = runCorpus([
      {
        ...plain,
        id: "plain-called-clean",
        expect: [{ kind: "answer", resource: "i-1", advisory: "USN-6900-1", answer: "not_affected", by: "version" }],
      },
    ]);
    expect(fp.score.precision).toBe(0);
  });

  it("reports the same score twice: the corpus is deterministic", () => {
    expect(runCorpus().score).toEqual(score);
  });
});

describe("the whole-run benchmark", () => {
  it("2 million package rows through the whole chain stay inside 30 s and 384 MiB for the matcher and 1,536 MiB overall", () => {
    const run = measureWholeRun(BOUNDS.rows, undefined, undefined, startCpuTimer);
    expect(run.rows).toBe(2_000_000);
    expect(run.matches).toBeGreaterThan(0);
    expect(run.items).toBe(run.matches);
    expect(run.matcher_ms / 1000).toBeLessThan(BOUNDS.matcher_seconds);
    expect(run.matcher_mib).toBeLessThan(BOUNDS.matcher_mib);
    expect(run.peak_mib).toBeLessThan(BOUNDS.heap_mib);
  }, 180_000);

  it("a new advisory is on the board of the very next run, and not before it", async () => {
    const d = await measureDelta();
    expect(d.before.filter((x) => x.startsWith("V-046") || x.startsWith("V-047"))).toEqual([]);
    expect(d.after).toEqual(
      expect.arrayContaining([
        "V-046 Known vulnerability in an installed package",
        "V-046 New advisory today matches software in the environment",
      ]),
    );
    expect(d.ticks).toBeLessThanOrEqual(BOUNDS.delta_ticks);
  }, 120_000);

  it("states the bounds the release is held to", () => {
    expect(BOUNDS).toEqual({ rows: 2_000_000, heap_mib: 1536, matcher_mib: 384, matcher_seconds: 30, delta_ticks: 1 });
  });
});
