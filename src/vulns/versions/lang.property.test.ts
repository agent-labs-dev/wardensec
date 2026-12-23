import { describe, expect, it } from "vitest";
import { startCpuTimer } from "../../testing/__fixtures__/cpu-time.js";
import { property, type Rand } from "../../testing/rng.js";
import { composer, golang, maven, nuget, pep440, rubygems, semver, semverStrict } from "./index.js";

// property tests for every language comparator (total order, antisymmetry, transitivity, parse-print round trip) and a
// fuzz test per comparator (no crash, unknown for what does not parse, bounded time).

interface Comparator<P> {
  parse(s: string): P | null;
  print(p: P): string;
  compare(a: string, b: string): -1 | 0 | 1 | "unknown";
}

const num = (r: Rand, max = 3): string => {
  let s = String(r.int(0, 9));
  for (let i = 1, n = r.int(1, max); i < n; i++) s += String(r.int(0, 9));
  return s;
};
const nz = (r: Rand, max = 3): string => String(r.int(1, 9)) + (r.chance(0.3) ? num(r, max) : "");

function semverText(r: Rand, v = ""): string {
  let s = `${v}${nz(r)}.${nz(r)}.${nz(r)}`;
  if (r.chance(0.5)) {
    const ids: string[] = [];
    for (let i = 0, n = r.int(1, 3); i < n; i++)
      ids.push(r.chance(0.5) ? nz(r, 2) : r.pick(["alpha", "beta", "rc", "x-y", "0a", "Z"]));
    s += `-${ids.join(".")}`;
  }
  if (r.chance(0.2)) s += `+b${num(r)}`;
  return s;
}

function goText(r: Rand): string {
  const v = r.chance(0.8) ? "v" : "";
  if (r.chance(0.15)) return `${v}${nz(r)}${r.chance(0.5) ? `.${nz(r)}` : ""}`;
  if (r.chance(0.2)) return `${v}${nz(r)}.${nz(r)}.${nz(r)}-0.2019${num(r, 2).padStart(10, "0")}-abcdef${num(r, 2)}`;
  return semverText(r, v).replace(/\+.*/, r.chance(0.2) ? "+incompatible" : "");
}

function pepText(r: Rand): string {
  let s = r.chance(0.15) ? `${r.int(0, 3)}!` : "";
  s += num(r, 2);
  for (let i = 0, n = r.int(0, 3); i < n; i++) s += `.${num(r, 2)}`;
  if (r.chance(0.4))
    s +=
      r.pick(["", ".", "-", "_"]) +
      r.pick(["a", "alpha", "b", "beta", "c", "rc", "pre", "preview"]) +
      (r.chance(0.7) ? num(r, 2) : "");
  if (r.chance(0.3))
    s += r.chance(0.3)
      ? `-${num(r, 2)}`
      : r.pick([".", "-", "_"]) + r.pick(["post", "rev", "r"]) + (r.chance(0.7) ? num(r, 2) : "");
  if (r.chance(0.3)) s += `${r.pick([".", "-", "_"])}dev${r.chance(0.7) ? num(r, 2) : ""}`;
  if (r.chance(0.25)) {
    s += `+${r.pick(["abc", "5", "007", "Ubuntu"])}`;
    for (let i = 0, n = r.int(0, 2); i < n; i++) s += r.pick([".", "-", "_"]) + r.pick(["x", "1", "20"]);
  }
  return r.chance(0.2) ? s.toUpperCase() : s;
}

function mavenText(r: Rand): string {
  const piece = (): string =>
    r.chance(0.6)
      ? num(r, 2)
      : r.pick([
          "alpha",
          "beta",
          "a",
          "b",
          "m",
          "rc",
          "cr",
          "snapshot",
          "ga",
          "final",
          "release",
          "sp",
          "foo",
          "SNAPSHOT",
        ]);
  let s = num(r, 2);
  for (let i = 0, n = r.int(0, 4); i < n; i++) s += r.pick([".", "-", ""]) + piece();
  return s;
}

function gemText(r: Rand): string {
  let s = num(r, 2);
  for (let i = 0, n = r.int(0, 4); i < n; i++)
    s += r.pick([".", ".", "-", ""]) + (r.chance(0.6) ? num(r, 2) : r.pick(["a", "b", "rc", "pre", "beta"]));
  return s.replace(/\.(?=[.-])/g, "").replace(/-(?=[.-])/g, "");
}

function composerText(r: Rand): string {
  let s = r.chance(0.2) ? "v" : "";
  s += num(r, 2);
  for (let i = 0, n = r.int(0, 3); i < n; i++) s += `.${num(r, 2)}`;
  if (r.chance(0.5)) {
    s += r.pick(["", "-", ".", "_"]) + r.pick(["alpha", "a", "beta", "b", "RC", "rc", "patch", "pl", "p", "stable"]);
    if (r.chance(0.7)) s += r.pick(["", ".", "-"]) + num(r, 2);
  }
  if (r.chance(0.3)) s += `${r.pick(["-", ".", ""])}dev`;
  if (r.chance(0.1)) s += "+build1";
  return s;
}

function nugetText(r: Rand): string {
  let s = num(r, 2);
  for (let i = 0, n = r.int(0, 3); i < n; i++) s += `.${num(r, 2)}`;
  if (r.chance(0.5)) {
    const ids: string[] = [];
    for (let i = 0, n = r.int(1, 3); i < n; i++)
      ids.push(r.chance(0.5) ? num(r, 2) : r.pick(["alpha", "Beta", "rc", "x-y", "0a", "Z"]));
    s += `-${ids.join(".")}`;
  }
  if (r.chance(0.2)) s += "+meta.1";
  return s;
}

function checkOrder<P>(name: string, c: Comparator<P>, gen: (r: Rand) => string): void {
  describe(name, () => {
    it("parses every generated version and prints it back to an equal version that prints the same", () => {
      property({ seed: 11, runs: 500 }, (r) => {
        const s = gen(r);
        const p = c.parse(s);
        expect(p, s).not.toBeNull();
        if (p === null) return;
        const printed = c.print(p);
        const again = c.parse(printed);
        expect(again, printed).not.toBeNull();
        if (again === null) return;
        expect(c.print(again)).toBe(printed);
        expect(c.compare(s, printed), `${s} -> ${printed}`).toBe(0);
      });
    });

    it("is a total order: reflexive, antisymmetric and transitive", () => {
      property({ seed: 23, runs: 1500 }, (r) => {
        const [a, b, d] = [gen(r), gen(r), gen(r)];
        expect(c.compare(a, a)).toBe(0);
        const ab = c.compare(a, b);
        const ba = c.compare(b, a);
        expect(ab, `${a} ? ${b}`).not.toBe("unknown");
        expect(ab === 0 ? 0 : -(ab as number), `${a} ? ${b}`).toBe(ba === 0 ? 0 : ba);
        const bd = c.compare(b, d);
        const ad = c.compare(a, d);
        if (ab !== "unknown" && bd !== "unknown" && ab <= 0 && bd <= 0)
          expect(ad === "unknown" ? 2 : ad, `${a} ${b} ${d}`).toBeLessThanOrEqual(0);
        if (ab !== "unknown" && bd !== "unknown" && ab >= 0 && bd >= 0)
          expect(ad === "unknown" ? -2 : ad, `${a} ${b} ${d}`).toBeGreaterThanOrEqual(0);
        if (ab === 0 && bd !== "unknown") expect(ad, `${a} = ${b}`).toBe(bd);
      });
    });

    it("sorts consistently: a sorted list is pairwise ordered", () => {
      property({ seed: 31, runs: 40 }, (r) => {
        const list = Array.from({ length: 30 }, () => gen(r));
        const sorted = [...list].sort((x, y) => c.compare(x, y) as number);
        for (let i = 0; i + 1 < sorted.length; i++) {
          expect(c.compare(sorted[i] as string, sorted[i + 1] as string)).not.toBe(1);
        }
      });
    });

    it("survives fuzzing: no throw, unknown for garbage, bounded time", () => {
      const alphabet = "0123456789.:-~+^_!abcdefprvwz \u0000\n‮é/*%{}";
      const elapsedCpuMs = startCpuTimer();
      property({ seed: 47, runs: 3000 }, (r) => {
        const len = r.chance(0.1) ? r.int(100, 400) : r.int(0, 24);
        let s = "";
        for (let i = 0; i < len; i++) s += alphabet[r.int(0, alphabet.length - 1)];
        const p = c.parse(s);
        if (len > 128) expect(p).toBeNull();
        const out = c.compare(s, "1.0.0");
        expect(out === "unknown" || out === -1 || out === 0 || out === 1).toBe(true);
        if (p === null) expect(out).toBe("unknown");
        else expect(c.parse(c.print(p)), s).not.toBeNull();
      });
      for (const ch of ["-", "0", "9", ".", "a", "+", "_", "!"]) {
        for (const n of [127, 128, 129, 10_000]) {
          const s = `1${ch.repeat(n - 1)}`;
          const out = c.compare(s, s);
          expect(out === "unknown" || out === 0).toBe(true);
        }
      }
      expect(elapsedCpuMs()).toBeLessThan(10_000);
    });
  });
}

checkOrder("semver", semver, (r) => semverText(r, r.chance(0.2) ? "v" : ""));
checkOrder("semver (Cargo)", semverStrict, (r) => semverText(r));
checkOrder("golang", golang, goText);
checkOrder("pep440", pep440, pepText);
checkOrder("maven", maven, mavenText);
checkOrder("rubygems", rubygems, gemText);
checkOrder("composer", composer, composerText);
checkOrder("nuget", nuget, nugetText);
