import { describe, expect, it } from "vitest";
import { startCpuTimer } from "../../testing/__fixtures__/cpu-time.js";
import { property, type Rand } from "../../testing/rng.js";
import { apk } from "./apk.js";
import { cpeVersion } from "./cpe.js";
import { dpkg } from "./dpkg.js";
import { compareKernel, kernelFromPackage, kernelFromUname, parseKernelIdentity, printKernel } from "./kernel.js";
import { rpm } from "./rpm.js";

// property tests for every comparator (total order, antisymmetry, transitivity, parse-print round trip) and a fuzz test
// per comparator (no crash, unknown for what does not parse, bounded time).

interface Comparator<P> {
  parse(s: string): P | null;
  print(p: P): string;
  compare(a: string, b: string): -1 | 0 | 1 | "unknown";
}

const digits = (r: Rand, max = 3): string => {
  const n = r.int(1, max);
  let s = String(r.int(0, 9));
  for (let i = 1; i < n; i++) s += String(r.int(0, 9));
  return s;
};
const word = (r: Rand): string => r.pick(["a", "b", "rc", "dfsg", "ubuntu", "el", "git", "pre", "z"]);

function dpkgVersion(r: Rand): string {
  const piece = (): string => (r.chance(0.7) ? digits(r) : word(r));
  const sep = (): string => r.pick([".", ".", "+", "~", ""]);
  let up = digits(r);
  for (let i = 0, n = r.int(0, 4); i < n; i++) up += sep() + piece();
  let v = up;
  if (r.chance(0.6)) {
    let rev = piece();
    for (let i = 0, n = r.int(0, 3); i < n; i++) rev += r.pick([".", "+", "~", ""]) + piece();
    v = `${up}-${rev}`;
  }
  return r.chance(0.2) ? `${r.int(0, 3)}:${v}` : v;
}

function rpmVersion(r: Rand): string {
  const piece = (): string => (r.chance(0.7) ? digits(r) : word(r));
  const part = (): string => {
    let s = piece();
    for (let i = 0, n = r.int(0, 4); i < n; i++) s += r.pick([".", ".", "_", "+", "~", "^", ""]) + piece();
    return s;
  };
  const v = r.chance(0.7) ? `${part()}-${part()}` : part();
  return r.chance(0.2) ? `${r.int(0, 3)}:${v}` : v;
}

function apkVersion(r: Rand): string {
  let v = digits(r);
  for (let i = 0, n = r.int(0, 3); i < n; i++) v += `.${digits(r)}`;
  if (r.chance(0.2)) v += r.pick(["a", "b", "z"]);
  for (let i = 0, n = r.int(0, 2); i < n; i++) {
    v += `_${r.pick(["alpha", "beta", "pre", "rc", "cvs", "svn", "git", "hg", "p"])}`;
    if (r.chance(0.6)) v += digits(r);
  }
  if (r.chance(0.5)) v += `-r${digits(r, 2)}`;
  return v;
}

function cpeVersionText(r: Rand): string {
  let v = digits(r);
  for (let i = 0, n = r.int(0, 3); i < n; i++)
    v += r.pick([".", ".", "-", "_", ""]) + (r.chance(0.7) ? digits(r) : r.pick(["a", "p", "rc", "beta", "w"]));
  return v;
}

function checkOrder<P>(name: string, c: Comparator<P>, gen: (r: Rand) => string): void {
  describe(name, () => {
    it("parses every generated version and prints it back to an equal version that prints the same", () => {
      property({ seed: 11, runs: 400 }, (r) => {
        const s = gen(r);
        const p = c.parse(s);
        expect(p, s).not.toBeNull();
        if (p === null) return;
        const printed = c.print(p);
        const again = c.parse(printed);
        expect(again, printed).not.toBeNull();
        if (again === null) return;
        expect(c.print(again)).toBe(printed);
        expect(c.compare(s, printed)).toBe(0);
      });
    });

    it("is a total order: reflexive, antisymmetric and transitive", () => {
      property({ seed: 23, runs: 400 }, (r) => {
        const [a, b, d] = [gen(r), gen(r), gen(r)];
        expect(c.compare(a, a)).toBe(0);
        const ab = c.compare(a, b);
        const ba = c.compare(b, a);
        expect(ab).not.toBe("unknown");
        expect(ab === 0 ? 0 : -(ab as number)).toBe(ba === 0 ? 0 : ba);
        const bd = c.compare(b, d);
        const ad = c.compare(a, d);
        if (ab !== "unknown" && bd !== "unknown" && ab <= 0 && bd <= 0)
          expect(ad === "unknown" ? 2 : ad).toBeLessThanOrEqual(0);
        if (ab !== "unknown" && bd !== "unknown" && ab >= 0 && bd >= 0)
          expect(ad === "unknown" ? -2 : ad).toBeGreaterThanOrEqual(0);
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
      const alphabet = "0123456789.:-~+^_abcrpz \u0000\n\u202e\u00e9/*%{}";
      const elapsedCpuMs = startCpuTimer();
      property({ seed: 47, runs: 3000 }, (r) => {
        const len = r.chance(0.1) ? r.int(100, 400) : r.int(0, 24);
        let s = "";
        for (let i = 0; i < len; i++) s += alphabet[r.int(0, alphabet.length - 1)];
        const p = c.parse(s);
        if (len > 128) expect(p).toBeNull();
        const out = c.compare(s, "1.0");
        expect(out === "unknown" || out === -1 || out === 0 || out === 1).toBe(true);
        if (p === null) expect(out).toBe("unknown");
      });
      for (const ch of ["~", "0", "9", ".", "a", "^", "_"]) {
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

checkOrder("dpkg", dpkg, dpkgVersion);
checkOrder("rpm", rpm, rpmVersion);
checkOrder("apk", apk, apkVersion);
checkOrder("cpe", cpeVersion, cpeVersionText);

describe("distro kernels", () => {
  const ubuntuPkg = (r: Rand) =>
    kernelFromPackage("ubuntu", "linux-aws", `5.15.0-${r.int(1000, 1100)}.${r.int(1, 99)}`);
  const amznPkg = (r: Rand) =>
    kernelFromPackage("amzn", "kernel", `5.10.${r.int(100, 300)}-${r.int(100, 300)}.${r.int(100, 999)}.amzn2`);

  it("is a total order over one distro's package versions, and round-trips", () => {
    for (const gen of [ubuntuPkg, amznPkg]) {
      property({ seed: 5, runs: 300 }, (r) => {
        const [a, b, c] = [gen(r), gen(r), gen(r)];
        if (a === null || b === null || c === null) throw new Error("generated kernel did not parse");
        expect(compareKernel(a, a)).toBe(0);
        const ab = compareKernel(a, b);
        const ba = compareKernel(b, a);
        expect(ab).not.toBe("unknown");
        expect(ab === 0 ? 0 : -(ab as number)).toBe(ba === 0 ? 0 : ba);
        const bc = compareKernel(b, c);
        if ((ab as number) <= 0 && (bc as number) <= 0) expect(compareKernel(a, c) as number).toBeLessThanOrEqual(0);
        const back = parseKernelIdentity(printKernel(a));
        expect(back && compareKernel(back, a)).toBe(0);
      });
    }
  });

  it("survives fuzzing of uname strings", () => {
    const alphabet = "0123456789.-_abcdefgilmnorstuwxyz \u0000\u202e";
    const elapsedCpuMs = startCpuTimer();
    property({ seed: 9, runs: 3000 }, (r) => {
      const len = r.chance(0.1) ? r.int(100, 300) : r.int(0, 40);
      let s = "";
      for (let i = 0; i < len; i++) s += alphabet[r.int(0, alphabet.length - 1)];
      for (const d of ["ubuntu", "debian", "amzn", "rhel", "bottlerocket"] as const) {
        const k = kernelFromUname(d, s);
        if (len > 128) expect(k).toBeNull();
        if (k !== null) expect(parseKernelIdentity(printKernel(k))).not.toBeNull();
        parseKernelIdentity(s);
      }
    });
    expect(elapsedCpuMs()).toBeLessThan(10_000);
  });
});
