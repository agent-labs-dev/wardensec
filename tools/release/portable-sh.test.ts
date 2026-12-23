// biome-ignore lint/style/noRestrictedImports: test only. Runs the ceremony script's rn_newest under sh with a POSIX-only sed
import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { makeTempDir } from "../../src/testing/__fixtures__/temp.js";
import { isPublicSnapshot } from "../open-core-paths.js";

// The ceremony machine is a Mac (docs/release-ceremony.md), so the shell the ceremony runs is POSIX sh over BSD tools.
// Regression: root-2 cosign must not fail with "roots holds no root file" because rn_newest's sed used `\|`, a GNU extension
// that BSD sed matches against nothing, while CI (GNU sed) passed. This file stops the class two ways: a grep of the
// scripts for the GNU-only constructs, and rn_newest run through `sed --posix`, which turns the GNU extensions off.

const REL = fileURLToPath(new URL(".", import.meta.url));
const published = isPublicSnapshot();
const SCRIPTS = [
  ...readdirSync(REL)
    .filter((f) => f.endsWith(".sh"))
    .map((f) => join(REL, f)),
  ...(published ? [] : [fileURLToPath(new URL("../vendor/feed-deploy.sh", import.meta.url))]),
];

type Rule = { name: string; hit: (line: string, file: string) => boolean };

const has = (re: RegExp) => (line: string) => re.test(line);
const RULES: Rule[] = [
  { name: "sed: \\| \\+ \\? in a pattern (GNU BRE extensions)", hit: (l) => /\bsed\b/.test(l) && /\\[|+?]/.test(l) },
  { name: "sed: -r (use -E)", hit: has(/\bsed\b[^|]*\s-[A-Za-z]*r|--regexp-extended/) },
  { name: "sed: -i without a suffix argument", hit: has(/\bsed\b[^|]*\s-[A-Za-z]*i(\s|$)|--in-place/) },
  { name: "sed: a long option", hit: has(/\bsed\b[^|]*\s--[a-z]/) },
  {
    name: "sed/grep: \\b \\w \\s \\< \\> (GNU escapes)",
    hit: (l) => /\b(sed|grep)\b/.test(l) && /\\[wWsSbB<>]/.test(l),
  },
  { name: "grep -P", hit: has(/\bgrep\b[^|]*\s-[A-Za-z]*P|--perl-regexp/) },
  { name: "date -d / --date", hit: has(/\bdate\b[^|]*\s(-[A-Za-z]*d\b|--date)/) },
  { name: "readlink -f", hit: has(/\breadlink\s+-[A-Za-z]*f/) },
  { name: "stat -c", hit: has(/\bstat\s+-[A-Za-z]*c/) },
  { name: "sha256sum without the shasum fallback", hit: (l, f) => /\bsha256sum\b/.test(l) && !/shasum -a 256/.test(f) },
  { name: "base64 -w / --wrap", hit: has(/\bbase64\b[^|]*\s(-[A-Za-z]*w|--wrap)/) },
  { name: "mktemp without a template", hit: (l) => /\bmktemp\b/.test(l) && !/XXXXXX/.test(l) },
  { name: "xargs -r", hit: has(/\bxargs\b[^|]*\s(-[A-Za-z]*r\b|--no-run-if-empty)/) },
  { name: "cp with a long option", hit: has(/\bcp\s+(-[A-Za-z]+\s+)*--[a-z]/) },
  { name: "sort -V", hit: has(/\bsort\b[^|]*\s(-[A-Za-z]*V|--version-sort)/) },
  { name: "head -n with a negative count", hit: has(/\bhead\s+-n\s*-[0-9]/) },
  { name: "find -printf", hit: has(/\bfind\b[^|]*-printf/) },
  { name: "echo -e / -n (sh echo differs; use printf)", hit: has(/\becho\s+-[en]/) },
  { name: "ls with a long option", hit: has(/\bls\s+(-[A-Za-z]+\s+)*--[a-z]/) },
];

/** The lines of a script that are code: comments out, the line number kept. */
function codeLines(text: string): { n: number; line: string }[] {
  return text
    .split("\n")
    .map((line, i) => ({ n: i + 1, line }))
    .filter(({ line }) => !/^\s*#/.test(line));
}

describe("the ceremony shell is portable to BSD tools", () => {
  it("covers the shipped scripts and the private ceremony where present", () => {
    expect(SCRIPTS.length).toBeGreaterThan(0);
    expect(SCRIPTS.includes(join(REL, "ceremony.sh"))).toBe(!published);
  });

  it("has no GNU-only construct in any script the ceremony machine runs", () => {
    const found: string[] = [];
    for (const file of SCRIPTS) {
      const text = readFileSync(file, "utf8");
      for (const { n, line } of codeLines(text)) {
        for (const r of RULES)
          if (r.hit(line, text))
            found.push(`${file.slice(REL.length - "tools/release/".length)}:${n} ${r.name}: ${line.trim()}`);
      }
    }
    expect(found).toEqual([]);
  });

  it("the rules do catch each construct they name (the grep is not vacuous)", () => {
    const bad = [
      "x=$(ls d | sed -n 's/^\\([2-9]\\|[1-9][0-9]*\\)\\.txt$/\\1/p')",
      "sed 's/a\\+/b/' f",
      "sed -r 's/(a)/\\1/' f",
      "sed -i 's/a/b/' f",
      "sed --expression=s/a/b/ f",
      "grep '\\bword\\b' f",
      "grep -P 'a(?=b)' f",
      "date -d '2 days ago' +%s",
      'readlink -f "$0"',
      "stat -c %s f",
      "sha256sum f",
      "base64 -w0 f",
      "t=$(mktemp)",
      "ls | xargs -r rm",
      "cp --reflink=auto a b",
      "sort -V l",
      "head -n -1 f",
      "find . -printf '%p'",
      "echo -e 'a\\tb'",
    ];
    for (const b of bad)
      expect(
        RULES.some((r) => r.hit(b, "")),
        b,
      ).toBe(true);
    const good = [
      "ls d | sed -n -E 's/^([2-9]|[1-9][0-9]+)\\.txt$/\\1/p'",
      "sed -i.bak 's/a/b/' f",
      `t=$(mktemp -d "\${TMPDIR:-/tmp}/x.XXXXXX")`,
      "openssl dgst -sha256 -r <f",
      "cp -R a/. b/",
      "head -n 1 f",
      "date -u +%Y-%m-%dT%H:%M:%SZ",
    ];
    for (const g of good)
      expect(
        RULES.filter((r) => r.hit(g, "")).map((r) => r.name),
        g,
      ).toEqual([]);
  });
});

describe("release ceremony scripts", () => {
  if (published) {
    it("omits the vendor scripts from the public snapshot", () => {
      expect(readdirSync(REL)).not.toContain("ceremony.sh");
      expect(readdirSync(join(REL, ".."))).not.toContain("vendor");
    });
    return;
  }
  const text = readFileSync(join(REL, "ceremony.sh"), "utf8");
  const fn = text.match(/^rn_newest\(\) \{.*\n(?:.*\n)*?\}$/m);

  /** rn_newest as written in ceremony.sh, run in sh with `sed` replaced by `sed --posix` (GNU extensions off). */
  function newest(names: string[]): { out: string; err: string; status: number | null } {
    const dir = makeTempDir("wd-portable-");
    try {
      const roots = join(dir, "roots");
      mkdirSync(roots);
      for (const n of names) writeFileSync(join(roots, n), "x\n");
      const bin = join(dir, "bin");
      mkdirSync(bin);
      const real = spawnSync("sh", ["-c", "command -v sed"], { encoding: "utf8" }).stdout.trim();
      writeFileSync(join(bin, "sed"), `#!/bin/sh\nexec ${real} --posix "$@"\n`);
      chmodSync(join(bin, "sed"), 0o755);
      const prog = `die() { printf 'die: %s\\n' "$1" >&2; exit 3; }\n${fn?.[0]}\nrn_newest\nprintf '%s\\n' "$rn_n"\n`;
      const r = spawnSync("sh", ["-c", prog], {
        encoding: "utf8",
        env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, ROOTS: roots },
      });
      return { out: r.stdout.trim(), err: r.stderr.trim(), status: r.status };
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  it("the posix shim really turns the GNU alternation off (so the check can fail)", () => {
    const r = spawnSync("sh", ["-c", "printf '2.txt\\n' | sed --posix -n 's/^\\([2-9]\\|x\\)\\.txt$/\\1/p'"], {
      encoding: "utf8",
    });
    // GNU sed --posix prints nothing for `\|`; a sed without --posix (BSD, busybox) is not on this host, so skip then.
    if (r.status !== 0) return;
    expect(r.stdout).toBe("");
  });

  it("finds serial 2 in a roots directory holding 1 and 2 and their signatures", () => {
    expect(fn).not.toBeNull();
    const r = newest(["1.txt", "2.txt", "2.txt.wdr-aaaa.sig", "README"]);
    expect(r).toEqual({ out: "2", err: "", status: 0 });
  });

  it("orders serials numerically, not as text", () => {
    expect(newest(["1.txt", "2.txt", "9.txt", "10.txt", "10.txt.wdr-a.sig", "100.txt", "11.txt"]).out).toBe("100");
    expect(newest(["2.txt", "9.txt", "10.txt"]).out).toBe("10");
  });

  it("ignores names that are not a bare serial", () => {
    expect(newest(["2.txt", "02.txt", "0.txt", "3.txt.bak", "x3.txt"]).out).toBe("2");
  });

  it("refuses a roots directory with no root file at or above serial 2", () => {
    const r = newest(["1.txt", "1.txt.wdr-a.sig"]);
    expect(r.status).toBe(3);
    expect(r.err).toContain("holds no root file");
  });
});
