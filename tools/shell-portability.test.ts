// biome-ignore lint/style/noRestrictedImports: exercise BSD utility shims in a real shell
import { spawnSync } from "node:child_process";
import { existsSync, globSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";
import { createBsdShims } from "./bsd-shims.js";
import { buildLauncher } from "./launcher.js";
import { shellCode } from "./release/bash32.js";

const root = new URL("..", import.meta.url);

const ARGUMENT_OPTIONS: Readonly<Record<string, string>> = { grep: "ABCefm", sed: "ef", awk: "Ffv" };

function optionFlags(tool: string, args: string): string[] {
  const { text, sourceAt } = shellCode(args);
  const words = [...text.matchAll(/\S+/g)].map(({ 0: word, index }) =>
    args.slice(sourceAt(index), sourceAt(index + word.length)).replace(/^(['"])(.*)\1$/, "$2"),
  );
  const flags: string[] = [];
  for (let at = 0; at < words.length; at++) {
    const flag = words[at];
    if (!flag || flag === "--" || !/^-[A-Za-z-]/.test(flag)) break;
    flags.push(flag);
    if (!flag.startsWith("--") && ARGUMENT_OPTIONS[tool]?.includes(flag.at(-1) ?? "")) at++;
  }
  return flags;
}

function portabilityProblem(tool: string, args: string): string | undefined {
  if (
    Array.from(args.matchAll(/\{(\d+)(?:,(\d*))?\\?\}/g)).some((m) => Math.max(Number(m[1]), Number(m[2] ?? 0)) > 255)
  )
    return "regular expression repetition exceeds 255";
  if (/(^|[^\\])\\[bBdDsSwWxzZ<>]/.test(args) && tool === "grep") return "nonportable grep escape";
  if (/(^|[^\\])\\[dDsSwWxzZ<>]/.test(args)) return "nonportable regular expression escape";
  const flags = optionFlags(tool, args);
  if (tool === "grep" && flags.some((flag) => /^--|^-[^ -]*[PzZ]/.test(flag))) return "nonportable grep flag";
  if (tool === "sed" && flags.some((flag) => /^--|^-[a-z]*[iruz]/.test(flag))) return "nonportable sed flag";
  if (tool === "awk" && flags.some((flag) => /^--(?:posix|traditional|lint)\b|^-W/.test(flag)))
    return "nonportable awk flag";
  return undefined;
}

function portabilityProblems(source: string, path: string): string[] {
  const { text, sourceAt, lineAt } = shellCode(source);
  // Quoted data, escaped separators and literal here-docs are already masked.
  const command =
    /(?:^|[\n;|&({)]|\b(?:if|then|else|elif|while|until|do)\b)[ \t]*(?:(?:\w+=\S+|exec|command|!)\s+)*(?:[^\s;|&()]+\/)?(grep|sed|awk)(?=[ \t])/g;
  const literals = new Map<string, string>();
  for (const [, name, value] of source.matchAll(/^ *([A-Za-z_]\w*)='([^'\n]*)' *$/gm)) {
    if (name !== undefined && value !== undefined) literals.set(name, value);
  }
  const problems: string[] = [];
  for (const match of text.matchAll(command)) {
    const start = match.index + match[0].length;
    const separator = text.slice(start).search(/[\n;|&()]/);
    const end = separator === -1 ? text.length : start + separator;
    const args = source.slice(sourceAt(start), sourceAt(end)).replace(/\\\n/g, "").trimStart();
    const tool = match[1];
    if (!tool) continue;
    const resolved = args.replace(/"\$([A-Za-z_]\w*)"/g, (word, name: string) =>
      literals.has(name) ? "'" + literals.get(name) + "'" : word,
    );
    const problem = portabilityProblem(tool, resolved);
    if (problem) problems.push(`${path}:${lineAt(start - tool.length)}: ${problem}`);
  }
  return problems;
}

const SHIPPED_SCRIPTS = [
  "launcher/warden",
  "launcher/enroll-member-defend.sh",
  "launcher/sshsig-ok.sh",
  "tools/release/fetch-installer.sh",
  "tools/test-ecs-administrator-exit.sh",
  "tools/release/macos-replay.sh",
] as const;

/** Flags `sha256sum -c` / `shasum -a 256 -c` invocations that omit an explicit file or `-` stdin operand. */
function checksumOperandProblems(text: string, path: string): string[] {
  const problems: string[] = [];
  const pattern = /\b(?:sha256sum|shasum\s+-a\s+256)\s+(?:-[A-Za-z0-9-]+\s+)*-c\b([^\n;|&)`"']*)/g;
  for (const match of text.matchAll(pattern)) {
    const rest = (match[1] ?? "").trim();
    const tokens = rest.split(/\s+/).filter(Boolean);
    const hasOperand = tokens.some((tok) => tok === "-" || !tok.startsWith("-"));
    if (!hasOperand) {
      const line = text.slice(0, match.index).split("\n").length;
      problems.push(`${path}:${line}: checksum check missing explicit stdin operand '-'`);
    }
  }
  return problems;
}

describe("BSD shell utility compatibility", () => {
  it.each(["grep -E 'x{1,512}'", "sed -rn 's/x/y/'", "awk --posix '/x/'", "grep -P '\\w+'"])("rejects %s", (command) =>
    expect(portabilityProblems(command, "sample")).toHaveLength(1),
  );

  it("checks every command without treating quoted data or comments as commands", () => {
    expect(portabilityProblems("grep -E 'a|b' x | sed -rn 's/a/b/' && awk --posix '/b/'", "sample")).toEqual([
      "sample:1: nonportable sed flag",
      "sample:1: nonportable awk flag",
    ]);
    expect(portabilityProblems("printf '%s' 'grep -P demo' # sed -rn", "sample")).toEqual([]);
    expect(portabilityProblems("p='x{1,512}'\ngrep -m 1 -Ex \"$p\"", "sample")).toContain(
      "sample:2: regular expression repetition exceeds 255",
    );
    expect(portabilityProblems("grep -m 1 -P x", "sample")).toContain("sample:1: nonportable grep flag");
  });

  it("checks every shipped shell source and the assembled launcher", () => {
    const files = [
      "launcher/warden",
      ...globSync("**/*.{sh,sh.in}", {
        cwd: fileURLToPath(root),
        exclude: ["**/node_modules/**", "**/dist/**"],
      }),
      ...globSync("candidate-installer", { cwd: fileURLToPath(root) }),
    ];
    for (const required of SHIPPED_SCRIPTS) expect(files, required).toContain(required);
    const problems = files.flatMap((file) => portabilityProblems(readFileSync(new URL(file, root), "utf8"), file));
    expect([...problems, ...portabilityProblems(buildLauncher(), "assembled launcher")]).toEqual([]);
  });

  it("requires explicit stdin operand '-' on piped checksum checks and COPYFILE_DISABLE=1 on bundle tar", () => {
    const rootDir = fileURLToPath(root);
    const targets = [
      ...SHIPPED_SCRIPTS,
      "launcher/npm/wardensec.cjs",
      "data/site/install-manifest.json",
      ...(existsSync(join(rootDir, ".claude/skills/warden-install/SKILL.md"))
        ? [".claude/skills/warden-install/SKILL.md"]
        : []),
    ];
    const problems = targets.flatMap((file) =>
      checksumOperandProblems(readFileSync(join(rootDir, file), "utf8"), file),
    );
    expect(problems).toEqual([]);
    const launcher = readFileSync(join(rootDir, "launcher/warden"), "utf8");
    expect(launcher).toContain('COPYFILE_DISABLE=1 tar -cf "$wd_w/out.tar" wdb');
  });

  it("catches mutations that reintroduce {256} repetition bounds or drop the checksum stdin operand", () => {
    const mutated = `${readFileSync(new URL("launcher/warden", root), "utf8")}\ngrep -E 'x{256}' /dev/null\n`;
    expect(portabilityProblems(mutated, "launcher/warden")).toContainEqual(
      expect.stringContaining("regular expression repetition exceeds 255"),
    );
    expect(checksumOperandProblems('echo "abc *install.sh" | sha256sum -c', "snippet")).toEqual([
      "snippet:1: checksum check missing explicit stdin operand '-'",
    ]);
    expect(checksumOperandProblems('echo "abc *install.sh" | shasum -a 256 -c -', "snippet")).toEqual([]);
  });

  it("enforces BSD utility limits at runtime through the BSD shims", () => {
    const dir = makeTempDir("bsd-shims-test-");
    try {
      const shims = createBsdShims(join(dir, "shims"));
      const env = { ...process.env, PATH: `${shims}:${process.env.PATH}` };
      const sh = process.env.WD_BASH32_SH ?? "/bin/sh";

      const badRep = spawnSync(sh, ["-c", "printf 'a\\n' | grep -E 'a{256}'"], { encoding: "utf8", env });
      expect(badRep.status).toBe(2);
      expect(badRep.stderr).toContain("maximum repetition exceeds 255");

      const badSed = spawnSync(sh, ["-c", "printf 'a\\n' | sed -r 's/a/b/'"], { encoding: "utf8", env });
      expect(badSed.status).not.toBe(0);

      const badAwk = spawnSync(sh, ["-c", "printf 'a\\n' | awk --posix '{print}'"], { encoding: "utf8", env });
      expect(badAwk.status).not.toBe(0);

      const badSha = spawnSync(sh, ["-c", "printf '' | sha256sum -c"], { encoding: "utf8", env });
      expect(badSha.status).not.toBe(0);
      expect(badSha.stderr).toContain("missing file operand");

      const okMfa = spawnSync(
        sh,
        [
          "-c",
          "printf 'arn:aws:iam::123456789012:mfa/alice\\n' | grep -Eq '^arn:aws[^:]*:iam::[0-9]{12}:mfa/([A-Za-z0-9_+=,.@/-]{1,255}|[A-Za-z0-9_+=,.@/-]{255}[A-Za-z0-9_+=,.@/-]{1,255})$'",
        ],
        { encoding: "utf8", env },
      );
      expect(okMfa.status, okMfa.stderr).toBe(0);

      // Even when the host PATH lacks perl's `shasum` (e.g. minimal Docker test stage), the shim provides `shasum -a 256`.
      const noShasumBin = join(dir, "only-sha256sum");
      createBsdShims(noShasumBin, { skipShasum: true });
      const savedPath = process.env.PATH;
      try {
        process.env.PATH = noShasumBin;
        const fallbackShims = createBsdShims(join(dir, "fallback-shims"), { skipSha256sum: true });
        expect(existsSync(join(fallbackShims, "shasum"))).toBe(true);
        const hashed = spawnSync(sh, ["-c", "printf 'abc' | shasum -a 256"], {
          encoding: "utf8",
          env: { ...process.env, PATH: fallbackShims },
        });
        expect(hashed.status, hashed.stderr).toBe(0);
        expect(hashed.stdout).toContain("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
      } finally {
        process.env.PATH = savedPath;
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
