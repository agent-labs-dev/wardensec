// biome-ignore lint/style/noRestrictedImports: exercise the published commands in a real shell.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { wrapLines } from "../src/cli/terminal.js";
import { INSTALL_SKILL_FILE, INSTALL_SKILL_SOURCE } from "../src/release/files.js";
import { ANSWER_KEYS, flagFor, missingAnswerLines } from "../src/setup/answers.js";
import { EcsAnswers, ecsAnswersFirst } from "../src/setup/hosting.js";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";

describe.skipIf(!existsSync(INSTALL_SKILL_SOURCE))("install instructions", () => {
  const read = () => readFileSync(INSTALL_SKILL_SOURCE, "utf8");
  it("checks the skill against the independent release record before running anything", () => {
    const markdown = read();
    const first = markdown.match(/^1\. .*$/m);
    expect(first?.index).toBeLessThan(markdown.indexOf("warden <command>"));
    const verify = markdown.match(/^```sh\n([\s\S]*?)\n```/m)?.[1];
    if (!verify) throw new Error("missing verification");
    const dir = makeTempDir("wd-skill-");
    try {
      const record = `file ${INSTALL_SKILL_FILE} sha256:${createHash("sha256").update(markdown).digest("hex")} ${Buffer.byteLength(markdown)}\n`;
      const run = () => spawnSync("sh", ["-c", verify], { cwd: dir }).status;
      writeFileSync(join(dir, "release.txt"), record);
      writeFileSync(join(dir, "skill.md"), markdown);
      expect(run()).toBe(0);
      writeFileSync(join(dir, "skill.md"), `${markdown}!`);
      expect(run()).not.toBe(0);
      writeFileSync(join(dir, "skill.md"), markdown);
      for (const bad of ["", record + record]) {
        writeFileSync(join(dir, "release.txt"), bad);
        expect(run()).not.toBe(0);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it.each(["sha256sum", "shasum"])("verifies the skill with only %s", (available) => {
    const cwd = makeTempDir("install-doc-");
    const hash = "a".repeat(64);
    writeFileSync(join(cwd, "release.txt"), `file ${INSTALL_SKILL_FILE} sha256:${hash}\n`);
    const command = read().split("```sh\n")[1]?.split("\n```")[0];
    expect(command).toBeDefined();
    const result = spawnSync(
      "sh",
      [
        "-c",
        `available=$1
         hash=$2
         sha256sum() { [ "$*" = skill.md ] && check sha256sum; }
         shasum() { [ "$*" = "-a 256 skill.md" ] && check shasum; }
         check() { [ "$1" = "$available" ] && printf '%s  skill.md\\n' "$hash"; }
         ${command}`,
        "verify-skill",
        available,
        hash,
      ],
      { cwd, encoding: "utf8" },
    );
    expect(result.status, result.stderr).toBe(0);
  });
  it("names installed model availability and no probe without obsolete model references", () => {
    expect(read()).toContain("Sign a Bedrock model");
    expect(read()).toContain("sends no model probe");
    expect(read()).toContain("open Settings → Agents");
    expect(read()).not.toMatch(/Marketplace/);
    expect(read()).toContain("one billed probe with synthetic data per revision");
  });
  it("uses license consistently", () => {
    expect(read()).not.toMatch(/licence/i);
    expect(read()).toContain("Settings › License › Add license");
  });
  it("names the setup DNS check, resolvers, limit and continuation", () => {
    for (const word of ["1.1.1.1", "8.8.8.8", "UDP", "cloudflare-dns.com", "dns.google", "20 minutes", "setup go"])
      expect(read().includes(word), word).toBe(true);
  });
  it("matches the scripted ECS schema, legend, skill choices and first command", () => {
    const flags = ANSWER_KEYS.filter((key) => Object.hasOwn(EcsAnswers.shape, key))
      .map(flagFor)
      .sort();
    const step = read().split("8. **The answers.**")[1]?.split("##")[0] ?? "";
    const switches = (s: string) =>
      [...new Set(s.match(/--[a-z-]+/g))]
        .filter((f) => !["--root-sha", "--hosting", "--to", "--set"].includes(f))
        .sort();
    const questions = step.split("\n").filter((line) => /^ {3}- `--/.test(line));
    expect(switches(questions.join(" "))).toEqual(flags);
    expect(questions).toHaveLength(flags.length);
    const command = step.split("\n").find((line) => line.includes(" setup answers ") && line.includes("--zone"));
    expect(switches(command ?? "")).toEqual(flags);
    expect(step).toMatch(/elsewhere.*setup creates.*name servers/);
    expect(step).toMatch(/route53-here.*reuses.*existing.*zone/);
    const legend = missingAnswerLines().filter((line) => /^ {2}--/.test(line));
    expect(switches(legend.join("\n"))).toEqual(flags);
    expect(legend.find((line) => line.startsWith("  --zone "))).toMatch(
      /--where-dns-lives.*elsewhere.*delegate.*route53-here.*existing zone/,
    );
    expect(legend.find((line) => line.startsWith("  --hosting "))).toMatch(/--region.*install/);
    expect(switches(ecsAnswersFirst("v1.0.0").find((line) => line.includes("setup answers")) ?? "")).toEqual(flags);
    for (const choice of ["elsewhere", "route53-here"]) expect(step).toContain(choice);
  });
});
it.each([undefined, "<release>", "v1.0.0"])(
  "pastes the first ECS commands into sh without redirections for %s",
  (release) => {
    const dir = makeTempDir("wd-ecs-example-");
    try {
      const options = [
        "--region",
        "us-east-1",
        "--zone",
        "security.example.com",
        "--where-dns-lives",
        "elsewhere",
        "--first-operator-email",
        "owner@example.com",
        "--state-retention-days",
        "30",
        "--watch-scope",
        "this-account",
      ];
      for (const width of [60, 80, 100]) {
        const lines = wrapLines(ecsAnswersFirst(release), width);
        const commands: string[] = [];
        for (const line of lines) {
          if (commands.at(-1)?.endsWith("\\")) commands[commands.length - 1] += `\n${line}`;
          else if (line.trimStart().startsWith("warden ")) commands.push(line);
          else for (const match of line.matchAll(/`(warden [^`]+)`/g)) commands.push(match[1] ?? "");
        }
        expect(commands).toHaveLength(2);
        if (release !== "v1.0.0") {
          expect(lines.every((line) => line.includes("--root-sha256=") || line.length <= width)).toBe(true);
          expect(lines.filter((line) => /[<>|]/.test(line))).toEqual([
            "  # warden --root-sha256=<root-sha256> setup answers --to <release>",
          ]);
        }
        for (const [index, line] of commands.entries()) {
          expect(line).not.toMatch(/[<>|]|--expert/);
          const verb = index === 0 ? "answers" : "go";
          const r = spawnSync("sh", ["-c", `warden() { printf '%s\\n' "$@"; }\n${line}`], {
            cwd: dir,
            encoding: "utf8",
          });
          expect(r.status, r.stderr).toBe(0);
          expect(r.stderr).toBe("");
          const args = r.stdout.trim().split("\n");
          const expected = ["setup", verb];
          if (release === "v1.0.0") {
            expect(args.shift()).toMatch(/^--root-sha256=[a-f0-9]{64}$/);
            expected.push("--to", release);
          }
          if (index === 0) expected.push(...options);
          expect(args).toEqual(expected);
          expect(readdirSync(dir)).toEqual([]);
        }
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  },
);
