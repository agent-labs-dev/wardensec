// biome-ignore lint/style/noRestrictedImports: an offline shell function captures only the generated fixture arguments.
import { execFileSync } from "node:child_process";
import { expect, it } from "vitest";
import { wrapLines } from "../cli/terminal.js";
import { goLine } from "./command-lines.js";
import { parseArgs } from "./dispatch-surface.js";

it.each([80, 100])("preserves the approval arguments and Region when pasted at %i columns", (columns) => {
  const hash = "a".repeat(64);
  for (const region of [undefined, "us-east-1"]) {
    for (const profile of [undefined, "team admin"]) {
      const parsed = parseArgs(["setup", ...(region ? ["--region", region] : [])]);
      if ("error" in parsed) throw new Error(parsed.error);
      parsed.shortCommands = true;
      if (profile) parsed.sourceProfile = profile;
      const command = goLine(hash, parsed);
      const lines = wrapLines([`approve it:  ${command}`], columns);
      const paste = lines.join("\n").replace(/^approve it:\s+/, "");
      const args = execFileSync("/bin/sh", ["-ec", `warden() { printf '%s\\n' "$AWS_REGION" "$@"; }\n${paste}`], {
        env: { AWS_REGION: "", PATH: "" },
        timeout: 2000,
        encoding: "utf8",
      });
      expect(args.split("\n")).toEqual([
        region ?? "",
        ...(profile ? [`--profile=${profile}`] : []),
        "setup",
        "go",
        "--plan-sha",
        hash,
        "",
      ]);
      expect(paste).toContain(`--plan-sha ${hash}`);
      expect(wrapLines([goLine(hash, { ...parsed, shortCommands: false })], columns)).toHaveLength(1);
    }
  }
});
