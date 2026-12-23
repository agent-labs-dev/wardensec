import { readdirSync, readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { RECOVERY_PAGE } from "../src/cli/words.js";

const read = (file: string) => readFileSync(file, "utf8");
const notice = /ten years.*warden footprint --after-uninstall/;

it("points the recovery page and administrator reinstall instructions to retained records", () => {
  expect(RECOVERY_PAGE.find((part) => part.heading === "Every passkey lost")?.lines.join(" ")).toMatch(notice);
  for (const path of ["docs/operations.md", "docs/security-model.md"]) {
    const passage = read(path)
      .split(/\n\n/)
      .find((p) => /install it again with fresh signatures|remove Warden and reinstall it/.test(p));
    expect(passage?.replace(/\s+/g, " "), path).toMatch(notice);
  }
});

it("links every runbook reinstall instruction to the ten-year survivor list", () => {
  const book = "R-new-generation.md";
  const files = readdirSync("runbooks").filter((file) => file.endsWith(".md"));
  const pointers = files.flatMap((file) =>
    read("runbooks/" + file)
      .split(/\n\n/)
      .filter((p) => /reinstall/i.test(p) && !p.startsWith("#") && !p.startsWith("<details>"))
      .map((p) => ({ file, p })),
  );
  for (const { file, p } of pointers) {
    expect(p, file).toContain("ten years");
    if (file === book) expect(p).toMatch(notice);
    else expect(p, file).toContain("[what stays after removal](R-new-generation.md)");
  }
  expect(new Set(pointers.map(({ file }) => file))).toEqual(
    new Set([
      book,
      "README.md",
      "R-lost-key.md",
      "R-console-edge.md",
      "R-move-instance.md",
      "R-regenesis.md",
      "R-defend-selfcheck.md",
    ]),
  );
});

it.each(["R-move-instance.md", "R-new-generation.md"])(
  "lists retained resources and their actual disposition in %s",
  (file) => {
    const section = read("runbooks/" + file)
      .split(file === "R-move-instance.md" ? "## Reinstalling" : "## What stays after removal")[1]
      ?.split(/\n## |<details>/)[0];
    for (const term of [
      "StateBucket",
      "AuthorityBucket",
      "LedgerLogGroup",
      "LedgerKey",
      "SecretsKey",
      "alias",
      "COMPLIANCE",
      "InstallId",
      "ten years",
      "retention",
      "deletion",
    ])
      expect(section, file).toContain(term);
  },
);
