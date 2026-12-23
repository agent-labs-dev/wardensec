import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { uncheckedRow } from "./unchecked.js";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) return name === "__fixtures__" || name === "node_modules" ? [] : sources(p);
    return p.endsWith(".ts") && !p.endsWith(".test.ts") ? [p] : [];
  });
}

// The record's key, its run reader (a read only) and the comment gate's note on the key name the record; anything else
// that names it, by its path, its key or its maker, is a writer.
const KEYS = "src/model/manifest.ts";
const READER = "src/run/defend-checks.ts";
const NOTED = "tools/comment-gates.ts";

function writes(rel: string, text: string): boolean {
  if (rel === READER) {
    const keyed = text.match(/\ba17Path\(/g)?.length ?? 0;
    const read = text.match(/getJson\(A17PathRecord, stateKeys\.a17Path\(/g)?.length ?? 0;
    return text.includes("a17-path") || /\ba17PathRecord\(/.test(text) || keyed - 1 > read;
  }
  if (rel === KEYS || rel === NOTED) return false;
  const code = text.replace("function a17PathRecord(", "");
  return code.includes("a17-path") || /\ba17Path\(/.test(code) || /\ba17PathRecord\(/.test(code);
}

describe("Who can change Defend's code, while this release stores no A17 list", () => {
  it("keeps the legacy record read-only", () => {
    const writers = [...sources(join(ROOT, "src")), ...sources(join(ROOT, "tools"))]
      .map((p) => relative(ROOT, p))
      .filter((rel) => writes(rel, readFileSync(join(ROOT, rel), "utf8")));
    expect(writers).toEqual([]);
  });

  it("catches a writer by its literal path, by its key or by its maker, the reader's file included", () => {
    expect(writes("src/setup/a17-walk.ts", 'put("setup/a17-path.json", x)')).toBe(true);
    expect(writes("src/setup/a17-walk.ts", "putJson(stateKeys.a17Path(scope), x)")).toBe(true);
    expect(writes("src/setup/a17-walk.ts", "a17PathRecord(at, named, null)")).toBe(true);
    const reader = readFileSync(join(ROOT, READER), "utf8");
    expect(writes(READER, reader)).toBe(false);
    expect(writes(READER, `${reader}\nputJson(stateKeys.a17Path(id), r);`)).toBe(true);
  });

  it("only exempts proven absence of the code baseline", () => {
    expect(uncheckedRow({ id: "defend_code", value: "unknown", unread: true })).toBe(false);
    expect(uncheckedRow({ id: "defend_code", value: "no_baseline", unread: true })).toBe(true);
    expect(uncheckedRow({ id: "defend_code", value: "deploy_only" })).toBe(false);
    expect(uncheckedRow({ id: "guard", value: "no_baseline", unread: true })).toBe(false);
  });
});
