import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { LAUNCHER_LOCAL, LAUNCHER_SETUP_TABLE } from "./setup-cmd.js";

// (wiring audit 2, B14): every `wardensec...` command a template output or an act card tells a person to type is one
// the launcher takes. The launcher's forms are its command table (tools/setup-cmd.ts, which
// launcher/run-line-approved.test.ts holds launcher/warden to) and its local commands; `setup` itself takes only options.

const ROOT = join(import.meta.dirname, "..");
// What a person types for each row: the row's words, then the value its argv takes right after them (`door reissue
// <e-mail>`, `defend confirm <token>`). upgrade and rollback take `--to <release>` and `--plan`; upgrade takes `--bundle <file>`.
const FORMS = Object.entries(LAUNCHER_SETUP_TABLE).map(([key, row]) => {
  const words = key.split(" ");
  const after = (row.argv as readonly string[]).slice(1 + words.length);
  // a form may take more than one value (`org <hub-account-id> <ou-id>`).
  return after.length > 0 && after.every((a) => a.startsWith("<")) ? [...words, ...after] : words;
});
const VALUE = /^(<[a-z0-9-]+>|\$\{[^}]+\}|[0-9a-f]{12,}|[^\s]+@[^\s]+)$/;
const RELEASE = /^(<[a-z0-9-]+>|v[0-9]+\.[0-9]+\.[0-9]+(-[a-z]+\.[0-9]+)?|vX\.Y\.Z)$/;
const SETUP_OPTIONS = new Set(["--to", "--now", "--bundle", "--license"]);

/** Whether the launcher takes these words: a table form with its values in place, a local command, or setup's options. */
function takes(words: readonly string[]): boolean {
  const [head, ...rest] = words;
  if ((LAUNCHER_LOCAL as readonly string[]).includes(head ?? "")) return true;
  if (head === "setup" && rest.every((w, i) => SETUP_OPTIONS.has(w) || SETUP_OPTIONS.has(rest[i - 1] ?? "")))
    return true;
  if (head === "upgrade" || head === "rollback") {
    const bundle = (w: string, i: number) =>
      head === "upgrade" && (w === "--bundle" || (rest[i - 1] === "--bundle" && VALUE.test(w)));
    return rest.every(
      (w, i) => w === "--plan" || w === "--to" || (rest[i - 1] === "--to" && RELEASE.test(w)) || bundle(w, i),
    );
  }
  return FORMS.some(
    (form) =>
      form.length === words.length &&
      form.every((f, i) => (f.startsWith("<") ? VALUE.test(words[i] as string) : f === words[i])),
  );
}

/** Each backquoted `wardensec ...` in a text, as its words. */
function named(text: string): string[][] {
  return [...text.matchAll(/`warden ([^`]+)`/g)].map((m) => (m[1] as string).trim().split(/\s+/));
}

/** A command written out in a template output's plain text: the head word and what follows it that a command can be. */
function plain(text: string): string[][] {
  const heads = new Set([...FORMS.map((f) => f[0] as string), ...LAUNCHER_LOCAL]);
  const vocabulary = new Set([...FORMS.flat().filter((w) => !w.startsWith("<")), ...LAUNCHER_LOCAL]);
  const out: string[][] = [];
  for (const m of text.matchAll(/\bwarden ([a-z][^"\n`]*)/g)) {
    const words = (m[1] as string).split(/\s+/).map((w) => w.replace(/[.,;:)]+$/, ""));
    if (!heads.has(words[0] as string)) {
      out.push(words.slice(0, 1));
      continue;
    }
    // The longest run the launcher could take; English after it ("setup again") is not part of the command.
    let best = words.slice(0, 1);
    for (let n = 1; n <= Math.min(words.length, 6); n++) if (takes(words.slice(0, n))) best = words.slice(0, n);
    // A command word right after it ("setup door reissue") is part of what the person was told to type.
    const next = words[best.length];
    out.push(next !== undefined && vocabulary.has(next) ? words.slice(0, best.length + 1) : best);
  }
  return out;
}

function outputsOf(file: string): string {
  const t = readFileSync(join(ROOT, "infra", "cloudformation", file), "utf8");
  const i = t.indexOf("\nOutputs:");
  return i < 0 ? "" : t.slice(i);
}

describe("commands named to a person", () => {
  const templates = readdirSync(join(ROOT, "infra", "cloudformation")).filter((f) => f.endsWith(".yaml"));
  const cards = [
    ...readdirSync(join(ROOT, "tools", "acts"))
      .filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts"))
      .map((f) => join("tools", "acts", f)),
    join("src", "setup", "card.ts"),
  ];

  it("in every template output parse in the launcher table", () => {
    const bad: string[] = [];
    let seen = 0;
    for (const f of templates) {
      const text = outputsOf(f);
      for (const words of [...named(text), ...plain(text)]) {
        seen++;
        if (!takes(words)) bad.push(`${f}: warden ${words.join(" ")}`);
      }
    }
    expect(bad).toEqual([]);
    // The scan is real: the edge stack's output names the door's resend.
    expect(seen).toBeGreaterThan(1);
  });

  it("on every act card parse in the launcher table", () => {
    const bad: string[] = [];
    let seen = 0;
    for (const f of cards) {
      for (const words of named(readFileSync(join(ROOT, f), "utf8"))) {
        seen++;
        if (!takes(words)) bad.push(`${f}: warden ${words.join(" ")}`);
      }
    }
    expect(bad).toEqual([]);
    expect(seen).toBeGreaterThan(3);
  });

  it("refuses what the launcher refuses", () => {
    for (const w of [
      "setup recover --new-generation",
      "setup door reissue a@example.com",
      "defend undo 0123456789ab",
    ]) {
      expect(takes(w.split(" ")), w).toBe(false);
    }
    for (const w of [
      "door reissue a@example.com",
      "defend undo --print 0123456789ab",
      "footprint --json",
      "setup --to v1.2.3",
    ]) {
      expect(takes(w.split(" ")), w).toBe(true);
    }
  });
});
