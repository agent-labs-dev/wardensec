import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { PARAMS_FORM_WORDS, PARAMS_WORDS } from "../src/console/words/params.js";
import { WHO_CAN_CHANGE_WORDS } from "../src/footprint/who-can-change.js";
import { MAX_REATTACH, WINDOW_SETTLE_MS } from "../src/install/deploy-window.js";
import { CHECK_COPY } from "../src/render/check-copy.js";
import { recoverLines } from "../src/setup/recover.js";
import { ORG_ADMIN_DOOR_COMMAND } from "../src/setup/window.js";
import { A18 } from "./acts/a18.js";

// The operator's words about the deploy window: Wardensec-Deploy holds nothing at rest, so the front door's switch and
// removal are commands that open a window, never a hand-made stack update or delete; in an organisation estate the
// management account's door comes first; and a signed wardensec-base value left unapplied for a day pages.

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const read = (rel: string): string => readFileSync(join(ROOT, rel), "utf8");
const flat = (s: string): string => s.replace(/\s+/g, " ");

const SETTLE_LOW_S = WINDOW_SETTLE_MS / 1000;
const SETTLE_HIGH_S = ((MAX_REATTACH + 1) * WINDOW_SETTLE_MS) / 1000;
const SETTLE_WORDS = `${SETTLE_LOW_S} to ${SETTLE_HIGH_S} seconds`;

// .dockerignore drops .claude whole, so the image's own test stage (WD_NO_GIT_HISTORY, no .git) has no skill to read.
const inImageTestStage = process.env.WD_NO_GIT_HISTORY === "1" && !existsSync(join(ROOT, ".git"));

describe("the stop's time is the window's own settle", () => {
  it("is 10 to 30 seconds: one settle, and at most two more when the attachments do not read back", () => {
    expect(SETTLE_WORDS).toBe("10 to 30 seconds");
  });
});

describe("Install > Parameters and Needs you", () => {
  it("names the standalone signed switch controls and says signing stays reachable", () => {
    const w = PARAMS_WORDS.admin_switch;
    for (const c of ["warden edge stop", "warden edge start"]) expect(w).toContain(c);
    expect(w).toContain("The signing page stays reachable.");
    expect(w).not.toMatch(/in a minute/);
    // The refusal of a signed change to the switch names the one action that moves it.
    expect(PARAMS_FORM_WORDS.param_admin_switch).toContain("warden edge stop");
    expect(PARAMS_FORM_WORDS.param_admin_switch).toContain("warden edge start");
  });

  it("says a signed wardensec-base value left unapplied for a day pages, as the alarm does", () => {
    const gate = read("infra/cloudformation/wardensec-gate.yaml");
    const alarm = gate.slice(gate.indexOf("AlarmName: wardensec-gate-base-admin-pending"));
    // A count in every hour of a day: 24 periods of an hour, all breaching.
    expect(alarm).toMatch(/Period: 3600\n\s+EvaluationPeriods: 24\n\s+DatapointsToAlarm: 24/);
    const day = /left unapplied for a day, it pages \(wardensec-gate-base-admin-pending\)/;
    expect(PARAMS_WORDS.base_unapplied(1)).toMatch(day);
    expect(PARAMS_WORDS.base_unapplied(2)).toMatch(
      /left unapplied for a day, they page \(wardensec-gate-base-admin-pending\)/,
    );
  });
});

describe("the retired A18 recovery path", () => {
  it("gives the same removal instruction on the setup card, command and runbook", () => {
    const [instruction] = recoverLines();
    expect(A18.purpose).toBe(instruction);
    expect(flat(read("runbooks/R-new-generation.md"))).toContain(instruction);
    expect(A18.purpose).not.toContain(ORG_ADMIN_DOOR_COMMAND);
  });
});

describe("the two check-copy fixes that close the console endpoint", () => {
  const ids = [
    "V-025::Run requests refused: their signatures did not verify",
    "V-025::A console target group is bound outside the two pinned bindings",
  ];

  it("name warden edge stop, not a hand update of EdgeEnabled", () => {
    for (const id of ids) {
      const fix = CHECK_COPY[id]?.fix ?? "";
      expect(fix, id).toContain("close the console endpoint with `warden edge stop`");
      expect(fix, id).not.toMatch(/EdgeEnabled/);
    }
  });
});

describe("runbooks/R-console-edge.md", () => {
  const page = read("runbooks/R-console-edge.md");
  const text = flat(page);

  it("describes keeper-signed switching and the separate administrator override", () => {
    expect(text).toContain("Run `warden edge stop`.");
    expect(text).toContain("Run `warden edge start` and follow the same signing steps");
    expect(text).toContain("The signing page stays reachable so reopening can be signed.");
    expect(text).toContain("Delete that rule to reopen signing.");
    expect(text).not.toMatch(/in a minute/);
  });

  it("removes the console endpoint with warden edge remove, then remove --address after the delegation is gone", () => {
    const remove = flat(
      page.slice(page.indexOf("## Remove the console endpoint"), page.indexOf("## Numbers to fill in")),
    );
    expect(remove).toContain("`warden edge remove`");
    expect(remove).toContain("`warden edge remove --address`");
    expect(remove.indexOf("`warden edge remove`")).toBeLessThan(remove.indexOf("remove the four NS records"));
    expect(remove.indexOf("remove the four NS records")).toBeLessThan(remove.indexOf("`warden edge remove --address`"));
  });

  it("keeps the expert commands to reads and the three commands, and says the organization residual", () => {
    expect(page).not.toMatch(/update-stack|delete-stack|ParameterKey=EdgeEnabled/);
    expect(text).toContain(`an administrator of the management account runs \`${ORG_ADMIN_DOOR_COMMAND}\` first`);
    expect(text).toContain(
      "while it is open, any principal of Warden's account may change `wardensec-hub`, `wardensec-gate` and `wardensec-edge` and delete the `wardensec-edge` and `wardensec-address` stacks through a window; each call pages",
    );
  });
});

describe("the install skill", () => {
  // The image's test stage is the one run without the skill (inImageTestStage above); tools/install-doc.test.ts makes
  // the same exception, and everywhere else it is read.
  it.skipIf(inImageTestStage)(
    "matches the footprint and keeps keeper-signed switching separate from administrator removal",
    () => {
      const skill = flat(read(".claude/skills/warden-install/SKILL.md"));
      expect(skill).toContain(
        WHO_CAN_CHANGE_WORDS.window.replace(
          ORG_ADMIN_DOOR_COMMAND,
          "`warden --root-sha256=<root 1 sha256> org --to <signed release> --admin-door`",
        ),
      );
      expect(skill).toContain(
        "Sign the console closure with warden edge stop and its reopening with warden edge start.",
      );
      expect(skill).toContain("The signing page stays reachable so reopening can be signed.");
      expect(skill).toContain("The account administrator runs `warden edge remove` in their own session.");
      expect(skill).toContain("Never run `warden edge remove` for them.");
      expect(skill).toContain("The administrator deletes that rule to reopen signing.");
    },
  );
});

/** Every text file under a directory, by path from the repository root. */
function walk(dir: string, keep: (rel: string) => boolean): string[] {
  const out: string[] = [];
  for (const name of readdirSync(join(ROOT, dir))) {
    const rel = join(dir, name);
    if (statSync(join(ROOT, rel)).isDirectory()) out.push(...walk(rel, keep));
    else if (keep(rel)) out.push(relative(ROOT, join(ROOT, rel)));
  }
  return out;
}

describe("no operator instruction moves the console endpoint by hand", () => {
  // A hand update of EdgeEnabled, or a hand delete of wardensec-edge or wardensec-address, runs as a role that holds
  // nothing outside a window: the stop fails and the door stays open. Only the commands do either.
  const HAND = [
    /ParameterKey=EdgeEnabled/,
    /EdgeEnabled=(?:no|yes)`? on the console endpoint stack/i,
    /updates? the console endpoint stack (?:again )?with `?EdgeEnabled/i,
    /delete-stack[^\n]*wardensec-(?:edge|address)/,
    /\bdelete `wardensec-(?:edge|address)`/i,
    /\bdelete the retained zone, and `?wardensec-address/i,
  ];
  const files = [
    ...walk("docs", (f) => f.endsWith(".md")),
    ...walk("runbooks", (f) => f.endsWith(".md")),
    ...(inImageTestStage ? [] : walk(".claude/skills/warden-install", (f) => f.endsWith(".md"))),
    ...walk("src", (f) => f.endsWith(".ts") && !f.endsWith(".test.ts") && !f.includes("__fixtures__")),
  ];

  it("reads every docs, runbooks, src and skill file", () => {
    expect(files).toContain("runbooks/R-console-edge.md");
    expect(files).toContain("src/render/check-copy.ts");
    if (!inImageTestStage) expect(files).toContain(".claude/skills/warden-install/SKILL.md");
  });

  it("finds none", () => {
    const found: string[] = [];
    for (const f of files) {
      read(f)
        .split("\n")
        .forEach((line, i) => {
          if (HAND.some((re) => re.test(line))) found.push(`${f}:${i + 1}`);
        });
    }
    expect(found).toEqual([]);
  });
});
