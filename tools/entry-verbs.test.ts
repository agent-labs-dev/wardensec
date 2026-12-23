import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { SETUP_COMMANDS } from "../src/setup/dispatch.js";
import { LAUNCHER_SETUP_TABLE, LAUNCHER_SETUP_VERBS } from "./setup-cmd.js";

// The setup entry and the launcher list the same verbs: every setup command is reachable through the launcher, and
// the launcher hands setup nothing it does not know.

describe("the setup entry's verbs and the launcher's", () => {
  it("are the same set", () => {
    const viaLauncher = new Set<string>([
      ...Object.keys(LAUNCHER_SETUP_VERBS),
      ...Object.values(LAUNCHER_SETUP_TABLE).flatMap((row) => {
        const verb: string | undefined = row.argv[1];
        return verb === undefined ? [] : [verb];
      }),
    ]);
    const launcher = readFileSync(new URL("../launcher/warden", import.meta.url), "utf8");
    // The launcher refuses all-keys-lost recovery before it starts the setup image or an AWS session.
    expect(launcher).toMatch(
      /^ {4}recover\) \[ "\$#" -eq 0 \] \|\| wd_die USAGE .*warden help setup recover.*\n {6}wd_die SETUP_APPLIER_APPROVAL_REQUIRED .*passkey.*remove Warden and reinstall it/m,
    );
    expect(launcher).toMatch(/^ {4}embers\) wd_admin_release && wd_exec own setup embers "\$@" ;;/m);
    expect([...viaLauncher, "recover"].sort()).toEqual([...SETUP_COMMANDS].sort());
  });
});
