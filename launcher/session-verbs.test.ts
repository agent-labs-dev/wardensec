import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { MFA_GATED_VERBS, MFA_TREES } from "../src/setup/session-renew.js";

// every launcher verb that reaches AWS through a Warden role whose trust requires an IAM user's MFA takes
// the ONE session acquisition (wd_session, then wd_mfa_session), by running on a tree that acquires it. The verbs and
// their trees are read from the launcher itself, so a new `wd_exec` site is classified or this fails.

const LAUNCHER = readFileSync(join(import.meta.dirname, "warden"), "utf8");

// The verbs that stay on the caller's own session, each with why. A new own-session verb fails until it is named here
// or moved onto an MFA tree.
const OWN_SESSION_VERBS: Readonly<Record<string, string>> = {
  "setup code": "exchanges the deployment code before any install exists",
  "setup eks-access": "the cluster administrator's own access entries, made in their own session",
  "setup eks-access-remove": "the cluster administrator's own access entries, removed in their own session",
  "setup recover": "the administrator's recovery of an earlier run, which assumes no Warden role",
  "setup window-status": "the administrator's own read of the deploy window, which assumes no Warden role",
  "setup reader": "writes the read-only commands' configuration from stack outputs",
  door: "the administrator's door, in their own session",
  edge: "edge status reads; edge stop and edge start take the installer tree",
  embers: "the adopted release's administrator tree",
  "base-update": "the administrator updates the base stack in their own session",
  "handoff org": "the organisation hand-off bundle: reads only",
  org: "the organisation admin's own session in the management account",
  "defend *": "Defend's other subcommands run offline or print only",
  "alerts *": "no other alerts subcommand exists",
  reader: "the read-only commands (authority, show, license, verify and the like) through setup reader's config",
};

interface Site {
  readonly verb: string;
  readonly tree: string;
}

const strip = (word: string) => word.replace(/[;)]+$/, "").replace(/^"|"$/g, "");

/** Every `wd_exec` site as (verb, tree), with the defend and alerts subcommand trees resolved from their case. */
function launcherSessionSites(text: string): Site[] {
  const sites: Site[] = [];
  let fn = "";
  for (const raw of text.split("\n")) {
    const line = raw.replace(/\s#\s.*$/, "");
    if (/^\s*#/.test(raw)) continue;
    const head = /^(wd_[a-z_]+)\(\)/.exec(line);
    if (head) fn = head[1] ?? "";
    const arm = /^\s{4}([a-z|\s-]+)\)\s/
      .exec(line)?.[1]
      ?.split("|")
      .map((c) => c.trim());
    for (const m of line.matchAll(/wd_exec ("?\$?[a-z_-]+"?) (\S+)(?: (\S+))?(?: (\S+))?/g)) {
      const [, treeWord = "", first = "", second = "", third = ""] = m;
      const tree = strip(treeWord);
      if (tree === "$wd_access") {
        sites.push({ verb: "reader", tree: "own" });
        continue;
      }
      if (tree === "$wd_dt") {
        // `case $1 in readback | on) wd_dt=installer ;; confirm) wd_dt=mfa ;; *) wd_dt=own ;; esac`
        const choices = [...line.matchAll(/(?:\bin|;;)\s+([a-z*|\s]+?)\) wd_dt=([a-z-]+)/g)];
        for (const command of arm ?? [])
          for (const [, subs = "", chosen = ""] of choices)
            for (const sub of subs.split("|").map((s) => s.trim()))
              sites.push({ verb: `${command} ${sub}`, tree: chosen });
        continue;
      }
      const verb = strip(second);
      if (verb === "$@") {
        // wd_go and wd_setup_verb run setup itself; the setup arm's own-tree "$@" is recover or eks-access.
        if (fn === "wd_go" || fn === "wd_setup_verb") sites.push({ verb: "setup", tree });
        else {
          // The condition of the branch this call sits in: the last `if` or `elif` before it.
          const before = line.slice(0, m.index ?? 0);
          const branch = before.slice(Math.max(before.lastIndexOf("elif "), before.lastIndexOf(" if ")));
          for (const v of branch.matchAll(/\[ "\$wd_verb" = ([a-z-]+) \]/g))
            sites.push({ verb: `setup ${v[1]}`, tree });
        }
        continue;
      }
      if (verb === "$wd_cmd") {
        const special = /case "\$wd_cmd:\$\{1-\}" in ([a-z:|\s]+)\)/.exec(line)?.[1];
        const named = special?.split("|").map((s) => s.trim().replace(":", " ")) ?? [];
        const isFirst = line.indexOf(m[0]) < line.indexOf("*)");
        for (const command of arm ?? [])
          if (isFirst) for (const v of named) sites.push({ verb: v, tree });
          else sites.push({ verb: command, tree });
        continue;
      }
      const sub = strip(third);
      const words =
        first === "setup" && ["uninstall", "handoff"].includes(verb) && sub.startsWith("-")
          ? `${verb} ${sub}`
          : first === "setup" && verb === "handoff"
            ? `${verb} ${sub}`
            : ["code", "reader", "receipt"].includes(verb)
              ? `setup ${verb}`
              : verb;
      sites.push({ verb: words.replace(/ \$\{.*$/, ""), tree });
    }
  }
  return sites;
}

describe("every MFA-gated verb takes the one session acquisition", () => {
  const sites = launcherSessionSites(LAUNCHER);

  it.each(MFA_GATED_VERBS)("%s runs only on a tree that acquires the MFA session", (verb) => {
    const trees = sites.filter((s) => s.verb === verb || (verb === "setup" && s.verb === "setup receipt"));
    expect(trees.length, `no wd_exec site found for ${verb}`).toBeGreaterThan(0);
    for (const { tree } of trees) expect(MFA_TREES as readonly string[], `${verb} on ${tree}`).toContain(tree);
  });

  it("names every own-session verb, so a new one is classified before it ships", () => {
    const own = sites.filter((s) => !(MFA_TREES as readonly string[]).includes(s.tree));
    for (const { verb } of own) {
      const known = OWN_SESSION_VERBS[verb] ?? OWN_SESSION_VERBS[`${verb.split(" ")[0]} *`];
      expect(known, `${verb} runs on its own session: name why, or move it onto an MFA tree`).toBeDefined();
      expect((MFA_GATED_VERBS as readonly string[]).includes(verb), verb).toBe(false);
    }
  });

  it("acquires the MFA session on the mfa tree exactly as it does for uninstall", () => {
    expect(LAUNCHER).toMatch(
      /case \$1 in installer \| sealed-installer \| uninstall \| mfa\) ;; \*\) return 0 ;; esac/,
    );
    expect(LAUNCHER).toMatch(/case \$1 in uninstall \| mfa\) wd_mfa_session 3000; return ;; esac/);
  });

  it("reads a verb moved off the MFA path as a failure", () => {
    const moved = launcherSessionSites(LAUNCHER.replace("wd_exec mfa setup footprint", "wd_exec own setup footprint"));
    expect(moved.filter((s) => s.verb === "footprint").map((s) => s.tree)).toEqual(["own"]);
    const defend = launcherSessionSites(
      LAUNCHER.replace("readback | on) wd_dt=installer", "readback) wd_dt=installer ;; on) wd_dt=own"),
    );
    expect(defend.find((s) => s.verb === "defend on")?.tree).toBe("own");
  });
});
