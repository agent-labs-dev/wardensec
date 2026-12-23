import { existsSync, mkdirSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { makeEstate } from "../src/config/__fixtures__/estate.js";
import { kernelDefaultPolicy } from "../src/config/ledger-policy.js";
import { loadConfig, NEEDS_RUN, POLICY_FILES } from "../src/config/load.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));

// Everything that widens, narrows, demotes or silences detection is a signed record in the authority ledger. The policy
// and allowlists files are retired: src/ never opens them, the repository ships neither, and the chart mounts neither.
//
// The operators file is retired from the repository and the mount. Who may open the console and who signs is the
// ledger's roster, read through the kernel fold; the console's door never reads a file. The loader still opens an
// operators file an older install put in its own mount, for the decision ledger that freezes, and nothing ships or
// mounts one. Nothing may widen this test; every list below may only shrink.
//
// Suppressions.yaml is retired. A suppression, a class acceptance and an allowlist entry are signed kernel records
// (`suppress`, `accept_class`, `policy.change`); the git file, its loader, `warden suppress` and `--renew`, and the
// decision ledger's overlay are gone.
//
// The decision ledger is frozen, and the operators file, the policy mount, the wardensec-policy ConfigMap and
// WARDEN_POLICY_DIR go with it. Nothing reads a policy directory; the lists are empty.
//
// The repository's legacy policy directory is gone whole. The one list it still held, the content-bearing deny list, is
// data (data/content-bearing.txt), and no file of any name may come back under it.

const RETIRED = ["policy.yaml", "allowlists.yaml", "suppressions.yaml"];
// Gone from the repository; nothing reads one an older install left.
const UNSHIPPED = ["operators.yaml"];
const STILL_READ: string[] = [];
// The modules that may join a path under a policy mount: none.
const POLICY_DIR_READERS: string[] = [];

function sourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) {
      if (name === "__fixtures__" || name === "__snapshots__") continue;
      out.push(...sourceFiles(p));
    } else if (/\.(ts|mts|js|mjs)$/.test(name) && !/\.test\.ts$/.test(name)) {
      out.push(p);
    }
  }
  return out;
}

// Code without its comments: a comment may name a retired file, a string or a path join may not.
function code(text: string): string {
  return text.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"'`\\])\/\/.*$/gm, "$1");
}

describe("src/ never opens a retired policy file", () => {
  const files = sourceFiles(join(ROOT, "src"));

  it("names no retired file in code", () => {
    expect(files.length).toBeGreaterThan(500);
    const offenders: string[] = [];
    for (const f of files) {
      const c = code(readFileSync(f, "utf8"));
      for (const name of RETIRED) if (c.includes(name)) offenders.push(`${relative(ROOT, f)}: ${name}`);
    }
    expect(offenders).toEqual([]);
  });

  it("reads only the files still listed from the policy mount, and the list only shrinks", () => {
    expect(Object.values(POLICY_FILES).sort()).toEqual(STILL_READ);
    const readers = files
      .filter((f) => /\bpolicyDir\b|WARDEN_POLICY_DIR/.test(code(readFileSync(f, "utf8"))))
      .map((f) => relative(ROOT, f))
      .sort();
    expect(readers).toEqual(POLICY_DIR_READERS);
  });

  it("loads with a retired file that cannot be read at all", () => {
    // A directory where the file was: any attempt to read it throws EISDIR, so loading proves nothing opened it.
    const paths = makeEstate();
    for (const name of [...RETIRED, ...UNSHIPPED]) mkdirSync(join(paths.policyDir, name));
    const loaded = loadConfig({ paths, env: {}, needs: { ...NEEDS_RUN, models: false } });
    expect(loaded.suppressions).toEqual([]);
    expect(loaded.policy).toEqual(kernelDefaultPolicy().policy);
    expect(loaded.warnings.some((w) => RETIRED.some((r) => w.includes(r)))).toBe(false);
  });
});

describe("nothing ships or mounts a retired policy file", () => {
  it("the repository has no legacy policy directory at all, and the content-bearing list lives in data/", () => {
    expect(existsSync(join(ROOT, "policy"))).toBe(false);
    expect(existsSync(join(ROOT, "data", "content-bearing.txt"))).toBe(true);
  });

  // no ConfigMap carries policy and no template mounts one.
  it("no deploy template or chart names the wardensec-policy ConfigMap or a policy mount", () => {
    const offenders: string[] = [];
    const walk = (dir: string): void => {
      for (const name of readdirSync(dir)) {
        const p = join(dir, name);
        if (statSync(p).isDirectory()) walk(p);
        else if (/\.(ya?ml|tpl|json)$/.test(name)) {
          const text = readFileSync(p, "utf8");
          if (/wardensec-policy\b(?!-check)|\/etc\/wardensec\/policy|WARDEN_POLICY_DIR/.test(text))
            offenders.push(relative(ROOT, p));
        }
      }
    };
    walk(join(ROOT, "charts"));
    expect(offenders).toEqual([]);
    expect(readFileSync(join(ROOT, "Dockerfile"), "utf8")).not.toMatch(/WARDEN_POLICY_DIR|WARDEN_GIT_SHA=/);
  });
});

describe("the console's door reads no policy file", () => {
  // Who may come in is roles.ts reading the kernel fold. Neither it nor the server's door may name the operators file,
  // its parsed type, an admins list, or the policy mount.
  const DOOR = ["src/console/roles.ts", "src/console/server.ts"];

  it("names no operators file, admins list or policy mount in the door's code", () => {
    for (const f of DOOR) {
      const c = code(readFileSync(join(ROOT, f), "utf8"));
      for (const banned of [
        "operators.yaml",
        "OperatorsFile",
        "admins",
        "policyDir",
        "WARDEN_POLICY_DIR",
        "roleFor(identity",
      ]) {
        expect(c.includes(banned), `${f}: ${banned}`).toBe(false);
      }
    }
  });

  it("has two roles, keeper and viewer, and no admin", () => {
    const types = code(readFileSync(join(ROOT, "src/console/types.ts"), "utf8"));
    expect(types).toMatch(/export type ConsoleRole = "viewer" \| "keeper";/);
    for (const f of sourceFiles(join(ROOT, "src/console"))) {
      const c = code(readFileSync(f, "utf8"));
      expect(/role: "(admin|operator)"|role === "(admin|operator)"/.test(c), relative(ROOT, f)).toBe(false);
    }
  });
});

describe("the git suppression path is gone", () => {
  it("has no suppressions module, no suppress command and no overlay merge", () => {
    const policyModules = readdirSync(join(ROOT, "src", "policy")).map((n) => n.replace(/\.ts$/, ""));
    expect(policyModules).not.toContain("suppressions");
    expect(existsSync(join(ROOT, "src/cli/suppress.ts"))).toBe(false);
    const commands = code(readFileSync(join(ROOT, "src/cli/commands.ts"), "utf8"));
    expect(commands).not.toMatch(/\bsuppress\b/);
    const args = code(readFileSync(join(ROOT, "src/cli/args.ts"), "utf8"));
    expect(args).not.toMatch(/--renew|approved_pr|approved_sha/);
    for (const f of sourceFiles(join(ROOT, "src"))) {
      const c = code(readFileSync(f, "utf8"));
      expect(/\bmergeOverlays\b|\bapproved_(pr|sha)\b/.test(c), relative(ROOT, f)).toBe(false);
    }
  });
});
