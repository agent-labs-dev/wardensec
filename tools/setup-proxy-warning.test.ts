// biome-ignore lint/style/noRestrictedImports: test only. Runs node with the launcher's own flags, as the image does
import { spawnSync } from "node:child_process";
import { describe, expect, it } from "vitest";
import { PROXY_AGENT_WARNING, SETUP_ENTRY } from "../src/cli/mode.js";
import { launcherRunArgv } from "./setup-cmd.js";

// With a proxy set, node announced that its env proxy agent is experimental above the trust card. The run line
// turns that one warning off by its code; any other warning still prints.

const IMAGE = "sha256:image";
const argv = launcherRunArgv({
  engine: "docker",
  tty: "",
  user: "1000:1000",
  userns: "",
  bundle: "/b",
  creds: "/c",
  estate: "/e",
  trust: "/t",
  trustRoot: "1",
  image: IMAGE,
  args: ["setup"],
});
/** The node flags the image runs setup with: everything between the image and the entry. */
const NODE_FLAGS = argv.slice(argv.indexOf(IMAGE) + 1, argv.indexOf(SETUP_ENTRY));
const HEADING = "warden setup — this uses YOUR AWS session. Warden never stores it.";

// A fetch through the proxy (nothing listens there), then the card's first line, as setup prints it; and one other
// warning, which must still print.
const SCRIPT = `
await fetch("https://aws.invalid/").catch(() => {});
process.emitWarning("another notice", { code: "WD-OTHER" });
process.stdout.write(${JSON.stringify(`${HEADING}\n`)});
`;

function runWith(flags: readonly string[]) {
  const env: NodeJS.ProcessEnv = { PATH: process.env.PATH, HTTPS_PROXY: "http://127.0.0.1:9", HTTP_PROXY: "" };
  const r = spawnSync(process.execPath, [...flags, "--input-type=module", "-e", SCRIPT], {
    env,
    encoding: "utf8",
    timeout: 60_000,
  });
  return { status: r.status, stdout: r.stdout, stderr: r.stderr };
}

describe("setup's node flags with a proxy set", () => {
  it("print the card with no proxy-agent notice above it, and keep every other warning", () => {
    expect(NODE_FLAGS).toContain("--use-env-proxy");
    expect(NODE_FLAGS).toContain(`--disable-warning=${PROXY_AGENT_WARNING}`);
    const r = runWith(NODE_FLAGS);
    expect(r.status).toBe(0);
    expect(r.stdout).toBe(`${HEADING}\n`);
    expect(r.stderr).not.toContain(PROXY_AGENT_WARNING);
    expect(r.stderr).not.toContain("experimental");
    expect(r.stderr).toContain("[WD-OTHER] Warning: another notice");
  });

  it("would print the notice without that one flag: the case above is not passing by accident", () => {
    const r = runWith(NODE_FLAGS.filter((f) => f !== `--disable-warning=${PROXY_AGENT_WARNING}`));
    expect(r.stderr).toContain(`[${PROXY_AGENT_WARNING}] Warning: EnvHttpProxyAgent is experimental`);
  });
});
