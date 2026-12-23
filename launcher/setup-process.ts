// Process fixture: the fake engine runs the real dispatcher with a fresh host-mounted journal.
import { appendFileSync, existsSync, readdirSync, readFileSync } from "node:fs";
import { sdkLoader } from "../src/setup/__fixtures__/sdk.js";
import { releaseSetupCommand } from "../src/setup/dispatch.js";
import { GO_RUN_ENV } from "../src/setup/go-output.js";
import { loadReleaseDir } from "../src/setup/release-dir.js";
import { ROOT1 } from "./fixture.js";

const words = process.argv.slice(2);
const at = words.indexOf("setup");
const mount = words.find((w) => w.endsWith(":/journal"));
if (at < 0 || mount === undefined) throw new Error("missing real setup argv or journal mount");
appendFileSync(`${process.env.WD_ENGINE}/setup-argv`, `${JSON.stringify(words.slice(at))}\n`);
const run = words.find((w) => w.startsWith(`${GO_RUN_ENV}=`))?.slice(GO_RUN_ENV.length + 1);
if (run) appendFileSync(`${process.env.WD_ENGINE}/setup-run`, `${run}\n`);
if (process.env.WD_SETUP_LEGACY === "1") {
  if (words.includes("--launcher-local-only")) process.exit(64);
  throw new Error("Legacy setup invoked after refusing the local preflight");
}
const trialHint = process.env.WD_SETUP_PROMPT === "handover-eks";
const bundle = words.find((w) => w.endsWith(":/release:ro"));
const code = await releaseSetupCommand([...words.slice(at), "--journal", mount.slice(0, -9)], {
  env: {
    AWS_REGION: process.env.AWS_REGION,
    WARDEN_SOURCE_PROFILE: words
      .find((w) => w.startsWith("WARDEN_SOURCE_PROFILE="))
      ?.slice("WARDEN_SOURCE_PROFILE=".length),
    WARDEN_SETUP_TERMINAL_HINT: words.includes("WARDEN_SETUP_TERMINAL_HINT=1") ? "1" : undefined,
  },
  releaseDir: () => {
    if (bundle === undefined) return null;
    const dir = bundle.slice(0, -":/release:ro".length);
    const loaded = loadReleaseDir(
      {
        read: (p) => (existsSync(p) ? readFileSync(p) : null),
        list: (p) => (existsSync(p) ? readdirSync(p) : []),
      },
      dir,
      { builtInRoot: ROOT1, allowTestRoots: true },
    );
    if (!loaded.ok) process.stderr.write(`${loaded.why}\n`);
    return loaded.ok ? loaded : null;
  },
  isTTY: process.env.WD_SETUP_PROMPT === "ecs" || trialHint,
  prompt: () => ({
    ask: (question) => {
      if (!trialHint) return Promise.resolve("ecs");
      process.stdout.write(question);
      return Promise.resolve("");
    },
    close: () => {
      /* No terminal resource in this fixture. */
    },
  }),
  exists: () => false,
  stdout: (s) => process.stdout.write(s),
  stderr: (s) => process.stderr.write(s),
  loader:
    words[at + 1] === "whoami"
      ? sdkLoader({}).loader
      : trialHint
        ? sdkLoader({ "eks:ListClusters": () => ({ clusters: ["blue", "green"] }) }).loader
        : () => {
            throw new Error("AWS credential discovery tripwire");
          },
});
process.exitCode = code;
