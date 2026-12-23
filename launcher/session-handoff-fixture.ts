import { createInterface } from "node:readline/promises";
// The stub engine maps only the production helper's three mounts and forwarded environment.
import { sessionHandoff } from "../src/setup/session-handoff.js";

const args = process.argv.slice(2);
if (args[args.indexOf("--network") + 1] !== "none") throw new Error("session handoff needs an isolated network");
const mount = (suffix: string) => args.find((a) => a.endsWith(suffix))?.slice(0, -suffix.length) ?? "";
const env = (name: string) => args.find((a) => a.startsWith(name + "="))?.slice(name.length + 1) ?? "";
const offset = Number(process.env.WD_TEST_EPOCH) * 1000 - Math.floor(Date.now() / 1000) * 1000;
const input = createInterface({ input: process.stdin });
const lines = input[Symbol.asyncIterator]();
process.exitCode = await sessionHandoff(args.slice(args.indexOf("session-handoff") + 1), {
  dir: mount(":/journal"),
  exchange: mount(":/tmp/warden-handoff"),
  credentials: mount(":/session/credentials:ro"),
  region: process.env.AWS_REGION ?? "",
  run: env("WARDEN_SETUP_RUN"),
  expiry: env("WARDEN_SESSION_EXPIRES"),
  proof: env("WARDEN_BOOTSTRAP_MFA"),
  now: () => Date.now() + offset,
  error: (s) => process.stderr.write(s),
  askCode: async (question) => {
    process.stdout.write(question);
    return (await lines.next()).value ?? "";
  },
});
input.close();
