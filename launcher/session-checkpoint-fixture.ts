// Run the setup image's real checkpoint against the session metadata passed by the launcher.
import { APPROVED_SETUP_EXPIRY_ENV, launcherExpiry, SESSION_EXPIRES_ENV } from "../src/setup/credentials.js";
import { GO_RUN_ENV, goSessionStage } from "../src/setup/go-output.js";
import { actStepBudget } from "../src/setup/session-budget.js";
import { setupCheckpoint } from "../src/setup/session-renew.js";

const args = process.argv.slice(2);
const env = (name: string) => args.find((arg) => arg.startsWith(name + "="))?.slice(name.length + 1);
const expiry = (name: string) => launcherExpiry({ [SESSION_EXPIRES_ENV]: env(name) })?.at.getTime();
const stage = goSessionStage(env(GO_RUN_ENV));
const sourceExpiry = expiry(APPROVED_SETUP_EXPIRY_ENV);
const expires = expiry(SESSION_EXPIRES_ENV);
const planSha = args[args.indexOf("--plan-sha") + 1];
const now = Number(process.env.WD_TEST_EPOCH) * 1000;
// The work and both closes must exceed the 25 minutes left on the cached source.
const step = actStepBudget({ id: "A05e", deploy_window: "held" }, 20 * 60_000);
const needed = step.workMs + step.closeMs;
if (
  !stage ||
  stage.planning ||
  !planSha ||
  sourceExpiry === undefined ||
  expires === undefined ||
  !(sourceExpiry > now && sourceExpiry - now < needed) ||
  expires <= now
)
  throw new Error("Invalid installer checkpoint");
const account = "123456789012";
const checkpoint = setupCheckpoint({
  launched: true,
  mfaDeadline: stage.deadlineMs,
  sourceExpiry,
  expires,
  closure: { unresolved: async () => [], pending: async () => null },
  bound: {
    account,
    partition: "aws",
    principal: `arn:aws:sts::${account}:assumed-role/Wardensec-Installer/setup`,
    planSha,
  },
  resume: args.slice(args.indexOf("setup")).join(" "),
  columns: 100,
  now: () => now,
  stop: (lines) => process.stderr.write(lines.join("\n")),
});
const result = await checkpoint.renew(needed);
process.stdout.write(`Checkpoint result ${result}, ${(sourceExpiry - now) / 1000}s left, ${needed / 1000}s needed\n`);
process.exitCode = typeof result === "number" ? result : 65;
