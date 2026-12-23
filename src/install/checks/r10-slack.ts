import { evidenceOf, fixOf, needsOf, type RowDeps, rowResult, tryLink } from "../context.js";
import { R10 } from "../copy.js";
import { consolePageUrl } from "../links.js";
import type { CheckResult, InstallCheck, InstallContext } from "./types.js";

// R10. Slack is a witness channel a keeper adds in the console by a signed change, from an incoming-webhook address
//. The signed channel set and the delivery book live in the decision ledger and the run records, which this
// page's read scope does not reach, so the row makes no AWS call and claims nothing about a channel: console-only is a
// finished end state, and the answer says how to add one.

export function r10Slack(deps: RowDeps): InstallCheck {
  return { id: "R10", needs: needsOf("R10"), phase: 1, run: async (ctx) => checkSlack(deps, ctx) };
}

function checkSlack(deps: RowDeps, ctx: InstallContext): CheckResult {
  const alerts = tryLink(() => consolePageUrl(deps.settings.consoleHostname, "/settings"));
  return rowResult(
    ctx,
    "R10",
    "not_needed",
    R10.summary,
    [evidenceOf(R10.channelLabel, R10.channelNotRead), evidenceOf(R10.modelLabel, R10.modelNote)],
    fixOf(R10.addFix, alerts),
  );
}
