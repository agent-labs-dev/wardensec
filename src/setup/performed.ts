import type { JsonValue, Sha256Hex } from "../model/primitives.js";
import { canonicalHash } from "../normalise/canonical.js";
import { quoteCommandArgument, releaseCommand } from "../release/command.js";
import type { Act } from "./act.js";
import { ACT } from "./act-record.js";

// The local acts setup performs itself: the walk's typed id, or `setup do` under the hash `setup show` printed.
// Warden submits nothing for any other local act.

export const PERFORMED_ACTS: readonly string[] = Object.freeze([
  ACT.bootstrap,
  ACT.stock,
  ACT.gateLearnsHub,
  ACT.deploy,
  ACT.defendHands,
  ACT.defendClusters,
]);

/** Never a hand-off or a stack act that shares an id. */
export function isPerformedAct(act: Pick<Act, "id" | "kind">): boolean {
  return act.kind === "local" && PERFORMED_ACTS.includes(act.id);
}

/**
 * The hash an approval of a performed act binds: the act, the release, where it acts and every change it makes as read
 * now. `show` and `do` build the same object from the same reads, so a change between them is another hash.
 */
export function performedPlanSha256(plan: {
  readonly act: string;
  readonly release_sha256: string;
  readonly account: string;
  readonly region: string;
  readonly changes: JsonValue;
  readonly watch_scope: string;
  readonly organization_id: string;
}): Sha256Hex {
  return canonicalHash({
    act_id: plan.act,
    account: plan.account,
    changes: plan.changes,
    watch_scope: plan.watch_scope,
    organization_id: plan.organization_id,
    region: plan.region,
    release_sha256: plan.release_sha256,
  });
}

/** The line that approves a performed act without a terminal. */
export function performedDoLine(id: string, planSha256: string | null, release?: string): string {
  return approveLine(id, planSha256, {}, undefined, release);
}

/** How to do a performed act without a terminal: the line that approves the plan shown, or the command that shows one. */
export function performedNoTerminal(id: string, planSha256: string | null, release?: string): string {
  return planSha256 === null
    ? `${releaseCommand("setup", "show", ["--step", id], release)}  prints the plan and the line that approves it`
    : performedDoLine(id, planSha256, release);
}

// A NoEcho value, or one holding a control character, never prints.
function privateParameter(value: string, hidden: boolean): boolean {
  return hidden || /[\p{Cc}]/u.test(value);
}

function parameterWord(name: string, value: string, hidden: boolean): string {
  if (privateParameter(value, hidden)) return `--parameter ${name}=<the value you gave>`;
  return `--parameter ${quoteCommandArgument(`${name}=${value}`)}`;
}

function parameterWords(
  parameters: Readonly<Record<string, string>>,
  noEcho: ReadonlySet<string> = new Set(),
): string[] {
  return Object.keys(parameters)
    .sort()
    .map((name) => parameterWord(name, parameters[name] ?? "", noEcho.has(name)));
}

export function approveLine(
  id: string,
  planSha256: string | null,
  parameters: Readonly<Record<string, string>>,
  noEcho: ReadonlySet<string> = new Set(),
  release?: string,
): string {
  return releaseCommand(
    "setup",
    "do",
    ["--step", id, "--plan-sha", planSha256 ?? "<hash>", "--yes", ...parameterWords(parameters, noEcho)],
    release,
  );
}

export function approvalCommandLines(
  id: string,
  planSha256: string | null,
  parameters: Readonly<Record<string, string>>,
  noEcho: ReadonlySet<string>,
  release?: string,
): string[] {
  const template =
    planSha256 === null ||
    Object.entries(parameters).some(([name, value]) => privateParameter(value, noEcho.has(name)));
  return [
    template
      ? "Command template. Supply the plan hash and any private values as shown in your review."
      : "  approve it:",
    `  ${approveLine(id, planSha256, parameters, noEcho, release)}`,
  ];
}
