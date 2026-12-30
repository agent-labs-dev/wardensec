import type { WindowRefusal } from "../install/deploy-window.js";
import { releaseCommand, shortCommand } from "../release/command.js";

// The deploy window's refusals in the administrator's words (the openers themselves: src/install/deploy-window-caller.ts).

/** The command an administrator of the management account runs to open the organisation's door. */
export const ORG_ADMIN_DOOR_COMMAND = releaseCommand("org", undefined, ["--admin-door"], "<release>");

/**
 * A window refusal in the administrator's words: what failed, the cause measured, one next action. `again` is the
 * command that runs the operation again. An explicit deny in a service control policy is the organisation's install
 * guard, whose time-boxed door its management account opens.
 */
/** `role`: the deploy role whose window refused, as the install holds it (windowDeployRoleName of its port). */
export function windowRefusalLines(r: WindowRefusal, again: string, role: string): string[] {
  const what = `The deploy window on role/${role} did not open, so nothing was submitted to CloudFormation.`;
  const status = `\`${shortCommand("setup", "window-status")}\` shows what holds the window, until when, and the command that recovers it.`;
  const retry =
    r.heldUntilMs === undefined
      ? `Run \`${again}\` again.`
      : `This attempt's hold on the window can last until ${new Date(r.heldUntilMs).toISOString()}. Run \`${again}\` again at or after that time.`;
  if (r.code === "GATE_DEPLOY_WINDOW_BUSY") {
    return [
      what,
      `${r.code}: ${r.detail.replace(/\.$/, "")}.`,
      r.heldUntilMs === undefined ? `Run \`${again}\` again once the operations holding it finish.` : retry,
      status,
    ];
  }
  if (r.code === "GATE_DEPLOY_NOT_SETTLED") {
    return [what, `${r.code}: ${r.detail}.`, retry, ...(r.heldUntilMs === undefined ? [] : [status])];
  }
  // AWS's own fault says nothing about the session's permissions.
  if (r.serviceFault)
    return [
      what,
      `${r.code}: ${r.detail}. AWS did not complete the call. No permission was refused.`,
      retry,
      ...(r.heldUntilMs === undefined ? [] : [status]),
    ];
  if (r.deniedBy === "service control policy") {
    return [
      what,
      `${r.code}: ${r.detail}, an explicit deny in a service control policy: this organization's install policy.`,
      `An administrator of the organization's management account runs \`${ORG_ADMIN_DOOR_COMMAND}\`, which opens this door for two hours; then run \`${again}\` again.`,
    ];
  }
  return [
    what,
    `${r.code}: ${r.detail}${r.deniedBy === undefined ? "" : `, an explicit deny in a ${r.deniedBy}`}.`,
    `Run \`${again}\` again with a session that may tag role/${role} and attach its Wardensec-Deploy policies.`,
  ];
}
