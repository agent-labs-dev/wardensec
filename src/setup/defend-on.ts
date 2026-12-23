import { clusterChoiceWords } from "../authority/cluster-choice-words.js";
import type { FoldState } from "../authority/kernel/fold.js";
import {
  type BreakGlass,
  type CarriedDefend,
  carriedCriticalHoldS,
  DEFEND_ENABLE_FIELDS,
  readDefendChoice,
} from "../authority/kernel/genesiscarry.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { formatStop, type Stop } from "../cli/stop-format.js";
import { shortCommand } from "../release/command.js";

export const CONFIRM_ALERTS = `Paste the links from your AWS subscription emails into this command:\n  ${shortCommand("alerts", "confirm")}`;

const KIND_WORDS: Readonly<Record<string, string>> = {
  identity: "identities",
  contain: "containment",
  exposure: "exposure",
};

const KEY_WORDS: Readonly<Record<string, string>> = {
  synced: "synced passkey",
  device_bound: "passkey on one device",
  attested_hardware: "verified hardware key",
};

const plain = (text: string): string => text.replace(/[\p{C}\p{Zl}\p{Zp}]/gu, "?").trim();
const roleName = (arn: string): string => /:(role\/.+)$/.exec(arn)?.[1] ?? arn;

interface DefendPrice {
  readonly defend: number;
  readonly withDefend: number;
  readonly source?: string;
  readonly incomplete?: boolean;
}

function costLine(prices: DefendPrice): string {
  return `Cost: ${prices.incomplete === true ? "incomplete subtotal of" : "about"} $${prices.withDefend.toFixed(2)} per month, including $${prices.defend.toFixed(2)} for Defend, plus AWS usage charges.${prices.source === undefined ? "" : ` ${prices.source}.`}`;
}

const actionKinds = (choice: CarriedDefend): string =>
  choice.classes.map((kind) => KIND_WORDS[kind] ?? kind).join(", ");

export function stagedDefendScope(fields: Record<string, Json>, prices: DefendPrice): readonly string[] | null {
  const choice = readDefendChoice(Object.fromEntries(DEFEND_ENABLE_FIELDS.map((key) => [key, fields[key] ?? null])));
  if (choice === null) return null;
  return [
    `Proposed action scope: ${choice.scope.accounts.join(", ")}.`,
    `Clusters in the proposed action scope: ${choice.scope.clusters.join(", ") || "none"}.`,
    `Actions: ${actionKinds(choice)}. An approver signs a response or a standing order.`,
    costLine(prices),
  ];
}

/**
 * The one readback `warden defend on` asks yes to: what the first signature carried for Defend, the roles that may
 * use the deploy role as IAM shows them now, and what it costs. The yes is bound to a hash of exactly these lines.
 */
export function defendReadback(
  state: FoldState,
  prices: DefendPrice,
  alerts: string,
  account: string,
  deployUsers: readonly BreakGlass[] | { readonly unread: string },
  concurrencyNote: string | null = null,
): readonly string[] {
  const g = state.genesis;
  const choice = g?.defend ?? null;
  if (g === null || choice === null) return [];
  const countdown = state.policy["assurance.critical_hold"];
  const seconds = typeof countdown === "number" ? countdown : carriedCriticalHoldS(g.assurance);
  const wait = seconds % 60 === 0 ? `${seconds / 60} minutes` : `${seconds} seconds`;
  const others = choice.scope.accounts.filter((id) => id !== account);
  const approvers = state.roster.keepers
    .filter((keeper) => keeper.state === "confirmed")
    .map((keeper) => {
      const keys = keeper.credentials
        .filter((c) => c.state === "live")
        .map((c) => `${KEY_WORDS[c.key_class] ?? c.key_class} ${c.spki_sha256.slice(0, 12)}`);
      return `${plain(keeper.display) || keeper.keeper_id} (${keys.length} ${keys.length === 1 ? "passkey" : "passkeys"}: ${keys.join("; ")})`;
    });
  const organisationHolds = choice.hold.flatMap((h) =>
    h.mode === "organisation"
      ? [
          `In ${h.account_id}, organization policies ${h.policy_ids.hold}, ${h.policy_ids.hub} and ${h.policy_ids.sts} hold its actions.`,
        ]
      : [],
  );
  const model =
    g.model === null
      ? "none"
      : g.model.planner_endpoint.kind === "aws_account"
        ? `${g.model.planner_endpoint.model_slug} in this AWS account (${g.model.planner_endpoint.region})`
        : `${g.model.planner_endpoint.model_slug} at ${g.model.planner_endpoint.host}`;
  const watchdog = g.witness === null ? "none" : `account ${g.witness.account_id} in ${g.witness.region}`;
  // Signed choices beyond the defaults, each named only when present, inside the same hash as the rest.
  // deploy_assumers has its own line above; the rest are named here.
  const signedSettings = Object.keys(choice.settings.other)
    .filter((key) => key !== "deploy_assumers")
    .sort();
  const approval = g.policy
    .filter((c) => c.key !== "assurance.critical_hold")
    .map((c) => `${c.key}${c.subject === undefined ? "" : `[${c.subject}]`}`);
  const carried = g.carry === null ? [] : [`the policy carried from generation ${g.carry.generation}`];
  return [
    "Review Defend before turning it on.",
    others.length === 0
      ? `Proposed action scope: this account, ${account}.`
      : `Proposed action scope: ${account} (this account) and ${others.join(", ")}. This command deploys its roles here; the install service deploys them in the others with the hub's StackSet while they are in the watch scope.`,
    `${clusterChoiceWords(g.policy)}. Defend action scope: ${choice.scope.clusters.join(", ") || "no clusters"}.`,
    `Actions: ${actionKinds(choice)}. An approver signs a response or a standing order.`,
    costLine(prices),
    "Deployment plan: prepare the isolated verifier in wardensec-defend, grant it hub access, and deploy the action roles in wardensec-member-defend.",
    `Approvers: ${approvers.join(", ") || "none confirmed"}.`,
    `Alerts: ${alerts}.${g.witness === null ? "" : ` Watchdog: ${watchdog}.`}`,
    "Never acted on: the account root user, Warden's own roles, the deploy role and the break-glass identities.",
    ...(choice.settings.breakglass.length === 0
      ? []
      : [`Break-glass identities: ${choice.settings.breakglass.map((b) => `${b.arn} (${b.unique_id})`).join(", ")}.`]),
    "unread" in deployUsers
      ? `Roles that may use the deploy role could not be read: ${deployUsers.unread}.`
      : `Roles that may use the deploy role, read now: ${deployUsers.map((r) => roleName(r.arn)).join(", ") || "none"}.`,
    ...(g.egress.length === 0 ? [] : [`Hosts it may reach: ${g.egress.join(", ")}.`]),
    ...(g.model === null ? [] : [`Model: ${model}.`]),
    ...(organisationHolds.length > 0 && organisationHolds.length === choice.hold.length
      ? organisationHolds
      : ["If a Warden action is undone, Defend puts it back up to three times and pages you.", ...organisationHolds]),
    `One approver’s critical action waits ${wait} after confirmation.`,
    ...(signedSettings.length === 0 ? [] : [`Also signed for Defend: ${signedSettings.join(", ")}.`]),
    ...(approval.length + carried.length === 0 ? [] : [`Approval settings: ${[...approval, ...carried].join(", ")}.`]),
    ...(g.invite === null ? [] : [`Invited: ${plain(g.invite.display)}, who joins without the wait.`]),
    ...(concurrencyNote === null ? [] : [concurrencyNote]),
    "To stop new actions, sign Pause now in Settings › Defend. Use Undo all for active actions.",
  ];
}

/**
 * What `warden defend on` prints once both stacks stand. The console's role cannot list IAM roles (a read would need
 * iam:ListRoles and iam:SimulatePrincipalPolicy on Wardensec-Console), so the deploy-role list an approver signs is the
 * one read here, printed by default with where it goes.
 */
export function defendOnDoneLines(
  consoleHostname: string,
  deployUsers: readonly BreakGlass[] | { readonly unread: string },
  at: number,
): string[] {
  return [
    `CloudFormation reported completed Defend stacks at ${new Date(at).toISOString()}. Verifier self-check unread. Open Settings › Defend at https://${consoleHostname}/settings#defend.`,
    ...("unread" in deployUsers
      ? [`The roles that may use the deploy role could not be read (${deployUsers.unread}); add them there by hand.`]
      : [
          "Paste these lines into its deploy-role field, then sign:",
          ...deployUsers.map((a) => `  ${a.arn} ${a.unique_id}`),
        ]),
    CONFIRM_ALERTS,
  ];
}

export function writeDefendStop(
  stderr: (text: string) => void,
  code: Stop["code"],
  cause: string,
  next?: string,
): number {
  const stop = formatStop({ code, cause, next });
  stderr(`${stop.lines.join("\n")}\n`);
  return stop.exit;
}
