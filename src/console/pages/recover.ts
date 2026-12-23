// The recover page. The regenesis that keeps the keys' history is not offered at launch, so it
// never appears here.

import { ADD_SPARE_PASSKEY } from "../../authority/genesis-words.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import { type DoorFacts, type RecoveryDoor, recoveryDoors } from "../../authority/kernel/regenesis.js";
import { ALL_KEEPER_KEYS_LOST } from "../../model/recovery-words.js";
import { escHtml } from "../../render/escape.js";
import type { ConsoleResponse, RequestContext, Route } from "../types.js";
import { passkeyRecoveryWords } from "../words/passkeys.js";
import { credentialState } from "./keepers.js";
import { ledgerUnread, page, readFold } from "./ledger.js";

/** The facts the doors are chosen by, from the fold. */
export function doorFacts(state: FoldState): DoorFacts {
  const live = state.roster.keepers
    .filter((k) => k.state === "confirmed")
    .map((k) => k.credentials.filter((c) => credentialState(state, c) === "live").length);
  return {
    hub_account_id: state.install?.hub_account_id ?? "",
    witness_account_id: state.witness?.account_id ?? null,
    max_live_keys: live.length === 0 ? 0 : Math.max(...live),
    recovery_committed: state.recovery_commitment !== null,
  };
}

function door(d: RecoveryDoor): string {
  return `<tr><th scope="row">${escHtml(d.situation)}</th><td>${escHtml(d.path)}. ${escHtml(`Wait: ${d.wait}.`)}</td></tr>`;
}

/** Only spare-passkey recovery is offered in this release. */
export function recoverBody(state: FoldState): string {
  const spares = recoveryDoors(doorFacts(state)).filter(({ id }) => id.startsWith("spare_"));
  return [
    "<h1>Recover approval access</h1>",
    "<table><thead><tr><th>What happened</th><th>What to do</th></tr></thead><tbody>",
    ...spares.map(door),
    '<tr><th scope="row">A passkey may be compromised</th><td><a href="/runbooks/R-freeze">Freeze the passkey</a> if you still hold it or another approver can act.</td></tr>',
    '<tr><th scope="row">One approver lost every passkey</th><td><a href="/runbooks/R-lost-key">Review the removal and reinvitation steps</a> with a remaining approver.</td></tr>',
    `<tr><th scope="row">No approver has access</th><td>${escHtml(ALL_KEEPER_KEYS_LOST)} <a href="/runbooks/R-new-generation">Reinstallation steps</a></td></tr>`,
    "</tbody></table>",
    `<details class="fold"><summary>Recovery policy and wait time</summary><p>${escHtml(passkeyRecoveryWords(state.degraded === null ? state.recovery_lock_days : null)[0])}</p></details>`,
    `<p><a href="/settings#your-passkeys">${escHtml(ADD_SPARE_PASSKEY)}</a></p>`,
  ].join("");
}

async function recoverRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const state = await readFold(ctx);
  if (state === null) return ledgerUnread(ctx, "Recover approval access");
  return page(ctx, 200, "Recover approval access", recoverBody(state), "recover");
}

export const RECOVER_ROUTES: Route[] = [
  { method: "GET", pattern: /^\/recover$/, template: "/recover", role: "viewer", handle: recoverRoute },
];
