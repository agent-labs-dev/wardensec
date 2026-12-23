import { canon } from "../../authority/kernel/canon.js";
import { formatUtcSeconds } from "../../authority/kernel/clock.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import { readEmberDrill } from "../../authority/kernel/kinds/ember-drill.js";
import { readEmberExcept } from "../../authority/kernel/kinds/ember-except.js";
import { emberPrincipalHash } from "../../embers/controls.js";
import { type EmberScan, emberSetDigest } from "../../embers/scan.js";
import { EmberRegistry, MAX_EMBERS } from "../../model/config.js";
import { escHtml } from "../../render/html-escape.js";
import { latestEmberScan } from "../../state/ember-scan.js";
import type { RequestContext } from "../types.js";
import { authorityDraftForm } from "./draft-form.js";

export const EMBER_CONTROL_FORM = "ember_control";
export type EmberControlKind = "ember.except" | "ember.drill";

export function registeredEmbers(state: FoldState): EmberRegistry | null {
  const read = EmberRegistry.safeParse(state.policy["assets.embers"]);
  return read.success ? read.data : null;
}

export async function consoleEmberScan(ctx: RequestContext, state: FoldState): Promise<EmberScan | null> {
  if (state.degraded !== null || state.install === null) return null;
  try {
    const scan = await latestEmberScan(ctx.deps.store.state, state.install.generation);
    return scan?.based_on === emberSetDigest(registeredEmbers(state)) ? scan : null;
  } catch {
    return null;
  }
}

export function isEmberControlForm(kind: string, form: URLSearchParams | null): kind is EmberControlKind {
  return (kind === "ember.except" || kind === "ember.drill") && form?.get(EMBER_CONTROL_FORM) === "1";
}

const UTC_MINUTE = /^\d{4}-\d\d-\d\dT\d\d:\d\d$/;

function utc(form: URLSearchParams, name: string): string {
  const value = form.get(name) ?? "";
  return UTC_MINUTE.test(value) ? `${value}:00Z` : "";
}

export function emberControlFields(
  kind: EmberControlKind,
  form: URLSearchParams,
  state: FoldState,
  now: Date,
): string | null {
  const principal = emberPrincipalHash(form.get("principal")?.trim());
  const registry = registeredEmbers(state);
  const hashes = form.getAll("ember_h");
  if (principal === undefined || registry === null || hashes.length === 0 || hashes.length > MAX_EMBERS) return null;
  const eligible = kind === "ember.except" ? valueDecoys(registry) : registry.embers;
  if (eligible.length === 0) return null;
  const listed = new Set(eligible.map((e) => e.h));
  const all = kind === "ember.except" && hashes.length === 1 && hashes[0] === "all";
  if (!all && hashes.some((h) => !listed.has(h))) return null;
  const created = Math.floor(now.getTime() / 1000) * 1000;
  const principal_arn_sha256 = principal;
  if (kind === "ember.except") {
    const body = { principal_arn_sha256, h: all ? ("all" as const) : hashes, expires: utc(form, "ember_end") };
    return readEmberExcept(body, created) === null ? null : canon(body);
  }
  const body = {
    principal_arn_sha256,
    h: hashes,
    not_before: utc(form, "ember_start"),
    not_after: utc(form, "ember_end"),
  };
  return readEmberDrill(body, created) === null ? null : canon(body);
}

const valueDecoys = (set: EmberRegistry) => set.embers.filter((e) => e.kind === "secret" || e.kind === "parameter");

function controlForm(kind: EmberControlKind, set: EmberRegistry, intent: string, nowMs: number): string {
  const drill = kind === "ember.drill";
  const id = drill ? "decoy-drill" : "decoy-exception";
  const title = drill ? "Schedule a decoy drill" : "Record expected decoy reads";
  const description = drill
    ? "Choose a window of up to 30 minutes after approval takes effect. Touches by other principals still raise alarms."
    : "Choose whose decoy value reads are expected and when the exception ends. Credential use, role assumption and changes still raise alarms.";
  const options = (drill ? set.embers : valueDecoys(set))
    .map((e) => `<option value="${e.h}">${escHtml(e.type_label)} · ${e.h.slice(0, 12)}</option>`)
    .join("");
  const min = formatUtcSeconds(Math.floor(nowMs / 60_000) * 60_000).slice(0, 16);
  const form = authorityDraftForm(
    kind,
    [
      `<input type="hidden" name="intent" value="${escHtml(intent)}"><input type="hidden" name="${EMBER_CONTROL_FORM}" value="1">`,
      `<p class="hint">${description}</p>`,
      `<label for="${id}-principal">IAM user, role or role session ARN</label><input id="${id}-principal" name="principal" maxlength="600" required>`,
      `<label for="${id}-embers">Decoys</label><select id="${id}-embers" name="ember_h" multiple required>${drill ? "" : '<option value="all">All registered decoys</option>'}${options}</select>`,
      drill
        ? `<label for="${id}-start">Starts (UTC)</label><input id="${id}-start" type="datetime-local" name="ember_start" min="${min}" required>`
        : "",
      `<label for="${id}-end">Ends (UTC)</label><input id="${id}-end" type="datetime-local" name="ember_end" min="${min}" required>`,
      `<label for="${id}-note">Why</label><input id="${id}-note" name="note" maxlength="200" required>`,
      `<p class="button-row"><button class="primary" type="submit">Review and sign</button></p>`,
    ].join(""),
    "policy-form",
  );
  return `<details class="fold"><summary>${title}</summary>${form}</details>`;
}

export function emberControlsHtml(state: FoldState, intent: string, nowMs: number): string {
  const signed = registeredEmbers(state);
  return signed === null
    ? ""
    : controlForm("ember.drill", signed, intent, nowMs) +
        (valueDecoys(signed).length === 0 ? "" : controlForm("ember.except", signed, intent, nowMs));
}
