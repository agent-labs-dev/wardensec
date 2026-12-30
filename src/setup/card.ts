import { commandLines, terminalWidth, wrapLine, wrapLines } from "../cli/terminal.js";
import { shortInstallQuoteBasis } from "../footprint/list-prices.js";
import { quotaUse } from "../footprint/plan-inventory.js";
import { signInReadyWords } from "../model/signin-words.js";
import { type Act, type CostLine, costPerMonth, usd } from "./act.js";
import { ACT } from "./act-record.js";
import { approvalPrompt, NO_TERMINAL } from "./approve.js";
import { CONFIRM_ALERTS } from "./defend-on.js";
import { type JournalParameter, parameterText } from "./plan.js";
import { existingTargets, resourceLines, type TemplateResource } from "./template-intent.js";
import { type UpdateView, updateCounts, updateLines } from "./update-declaration.js";
import type { VerifyVerdict } from "./verify.js";

// The act card: what the operator reads before approving one act. Nothing here is authored prose.

export const RULE = "─".repeat(96);
const SHORT_LIST = 6;

export interface CardInput {
  act: Act;
  priceRegion?: string;
  total: number;
  actor: string;
  sessionNote: string;
  release: string;
  capabilitiesSha256: string | null;
  actsSha256: string | null;
  // The hash of the plan this approval binds to, and the parameter map it covers.
  planSha256?: string;
  // Why the act cannot run from here: the card then ends on that reason and offers no line that approves it.
  cannotRun?: string;
  // The act has nothing left to do (its plan is empty): the card says so and offers no line that approves it.
  nothingToApprove?: true;
  parameters?: Readonly<Record<string, JournalParameter>>;
  // Where CloudFormation will fetch the template from, and the digest release.json records for it.
  templateUrl?: string;
  templateSha256?: string;
  // Computed elsewhere (headroom, an expiring session, a dependency that is only just green). Printed above the prompt,
  // never instead of it: a warning is not a refusal.
  warnings?: readonly string[];
  sessionWarning?: string | null;
  columns?: number | undefined;
  approvalCommand?: string;
  // Facts about THIS estate that decide what the headings above amount to, composed from what resolveSources read.
  estateNotes?: readonly string[];
  // The stack already exists: `act` is then the act as that update (updateActOf), and the card says so.
  update?: UpdateView;
  creation?: readonly TemplateResource[];
  performedChanges?: readonly string[];
  // One-way changes the person makes, not Warden.
  yoursIrreversible?: readonly string[];
  long?: boolean;
  // An ECS install's card: its price basis says nothing of EKS.
  hosting?: "ecs";
}

export function shortSha(sha: string | null): string {
  return sha === null ? "not published" : `${sha.slice(0, 4)}…${sha.slice(-2)}`;
}

export function aboutMinutes(ms: number): string {
  const minutes = ms / 60_000;
  if (minutes < 1.5) return "about a minute";
  if (minutes < 60) return `about ${Math.round(minutes)} minutes`;
  const hours = Math.round((minutes / 60) * 10) / 10;
  return `about ${hours} hours`;
}

function costText(line: CostLine, usageOnly: boolean): string[] {
  if (line.kind === "quoted" && line.incomplete) {
    return [`  ${line.what}: regional price unavailable for one or more resources`];
  }
  if (usageOnly && line.kind === "quoted" && line.usdPerMonth === 0 && line.unit.includes("billed per use"))
    return [`  ${line.what.padEnd(24)}        by use   ${line.count} × resource`];
  const head = `  ${line.what.padEnd(24)} ${usd(line.usdPerMonth).padStart(10)}   ${line.kind}`;
  if (line.kind === "quoted") return [`${head} — ${line.count} × ${line.unit}`];
  return [head, `      MEASURED: ${line.read}`, `      ${line.caveat}`];
}

function bullets(items: readonly string[], long: boolean): string[] {
  if (long || items.length <= SHORT_LIST) return items.map((text) => `  · ${text}`);
  const shown = items.slice(0, SHORT_LIST).map((text) => `  · ${text}`);
  shown.push(`  … ${items.length - SHORT_LIST} more, listed in full with --long`);
  return shown;
}

function performedCreates(creates: Act["disclosure"]["creates"]): string[] {
  return creates.map((resource, index) => {
    const context = creates[index - 1]?.sentence === resource.sentence ? "" : ` — ${resource.sentence}`;
    return `    · ${resource.logicalId} (${resource.type})${context}`;
  });
}

function failureWords(act: Act, text: string): string {
  if (act.id === ACT.bootstrap)
    return text.replaceAll("as Wardensec-Deploy inside a deploy window", "under the deploy role during the window");
  if (act.kind === "handoff" && text.startsWith("Nothing of Warden's runs here,"))
    return "Setup reads your environment to check whether this step is complete.";
  return text;
}

export function renderCard(input: CardInput): string {
  const act = input.act;
  const d = act.disclosure;
  const long = input.long === true;
  const update = input.update;
  // A local act that creates stacks of its own (A02) says so, with whose credentials; its creates name each stack.
  const performs = act.stack === undefined && act.kind === "local" && d.creates.length > 0;
  const where =
    act.stack !== undefined
      ? `in account ${act.stack.account}, ${act.stack.region}, as stack ${act.stack.name}`
      : performs
        ? `in your account and Region, ${[...new Set(d.creates.map((c) => c.sentence.replace(/^in [^,]+, /, "")))].map((as) => as.replace(/ inside a deploy window$/, "")).join(" and ")}:`
        : act.kind === "handoff"
          ? "someone else does this"
          : "this happens on your machine";
  const lines: string[] = [
    `NOW — ${act.id} of ${input.total}:  ${act.title}`.padEnd(72) + aboutMinutes(d.typicalMs),
    RULE,
  ];
  if (input.performedChanges !== undefined) {
    lines.push(...input.performedChanges, "");
  } else {
    lines.push(
      ...(update === undefined
        ? [`CREATES  ${where}`]
        : [
            `MODIFIES stack ${act.stack?.name ?? act.id}, ${where.replace(/, as stack .*$/, "")}`,
            ...updateLines(update).map((l) => `  ${l}`),
            "",
            "ADDS      to the stack",
          ]),
    );

    lines.push(
      ...(input.creation !== undefined
        ? bullets(
            resourceLines(input.creation).map((line) => line.trimStart()),
            long,
          )
        : d.creates.length === 0
          ? ["  nothing."]
          : performs && long
            ? performedCreates(d.creates)
            : bullets(
                d.creates.map((c) =>
                  performs
                    ? `${c.logicalId} (${c.type}) ${c.sentence}`
                    : `${c.sentence}${c.name === "" ? "" : ` — ${c.name}`}`,
                ),
                long,
              )),
    );
    lines.push("");
    if (input.creation !== undefined) {
      const shared = existingTargets(input.creation);
      // Every change to a resource you already have, on every card, with its type and each field it sets: never
      // shortened, whatever the CREATES list above leaves for --long.
      if (shared.length > 0) lines.push("MODIFIES existing resources", ...resourceLines(shared), "");
      const quota = quotaUse(input.creation);
      if (quota.length > 0) lines.push("USES shared account quotas", `  ${quota.join(", ")}`, "");
    }
    if (input.creation === undefined) {
      lines.push(
        d.modifies.length === 0
          ? update === undefined
            ? "MODIFIES   nothing that already exists."
            : "CHANGES    no resource already in the stack is changed."
          : update === undefined
            ? "MODIFIES"
            : "CHANGES    these resources already in the stack are changed",
        ...(d.modifies.length === 0
          ? []
          : bullets(
              d.modifies.map((m) => `${m.what}: ${m.from} → ${m.to}. ${m.sentence}`),
              long,
            )),
      );
    }
    lines.push("");
    // What stops existing.
    const removes = d.removes ?? [];
    lines.push(
      removes.length === 0 ? "REMOVES    nothing: this step takes nothing away." : "REMOVES    these stop existing",
      ...(removes.length === 0
        ? []
        : bullets(
            removes.map((r) => `${r.logicalId} (${r.type}): ${r.sentence}`),
            long,
          )),
    );
    lines.push("");
  }
  if (d.retains.length === 0) {
    lines.push(
      performs
        ? "RETAINS    nothing: deleting these stacks removes everything they made."
        : "RETAINS    nothing: deleting this stack removes everything it made.",
    );
  } else {
    lines.push(
      `RETAINS    on delete: ${d.retains.map((r) => `${r.name === "" ? r.logicalId : r.name} (${r.why})`).join(", ")}`,
      "           Deleting this stack does not delete what is listed there.",
    );
  }
  lines.push("");
  if (update !== undefined) {
    const n = updateCounts(update.rows);
    lines.push(
      "COSTS      what changes, not a first-install estimate: the stack exists and is billed as it is.",
      n.add + n.replaced === 0
        ? "  nothing is added or replaced, so this step adds nothing that bills."
        : `  ${n.add} resource${n.add === 1 ? "" : "s"} added and ${n.replaced} replaced (listed above); the bill moves only by what among them bills.`,
    );
  } else {
    const fixedCost = costPerMonth(d);
    const byUse = d.cost.some((line) => line.kind === "quoted" && line.unit.includes("billed per use"));
    const usageOnly = performs && fixedCost === 0 && byUse;
    const incomplete = d.cost.some((line) => line.kind === "quoted" && line.incomplete);
    lines.push(
      incomplete
        ? `COSTS      incomplete subtotal ~${usd(fixedCost)} / month`
        : usageOnly
          ? "COSTS      billed by use"
          : `COSTS      ~${usd(fixedCost)} / month`,
    );
    for (const line of d.cost) lines.push(...costText(line, usageOnly));
    if (d.cost.length === 0) lines.push("  This step adds no estimated monthly charges.");
    lines.push(`  ${shortInstallQuoteBasis(act.stack?.region ?? input.priceRegion)}`);
  }
  lines.push("");
  const yours = input.yoursIrreversible ?? [];
  lines.push(
    d.irreversible.length === 0 && yours.length === 0 ? "IRREVERSIBLE  nothing here is irreversible." : "IRREVERSIBLE",
    ...d.irreversible.map((text) => `  · ${text}`),
    ...(yours.length === 0
      ? []
      : [
          `  you make ${yours.length === 1 ? "this change" : "these changes"}, not Warden:`,
          ...yours.map((t) => `  · ${t}`),
        ]),
    "",
  );
  // Printed only when the catalogue carries one. The sentences are the complement of what the template declares, so
  // every line here is a thing the act cannot do rather than a thing somebody promised it would not.
  const willNot = d.willNot ?? [];
  if (willNot.length > 0) {
    lines.push("WILL NOT     whatever else happens, this step does not:", ...willNot.map((text) => `  · ${text}`), "");
  }
  const onFailure =
    d.onFailure.length === 0
      ? ["Warden will print what it found and stop. It never deletes and never rolls back."]
      : d.onFailure.map((text) => failureWords(act, text));
  lines.push(`IF IT FAILS  ${onFailure[0] ?? ""}`, ...onFailure.slice(1).map((text) => `             ${text}`), "");
  // Between what the template says and what is being submitted, because that is what these are: the estate facts that
  // turned some of the headings above into a different act than the template alone describes.
  const estateNotes = input.estateNotes ?? [];
  if (estateNotes.length > 0) lines.push(...estateNotes, "");
  const parameters = input.parameters;
  if (parameters !== undefined) {
    const names = Object.keys(parameters).sort();
    lines.push(
      names.length === 0 ? "PARAMETERS   this template takes none." : "PARAMETERS   submitted with this step",
      // Every value the approval submits, on every card: an approval covers only what was shown.
      ...names.map((name) => `  ${name.padEnd(26)} ${parameterText(parameters[name] ?? "")}`),
      "",
    );
  }
  if (act.stack?.noDryRun === true) {
    lines.push(
      "NO DRY RUN   this step has no change set, so there is nothing to read between approving it and it happening.",
      "",
    );
  }
  lines.push(
    `WILL USE     ${d.actions.map(([service, action]) => `${service}:${action}`).join(", ")}`,
    `             as ${input.actor}, ${input.sessionNote}`,
    "",
    input.actsSha256 === null
      ? `  release ${input.release} · capabilities ${shortSha(input.capabilitiesSha256)}`
      : `  release ${input.release} · capabilities ${shortSha(input.capabilitiesSha256)} · steps ${shortSha(input.actsSha256)}`,
    ...(input.actsSha256 === null
      ? ["  this release publishes no acts.json: the words above are not covered by a published manifest."]
      : []),
    ...(input.templateUrl === undefined ? [] : [`  template ${input.templateUrl}`]),
    ...(input.templateSha256 === undefined ? [] : [`  ${" ".repeat(8)} sha256 ${input.templateSha256}`]),
    ...(input.planSha256 === undefined ? [] : [`  plan ${input.planSha256}`]),
  );
  if (input.warnings?.length) lines.push("", ...input.warnings);
  const width = Math.min(RULE.length, terminalWidth(input.columns));
  const prompt = approvalPrompt(act, input.planSha256 ?? null);
  const [typed, nonTerminal] = prompt.split(NO_TERMINAL);
  lines.push(
    RULE,
    input.cannotRun !== undefined
      ? `! cannot run yet: ${input.cannotRun}`
      : input.nothingToApprove === true
        ? `Nothing is left to approve for ${act.id}, so there is no step id to type and no line to run.`
        : (typed ?? prompt),
    ...(input.cannotRun === undefined && input.nothingToApprove !== true
      ? [
          ...(input.approvalCommand !== undefined
            ? commandLines(input.approvalCommand, width, "  approve it:  ")
            : nonTerminal === undefined
              ? []
              : commandLines(nonTerminal, width, "  with no terminal:  ")),
        ]
      : []),
  );
  if (input.sessionWarning) lines.splice(2, 0, input.sessionWarning, "");
  return `${formatCardLines(lines, width).join("\n")}\n`;
}

// Policy JSON breaks only after a comma outside a string, so each row holds whole members.
function jsonRows(json: string, width: number, indent = "    "): string[] {
  const pieces: string[] = [];
  let quoted = false;
  let from = 0;
  for (let index = 0; index < json.length; index += 1) {
    const char = json[index];
    if (quoted && char === "\\") index += 1;
    else if (char === '"') quoted = !quoted;
    else if (!quoted && char === ",") {
      pieces.push(json.slice(from, index + 1));
      from = index + 1;
    }
  }
  pieces.push(json.slice(from));
  const rows: string[] = [];
  let row = indent;
  for (const piece of pieces) {
    if (row !== indent && row.length + piece.length > width) {
      rows.push(row);
      row = indent;
    }
    row += piece;
  }
  return [...rows, row];
}

function formatCardLines(lines: readonly string[], width: number): string[] {
  const out: string[] = [];
  let prose: string[] = [];
  const flush = () => {
    out.push(...wrapLines(prose, width));
    prose = [];
  };
  for (const line of lines.flatMap((text) => text.split("\n"))) {
    const statement = / (?:\{|\[)"/.exec(line);
    // Resource targets quote JSON as one field. Show the underlying JSON on its own rows without changing any member.
    const target = line.length > width ? /\b[A-Z][A-Za-z0-9]*=("(?:\[|\{)(?:[^"\\]|\\.)*")/.exec(line) : null;
    if (target?.[1] !== undefined) {
      flush();
      const value = target[1];
      const at = target.index + target[0].length - value.length;
      out.push(...wrapLine(line.slice(0, at), width), ...jsonRows(JSON.parse(value) as string, width));
      const remaining = line.slice(at + value.length).trim();
      if (remaining !== "") out.push(...wrapLine(`    ${remaining}`, width));
    } else if (line === RULE) {
      flush();
      out.push(line.slice(0, width));
    } else if (statement !== null && statement.index > 0) {
      flush();
      out.push(
        ...wrapLine(line.slice(0, statement.index).trimEnd(), width),
        ...jsonRows(line.slice(statement.index + 1), width),
      );
    } else prose.push(line);
  }
  flush();
  return out;
}

// ---- the final card (section 3) ----
//
// Setup ends on one card: the console address, the setup words, "Open the console to finish", and, behind Details, the
// two commands that get the console back when nothing inside it can.

export interface FinalCardInput {
  readonly wordsFile?: string;
  readonly alertsConfirmed?: boolean;
  /** Each alert topic's subscription readback, read at completion. */
  readonly alertRoutes?: readonly string[];
  readonly admissionReadback?: readonly string[];
  /** Explicit closing alert instruction (confirm or retry) computed from observed alert states. */
  readonly alertAction?: string;
  /** The console's address, console.<zone>. */
  readonly consoleHostname: string;
  /** Your e-mail: the owner address, and the one `door reissue` is shown with. */
  readonly ownerEmail: string;
  readonly firstFullScanDue?: number;
  readonly firstScan?: VerifyVerdict | undefined;
  readonly signInHost?: string;
  readonly pairing?: boolean;
  /** Non-default --expert choices, each carried at genesis (src/setup/answers.ts expertChoices). */
  readonly carried?: readonly { readonly key: string; readonly value: string }[];
}

const pairingLine =
  "Keep this terminal open. It shows the terms and the passkey being enrolled before they take effect.";

/**
 * Said when terminal pairing ends unsigned. The first-signature page shows the link while the pairing offer lasts, and
 * asks for the words directly once it has expired.
 */
export const PAIRING_FALLBACK = "Choose Use setup words if shown, then paste your saved setup words.";

export const RECOVERY_COMMANDS = Object.freeze(["warden refresh", "warden door reissue <e-mail>"] as const);

const CHECK_ALERT_INBOX = "Check your inbox after sending a test from Settings › Alerts.";

const code = (command: string): string => ["`", command, "`"].join("");

export { type SignInMilestone, signInReadyWords } from "../model/signin-words.js";

export const FIRST_SIGN_IN_MAIL = "Look for “Warden console: your first sign-in”, sent by Amazon Cognito.";
/** Said when the invitation goes out: the console's own pages deploy after it, in a later step. */
export const FIRST_SIGN_IN_WAIT = signInReadyWords("invitation_sent");

function firstSignInLines(input: FinalCardInput): string[] {
  return [
    FIRST_SIGN_IN_MAIL,
    signInReadyWords("console_ready"),
    `Sign in as ${input.ownerEmail} with the temporary password from that mail (valid for 7 days).`,
    "Have ready: a new 16-character password (uppercase, lowercase, number, symbol), an authenticator app, your 27 setup words and a passkey.",
    ...(input.signInHost === undefined ? [] : [`Sign-in host: ${input.signInHost}`]),
  ];
}

function firstSignatureWords({ wordsFile }: FinalCardInput): string {
  return wordsFile
    ? `Your 27 setup words are in ${wordsFile} on this machine. For your first signature, paste line 2 of that file and sign with any passkey.`
    : "When the console asks for your setup words, paste them from the private file setup saved at approval, then sign with any passkey to make your first signature.";
}

function alertRouteLines(input: FinalCardInput, margin: string, action = ""): string[] {
  const routes = input.alertRoutes ?? [];
  if (!routes.length) return action ? [action] : [];
  return [`${margin}Alert routes:${action ? " " + action : ""}`, ...routes.map((line) => `${margin}  ${line}`)];
}

/** The closing card's lines a person acts on, for the screen when the full card goes to the run log. */
export function closingScreenLines(input: FinalCardInput): string[] {
  const admission = input.admissionReadback ?? [];
  const action = input.alertAction ?? (input.alertsConfirmed ? CHECK_ALERT_INBOX : CONFIRM_ALERTS);
  return [
    `Open the console to finish: https://${input.consoleHostname}`,
    ...firstSignInLines(input),
    ...(input.pairing
      ? [pairingLine]
      : [
          firstSignatureWords(input),
          "If the words were lost or shared, run `warden uninstall` before signing, then start setup again.",
        ]),
    ...alertRouteLines(input, "", input.pairing ? "" : action),
    ...(admission.length > 1 ? [`${admission[0]} · ${admission[1]}`, ...admission.slice(2)] : admission),
    ...(input.firstScan === undefined
      ? []
      : [
          input.firstScan.verdict === "unverifiable"
            ? "First full scan status could not be read. Check Home in the console."
            : `${input.firstScan.result.summary} See Home for findings and Runs for progress.`,
        ]),
    // One command to a line, so each line fits a terminal whole and its command is not torn from its words.
    `If the console breaks, ${code(RECOVERY_COMMANDS[0])} mends it.`,
    `${code(`warden door reissue ${input.ownerEmail}`)} sends a new temporary password.`,
  ];
}

export function finalCard(input: FinalCardInput): string[] {
  const carried = input.carried ?? [];
  return [
    `  Open https://${input.consoleHostname} to finish setup.`,
    ...firstSignInLines(input).map((line) => `  ${line}`),
    ...(input.pairing
      ? [`  ${pairingLine}`]
      : [
          `  ${firstSignatureWords(input)}`,
          "  If the words were lost or shared, run warden uninstall before signing, then start setup again.",
          `  ${input.alertAction ?? (input.alertsConfirmed ? CHECK_ALERT_INBOX : CONFIRM_ALERTS)}`,
        ]),
    ...alertRouteLines(input, "  "),
    ...(input.admissionReadback ?? []).map((line) => `  ${line}`),
    ...(carried.length === 0
      ? []
      : [
          "",
          "  Carried at the first signature as your choices, under the same checks as the console's:",
          ...carried.map((c) => `    ${c.key.padEnd(30)} ${c.value}`),
        ]),
    "",
    "  Details",
    "    If the console or its endpoint ever breaks, nothing inside the console can mend it. From this machine:",
    `      ${RECOVERY_COMMANDS[0].padEnd(40)} re-applies the effective state through the install service, the console endpoint included`,
    `      ${`warden door reissue ${input.ownerEmail}`.padEnd(40)} sends a new temporary password to a person on the roster`,
    "",
    input.firstFullScanDue === undefined
      ? "  Open Now in the console for the first full scan's deadline and Runs for its progress."
      : `  The first full scan has a deadline of ${new Date(input.firstFullScanDue).toISOString().slice(0, 16).replace("T", " ")} UTC. Open Runs in the console for its progress.`,
    RULE,
  ];
}
