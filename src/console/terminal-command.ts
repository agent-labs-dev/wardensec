import { ROOT_TRUST_HINT, releaseCommand, shortCommand } from "../release/command.js";
import { escHtml } from "../render/html-escape.js";

export type TerminalCommand = readonly [verb: string, subverb?: string, ...args: string[]];

const SETUP_SESSION = "Runs on the setup machine with the installation's AWS identity and Region.";
export const OPERATOR_SESSION = "Runs on the setup machine with an AWS administrator session.";
export function administratorTerminalSession(region?: string): string {
  return `Runs on the setup machine with an AWS administrator session in ${region ?? "the installation’s Region"}.`;
}

export function terminalCommand([verb, subverb, ...args]: TerminalCommand, session = SETUP_SESSION): string {
  return commandBlock(shortCommand(verb, subverb, args), session);
}

// The shell checks each required input before invoking the command. Values
// stay in one argument except for CLI list options. Those accept whitespace-
// separated identifiers, which cannot contain whitespace or glob characters.
function commandInputs(command: string): string {
  const guards = new Set<string>();
  const fields = new Map<string, string>();
  // The sign-in name and its verified email are the same address. The
  // required username expansion checks the input before the command runs.
  const expanded = command
    .replace(/(--username <email>[\s\S]*?--user-attributes Name=email,Value=)<email>/g, '$1"$WARDEN_EMAIL"')
    .replaceAll("'<region>\\,<region>'", "<region 1>'\\,'<region 2>")
    .replace(/"<([^<>\n]+)>"/g, "<$1>")
    .replace(/<([^<>\n]+)>/g, (_, field: string, offset: number, source: string) => {
      const match = /(--[\w-]+)(?:=|\s+)([\w.,=-]*)$/.exec(source.slice(0, offset));
      const flag = match?.[1] ?? "";
      const name = (value: string) => value.replace(/[^a-zA-Z0-9_]/g, "_").toUpperCase();
      let key = "WARDEN_" + name(field);
      if (fields.has(key) && fields.get(key) !== flag) key += "_" + name(flag.slice(2));
      fields.set(key, flag);
      const required = '"${' + key + ":?Set " + key + '}"';
      const filter = flag === "--filters" && match?.[2]?.endsWith("Values=");
      if (!filter && !/-(?:ids|arns|names|list)$/.test(flag)) return required;
      guards.add(required);
      // Unquoted command substitution splits on both bash and zsh. Check the
      // input outside the substitution so an unset value stops the whole call.
      return "$(printf '%s' " + required + (filter ? " | tr -s '[:space:]' ','" : "") + ")";
    });
  return guards.size ? "(: " + [...guards].join(" ") + " && set -o noglob && " + expanded + ")" : expanded;
}

// These words sit in a caption that is itself searched for commands, so none of them spells a whole one.
// Where a person finds each input a command asks for. An input with no entry is named alone.
const INPUT_SOURCES: Readonly<Record<string, string>> = Object.freeze({
  "root-sha256": "the root SHA-256 that your CLI prints for version --trust",
  release: "the release tag to run, such as v0.1.0",
  account: "the 12-digit AWS account id",
  region: "the AWS Region, such as us-east-1",
  email: "the person's sign-in email",
});

/** The inputs a command still needs, each with where to find it, so the guard in the command is never a riddle. */
function inputHelp(command: string): string {
  const fields = [...new Set([...command.matchAll(/<([^<>\n]+)>/g)].map((m) => m[1] as string))].filter((f) =>
    Object.hasOwn(INPUT_SOURCES, f),
  );
  if (fields.length === 0) return "";
  const name = (f: string): string => `WARDEN_${f.replace(/[^a-zA-Z0-9_]/g, "_").toUpperCase()}`;
  return ` First set ${fields.map((f) => `${name(f)} (${INPUT_SOURCES[f]})`).join(" and ")}.`;
}

function commandInfo(command: string, session: string, caution: string) {
  const offline = /^warden (?:version --trust|license check|(?:--root-sha256=\S+ )?verify --to)\b/.test(command);
  const base = offline
    ? "Runs on your machine with local files. No AWS permissions needed." +
      (command.includes("<") ? " Set the required inputs for this installation before running." : "")
    : session.startsWith("Runs on")
      ? session
      : `Runs on the setup machine. ${session}`;
  const where = base + inputHelp(command);
  const warning = /^warden edge stop(?:\s|$)/.test(command)
    ? "Danger. Closes the console."
    : /^warden uninstall(?:\s|$)/.test(command)
      ? "Danger. Removes this installation."
      : /^warden edge remove(?:\s|$)/.test(command)
        ? "Danger. Removes the console endpoint."
        : /^warden door reissue .*--reset-used\b/.test(command)
          ? "Danger. Resets sign-in credentials."
          : caution;
  return { where, warning, local: where.startsWith("Runs on your machine") };
}

/** The copy handler reads the preceding code element. Keep the caption and warnings outside it. */
export function commandSnippet(command: string, session = SETUP_SESSION, caution = "", inFold = false): string {
  const { where, warning, local } = commandInfo(command, session, caution);
  const scope = local ? "" : "<!--warden:command-caption-->";
  const danger = warning ? `<strong>${escHtml(warning)}</strong> ` : "";
  const caption = `<span class="terminal-command">${danger}<span class="muted">${escHtml(where)}${scope}</span></span>`;
  const control = `<pre class="panel-head"><code class="mono">${escHtml(commandInputs(command))}</code> <button type="button" data-copy>Copy</button></pre>`;
  // A command already in a disclosure never adds another level.
  const body = inFold ? `${caption}\n${control}` : `<details open><summary>${caption}</summary>\n${control}</details>`;
  return `<div class="command-snippet">${body}</div>`;
}

export function commandBlock(command: string, session = SETUP_SESSION, caution = ""): string {
  const { where, warning, local } = commandInfo(command, session, caution);
  const scope = local ? "" : "<!--warden:command-scope-->";
  return `<span class="terminal-command">${warning ? `<strong>${escHtml(warning)}</strong> ` : ""}<span class="muted">${escHtml(where)}${scope}</span> <code class="mono">${escHtml(commandInputs(command))}</code> <button type="button" data-copy>Copy</button></span>`;
}

/** The instruction stays readable when the copy control is on a separate line. */
export function commandStep(words: string, command: string, session: string, inFold = false): string {
  if (!words.includes(command)) return escHtml(words);
  const description = words.replaceAll(`\`${command}\``, command).replaceAll(command, "the command below");
  return `${escHtml(description)}${commandSnippet(command, session, "", inFold)}`;
}

/** Only fixed console instructions use this formatter. No command is inferred from an estate name. */
export function commandWords(words: string, command: string, session = SETUP_SESSION): string {
  const parts = words.split(command);
  return parts.map(escHtml).join(commandBlock(command, session));
}

export interface TerminalGroup {
  readonly description: string;
  readonly actions: readonly { command: TerminalCommand; label: string }[];
  readonly session: string;
}

export function terminalGroup({ description, actions, session }: TerminalGroup): string {
  const controls = actions
    .map(
      ({ label, command }) =>
        `<span class="terminal-step"><strong>${escHtml(label)}</strong> ${terminalCommand(command, session)}</span>`,
    )
    .join("<br>");
  return `<span role="group" aria-label="${escHtml(description)}">${controls}</span>`;
}

/** A release instruction is fixed by the catalogue. Keep terminal punctuation out of the copied text. */
export function releaseInstructions(text: string, organizationScoped = false): string {
  const org = releaseCommand("org", undefined, ["--admin-door"], "<release>");
  const verify = shortCommand("version", undefined, ["--trust"]);
  const plain = text.replaceAll("`", "");
  const upgrade = releaseCommand("upgrade");
  if (!organizationScoped) {
    const hint = ROOT_TRUST_HINT.replaceAll("`", "");
    const retry = `Run ${upgrade} again. ${hint}`;
    const check = `Run ${upgrade} to verify the current deployment. ${hint}`;
    const suffix = plain.endsWith(retry) ? retry : plain.endsWith(check) ? check : null;
    if (suffix) {
      const status = plain.slice(0, -suffix.length).trimEnd();
      const task = suffix === retry ? "Retry the upgrade." : "Verify the current deployment.";
      return `${escHtml(status)}<p>Read the root SHA-256 on your machine.</p>${commandSnippet(verify)}<p>${task}</p>${commandSnippet(upgrade, OPERATOR_SESSION)}`;
    }
  }
  let html = escHtml(plain);
  for (const command of organizationScoped ? [org, verify] : [org, upgrade, verify]) {
    const escaped = escHtml(command);
    const session =
      command === org ? "Runs on the setup machine as the management account administrator." : OPERATOR_SESSION;
    html = html.replaceAll(escaped, () => commandBlock(command, session));
  }
  return html;
}

/** Input is escaped, either as a sentence or as plain text. Only replace the fixed setup instruction. */
export function defendSetupHtml(html: string): string {
  const instruction = ": run warden defend on in your terminal;";
  if (!html.includes(instruction)) return html;
  return `${html.replace(instruction, ".")}<span class="copyrow">${terminalCommand(["defend", "on"], OPERATOR_SESSION)}</span>`;
}
