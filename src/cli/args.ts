import { UsageError } from "../model/errors.js";
import { RuleId } from "../model/finding.js";
import { AccountId, ClusterName, Eid, FindingId, Gid, Region, RunId, SuppressionId, Tid } from "../model/primitives.js";
import { AUTHORITY_OPTION_NAMES, DEPLOYED_OPTION_NAMES, FOOTPRINT_COMMAND_VIEWS } from "./catalogue.js";
import { HELP_TOPICS } from "./help.js";
import { SETUP_ENTRY, wrongEntryPointMessage } from "./mode.js";
import {
  CONSOLE_PAGE_OF,
  DEFEND_OFF_GUIDANCE,
  EXPECTED_WORDS,
  LAUNCHER_ONLY_WORDS,
  LOCAL_READ_WORDS,
  POST_QUANTUM_WORDS,
  PUBLICATION_WORDS,
  SHARE_WORDS,
  usageText,
} from "./words.js";

export const USAGE = usageText(SETUP_ENTRY);

/** What `warden footprint` prints: the table, the inventory as JSON, the uninstall plan, or what is left after. */
export type FootprintView = "table" | "json" | "uninstall_plan" | "after_uninstall" | "plain";
const FOOTPRINT_FLAGS: Readonly<Record<string, FootprintView>> = FOOTPRINT_COMMAND_VIEWS;

export type Command =
  | { name: "run" }
  | { name: "console" }
  | { name: "preflight" }
  | { name: "cluster"; action: "preflight"; cluster: string; account?: string; region?: string }
  | {
      name: "verify";
      // `--ledger`, or `--expect-seal`, which holds the ledger walk against a head copied from a letter.
      ledger?: true;
      expect_seal?: { count: number; words: string[] };
      // `--defend`: the Defend undo ledger instead of the run chain.
      defend?: true;
    }
  | { name: "defend"; action: "undo"; act12: string }
  // `--json`: the record as one object, in place of the lines for a person.
  | { name: "show"; id: string; json?: true }
  | AuthorityCommand
  | LicenseCommand
  | { name: "assurance" }
  | { name: "try" }
  | { name: "post-quantum"; regions: [string, ...string[]]; out: string; json: boolean }
  | { name: "footprint"; view: FootprintView }
  // the event lane worker, the entry point of Deployment wardensec-lane.
  | { name: "lane" }
  // the customer-rule preview worker.
  | { name: "preview"; watch?: true }
  // the egress proxy, the entry point of Deployment wardensec-egress.
  | { name: "egress" }
  // `selfplay --verify [--map <file>]`, the offline re-proof of the signed technique map.
  | { name: "selfplay"; verify: true; map?: string }
  // One of `HELP_TOPICS`, or `setup`, `try` or `version`. Absent, the full usage.
  | { name: "help"; topic?: string }
  | { name: "version" };

export type CommandName = Exclude<Command["name"], "help" | "version">;

/** `warden authority <verb>`. `from` is an export file to fold instead of AWS. */
export type AuthorityCommand =
  | {
      name: "authority";
      action: "verify";
      from?: string;
      // Values the person received separately: the install's fingerprint (six words joined by hyphens, or its SHA-256)
      // and a position in the ledger.
      expect_fingerprint?: string;
      expect_head?: { seq: number; hash: string };
    }
  | { name: "authority"; action: "show"; from?: string; at_ms?: number }
  | { name: "authority"; action: "export"; out?: string }
  | { name: "authority"; action: "share"; from?: string; out: string }
  | { name: "authority"; action: "check-share"; from: string; digest: string }
  | {
      name: "authority";
      action: "sign-offline";
      body: string;
      from?: string;
      assemble?: { assertion: string; out: string };
    }
  | { name: "authority"; action: "submit"; record: string }
  | { name: "authority"; action: "publication"; step: "prepare" | "resume" | "withdraw"; file: string };

/** `warden license` and `warden license check <file> [--hub <account>]`. */
export type LicenseCommand =
  | { name: "license"; action: "show" }
  | { name: "license"; action: "check"; file: string; hub?: string };

const ShowId = [FindingId, Eid, Tid, Gid, SuppressionId, RunId, RuleId];

// A head copied from a daily letter's chain line: `412:"kindle quiet basalt lantern spark morrow"`.
const SEAL_RE = /^([1-9][0-9]{0,9}):"?([A-Za-z]+(?: +[A-Za-z]+){5})"?$/;

function expectSeal(raw: string | undefined): { count: number; words: string[] } | undefined {
  if (raw === undefined) return undefined;
  const m = SEAL_RE.exec(raw.trim());
  const count = Number(m?.[1]);
  if (m?.[2] === undefined || !Number.isSafeInteger(count)) {
    throw new UsageError('--expect-seal takes <count>:"<six words>", as a daily letter\'s chain line gives them');
  }
  return { count, words: m[2].toLowerCase().split(/ +/) };
}

function expectFingerprint(raw: string | undefined): string | undefined {
  if (raw === undefined) return undefined;
  const value = raw.toLowerCase();
  if (!/^(?:[0-9a-f]{64}|[a-z]+(?:-[a-z]+){5})$/.test(value)) throw new UsageError(EXPECTED_WORDS.fingerprintShape);
  return value;
}

function expectHead(raw: string | undefined): { seq: number; hash: string } | undefined {
  if (raw === undefined) return undefined;
  const m = /^(0|[1-9][0-9]{0,11}):([0-9a-f]{64})$/.exec(raw.toLowerCase());
  if (m?.[2] === undefined) throw new UsageError(EXPECTED_WORDS.headShape);
  return { seq: Number(m[1]), hash: m[2] };
}

// A value a verdict is compared with (`verify --share` takes a digest): a later one never replaces it.
const GIVEN_ONCE: ReadonlySet<string> = new Set(["expect-fingerprint", "expect-head", "expect-seal", "share"]);

interface Parsed {
  positional: string[];
  flags: Map<string, string | true>;
}

// What the platform starts. Their help is the full usage, and a mistyped word is never taken for one of them.
const WORKERS: readonly string[] = ["run", "console", "lane", "preview", "egress"] satisfies CommandName[];

const isHelpFlag = (arg: string): boolean => arg === "--help" || arg === "-h";

/** Edits between two words, two swapped neighbours being one edit: the count the launcher makes. */
function editDistance(a: string, b: string): number {
  const rows: number[][] = [Array.from({ length: b.length + 1 }, (_, j) => j)];
  const at = (i: number, j: number): number => rows[i]?.[j] ?? 0;
  for (let i = 1; i <= a.length; i++) {
    const row = [i];
    rows.push(row);
    for (let j = 1; j <= b.length; j++) {
      const change = at(i - 1, j - 1) + (a[i - 1] === b[j - 1] ? 0 : 1);
      const swapped = i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1];
      row.push(Math.min(at(i - 1, j) + 1, at(i, j - 1) + 1, change, swapped ? at(i - 2, j - 2) + 1 : change));
    }
  }
  return at(a.length, b.length);
}

/** The refusal for a word that is no command here: where it lives, or the closest command there is. */
export function unknownCommand(word: string): UsageError {
  if (Object.hasOwn(CONSOLE_PAGE_OF, word))
    return new UsageError(CONSOLE_PAGE_OF[word as keyof typeof CONSOLE_PAGE_OF]);
  if (Object.hasOwn(LAUNCHER_ONLY_WORDS, word))
    return new UsageError(LAUNCHER_ONLY_WORDS[word as keyof typeof LAUNCHER_ONLY_WORDS]);
  // Only a plain word is said back to a terminal.
  if (!/^[A-Za-z][A-Za-z -]{0,39}$/.test(word)) return new UsageError("Unknown command.");
  let best = word.length < 4 ? 2 : 3;
  let near: string | undefined;
  for (const name of [
    ...HELP_TOPICS,
    "try",
    "setup",
    "help",
    "version",
    ...Object.keys(LAUNCHER_ONLY_WORDS),
    ...Object.keys(CONSOLE_PAGE_OF),
  ]) {
    const distance = editDistance(word, name);
    // A word is never offered as the correction of itself.
    if (distance > 0 && distance < best) {
      best = distance;
      near = name;
    }
  }
  return new UsageError(`Unknown command "${word}".${near === undefined ? "" : ` Did you mean "${near}"?`}`);
}

function parseHelp(topic: string | undefined): Command {
  if (topic === undefined || topic === "--all" || topic === "help" || isHelpFlag(topic)) return { name: "help" };
  if (["setup", "try", "version"].includes(topic) || HELP_TOPICS.includes(topic)) return { name: "help", topic };
  if (WORKERS.includes(topic)) throw new UsageError(`The ${topic} command is in the full help only.`);
  throw unknownCommand(topic);
}

function unknownOption(key: string, allowed: readonly string[]): UsageError {
  const takes = allowed.length === 0 ? "no options" : allowed.map((name) => `--${name}`).join(", ");
  const said = /^[a-z][a-z-]{0,30}$/.test(key) ? ` --${key}` : "";
  return new UsageError(`Unknown option${said}. This command takes ${takes}.`);
}

function takeFlags(rest: readonly string[], allowed: readonly string[], named = allowed): Parsed {
  const positional: string[] = [];
  const flags = new Map<string, string | true>();
  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i] ?? "";
    if (!arg.startsWith("--")) {
      positional.push(arg);
      continue;
    }
    const eq = arg.indexOf("=");
    const key = eq === -1 ? arg.slice(2) : arg.slice(2, eq);
    if (!allowed.includes(key)) throw unknownOption(key, named);
    if (GIVEN_ONCE.has(key) && flags.has(key)) throw new UsageError(EXPECTED_WORDS.repeated(key));
    if (eq !== -1) {
      flags.set(key, arg.slice(eq + 1));
    } else if (i + 1 < rest.length && !(rest[i + 1] ?? "").startsWith("--")) {
      flags.set(key, rest[i + 1] ?? "");
      i++;
    } else {
      flags.set(key, true);
    }
  }
  return { positional, flags };
}

function stringFlag(flags: Map<string, string | true>, key: string): string | undefined {
  const v = flags.get(key);
  if (v === true) throw new UsageError(`--${key} needs a value`);
  return v;
}

// A UTC instant in whole seconds, the way the ledger writes them.
const INSTANT_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$/;

function instant(raw: string | undefined): number | undefined {
  if (raw === undefined) return undefined;
  const m = INSTANT_RE.exec(raw);
  const ms = m === null ? Number.NaN : Date.parse(raw);
  if (m === null || !Number.isSafeInteger(ms) || ms < 0 || new Date(ms).toISOString() !== `${raw.slice(0, 19)}.000Z`) {
    throw new UsageError("--at takes a UTC instant: YYYY-MM-DDTHH:MM:SSZ");
  }
  return ms;
}

function pathFlag(flags: Map<string, string | true>, key: string): string | undefined {
  const v = stringFlag(flags, key);
  if (v === "") throw new UsageError(`--${key} needs a file`);
  return v;
}

function parseAuthority(rest: readonly string[]): AuthorityCommand {
  const verb = rest.find((arg) => Object.hasOwn(AUTHORITY_OPTION_NAMES, arg));
  // A refusal names what the help names: this verb's options, or every verb's.
  const named = Object.entries(AUTHORITY_OPTION_NAMES).flatMap(([name, options]) =>
    verb === undefined || name === verb ? options : [],
  );
  const { positional, flags } = takeFlags(rest, DEPLOYED_OPTION_NAMES.authority, [...new Set(named)]);
  const [action, ...args] = positional;
  const allow = (verb: keyof typeof AUTHORITY_OPTION_NAMES): void => {
    const allowed: readonly string[] = AUTHORITY_OPTION_NAMES[verb];
    for (const k of flags.keys()) if (!allowed.includes(k)) throw new UsageError(`authority ${verb} takes no --${k}`);
  };
  const publication = pathFlag(flags, "publication");
  const withdrawal = pathFlag(flags, "withdrawal");
  if (publication !== undefined || withdrawal !== undefined) {
    if (
      flags.size !== 1 ||
      args.length !== 0 ||
      (action !== "sign-offline" && action !== "submit") ||
      (withdrawal !== undefined && action !== "submit")
    )
      throw new UsageError(PUBLICATION_WORDS.usage);
    return {
      name: "authority",
      action: "publication",
      step: action === "sign-offline" ? "prepare" : withdrawal !== undefined ? "withdraw" : "resume",
      file: publication ?? (withdrawal as string),
    };
  }
  const from = pathFlag(flags, "from");
  const share = stringFlag(flags, "share");
  if (share !== undefined) {
    if (share && args.length === 0 && flags.size === (from ? 2 : 1)) {
      if (action === "export") return { name: "authority", action: "share", ...(from ? { from } : {}), out: share };
      if (action === "verify" && from) return { name: "authority", action: "check-share", from, digest: share };
    }
    throw new UsageError(SHARE_WORDS.usage);
  }
  switch (action) {
    case "verify": {
      allow(action);
      if (args.length > 0) throw new UsageError("authority verify takes no positional arguments");
      const fingerprint = expectFingerprint(stringFlag(flags, "expect-fingerprint"));
      const head = expectHead(stringFlag(flags, "expect-head"));
      return {
        name: "authority",
        action,
        ...(from === undefined ? {} : { from }),
        ...(fingerprint === undefined ? {} : { expect_fingerprint: fingerprint }),
        ...(head === undefined ? {} : { expect_head: head }),
      };
    }
    case "show": {
      allow(action);
      if (args.length > 0) throw new UsageError("authority show takes no positional arguments");
      const at = instant(stringFlag(flags, "at"));
      return {
        name: "authority",
        action,
        ...(from === undefined ? {} : { from }),
        ...(at === undefined ? {} : { at_ms: at }),
      };
    }
    case "export": {
      allow(action);
      if (from !== undefined) throw new UsageError(SHARE_WORDS.usage);
      if (args.length > 0) throw new UsageError("authority export takes no positional arguments");
      const out = pathFlag(flags, "out");
      return out === undefined ? { name: "authority", action } : { name: "authority", action, out };
    }
    case "sign-offline": {
      allow(action);
      const body = args[0];
      if (body === undefined || body === "" || args.length !== 1) {
        throw new UsageError("authority sign-offline needs exactly one body file");
      }
      const assertion = pathFlag(flags, "assertion");
      const out = pathFlag(flags, "out");
      if ((assertion === undefined) !== (out === undefined)) {
        throw new UsageError("--assertion and --out go together: the key's answer in, the signed record out");
      }
      return {
        name: "authority",
        action,
        body,
        ...(from === undefined ? {} : { from }),
        ...(assertion === undefined || out === undefined ? {} : { assemble: { assertion, out } }),
      };
    }
    case "submit": {
      allow(action);
      const record = args[0];
      if (record === undefined || record === "" || args.length !== 1) {
        throw new UsageError("authority submit needs exactly one record file");
      }
      return { name: "authority", action, record };
    }
    default:
      throw new UsageError("authority takes one verb: verify, show, export, sign-offline or submit");
  }
}

function parseLicense(rest: readonly string[]): LicenseCommand {
  const { positional, flags } = takeFlags(rest, DEPLOYED_OPTION_NAMES.license);
  const [action, ...args] = positional;
  if (action === undefined) {
    if (flags.size > 0) throw new UsageError("license takes no options; license check takes --hub");
    return { name: "license", action: "show" };
  }
  if (action !== "check") throw new UsageError("license takes one verb: check");
  const file = args[0];
  if (file === undefined || file === "" || args.length !== 1) {
    throw new UsageError("license check needs exactly one license file");
  }
  const hub = stringFlag(flags, "hub");
  if (hub !== undefined && !/^\d{12}$/.test(hub)) throw new UsageError("--hub must be a 12-digit account id");
  return hub === undefined ? { name: "license", action, file } : { name: "license", action, file, hub };
}

export function parseArgv(argv: readonly string[]): Command {
  const [head, ...rest] = argv;
  if (head !== undefined && rest.some(isHelpFlag)) {
    if (HELP_TOPICS.includes(head)) return { name: "help", topic: head };
    if (WORKERS.includes(head)) return { name: "help" };
  }
  switch (head) {
    case undefined:
    case "run": {
      const { positional } = takeFlags(rest, []);
      if (positional.length > 0) throw new UsageError("run takes no arguments");
      return { name: "run" };
    }
    case "console": {
      const { positional } = takeFlags(rest, []);
      if (positional.length > 0) throw new UsageError("console takes no arguments");
      return { name: "console" };
    }
    case "preflight": {
      // the placeholder values file and the overlay it rendered are retired with the kustomize tree.
      const { positional } = takeFlags(rest, []);
      if (positional.length > 0) throw new UsageError("preflight takes no positional arguments");
      return { name: "preflight" };
    }
    case "cluster": {
      const { positional, flags } = takeFlags(rest, DEPLOYED_OPTION_NAMES.cluster);
      const [action, name, ...extra] = positional;
      if (action !== "preflight") throw new UsageError("cluster takes one verb: preflight");
      if (name === undefined || extra.length > 0) {
        throw new UsageError("cluster preflight needs exactly one cluster name");
      }
      if (!ClusterName.safeParse(name).success) {
        throw new UsageError(`cluster preflight: ${name} is not an EKS cluster name`);
      }
      const account = stringFlag(flags, "account");
      if (account !== undefined && !AccountId.safeParse(account).success) {
        throw new UsageError("--account must be a 12-digit account id");
      }
      const region = stringFlag(flags, "region");
      if (region !== undefined && !Region.safeParse(region).success) {
        throw new UsageError("--region must be an AWS region");
      }
      const command: Command = { name: "cluster", action: "preflight", cluster: name };
      if (account !== undefined) command.account = account;
      if (region !== undefined) command.region = region;
      return command;
    }
    case "verify": {
      const { positional, flags } = takeFlags(rest, DEPLOYED_OPTION_NAMES.verify);
      if (positional.length > 0) throw new UsageError("verify takes no positional arguments");
      // `--chain`: the run chain by name, the form the launcher routes here (a bare `warden verify` there checks the
      // stored releases).
      const chain = flags.get("chain");
      if (chain !== undefined) {
        if (chain !== true) throw new UsageError("--chain takes no value");
        if (flags.size > 1) throw new UsageError("verify --chain takes no other flag");
        return { name: "verify" };
      }
      const defend = flags.get("defend");
      if (defend !== undefined) {
        if (defend !== true) throw new UsageError("--defend takes no value");
        if (flags.size > 1) throw new UsageError("verify --defend takes no other flag");
        return { name: "verify", defend: true };
      }
      const ledger = flags.get("ledger");
      if (ledger !== undefined && ledger !== true) throw new UsageError("--ledger takes no value");
      const seal = expectSeal(stringFlag(flags, "expect-seal"));
      if (ledger === undefined && seal === undefined) return { name: "verify" };
      return seal === undefined
        ? { name: "verify", ledger: true }
        : { name: "verify", ledger: true, expect_seal: seal };
    }
    case "show": {
      // `--json` takes no value, so the word after it is the id.
      const json = rest.includes("--json");
      const { positional, flags } = takeFlags(
        rest.filter((arg) => arg !== "--json"),
        DEPLOYED_OPTION_NAMES.show,
      );
      if (flags.size > 0) throw new UsageError("--json takes no value");
      const id = positional[0];
      if (id === undefined || positional.length !== 1) throw new UsageError("show needs exactly one id");
      if (!ShowId.some((s) => s.safeParse(id).success)) throw new UsageError(`show: ${id} is not a known id shape`);
      return json ? { name: "show", id, json } : { name: "show", id };
    }
    case "authority":
      return parseAuthority(rest);
    case "license":
      return parseLicense(rest);
    case "defend": {
      const { positional, flags } = takeFlags(rest, DEPLOYED_OPTION_NAMES.defend);
      const [action, ...ids] = positional;
      if (action === "off") throw new UsageError(DEFEND_OFF_GUIDANCE);
      if (action !== "undo") throw new UsageError("defend takes one verb: undo");
      // `--print <act12>` reads the id as the flag's value; `<act12> --print` leaves it positional.
      const print = flags.get("print");
      if (print === undefined) throw new UsageError("defend undo only prints: defend undo --print <act12>");
      if (typeof print === "string") ids.unshift(print);
      const [act12, ...extra] = ids;
      if (act12 === undefined || extra.length > 0 || !/^[0-9a-f]{12}$/.test(act12)) {
        throw new UsageError("defend undo --print needs one step id, 12 lower-case hex characters");
      }
      return { name: "defend", action: "undo", act12 };
    }
    case "try":
      if (rest.length) throw new UsageError(LOCAL_READ_WORDS.launcher);
      return { name: "try" };
    case "post-quantum": {
      const { positional, flags } = takeFlags(rest, DEPLOYED_OPTION_NAMES["post-quantum"]);
      const [first, ...others] = (stringFlag(flags, "regions") ?? "").split(",");
      const out = stringFlag(flags, "out");
      if (
        !first ||
        ![first, ...others].every((region) => Region.safeParse(region).success) ||
        !out?.trim() ||
        out === "." ||
        out === ".." ||
        out.includes("/") ||
        out.includes("\\") ||
        out.includes("\0") ||
        Buffer.byteLength(out) > 255 ||
        positional.length > 0 ||
        (flags.has("json") && flags.get("json") !== true)
      ) {
        throw new UsageError(POST_QUANTUM_WORDS.usage);
      }
      return { name: "post-quantum", regions: [first, ...others], out, json: flags.has("json") };
    }
    case "assurance":
      if (rest.length > 0) throw new UsageError("assurance takes no arguments");
      return { name: "assurance" };
    case "lane":
      if (rest.length > 0) throw new UsageError("lane takes no arguments");
      return { name: "lane" };
    case "preview":
      if (rest.length === 1 && rest[0] === "--watch") return { name: "preview", watch: true };
      if (rest.length > 0) throw new UsageError("preview accepts only --watch");
      return { name: "preview" };
    case "egress":
      if (rest.length > 0) throw new UsageError("egress takes no arguments");
      return { name: "egress" };
    case "footprint": {
      if (rest.length > 1)
        throw new UsageError("footprint takes at most one of --json, --uninstall-plan, --after-uninstall, --plain");
      const flag = rest[0];
      if (flag === undefined) return { name: "footprint", view: "table" };
      if (!Object.hasOwn(FOOTPRINT_FLAGS, flag))
        throw new UsageError("footprint takes --json, --uninstall-plan, --after-uninstall or --plain");
      return { name: "footprint", view: FOOTPRINT_FLAGS[flag] as FootprintView };
    }
    case "selfplay": {
      const { positional, flags } = takeFlags(rest, DEPLOYED_OPTION_NAMES.selfplay);
      if (positional.length > 0) throw new UsageError("selfplay takes no positional arguments");
      if (flags.get("verify") !== true)
        throw new UsageError("selfplay only verifies: selfplay --verify [--map <file>]");
      const map = stringFlag(flags, "map");
      if (map === "") throw new UsageError("--map needs a file");
      return { name: "selfplay", verify: true, ...(map === undefined ? {} : { map }) };
    }
    case "help":
      return parseHelp(rest[0]);
    case "--help":
    case "-h":
      return { name: "help" };
    case "--version":
    case "version":
      if (rest.length > 0) throw new UsageError("version takes no arguments");
      return { name: "version" };
    // No `case "setup"` — the word reaches the default branch like any other unknown command and leaves with
    // ExitCode.USAGE (setup).
    default:
      if (head === "setup") throw new UsageError(`unknown command setup\n\n${wrongEntryPointMessage()}`);
      throw unknownCommand(head);
  }
}
