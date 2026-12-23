import {
  PROOF_LEVELS,
  PROOF_WITHDRAW_REASONS,
  type ProofLevel,
  type ProofWithdrawReason,
} from "../authority/kernel/kinds/proof.js";
import { UsageError } from "../model/errors.js";
import { PROOF_WORDS } from "./proof-words.js";

// The `proof` command's argument parser, apart from the verbs (proof.ts) so the setup entry's closure, which reads
// argv through args.ts, does not pull in the estate, the ledger fold or the runner client.

export const PROOF_VERBS = [
  "preflight",
  "plan",
  "up",
  "status",
  "stop",
  "score",
  "seal",
  "export",
  "publish",
  "withdraw",
  "verify",
  "reprove",
  "renew",
  "down",
] as const;
export type ProofVerb = (typeof PROOF_VERBS)[number];

/** `warden proof <verb>`: `file` is the verb's one input, `run` a run id, `out` a new file it writes. */
export interface ProofCommand {
  readonly name: "proof";
  readonly verb: ProofVerb;
  readonly file?: string;
  readonly next?: string;
  readonly run?: string;
  readonly out?: string;
  readonly from?: string;
  readonly at_ms?: number;
  readonly dry_run?: true;
  /** `verify --evidence <dir>`: the sealed evidence pack, checked against AWS's own signed logs. */
  readonly evidence?: string;
  /** `publish --level`: the disclosure level the applied proof.publish names. */
  readonly level?: ProofLevel;
  /** `publish --licence <file>`: the install's licence file, which the Proof log checks. */
  readonly licence?: string;
  /** `withdraw --reason`: the closed reason the applied proof.withdraw gives. */
  readonly reason?: ProofWithdrawReason;
  /** `score --plan`: the plan file the run was ordered from, which a new seal reads its footholds and size from. */
  readonly plan?: string;
}

const INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const RUN_ID = /^[a-z0-9]{6,12}$/;

/** What each proof verb takes: its positional arguments and its flags. The usage text lists each flag (words.ts). */
export const PROOF_VERB_SHAPES: Readonly<
  Record<ProofVerb, { args: readonly ("file" | "run" | "next")[]; flags: readonly string[] }>
> = {
  preflight: { args: ["file"], flags: [] },
  plan: { args: ["file"], flags: ["out"] },
  up: { args: ["file"], flags: ["dry-run", "from"] },
  status: { args: ["run"], flags: ["from"] },
  stop: { args: ["run"], flags: [] },
  score: { args: ["run"], flags: ["from", "out", "plan"] },
  seal: { args: ["run", "file"], flags: ["from"] },
  export: { args: ["file"], flags: ["out"] },
  publish: { args: ["run", "file"], flags: ["level", "licence", "from"] },
  withdraw: { args: ["run"], flags: ["reason", "from"] },
  verify: { args: ["file"], flags: ["at", "evidence"] },
  reprove: { args: ["file", "next"], flags: ["out"] },
  renew: { args: ["file", "next"], flags: ["out"] },
  down: { args: ["run"], flags: ["from"] },
};

/** `proof <verb> ...`, after the word `proof`. */
export function parseProof(rest: readonly string[]): ProofCommand {
  const [verb, ...args] = rest;
  if (verb === undefined || !(PROOF_VERBS as readonly string[]).includes(verb))
    throw new UsageError(`proof takes one verb: ${PROOF_VERBS.join(", ")}`);
  const positional: string[] = [];
  const flags = new Map<string, string | true>();
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i] as string;
    if (!a.startsWith("--")) {
      positional.push(a);
      continue;
    }
    const key = a.slice(2);
    if (key === "dry-run") flags.set(key, true);
    else if (["out", "from", "at", "evidence", "level", "licence", "reason", "plan"].includes(key)) {
      const v = args[i + 1];
      if (v === undefined || v === "" || v.startsWith("--")) throw new UsageError(`--${key} needs a value`);
      flags.set(key, v);
      i += 1;
    } else throw new UsageError(`unknown option --${key}`);
  }
  const want = PROOF_VERB_SHAPES[verb as ProofVerb];
  for (const k of flags.keys()) if (!want.flags.includes(k)) throw new UsageError(`proof ${verb} takes no --${k}`);
  if (positional.length !== want.args.length)
    throw new UsageError(`proof ${verb} needs ${want.args.map((x) => `<${x}>`).join(" ")}`);
  const cmd: { -readonly [K in keyof ProofCommand]: ProofCommand[K] } = { name: "proof", verb: verb as ProofVerb };
  want.args.forEach((k, i) => {
    const v = positional[i] as string;
    if (k === "run" && !RUN_ID.test(v)) throw new UsageError(PROOF_WORDS.notRunId(v));
    cmd[k] = v;
  });
  if (["plan", "score", "export", "reprove", "renew"].includes(verb) && !flags.has("out"))
    throw new UsageError(`proof ${verb} writes a new file: --out <file>`);
  const level = flags.get("level");
  if (verb === "publish") {
    if (typeof level !== "string" || !(PROOF_LEVELS as readonly string[]).includes(level))
      throw new UsageError(PROOF_WORDS.publishLevel);
    if (!flags.has("licence")) throw new UsageError(PROOF_WORDS.publishLicence);
    cmd.level = level as ProofLevel;
  }
  const licence = flags.get("licence");
  if (typeof licence === "string") cmd.licence = licence;
  const plan = flags.get("plan");
  if (typeof plan === "string") cmd.plan = plan;
  const reason = flags.get("reason");
  if (verb === "withdraw") {
    if (typeof reason !== "string" || !(PROOF_WITHDRAW_REASONS as readonly string[]).includes(reason))
      throw new UsageError(PROOF_WORDS.withdrawReason);
    cmd.reason = reason as ProofWithdrawReason;
  }
  const out = flags.get("out");
  const from = flags.get("from");
  const at = flags.get("at");
  const evidence = flags.get("evidence");
  if (typeof evidence === "string") cmd.evidence = evidence;
  if (typeof out === "string") cmd.out = out;
  if (typeof from === "string") cmd.from = from;
  if (typeof at === "string") {
    const ms = Date.parse(at);
    if (!INSTANT.test(at) || Number.isNaN(ms)) throw new UsageError(PROOF_WORDS.atInstant);
    cmd.at_ms = ms;
  }
  if (flags.get("dry-run") === true) cmd.dry_run = true;
  return cmd;
}
