// The Defend verifier's inputs, enumerated. The verifier reads these and nothing else: tools/verifier-imports.test.ts
// holds the code to this list (only this file reads the environment, and only the names below), and every later read of
// the state bucket asks `inputOf` which entry admits the key first.
//
// It reads nothing from an invocation payload, not even an object key: a wake only means "look now". The Defend scope
// (accounts, clusters) comes from the signed `defend.enable` record, never from the environment.
//
// This file imports nothing, so the verifier's bundle stays closed (no package, node: builtins only).

/** Where an input comes from. */
export type InputSource = "state" | "queue" | "env" | "baked";

export interface VerifierInput {
  readonly id: string;
  readonly source: InputSource;
  /** For `state`: the key prefixes, under the install's own prefix in the state bucket, that this input admits. */
  readonly prefixes: readonly string[];
  /** Who writes it. The verifier's own records are the only ones it wrote itself. */
  readonly writer: "console" | "scanner" | "verifier" | "authority" | "aws" | "template" | "release";
}

export const VERIFIER_INPUTS = Object.freeze([
  // The console's plan requests, act requests and further signatures. No authority until judged. The console's plan
  // asks: the Contain panel's request and the case page's ask for a response plan.
  {
    id: "plan_requests",
    source: "state",
    prefixes: ["console/defend/plans/", "console/defend/case-plans/"],
    writer: "console",
  },
  { id: "act_requests", source: "state", prefixes: ["console/defend/acts/"], writer: "console" },
  { id: "signatures", source: "state", prefixes: ["console/defend/sigs/"], writer: "console" },
  // Mailed confirmations, `{body, sig}` under the act's hash (confirm.ts). No authority until judged.
  { id: "confirmations", source: "state", prefixes: ["console/defend/confirms/"], writer: "console" },
  // A response plan's keeper signature, the further signatures a plan's quorum asks, and a keeper's cancel of a plan or
  // act (console/routes/defend.ts). No authority until judged.
  { id: "signed_plans", source: "state", prefixes: ["console/defend/signed-plans/"], writer: "console" },
  { id: "plan_signatures", source: "state", prefixes: ["console/defend/plan-sigs/"], writer: "console" },
  { id: "cancels", source: "state", prefixes: ["console/defend/cancels/"], writer: "console" },
  // The authority ledger and the credential records it names, folded by the kernel.
  { id: "authority", source: "state", prefixes: ["authority/"], writer: "authority" },
  // The scanner's slow-path proposals. No authority.
  { id: "proposals", source: "state", prefixes: ["proposals/defend/"], writer: "scanner" },
  // The cases the scanner hands Defend, one write-once object per case version (src/defend/case-input.ts). No authority.
  { id: "cases", source: "state", prefixes: ["proposals/cases/"], writer: "scanner" },
  // Its own records: plans, verdicts, ledger, head, slots, probes.
  { id: "own", source: "state", prefixes: ["defend/"], writer: "verifier" },
  // Run manifests and rules checkpoints named by evidence, read by a minimal parser.
  { id: "evidence", source: "state", prefixes: ["runs/", "findings/"], writer: "scanner" },
  // The license file (check 1).
  { id: "license", source: "state", prefixes: ["license/"], writer: "authority" },
  // The hub trail queue: CloudTrail events for the fast path of standing orders.
  { id: "trail_queue", source: "queue", prefixes: [], writer: "aws" },
  // Its environment, fixed by the template (VERIFIER_ENV).
  { id: "env", source: "env", prefixes: [], writer: "template" },
  // The data files baked into its zip, hash-checked at the start of every sweep (step 1).
  { id: "baked", source: "baked", prefixes: [], writer: "release" },
] as const satisfies readonly VerifierInput[]);

export type InputId = (typeof VERIFIER_INPUTS)[number]["id"];

/**
 * The input that admits a state key (relative to the install's prefix in the state bucket), or null. The longest matching prefix wins,
 * so `console/defend/acts/...` is an act request and never a plan request. A key holding `..`, a leading slash or a
 * backslash is refused outright.
 */
export function inputOf(key: string): InputId | null {
  if (key.length === 0 || key.length > 1024 || key.startsWith("/") || key.includes("..") || key.includes("\\")) {
    return null;
  }
  let best: { id: InputId; len: number } | null = null;
  for (const input of VERIFIER_INPUTS) {
    for (const p of input.prefixes as readonly string[]) {
      if (key.startsWith(p) && key.length > p.length && (best === null || p.length > best.len)) {
        best = { id: input.id, len: p.length };
      }
    }
  }
  return best?.id ?? null;
}

// The environment, all non-secret and fixed by the template. NODE_OPTIONS is the runtime's, not read here.
// WD_INSTALL_ID is the hub's InstallId: the verifier's state prefix and session tag.
export const VERIFIER_ENV = Object.freeze([
  "WD_INSTALL_ID",
  "WD_STATE_BUCKET",
  // The authority bucket the fold reads by version (the hub stack's AuthorityBucketName output).
  "WD_AUTHORITY_BUCKET",
  "WD_HUB_ACCOUNT",
  "WD_SIGNING_HOST",
  "WD_GENESIS_SHA256",
  "WD_RELEASE",
  "WD_DEFEND_EIP",
  "WD_STS_VPCE_DNS",
  "WD_TRAIL_QUEUE",
  "WD_INTAKE_QUEUE",
  "WD_ORDER_QUEUE",
  "WD_ORDER_WIDE_QUEUE",
  "WD_PAGER_TOPIC",
  "WD_CONFIRM_MAC_ARN",
] as const);
export type VerifierEnvName = (typeof VERIFIER_ENV)[number];
export type InstallHosting =
  | { readonly hosting: "eks"; readonly hasCluster: true }
  | { readonly hosting: "ecs"; readonly hasCluster: false };

/** Installations created before the hosting setting existed run on EKS. */
export function installHosting(setting: string | undefined): InstallHosting {
  switch (setting) {
    case undefined:
    case "eks":
      return { hosting: "eks", hasCluster: true };
    case "ecs":
      return { hosting: "ecs", hasCluster: false };
    default:
      throw new RangeError("Hosting must be eks or ecs");
  }
}

export const ECS_NO_CLUSTER = "this install runs on ECS and has no cluster";

export const VERIFIER_HOSTING_ENV = "WD_HOSTING";
export type VerifierEnv = Readonly<Record<VerifierEnvName, string> & { WD_HOSTING?: "ecs" | "eks" }>;

const HOST = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const REGION_ACCOUNT = "[a-z]{2}(-[a-z]+)+-[0-9]:[0-9]{12}";

// One shape per name. A value that does not match refuses the whole environment: the verifier fails closed.
const ENV_SHAPE: Readonly<Record<VerifierEnvName, RegExp>> = Object.freeze({
  WD_INSTALL_ID: /^[a-z2-7]{8}$/,
  WD_STATE_BUCKET: /^(?!xn--)[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/,
  WD_AUTHORITY_BUCKET: /^wardensec-authority-[0-9]{12}-[a-z0-9-]{1,40}-g[0-9]{2,4}$/,
  WD_HUB_ACCOUNT: /^[0-9]{12}$/,
  WD_SIGNING_HOST: HOST,
  WD_GENESIS_SHA256: /^[0-9a-f]{64}$/,
  WD_RELEASE: /^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]{1,32})?$/,
  WD_DEFEND_EIP: /^(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}$/,
  WD_STS_VPCE_DNS: HOST,
  WD_TRAIL_QUEUE: new RegExp(`^arn:aws(-[a-z]+)*:sqs:${REGION_ACCOUNT}:wardensec-defend-[a-z0-9-]{1,40}$`),
  // The verifier intake's queue: the same shape as the trail queue's.
  WD_INTAKE_QUEUE: new RegExp(`^arn:aws(-[a-z]+)*:sqs:${REGION_ACCOUNT}:wardensec-defend-[a-z0-9-]{1,40}$`),
  // The standing orders' two lanes: the named lane, drained first, then the wide lane.
  WD_ORDER_QUEUE: new RegExp(`^arn:aws(-[a-z]+)*:sqs:${REGION_ACCOUNT}:wardensec-defend-[a-z0-9-]{1,40}$`),
  WD_ORDER_WIDE_QUEUE: new RegExp(`^arn:aws(-[a-z]+)*:sqs:${REGION_ACCOUNT}:wardensec-defend-[a-z0-9-]{1,40}$`),
  WD_PAGER_TOPIC: new RegExp(`^arn:aws(-[a-z]+)*:sns:${REGION_ACCOUNT}:wardensec-[a-z0-9-]{1,60}$`),
  // The confirm key by its ARN, never its alias: an alias can be moved to another key (item 2).
  WD_CONFIRM_MAC_ARN: new RegExp(
    `^arn:aws(-[a-z]+)*:kms:${REGION_ACCOUNT}:key/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`,
  ),
});

/** Why the environment was refused: a closed code naming the first bad variable's kind. */
export type EnvRefusal = { readonly ok: false; readonly reason: "env_missing" | "env_malformed" | "env_extra" };

/**
 * Reads the verifier's environment. Every name must be present and match its shape. A `WD_` name the template does
 * not set is refused too, so a variable added by hand cannot steer a later reader.
 */
export function readEnv(
  env: Readonly<Record<string, string | undefined>>,
): { ok: true; env: VerifierEnv } | EnvRefusal {
  const out: Partial<Record<VerifierEnvName, string>> = {};
  for (const name of VERIFIER_ENV) {
    const value = env[name];
    if (value === undefined || value === "") return { ok: false, reason: "env_missing" };
    if (!ENV_SHAPE[name].test(value)) return { ok: false, reason: "env_malformed" };
    out[name] = value;
  }
  const hosting = env[VERIFIER_HOSTING_ENV];
  if (hosting !== undefined && hosting !== "ecs" && hosting !== "eks") return { ok: false, reason: "env_malformed" };
  const known: ReadonlySet<string> = new Set([...VERIFIER_ENV, VERIFIER_HOSTING_ENV]);
  for (const name of Object.keys(env)) {
    if (name.startsWith("WD_") && !known.has(name)) return { ok: false, reason: "env_extra" };
  }
  const configured = out as Record<VerifierEnvName, string>;
  const values: VerifierEnv = hosting === undefined ? configured : { ...configured, WD_HOSTING: hosting };
  return { ok: true, env: Object.freeze(values) };
}

/** The process environment: the one place the verifier reads it. */
export function processEnv(): Readonly<Record<string, string | undefined>> {
  return process.env;
}
