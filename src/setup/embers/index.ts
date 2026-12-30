import { randomInt } from "node:crypto";
import { z } from "zod";
import { secretsManagerPath } from "../../embers/registry.js";
import { PRICES } from "../../footprint/list-prices.js";
import { AwsCallError, type AwsCaller } from "../../install/aws-call.js";
import {
  type Bait,
  CREATABLE_KINDS,
  type CreatableKind,
  type CreateEmbersResult,
  createEmbers,
  type EmberPlan,
  type PlanRefusal,
  planEmbers,
  resetRegistryCommand,
  restoreRegistryCommand,
  type TypeCount,
} from "../../install/embers.js";
import { EMBER_TYPE_LABELS } from "../../model/config.js";
import { INSTALL_ID_PATTERN } from "../../model/install-id.js";
import { acceptSetupRefusals, raiseSetupRefusal } from "../refusal.js";
import { ADMIN_EMBERS_POLICY_PATH, type embersAws, NEVER_NEEDED } from "./door.js";

// The embers command tree.

export const EMBERS_COMMAND = "warden embers create";

export type EmbersCode =
  | "EMBERS_NO_HUB"
  | "EMBERS_BAD_INPUT"
  | "EMBERS_SESSION_UNREAD"
  | "EMBERS_NOT_CONFIRMED"
  | "EMBERS_ALREADY_RECORDED"
  | "EMBERS_SECRET_UNREADABLE"
  | "EMBERS_TOO_FEW_SAMPLES"
  | "EMBERS_SAMPLING_FAILED"
  | "EMBERS_CREATE_FAILED"
  | "EMBERS_PARTIAL"
  | "EMBERS_SECRET_WRITE_FAILED";

acceptSetupRefusals(
  [
    "EMBERS_ALREADY_RECORDED",
    "EMBERS_SECRET_UNREADABLE",
    "EMBERS_TOO_FEW_SAMPLES",
    "EMBERS_SAMPLING_FAILED",
    "EMBERS_CREATE_FAILED",
    "EMBERS_PARTIAL",
    "EMBERS_SECRET_WRITE_FAILED",
  ],
  "APPROVED",
);

export type EmbersOutcome =
  | { readonly ok: true; readonly count: number; readonly types: readonly TypeCount[]; readonly lines: string[] }
  | { readonly ok: false; readonly code: EmbersCode; readonly lines: string[] };

export interface EmbersDeps {
  /** The tree's door (embersAws), or a fake in tests. */
  readonly aws: AwsCaller;
  readonly region: string;
  /** The card, answered by the person at the terminal. */
  confirm(card: readonly string[]): Promise<boolean>;
  /** Shown to the terminal once; never journaled, logged or returned. */
  showOnce(lines: readonly string[]): void;
  /** A uniform integer in [0, n). Defaults to node:crypto's. */
  readonly random?: (n: number) => number;
}

export interface EmbersInput {
  readonly hosting?: string;
  readonly installId: string;
  /** Defaults to every kind this tree can make. */
  readonly kinds?: readonly string[];
}

export type SessionPower =
  | { readonly kind: "scoped" }
  | { readonly kind: "broad"; readonly why: "allowed" | "root" }
  | { readonly kind: "unchecked"; readonly code: string };

const Caller = z.looseObject({ Account: z.string().regex(/^[0-9]{12}$/), Arn: z.string().min(1).max(2048) });
const RolesPage = z.looseObject({
  Roles: z.array(z.looseObject({ RoleName: z.string(), Arn: z.string() })).optional(),
  IsTruncated: z.boolean().optional(),
  Marker: z.string().optional(),
});
const Simulated = z.looseObject({
  EvaluationResults: z
    .array(z.looseObject({ EvalActionName: z.string().optional(), EvalDecision: z.string().optional() }))
    .optional(),
});

const MAX_ROLE_PAGES = 10;
const INSTALL_ID = /^[a-z0-9][a-z0-9-]{0,63}$/;
const codeOf = (e: unknown): string => (e instanceof AwsCallError ? e.code : "Error");

/** An estate string printed as data: control characters out, length capped, never interpreted. */
export function printable(raw: string, max = 200): string {
  let clean = "";
  for (const ch of raw) {
    const c = ch.codePointAt(0) ?? 0;
    clean += c < 0x20 || (c >= 0x7f && c < 0xa0) || c === 0x2028 || c === 0x2029 ? "?" : ch;
  }
  return clean.length > max ? `${clean.slice(0, max)}…` : clean;
}

// The IAM principal a session's ARN stands for: a user is itself; an assumed-role session is its role, whose ARN
// carries a path the session ARN drops (an SSO role lives under /aws-reserved/), so the role is found by name.
async function principalOf(aws: AwsCaller, arn: string): Promise<string | "root" | null> {
  if (/^arn:aws[a-z-]*:iam::[0-9]{12}:root$/.test(arn)) return "root";
  if (/^arn:aws[a-z-]*:iam::[0-9]{12}:user\//.test(arn)) return arn;
  const role = /^arn:aws[a-z-]*:sts::[0-9]{12}:assumed-role\/([^/]+)\/[^/]+$/.exec(arn)?.[1];
  if (role === undefined) return null;
  let marker: string | undefined;
  for (let page = 0; page < MAX_ROLE_PAGES; page += 1) {
    const r: z.infer<typeof RolesPage> = await aws.call(
      "iam",
      "ListRoles",
      marker === undefined ? {} : { Marker: marker },
      RolesPage,
    );
    const hit = (r.Roles ?? []).find((x) => x.RoleName === role);
    if (hit !== undefined) return hit.Arn;
    if (r.IsTruncated !== true || r.Marker === undefined) break;
    marker = r.Marker;
  }
  return null;
}

/** Whether the session could do the one thing this tree never needs. A read; a failure is said, not hidden. */
export async function sessionPower(aws: AwsCaller, arn: string): Promise<SessionPower> {
  let principal: string | "root" | null;
  try {
    principal = await principalOf(aws, arn);
  } catch (e) {
    return { kind: "unchecked", code: codeOf(e) };
  }
  if (principal === "root") return { kind: "broad", why: "root" };
  if (principal === null) return { kind: "unchecked", code: "PrincipalNotFound" };
  try {
    const r = await aws.call(
      "iam",
      "SimulatePrincipalPolicy",
      { PolicySourceArn: principal, ActionNames: [NEVER_NEEDED] },
      Simulated,
    );
    const decision = (r.EvaluationResults ?? []).find((x) => x.EvalActionName === NEVER_NEEDED)?.EvalDecision;
    if (decision === "allowed") return { kind: "broad", why: "allowed" };
    if (decision === "implicitDeny" || decision === "explicitDeny") return { kind: "scoped" };
    return { kind: "unchecked", code: "NoDecision" };
  } catch (e) {
    return { kind: "unchecked", code: codeOf(e) };
  }
}

function sessionLines(power: SessionPower): string[] {
  const policy = `For a dedicated permission set, use the least-privilege policy this release ships: ${ADMIN_EMBERS_POLICY_PATH}.`;
  if (power.kind === "scoped") return [`SESSION  cannot do ${NEVER_NEEDED}: scoped as this step needs.`];
  if (power.kind === "broad") {
    const why = power.why === "root" ? "it is the account's root user" : `it could call ${NEVER_NEEDED}`;
    return [`SESSION  this session can do far more than this step needs (${why}).`, `  ${policy}`];
  }
  return [`SESSION  could not be checked for ${NEVER_NEEDED} (${power.code}).`, `  ${policy}`];
}

function kindsLine(kinds: readonly CreatableKind[]): string {
  const what: Record<CreatableKind, string> = {
    access_key: "one IAM user with one access key",
    role: "one IAM role trusted by this account",
    secret: "one Secrets Manager secret",
  };
  return kinds.map((k) => what[k]).join(", ");
}

const SKIPPED: Readonly<Record<CreatableKind, string>> = {
  access_key: "an IAM user with an access key: this account has too few distinct IAM user names to copy.",
  role: "an IAM role: this account has too few distinct IAM role names to copy.",
  secret: "a Secrets Manager secret: this account has too few distinct secret names to copy.",
};

const skipLines = (kinds: readonly CreatableKind[]): string[] => kinds.map((k) => `SKIPS   ${SKIPPED[k]}`);

function costLines(kinds: readonly CreatableKind[]): string[] {
  if (!kinds.includes("secret")) return [];
  const free = [...(kinds.includes("access_key") ? ["user"] : []), ...(kinds.includes("role") ? ["role"] : [])];
  const rest = free.length === 0 ? "" : ` The IAM ${free.join(" and ")} ${free.length === 1 ? "is" : "are"} free.`;
  return [`COST    about $${PRICES.secretMonth.toFixed(2)} a month for the secret, at list price.${rest}`];
}

function card(caller: z.infer<typeof Caller>, region: string, plan: EmberPlan, power: SessionPower): string[] {
  return [
    `DECOYS  ${EMBERS_COMMAND}, in account ${caller.Account}, region ${region}.`,
    `  You are ${printable(caller.Arn)}.`,
    ...sessionLines(power),
    `MAKES   ${kindsLine(plan.kinds)}, named from this account's own names.`,
    "  Through the AWS API under your session: no stack, no tag, no policy, no permissions boundary marks them.",
    `  Their identifiers are written to one place only, Secrets Manager secret ${plan.path}, which only the scanner reads.`,
    "  Review the scanner’s proposal under Settings › Watching before placing the bait.",
    ...skipLines(plan.skipped),
    ...costLines(plan.kinds),
    "REMOVE  Delete these before you uninstall Warden. Uninstall stops while they are recorded.",
  ];
}

const decoys = (n: number): string => (n === 1 ? "1 decoy" : `${n} decoys`);

function typesText(types: readonly TypeCount[]): string {
  return types.map((t) => `${t.n} ${t.type_label}`).join(", ");
}

function baitLines(bait: Bait): string[] {
  const lines: string[] = [];
  if (bait.access_key !== undefined) {
    lines.push(
      "BAIT  plant this access key where an intruder would look; it is shown this once and never again:",
      `  aws_access_key_id = ${bait.access_key.id}`,
      `  aws_secret_access_key = ${bait.access_key.secret}`,
    );
  }
  if (bait.secret !== undefined) {
    lines.push(
      "BAIT  reference this secret where an intruder would look; shown this once:",
      `  name = ${bait.secret.name}`,
      `  value = ${bait.secret.value}`,
    );
  }
  const resources = [
    ...(bait.access_key === undefined
      ? []
      : [`  IAM user ${bait.access_key.user} and access key ${bait.access_key.id}`]),
    ...(bait.role === undefined ? [] : [`  IAM role ${bait.role.arn}`]),
    ...(bait.secret === undefined ? [] : [`  Secrets Manager secret ${bait.secret.arn}`]),
  ];
  return resources.length === 0
    ? lines
    : [...lines, "Keep these identifiers privately for retirement and removal.", ...resources];
}

function orphanLines(users: readonly string[]): string[] {
  if (users.length === 0) return [];
  return [
    "DELETE  these IAM users were made, their access key failed, and no record names them; delete them:",
    ...users.map((u) => `  ${u}`),
  ];
}

/** How an administrator retires a recorded set, so that a new one can be made. */
function replaceLines(region: string, path: string, version: string): string[] {
  return [
    "To make a new set, retire this one first:",
    "  1. Sign its retirement under Settings › Watching, and wait for it to take effect.",
    "  2. Remove any bait you placed.",
    "  3. With the identifiers shown at creation, delete the access key and its IAM user, the role and the secret.",
    "  4. Clear the registry. This erases the record, so do it only after the deletions:",
    `     ${resetRegistryCommand(region, path, version)}`,
    `  5. Run \`${EMBERS_COMMAND}\` again.`,
  ];
}

/** How an administrator keeps a registry whose deletion is scheduled, or lets it go. */
function deletingLines(region: string, path: string): string[] {
  return [
    `${path} is scheduled for deletion in Secrets Manager, and it may hold the only record of live decoys. Nothing was created.`,
    "To make a new set, keep this registry:",
    "  1. As an administrator, restore it:",
    `     ${restoreRegistryCommand(region, path)}`,
    `  2. Run \`${EMBERS_COMMAND}\` again. If the registry still records a set, it prints how to delete those decoys and clear the registry.`,
    "Once AWS finishes the deletion, this install has no registry and cannot record decoys. Let that happen only if you are uninstalling Warden and have confirmed that every decoy is deleted.",
  ];
}

const REASONS: Record<(Exclude<CreateEmbersResult, { ok: true }> | PlanRefusal)["reason"], EmbersCode> = {
  bad_input: "EMBERS_BAD_INPUT",
  too_few_samples: "EMBERS_TOO_FEW_SAMPLES",
  sampling_failed: "EMBERS_SAMPLING_FAILED",
  create_failed: "EMBERS_CREATE_FAILED",
  already_recorded: "EMBERS_ALREADY_RECORDED",
  registry_deleting: "EMBERS_SECRET_UNREADABLE",
  secret_unreadable: "EMBERS_SECRET_UNREADABLE",
  partial: "EMBERS_PARTIAL",
  secret_write_failed: "EMBERS_SECRET_WRITE_FAILED",
};

const DECOY_ACTIVATION_ENABLED = true;
export function embersActivationRefusal(): EmbersOutcome | null {
  if (DECOY_ACTIVATION_ENABLED) return null;
  return {
    ok: false,
    code: raiseSetupRefusal("EMBERS_NOT_CONFIRMED", "APPROVED"),
    lines: ["Decoy activation is not enabled in this release. Nothing was created."],
  };
}

/** Why nothing was created, from the reads before any creation. */
function refused(r: PlanRefusal, region: string, path: string): EmbersOutcome {
  const code = REASONS[r.reason];
  const coded = "code" in r && r.code !== undefined ? ` (${r.code})` : "";
  switch (r.reason) {
    case "already_recorded":
      return {
        ok: false,
        code,
        lines: [
          `${path} already records a set; a second would overwrite its only record. Nothing was created.`,
          ...replaceLines(region, path, r.version),
        ],
      };
    case "registry_deleting":
      return { ok: false, code, lines: deletingLines(region, path) };
    case "secret_unreadable":
      return {
        ok: false,
        code,
        lines: [`${path} could not be read${coded}; the hub stack creates it. Nothing was created.`],
      };
    case "too_few_samples":
      return {
        ok: false,
        code,
        lines: [
          "Decoys are named like what this account already has, and it needs a few more names of its own. Nothing was created.",
          ...skipLines(r.skipped),
        ],
      };
    default:
      return { ok: false, code, lines: [`The decoys could not be made${coded}. Nothing was created.`] };
  }
}

/** `warden embers create`: the session card, one confirmation, one creation, the bait shown once. */
export async function embersCreate(deps: EmbersDeps, input: EmbersInput): Promise<EmbersOutcome> {
  const bad = (why: string): EmbersOutcome => ({
    ok: false,
    code: raiseSetupRefusal("EMBERS_BAD_INPUT", "APPROVED"),
    lines: [`${why} Nothing was created.`],
  });
  if (!INSTALL_ID.test(input.installId)) return bad("The install id is not one this tree can name a secret by.");
  const asked = input.kinds ?? CREATABLE_KINDS;
  if (asked.length === 0 || asked.some((k) => !(CREATABLE_KINDS as readonly string[]).includes(k))) {
    return bad(`Decoy kinds are ${CREATABLE_KINDS.join(", ")}.`);
  }
  const refusal = embersActivationRefusal();
  if (refusal !== null) return refusal;
  const kinds = CREATABLE_KINDS.filter((k) => asked.includes(k));
  const path = secretsManagerPath(input.installId);
  const random = deps.random ?? ((n: number) => randomInt(n));

  let caller: z.infer<typeof Caller>;
  try {
    caller = await deps.aws.call("sts", "GetCallerIdentity", {}, Caller);
  } catch (e) {
    return {
      ok: false,
      code: raiseSetupRefusal("EMBERS_SESSION_UNREAD", "APPROVED"),
      lines: [`The session could not be read (${codeOf(e)}). Nothing was created.`],
    };
  }
  const power = await sessionPower(deps.aws, caller.Arn);
  const plan = await planEmbers(deps.aws, { installId: input.installId, account: caller.Account, kinds, random });
  if (!plan.ok) return refused(plan, deps.region, path);
  if (!(await deps.confirm(card(caller, deps.region, plan, power)))) {
    return {
      ok: false,
      code: raiseSetupRefusal("EMBERS_NOT_CONFIRMED", "APPROVED"),
      lines: ["Not confirmed. Nothing was created."],
    };
  }

  const r = await createEmbers(deps.aws, plan, random);
  if (r.ok) {
    const shown = baitLines(r.bait.reveal());
    if (shown.length > 0) deps.showOnce(shown);
    return {
      ok: true,
      count: r.count,
      types: r.types,
      lines: [
        `Made ${decoys(r.count)} (${typesText(r.types)}) and recorded ${r.count === 1 ? "it" : "them"} in ${path}.`,
        ...skipLines(plan.skipped),
        "After the next full scan, open Settings › Watching to review and sign the decoy registration.",
      ],
    };
  }

  if (r.reason === "already_recorded" || r.reason === "registry_deleting" || r.reason === "secret_unreadable")
    return refused(r, deps.region, path);
  const code = REASONS[r.reason];
  const coded = ` (${r.code})`;
  switch (r.reason) {
    case "partial": {
      deps.showOnce([...baitLines(r.bait.reveal()), ...orphanLines(r.unrecorded_users?.reveal() ?? [])]);
      return {
        ok: false,
        code,
        lines: [
          `A creation failed${coded} after ${decoys(r.count)} ${r.count === 1 ? "was" : "were"} made (${typesText(r.types)}); ${r.count === 1 ? "it is" : "those are"} recorded in ${path}.`,
          ...skipLines(plan.skipped),
          "Running the command again is refused while a set is recorded.",
        ],
      };
    }
    case "secret_write_failed": {
      const made = r.unrecorded.reveal();
      const key = r.bait.reveal().access_key;
      deps.showOnce([
        `The write to ${path} could not be confirmed. Keep these identifiers private for removal. Leave the bait unplaced.`,
        ...made.map((m) => `  ${EMBER_TYPE_LABELS[m.kind]}  ${m.id}`),
        ...(key === undefined ? [] : [`  IAM user  ${key.user}`]),
        ...orphanLines(r.unrecorded_users?.reveal() ?? []),
      ]);
      return {
        ok: false,
        code,
        lines: [`The decoy registry write could not be confirmed${coded}. ${made.length} resources were created.`],
      };
    }
    case "create_failed": {
      const orphans = r.unrecorded_users?.reveal() ?? [];
      if (orphans.length > 0) deps.showOnce(orphanLines(orphans));
      return { ok: false, code, lines: [`No decoy was made${coded}.`] };
    }
  }
}

// ---- the entry: `warden setup embers create` ----

/** The hub stack's InstallId as setup's own read door found it: the id, no hub stack (null), or why it was not read. */
export type HubInstallId =
  | { readonly installId: string; readonly hosting?: string }
  | { readonly unread: string }
  | null;

export interface EmbersEntryIo {
  /** The tree's door, embersAws, under the administrator's own session. */
  readonly aws: AwsCaller & Partial<Pick<ReturnType<typeof embersAws>, "readHub">>;
  readonly region: string;
  /** The entry's one read before the tree runs (EMBER_ENTRY_READS), through setup's door. */
  hubInstallId(): Promise<HubInstallId>;
  /** The terminal: one question, answered by the person. */
  ask(question: string): Promise<string>;
  /** The card and the bait, to the terminal only. */
  out(lines: readonly string[]): void;
  readonly random?: (n: number) => number;
}

async function readHubIdentity(io: EmbersEntryIo): Promise<HubInstallId> {
  if (!io.aws.readHub) return io.hubInstallId();
  try {
    const hub = await io.aws.readHub();
    if (!hub) return null;
    const { InstallId: installId, Hosting: hosting } = hub.parameters;
    if (!installId || !INSTALL_ID_PATTERN.test(installId)) return { unread: "its InstallId is not an install id" };
    return { installId, ...(hosting === undefined ? {} : { hosting }) };
  } catch (error) {
    return {
      unread:
        error instanceof AwsCallError ? `${error.service}:${error.action} answered ${error.code}` : "the read failed",
    };
  }
}

const CONFIRM_WORD = "yes";

/**
 * `warden embers create` from the setup entry: this install's id from the hub stack, then the tree with its card
 * answered at the terminal by a typed yes.
 */
export async function embersEntry(io: EmbersEntryIo): Promise<EmbersOutcome> {
  const refusal = embersActivationRefusal();
  if (refusal !== null) return refusal;
  const hub = await readHubIdentity(io);
  if (hub === null || "unread" in hub) {
    const why =
      hub === null
        ? "there is no wardensec-hub stack in this account and region"
        : `wardensec-hub was not read (${printable(hub.unread, 120)})`;
    return {
      ok: false,
      code: raiseSetupRefusal("EMBERS_NO_HUB", "APPROVED"),
      lines: [`Decoys are recorded under this install's id, and ${why}. Nothing was created.`],
    };
  }
  return embersCreate(
    {
      aws: io.aws,
      region: io.region,
      ...(io.random === undefined ? {} : { random: io.random }),
      confirm: async (card) => {
        io.out(card);
        const typed = await io.ask(`Type ${CONFIRM_WORD} to create them; anything else stops here: `);
        return typed.trim() === CONFIRM_WORD;
      },
      showOnce: (lines) => io.out(lines),
    },
    hub,
  );
}
