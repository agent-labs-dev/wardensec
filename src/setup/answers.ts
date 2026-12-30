import { join } from "node:path";
import { z } from "zod";
import { PRICES } from "../footprint/list-prices.js";
import { isConsoleIngressCidrs, isSignerIngressCidrs } from "../install/cidr-patterns.js";
import { normaliseName } from "../launch/dns.js";
import { ClusterName, Region } from "../model/primitives.js";
import {
  ANSWER_KEYS,
  type AnswerKey,
  ASKED_KEYS,
  ECS_ONLY_ANSWER_KEYS,
  EXPERT_KEYS,
  FOUND_AT_ACT_KEYS,
  flagFor,
  OPTIONAL_ANSWER_KEYS,
  type OptionalAnswerKey,
} from "../model/setup-answer-options.js";
import { quoteCommandArgument, releaseCommand, shortCommand } from "../release/command.js";
import { type BaseDnsBinding, changedDnsAnswerKeys, formatDnsAnswersLocked } from "./dns-handoff.js";
import type { EcsAnswers } from "./hosting.js";
import type { JournalIo } from "./journal.js";
import { laterAnswer, ZoneName, zoneIssue, zoneLengthIssue } from "./zone-answer.js";

export { zoneIssue, zoneLengthIssue };

// The questions an act needs answered (A02). Facts a template cannot derive and an estate does not hold: which cluster,
// which region, the DNS name Warden gets, and the rest below. Never a stack parameter that echoes back, never a
// secret, never a tag.

export const ANSWERS_FILE = "answers.json";
// A version 1 file is read and carried forward (the deleted answers dropped, every
// other answer kept as the operator's own choice), so an install part way through is never stranded by the cut.
export const ANSWERS_VERSION = 2;
// ECS answers carry the hosting field in v3.
export const HOSTING_ANSWERS_VERSION = 3;

// Each answer is held to the shape the templates and AWS's own limits already require, so a wrong answer is refused
// where it is typed rather than 20 minutes into a stack that cannot roll back.
const Email = z.string().max(254).email();

// Where the parent domain's DNS is served, which decides whether the address stack creates a hosted zone at all.
const WhereDnsLives = z.enum(["route53-here", "elsewhere"]);

// "Your e-mail": the edge template's own AllowedPattern, which is lower case only and narrower than the general Email
// above.
const OperatorEmail = z
  .string()
  .regex(
    /^[a-z0-9._%+-]{1,64}@[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})*\.[a-z]{2,63}$/,
    "expected a lower-case e-mail address, which is what the console endpoint's template accepts",
  );

// The org trail's CloudWatch Logs group and the address prefix Warden's own nodes appear under in Resolver query
// logs.
// At most the length the hub stack's TrailLogGroupName accepts.
const LogGroupName = z
  .string()
  .regex(/^[A-Za-z0-9_./#-]{1,58}$/, "expected a CloudWatch Logs group name of at most 58 characters");
const AddressPrefix = z
  .string()
  .regex(/^([0-9]{1,3}\.){1,3}$/, "expected a dotted address prefix like 10.42.7. — including the trailing dot");

// Object Lock COMPLIANCE retention for the findings bucket, in days.
const RetentionDays = z
  .string()
  .refine(
    (value) => /^[1-9][0-9]{0,4}$/.test(value) && Number(value) <= 36_500,
    "expected a whole number of days from 1 to 36,500",
  );
const referenceStorage = (days: number) =>
  `$${((days * 24 * PRICES.s3StandardGibMonth) / PRICES.hoursPerMonth).toFixed(2)}`;

/** Why setup refuses an install without its console. */
export const CONSOLE_REQUIRED = "Warden needs its console: the first signature and every signed change happen there.";

// The console's front door: alb-cognito.
const ConsoleProvider = z.enum(["alb-cognito"], { message: CONSOLE_REQUIRED });

// The dedicated node group's name. Default wardensec; a keeper changes it later from Install › Parameters with a
// signed install.params record.
const NodeGroupName = z
  .string()
  .regex(/^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/, "expected an EKS node group name like wardensec");

// An existing node role the node group borrows instead of the one A05 creates. It is named before A02, because the
// deploy role passes a borrowed role only as the base names it, and the base is set only while A02's administrator
// still holds it.
const NodeRoleArn = z
  .string()
  .regex(/^arn:aws[a-z-]*:iam::[0-9]{12}:role\/[A-Za-z0-9+=,.@_/-]{1,512}$/, "expected an IAM role ARN");

const OperatorRoles = z.enum(["create", "existing"]);
const OperatorPermissionSets = z
  .string()
  .regex(
    /^(?:\*|[A-Za-z0-9_+=.@-]{1,32}(,[A-Za-z0-9_+=.@-]{1,32}){0,3})$/,
    "expected one to four permission-set names, comma separated, or '*' for explicit account-wide Identity Center opt-in",
  );
const PolicyCheckRepository = z
  .string()
  .regex(/^[A-Za-z0-9-]{1,39}\/[A-Za-z0-9._-]{1,100}$/, "expected a GitHub repository like owner/name");

/** What setup asks, and nothing else: each is something it cannot learn and cannot change later. */
export const WATCH_SCOPE_QUESTION = "Which accounts should Warden watch?";
export const WatchScope = z.enum(["this-account", "organization"]);
export type WatchScope = z.infer<typeof WatchScope>;
export const WATCH_SCOPE_CHOICES: Readonly<Record<WatchScope, string>> = {
  "this-account": "Only this account",
  organization: "Accounts across the AWS organization",
};
export const WATCH_SCOPE_ANSWER = `${WATCH_SCOPE_QUESTION} ${WATCH_SCOPE_CHOICES["this-account"]} (this-account), or ${WATCH_SCOPE_CHOICES.organization} (organization).`;

/** Answers version 1 held, and nothing reads any more (section 3). A version 1 file drops them. */
export const DELETED_ANSWER_KEYS = ["releaseBucket", "release", "repositoryUrl"] as const;

export const DEFAULT_NODE_GROUP = "wardensec";
export const DEFAULT_CONSOLE_PROVIDER = "alb-cognito";

// Commas delimit the base stack's principal list. Each answer must name exactly one IAM user.
export const InstallerUserArn = z
  .string()
  .max(542)
  .regex(/^arn:aws:iam::[0-9]{12}:user\/(?:[A-Za-z0-9+=.@_-]+\/)*[A-Za-z0-9+=.@_-]{1,64}$/);

/** The file's shape (version 2), for tests that read its keys. */
export const AnswersV2 = z.strictObject({
  v: z.literal(ANSWERS_VERSION),
  region: Region,
  zone: ZoneName,
  cluster: ClusterName,
  whereDnsLives: WhereDnsLives,
  firstOperatorEmail: OperatorEmail,
  stateRetentionDays: RetentionDays,
  watchScope: WatchScope,
  trailLogGroupName: LogGroupName.optional(),
  wardensecSourceAddressPrefix: AddressPrefix.optional(),
  alertEmail: Email.optional(),
  auditRegionOptOut: z
    .string()
    .max(512)
    .refine(
      (value) => value === "" || value.split(",").every((region) => Region.safeParse(region).success),
      "expected a comma-separated list of AWS Regions",
    )
    .optional(),
  noticeEmail: Email.optional(),
  consoleProvider: ConsoleProvider.optional(),
  consoleIngressCidrs: z
    .string()
    .refine(isConsoleIngressCidrs, "expected one to four distinct IPv4 network ranges")
    .optional(),
  signerIngressCidrs: z
    .string()
    .refine(isSignerIngressCidrs, "expected up to three distinct restricted IPv4 network ranges")
    .optional(),
  nodeGroupName: NodeGroupName.optional(),
  nodeRoleArn: NodeRoleArn.optional(),
  secondInstallerArn: InstallerUserArn.optional(),
  operatorRoles: OperatorRoles.optional(),
  operatorPermissionSets: OperatorPermissionSets.optional(),
  policyCheckRepository: PolicyCheckRepository.optional(),
});

// A version 1 file, carried forward: the deleted answers are dropped and the version raised; every other key is read by
// version 2's own rows, so a v1 file holding a stray or malformed key is refused exactly as before.
function carriedForward(raw: unknown): unknown {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return raw;
  const held = raw as Record<string, unknown>;
  if (held.v === HOSTING_ANSWERS_VERSION && held.hosting === "eks") {
    const { hosting: _hosting, ...legacy } = held;
    return { ...legacy, v: ANSWERS_VERSION };
  }
  if (held.v !== 1) return raw;
  const out: Record<string, unknown> = { ...held, v: ANSWERS_VERSION };
  for (const key of DELETED_ANSWER_KEYS) delete out[key];
  return out;
}

export const EksAnswersV2 = AnswersV2.extend({
  consoleIngressCidrs: z.never().optional(),
  footprintSize: z.never().optional(),
});

/** Said, before anything is read or written, when an EKS answer names what only ECS takes (ECS_ONLY_ANSWER_KEYS). */
export function eksOnlyRefusal(keys: readonly string[]): string | null {
  const named = [...new Set(keys)].filter((key) => (ECS_ONLY_ANSWER_KEYS as readonly string[]).includes(key));
  if (named.length === 0) return null;
  return [
    `${named.map((key) => flagFor(key)).join(", ")} ${named.length === 1 ? "is" : "are"} for ECS hosting.`,
    ...(named.includes("consoleIngressCidrs")
      ? [
          "On EKS, the inbound rules of the load balancer's administrator-owned security group decide who reaches the console",
          "and the signing page: narrow them there. --signer-ingress-cidrs can still limit the signing page further.",
        ]
      : []),
    "Nothing was written.",
  ].join("\n");
}
export const Answers = z.preprocess(carriedForward, EksAnswersV2);
export type Answers = z.infer<typeof AnswersV2>;

// What each question is, in the words the operator is asked it in.
export const ANSWER_QUESTIONS: Readonly<Record<AnswerKey, string>> = {
  watchScope: WATCH_SCOPE_ANSWER,
  region: "the region Warden runs in. Confirmed from your session; asked only when that region has no EKS cluster.",
  zone: "the console's name, like wardensec.example.com. Passkeys are bound to it at the first signature, so changing it later means new passkeys for everyone. The console is console.<zone> and the signing page sign.<zone>.",
  cluster: "the EKS cluster Warden runs in. Confirmed when the region has one; picked from a list when it has several.",
  whereDnsLives:
    "found by looking up the parent domain in Route 53: route53-here when this account serves it, elsewhere when it does not. Elsewhere means one guided step is four NS records at your registrar.",
  firstOperatorEmail:
    "your e-mail, in lower case. You sign in with it first, it is the owner address the first signature is held to, and alarms and notices go to it until you change them in the console.",
  stateRetentionDays: `keep findings for 1 to 36,500 days under Object Lock. Existing retention dates cannot be shortened. At S3 Standard list prices in us-east-1, storing 1 GiB continuously is about ${referenceStorage(30)} for 30 days or ${referenceStorage(400)} for 400 days, plus requests. Signed records have a separate ten-year lock.`,
};

export const OPTIONAL_ANSWER_QUESTIONS: Readonly<Record<OptionalAnswerKey, string>> = {
  footprintSize: "ECS capacity: standard (default) or small for a low-volume account",
  auditRegionOptOut: "enabled Regions to exclude from regional forwarding, comma separated",
  consoleIngressCidrs: "on Fargate, one to four permitted IPv4 ranges, comma separated",
  signerIngressCidrs:
    "up to three additional signing page IPv4 ranges, comma separated, or empty to use the console admission",
  alertEmail: "where the dead-man alarm pages. Your e-mail unless you choose another; Settings › Alerts changes it.",
  noticeEmail:
    "a second address for notices: install changes, releases waiting and approver requests. Your e-mail already receives every notice as the owner address, so none unless you choose another; Settings › Alerts changes it.",
  nodeGroupName:
    "the dedicated node group Warden's pods run on. wardensec unless you choose; later from Install › Parameters.",
  nodeRoleArn:
    "an existing role for the node group instead of the minimal one A05 creates. None unless your policy forbids new IAM roles; it must be set before A02, which writes it into wardensec-base.",
  secondInstallerArn: "a second IAM user in this account who may assume the installer role with MFA",
  operatorRoles:
    "create (the default) makes the deploy, analyst and operator roles in wardensec-base, for your Identity Center sign-ins only; existing when your account already holds them. It must be set before A02.",
  operatorPermissionSets:
    "up to four comma-separated Identity Center permission-set names, or * to explicitly allow all permission sets. Setup can use the current Identity Center permission set when you leave this blank.",
  policyCheckRepository:
    "owner/name of the one GitHub repository whose main branch may assume wardensec-policy-check. None unless you run the policy check from CI; it must be set before A02.",
  consoleProvider:
    "alb-cognito, the console endpoint. The console is required: the first signature and every signed change happen in it.",
  trailLogGroupName:
    "the CloudWatch Logs group your trail is configured to deliver to. Found from CloudTrail when the hub step runs; set it only to choose another trail's group.",
  wardensecSourceAddressPrefix:
    "the address prefix Warden's own nodes appear under in Resolver query logs, with the trailing dot, like 10.42.7. Found from the node group's subnets when the hub step runs.",
};

/** Explicit defaults require expert mode. DNS can also be supplied on a scripted install. */
export function needsExpert(key: string): boolean {
  return (EXPERT_KEYS as readonly string[]).includes(key);
}

/** The pager address: its own expert choice, or your e-mail (section 3). */
export function alertEmailOf(answers: Pick<Answers, "alertEmail" | "firstOperatorEmail">): string {
  return answers.alertEmail ?? answers.firstOperatorEmail;
}

/**
 * The notice address: its own expert choice, or empty. It is never the owner address: the owner subscription already
 * receives every notice, and a second subscription of the same address on the notice topic would be the same SNS
 * subscription, held by two resources.
 */
export function noticeEmailOf(answers: Pick<Answers, "noticeEmail" | "firstOperatorEmail">): string {
  const chosen = answers.noticeEmail ?? "";
  return chosen.toLowerCase() === ownerEmailOf(answers).toLowerCase() ? "" : chosen;
}

/** The owner address, OwnerEmail on the hub and gate stacks: your e-mail, always. */
export function ownerEmailOf(answers: Pick<Answers, "firstOperatorEmail">): string {
  return answers.firstOperatorEmail;
}

export function nodeGroupOf(answers: Answers): string {
  return answers.nodeGroupName ?? DEFAULT_NODE_GROUP;
}

export function operatorRolesOf(answers: Answers): "create" | "existing" {
  return answers.operatorRoles ?? "create";
}

export function consoleProviderOf(answers: Answers): "alb-cognito" {
  return answers.consoleProvider ?? DEFAULT_CONSOLE_PROVIDER;
}

/**
 * The expert choices this file carries that differ from their defaults: what genesis must carry as the operator's
 * choice, exactly as a console choice is (section 3, 4.13).
 */
export function expertChoices(answers: Answers): readonly { key: OptionalAnswerKey; value: string }[] {
  const out: { key: OptionalAnswerKey; value: string }[] = [];
  if (answers.alertEmail !== undefined && answers.alertEmail !== answers.firstOperatorEmail)
    out.push({ key: "alertEmail", value: answers.alertEmail });
  if (answers.noticeEmail !== undefined && answers.noticeEmail !== answers.firstOperatorEmail)
    out.push({ key: "noticeEmail", value: answers.noticeEmail });
  if (answers.nodeGroupName !== undefined && answers.nodeGroupName !== DEFAULT_NODE_GROUP)
    out.push({ key: "nodeGroupName", value: answers.nodeGroupName });
  if (answers.consoleProvider !== undefined && answers.consoleProvider !== DEFAULT_CONSOLE_PROVIDER)
    out.push({ key: "consoleProvider", value: answers.consoleProvider });
  for (const key of FOUND_AT_ACT_KEYS) {
    const value = answers[key];
    if (value !== undefined) out.push({ key, value });
  }
  return out;
}

export type AnswersRead =
  | { ok: true; answers: Answers; replacingZone?: true }
  | { ok: false; reason: "absent" }
  // `partial` is the file's own object, carried out of a read that failed ONLY because this release asks questions it
  // predates.
  | { ok: false; reason: "unreadable" | "invalid"; message: string; partial?: Readonly<Record<string, unknown>> };

export function answersPath(dir: string): string {
  return join(dir, ANSWERS_FILE);
}

// Only an explicit replacement may carry an overlong legacy zone through
// the answers editor. Validate all remaining fields with the current schema.
export function repairZone(raw: Record<string, unknown>, replacement: unknown) {
  return zoneLengthIssue(raw.zone) && ZoneName.safeParse(replacement).success ? { ...raw, zone: replacement } : raw;
}

export function readAnswers(dir: string, io: JournalIo, release?: string, replacementZone?: unknown): AnswersRead {
  const file = answersPath(dir);
  if (!io.exists(file)) return { ok: false, reason: "absent" };
  let raw: unknown;
  try {
    raw = JSON.parse(io.read(file));
  } catch {
    return { ok: false, reason: "unreadable", message: `${file} is not JSON. Fix it or delete it and answer again.` };
  }
  if (replacementZone !== undefined && typeof raw === "object" && raw !== null && !Array.isArray(raw)) {
    const draft = repairZone(raw as Record<string, unknown>, replacementZone);
    if (draft !== raw) {
      const result = parseSavedAnswers(file, draft, release);
      if (result.ok) return { ...result, replacingZone: true };
      return result;
    }
  }
  return parseSavedAnswers(file, raw, release);
}

export function watchScopeAnswerCommands(hosting: "eks" | "ecs", release?: string): readonly string[] {
  return hosting === "ecs"
    ? [releaseCommand("setup", "answers", ["--hosting", "ecs", "--watch-scope", "this-account"], release)]
    : [
        ...["this-account", "organization"].map((scope) =>
          releaseCommand("setup", "answers", ["--watch-scope", scope], release),
        ),
      ];
}

export function parseSavedAnswers(
  file: string,
  raw: unknown,
  release?: string,
): Exclude<AnswersRead, { reason: "absent" }> {
  const parsed = Answers.safeParse(raw);
  if (!parsed.success) {
    // Carry answers forward only when every issue is a missing question.
    const carried = carriedForward(raw);
    const held = typeof carried === "object" && carried !== null ? (carried as Record<string, unknown>) : null;
    const issues = parsed.error.issues;
    const missing = ANSWER_KEYS.filter(
      (key) =>
        held !== null && !Object.hasOwn(held, key) && issues.some((i) => i.path.length === 1 && i.path[0] === key),
    );
    if (held !== null && missing.length > 0 && missing.length === issues.length) {
      return {
        ok: false,
        reason: "invalid",
        partial: held,
        message: [
          `${file} was written before this release asked ${missing.length === 1 ? "one more question" : `${missing.length} more questions`}.`,
          "Nothing is wrong with it and nothing is lost. Answer what is new and setup carries on:",
          "",
          ...(missing.length === 1 && missing[0] === "watchScope"
            ? watchScopeAnswerCommands("eks", release).map((command) => `  ${command}`)
            : [
                `  ${releaseCommand(
                  "setup",
                  "answers",
                  missing.flatMap((key) => [flagFor(key), "<value>"]),
                  release,
                )}`,
              ]),
          "",
          ...missing.map((key) => `  ${flagFor(key).padEnd(30)} ${ANSWER_QUESTIONS[key]}`),
        ].join("\n"),
      };
    }
    const first = parsed.error.issues[0];
    const where = first?.path.map(String).join(".") || "<root>";
    return {
      ok: false,
      reason: "invalid",
      message: `${file} is not a set of answers: ${where} — ${first?.message ?? "unexpected shape"}.`,
    };
  }
  return { ok: true, answers: parsed.data };
}

export function answersDraft(
  read: AnswersRead,
  given: readonly (readonly [string, string | undefined])[],
): Record<string, unknown> {
  const held: Record<string, unknown> = {
    ...(read.ok ? read.answers : read.reason === "absent" ? {} : (read.partial ?? {})),
  };
  for (const key of DELETED_ANSWER_KEYS) delete held[key];
  return { ...held, ...Object.fromEntries(given), v: ANSWERS_VERSION };
}

export function writeAnswers(dir: string, answers: Answers | EcsAnswers, io: JournalIo): void {
  io.mkdir(dir);
  const file = answersPath(dir);
  const text = `${JSON.stringify(answers, null, 2)}\n`;
  if (io.replace === undefined) io.write(file, text);
  else io.replace(file, text);
}

// One field changed, validated as a whole rather than in isolation: an answer is only ever written as a complete,
// parsed set, so a half-edited file cannot exist.
export type AnswerEdit = { ok: true; answers: Answers } | { ok: false; message: string };

/** Why `--set <key>=...` cannot change `key`, or null when it may. */
function setKeyRefusal(key: string, expert: boolean): string | null {
  if ((DELETED_ANSWER_KEYS as readonly string[]).includes(key))
    return `${key} is no longer asked: the launcher verified the release it runs, and nothing reads it. Nothing was changed.`;
  const known: readonly string[] = [...ANSWER_KEYS, ...OPTIONAL_ANSWER_KEYS];
  if (!known.includes(key)) return `${key} is not a question Warden asks. They are: ${known.join(", ")}.`;
  if (needsExpert(key) && !expert)
    return `${key} is a default; change it with --expert, or later in the console. Nothing was changed.`;
  return null;
}

/**
 * The answer flags with every `--set` typed beside them, so none is dropped: each key is held to what `--set` alone
 * accepts, and a key given both as a flag and with --set, with two values, is refused rather than one chosen.
 */
/** The refusal for a key given both as an answer flag and with --set, with two values; null when there is none. */
export function setConflict(
  given: readonly (readonly [string, unknown])[],
  sets: readonly { readonly key: string; readonly value: string }[],
): string | null {
  for (const { key, value } of sets) {
    const typed = given.find(([flag]) => flag === key);
    if (typed !== undefined && typed[1] !== undefined && typed[1] !== value)
      return `${flagFor(key as AnswerKey)} and --set ${key} give ${key} two values. Give it once. Nothing was written.`;
  }
  return null;
}

/** A typed answer as it is saved. A zone loses one trailing dot too: Route 53 displays every name with it. */
export function normalizeAnswer(key: string, value: string): string {
  if (key === "zone") return normaliseName(value);
  return key === "firstOperatorEmail" ? value.trim().toLowerCase() : value;
}

export function joinSetAnswers(
  given: readonly (readonly [string, string | undefined])[],
  sets: readonly { readonly key: string; readonly value: string }[],
  expert: boolean,
): { ok: true; given: [string, string | undefined][] } | { ok: false; usage: boolean; message: string } {
  const joined = new Map<string, string | undefined>(given);
  for (const { key, value } of sets) {
    const refused = setKeyRefusal(key, expert);
    if (refused !== null)
      return {
        ok: false,
        usage: false,
        message: /Nothing was/.test(refused) ? refused : `${refused} Nothing was written.`,
      };
    const conflict = setConflict(given, [{ key, value }]);
    if (conflict !== null) return { ok: false, usage: true, message: conflict };
    joined.set(key, laterAnswer(key, joined.get(key), value));
  }
  return {
    ok: true,
    given: [...joined].map(([key, value]) => [key, value === undefined ? value : normalizeAnswer(key, value)]),
  };
}

/**
 * Whether `setup answers` refuses what was typed on EKS, whatever is saved: an answer only ECS takes, a value its
 * question does not take, an unknown or expert key, or one key given two values. A missing answer is not a refusal here.
 */
export function eksTypedAnswersRefused(
  answers: Readonly<Record<string, string | undefined>>,
  sets: readonly { readonly key: string; readonly value: string }[],
  expert: boolean,
): boolean {
  const given = Object.entries(answers).filter(([, value]) => value !== undefined);
  if (eksOnlyRefusal([...given.map(([key]) => key), ...sets.map(({ key }) => key)]) !== null) return true;
  if (!expert && given.some(([key]) => needsExpert(key))) return true;
  const joined = joinSetAnswers(given, sets, expert);
  if (!joined.ok) return true;
  const shape: Readonly<Record<string, z.ZodType | undefined>> = AnswersV2.shape;
  // With no answer flag, each --set edits the saved answers in turn, so the first malformed one is refused even when a
  // later one is not. Beside an answer flag only the value kept is read.
  const typed =
    given.length > 0 ? joined.given : sets.map(({ key, value }) => [key, normalizeAnswer(key, value)] as const);
  return typed.some(([key, value]) => shape[key]?.safeParse(value).success === false);
}

export function setAnswer(
  answers: Answers,
  key: string,
  raw: string,
  opts: { readonly expert?: boolean; readonly dnsLocked?: BaseDnsBinding | boolean } = {},
): AnswerEdit {
  const refused = setKeyRefusal(key, opts.expert === true);
  if (refused !== null) return { ok: false, message: refused };
  const value = normalizeAnswer(key, raw);
  if (opts.dnsLocked) {
    const changed = changedDnsAnswerKeys(answers, { [key]: value });
    if (changed.length > 0) {
      return {
        ok: false,
        message: formatDnsAnswersLocked(changed, typeof opts.dnsLocked === "object" ? opts.dnsLocked : null).join("\n"),
      };
    }
  }
  const parsed = Answers.safeParse({ ...answers, [key]: value });
  if (!parsed.success) {
    const first = parsed.error.issues.find((i) => i.path[0] === key) ?? parsed.error.issues[0];
    return { ok: false, message: `${key}: ${first?.message ?? "that value is not accepted"}. Nothing was changed.` };
  }
  return { ok: true, answers: parsed.data };
}

// The answers as a person reads them back, one per line.
export function answerLines(answers: Answers): string[] {
  const own = (key: OptionalAnswerKey & keyof Answers, value: string, why: string): string =>
    `  ${key.padEnd(16)} ${value}${answers[key] === undefined ? ` (${why})` : ""}`;
  return [
    "  hosting          eks",
    ...ANSWER_KEYS.map(
      (key) => `  ${key.padEnd(16)} ${key === "watchScope" ? WATCH_SCOPE_CHOICES[answers[key]] : answers[key]}`,
    ),
    own("alertEmail", alertEmailOf(answers), "your e-mail"),
    own("noticeEmail", noticeEmailOf(answers) || "none", "the owner address already receives every notice"),
    own("nodeGroupName", nodeGroupOf(answers), "the default"),
    own("nodeRoleArn", answers.nodeRoleArn ?? "none", "A05 creates wardensec-node"),
    own("consoleProvider", consoleProviderOf(answers), "the default"),
    ...(answers.signerIngressCidrs === undefined
      ? []
      : [own("signerIngressCidrs", answers.signerIngressCidrs || "same as the console", "")]),
    own(
      "operatorRoles",
      operatorRolesOf(answers),
      "the default; the plan reads the account first and keeps roles of these names that exist",
    ),
    own(
      "operatorPermissionSets",
      answers.operatorPermissionSets === undefined
        ? "not set"
        : answers.operatorPermissionSets === "*"
          ? "* (explicit account-wide opt-in: every permission set of your Identity Center)"
          : answers.operatorPermissionSets,
      "must name permission sets, use the caller's Identity Center set, or pass '*' to opt in account-wide",
    ),
    ...(answers.secondInstallerArn ? [own("secondInstallerArn", answers.secondInstallerArn, "")] : []),
    own("policyCheckRepository", answers.policyCheckRepository ?? "none", "no CI role"),
    ...FOUND_AT_ACT_KEYS.map((key) => `  ${key.padEnd(16)} ${answers[key] ?? "(found when the hub step runs)"}`),
  ];
}

const ANSWER_HINTS = {
  watchScope: "this-account (default) or organization (requires EKS in a member account).",
  zone: "Domain for console and signing. Set --where-dns-lives to elsewhere (delegate) or route53-here (existing zone).",
  firstOperatorEmail: "Lowercase email for the first sign-in and notices.",
  stateRetentionDays: "Days to keep findings. You cannot shorten retention once set.",
} satisfies Record<(typeof ASKED_KEYS)[number], string>;

export function missingAnswerLines(
  release?: string,
  context?: {
    readonly hosting?: string | undefined;
    readonly terminal?: boolean;
    /** The Region the caller named, for the worked example. */
    readonly region?: string | undefined;
    /** Puts back what the caller's own command carried (its AWS profile) on each setup command printed here. */
    readonly command?: (command: string) => string;
  },
): string[] {
  const hosting = context?.hosting;
  const args = hosting === "ecs" || hosting === "eks" ? ["--hosting", hosting] : [];
  const shown = context?.command ?? ((command: string) => command);
  const setup = (subverb: string | undefined, options: readonly string[]): string =>
    shown(
      release === undefined
        ? shortCommand("setup", subverb, options)
        : releaseCommand("setup", subverb, options.map(quoteCommandArgument), release),
    );
  // Without a terminal, the command that just stopped cannot ask, so naming it again helps nobody. The example saves
  // the answers and names no later step: on EKS `setup go` refuses until `setup eks-access` has run.
  const next =
    context?.terminal === false && hosting === "eks"
      ? [
          "Next:",
          "  Run the same command in a terminal to be asked, or save your answers without one.",
          "  Example only. Replace the Region, domain, email, retention and scope.",
          `  ${setup("answers", [
            ...args,
            "--region",
            context.region ?? "us-east-1",
            ...["--zone", "security.example.com", "--first-operator-email", "owner@example.com"],
            ...["--state-retention-days", "30", "--watch-scope", "this-account"],
          ])}`,
          "  Setup finds the cluster when the Region has one, and the DNS zone in Route 53. Add --cluster to choose one.",
        ]
      : ["Next:", `  ${setup(undefined, args)}`];
  return [
    "Warden has no answers for this install yet.",
    ...(context?.terminal === false ? ["This command has no terminal to ask for setup answers."] : []),
    "For scripted setup, review the answers options with this help command.",
    `  ${shortCommand("help", "setup", ["answers"])}`,
    "",
    ...ASKED_KEYS.map((key) => `  ${flagFor(key).padEnd(24)} ${ANSWER_HINTS[key]}`),
    "  --hosting                ecs (Fargate, default) or eks (existing cluster). Choose --region for the install.",
    "",
    ...next,
  ];
}

export {
  ANSWER_KEYS,
  type AnswerKey,
  ASKED_KEYS,
  CONFIRMED_KEYS,
  DISCOVERED_KEYS,
  EXPERT_KEYS,
  FOUND_AT_ACT_KEYS,
  flagFor,
  OPTIONAL_ANSWER_KEYS,
  type OptionalAnswerKey,
} from "../model/setup-answer-options.js";
