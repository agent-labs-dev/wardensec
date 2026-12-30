import { closeSync, constants, fstatSync, openSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import { commandLines } from "../cli/terminal.js";
import { DEFAULT_FOOTPRINT_SIZE, FOOTPRINT_SIZES, type FootprintSize } from "../install/footprint-size.js";
import { ECS_KUBERNETES_LINE } from "../model/hosting-words.js";
import { quoteCommandArgument, ROOT_TRUST_HINT, releaseCommand, shortCommand } from "../release/command.js";
import { fileMatches } from "../release/files.js";
import {
  ANSWER_KEYS,
  AnswersV2,
  answersPath,
  EksAnswersV2,
  flagFor,
  HOSTING_ANSWERS_VERSION,
  needsExpert,
  normalizeAnswer,
  OPTIONAL_ANSWER_KEYS,
  parseSavedAnswers,
  repairZone,
  setConflict,
  WATCH_SCOPE_CHOICES,
  WATCH_SCOPE_QUESTION,
  type WatchScope,
  watchScopeAnswerCommands,
  zoneLengthIssue,
} from "./answers.js";
import { ACTS_FILE, CatalogueHosting } from "./catalogue.js";
import { APPROVE_PLAN_LABEL, withSourceProfile } from "./command-lines.js";
import type { LocalRelease } from "./gate-client.js";
import type { JournalIo } from "./journal.js";
import { laterAnswer } from "./zone-answer.js";

export const Hosting = z.enum(["eks", "ecs"]);
export const DEFAULT_HOSTING = "ecs";

/** The signed catalogue admits EKS only after the shared network, controller identity and Pod Identity tagging checks pass. */
export function releaseOffersEks(release: LocalRelease | undefined): boolean {
  if (release === undefined) return false;
  const text = release.verified.text;
  const entry = text.files.find(({ name }) => name === ACTS_FILE);
  const bytes = release.read(ACTS_FILE);
  if (entry === undefined || bytes === null || !fileMatches(ACTS_FILE, bytes, entry)) return false;
  try {
    const declaration = z.object({ release: z.literal(text.release), hosting: CatalogueHosting });
    const parsed = declaration.safeParse(JSON.parse(Buffer.from(bytes).toString("utf8")));
    return parsed.success && parsed.data.hosting[1] === "eks";
  } catch {
    return false;
  }
}
// Choosing where Warden runs does not enroll any Kubernetes clusters for Watch.
export const EcsAnswers = AnswersV2.omit({
  cluster: true,
  nodeGroupName: true,
  nodeRoleArn: true,
  wardensecSourceAddressPrefix: true,
}).extend({
  v: z.literal(HOSTING_ANSWERS_VERSION),
  hosting: z.literal("ecs"),
  footprintSize: z.enum(FOOTPRINT_SIZES).optional(),
  // A local ECS plan can be saved without looking up where DNS is served.
  whereDnsLives: AnswersV2.shape.whereDnsLives.optional(),
});
export type EcsAnswers = z.infer<typeof EcsAnswers>;

export function parseEcsAnswersDraft(
  heldRaw: Record<string, unknown> | undefined,
  answers: Readonly<Record<string, unknown>>,
  sets: readonly { readonly key: string; readonly value: string }[],
  expert: boolean,
):
  | { readonly ok: true; readonly data: EcsAnswers }
  // `incomplete` is the draft itself, carried out only when nothing in it is wrong and a question is still unanswered.
  | {
      readonly ok: false;
      readonly usage?: true;
      readonly lines: readonly string[];
      readonly incomplete?: Readonly<Record<string, unknown>>;
    } {
  // A key given as a flag and with --set, with two values, is refused as on EKS, never decided by order.
  const conflict = setConflict(Object.entries(answers), sets);
  if (conflict !== null) return { ok: false, usage: true, lines: [conflict] };
  const overrides = [...Object.keys(answers), ...sets.map(({ key }) => key)];
  if (!expert && overrides.some((key) => needsExpert(key))) {
    return { ok: false, usage: true, lines: ["Defaults require --expert. Nothing was written."] };
  }
  const typed: Record<string, unknown> = { ...answers };
  for (const { key, value } of sets) {
    if (key === "v" || key === "hosting") {
      return { ok: false, lines: ["Hosting changes require a separate Warden data directory. Nothing was written."] };
    }
    Object.assign(typed, { [key]: laterAnswer(key, typed[key], value) });
  }
  const draft: Record<string, unknown> = { ...heldRaw, ...typed, v: HOSTING_ANSWERS_VERSION, hosting: "ecs" };
  // Once per key, however often it was typed: a second pass would drop a second trailing dot.
  for (const key of new Set(overrides)) {
    if (typeof draft[key] === "string") draft[key] = normalizeAnswer(key, draft[key]);
  }
  const validated = EcsAnswers.safeParse(draft);
  if (validated.success) return { ok: true, data: validated.data };
  const lines: string[] = [];
  for (const issue of validated.error.issues) {
    if (issue.code === "unrecognized_keys") {
      for (const key of issue.keys) {
        const known = [...ANSWER_KEYS, ...OPTIONAL_ANSWER_KEYS].some((k) => k === key);
        lines.push(
          known
            ? `ECS does not accept ${key}: omit ${flagFor(key)} or --set ${key}.`
            : "Unknown ECS answer: remove the unrecognized --set key.",
        );
      }
      continue;
    }
    const key = issue.path[0];
    if (key === "zone" && issue.code === "too_big") {
      lines.push(`Invalid zone. ${issue.message}. Set ${flagFor(key)}.`);
    } else if (key === "footprintSize") {
      lines.push("Invalid ECS capacity. Use --footprint-size small or --footprint-size standard.");
    } else if (typeof key === "string" && [...ANSWER_KEYS, ...OPTIONAL_ANSWER_KEYS].some((k) => k === key)) {
      const flag = (needsExpert(key) ? "--expert " : "") + flagFor(key);
      lines.push(`${Object.hasOwn(draft, key) ? "Invalid" : "Missing"} ${key}: set ${flag}.`);
    } else {
      lines.push("Remove answers that ECS hosting does not accept.");
    }
  }
  lines.push("Nothing was written.");
  const incomplete = validated.error.issues.every(
    ({ path: [key] }) => typeof key === "string" && !Object.hasOwn(draft, key),
  );
  return { ok: false, lines, ...(incomplete ? { incomplete: draft } : {}) };
}
const EksAnswers = EksAnswersV2.extend({ v: z.literal(HOSTING_ANSWERS_VERSION), hosting: z.literal("eks") });
const OldEksAnswers = EksAnswers.omit({ watchScope: true });
const OldEcsAnswers = EcsAnswers.omit({ watchScope: true });
export const HostingAnswers = z.discriminatedUnion("hosting", [EksAnswers, EcsAnswers]);

/** Said when ECS hosting is chosen and no ECS answers are saved yet. Nothing reaches AWS. */
export const ecsAnswersFirst = (release?: string, region?: string, profile?: string): readonly string[] => {
  const short = release === undefined || release.startsWith("<");
  const answers = withSourceProfile(
    short ? shortCommand("setup", "answers") : releaseCommand("setup", "answers", [], release),
    profile,
  );
  const go = withSourceProfile(
    short ? shortCommand("setup", "go") : releaseCommand("setup", "go", [], release),
    profile,
  );
  return [
    "Warden runs on Fargate in its own VPC.",
    ECS_KUBERNETES_LINE,
    "ECS capacity defaults to standard. Save small with `--footprint-size small`.",
    "Example only. Replace the Region, domain, DNS choice, email, retention and scope.",
    "Save your answers first:",
    `  ${answers} --region ${quoteCommandArgument(region ?? "us-east-1")} --zone security.example.com --where-dns-lives elsewhere --first-operator-email owner@example.com --state-retention-days 30 --watch-scope this-account`,
    APPROVE_PLAN_LABEL,
    `  ${go}`,
    ...(short
      ? [
          "To pin the answers command to a release, use this prefix with your verified root hash and release name.",
          `  # ${releaseCommand("setup", "answers")}`,
        ]
      : []),
    "This command made no AWS calls.",
  ];
};

/** The saved choices as read by the answers command. */
export function ecsAnswerReadback(
  saved: z.infer<typeof HostingAnswers>,
  path: string,
  release?: string,
  profile?: string,
  columns = 80,
): string[] {
  return [
    `ECS answers saved at ${path}:`,
    ...Object.entries({ footprintSize: DEFAULT_FOOTPRINT_SIZE, ...saved }).flatMap(([key, value]) =>
      key === "v"
        ? []
        : [`  ${key.padEnd(16)} ${key === "watchScope" ? WATCH_SCOPE_CHOICES[saved.watchScope] : value}`],
    ),
    ...ecsPlanLines(saved, release, profile, columns).slice(2),
  ];
}

/** What the saved ECS answers say, and the walk they lead to. */
export function ecsPlanLines(
  saved: {
    region: string;
    zone: string;
    stateRetentionDays: string;
    footprintSize?: FootprintSize | undefined;
    watchScope: WatchScope;
  },
  release?: string,
  profile?: string,
  columns = 80,
): string[] {
  const go = withSourceProfile(releaseCommand("setup", "go", [], release), profile);
  return [
    `ECS answers saved: region ${saved.region}; DNS name ${saved.zone}; retention ${saved.stateRetentionDays} days; capacity ${saved.footprintSize ?? DEFAULT_FOOTPRINT_SIZE}.`,
    `Watch scope: ${WATCH_SCOPE_CHOICES[saved.watchScope]}.`,
    ...((saved.footprintSize ?? DEFAULT_FOOTPRINT_SIZE) === "standard"
      ? [`For one low-volume account, use ${shortCommand("setup", "answers")} --footprint-size small.`]
      : []),
    "Review the plan to set up the install service and release, build Warden's network, hub and console endpoint, and start Warden on Fargate.",
    ...commandLines(`AWS_REGION=${quoteCommandArgument(saved.region)} ${go}`, columns, "  "),
  ];
}

/** Said before every ECS walk and ECS step that reaches AWS. */
export const ECS_STEP_WARNING =
  "ECS hosting: Warden runs on Fargate in a network of its own. The stacks these steps create cost money while they stand; Review `warden uninstall` for the removal preview and what stays behind.";

/** A command the ECS install does not run in this build, said before any credential. */
export function ecsNotHereLines(command: string): string[] {
  if (command === "handoff")
    return [
      `The ${command} command is EKS only. It does not run on an ECS install in this build. Nothing was changed.`,
    ];
  return [
    `\`warden ${command === "walk" ? "setup" : command}\` does not run on an ECS install in this build, and nothing was changed.`,
    `Run \`${releaseCommand("setup")}\` to see the steps for this ECS install. ${ROOT_TRUST_HINT}`,
  ];
}

/** A step EKS walks and ECS does not. */
export function ecsNotOfferedLine(id: string): string {
  const instead =
    id === "A05"
      ? " A05e builds Warden's ECS network instead."
      : id === "A11"
        ? " A11e starts Warden on ECS instead."
        : "";
  return `${id} is not a step of an ECS install: Warden runs in no Kubernetes cluster.${instead} Nothing was read and nothing was changed.`;
}

export const hostingPath = (dir: string): string => join(dir, "hosting.json");
const Selection = z.object({ v: z.literal(1), hosting: Hosting }).strict();

function readLocal(file: string, io?: JournalIo): string | undefined {
  if (io) return io.exists(file) ? io.read(file) : undefined;
  let fd: number;
  try {
    fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw err;
  }
  try {
    if (!fstatSync(fd).isFile()) throw new Error("Expected a regular planning file");
    return readFileSync(fd, "utf8");
  } finally {
    closeSync(fd);
  }
}

/** An existing unreadable or unrecognized file is never treated as a fresh install. */
export function heldHosting(
  dir: string,
  io?: JournalIo,
  replacementZone?: unknown,
): { hosting?: "eks" | "ecs"; raw?: Record<string, unknown>; missingAnswers?: string; invalid?: true; issue?: string } {
  try {
    let hosting: "eks" | "ecs" | undefined;
    const marker = readLocal(hostingPath(dir), io);
    if (marker !== undefined) {
      const selection = Selection.safeParse(JSON.parse(marker));
      if (!selection.success) return { invalid: true };
      hosting = selection.data.hosting;
    }
    const file = answersPath(dir);
    const answers = readLocal(file, io);
    if (answers === undefined) return { hosting };
    const raw: unknown = JSON.parse(answers);
    if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return { invalid: true };
    const held = raw as Record<string, unknown>;
    const chosen = held.v === 1 || held.v === 2 ? "eks" : held.v === 3 ? held.hosting : undefined;
    if (!Hosting.safeParse(chosen).success || (hosting !== undefined && hosting !== chosen)) return { invalid: true };
    // Keep the original for the DNS lock comparison, even during repair.
    const draft = repairZone(held, replacementZone);
    const issue = zoneLengthIssue(draft.zone);
    if (issue) return { invalid: true, issue };
    if (chosen === "eks") {
      const read = parseSavedAnswers(file, draft);
      if (!read.ok) {
        if (
          read.partial === undefined ||
          (held.v === HOSTING_ANSWERS_VERSION && !OldEksAnswers.safeParse(draft).success)
        )
          return { invalid: true };
        return { raw: held, hosting: "eks", missingAnswers: read.message };
      }
    } else if (!HostingAnswers.safeParse(draft).success) {
      if (!OldEcsAnswers.safeParse(draft).success) return { invalid: true };
      return {
        raw: held,
        hosting: "ecs",
        missingAnswers: [
          "This ECS answer file is missing only the Watch scope.",
          WATCH_SCOPE_QUESTION,
          ...watchScopeAnswerCommands("ecs"),
        ].join("\n"),
      };
    }
    return { raw: held, hosting: chosen as "eks" | "ecs" };
  } catch {
    return { invalid: true };
  }
}
