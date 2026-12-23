import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import { RELEASE_FILES, STACK_NAMES } from "../install/contract.js";
import { GLOBAL_REGION, type Sha256Hex, sha256Hex } from "../model/primitives.js";
import { canonicalJson } from "../normalise/canonical.js";
import { fileMatches } from "../release/files.js";
import { type Act, ActManifestBody, CostLine, Disclosure, regionCost } from "./act.js";
import { ANSWER_KEYS } from "./answers.js";
import type { LocalRelease } from "./gate-client.js";
import {
  DERIVED_SOURCES,
  IMAGE_SOURCES,
  KEPT_SOURCE,
  type KeptSource,
  READ_SOURCES,
  RELEASE_SOURCES,
} from "./sources.js";

// Where a parameter's value comes from.
export type { ParameterSource } from "./sources.js";

import type { ParameterSource } from "./sources.js";

// The catalogue. A release cannot know which account or which region it will be installed into, so acts.json carries
// the SOURCE of each — "the session's region", "the global region", "the stack's key" — and never a value.

export const ACTS_FILE = "acts.json";

// A06c has a third letter, and A05e and A11e stand in for A05 and A11 on ECS (the catalogue of record).
const ActId = z.string().regex(/^A[0-9]{2}(b|c|e)?$/);
// R1..R14 are the install checklist.
const RowId = z.string().regex(/^(?:R(?:0[bcde]?|[1-9]|1[0-4])|P0)$/);
const Sentence = z.string().min(1).max(400);
const StackNameKey = z.enum(["address", "cluster", "defend", "edge", "hub", "hubGlobal", "runtime"]);
const RegionSource = z.enum(["session", "global"]);

// The catalogue's own shape.
export const CatalogueStack = z.strictObject({
  nameKey: StackNameKey,
  templateFile: z.string().refine((f) => (RELEASE_FILES as readonly string[]).includes(f), "expected a release file"),
  templateSha256: z.string().regex(/^[0-9a-f]{64}$/),
  region: RegionSource,
  capabilities: z.array(z.enum(["CAPABILITY_IAM", "CAPABILITY_NAMED_IAM"])).max(2),
  parameters: z
    .array(
      z.strictObject({
        name: z.string().regex(/^[A-Za-z][A-Za-z0-9]{0,254}$/, "expected a CloudFormation parameter name"),
        from: z.union([
          z.enum(ANSWER_KEYS),
          z.enum(IMAGE_SOURCES),
          z.enum(RELEASE_SOURCES),
          z.enum(DERIVED_SOURCES),
          z.enum(READ_SOURCES),
          z.custom<KeptSource>(
            (v) => typeof v === "string" && KEPT_SOURCE.test(v),
            "expected a kept.<stack>.<parameter> source",
          ),
        ]),
      }),
    )
    .max(80),
  // Parameters the operator supplies with --parameter for this one act.
  typed: z
    .array(z.string().regex(/^[A-Za-z][A-Za-z0-9]{0,254}$/, "expected a CloudFormation parameter name"))
    .max(10)
    .optional(),
  // Values that are what the act IS, in the same closed character set as names, so none slips past the card.
  fixed: z
    .record(
      z.string().regex(/^[A-Za-z][A-Za-z0-9]{0,254}$/, "expected a CloudFormation parameter name"),
      z.string().max(256),
    )
    .optional(),
  defaults: z
    .record(
      z.string().regex(/^[A-Za-z][A-Za-z0-9]{0,254}$/, "expected a CloudFormation parameter name"),
      z.string().max(256),
    )
    .optional(),
  planRules: z.record(z.string().regex(/^[A-Za-z][A-Za-z0-9]{0,254}$/), Sentence).optional(),
  noDryRun: z.literal(true).optional(),
});

export type QuoteHosting = "eks" | "ecs";
export type QuoteDns = "elsewhere" | "route53-here";

export function priceProfile(
  hosting: QuoteHosting,
  dns: QuoteDns,
  defend: boolean,
  region: string,
  reuseEndpoints: boolean,
  footprint: "standard" | "small" = "standard",
): string {
  const network =
    hosting === "ecs" && footprint === "small"
      ? "ecs-small"
      : hosting === "eks" && reuseEndpoints
        ? "eks-reuse"
        : hosting;
  return `${region === GLOBAL_REGION ? "global" : "regional"}/${network}/${dns}/${defend ? "defend" : "watch"}`;
}

// Current releases carry quantities. Older releases carried a quote as well.
const ScheduledLine = CostLine.options[0].omit({ usdPerMonth: true }).required({ priceGroups: true });
const CatalogueCosts = z.array(z.union([ScheduledLine, CostLine])).max(40);
type PricedVariant = { profiles: string[]; cost: CostLine[] };

function pricedLines(lines: z.infer<typeof CatalogueCosts>, region: string): CostLine[] {
  return lines.map((line) => ("usdPerMonth" in line ? line : regionCost({ ...line, usdPerMonth: 0 }, region)));
}

const CostVariant = z.strictObject({
  profiles: z
    .array(
      z.string().regex(/^(global|regional)\/(eks|eks-reuse|ecs|ecs-small)\/(elsewhere|route53-here)\/(watch|defend)$/),
    )
    .min(1)
    .max(32),
  cost: CatalogueCosts,
});

export const CatalogueAct = z.strictObject({
  id: z.union([ActId, z.literal("A11e close")]),
  title: z.string().min(1).max(80),
  kind: z.enum(["stack", "handoff", "local"]),
  purpose: Sentence,
  who: Sentence.optional(),
  cardNotes: z.array(Sentence).min(1).max(4).optional(),
  stack: CatalogueStack.optional(),
  needs: z.array(ActId).max(20),
  because: z.array(Sentence).max(20),
  optional: z.boolean(),
  verifiedBy: RowId,
  disclosure: Disclosure.extend({ cost: CatalogueCosts }),
  costVariants: z.array(CostVariant).max(24).optional(),
});
export type CatalogueAct = z.infer<typeof CatalogueAct>;

export const CatalogueHosting = z.union([z.tuple([z.literal("ecs")]), z.tuple([z.literal("ecs"), z.literal("eks")])]);

export const MEASURED_TIMING = {
  setup: "journal outcome: act_id, started, finished, duration_ms, outcome; optional plan_sha256 and refusal",
  upgrade: "elapsed milliseconds in apply and readback during the completed invocation",
} as const;

export const CatalogueBody = z.strictObject({
  v: z.literal(1),
  release: z.string().min(1).max(63),
  hosting: CatalogueHosting.optional(),
  measured_timing: z
    .strictObject({
      setup: z.literal(MEASURED_TIMING.setup),
      upgrade: z.literal(MEASURED_TIMING.upgrade),
    })
    .optional(),
  acts: z.array(CatalogueAct).min(1).max(64),
});
export const CatalogueFile = CatalogueBody.extend({ sha256: z.string().regex(/^[0-9a-f]{64}$/) });
export type CatalogueFile = z.infer<typeof CatalogueFile>;

// The same hash tools/acts.ts takes, and the same one the capability manifest takes of itself: sha256 over RFC 8785
// canonical JSON of the body without its own sha256 field.
export function catalogueSha256(body: z.infer<typeof CatalogueBody>): Sha256Hex {
  return sha256Hex(canonicalJson(JSON.parse(JSON.stringify(body)) as never));
}

export interface BoundCatalogue {
  readonly ecsClose?: CatalogueAct;
  release: string;
  sha256: Sha256Hex;
  acts: readonly Act[];
  costVariants?: ReadonlyMap<string, PricedVariant[]>;
  defendCosts?: ReadonlyMap<string, CostLine[]>;
  // The Region the quoted lines were priced in, when setup priced them for an install.
  priceRegion?: string;
  // The file each act's template is published as, and the digest this release recorded for it.
  templates: ReadonlyMap<string, { file: string; sha256: Sha256Hex; planRules?: Readonly<Record<string, string>> }>;
  // Which answer fills which parameter of which act. The card prints the provenance of every value it submits.
  parameters: ReadonlyMap<string, readonly { name: string; from: ParameterSource }[]>;
  // Parameters this act expects the operator to type with --parameter. An act that names one and is given no value for
  // it is refused before a change set is made, with the flag named, rather than after an act id is typed.
  typed: ReadonlyMap<string, readonly string[]>;
  // Values the act itself decides.
  fixed: ReadonlyMap<string, Readonly<Record<string, string>>>;
  defaults: ReadonlyMap<string, Readonly<Record<string, string>>>;
  // What the act is FOR, and for a hand-off who must do it.
  notes: ReadonlyMap<
    string,
    { purpose: string; who?: string; cardNotes?: readonly string[]; because: readonly string[] }
  >;
}

export type CatalogueLoad = { ok: true; catalogue: BoundCatalogue } | { ok: false; lines: readonly string[] };

function refuse(...lines: string[]): CatalogueLoad {
  return { ok: false, lines };
}

export interface BindInput {
  // The operator's own session, as AWS reported it — never as a profile or a config file named it.
  account: string;
  region: string;
  // The release's recorded acts.json hash, when the operator has it; absent, the file is checked against itself only.
  expectSha256?: string;
}

// Where the catalogue lives in the image: beside the entry point that reads it, inside the setup tree, which is the one
// directory the setup process's own permission flags grant it (src/cli/mode.ts SETUP_FS_READ).
export function defaultCataloguePath(): string {
  return join(dirname(fileURLToPath(import.meta.url)), ACTS_FILE);
}

export function parseCatalogue(text: string): { ok: true; file: CatalogueFile } | { ok: false; lines: string[] } {
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    return { ok: false, lines: [`${ACTS_FILE} is not JSON. This image's step catalog is damaged.`] };
  }
  const parsed = CatalogueFile.safeParse(raw);
  if (!parsed.success) {
    const first = parsed.error.issues[0];
    const where = first?.path.map(String).join(".") || "<root>";
    return {
      ok: false,
      lines: [
        `${ACTS_FILE} is not a step catalog: ${where} — ${first?.message ?? "unexpected shape"}.`,
        "Warden will not render a step summary from a catalog it could not parse: a field that is missing from the file is",
        "a sentence that would be missing from what you are about to approve.",
      ],
    };
  }
  return { ok: true, file: parsed.data };
}

// The stack name for one act, from the install contract's own table. A name is never read out of the catalogue.
function stackNameFor(key: z.infer<typeof StackNameKey>): string {
  return STACK_NAMES[key];
}

export function bindCatalogue(file: CatalogueFile, input: BindInput): CatalogueLoad {
  const { sha256, ...body } = file;
  const recomputed = catalogueSha256(body);
  if (recomputed !== sha256) {
    return refuse(
      `${ACTS_FILE} does not hash to the sha256 it carries.`,
      `  the file says   ${sha256}`,
      `  its content is  ${recomputed}`,
      "Something changed the words on the step summaries after they were built. Nothing will be shown and nothing run.",
    );
  }
  if (input.expectSha256 !== undefined && input.expectSha256 !== recomputed) {
    return refuse(
      "This image's step catalog is not the one the release records.",
      `  the release records  ${input.expectSha256}`,
      `  this image carries   ${recomputed}`,
      "The words on a step summary are covered by the same review the powers are. Warden will not show you a step summary from",
      "a catalog that review did not cover.",
    );
  }

  const acts: Act[] = [];
  const costVariants = new Map<string, PricedVariant[]>();
  const templates = new Map<
    string,
    { file: string; sha256: Sha256Hex; planRules?: Readonly<Record<string, string>> }
  >();
  const parameters = new Map<string, readonly { name: string; from: ParameterSource }[]>();
  const typed = new Map<string, readonly string[]>();
  const fixed = new Map<string, Readonly<Record<string, string>>>();
  const defaults = new Map<string, Readonly<Record<string, string>>>();
  const notes = new Map<
    string,
    { purpose: string; who?: string; cardNotes?: readonly string[]; because: readonly string[] }
  >();
  // Close is a checkpoint in the approved walk, never a second independent stack command.
  const ecsClose = file.acts.find((entry) => entry.id === "A11e close");
  for (const entry of file.acts) {
    if (entry === ecsClose) continue;
    const stack = entry.stack;
    const priceRegion = stack?.region === "global" ? GLOBAL_REGION : input.region;
    const bound = {
      id: entry.id,
      title: entry.title,
      kind: entry.kind,
      ...(stack === undefined
        ? {}
        : {
            stack: {
              name: stackNameFor(stack.nameKey),
              templateFile: stack.templateFile,
              region: stack.region === "global" ? GLOBAL_REGION : input.region,
              account: input.account,
              capabilities: stack.capabilities,
              ...(stack.noDryRun === undefined ? {} : { noDryRun: stack.noDryRun }),
            },
          }),
      needs: entry.needs,
      optional: entry.optional,
      verifiedBy: entry.verifiedBy,
      disclosure: { ...entry.disclosure, cost: pricedLines(entry.disclosure.cost, priceRegion) },
    };
    const parsed = ActManifestBody.shape.acts.element.safeParse(bound);
    if (!parsed.success) {
      const first = parsed.error.issues[0];
      const where = first?.path.map(String).join(".") || "<root>";
      return refuse(
        `${entry.id} in ${ACTS_FILE} is not a step this build can run: ${where} — ${first?.message ?? "unexpected shape"}.`,
        "Nothing has been shown and nothing has been run.",
      );
    }
    acts.push(parsed.data as Act);
    if (entry.costVariants !== undefined)
      costVariants.set(
        entry.id,
        entry.costVariants.map((v) => ({ profiles: v.profiles, cost: pricedLines(v.cost, priceRegion) })),
      );
    notes.set(entry.id, {
      purpose: entry.purpose,
      ...(entry.who === undefined ? {} : { who: entry.who }),
      ...(entry.cardNotes === undefined ? {} : { cardNotes: entry.cardNotes }),
      because: entry.because,
    });
    if (stack !== undefined) {
      templates.set(entry.id, {
        file: stack.templateFile,
        sha256: stack.templateSha256,
        ...(stack.planRules && { planRules: stack.planRules }),
      });
      parameters.set(entry.id, stack.parameters);
      if (stack.typed !== undefined) typed.set(entry.id, stack.typed);
      if (stack.fixed !== undefined) fixed.set(entry.id, stack.fixed);
      if (stack.defaults !== undefined) defaults.set(entry.id, stack.defaults);
    }
  }
  return {
    ok: true,
    catalogue: {
      priceRegion: input.region,
      ...(ecsClose ? { ecsClose } : {}),
      costVariants,
      release: file.release,
      sha256: recomputed,
      acts,
      templates,
      parameters,
      typed,
      fixed,
      defaults,
      notes,
    },
  };
}

export interface CatalogueIo {
  exists(file: string): boolean;
  read(file: string): string;
}

export function nodeCatalogueIo(): CatalogueIo {
  return { exists: (file) => existsSync(file), read: (file) => readFileSync(file, "utf8") };
}

/**
 * The catalogue describes the source templates. The release builder pins code
 * archives after the setup image and its catalogue are built. Use the exact
 * deployment digests only when the verified release carries this catalogue.
 */
export function bindReleaseTemplates(catalogue: BoundCatalogue, release: LocalRelease | undefined): BoundCatalogue {
  if (release === undefined || release.verified.text.release !== catalogue.release) return catalogue;
  const files = new Map(release.verified.text.files.map((file) => [file.name, file]));
  const listed = files.get(ACTS_FILE);
  const bytes = release.read(ACTS_FILE);
  if (!listed || !bytes || !fileMatches(ACTS_FILE, bytes, listed)) return catalogue;
  const parsed = parseCatalogue(Buffer.from(bytes).toString("utf8"));
  if (!parsed.ok) return catalogue;
  const { sha256, ...body } = parsed.file;
  if (sha256 !== catalogue.sha256 || catalogueSha256(body) !== sha256 || body.release !== catalogue.release)
    return catalogue;

  const templates = new Map(catalogue.templates);
  for (const [id, template] of templates) {
    const deployed = files.get(template.file);
    if (deployed !== undefined) templates.set(id, { ...template, sha256: deployed.sha256 });
  }
  return { ...catalogue, templates };
}

export function loadCatalogue(path: string, input: BindInput, io: CatalogueIo = nodeCatalogueIo()): CatalogueLoad {
  let text: string;
  try {
    text = io.read(path);
  } catch {
    return refuse(
      `This image carries no step catalog at ${path}.`,
      "There is nothing to show you and nothing to approve. An image whose setup tree has no acts.json was built",
      "without `npx tsx tools/acts.ts --out setup-dist/setup/acts.json`, and the steps it would have listed are not",
      "missing from AWS — they are missing from this image.",
    );
  }
  const parsed = parseCatalogue(text);
  if (!parsed.ok) return { ok: false, lines: parsed.lines };
  return bindCatalogue(parsed.file, input);
}
