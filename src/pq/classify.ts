import { z } from "zod";
import suiteFile from "./data/suite.json" with { type: "json" };
import tlsFile from "./data/tls.json" with { type: "json" };
import {
  type AlgorithmParameters,
  type CryptoChoice,
  type CryptoEvidence,
  CryptoEvidenceSchema,
  type CryptoUse,
} from "./evidence.js";

import { type Construction, construction, type ruleClass, type SuiteMatch, suiteSchema } from "./suite-schema.js";

export type { Construction, SuiteMatch } from "./suite-schema.js";
export type Fallback = "present" | "absent" | "unknown";
const suite = suiteSchema.parse(suiteFile);

const tls = z
  .strictObject({
    version: z.literal(1),
    groups: z.array(
      z.strictObject({
        name: z.string(),
        algorithm: z.string(),
        parameter: z.string(),
        construction,
        classicalComponent: z.string().optional(),
        comment: z.string(),
      }),
    ),
    policyNames: z.array(z.string()),
    adapters: z.array(
      z.strictObject({ id: z.string(), source: z.string().min(1), aliases: z.record(z.string(), z.string()) }),
    ),
  })
  .parse(tlsFile);

type SuiteRule = (typeof suite.rules)[number];
type SuiteMembership = "target" | "interim";
export interface AlgorithmResult {
  /** Strongest whole-choice match. Table memberships are retained independently. */
  readonly match: SuiteMatch;
  readonly construction: Construction;
  readonly memberships: readonly SuiteMembership[];
  /** Hybrid components are evaluated on their own functions and parameters. */
  readonly components?: {
    readonly postQuantum: AlgorithmResult;
    readonly classical: AlgorithmResult;
  };
  readonly reason?:
    | "malformed-evidence"
    | "missing-choice"
    | "indirect-evidence"
    | "unsupported-representation"
    | "unknown-parameters";
}

export interface EvidenceResult {
  readonly configured: {
    readonly choices: readonly AlgorithmResult[];
    readonly fallback: Fallback;
    readonly targetOnly: boolean;
    readonly reason?: AlgorithmResult["reason"];
  };
  readonly observed: AlgorithmResult & { readonly status: "observed" | "incomplete" | "unknown" };
  readonly providerLimitation: CryptoEvidence["providerLimitation"];
}

export const suiteVersion = suite.version;
export const tlsNamesVersion = tls.version;
/** Reference names only. Effective group sets must come from the policy read. */
export const elbPolicyNames: readonly string[] = Object.freeze(tls.policyNames);
export const tlsNamedGroups: readonly Readonly<(typeof tls.groups)[number]>[] = Object.freeze(
  tls.groups.map((group) => Object.freeze(group)),
);

/** Normalize specifically documented provider values before deriving general group evidence. */
export function normalizeTlsGroupName(adapterId: string, name: string): string {
  const aliases = tls.adapters.find(({ id }) => id === adapterId)?.aliases;
  return aliases && Object.hasOwn(aliases, name) ? (aliases[name] ?? name) : name;
}

const knownCurves = new Set(suite.curves.flatMap((row) => row.names));
const pCurves = new Map(Object.entries({ secp256r1: "P-256", secp384r1: "P-384", secp521r1: "P-521" }));
const pairingSystems = new Set(suite.pairing.flatMap((row) => row.names));

function unknown(reason: NonNullable<AlgorithmResult["reason"]>): AlgorithmResult {
  return { match: "unknown", construction: "unknown", memberships: [], reason };
}

function numericBits(parameter: string): number | undefined {
  const bits = Number(parameter);
  return Number.isSafeInteger(bits) && bits > 0 && String(bits) === parameter ? bits : undefined;
}

function matches(rule: SuiteRule, value: AlgorithmParameters): boolean {
  const { parameter, profile, application } = value;
  if (rule.profile !== undefined && rule.profile !== profile) return false;
  if (rule.application !== undefined && rule.application !== application) return false;
  if (rule.anyParameter === true) return true;
  if (rule.parameterProfile !== undefined && rule.parameterProfile === profile) return true;
  if (!parameter) return false;

  if (rule.registeredModp) return suite.modp.some(({ id, bits }) => id === value.groupId && bits === parameter);
  if (rule.recognisedPairing) return pairingSystems.has(parameter);
  if (rule.minimumBits !== undefined || rule.maximumBits !== undefined) {
    const bits = numericBits(parameter);
    return (
      bits !== undefined && bits >= (rule.minimumBits ?? 1) && bits <= (rule.maximumBits ?? Number.MAX_SAFE_INTEGER)
    );
  }
  if (rule.otherThan !== undefined) return knownCurves.has(parameter) && !rule.otherThan.includes(parameter);
  const byAlgorithm = rule.parametersByAlgorithm;
  return (
    rule.parameters?.includes(parameter) === true ||
    (byAlgorithm !== undefined &&
      Object.hasOwn(byAlgorithm, value.algorithm) &&
      byAlgorithm[value.algorithm]?.includes(parameter) === true)
  );
}

/** A flag takes priority over any suite claim, then target over interim, then below target and unlisted. */
const precedence: Readonly<Record<z.infer<typeof ruleClass>, number>> = {
  flagged: 5,
  target: 4,
  interim: 3,
  "below-target": 2,
  "not-listed": 1,
};

function assessAlgorithm(use: CryptoUse, evidence: AlgorithmParameters): AlgorithmResult {
  const value = pairingSystems.has(evidence.algorithm)
    ? { ...evidence, algorithm: "pairing-based", parameter: evidence.algorithm }
    : {
        ...evidence,
        parameter: evidence.parameter ? (pCurves.get(evidence.parameter) ?? evidence.parameter) : undefined,
      };
  const candidates = suite.rules.filter((rule) => rule.uses.includes(use) && rule.algorithms.includes(value.algorithm));
  const matched = candidates.filter((rule) => matches(rule, value));
  const classes = new Set(matched.map((rule) => rule.class));
  const memberships: SuiteMembership[] = [];
  if (classes.has("target")) memberships.push("target");
  if (classes.has("interim")) memberships.push("interim");
  const best = matched.reduce<SuiteRule | undefined>(
    (selected, rule) => (selected && precedence[selected.class] >= precedence[rule.class] ? selected : rule),
    undefined,
  );
  if (best) return { match: best.class, construction: best.construction, memberships };
  if (value.algorithm === "DH" && use === "key-establishment" && value.parameter && numericBits(value.parameter)) {
    return { match: "not-listed", construction: "classical", memberships: [] };
  }
  return { ...unknown("unknown-parameters"), construction: candidates[0]?.construction ?? "unknown" };
}

type Origin = Pick<NonNullable<CryptoEvidence["configured"]>, "protocol" | "protocolVersion" | "confidence">;

function assessChoice(use: CryptoUse, origin: Origin, choice: CryptoChoice, documentedGroups = false): AlgorithmResult {
  if (origin.confidence !== "direct" && !(documentedGroups && choice.kind === "tls-group"))
    return unknown("indirect-evidence");
  switch (choice.kind) {
    case "algorithm":
      if (use === "key-establishment" && origin.protocol !== "key-inventory")
        return unknown("unsupported-representation");
      return assessAlgorithm(use, choice);
    case "tls-group": {
      const version = origin.protocolVersion;
      if (use !== "key-establishment" || origin.protocol !== "TLS" || (version !== "1.2" && version !== "1.3")) {
        return unknown("unsupported-representation");
      }
      const group = tlsNamedGroups.find((entry) => entry.name === choice.name);
      if (!group) return unknown("unknown-parameters");
      if (version === "1.2" && group.construction !== "classical") return unknown("unsupported-representation");
      const result = assessAlgorithm(use, group);
      if (!group.classicalComponent) return result;
      const classical = assessAlgorithm(use, { algorithm: "ECDH", parameter: group.classicalComponent });
      return {
        match:
          result.match === "below-target" ? "below-target" : classical.match === "flagged" ? "flagged" : "not-listed",
        construction: "hybrid",
        memberships: [],
        components: { postQuantum: result, classical },
      };
    }
  }
}

function isTarget(result: AlgorithmResult): boolean {
  switch (result.match) {
    case "target":
      return true;
    case "below-target":
    case "interim":
    case "flagged":
    case "not-listed":
    case "unknown":
      return false;
  }
}

function fallbackFor(
  choices: readonly CryptoChoice[],
  results: readonly AlgorithmResult[],
  complete: boolean,
): Fallback {
  const known = new Map<string, AlgorithmResult>();
  choices.forEach((choice, index) => {
    const result = results[index];
    if (!result || result.match === "unknown") return;
    const key =
      choice.kind === "tls-group"
        ? JSON.stringify([choice.kind, choice.name])
        : JSON.stringify([
            choice.kind,
            choice.algorithm,
            choice.parameter,
            choice.profile,
            choice.groupId,
            choice.application,
          ]);
    known.set(key, result);
  });
  if (known.size > 1 && Array.from(known.values()).some((result) => !isTarget(result))) return "present";
  if (complete && known.size > 0 && results.every((result) => result.match !== "unknown")) return "absent";
  return "unknown";
}

/** Decode untrusted evidence once. A malformed input has no matching or observed claims. */
export function classifyEvidence(input: unknown): EvidenceResult {
  const decoded = CryptoEvidenceSchema.safeParse(input);
  if (!decoded.success) {
    const observationSupplied = typeof input === "object" && input !== null && Object.hasOwn(input, "observed");
    return {
      configured: { choices: [], fallback: "unknown", targetOnly: false, reason: "malformed-evidence" },
      observed: { ...unknown("malformed-evidence"), status: observationSupplied ? "incomplete" : "unknown" },
      providerLimitation: undefined,
    };
  }
  const { configured, observed, use, providerLimitation } = decoded.data;
  const offered = configured?.choices ?? [];
  const documentedGroups =
    configured?.confidence === "documented" &&
    configured.documentation !== undefined &&
    configured.policyName !== undefined;
  const choices = configured ? offered.map((choice) => assessChoice(use, configured, choice, documentedGroups)) : [];
  const fallback = fallbackFor(offered, choices, configured?.complete === true);
  const observedResult = observed?.selected
    ? assessChoice(use, observed, observed.selected)
    : unknown("missing-choice");
  return {
    configured: { choices, fallback, targetOnly: fallback === "absent" && choices.every(isTarget) },
    observed: {
      ...observedResult,
      status: !observed ? "unknown" : observed.confidence === "direct" ? "observed" : "incomplete",
    },
    providerLimitation,
  };
}
