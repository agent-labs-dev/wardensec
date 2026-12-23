// The model makers and inference-profile prefixes a models.lock id can carry, with no schema library: the checks
// function (src/checks) is a trust-path-style zip that holds no package, and it reads ids with these.

export const MODEL_MAKERS = ["anthropic", "openai", "amazon", "meta", "mistral"] as const;
export type ModelMakerName = (typeof MODEL_MAKERS)[number];

/** AWS's geographic inference-profile prefixes. */
export const GEO_PROFILE_PREFIXES = ["us", "us-gov", "eu", "apac", "au", "jp", "in"] as const;
export const PROFILE_PREFIXES = [...GEO_PROFILE_PREFIXES, "global"] as const;

const head = (id: string): string => id.split(".")[0] ?? "";

export function isGeoProfile(id: string): boolean {
  return (GEO_PROFILE_PREFIXES as readonly string[]).includes(head(id));
}

export function isProfile(id: string): boolean {
  return (PROFILE_PREFIXES as readonly string[]).includes(head(id));
}

/** The foundation-model id under a profile id; the id itself when it is not a profile. */
export function baseModelId(id: string): string {
  return isProfile(id) ? id.slice(id.indexOf(".") + 1) : id;
}

// The provider segment after any profile prefix; null for a maker this lock does not know.
export function makerOf(id: string): ModelMakerName | null {
  const maker = head(baseModelId(id));
  return (MODEL_MAKERS as readonly string[]).includes(maker) ? (maker as ModelMakerName) : null;
}
