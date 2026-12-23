// How Bedrock serves each model models.lock allows, with no schema library (the checks function's zip holds no package):
// in-region on demand in some regions, through system-defined geographic inference profiles, and through a global
// profile. models.lock `serving` holds the table, from each model's AWS model card; the kernel's copy
// (kernel/data/model-serving.json) is held equal to it by src/llm/agent-models.test.ts.
//
// A geographic profile's destination regions depend on the region it is called from, and AWS says never to infer them
// from the prefix: the table is keyed by source region, and the geography of a region is read from the table, never
// guessed from the region's name. A global profile routes to any commercial region; it is offered only when a keeper
// signed agents.allow_global_profile.

export interface GlobalProfile {
  readonly id: string;
  /** The regions it may be called from. */
  readonly sources: readonly string[];
}

export interface ServedModel {
  /** The regions that serve the bare id in-region on demand. */
  readonly on_demand: readonly string[];
  /** Why a model with no profile is still callable: required when `profiles` is empty. */
  readonly reason?: string;
  /** Each geographic profile id: source region to the destination regions it routes to from there. */
  readonly profiles: Readonly<Record<string, Readonly<Record<string, readonly string[]>>>>;
  readonly global: GlobalProfile | null;
  /** Its Bedrock lifecycle when the lock was pinned; a Legacy model has an end-of-life date. */
  readonly lifecycle: { readonly state: "active" | "legacy"; readonly eol: string | null };
}

/** Base model id to how it is served. */
export type Serving = Readonly<Record<string, ServedModel>>;

export type Route =
  | { readonly kind: "in_region"; readonly invoke: string; readonly base: string }
  | { readonly kind: "geo"; readonly invoke: string; readonly base: string; readonly destinations: readonly string[] }
  | { readonly kind: "global"; readonly invoke: string; readonly base: string };

export type RouteAnswer =
  | { readonly ok: true; readonly route: Route }
  | { readonly ok: false; readonly sentence: string };

const byteOrder = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/** The base model of a base id or of one of its profile ids; null for an id the table does not hold. */
export function baseOf(serving: Serving, id: string): string | null {
  if (Object.hasOwn(serving, id)) return id;
  for (const [base, m] of Object.entries(serving)) {
    if (Object.hasOwn(m.profiles, id) || m.global?.id === id) return base;
  }
  return null;
}

/** Every id a model may be called by: the bare id, its geographic profiles, then its global profile. */
export function idsOf(serving: Serving, base: string): string[] {
  const m = serving[base];
  if (m === undefined) return [];
  return [base, ...Object.keys(m.profiles).sort(byteOrder), ...(m.global === null ? [] : [m.global.id])];
}

/** Whether the bare id is served in-region on demand nowhere: only a profile can call it. */
export function profileOnly(serving: Serving, base: string): boolean {
  return (serving[base]?.on_demand.length ?? 0) === 0;
}

/** The geographic profile of `base` that may be called from `region`, or null. */
export function profileFor(serving: Serving, base: string, region: string): string | null {
  const m = serving[base];
  if (m === undefined) return null;
  return Object.keys(m.profiles).find((p) => Object.hasOwn(m.profiles[p] ?? {}, region)) ?? null;
}

/** The geography a region's calls stay in: the prefix of a geographic profile the table serves from it, or null. */
export function geographyOf(serving: Serving, region: string): string | null {
  const found = new Set<string>();
  for (const m of Object.values(serving)) {
    for (const [p, sources] of Object.entries(m.profiles)) {
      if (Object.hasOwn(sources, region)) found.add(p.split(".")[0] as string);
    }
  }
  return [...found].sort(byteOrder)[0] ?? null;
}

function useInstead(serving: Serving, base: string, region: string, allowGlobal: boolean): string {
  const geo = profileFor(serving, base, region);
  if (geo !== null) return `use ${geo}`;
  const g = serving[base]?.global;
  if (g?.sources.includes(region)) {
    return allowGlobal
      ? `use ${g.id}`
      : `only ${g.id} serves it from ${region}, and it needs a signed agents.allow_global_profile`;
  }
  return `no profile serves it from ${region}; choose another model`;
}

/**
 * The call an id makes from `region`: the bare id where the region serves it on demand, a geographic profile from one
 * of its source regions, or the global profile when allowed. Anything else is refused with a sentence naming the
 * profile to use.
 */
export function routeOf(serving: Serving, id: string, region: string, allowGlobal: boolean): RouteAnswer {
  const base = baseOf(serving, id);
  if (base === null) return { ok: false, sentence: `${id} is not a model this release knows.` };
  const m = serving[base] as ServedModel;
  if (id === base) {
    if (m.on_demand.includes(region)) return { ok: true, route: { kind: "in_region", invoke: id, base } };
    return {
      ok: false,
      sentence: `${id} is not served on demand in ${region}; it is called through an inference profile: ${useInstead(serving, base, region, allowGlobal)}.`,
    };
  }
  if (m.global?.id === id) {
    if (!allowGlobal)
      return {
        ok: false,
        sentence: `${id} routes calls to any region and needs a signed agents.allow_global_profile.`,
      };
    if (!m.global.sources.includes(region))
      return {
        ok: false,
        sentence: `${id} cannot be called from ${region}: ${useInstead(serving, base, region, false)}.`,
      };
    return { ok: true, route: { kind: "global", invoke: id, base } };
  }
  const destinations = m.profiles[id]?.[region];
  if (destinations === undefined)
    return {
      ok: false,
      sentence: `${id} cannot be called from ${region}: ${useInstead(serving, base, region, allowGlobal)}.`,
    };
  return { ok: true, route: { kind: "geo", invoke: id, base, destinations } };
}

/** The call a base model makes from `region` when nobody chose an id: in-region, else the region's geo, else global. */
export function preferredRoute(serving: Serving, base: string, region: string, allowGlobal: boolean): RouteAnswer {
  const m = serving[base];
  if (m === undefined) return { ok: false, sentence: `${base} is not a model this release knows.` };
  if (m.on_demand.includes(region)) return routeOf(serving, base, region, allowGlobal);
  const geo = profileFor(serving, base, region);
  if (geo !== null) return routeOf(serving, geo, region, allowGlobal);
  if (m.global !== null && allowGlobal) return routeOf(serving, m.global.id, region, allowGlobal);
  return routeOf(serving, base, region, allowGlobal);
}

/**
 * The ARNs a route needs InvokeModel on (AWS's inference-profile prerequisites): the bare model in the region; or the
 * profile in the calling region and the model in each region the profile routes to from there; or, for a global
 * profile, the profile, the model in the calling region and the model with no region.
 */
export function routeArns(route: Route, partition: string, region: string, account: string): string[] {
  const fm = (r: string) => `arn:${partition}:bedrock:${r}::foundation-model/${route.base}`;
  if (route.kind === "in_region") return [fm(region)];
  const profile = `arn:${partition}:bedrock:${region}:${account}:inference-profile/${route.invoke}`;
  if (route.kind === "global") return [profile, fm(region), fm("")];
  return [profile, ...route.destinations.map(fm)];
}

/** Why a serving table may not ship, as sentences; empty when it may. */
export function servingProblems(serving: Serving, bases: readonly string[]): string[] {
  const out: string[] = [];
  for (const base of bases) {
    const m = serving[base];
    if (m === undefined) {
      out.push(`${base} has no serving entry`);
      continue;
    }
    if (Object.keys(m.profiles).length === 0 && m.global === null) {
      if (m.on_demand.length === 0) out.push(`${base} is served neither on demand nor through a profile`);
      else if (m.reason === undefined || m.reason.trim() === "")
        out.push(`${base} has no profile, so it needs a reason it is callable on demand`);
    }
    for (const p of Object.keys(m.profiles)) {
      if (p.slice(p.indexOf(".") + 1) !== base) out.push(`${p} is not a profile of ${base}`);
      for (const [src, dests] of Object.entries(m.profiles[p] ?? {})) {
        if (dests.length === 0) out.push(`${p} from ${src} routes nowhere`);
      }
    }
    if (m.global !== null && m.global.id !== `global.${base}`)
      out.push(`${m.global.id} is not the global profile of ${base}`);
  }
  return out;
}

/**
 * Why the roles' preferred models may not ship: AWS lets no account that has not used a Legacy model start calling it
 * (https://docs.aws.amazon.com/bedrock/latest/userguide/model-lifecycle-legacy.html), so a Legacy model as a role's
 * preferred one would leave every new install without that role. A Legacy model may stay later in a list, and must
 * name its end-of-life date.
 */
export function preferredProblems(
  serving: Serving,
  roles: Readonly<Record<string, { readonly allow: readonly string[] }>>,
): string[] {
  const out: string[] = [];
  for (const [role, spec] of Object.entries(roles)) {
    const first = spec.allow[0];
    if (first !== undefined && serving[first]?.lifecycle.state === "legacy")
      out.push(
        `${role}: its preferred model ${first} is Legacy on Bedrock, which accounts that have not used it cannot call`,
      );
  }
  for (const [base, m] of Object.entries(serving)) {
    if (m.lifecycle.state === "legacy" && m.lifecycle.eol === null)
      out.push(`${base} is Legacy with no end-of-life date`);
  }
  return out;
}

/** The slice of models.lock these checks read. */
export interface ServingLock {
  readonly roles: Readonly<Record<string, { readonly allow: readonly string[] }>>;
  readonly serving: Serving;
}

/**
 * Whether a role may call an id: one of its allowed base models, by its bare id where some region serves that on
 * demand, or by one of its profiles. A global profile also needs `allowGlobal`.
 */
export function lockAllows(lock: ServingLock, role: string, id: string, allowGlobal = true): boolean {
  const base = baseOf(lock.serving, id);
  if (base === null || !(lock.roles[role]?.allow.includes(base) ?? false)) return false;
  if (id === base) return !profileOnly(lock.serving, base);
  if (lock.serving[base]?.global?.id === id) return allowGlobal;
  return true;
}
