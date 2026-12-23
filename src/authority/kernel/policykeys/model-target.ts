import { tryCanon } from "../canon.js";
import { sha256, utf8 } from "../intrinsics.js";
import {
  bool,
  type Check,
  cls,
  int,
  obj,
  oneOf,
  type PolicyContext,
  refuse,
  rootLong,
  type Transition,
  text,
} from "./row.js";

export const LANES = Object.freeze(["lead", "triage", "hunt", "refuter"] as const);
export type Lane = (typeof LANES)[number];
type Sha256 = string;

export type ModelAuthority = {
  readonly installId: string;
  readonly accountId: string;
  readonly generation: Sha256;
};
export type ChoiceRef = ModelAuthority & { readonly lane: Lane; readonly revision: Sha256 };
export type Geography =
  | { readonly kind: "fixed"; readonly regions: readonly string[] }
  | { readonly kind: "aws-global" };
export type Grant = {
  readonly action: "bedrock:InvokeModel";
  readonly resources: readonly string[];
  readonly profileArn: string | null;
  readonly requestedRegion: "unspecified" | null;
  readonly scope: "exact" | "signed-wide";
};
type Price =
  | { readonly mode: "tokens-only" }
  | {
      readonly mode: "strict";
      readonly dayMicrousd: number;
      readonly source: "aws-metered" | "customer-ceiling";
      readonly rateMicrousdPerMillion: {
        readonly input: number;
        readonly output: number;
        readonly cacheRead: number;
        readonly cacheWrite: number;
      };
      readonly sourceRef: string;
    };
export type Caps = {
  readonly maxIn: number;
  readonly maxOut: number;
  readonly dayIn: number;
  readonly dayOut: number;
  readonly price: Price;
};
export type Off = { readonly kind: "off" };
export const MODEL_TARGET_RESOURCE_TYPES = {
  foundation: "foundation-model",
  "system-profile": "inference-profile",
  "application-profile": "application-inference-profile",
  provisioned: "provisioned-model",
  imported: "imported-model",
  custom: "custom-model-deployment",
  marketplace: "endpoint",
} as const;
export type Enabled = {
  readonly kind: keyof typeof MODEL_TARGET_RESOURCE_TYPES;
  readonly invokeId: string;
  readonly directArn: string;
  readonly sourceRegion: string;
  readonly backingModelArn: string | null;
  readonly maker: string | null;
  readonly geography: Geography;
  readonly grants: readonly Grant[];
  readonly caps: Caps;
  readonly probe: {
    readonly mode: "single-billed-attempt";
    readonly maxIn: number;
    readonly maxOut: 64;
    readonly timeoutMs: 15000;
  };
  readonly globalConsent: boolean;
  readonly wideConsentSha256: Sha256 | null;
};
export type ModelTargetV1 = {
  readonly v: 1;
  readonly ref: ChoiceRef;
  readonly before: Sha256 | null;
  readonly target: Off | Enabled;
};
type ChoiceContent = Omit<ModelTargetV1, "ref"> & { readonly ref: Omit<ChoiceRef, "revision"> };

function canonical(value: unknown): string {
  const c = tryCanon(value);
  if (!c.ok) throw new TypeError("Model target is outside canonical JSON");
  return c.text;
}

function textDigest(value: string): Sha256 {
  return Array.from(sha256(utf8(value)), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function digest(value: unknown): Sha256 {
  return textDigest(canonical(value));
}

export function choiceGeneration(installId: string, accountId: string, generation: number): Sha256 {
  // The generation is available before genesis is signed. Its digest must not contain genesis itself.
  return digest({ domain: "warden.model-authority.v1", installId, accountId, generation });
}

export function modelAuthorityOf(install: {
  readonly instance_id: string;
  readonly hub_account_id: string;
  readonly generation: number;
}): ModelAuthority {
  const { instance_id: installId, hub_account_id: accountId, generation } = install;
  return { installId, accountId, generation: choiceGeneration(installId, accountId, generation) };
}

export function modelTargetContent({
  v,
  ref: { installId, accountId, generation, lane },
  before,
  target,
}: ChoiceContent): ChoiceContent {
  return { v, ref: { installId, accountId, generation, lane }, before, target };
}

export function modelTargetRevision(choice: ChoiceContent): Sha256 {
  return digest(modelTargetContent(choice));
}

export function wideGrantDigest(grant: Grant): Sha256 {
  return digest(grant);
}

export function modelAuthorityMatches(ref: ChoiceRef, authority: ModelAuthority): boolean {
  return (
    ref.installId === authority.installId &&
    ref.accountId === authority.accountId &&
    ref.generation === authority.generation
  );
}

type DigestMatch = (text: string, expected: Sha256) => boolean;

// Embedded in the independent signer. Both callers validate the same shape and relationships, using their own SHA-256.
export function modelTargetReader({
  canonical,
  content,
  text,
  obj,
  int,
  oneOf,
  bool,
  lanes,
  resourceTypes,
}: {
  readonly canonical: (value: unknown) => string;
  readonly content: typeof modelTargetContent;
  readonly text: (pattern: RegExp, max?: number) => Check;
  readonly obj: (required: Readonly<Record<string, Check>>) => Check;
  readonly int: (min: number, max: number) => Check;
  readonly oneOf: (...values: readonly (string | boolean)[]) => Check;
  readonly bool: Check;
  readonly lanes: readonly Lane[];
  readonly resourceTypes: typeof MODEL_TARGET_RESOURCE_TYPES;
}) {
  const nullable = (check: (v: unknown) => boolean) => (v: unknown) => v === null || check(v);
  const sha = text(/^[a-f0-9]{64}$/, 64);
  const region = text(/^[a-z]{2}(?:-[a-z]+)+-[0-9]+$/, 32);
  const id = text(/^[A-Za-z0-9][A-Za-z0-9.:_+/-]*$/, 2048);
  const plain = text(/^.+$/u);
  const positive = int(1, Number.MAX_SAFE_INTEGER);
  const strictPrice = obj({
    mode: oneOf("strict"),
    dayMicrousd: positive,
    source: oneOf("aws-metered", "customer-ceiling"),
    rateMicrousdPerMillion: obj({ input: positive, output: positive, cacheRead: positive, cacheWrite: positive }),
    sourceRef: plain,
  });
  const tokenPrice = obj({ mode: oneOf("tokens-only") });
  const caps = obj({
    maxIn: positive,
    maxOut: positive,
    dayIn: positive,
    dayOut: positive,
    price: (v) => tokenPrice(v) || strictPrice(v),
  });
  const fixed = obj({ kind: oneOf("fixed"), regions: (v) => sortedStrings(v, region) });
  const globalScope = obj({ kind: oneOf("aws-global") });
  const probe = obj({
    mode: oneOf("single-billed-attempt"),
    maxIn: int(256, 1024),
    maxOut: int(64, 64),
    timeoutMs: int(15000, 15000),
  });
  const grant = obj({
    action: oneOf("bedrock:InvokeModel"),
    resources: (v) => sortedStrings(v, id),
    profileArn: nullable(id),
    requestedRegion: nullable(oneOf("unspecified")),
    scope: oneOf("exact", "signed-wide"),
  });
  const enabled = obj({
    kind: oneOf(...Object.keys(resourceTypes)),
    invokeId: id,
    directArn: id,
    sourceRegion: region,
    backingModelArn: nullable(id),
    maker: nullable(plain),
    geography: (v) => fixed(v) || globalScope(v),
    grants: (v) =>
      Array.isArray(v) &&
      v.length >= 1 &&
      v.length <= 3 &&
      v.every(grant) &&
      sortedStrings(
        v.map((g: Grant) => canonical(g)),
        () => true,
      ),
    caps,
    probe,
    globalConsent: bool,
    wideConsentSha256: nullable(sha),
  });
  const off = obj({ kind: oneOf("off") });
  const shape = obj({
    v: int(1, 1),
    ref: obj({
      installId: text(/^[a-z0-9-]{1,32}$/, 32),
      accountId: text(/^\d{12}$/, 12),
      generation: sha,
      lane: oneOf(...lanes),
      revision: sha,
    }),
    before: nullable(sha),
    target: (v) => off(v) || enabled(v),
  });

  function sortedStrings(v: unknown, check: (x: unknown) => boolean): v is string[] {
    return Array.isArray(v) && v.length > 0 && v.every((x, i) => check(x) && (i === 0 || v[i - 1] < x));
  }

  const ARN = /^arn:(aws(?:-[a-z0-9]+)*):(bedrock|sagemaker):([^:]*):([^:]*):([a-z-]+)\/([A-Za-z0-9][A-Za-z0-9.:_-]*)$/;
  function relationship(
    resources: readonly string[],
    profileArn: string | null = null,
    requestedRegion: Grant["requestedRegion"] = null,
  ): Grant {
    return { action: "bedrock:InvokeModel", resources, profileArn, requestedRegion, scope: "exact" };
  }

  function grantsMatch(target: Enabled, account: string, matchesDigest: DigestMatch): boolean {
    const { kind, directArn, sourceRegion, invokeId, backingModelArn, geography, globalConsent, wideConsentSha256 } =
      target;
    const direct = ARN.exec(directArn);
    if (direct === null) return false;
    const [, partition, service, location, owner, resource, model] = direct;
    const marketplace = kind === "marketplace";
    if (
      service !== (marketplace ? "sagemaker" : "bedrock") ||
      location !== sourceRegion ||
      owner !== (kind === "foundation" ? "" : account) ||
      resource !== resourceTypes[kind] ||
      (invokeId !== directArn && (marketplace || invokeId !== model))
    )
      return false;
    const profile = kind === "system-profile" || kind === "application-profile";
    const worldwide = geography.kind === "aws-global";
    if (
      globalConsent !== worldwide ||
      (!profile && worldwide) ||
      (!profile &&
        geography.kind === "fixed" &&
        (geography.regions.length !== 1 || geography.regions[0] !== sourceRegion))
    )
      return false;
    if (backingModelArn !== null) {
      const backing = ARN.exec(backingModelArn);
      if (
        backing === null ||
        backing[1] !== partition ||
        backing[2] !== "bedrock" ||
        (backing[3] !== sourceRegion &&
          (!profile || geography.kind !== "fixed" || !geography.regions.includes(backing[3] ?? ""))) ||
        (profile
          ? backing[4] !== "" || backing[5] !== "foundation-model"
          : !(
              (backing[4] === "" && backing[5] === "foundation-model") ||
              (backing[4] === account && ["custom-model", "imported-model"].includes(backing[5] ?? ""))
            ))
      )
        return false;
    } else if (profile || kind === "provisioned") return false;
    if (kind === "foundation" && backingModelArn !== null && backingModelArn !== directArn) return false;
    const expected = [relationship([directArn])];
    if (profile && backingModelArn !== null) {
      const base = ARN.exec(backingModelArn)?.[6];
      const foundation = (r: string) => `arn:${partition}:bedrock:${r}::foundation-model/${base}`;
      if (geography.kind === "fixed") {
        expected.push(relationship(geography.regions.map(foundation).sort(), directArn));
      } else {
        expected.push(relationship([backingModelArn], directArn));
        expected.push(relationship([foundation("")], directArn, "unspecified"));
      }
    }
    if (marketplace) {
      const wide: Grant = {
        ...relationship([`arn:${partition}:bedrock:${sourceRegion}:${account}:marketplace/model-endpoint/all-access`]),
        scope: "signed-wide",
      };
      return (
        wideConsentSha256 !== null &&
        matchesDigest(canonical(wide), wideConsentSha256) &&
        target.grants.length === 1 &&
        canonical(target.grants[0] as Grant) === canonical(wide)
      );
    }
    const keys = expected.map((grant) => canonical(grant)).sort();
    return (
      wideConsentSha256 === null &&
      target.grants.length === keys.length &&
      target.grants.every((g, i) => canonical(g) === keys[i])
    );
  }

  return (value: unknown, matchesDigest: DigestMatch): value is ModelTargetV1 => {
    if (!shape(value)) return false;
    const row = value as ModelTargetV1;
    return (
      matchesDigest(canonical(content(row)), row.ref.revision) &&
      (row.target.kind === "off" ||
        (row.target.caps.dayIn >= row.target.caps.maxIn &&
          row.target.caps.dayOut >= row.target.caps.maxOut &&
          grantsMatch(row.target, row.ref.accountId, matchesDigest)))
    );
  };
}

const readTarget = modelTargetReader({
  canonical,
  content: modelTargetContent,
  text,
  obj,
  int,
  oneOf,
  bool,
  lanes: LANES,
  resourceTypes: MODEL_TARGET_RESOURCE_TYPES,
});

export function isModelTarget(value: unknown): value is ModelTargetV1 {
  // Check canonicality first so hashing malformed input cannot throw.
  return tryCanon(value).ok && readTarget(value, (text, expected) => textDigest(text) === expected);
}

function previousTarget(t: Transition): ModelTargetV1 | null {
  const old = (t.before as Readonly<Record<string, unknown>>)[t.subject ?? ""];
  return isModelTarget(old) ? old : null;
}

function reducesCaps(old: Enabled, next: Enabled): boolean {
  const { caps: a, ...oldRoute } = old;
  const { caps: b, ...newRoute } = next;
  if (
    digest(oldRoute) !== digest(newRoute) ||
    b.maxIn > a.maxIn ||
    b.maxOut > a.maxOut ||
    b.dayIn > a.dayIn ||
    b.dayOut > a.dayOut
  )
    return false;
  if (digest(a.price) === digest(b.price)) return digest(a) !== digest(b);
  if (a.price.mode !== "strict" || b.price.mode !== "strict") return false;
  const { dayMicrousd: oldDay, ...oldPrice } = a.price;
  const { dayMicrousd: newDay, ...newPrice } = b.price;
  return newDay < oldDay && digest(oldPrice) === digest(newPrice);
}

export function classifyModelTarget(t: Transition) {
  const next = t.item;
  if (t.op !== "set" || !isModelTarget(next) || next.ref.lane !== t.subject) return refuse("bad_model_target");
  const old = previousTarget(t);
  if (next.before !== (old?.ref.revision ?? null)) return refuse("stale_model_target");
  if (next.target.kind === "off") return cls("restraint");
  if (
    old !== null &&
    old.target.kind !== "off" &&
    modelAuthorityMatches(old.ref, next.ref) &&
    reducesCaps(old.target, next.target)
  )
    return cls("restraint");
  const oldGlobalScope =
    old !== null &&
    old.target.kind !== "off" &&
    modelAuthorityMatches(old.ref, next.ref) &&
    old.target.geography.kind === "aws-global" &&
    digest(old.target.grants) === digest(next.target.grants);
  return next.target.wideConsentSha256 !== null || (next.target.geography.kind === "aws-global" && !oldGlobalScope)
    ? rootLong()
    : cls("root");
}

export function admitModelTarget(t: Transition, ctx: PolicyContext) {
  const model = t.item;
  return isModelTarget(model) &&
    ctx.modelAuthority !== undefined &&
    modelAuthorityMatches(model.ref, ctx.modelAuthority)
    ? null
    : ("bad_model_target" as const);
}
