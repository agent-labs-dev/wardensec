import { canon } from "../../authority/kernel/canon.js";

import type { FoldState } from "../../authority/kernel/fold.js";
import { AGENT_MODEL_ALLOW } from "../../authority/kernel/policykeys/intel.js";
import {
  type Caps,
  type Enabled,
  type Grant,
  isModelTarget,
  LANES,
  type Lane,
  MODEL_TARGET_RESOURCE_TYPES,
  type ModelTargetV1,
  modelAuthorityOf,
  modelTargetRevision,
} from "../../authority/kernel/policykeys/model-target.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { MAX_TOKENS_CEILING } from "../../awslite/svc/bedrock-runtime.js";
import { loadModelPrices } from "../../llm/spend.js";
import { preferredRoute, routeOf } from "../../model/bedrock-serving.js";
import { MODEL_DEFAULTS, MODEL_LANE_NAMES, modelLabel, MODEL_SERVING as serving } from "../../model/model-choice.js";
import {
  laneEndpointPolicy,
  renderSignedModelRoute,
  type SignedModelRoute,
  signedModelRuleDeclared,
} from "../../model/scanner-route.js";
import { escHtml } from "../../render/html-escape.js";
import { FORM_WORDS } from "../words/settings.js";

const kinds = {
  foundation: "Foundation model",
  "system-profile": "Cross-Region inference profile",
  "application-profile": "Application inference profile",
  provisioned: "Provisioned throughput",
  custom: "Custom model deployment",
  imported: "Imported model",
} as const;
type Kind = keyof typeof kinds;
const idPattern = /^[a-zA-Z0-9][a-zA-Z0-9._:-]*$/;
const regionPattern = /^[a-z]{2}(?:-[a-z]+)+-[0-9]+$/;
const laneKeys = ["maxIn", "maxOut", "dayIn", "dayOut"] as const;
const rateKeys = ["day", "input", "output", "cacheRead", "cacheWrite"] as const;
const probe = { mode: "single-billed-attempt", maxIn: 1024, maxOut: 64, timeoutMs: 15000 } as const;

export function laneChoice(map: Json | undefined, lane: Lane): ModelTargetV1 | null {
  const row = map && typeof map === "object" && !Array.isArray(map) ? (map as Record<string, Json>)[lane] : null;
  return isModelTarget(row) && row.ref.lane === lane ? row : null;
}

function defaults(lane: Lane, region?: string) {
  const prices = loadModelPrices();
  return AGENT_MODEL_ALLOW[lane].map((base) => {
    const answer = region ? preferredRoute(serving, base, region, false) : null;
    const price = prices.models[base];
    return { base, route: answer?.ok ? answer.route : null, price };
  });
}

export function targetFields(lane: Lane, id: string, current: Json, region?: string): string {
  const previous = laneChoice(current, lane);
  const target = previous && previous.target.kind !== "off" ? previous.target : null;
  const limit = target?.caps ?? MODEL_DEFAULTS[lane];
  const choice = (value: string, words: string, disabled = false) =>
    `<option value="${escHtml(value)}"${disabled ? " disabled" : ""}>${escHtml(words)}</option>`;
  const input = (key: string, label: string, value = "", dollar = false) =>
    `<label for="${id}-${key}">${escHtml(label)}</label><input id="${id}-${key}" name="v.${key}" type="text"${dollar ? ' inputmode="decimal"' : ""} value="${escHtml(value)}" autocomplete="off">`;
  const options = defaults(lane, region)
    .map(({ base, route, price }) =>
      choice(
        base,
        `${base} · ${route?.invoke ?? (region ? "No regional default here" : "Measured by Warden")}${price ? ` · $${price.input} in / $${price.output} out per million (estimate)` : ""}`,
        !!region && !route,
      ),
    )
    .join("");
  return `<fieldset class="model-lane"><legend>${MODEL_LANE_NAMES[lane]}</legend>
    <input type="hidden" name="subject" value="${lane}"><input type="hidden" name="before" value="${previous?.ref.revision ?? ""}">
    <p>Current choice · ${target ? `<code>${escHtml(target.invokeId)}</code> · ${modelLabel(lane, target)}` : "Off"}</p>
    <label for="${id}-choice">Model for ${MODEL_LANE_NAMES[lane]}</label>
    <select id="${id}-choice" name="v.choice" required><option value="" selected disabled>Choose a model or turn off</option>
    ${target ? choice("keep", "Keep this route and sign new limits or retry the probe") : ""}
    <optgroup label="Measured by Warden">${options}</optgroup>${choice("custom", "Customer choice · enter a Bedrock ID or ARN")}${choice("off", "Off")}</select>
    <fieldset class="model-custom"><legend>Customer choice</legend>
    ${input("id", "Bedrock model ID or ARN")}
    <label for="${id}-kind">Resource type for a bare ID</label><select id="${id}-kind" name="v.kind">${choice("auto", "Detect from ARN or known ID")}${Object.entries(
      kinds,
    )
      .map(([value, label]) => choice(value, label))
      .join("")}</select>
    <p class="hint">Use the deployment ARN for a custom model. Marketplace endpoints cannot be scoped to one model. For a profile outside the catalog, copy the foundation model and all processing Regions from its Bedrock details. For provisioned throughput, enter its current backing model ARN.</p>
    ${input("backing", "Backing model ID or ARN")}${input("regions", "Profile destination Regions, separated by commas")}
    <label for="${id}-global"><input id="${id}-global" type="checkbox" name="v.global" value="yes"> This is a global profile. I allow processing in any commercial Region.</label></fieldset>
    <fieldset><legend>Token limits</legend>
    ${input("maxIn", "Input per call", String(limit.maxIn))}${input("maxOut", "Output per call", String(limit.maxOut))}
    ${input("dayIn", "Input per UTC day", String(target?.caps.dayIn ?? limit.maxIn * 10))}${input("dayOut", "Output per UTC day", String(target?.caps.dayOut ?? limit.maxOut * 10))}</fieldset>
    <fieldset><legend>Dollar limit (optional)</legend><p class="hint">Leave all amounts blank for token limits only. A price unknown to Warden does not stop a lane. To limit spend, enter a daily amount and your upper rates in USD per million tokens, including caches. Enter 0 for a free cache rate. The signed ceiling rounds zero up to $0.000001 per million tokens. Fixed charges are separate.</p>
    ${rateKeys
      .map((key, i) => {
        const p = target?.caps.price;
        const micros = p?.mode === "strict" ? (key === "day" ? p.dayMicrousd : p.rateMicrousdPerMillion[key]) : null;
        return input(
          key,
          ["Daily limit in USD", "Input rate", "Output rate", "Cache read rate", "Cache write rate"][i] ?? key,
          micros === null ? "" : (micros / 1000000).toFixed(6),
          true,
        );
      })
      .join("")}</fieldset></fieldset>`;
}

type Answer = { value: ModelTargetV1 } | { error: string };
function micros(raw: string): number | null {
  if (!/^\d+(?:\.\d{1,6})?$/.test(raw)) return null;
  const [whole, part = ""] = raw.split(".");
  const n = Number(whole + part.padEnd(6, "0"));
  return Number.isSafeInteger(n) ? n : null;
}

function readCaps(field: (key: string) => string): Caps | string {
  const [maxIn, maxOut, dayIn, dayOut] = laneKeys.map((k) => (/^\d+$/.test(field(k)) ? Number(field(k)) : 0)) as [
    number,
    number,
    number,
    number,
  ];
  if (
    ![maxIn, maxOut, dayIn, dayOut].every((n) => Number.isSafeInteger(n) && n > 0) ||
    maxIn < 256 ||
    maxOut < probe.maxOut ||
    maxOut > MAX_TOKENS_CEILING ||
    dayIn < maxIn + probe.maxIn ||
    dayOut < maxOut + probe.maxOut
  )
    return `Use whole token limits with at least 256 input and 64 to ${MAX_TOKENS_CEILING} output per call. Leave room for one call plus the probe (${probe.maxIn} input and ${probe.maxOut} output) in the first day.`;
  let price: Caps["price"] = { mode: "tokens-only" };
  if (rateKeys.some((key) => field(key))) {
    const [dayMicrousd, input, output, read, write] = rateKeys.map((k) => micros(field(k)));
    if (!dayMicrousd || !input || !output || read == null || write == null)
      return "Enter a positive daily limit, input and output rates, and both cache rates (zero or more). Use up to six decimal places, or clear all five fields.";
    // Strict signed rates are positive upper bounds, in millionths of a dollar.
    const cacheRead = Math.max(1, read);
    const cacheWrite = Math.max(1, write);
    const reserve = (i: number, o: number) =>
      (BigInt(i) * BigInt(Math.max(input, cacheRead, cacheWrite)) + BigInt(o) * BigInt(output) + 999999n) / 1000000n;
    if (reserve(maxIn, maxOut) + reserve(probe.maxIn, probe.maxOut) > BigInt(dayMicrousd))
      return "The daily dollar limit must cover the probe and one full call at your rates. Raise it or lower the per-call limits.";
    price = {
      mode: "strict",
      dayMicrousd,
      source: "customer-ceiling",
      sourceRef: "customer-rates",
      rateMicrousdPerMillion: { input, output, cacheRead, cacheWrite },
    };
  }
  return { maxIn, maxOut, dayIn, dayOut, price };
}

function buildTarget(
  lane: Lane,
  field: (key: string) => string,
  region: string,
  account: string,
  caps: Caps,
): Enabled | string {
  const selection = field("choice");
  const custom = selection === "custom";
  const chosen = defaults(lane, region).find((d) => d.base === selection)?.route;
  if (!custom && !chosen) return "Choose an available default, a customer model, or Off.";
  const raw = custom ? field("id") : (chosen?.invoke ?? "");
  const arn = /^arn:aws:bedrock:([^:]+):(\d{12})?:([a-z-]+)\/([A-Za-z0-9._:-]+)$/.exec(raw);
  const id = arn?.[4] ?? raw;
  if (!idPattern.test(id) || id.length > 2048 || (!arn && raw.startsWith("arn:")))
    return "Enter a Bedrock model ID or a scoped Bedrock ARN. Marketplace endpoints, wildcards and undeployed custom models are unsupported.";
  const known = routeOf(serving, id, region, true);
  const detected = arn
    ? Object.keys(kinds).find((k) => MODEL_TARGET_RESOURCE_TYPES[k as Kind] === arn[3])
    : (known.ok && known.route.kind !== "in_region") || /^(?:us|eu|apac|jp|au|global)\./.test(id)
      ? "system-profile"
      : "foundation";
  const kindName = custom && field("kind") && field("kind") !== "auto" ? field("kind") : detected;
  if (!kindName || !Object.hasOwn(kinds, kindName))
    return "Unsupported resource. Use a foundation model, profile, provisioned model, imported model or custom model deployment.";
  const kind = kindName as Kind;
  const directArn = `arn:aws:bedrock:${region}:${kind === "foundation" ? "" : account}:${MODEL_TARGET_RESOURCE_TYPES[kind]}/${id}`;
  if (arn && directArn !== raw) return "The resource type, account or home Region does not match this installation.";
  const profile = kind === "system-profile" || kind === "application-profile";
  const catalog = kind === "system-profile" && known.ok && known.route.kind !== "in_region" ? known.route : null;
  const globalConsent = custom && field("global") === "yes";
  if (globalConsent && !profile) return "Only a global inference profile can use global processing.";
  if (
    (catalog && (catalog.kind === "global") !== globalConsent) ||
    (kind === "system-profile" && id.startsWith("global.") && !globalConsent)
  )
    return "Confirm global processing only for a global inference profile.";
  const regions =
    custom && field("regions")
      ? field("regions")
          .split(/[\s,]+/)
          .sort()
      : catalog?.kind === "geo"
        ? [...catalog.destinations].sort()
        : profile && !globalConsent
          ? []
          : [region];
  if (
    !regions.length ||
    !regions.every((r) => regionPattern.test(r)) ||
    new Set(regions).size !== regions.length ||
    ((globalConsent || !profile) && custom && field("regions"))
  )
    return "Supply the exact, distinct destination Regions for a regional profile only.";
  const fm = (r: string, base: string) => `arn:aws:bedrock:${r}::foundation-model/${base}`;
  const backing = (custom && field("backing")) || catalog?.base || "";
  const base = backing.split("/").at(-1) ?? "";
  let backingModelArn: string | null = null;
  const grant = (
    resources: string[],
    profileArn: string | null = null,
    requestedRegion: Grant["requestedRegion"] = null,
  ): Grant => ({ action: "bedrock:InvokeModel", resources, profileArn, requestedRegion, scope: "exact" });
  const grants = [grant([directArn])];
  if (profile) {
    if (!idPattern.test(base) || (backing !== base && !backing.startsWith("arn:")))
      return "Enter the profile’s backing foundation model ID or ARN.";
    backingModelArn = backing.startsWith("arn:") ? backing : fm(region, base);
    if (globalConsent) {
      grants.push(grant([backingModelArn], directArn), grant([fm("", base)], directArn, "unspecified"));
    } else grants.push(grant(regions.map((r) => fm(r, base)).sort(), directArn));
  } else if (kind === "provisioned") {
    if (!/^[a-z0-9]{12}$/.test(id)) return "Use the 12-character ID or ARN of the provisioned throughput.";
    if (!backing.startsWith("arn:")) return "Enter the current backing model ARN for provisioned throughput.";
    backingModelArn = backing;
  } else if (backing) return "Clear the backing model for this resource type.";
  const key = (g: Grant) => canon(g);
  grants.sort((a, b) => (key(a) < key(b) ? -1 : 1));
  return {
    kind,
    // The full scoped ARN also works for identifiers outside the transport's short-ID grammar.
    invokeId: !arn && known.ok && (kind === "foundation" || kind === "system-profile") ? id : directArn,
    directArn,
    sourceRegion: region,
    backingModelArn,
    maker: (profile ? base : kind === "foundation" ? id : "").split(".")[0] || null,
    geography: globalConsent ? { kind: "aws-global" } : { kind: "fixed", regions },
    grants,
    caps,
    probe,
    globalConsent,
    wideConsentSha256: null,
  };
}

// The browser supplies choices only. Rebuild the grant and revision from the current authority on every POST.
export function readTargetFields(form: URLSearchParams, state: FoldState, homeRegion?: string): Answer {
  if (
    !signedModelRuleDeclared(state) ||
    !state.install ||
    !state.trust.current ||
    state.degraded !== null ||
    state.status !== "folded"
  )
    return { error: "Check the current release and ledger rules on Install before choosing a model." };
  // ECS and installs without a signed cluster scope have no genesis hub record.
  const signedRegion = state.genesis?.hub?.home_region;
  const region = homeRegion ?? signedRegion;
  const lane = LANES.find((l) => l === form.get("subject"));
  if (
    !lane ||
    form.get("op") !== "set" ||
    form.has("expires") ||
    form.has("ceiling") ||
    [...form.keys()].some((k) => form.getAll(k).length !== 1)
  )
    return { error: "Review one investigation lane at a time. A model choice cannot expire." };
  const map = state.policy["agents.model_target"];
  const previous = laneChoice(map, lane);
  const before = previous?.ref.revision ?? null;
  if (form.get("before") !== (before ?? ""))
    return { error: "The lane changed. Reload Settings and review the current model." };
  const field = (key: string) => (form.get(`v.${key}`) ?? "").trim();
  const authority = modelAuthorityOf(state.install);
  const content = { v: 1 as const, ref: { ...authority, lane }, before };
  const sign = (target: ModelTargetV1["target"]) => ({
    ...content,
    target,
    ref: { ...content.ref, revision: modelTargetRevision({ ...content, target }) },
  });
  if (field("choice") === "off") return { value: sign({ kind: "off" }) };
  if (!region) return { error: FORM_WORDS.region_missing };
  if (signedRegion && signedRegion !== region) return { error: FORM_WORDS.region_mismatch };
  const caps = readCaps(field);
  if (typeof caps === "string") return { error: caps };
  const target =
    field("choice") === "keep" && previous && previous.target.kind !== "off"
      ? { ...previous.target, caps, probe }
      : buildTarget(lane, field, region, authority.accountId, caps);
  if (typeof target === "string") return { error: target };
  const choice = sign(target);
  if (!isModelTarget(choice))
    return {
      error: "Check the model ARN, backing model, destination Regions and account. Warden requires an exact route.",
    };
  const routes: SignedModelRoute[] = [];
  for (const role of LANES) {
    const row = lane === role ? choice : laneChoice(map, role);
    if (!row || row.target.kind === "off") continue;
    const route = renderSignedModelRoute(row, {
      partition: "aws",
      region,
      account: authority.accountId,
      installId: authority.installId,
    });
    if (!route.ok) return { error: `Cannot grant this route. ${route.notRead}. Review the model and its Region list.` };
    routes.push(route.value);
  }
  const endpoint = laneEndpointPolicy(routes);
  return endpoint.ok
    ? { value: choice }
    : { error: `The combined routes exceed the endpoint policy limit. ${endpoint.notRead}.` };
}
