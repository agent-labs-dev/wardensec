import pinnedServing from "../authority/kernel/data/model-serving.json" with { type: "json" };
import { AGENT_MODEL_ALLOW } from "../authority/kernel/policykeys/intel.js";
import type { Enabled, Lane, ModelTargetV1 } from "../authority/kernel/policykeys/model-target.js";
import type { Serving } from "./bedrock-serving.js";

// This catalog is pinned to models.lock. Historical policy replay uses its own frozen serving data.
export const MODEL_SERVING = pinnedServing as Serving;
export const MODEL_DEFAULTS = {
  lead: { maxIn: 48000, maxOut: 4000 },
  triage: { maxIn: 16000, maxOut: 1500 },
  hunt: { maxIn: 32000, maxOut: 2500 },
  refuter: { maxIn: 16000, maxOut: 1200 },
} as const;
export const MODEL_LANE_NAMES = { lead: "Lead", triage: "Triage", hunt: "Hunt", refuter: "Second opinion" } as const;

// The signer embeds this comparison with its own frozen copy of the lane catalog. The model's name
// alone cannot confer a measurement label on another profile, set of destinations or investigation job.
export const MEASURED_MODELS = { lanes: AGENT_MODEL_ALLOW, serving: MODEL_SERVING };
export function measurementLabel(
  lane: Lane,
  target: Enabled,
  catalog: typeof MEASURED_MODELS,
): "Measured by Warden" | "Customer choice" {
  const id = target.directArn.split("/")[1] ?? "";
  const { sourceRegion, geography } = target;
  const match = catalog.lanes[lane].some((base) => {
    const model = catalog.serving[base];
    if (!model) return false;
    if (target.kind === "foundation") return id === base && model.on_demand.includes(sourceRegion);
    if (target.kind !== "system-profile" || !target.backingModelArn?.endsWith(`/${base}`)) return false;
    if (geography.kind === "aws-global") return model.global?.id === id && model.global.sources.includes(sourceRegion);
    const regions = model.profiles[id]?.[sourceRegion];
    return !!regions && [...regions].sort().join(",") === geography.regions.join(",");
  });
  return match ? "Measured by Warden" : "Customer choice";
}

export function modelLabel(lane: Lane, target: Enabled) {
  return measurementLabel(lane, target, MEASURED_MODELS);
}

// Also embedded in the independent signing page. All values come from the validated, canonical record.
export function modelApprovalLines(choice: ModelTargetV1): string[] {
  const { ref, target } = choice;
  const lane = ref.lane === "refuter" ? "Second opinion" : ref.lane;
  if (target.kind === "off") return [`Turn off ${lane}. Remove its model access. Fixed rules keep running.`];
  const { geography, caps } = target;
  const { price } = caps;
  function dollars(n: number) {
    return `$${Math.floor(n / 1000000)}.${String(n % 1000000).padStart(6, "0")}`;
  }
  return [
    `Use ${target.invokeId} for ${lane} from ${target.sourceRegion} in account ${ref.accountId}.`,
    geography.kind === "aws-global"
      ? "AWS may process requests in any commercial Region."
      : `Processing Regions — ${geography.regions.join(", ")}.`,
    ...target.grants.map((g) =>
      [
        g.scope === "signed-wide" ? "Wide access" : "Exact access",
        g.action,
        g.resources.join(", "),
        ...(g.profileArn === null ? [] : [`only through ${g.profileArn}`]),
        ...(g.requestedRegion === null ? [] : [`only with aws:RequestedRegion = ${g.requestedRegion}`]),
      ].join(" · "),
    ),
    `Token limits per call — ${caps.maxIn} input, ${caps.maxOut} output. Per UTC day — ${caps.dayIn} input, ${caps.dayOut} output.`,
    price.mode === "tokens-only"
      ? "Token limits only. No signed dollar limit for this lane."
      : `${dollars(price.dayMicrousd)} per UTC day using ${price.source} rates per million tokens — ${dollars(price.rateMicrousdPerMillion.input)} input, ${dollars(price.rateMicrousdPerMillion.output)} output, ${dollars(price.rateMicrousdPerMillion.cacheRead)} cache read, ${dollars(price.rateMicrousdPerMillion.cacheWrite)} cache write.`,
    ...(target.backingModelArn ? [`Backing model — ${target.backingModelArn}`] : []),
    "One billed probe with synthetic data checks structured tool responses. A failed or uncertain probe pauses this lane. No model can approve a Defend action.",
  ];
}
