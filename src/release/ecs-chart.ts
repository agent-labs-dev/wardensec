import { type ChartFiles, yamlDocuments } from "../chart/render-lite.js";
import { ecsWorkloadsBytes } from "./ecs-workloads.js";
import { PLATFORMS, type ReleaseText } from "./text.js";

export const ECS_WORKLOADS_FILE = "ecs-workloads-v1.json";
export const ECS_WORKLOADS_ANNOTATION = "wardensec.ai/ecs-workloads";

/** Called only over the chart whose outer digest was checked. Old charts remain valid for EKS. */
export function checkEcsChart(
  chart: ChartFiles,
  bytes: string | undefined,
  image?: ReleaseText["image"],
): Buffer | null {
  const meta = yamlDocuments(chart.chartYaml, "Chart.yaml")[0] as { annotations?: Record<string, unknown> };
  const version = meta.annotations?.[ECS_WORKLOADS_ANNOTATION];
  if (version === undefined && bytes === undefined) return null;
  if (version !== "1" || bytes === undefined)
    throw new Error("ECS workload requirement unsupported or manifest missing");
  let doc: { artifacts: { image_index: string; platforms: ReleaseText["image"]["platforms"] } };
  try {
    doc = JSON.parse(bytes);
  } catch {
    throw new Error("ECS workload manifest is not JSON");
  }
  const artifacts = doc?.artifacts;
  if (
    !artifacts ||
    !/^sha256:[0-9a-f]{64}$/.test(artifacts.image_index) ||
    PLATFORMS.some(
      (p) =>
        ![artifacts.platforms?.[p]?.manifest, artifacts.platforms?.[p]?.config].every(
          (d) => typeof d === "string" && /^sha256:[0-9a-f]{64}$/.test(d),
        ),
    )
  )
    throw new Error("ECS workload image descriptors missing");
  const expected = ecsWorkloadsBytes(chart, image ?? { index: artifacts.image_index, platforms: artifacts.platforms });
  if (bytes !== expected.toString()) throw new Error("ECS workload manifest differs from chart/release inputs");
  return expected;
}
