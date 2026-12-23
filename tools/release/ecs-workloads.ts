import { parse, stringify } from "yaml";

import { ECS_WORKLOADS_ANNOTATION, ECS_WORKLOADS_FILE } from "../../src/release/ecs-chart.js";
import { ecsWorkloadsBytes } from "../../src/release/ecs-workloads.js";
import type { ReleaseText } from "../../src/release/text.js";
import { gzipFixed, readMaybeGzipTar, writeTar } from "./tar.js";

/** New builds opt in inside the existing signed chart; no release grammar change. */
export function embedEcsWorkloads(tgz: Buffer, image: ReleaseText["image"], epoch: number): Buffer {
  const entries = readMaybeGzipTar(tgz).filter(
    (e) => e.type === "file" && e.path !== `wardensec/${ECS_WORKLOADS_FILE}`,
  );
  const yaml = entries.find((e) => e.path === "wardensec/Chart.yaml");
  if (!yaml) throw new Error("Chart.yaml missing");
  const meta = parse(yaml.data.toString());
  meta.annotations = { ...meta.annotations, [ECS_WORKLOADS_ANNOTATION]: "1" };
  yaml.data = Buffer.from(stringify(meta));
  const file = (name: string) => {
    const entry = entries.find((e) => e.path === `wardensec/${name}`);
    if (!entry) throw new Error(`chart lacks ${name}`);
    return entry.data.toString();
  };
  const chart = {
    chartYaml: file("Chart.yaml"),
    valuesYaml: file("values.yaml"),
    schemaJson: file("values.schema.json"),
    templates: new Map(
      entries
        .filter((e) => e.path.startsWith("wardensec/templates/"))
        .map((e) => [e.path.slice("wardensec/templates/".length), e.data.toString()]),
    ),
  };
  entries.push({
    path: `wardensec/${ECS_WORKLOADS_FILE}`,
    data: ecsWorkloadsBytes(chart, image),
    type: "file",
    link: "",
  });
  return gzipFixed(writeTar(entries, epoch));
}
