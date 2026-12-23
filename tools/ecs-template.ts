import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { stringify } from "yaml";
import { readChart } from "../src/chart/render.js";
import { ecsWorkloadsBytes } from "../src/release/ecs-workloads.js";
import type { ReleaseText } from "../src/release/text.js";
import {
  type CfnResource,
  ECS_ENDPOINT_IDS,
  ECS_INTERFACE_ENDPOINTS,
  ecsGeneratedResources,
} from "../src/runtime/ecs-workload-render.js";

// wardensec-ecs.yaml, generated. Its network (the VPC, subnets, routes, NAT, security groups, namespace, cluster) is
// written by hand in the template; everything the signed workload manifest decides (task definitions, services, the
// schedule, log groups) and everything the spike S0 proved (role trust, interface endpoints) is rendered
// between the BEGIN and END lines by src/runtime/ecs-workload-render.ts. The manifest is the one the release build
// embeds in the chart (src/release/ecs-workloads.ts), rendered from charts/wardensec; its image digests are stack
// parameters, so any image renders the same block. `npx tsx tools/ecs-template.ts --write` regenerates it, and the
// test fails when the template holds anything else.

export const ROOT = fileURLToPath(new URL("..", import.meta.url));
export const ECS_TEMPLATE_FILE = "infra/cloudformation/wardensec-ecs.yaml";

const BLOCKS = {
  resources: {
    indent: "  ",
    begin: "  # BEGIN tools/ecs-template.ts resources",
    end: "  # END tools/ecs-template.ts resources",
  },
  outputs: {
    indent: "  ",
    begin: "  # BEGIN tools/ecs-template.ts outputs",
    end: "  # END tools/ecs-template.ts outputs",
  },
} as const;
const NOTE =
  "  # Generated from the signed workload manifest. Do not edit; run `npx tsx tools/ecs-template.ts --write`.";

const digest = (c: string) => `sha256:${c.repeat(64)}`;
/** Placeholder image descriptors: the render reads none of them, which the test proves with a second set. */
export const PLACEHOLDER_IMAGE: ReleaseText["image"] = {
  index: digest("0"),
  platforms: {
    "linux/amd64": { manifest: digest("1"), config: digest("2") },
    "linux/arm64": { manifest: digest("3"), config: digest("4") },
  },
} as ReleaseText["image"];

/** The manifest the release build embeds, for the chart in this tree. */
export function chartManifest(root = ROOT, image: ReleaseText["image"] = PLACEHOLDER_IMAGE): string {
  return ecsWorkloadsBytes(readChart(resolve(root, "charts/wardensec")), image).toString("utf8");
}

const indented = (text: string, indent: string): string[] =>
  text
    .trimEnd()
    .split("\n")
    .map((l) => indent + l);

function block(name: keyof typeof BLOCKS, body: Record<string, unknown>): string {
  const b = BLOCKS[name];
  return [
    b.begin,
    NOTE,
    ...indented(stringify(body, { lineWidth: 0, aliasDuplicateObjects: false, version: "1.1" }), b.indent),
    b.end,
  ].join("\n");
}

/** The generated outputs: the interface endpoints the hub names in its endpoint list. */
export function generatedOutputs(): Record<string, unknown> {
  return {
    InterfaceEndpointIds: {
      Description: "The interface endpoints this stack made, in the order of EndpointServices.",
      Value: { "Fn::Join": [",", ECS_ENDPOINT_IDS.map((id) => ({ Ref: id }))] },
    },
    EndpointServices: {
      Description: "The AWS services those endpoints serve in this VPC, with private DNS, beside the S3 gateway.",
      Value: ECS_INTERFACE_ENDPOINTS.join(","),
    },
  };
}

/** Both generated blocks, for one manifest. */
export function renderBlocks(manifestText: string): Record<keyof typeof BLOCKS, string> {
  const resources: Record<string, CfnResource> = ecsGeneratedResources(manifestText);
  return { resources: block("resources", resources), outputs: block("outputs", generatedOutputs()) };
}

/** The template text with each generated block replaced; each must already be there exactly once. */
export function withBlocks(text: string, blocks: Record<keyof typeof BLOCKS, string>): string {
  let out = text;
  for (const name of Object.keys(BLOCKS) as (keyof typeof BLOCKS)[]) {
    const { begin, end } = BLOCKS[name];
    const at = out.indexOf(`${begin}\n`);
    const stop = out.indexOf(`${end}\n`);
    if (at < 0 || stop < at || out.indexOf(begin, at + 1) >= 0)
      throw new Error(`${ECS_TEMPLATE_FILE}: no single generated ${name} block`);
    out = out.slice(0, at) + blocks[name] + out.slice(stop + end.length);
  }
  return out;
}

/** What is wrong with the template on disk: anything but the render of this tree's manifest. */
export function ecsTemplateIssues(root = ROOT): string[] {
  try {
    const text = readFileSync(resolve(root, ECS_TEMPLATE_FILE), "utf8");
    return withBlocks(text, renderBlocks(chartManifest(root))) === text
      ? []
      : [`${ECS_TEMPLATE_FILE}: differs from tools/ecs-template.ts's render; run it with --write`];
  } catch (e) {
    return [e instanceof Error ? e.message : String(e)];
  }
}

export function main(argv: readonly string[], out: (s: string) => void): number {
  if (argv.includes("--write")) {
    const path = resolve(ROOT, ECS_TEMPLATE_FILE);
    writeFileSync(path, withBlocks(readFileSync(path, "utf8"), renderBlocks(chartManifest())));
  }
  const issues = ecsTemplateIssues();
  for (const i of issues) out(`FAIL ${i}\n`);
  return issues.length === 0 ? 0 : 1;
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2), (s) => process.stdout.write(s));
}
