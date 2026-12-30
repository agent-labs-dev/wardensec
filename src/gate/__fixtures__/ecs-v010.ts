import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { type Json, parseTemplateStrict } from "../../release/canon.js";
import type { CfnResource } from "../../runtime/ecs-workload-render.js";

// The ECS template's source at the v0.1.0 tag (infra/cloudformation/wardensec-ecs.yaml), byte for byte, and the render
// the v0.1.0 gate holds it to. The packaged release carries this template with its comments stripped, so its bytes and
// digest differ from these. That release's own test kept the generated part of its template equal to its render, so the
// template's generated resources are the render.

const BYTES = readFileSync(new URL("./wardensec-ecs.v0.1.0.yaml", import.meta.url));
if (
  createHash("sha256").update(BYTES).digest("hex") !==
  "a459e3d3693b6e6792a28b402bfed525c380f7f839f1939ace7a9be6c33767ee"
)
  throw new Error("the v0.1.0 ECS template fixture is not the tagged source");

export const V010_ECS_TEMPLATE = new Uint8Array(BYTES);
export const v010EcsTemplate = (): Record<string, Json> => parseTemplateStrict(BYTES) as Record<string, Json>;

const GENERATED =
  /^ {2}# BEGIN tools\/ecs-template\.ts resources\n([\s\S]*?)^ {2}# END tools\/ecs-template\.ts resources$/m;

/** What the v0.1.0 gate renders from its release's manifest. */
export function v010EcsRender(): Record<string, CfnResource> {
  const block = GENERATED.exec(BYTES.toString("utf8"))?.[1];
  if (block === undefined) throw new Error("the v0.1.0 ECS template fixture has no generated block");
  const ids = new Set([...block.matchAll(/^ {2}([A-Za-z0-9]+):$/gm)].map((m) => m[1] as string));
  const resources = v010EcsTemplate().Resources as unknown as Record<string, CfnResource>;
  return Object.fromEntries(Object.entries(resources).filter(([id]) => ids.has(id)));
}
