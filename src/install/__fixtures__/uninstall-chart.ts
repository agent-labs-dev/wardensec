import { readFileSync } from "node:fs";
import { isDeepStrictEqual } from "node:util";
import { renderedObjectSha256 } from "../../gate/kube/ownership.js";
import { repositoryPins } from "../../testing/apiserver.js";
import { type KubeObject, refOf } from "../kube/address.js";
import type { DryRunOutcome } from "../kube/client.js";

type Edit = [Array<string | number>, unknown?];
export type ChartCapture = Record<string, Record<"apply" | "create", Edit[]>>;

export function chartKey(object: KubeObject): string {
  const ref = refOf(object);
  return [ref.kind, ref.namespace, ref.name].join("/");
}

export function chartCaptureKey(object: KubeObject): string {
  return chartKey(object) + ":" + (renderedObjectSha256(object).match(/.{8}/g) ?? []).join("-");
}

export function capturedEdits(input: unknown, output: unknown): Edit[] {
  const edits: Edit[] = [];
  function compare(path: Array<string | number>, left: unknown, right: unknown) {
    if (isDeepStrictEqual(left, right)) return;
    if (Array.isArray(left) && Array.isArray(right) && left.length === right.length) {
      for (let i = 0; i < left.length; i++) compare([...path, i], left[i], right[i]);
      return;
    }
    const object = (value: unknown): value is Record<string, unknown> =>
      typeof value === "object" && value !== null && !Array.isArray(value);
    if (object(left) && object(right)) {
      for (const key of Object.keys(left)) {
        if (!Object.hasOwn(right, key)) edits.push([[...path, key]]);
      }
      for (const [key, value] of Object.entries(right)) compare([...path, key], left[key], value);
      return;
    }
    edits.push([path, right]);
  }
  compare([], input, output);
  return edits;
}

export function stableNativeResponse(object: KubeObject): KubeObject {
  const response = structuredClone(object);
  const metadata = response.metadata as Record<string, unknown>;
  for (const field of ["creationTimestamp", "resourceVersion", "uid", "generation"]) delete metadata[field];
  for (const manager of (metadata.managedFields ?? []) as Record<string, unknown>[]) delete manager.time;
  return response;
}

export function uninstallChartClient(objects: readonly KubeObject[], version = repositoryPins()["kube-apiserver"]) {
  const capture = JSON.parse(
    readFileSync(new URL("./uninstall-chart-" + version + ".json.txt", import.meta.url), "utf8"),
  ) as ChartCapture;
  const rendered = new Set(objects.map(chartCaptureKey));
  const live = new Map<string, KubeObject>();
  return {
    live,
    get: async (ref: ReturnType<typeof refOf>) => live.get([ref.kind, ref.namespace, ref.name].join("/")) ?? null,
    list: async () => [],
    dryRunApply(object: KubeObject, operation: "apply" | "create" = "apply"): Promise<DryRunOutcome> {
      const key = chartKey(object);
      const inputHash = chartCaptureKey(object);
      const row = capture[inputHash]?.[operation];
      if (!rendered.has(inputHash) || !row)
        throw new Error("No native uninstall chart capture for " + key + " " + operation);
      const response = structuredClone(object);
      for (const [path, value] of row) {
        let parent = response;
        for (const part of path.slice(0, -1)) parent = parent[part] as KubeObject;
        const last = path.at(-1);
        if (last === undefined) throw new Error("Empty capture edit for " + key);
        if (value === undefined) delete parent[last];
        else parent[last] = structuredClone(value);
      }
      const current = live.get(key);
      if (current && operation === "apply") {
        const metadata = response.metadata as Record<string, unknown>;
        const currentMetadata = current.metadata as Record<string, unknown>;
        if (currentMetadata.uid) metadata.uid = currentMetadata.uid;
      }
      return Promise.resolve({ ok: true, object: response });
    },
  };
}
