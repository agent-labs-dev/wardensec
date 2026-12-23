import { describe, expect, it } from "vitest";
import { ACCOUNT, OTHER_ACCOUNT } from "../model/__fixtures__/samples.js";
import { ConfigInvalidError } from "../model/errors.js";
import { makeEstate } from "./__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "./load.js";

// On ECS there is no downward-API namespace file. The task's own cluster, as the task metadata named it at the ECS
// start, stands in its place: cluster `wardensec` (the namespace's name) in the state bucket's account. On EKS, with
// no task evidence, the namespace file is read exactly as before.

const cluster = (account: string, name: string) => `arn:aws:ecs:us-east-1:${account}:cluster/${name}`;

function refusal(fn: () => unknown): ConfigInvalidError {
  try {
    fn();
  } catch (e) {
    if (e instanceof ConfigInvalidError) return e;
    throw e;
  }
  throw new Error("expected a refusal");
}

describe("the namespace check on ECS", () => {
  it("passes on the install's own cluster with no namespace file at all", () => {
    const paths = makeEstate({ namespace: null });
    const loaded = loadConfig({
      paths,
      env: {},
      needs: NEEDS_RUN,
      ecsTask: { clusterArn: cluster(ACCOUNT, "wardensec") },
    });
    expect(loaded.config.namespace).toBe("wardensec");
  });

  it("marks the loaded config as ECS hosting only when task evidence was given, whatever the config needs", () => {
    const ecsTask = { clusterArn: cluster(ACCOUNT, "wardensec") };
    expect(loadConfig({ paths: makeEstate({ namespace: null }), env: {}, needs: NEEDS_RUN, ecsTask }).hosting).toBe(
      "ecs",
    );
    expect(loadConfig({ paths: makeEstate(), env: {}, needs: {}, ecsTask }).hosting).toBe("ecs");
    expect(loadConfig({ paths: makeEstate(), env: {}, needs: NEEDS_RUN })).not.toHaveProperty("hosting");
  });

  it("refuses a cluster of another name or another account", () => {
    const paths = makeEstate({ namespace: null });
    for (const clusterArn of [cluster(ACCOUNT, "other"), cluster(OTHER_ACCOUNT, "wardensec"), "wardensec"]) {
      const e = refusal(() => loadConfig({ paths, env: {}, needs: NEEDS_RUN, ecsTask: { clusterArn } }));
      expect(e.code).toBe("NAMESPACE_MISMATCH");
    }
  });

  it("without task evidence still needs the namespace file, as on EKS", () => {
    expect(refusal(() => loadConfig({ paths: makeEstate({ namespace: null }), env: {}, needs: NEEDS_RUN })).code).toBe(
      "NAMESPACE_MISMATCH",
    );
    expect(loadConfig({ paths: makeEstate(), env: {}, needs: NEEDS_RUN }).config.namespace).toBe("wardensec");
  });
});
