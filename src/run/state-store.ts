import type { S3Client } from "@aws-sdk/client-s3";
import type { RunProfile } from "../model/index.js";
import { StateStore } from "../state/index.js";
import type { GateContext } from "./lifecycle.js";

/** A state store for this run. Every one a run makes comes from here, so they all keep the run's one write record. */
export function runStateStore(ctx: Pick<GateContext, "run" | "log">, s3: S3Client, profile?: RunProfile): StateStore {
  const { state, instance_id } = ctx.run.config.config;
  return new StateStore({
    s3,
    bucket: state.bucket,
    instance_id,
    ...(profile === undefined ? {} : { profile }),
    log: ctx.log,
    run_writes: ctx.run.state_writes,
  });
}
