#!/usr/bin/env node
// First import, before anything else can run: the kernel captures its crypto and buffer references here, before any
// third-party module evaluates (tools/entry-order.test.ts). Second, src/obs/boot.ts refuses a debug variable and guards
// stdout and stderr.
import "./authority/kernel/intrinsics.js";
import "./obs/boot.js";
import { commandsFor } from "./cli/commands.js";
import { dispatch, ledgerLicenseSource } from "./cli/dispatch.js";
import { MODE } from "./cli/mode.deployed.js";
import { obs } from "./log.js";
import { drainedGuard } from "./obs/drained.js";
import { flushAndExit, handleClosedPipes } from "./obs/process.js";
import { startOnEcs } from "./runtime/ecs-boot.js";

handleClosedPipes();
const drained = drainedGuard({
  log: obs,
  active: () => process.getActiveResourcesInfo(),
  exit: (code) => flushAndExit(code),
});
process.on("beforeExit", drained.onBeforeExit);
const argv = process.argv.slice(2);
// On ECS (WARDEN_RUNTIME=ecs) the start fetches and checks what a pod would have mounted; anywhere else it reads and
// writes nothing, and dispatch gets exactly what it always got.
const ecs = await startOnEcs(argv, process.env);
const onEcs = ecs.ok && ecs.started !== null ? { ecs: ecs.started } : {};
// The licence boot reads this install's fold with the process's own session.
const code = !ecs.ok
  ? ecs.code
  : await dispatch(argv, {
      commands: commandsFor(MODE),
      license: { fromLedger: ledgerLicenseSource({ env: process.env, log: obs, ...onEcs }) },
      ...onEcs,
    });
if (ecs.ok) ecs.started?.close();
drained.settle();
await flushAndExit(code);
