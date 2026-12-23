// The executor task's entry: its first two imports are the slots tools/entry-order.test.ts fills, so the guards run
// before anything else evaluates.
import "../../authority/kernel/intrinsics.js";
import "../../obs/boot.js";
import { ownOutput } from "../../obs/stdio-guard.js";
import { main } from "./executor-main.js";

const out = { stdout: ownOutput(process.stdout), stderr: ownOutput(process.stderr) };
void main(process.env, out).then((code) => {
  process.exitCode = code;
});
